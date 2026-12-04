use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, Local, Utc};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::alerts::{format_duration, AlertEngine};
use crate::charts::{render_metric_chart, render_overview_chart};
use crate::collector::linux::{detect_host_info, list_disk_mounts};
use crate::collector::Collector;
use crate::config::{
    load_config_from_disk, save_config_atomic, Config, Secrets, SharedConfig, ThresholdsConfig,
};
use crate::models::{MetricKey, SeriesPoint, ServiceScope};
use crate::storage::Storage;
use crate::telegram::bot::{run_bot, BotContext};
use crate::telegram::format::{format_bytes, format_uptime};
use crate::telegram::TelegramClient;
use crate::watchers::{query_systemd_unit, validate_unit_name, WatcherCoordinator};

const SYSTEMD_UNIT_NAME: &str = "sysmon.service";
const SYSTEM_UNIT_PATH: &str = "/etc/systemd/system/sysmon.service";
const WATCHDOG_INTERVAL: Duration = Duration::from_secs(20);
const CONFIG_RELOAD_INTERVAL: Duration = Duration::from_secs(5);
const ROLLUP_INTERVAL: Duration = Duration::from_secs(60);
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(900);
const EXTERNAL_CMD_TIMEOUT: Duration = Duration::from_secs(15);

// =============================================================================
// systemd sd_notify (pure stdlib UnixDatagram, zero extra crates)
// =============================================================================

/// Sends a systemd readiness/watchdog notification to `$NOTIFY_SOCKET`.
/// Returns `Ok(false)` when `NOTIFY_SOCKET` is unset or empty (clean no-op).
pub fn sd_notify(state: &str) -> Result<bool> {
    let Some(sock) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(false);
    };
    if sock.is_empty() {
        return Ok(false);
    }
    sd_notify_to_socket(&sock, state)
}

#[cfg(unix)]
fn sd_notify_to_socket(socket_spec: &OsStr, state: &str) -> Result<bool> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::UnixDatagram;

    let raw = socket_spec.as_bytes();
    if raw.is_empty() {
        return Ok(false);
    }

    let sock = UnixDatagram::unbound().context("failed creating unbound UnixDatagram")?;
    sock.set_write_timeout(Some(Duration::from_secs(2))).ok();

    if raw[0] == b'@' {
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            use std::os::unix::net::SocketAddr;

            let addr = SocketAddr::from_abstract_name(&raw[1..])
                .context("invalid abstract NOTIFY_SOCKET name")?;
            sock.send_to_addr(state.as_bytes(), &addr)
                .context("failed sending sd_notify to abstract socket")?;
            Ok(true)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = state;
            Ok(false)
        }
    } else {
        let path = Path::new(socket_spec);
        sock.send_to(state.as_bytes(), path)
            .with_context(|| format!("failed sending sd_notify to {}", path.display()))?;
        Ok(true)
    }
}

#[cfg(not(unix))]
fn sd_notify_to_socket(_socket_spec: &OsStr, _state: &str) -> Result<bool> {
    Ok(false)
}

// =============================================================================
// Daemon Orchestrator
// =============================================================================

/// Runs the unified async sysmon daemon: telemetry sampling, 1m/5m/1h SQLite rollups,
/// alert engine, systemd/probe/OOM/SSH watchers, config hot-reload, systemd watchdog,
/// and Telegram bot.
pub async fn run_daemon(config_path: &Path) -> Result<()> {
    init_tracing();

    let config = SharedConfig::load(config_path)
        .with_context(|| format!("failed loading config from {}", config_path.display()))?;
    let initial_cfg = config.get();

    let env_path = config.env_path();
    let secrets = Secrets::load_from_env_and_file(&env_path)
        .with_context(|| format!("failed loading secrets from {}", env_path.display()))?;

    let db_path = config.db_path();
    let storage = Storage::open(&db_path)
        .with_context(|| format!("failed opening storage at {}", db_path.display()))?;

    // One-shot legacy v1 migration if configured and present.
    if initial_cfg.storage.auto_migrate_v1 {
        let legacy_db = config.base_dir().join("logs").join("sysmon.db");
        if legacy_db.exists() {
            let st_clone = storage.clone();
            let legacy_clone = legacy_db.clone();
            match tokio::task::spawn_blocking(move || st_clone.migrate_v1_if_present(&legacy_clone))
                .await
            {
                Ok(Ok(rows)) if rows > 0 => {
                    tracing::info!(
                        rows,
                        legacy_db = %legacy_db.display(),
                        "migrated legacy v1 metrics into SQLite v2"
                    );
                }
                Ok(Ok(_)) => {}
                Ok(Err(e)) => {
                    tracing::warn!(
                        legacy_db = %legacy_db.display(),
                        "legacy v1 migration skipped due to error: {e}"
                    );
                }
                Err(e) => {
                    tracing::warn!("legacy v1 migration task panicked: {e}");
                }
            }
        }
    }

    let collector = {
        let cfg_clone = initial_cfg.clone();
        tokio::task::spawn_blocking(move || Collector::new(&cfg_clone))
            .await
            .context("collector initialization task failed")?
    };
    let host_info = collector.host_info();
    let alerts = AlertEngine::new();
    {
        let alerts_c = alerts.clone();
        let host_c = host_info.clone();
        let cfg_c = initial_cfg.clone();
        let storage_c = storage.clone();
        let _ = tokio::task::spawn_blocking(move || {
            alerts_c.refresh_baseline(&host_c, &cfg_c, &storage_c);
        })
        .await;
    }
    let watchers = Arc::new(WatcherCoordinator::new());

    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .pool_idle_timeout(Duration::from_secs(60))
        .user_agent(format!("sysmon/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .context("failed building shared HTTP client")?;

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        host = %host_info.hostname,
        kernel = %host_info.kernel,
        cores = host_info.cpu_cores,
        config = %config.path().display(),
        db = %db_path.display(),
        sample_interval_secs = initial_cfg.general.sample_interval_secs,
        telegram_configured = secrets.is_configured(),
        "starting sysmon daemon"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks: Vec<(&'static str, JoinHandle<()>)> = Vec::with_capacity(5);

    // 1. Sampler + 1m Rollup + Alert Engine + Periodic Maintenance (15m)
    {
        let cfg_shared = config.clone();
        let collector = collector.clone();
        let storage = storage.clone();
        let watchers = watchers.clone();
        let alerts = alerts.clone();
        let host = host_info.clone();
        let chat_id = secrets.chat_id;
        let mut rx = shutdown_rx.clone();

        tasks.push((
            "sampler",
            tokio::spawn(async move {
                let mut last_rollup_inst = Instant::now();
                let mut next_rollup_since_ts = Utc::now().timestamp();
                let mut last_maint_inst = Instant::now();

                // Check reboot / initial OOM baseline immediately on startup.
                if let Some(initial_sample) = collector.latest_sample() {
                    let cfg_now = cfg_shared.get();
                    watchers
                        .check_boot_and_oom(&host, &initial_sample, &storage, &cfg_now, chat_id)
                        .await;
                    next_rollup_since_ts = initial_sample.ts;
                }

                loop {
                    if *rx.borrow() {
                        break;
                    }

                    let cfg_now = cfg_shared.get();
                    let interval_secs = cfg_now.general.sample_interval_secs.clamp(1, 300);

                    tokio::select! {
                        biased;
                        _ = rx.changed() => {
                            if *rx.borrow() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_secs(interval_secs)) => {}
                    }

                    if *rx.borrow() {
                        break;
                    }

                    let cfg_now = cfg_shared.get();
                    let sample_res = {
                        let c = collector.clone();
                        let cfg_clone = cfg_now.clone();
                        tokio::task::spawn_blocking(move || c.tick(&cfg_clone)).await
                    };

                    let sample = match sample_res {
                        Ok(s) => s,
                        Err(e) => {
                            tracing::error!("collector tick task failed: {e}");
                            continue;
                        }
                    };

                    // Evaluate threshold alerts, rapid RAM climb, and one-shot watches.
                    {
                        let ring_secs =
                            (cfg_now.general.ring_buffer_minutes.max(1) as i64).saturating_mul(60);
                        let ring = collector.ring_samples(sample.ts.saturating_sub(ring_secs));
                        let top_groups = collector.grouped_processes(false, 100);
                        let alerts_c = alerts.clone();
                        let sample_c = sample.clone();
                        let host_c = host.clone();
                        let cfg_c = cfg_now.clone();
                        let storage_c = storage.clone();
                        if let Err(e) = tokio::task::spawn_blocking(move || {
                            alerts_c.evaluate_sample(
                                &sample_c,
                                &ring,
                                &top_groups,
                                &host_c,
                                &cfg_c,
                                &storage_c,
                                chat_id,
                            );
                        })
                        .await
                        {
                            tracing::warn!("alert evaluation task failed: {e}");
                        }
                    }

                    // Check reboot/OOM deltas.
                    watchers
                        .check_boot_and_oom(&host, &sample, &storage, &cfg_now, chat_id)
                        .await;

                    // Write 1-minute rollup every 60s.
                    if last_rollup_inst.elapsed() >= ROLLUP_INTERVAL {
                        last_rollup_inst = Instant::now();
                        if let Some(row) = collector.aggregate_rollup(next_rollup_since_ts) {
                            let row_ts = row.ts;
                            let storage_c = storage.clone();
                            match tokio::task::spawn_blocking(move || {
                                storage_c.insert_1m_rollup(&row)
                            })
                            .await
                            {
                                Ok(Ok(())) => {
                                    next_rollup_since_ts = row_ts.saturating_add(1);
                                }
                                Ok(Err(e)) => {
                                    tracing::warn!("failed writing 1m rollup row: {e}");
                                }
                                Err(e) => {
                                    tracing::warn!("1m rollup task failed: {e}");
                                }
                            }
                        }
                    }

                    // Run 5m/1h rollups, retention pruning, and 7-day disk forecast every 15m.
                    if last_maint_inst.elapsed() >= MAINTENANCE_INTERVAL {
                        last_maint_inst = Instant::now();
                        let storage_c = storage.clone();
                        let cfg_c = cfg_now.clone();
                        let alerts_c = alerts.clone();
                        let host_c = host.clone();
                        match tokio::task::spawn_blocking(move || {
                            let pruned = storage_c.run_rollups_and_prune(&cfg_c.storage);
                            alerts_c.refresh_baseline(&host_c, &cfg_c, &storage_c);
                            alerts_c.evaluate_disk_forecast(&host_c, &cfg_c, &storage_c, chat_id);
                            pruned
                        })
                        .await
                        {
                            Ok(Ok(pruned)) => {
                                tracing::debug!(pruned, "completed periodic rollups & retention prune");
                            }
                            Ok(Err(e)) => {
                                tracing::warn!("periodic rollup/prune failed: {e}");
                            }
                            Err(e) => {
                                tracing::warn!("periodic maintenance task failed: {e}");
                            }
                        }
                    }
                }
                tracing::debug!("sampler task exited");
            }),
        ));
    }

    // 2. Watchers polling task (systemd services, required processes, probes, SSH logins)
    {
        let cfg_shared = config.clone();
        let collector = collector.clone();
        let storage = storage.clone();
        let watchers = watchers.clone();
        let http = http.clone();
        let chat_id = secrets.chat_id;
        let mut rx = shutdown_rx.clone();

        tasks.push((
            "watchers",
            tokio::spawn(async move {
                let has_proc = move |name: &str| collector.has_process_named(name);

                // Initial poll immediately so service/probe caches are warm at startup.
                {
                    let cfg_now = cfg_shared.get();
                    watchers
                        .poll_all(&cfg_now, &storage, &http, &has_proc, chat_id)
                        .await;
                }

                loop {
                    if *rx.borrow() {
                        break;
                    }
                    let interval_secs = cfg_shared.get().watchers.poll_interval_secs.clamp(5, 3600);
                    tokio::select! {
                        biased;
                        _ = rx.changed() => {
                            if *rx.borrow() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_secs(interval_secs)) => {}
                    }
                    if *rx.borrow() {
                        break;
                    }
                    let cfg_now = cfg_shared.get();
                    watchers
                        .poll_all(&cfg_now, &storage, &http, &has_proc, chat_id)
                        .await;
                }
                tracing::debug!("watchers task exited");
            }),
        ));
    }

    // 3. Config hot-reload task (every 5s)
    {
        let cfg_shared = config.clone();
        let mut rx = shutdown_rx.clone();

        tasks.push((
            "config-reload",
            tokio::spawn(async move {
                loop {
                    if *rx.borrow() {
                        break;
                    }
                    tokio::select! {
                        biased;
                        _ = rx.changed() => {
                            if *rx.borrow() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(CONFIG_RELOAD_INTERVAL) => {}
                    }
                    if *rx.borrow() {
                        break;
                    }
                    if cfg_shared.reload_if_changed() {
                        tracing::info!(
                            path = %cfg_shared.path().display(),
                            "hot-reloaded configuration from disk"
                        );
                    }
                }
                tracing::debug!("config-reload task exited");
            }),
        ));
    }

    // 4. Systemd watchdog heartbeat task (every 20s)
    {
        let mut rx = shutdown_rx.clone();
        tasks.push((
            "watchdog",
            tokio::spawn(async move {
                loop {
                    if *rx.borrow() {
                        break;
                    }
                    tokio::select! {
                        biased;
                        _ = rx.changed() => {
                            if *rx.borrow() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(WATCHDOG_INTERVAL) => {}
                    }
                    if *rx.borrow() {
                        break;
                    }
                    if let Err(e) = sd_notify("WATCHDOG=1") {
                        tracing::debug!("sd_notify WATCHDOG=1 failed: {e}");
                    }
                }
                tracing::debug!("watchdog task exited");
            }),
        ));
    }

    // 5. Telegram bot task (optional if credentials are not configured)
    if secrets.is_configured() {
        match TelegramClient::new(secrets.bot_token.clone()) {
            Ok(tg) => {
                let ctx = BotContext {
                    config: config.clone(),
                    secrets: secrets.clone(),
                    collector: collector.clone(),
                    storage: storage.clone(),
                    watchers: watchers.clone(),
                    tg,
                    http: http.clone(),
                };
                let rx = shutdown_rx.clone();
                tasks.push((
                    "telegram-bot",
                    tokio::spawn(async move {
                        run_bot(ctx, rx).await;
                        tracing::debug!("telegram-bot task exited");
                    }),
                ));
            }
            Err(e) => {
                tracing::warn!(
                    "failed initializing Telegram client ({e}); continuing local monitoring only"
                );
            }
        }
    } else {
        tracing::warn!(
            env_path = %env_path.display(),
            "Telegram is not configured (missing BOT_TOKEN or CHAT_ID); continuing local telemetry collection and SQLite storage only. Run `sysmon init` to set up Telegram."
        );
    }

    // Notify systemd that the daemon is ready.
    match sd_notify("READY=1") {
        Ok(true) => tracing::debug!("sent sd_notify READY=1"),
        Ok(false) => {}
        Err(e) => tracing::debug!("sd_notify READY=1 failed: {e}"),
    }

    // Wait for SIGINT or SIGTERM.
    wait_for_shutdown_signal().await;
    tracing::info!("shutdown signal received; draining tasks");
    let _ = sd_notify("STOPPING=1");
    let _ = shutdown_tx.send(true);

    // Gracefully drain spawned tasks with an upper bound so systemd shutdown is prompt.
    let drain = async {
        for (name, handle) in tasks {
            if let Err(e) = handle.await {
                tracing::warn!(task = name, "task terminated with join error: {e}");
            }
        }
    };
    if tokio::time::timeout(Duration::from_secs(10), drain)
        .await
        .is_err()
    {
        tracing::warn!("timed out waiting for background tasks to finish; exiting");
    }

    tracing::info!("sysmon daemon stopped cleanly");
    Ok(())
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let ctrl_c = tokio::signal::ctrl_c();

        if let Some(ref mut term) = sigterm {
            tokio::select! {
                _ = ctrl_c => {}
                _ = term.recv() => {}
            }
        } else {
            let _ = ctrl_c.await;
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

// =============================================================================
// `sysmon status`
// =============================================================================

/// Prints calibrated sustained-stress breakdown, 7-day rolling baseline, and abnormal episodes.
pub async fn cmd_stress(config_path: &Path, hours: u64) -> Result<()> {
    let config = SharedConfig::load(config_path)?;
    let cfg = config.get();
    let db_path = config.db_path();
    let storage = Storage::open(&db_path)
        .with_context(|| format!("failed opening storage at {}", db_path.display()))?;

    let cfg_clone = cfg.clone();
    let collector = tokio::task::spawn_blocking(move || Collector::new(&cfg_clone))
        .await
        .context("failed initializing collector")?;
    let host = collector.host_info();
    let sample = collector
        .latest_sample()
        .unwrap_or_else(|| collector.tick(&cfg));
    let live = crate::analytics::compute_stress_from_sample(&sample, host.cpu_cores);

    let now_ts = Utc::now().timestamp();
    let window_hours = hours.clamp(1, 24 * 90);
    let since_ts = now_ts.saturating_sub((window_hours as i64).saturating_mul(3600));
    let analytics = storage.analyze_window(since_ts, Some(now_ts), &host, &cfg)?;
    let b = &analytics.baseline_7d;

    let label = cfg
        .general
        .host_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&host.hostname);

    println!("sysmon {} — Stress & Rolling Analytics ({})", env!("CARGO_PKG_VERSION"), label);
    println!(
        "Live Stress  : {:5.1}/100  [{}]  (CPU Cont {:.1} · Mem {:.1} · IO {:.1}{})",
        live.total,
        live.driver.label(),
        live.cpu,
        live.mem,
        live.io,
        if sample.temperature_c.is_some() {
            format!(" · Temp {:.1}", live.thermal)
        } else {
            String::new()
        }
    );
    println!(
        "Baseline ({}d): {}  ({} samples, {:.1}h span, {}m rolling MA)",
        b.window_days,
        if b.calibrated { "CALIBRATED" } else { "WARMING UP" },
        b.sample_count,
        b.span_hours,
        b.sustain_window_mins,
    );
    println!(
        "Stress Dist  : MA {:4.1} · p50 {:4.1} · p95 {:4.1} · p99 {:4.1} · max {:4.1}  (alert >= {:.1})",
        b.stress.mean,
        b.stress.p50,
        b.stress.p95,
        b.stress.p99,
        b.stress.max,
        analytics.threshold_used,
    );
    println!();
    println!(
        "Window ({}h)  : {} samples | {} abnormal episodes | {}m ({:.1}%) above p95 | driver: {}",
        window_hours,
        analytics.sample_count,
        analytics.episodes.len(),
        analytics.stressed_mins,
        analytics.stressed_pct(),
        analytics.dominant_driver.label(),
    );
    println!("Metric       p50     p95     p99    {}d MA   Delta", b.window_days);
    println!(
        "Stress     {:5.1}   {:5.1}   {:5.1}   {:5.1}   {:+5.1}",
        analytics.stress.p50,
        analytics.stress.p95,
        analytics.stress.p99,
        b.stress.mean,
        analytics.stress.mean - b.stress.mean,
    );
    println!(
        "CPU %      {:5.1}   {:5.1}   {:5.1}   {:5.1}   {:+5.1}",
        analytics.cpu.p50,
        analytics.cpu.p95,
        analytics.cpu.p99,
        b.cpu.mean,
        analytics.cpu.mean - b.cpu.mean,
    );
    println!(
        "RAM %      {:5.1}   {:5.1}   {:5.1}   {:5.1}   {:+5.1}",
        analytics.ram.p50,
        analytics.ram.p95,
        analytics.ram.p99,
        b.ram.mean,
        analytics.ram.mean - b.ram.mean,
    );
    println!(
        "Load/core  {:5.2}   {:5.2}   {:5.2}   {:5.2}   {:+5.2}",
        analytics.load_per_core.p50,
        analytics.load_per_core.p95,
        analytics.load_per_core.p99,
        b.load_per_core.mean,
        analytics.load_per_core.mean - b.load_per_core.mean,
    );

    if !analytics.episodes.is_empty() {
        println!("\nRecent Abnormal Sustained-Stress Episodes:");
        for ep in analytics.episodes.iter().rev().take(10) {
            let ts = DateTime::<Utc>::from_timestamp(ep.start_ts, 0)
                .map(|dt| dt.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_else(|| "unknown".into());
            println!(
                "  {ts}  {:<15}  {:>3}m  avg {:5.1}  peak {:5.1}",
                ep.driver.short_label(),
                ep.duration_mins,
                ep.avg_stress,
                ep.peak_stress,
            );
        }
    }

    Ok(())
}

/// Prints a concise, human-readable live telemetry snapshot to stdout.
pub async fn cmd_status(config_path: &Path) -> Result<()> {
    let config = SharedConfig::load(config_path)?;
    let cfg = config.get();

    let cfg_clone = cfg.clone();
    let collector = tokio::task::spawn_blocking(move || Collector::new(&cfg_clone))
        .await
        .context("failed initializing collector")?;

    let host = collector.host_info();
    let sample = collector
        .latest_sample()
        .unwrap_or_else(|| collector.tick(&cfg));
    let top_procs = collector.top_processes(false, 5);

    let mut services =
        Vec::with_capacity(cfg.watchers.system_services.len() + cfg.watchers.user_services.len());
    for unit in &cfg.watchers.system_services {
        services.push(query_systemd_unit(unit, ServiceScope::System).await);
    }
    for unit in &cfg.watchers.user_services {
        services.push(query_systemd_unit(unit, ServiceScope::User).await);
    }

    let label = cfg
        .general
        .host_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&host.hostname);

    let cores = host.cpu_cores.max(1);
    let mib = 1024.0 * 1024.0;

    println!("sysmon {}  —  {}", env!("CARGO_PKG_VERSION"), label);
    println!(
        "Host    : {} ({})  |  {}  |  up {}",
        host.os_pretty,
        host.arch,
        host.kernel,
        format_uptime(sample.uptime_secs)
    );
    println!(
        "CPU     : {:5.1}%  (usr {:.1}%, sys {:.1}%, iowait {:.1}%, steal {:.1}%)  [{}c {}]",
        sample.cpu.total_pct,
        sample.cpu.user_pct,
        sample.cpu.system_pct,
        sample.cpu.iowait_pct,
        sample.cpu.steal_pct,
        cores,
        host.cpu_model
    );
    println!(
        "Load    : {:.2} / {:.2} / {:.2}  ({:.2} / core)",
        sample.load.one,
        sample.load.five,
        sample.load.fifteen,
        sample.load.one / cores as f64
    );
    println!(
        "RAM     : {:5.1}%  {} / {}  (avail {}, cached {}, buf {})",
        sample.mem.used_pct,
        format_bytes(sample.mem.used_bytes),
        format_bytes(sample.mem.total_bytes),
        format_bytes(sample.mem.available_bytes),
        format_bytes(sample.mem.cached_bytes),
        format_bytes(sample.mem.buffers_bytes),
    );
    if host.capabilities.has_swap {
        println!(
            "Swap    : {:5.1}%  {} / {}",
            sample.mem.swap_pct,
            format_bytes(sample.mem.swap_used_bytes),
            format_bytes(sample.mem.swap_total_bytes),
        );
    }
    if let Some(psi) = &sample.psi {
        println!(
            "PSI     : cpu {:.1}% (60s {:.1}%)  |  mem some {:.1}% / full {:.1}%  |  io some {:.1}% / full {:.1}%",
            psi.cpu_some_avg10,
            psi.cpu_some_avg60,
            psi.mem_some_avg10,
            psi.mem_full_avg10,
            psi.io_some_avg10,
            psi.io_full_avg10,
        );
    }
    if let Some(temp) = sample.temperature_c {
        println!("Temp    : {:.1} °C", temp);
    }
    if let Some(power) = sample.power_w {
        println!("Power   : {:.2} W (estimated)", power);
    }
    println!(
        "Disk /  : {:5.1}%  {} / {}",
        sample.disk_root_pct,
        format_bytes(sample.disk_root_used_bytes),
        format_bytes(sample.disk_root_total_bytes),
    );
    println!(
        "Disk IO : R {:.2} MB/s ({:.0} IOPS)  |  W {:.2} MB/s ({:.0} IOPS)",
        sample.disk_io.read_bytes_per_sec / mib,
        sample.disk_io.read_iops,
        sample.disk_io.write_bytes_per_sec / mib,
        sample.disk_io.write_iops,
    );
    println!(
        "Network : ↓ {:.2} MB/s  |  ↑ {:.2} MB/s  (since boot: ↓ {} / ↑ {}, err {}/{}, drop {}/{})",
        sample.net.rx_bytes_per_sec / mib,
        sample.net.tx_bytes_per_sec / mib,
        format_bytes(sample.net.total_rx_bytes),
        format_bytes(sample.net.total_tx_bytes),
        sample.net.rx_errors,
        sample.net.tx_errors,
        sample.net.rx_drops,
        sample.net.tx_drops,
    );
    let fd_str = match (sample.open_fds, sample.max_fds) {
        (Some(o), Some(m)) => format!("  |  FDs {o}/{m}"),
        (Some(o), None) => format!("  |  FDs {o}"),
        _ => String::new(),
    };
    println!(
        "Procs   : {} total ({} running, {} blocked)  |  OOM kills {}{}",
        sample.procs_total,
        sample.procs_running,
        sample.procs_blocked,
        sample.oom_kills_total,
        fd_str
    );

    if !top_procs.is_empty() {
        println!("\nTop 5 Processes (CPU):");
        println!(
            "  {:>7} {:>6} {:>6} {:>10} {:>4}  {:<12} {}",
            "PID", "CPU%", "MEM%", "RSS", "THR", "USER", "NAME"
        );
        for p in &top_procs {
            println!(
                "  {:>7} {:>5.1}% {:>5.1}% {:>10} {:>4}  {:<12} {}",
                p.pid,
                p.cpu_pct,
                p.mem_pct,
                format_bytes(p.mem_rss_bytes),
                p.threads,
                truncate_str(&p.user, 12),
                p.name
            );
        }
    }

    if !services.is_empty() || !cfg.watchers.required_processes.is_empty() {
        println!("\nConfigured Services & Watchers:");
        for svc in &services {
            let tag = if svc.is_healthy() { "OK  " } else { "DOWN" };
            let pid = svc
                .main_pid
                .map(|p| format!("pid={p}"))
                .unwrap_or_else(|| "pid=-".to_string());
            let mem = svc
                .memory_bytes
                .map(format_bytes)
                .unwrap_or_else(|| "-".to_string());
            println!(
                "  [{tag}] {:<26} ({:<6}) {}/{}  {}  mem={}",
                svc.name,
                svc.scope.as_str(),
                svc.active_state,
                svc.sub_state,
                pid,
                mem
            );
        }
        for proc_name in &cfg.watchers.required_processes {
            let alive = collector.has_process_named(proc_name);
            let tag = if alive { "OK  " } else { "DOWN" };
            println!(
                "  [{tag}] {:<26} (proc  ) {}",
                proc_name,
                if alive { "running" } else { "not found" }
            );
        }
    }

    Ok(())
}

// =============================================================================
// `sysmon doctor`
// =============================================================================

/// Runs comprehensive read-only health checks.
/// Returns `Ok(true)` if all critical checks passed, `Ok(false)` if any critical check failed.
pub async fn cmd_doctor(config_path: &Path) -> Result<bool> {
    println!("sysmon {} — Health Check (doctor)\n", env!("CARGO_PKG_VERSION"));

    let mut passed = 0usize;
    let mut warnings = 0usize;
    let mut failures = 0usize;

    // 1. Config check
    let (cfg, shared_opt) = match load_config_from_disk(config_path) {
        Ok((cfg, _)) => {
            if config_path.exists() {
                println!("[PASS] Config      : loaded {}", config_path.display());
                passed += 1;
            } else {
                println!(
                    "[WARN] Config      : {} not found (using built-in defaults; run `sysmon init`)",
                    config_path.display()
                );
                warnings += 1;
            }
            let shared = SharedConfig::load(config_path).ok();
            (cfg, shared)
        }
        Err(e) => {
            println!("[FAIL] Config      : failed parsing {}: {e}", config_path.display());
            failures += 1;
            (Config::default(), None)
        }
    };

    let base_dir = shared_opt
        .as_ref()
        .map(SharedConfig::base_dir)
        .unwrap_or_else(|| {
            config_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."))
        });
    let data_dir = shared_opt
        .as_ref()
        .map(SharedConfig::data_dir)
        .unwrap_or_else(|| {
            let p = PathBuf::from(&cfg.general.data_dir);
            if p.is_absolute() {
                p
            } else {
                base_dir.join(p)
            }
        });
    let db_path = data_dir.join("sysmon.db");
    let env_path = base_dir.join(".env");

    // 2. .env + 0600 permissions + secrets check
    if env_path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            match fs::metadata(&env_path) {
                Ok(meta) => {
                    let mode = meta.permissions().mode() & 0o777;
                    if mode & 0o077 == 0 {
                        println!("[PASS] .env perms  : {} (mode {:04o})", env_path.display(), mode);
                        passed += 1;
                    } else {
                        println!(
                            "[WARN] .env perms  : {} has mode {:04o}; recommend `chmod 600 {}`",
                            env_path.display(),
                            mode,
                            env_path.display()
                        );
                        warnings += 1;
                    }
                }
                Err(e) => {
                    println!("[WARN] .env perms  : unable to stat {}: {e}", env_path.display());
                    warnings += 1;
                }
            }
        }
    } else {
        println!(
            "[WARN] .env file   : {} does not exist (checking process env)",
            env_path.display()
        );
        warnings += 1;
    }

    let secrets = match Secrets::load_from_env_and_file(&env_path) {
        Ok(s) if s.is_configured() => {
            println!(
                "[PASS] Secrets     : BOT_TOKEN set, CHAT_ID={}, {} authorized user(s)",
                s.chat_id,
                s.authorized_users.len()
            );
            passed += 1;
            Some(s)
        }
        Ok(_) => {
            println!("[FAIL] Secrets     : BOT_TOKEN or CHAT_ID missing (run `sysmon init`)");
            failures += 1;
            None
        }
        Err(e) => {
            println!("[FAIL] Secrets     : failed reading secrets: {e}");
            failures += 1;
            None
        }
    };

    // 3. Telegram getMe / getChat
    if let Some(ref s) = secrets {
        match TelegramClient::new(s.bot_token.clone()) {
            Ok(tg) => {
                match tg.get_me().await {
                    Ok(me) => {
                        let uname = me.username.as_deref().unwrap_or("<no-username>");
                        println!("[PASS] Telegram Me : @{uname} (id={}, name={})", me.id, me.first_name);
                        passed += 1;
                    }
                    Err(e) => {
                        println!("[FAIL] Telegram Me : getMe failed: {e}");
                        failures += 1;
                    }
                }
                match tg.get_chat(s.chat_id).await {
                    Ok(chat) => {
                        let ctype = chat
                            .get("type")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown");
                        let title = chat
                            .get("title")
                            .or_else(|| chat.get("username"))
                            .or_else(|| chat.get("first_name"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("-");
                        println!("[PASS] TelegramChat: chat_id={} ({ctype}, {title})", s.chat_id);
                        passed += 1;
                    }
                    Err(e) => {
                        println!("[FAIL] TelegramChat: getChat({}) failed: {e}", s.chat_id);
                        failures += 1;
                    }
                }
            }
            Err(e) => {
                println!("[FAIL] Telegram    : invalid client configuration: {e}");
                failures += 1;
            }
        }
    }

    // 4. SQLite DB stats & recent-row freshness
    match Storage::open(&db_path) {
        Ok(storage) => match storage.stats() {
            Ok(st) => {
                println!(
                    "[PASS] SQLite DB   : {} ({}) — 1m:{} 5m:{} 1h:{} alerts:{} outbox:{} watches:{}",
                    st.path,
                    format_bytes(st.size_bytes),
                    st.raw_rows,
                    st.rollup_5m_rows,
                    st.rollup_1h_rows,
                    st.alert_events,
                    st.outbox_pending,
                    st.active_watches
                );
                passed += 1;

                match st.last_ts {
                    Some(last_ts) => {
                        let age = Utc::now().timestamp().saturating_sub(last_ts);
                        if age <= 300 {
                            println!("[PASS] DB Freshness: latest telemetry row is {} ago", format_duration(age));
                            passed += 1;
                        } else {
                            println!(
                                "[WARN] DB Freshness: latest telemetry row is {} old (daemon may be stopped)",
                                format_duration(age)
                            );
                            warnings += 1;
                        }
                    }
                    None => {
                        println!("[WARN] DB Freshness: no telemetry rows recorded yet");
                        warnings += 1;
                    }
                }
            }
            Err(e) => {
                println!("[FAIL] SQLite DB   : failed querying stats: {e}");
                failures += 1;
            }
        },
        Err(e) => {
            println!("[FAIL] SQLite DB   : failed opening {}: {e}", db_path.display());
            failures += 1;
        }
    }

    // 5. Host capabilities
    let host = detect_host_info();
    let cap = &host.capabilities;
    println!(
        "[PASS] Host        : {} | {} | {} ({}) | {}c, {}",
        host.hostname,
        host.os_pretty,
        host.kernel,
        host.arch,
        host.cpu_cores,
        format_bytes(host.mem_total_bytes)
    );
    println!(
        "       Capabilities: thermal={} psi={} swap={} systemd={} user_systemd={} journalctl={} apt={} tailscale={}",
        cap.has_thermal,
        cap.has_psi,
        cap.has_swap,
        cap.has_systemd,
        cap.has_user_systemd,
        cap.has_journalctl,
        cap.has_apt,
        cap.has_tailscale,
    );
    passed += 1;

    // 6. loginctl linger
    let current_user = detect_current_user();
    match check_user_linger(&current_user).await {
        Some(true) => {
            println!("[PASS] Linger      : enabled for user '{current_user}'");
            passed += 1;
        }
        Some(false) => {
            println!(
                "[WARN] Linger      : disabled for user '{current_user}' (user service stops on logout; run `sudo loginctl enable-linger {current_user}`)"
            );
            warnings += 1;
        }
        None => {
            println!("[WARN] Linger      : unable to query `loginctl show-user {current_user}`");
            warnings += 1;
        }
    }

    // 7. Systemd user & system unit status
    let user_unit = query_systemd_unit(SYSTEMD_UNIT_NAME, ServiceScope::User).await;
    let sys_unit = query_systemd_unit(SYSTEMD_UNIT_NAME, ServiceScope::System).await;
    let user_active = user_unit.is_healthy();
    let sys_active = sys_unit.is_healthy();
    match (user_active, sys_active) {
        (true, true) => {
            println!(
                "[WARN] Systemd     : {SYSTEMD_UNIT_NAME} is active in BOTH user and system scopes (consider uninstalling one)"
            );
            warnings += 1;
        }
        (true, false) => {
            println!(
                "[PASS] Systemd     : user unit active ({}/{}), system unit {}/{}",
                user_unit.active_state,
                user_unit.sub_state,
                sys_unit.active_state,
                sys_unit.sub_state
            );
            passed += 1;
        }
        (false, true) => {
            println!(
                "[PASS] Systemd     : system unit active ({}/{}), user unit {}/{}",
                sys_unit.active_state,
                sys_unit.sub_state,
                user_unit.active_state,
                user_unit.sub_state
            );
            passed += 1;
        }
        (false, false) => {
            println!(
                "[WARN] Systemd     : not active (user: {}/{}, system: {}/{}) — run `sysmon install`",
                user_unit.active_state,
                user_unit.sub_state,
                sys_unit.active_state,
                sys_unit.sub_state
            );
            warnings += 1;
        }
    }

    // 8. Free disk space
    let mounts = list_disk_mounts();
    let root_mount = mounts
        .iter()
        .find(|m| m.mountpoint == "/")
        .or_else(|| mounts.first());
    if let Some(m) = root_mount {
        let min_fail_bytes = 100 * 1024 * 1024;
        let min_warn_bytes = 500 * 1024 * 1024;
        if m.avail_bytes < min_fail_bytes || m.used_pct >= 98.0 {
            println!(
                "[FAIL] Disk Space  : {} critically low ({} free, {:.1}% used)",
                m.mountpoint,
                format_bytes(m.avail_bytes),
                m.used_pct
            );
            failures += 1;
        } else if m.avail_bytes < min_warn_bytes || m.used_pct >= 90.0 {
            println!(
                "[WARN] Disk Space  : {} getting low ({} free, {:.1}% used)",
                m.mountpoint,
                format_bytes(m.avail_bytes),
                m.used_pct
            );
            warnings += 1;
        } else {
            println!(
                "[PASS] Disk Space  : {} has {} free ({:.1}% used)",
                m.mountpoint,
                format_bytes(m.avail_bytes),
                m.used_pct
            );
            passed += 1;
        }
    } else {
        println!("[WARN] Disk Space  : unable to inspect mounted filesystems");
        warnings += 1;
    }

    println!("\nSummary: {passed} passed, {warnings} warning(s), {failures} critical failure(s).");
    Ok(failures == 0)
}

// =============================================================================
// `sysmon init` Interactive Setup Wizard
// =============================================================================

/// Interactive first-time setup wizard.
pub async fn cmd_init(config_path: &Path) -> Result<()> {
    println!("=== sysmon {} Interactive Setup Wizard ===\n", env!("CARGO_PKG_VERSION"));

    let abs_config = resolve_absolute_path(config_path)?;
    let base_dir = abs_config
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let env_path = base_dir.join(".env");

    let existing_secrets = Secrets::load_from_env_and_file(&env_path).unwrap_or_default();

    // Step 1: BOT_TOKEN validated live via getMe
    let (bot_token, tg, bot_user) = loop {
        let default_hint = if !existing_secrets.bot_token.is_empty() {
            Some("<keep existing>")
        } else {
            None
        };
        let input = prompt_line("Telegram BOT_TOKEN (from @BotFather)", default_hint)?;
        let candidate = if input.is_empty() && !existing_secrets.bot_token.is_empty() {
            existing_secrets.bot_token.clone()
        } else {
            input
        };
        if candidate.trim().is_empty() {
            println!("  BOT_TOKEN cannot be empty. Please try again.");
            continue;
        }
        let client = match TelegramClient::new(candidate.clone()) {
            Ok(c) => c,
            Err(e) => {
                println!("  Invalid token: {e}");
                continue;
            }
        };
        print!("  Validating token via Telegram getMe... ");
        io::stdout().flush().ok();
        match client.get_me().await {
            Ok(me) => {
                let uname = me.username.as_deref().unwrap_or("<no-username>");
                println!("OK! Connected as @{uname} (id={}).", me.id);
                break (candidate, client, me);
            }
            Err(e) => {
                println!("FAILED ({e}). Please check your token and try again.");
            }
        }
    };

    // Step 2: Auto-discover CHAT_ID via getUpdates or manual input
    let bot_username = bot_user.username.as_deref().unwrap_or("your_bot");
    let mut discovered_user_id: Option<i64> = None;
    let chat_id: i64 = loop {
        print!("  Checking recent updates for chat IDs... ");
        io::stdout().flush().ok();
        let mut found_chats: Vec<(i64, String, Option<i64>)> = Vec::new();
        let mut seen = HashSet::new();

        if let Ok(updates) = tg.get_updates(None, 2).await {
            for upd in updates {
                if let Some(msg) = upd.message {
                    let cid = msg.chat.id;
                    if seen.insert(cid) {
                        let label = msg
                            .chat
                            .title
                            .or(msg.chat.username)
                            .or(msg.chat.first_name)
                            .unwrap_or_else(|| msg.chat.chat_type.clone());
                        let uid = msg.from.map(|u| u.id);
                        found_chats.push((cid, label, uid));
                    }
                } else if let Some(cb) = upd.callback_query {
                    if let Some(msg) = cb.message {
                        let cid = msg.chat.id;
                        if seen.insert(cid) {
                            let label = msg
                                .chat
                                .title
                                .or(msg.chat.username)
                                .or(msg.chat.first_name)
                                .unwrap_or_else(|| msg.chat.chat_type.clone());
                            found_chats.push((cid, label, Some(cb.from.id)));
                        }
                    }
                }
            }
        }

        if !found_chats.is_empty() {
            println!("found {} chat(s):", found_chats.len());
            for (idx, (cid, label, uid)) in found_chats.iter().enumerate() {
                let uid_str = uid.map(|u| format!(" (user_id={u})")).unwrap_or_default();
                println!("    [{}] chat_id={} — {}{}", idx + 1, cid, label, uid_str);
            }
            let default_cid = found_chats[0].0.to_string();
            let ans = prompt_line(
                "Select index [1..N] or enter numeric CHAT_ID",
                Some(&default_cid),
            )?;
            if ans.is_empty() {
                discovered_user_id = found_chats[0].2;
                break found_chats[0].0;
            }
            if let Ok(idx) = ans.parse::<usize>() {
                if idx >= 1 && idx <= found_chats.len() {
                    discovered_user_id = found_chats[idx - 1].2;
                    break found_chats[idx - 1].0;
                }
            }
            if let Ok(cid) = ans.parse::<i64>() {
                if cid != 0 {
                    break cid;
                }
            }
            println!("  Invalid selection. Please enter a valid numeric CHAT_ID.");
        } else {
            println!("none found.");
            println!("  Tip: Send /start (or any message) to @{bot_username} in Telegram.");
            let existing_default = (existing_secrets.chat_id != 0)
                .then(|| existing_secrets.chat_id.to_string());
            let prompt = if existing_default.is_some() {
                "Enter numeric CHAT_ID, press Enter to keep existing, or type 'r' to re-scan"
            } else {
                "Press Enter to re-scan getUpdates, or enter numeric CHAT_ID directly"
            };
            let ans = prompt_line(prompt, existing_default.as_deref())?;
            if ans.eq_ignore_ascii_case("r") {
                continue;
            }
            if ans.is_empty() {
                if existing_secrets.chat_id != 0 {
                    break existing_secrets.chat_id;
                }
                continue;
            }
            if let Ok(cid) = ans.parse::<i64>() {
                if cid != 0 {
                    break cid;
                }
            }
            println!("  Invalid CHAT_ID. Must be a non-zero integer.");
        }
    };

    // Step 3: AUTHORIZED_USERS
    let default_auth = if !existing_secrets.authorized_users.is_empty() {
        let mut ids: Vec<i64> = existing_secrets.authorized_users.iter().copied().collect();
        ids.sort_unstable();
        ids.into_iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",")
    } else if let Some(uid) = discovered_user_id {
        uid.to_string()
    } else {
        chat_id.to_string()
    };

    let authorized_users = loop {
        let ans = prompt_line(
            "AUTHORIZED_USERS (comma-separated numeric Telegram user IDs)",
            Some(&default_auth),
        )?;
        let raw = if ans.is_empty() { &default_auth } else { &ans };
        let parsed: Result<Vec<i64>, _> = raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.parse::<i64>())
            .collect();
        match parsed {
            Ok(ids) if !ids.is_empty() => break ids,
            _ => println!("  Please enter one or more comma-separated numeric user IDs."),
        }
    };

    // Step 4: Write .env with 0o600 permissions
    write_env_file_secure(&env_path, &bot_token, chat_id, &authorized_users)?;
    println!("[OK] Wrote secrets to {} (mode 0600)", env_path.display());

    // Step 5: Auto-detect running system services, --user services, and cloudflared process
    println!("\nAuto-detecting running services and watchers (read-only)...");
    let (mut cfg, _) = load_config_from_disk(&abs_config).unwrap_or_else(|_| (Config::default(), None));

    let detected_sys = detect_running_system_services().await;
    let detected_user = detect_running_user_services().await;
    let collector = tokio::task::spawn_blocking(|| Collector::new(&Config::default()))
        .await
        .context("collector init failed during wizard")?;
    let mut detected_procs = Vec::new();
    if collector.has_process_named("cloudflared") {
        detected_procs.push("cloudflared".to_string());
    }

    println!(
        "  System services : {}",
        if detected_sys.is_empty() {
            "(none detected)".to_string()
        } else {
            detected_sys.join(", ")
        }
    );
    println!(
        "  User services   : {}",
        if detected_user.is_empty() {
            "(none detected)".to_string()
        } else {
            detected_user.join(", ")
        }
    );
    println!(
        "  Processes       : {}",
        if detected_procs.is_empty() {
            "(none detected)".to_string()
        } else {
            detected_procs.join(", ")
        }
    );

    if !detected_sys.is_empty() {
        cfg.watchers.system_services = detected_sys;
    }
    if !detected_user.is_empty() {
        cfg.watchers.user_services = detected_user;
    } else if !abs_config.exists() {
        cfg.watchers.user_services.clear();
    }
    if !detected_procs.is_empty() {
        for p in detected_procs {
            if !cfg.watchers.required_processes.contains(&p) {
                cfg.watchers.required_processes.push(p);
            }
        }
    }

    save_config_atomic(&abs_config, &cfg)?;
    println!("[OK] Wrote configuration to {}", abs_config.display());

    // Step 6: Initialize SQLite DB + optional legacy v1 migration
    let shared_cfg = SharedConfig::load(&abs_config)?;
    let storage = Storage::open(&shared_cfg.db_path())?;
    println!("[OK] Initialized SQLite database at {}", shared_cfg.db_path().display());

    if cfg.storage.auto_migrate_v1 {
        let legacy_db = shared_cfg.base_dir().join("logs").join("sysmon.db");
        if legacy_db.exists() {
            match storage.migrate_v1_if_present(&legacy_db) {
                Ok(rows) if rows > 0 => {
                    println!("[OK] Migrated {rows} historical rows from {}", legacy_db.display());
                }
                Ok(_) => {}
                Err(e) => {
                    println!("[WARN] Legacy v1 migration failed: {e}");
                }
            }
        }
    }

    // Step 7: Send test Telegram message
    let host = collector.host_info();
    let test_html = format!(
        "✅ <b>sysmon {} initialized!</b>\n\
         • Host: <code>{}</code> ({}, {} cores)\n\
         • Config: <code>{}</code>\n\
         • Mode: <i>Strictly read-only monitoring</i>",
        env!("CARGO_PKG_VERSION"),
        crate::telegram::format::html_escape(&host.hostname),
        crate::telegram::format::html_escape(&host.kernel),
        host.cpu_cores,
        crate::telegram::format::html_escape(&abs_config.display().to_string()),
    );
    print!("Sending test message to Telegram chat {chat_id}... ");
    io::stdout().flush().ok();
    match tg.send_message(chat_id, &test_html, None).await {
        Ok(msg_id) => println!("OK (message_id={msg_id})."),
        Err(e) => println!("FAILED ({e}). You can verify later with `sysmon doctor`."),
    }

    // Step 8: Optionally install systemd unit
    println!();
    let install_ans = prompt_line(
        "Install and start systemd user service now? [Y/n/system]",
        Some("Y"),
    )?;
    let norm = install_ans.trim().to_ascii_lowercase();
    if norm.is_empty() || norm == "y" || norm == "yes" || norm == "user" {
        cmd_install(&abs_config, false).await?;
    } else if norm == "system" || norm == "s" {
        cmd_install(&abs_config, true).await?;
    } else {
        println!(
            "Skipping systemd installation. Run `sysmon --config {} install` later.",
            abs_config.display()
        );
    }

    println!("\nSetup complete! Run `sysmon doctor` anytime to verify system health.");
    Ok(())
}

fn prompt_line(prompt: &str, default: Option<&str>) -> Result<String> {
    match default {
        Some(d) => print!("{prompt} [{d}]: "),
        None => print!("{prompt}: "),
    }
    io::stdout().flush().ok();
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .context("failed reading interactive input from stdin")?;
    Ok(line.trim().to_string())
}

fn write_env_file_secure(
    env_path: &Path,
    bot_token: &str,
    chat_id: i64,
    authorized_users: &[i64],
) -> Result<()> {
    if let Some(parent) = env_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let auth_csv = authorized_users
        .iter()
        .map(|id| id.to_string())
        .collect::<Vec<_>>()
        .join(",");

    let content = format!(
        "# Generated by sysmon init — keep permissions 0600\n\
         BOT_TOKEN={bot_token}\n\
         CHAT_ID={chat_id}\n\
         AUTHORIZED_USERS={auth_csv}\n"
    );

    let tmp_path = env_path.with_extension("env.tmp");
    let _ = fs::remove_file(&tmp_path);

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .with_context(|| format!("failed creating {}", tmp_path.display()))?;
        f.write_all(content.as_bytes())?;
        f.sync_all().ok();
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
    }

    #[cfg(not(unix))]
    {
        fs::write(&tmp_path, content.as_bytes())?;
    }

    fs::rename(&tmp_path, env_path)
        .with_context(|| format!("failed moving {} into {}", tmp_path.display(), env_path.display()))?;
    Ok(())
}

async fn detect_running_system_services() -> Vec<String> {
    let candidates = [
        "ssh.service",
        "sshd.service",
        "tailscaled.service",
        "docker.service",
        "nginx.service",
        "caddy.service",
        "postgresql.service",
        "redis-server.service",
    ];
    let mut active = Vec::new();
    let mut has_ssh = false;
    for unit in candidates {
        if unit == "sshd.service" && has_ssh {
            continue;
        }
        let st = query_systemd_unit(unit, ServiceScope::System).await;
        if st.load_state == "loaded" && st.is_healthy() {
            if unit == "ssh.service" {
                has_ssh = true;
            }
            active.push(unit.to_string());
        }
    }
    active
}

async fn detect_running_user_services() -> Vec<String> {
    let mut found = Vec::new();
    let mut seen = HashSet::new();

    for preferred in ["t3code.service", "kokoro-tts.service"] {
        let st = query_systemd_unit(preferred, ServiceScope::User).await;
        if st.load_state == "loaded" && st.is_healthy() && seen.insert(preferred.to_string()) {
            found.push(preferred.to_string());
        }
    }

    // Also scan other running user services, filtering out sysmon itself and desktop/session noise.
    if let Ok(output) = run_command_timeout(
        "systemctl",
        &[
            "--user",
            "list-units",
            "--type=service",
            "--state=running",
            "--no-legend",
            "--no-pager",
            "--plain",
        ],
        EXTERNAL_CMD_TIMEOUT,
    )
    .await
    {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                let Some(unit) = line.split_whitespace().next() else {
                    continue;
                };
                if unit == SYSTEMD_UNIT_NAME || !unit.ends_with(".service") {
                    continue;
                }
                if is_user_session_noise_unit(unit) || validate_unit_name(unit).is_err() {
                    continue;
                }
                if seen.insert(unit.to_string()) {
                    found.push(unit.to_string());
                }
            }
        }
    }

    found
}

fn is_user_session_noise_unit(unit: &str) -> bool {
    const NOISE_PREFIXES: &[&str] = &[
        "dbus",
        "pulseaudio",
        "pipewire",
        "wireplumber",
        "gvfs",
        "xdg-",
        "gnome-",
        "at-spi",
        "gpg-agent",
        "ssh-agent",
        "dirmngr",
        "evolution-",
        "dconf",
        "snapd.",
        "systemd-",
        "ubuntu-",
        "app-",
    ];
    NOISE_PREFIXES.iter().any(|p| unit.starts_with(p))
}

// =============================================================================
// Systemd Unit Generation, Install & Uninstall
// =============================================================================

/// Pure systemd unit generator for both user (`system = false`) and hardened system (`system = true`) modes.
pub fn render_systemd_unit(
    exe_path: &Path,
    config_path: &Path,
    working_dir: &Path,
    data_dir: &Path,
    config_dir: &Path,
    user: &str,
    system: bool,
) -> String {
    let exe = systemd_quote_path(exe_path);
    let cfg = systemd_quote_path(config_path);
    let work = working_dir.display();

    let mut out = String::with_capacity(768);
    out.push_str("[Unit]\n");
    out.push_str("Description=sysmon - Ultra-lightweight Read-Only Linux System Monitor\n");
    out.push_str("After=network-online.target\n");
    out.push_str("Wants=network-online.target\n\n");

    out.push_str("[Service]\n");
    out.push_str("Type=notify\n");
    out.push_str("WatchdogSec=60\n");
    if system {
        out.push_str(&format!("User={user}\n"));
    }
    out.push_str(&format!("WorkingDirectory={work}\n"));
    out.push_str(&format!("ExecStart={exe} --config {cfg} daemon\n"));
    out.push_str("Environment=RUST_LOG=info\n");
    out.push_str("Restart=always\n");
    out.push_str("RestartSec=5\n");
    out.push_str("NoNewPrivileges=yes\n");
    out.push_str("LockPersonality=yes\n");
    out.push_str("UMask=0077\n");

    if system {
        out.push_str("ProtectSystem=strict\n");
        out.push_str("ProtectHome=read-only\n");
        out.push_str(&format!(
            "ReadWritePaths={} {}\n",
            data_dir.display(),
            config_dir.display()
        ));
        out.push_str("PrivateTmp=yes\n");
        out.push_str("ProtectKernelTunables=yes\n");
        out.push_str("ProtectKernelModules=yes\n");
        out.push_str("ProtectControlGroups=yes\n");
        out.push_str("RestrictSUIDSGID=yes\n");
        out.push_str("CapabilityBoundingSet=\n");
    }

    out.push_str("\n[Install]\n");
    if system {
        out.push_str("WantedBy=multi-user.target\n");
    } else {
        out.push_str("WantedBy=default.target\n");
    }

    out
}

fn systemd_quote_path(p: &Path) -> String {
    let s = p.to_string_lossy();
    if s.contains(' ') || s.contains('\t') {
        format!("\"{}\"", s.replace('"', "\\\""))
    } else {
        s.into_owned()
    }
}

/// Generates and installs the hardened `sysmon.service` systemd unit, reloads systemd,
/// enables and starts the service.
pub async fn cmd_install(config_path: &Path, system: bool) -> Result<()> {
    let abs_config = resolve_absolute_path(config_path)?;
    let shared = SharedConfig::load(&abs_config)?;
    let base_dir = shared.base_dir();
    let data_dir = shared.data_dir();

    // Ensure data & config directories exist before systemd mounts ReadWritePaths.
    fs::create_dir_all(&base_dir)
        .with_context(|| format!("failed creating config dir {}", base_dir.display()))?;
    fs::create_dir_all(&data_dir)
        .with_context(|| format!("failed creating data dir {}", data_dir.display()))?;

    let exe_path = std::env::current_exe()
        .context("failed locating current sysmon binary")?
        .canonicalize()
        .unwrap_or_else(|_| std::env::current_exe().unwrap_or_else(|_| PathBuf::from("sysmon")));

    let current_user = detect_current_user();
    let unit_body = render_systemd_unit(
        &exe_path,
        &abs_config,
        &base_dir,
        &data_dir,
        &base_dir,
        &current_user,
        system,
    );

    if system {
        println!("Installing hardened system unit to {SYSTEM_UNIT_PATH} (via sudo tee)...");
        let mut child = Command::new("sudo")
            .args(["tee", SYSTEM_UNIT_PATH])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .context("failed spawning `sudo tee`")?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(unit_body.as_bytes()).await?;
            stdin.shutdown().await?;
        }
        let status = child.wait().await?;
        if !status.success() {
            bail!("`sudo tee {SYSTEM_UNIT_PATH}` failed with {status}");
        }

        run_status_checked("sudo", &["systemctl", "daemon-reload"]).await?;
        run_status_checked("sudo", &["systemctl", "enable", "--now", SYSTEMD_UNIT_NAME]).await?;
        println!("[OK] Installed, enabled, and started system unit {SYSTEMD_UNIT_NAME}.");
    } else {
        let home = std::env::var("HOME")
            .context("HOME environment variable is not set; cannot locate ~/.config/systemd/user")?;
        let unit_dir = PathBuf::from(home).join(".config/systemd/user");
        fs::create_dir_all(&unit_dir)
            .with_context(|| format!("failed creating {}", unit_dir.display()))?;
        let unit_path = unit_dir.join(SYSTEMD_UNIT_NAME);
        fs::write(&unit_path, &unit_body)
            .with_context(|| format!("failed writing {}", unit_path.display()))?;
        println!("Installed user unit to {}", unit_path.display());

        run_status_checked("systemctl", &["--user", "daemon-reload"]).await?;
        run_status_checked(
            "systemctl",
            &["--user", "enable", "--now", SYSTEMD_UNIT_NAME],
        )
        .await?;
        println!("[OK] Enabled and started user unit {SYSTEMD_UNIT_NAME}.");

        // Check linger so user knows whether service survives logout.
        match check_user_linger(&current_user).await {
            Some(true) => {}
            Some(false) => {
                println!(
                    "\nHint: systemd linger is currently DISABLED for '{current_user}'.\n\
                     Without linger, user services stop when your SSH session logs out.\n\
                     Enable it once with:\n  sudo loginctl enable-linger {current_user}"
                );
            }
            None => {}
        }
    }

    Ok(())
}

/// Disables, stops, and removes the `sysmon.service` systemd unit.
pub async fn cmd_uninstall(system: bool) -> Result<()> {
    if system {
        let _ = run_command_timeout(
            "sudo",
            &["systemctl", "disable", "--now", SYSTEMD_UNIT_NAME],
            EXTERNAL_CMD_TIMEOUT,
        )
        .await;
        run_status_checked("sudo", &["rm", "-f", SYSTEM_UNIT_PATH]).await?;
        run_status_checked("sudo", &["systemctl", "daemon-reload"]).await?;
        println!("[OK] Uninstalled system unit {SYSTEMD_UNIT_NAME}.");
    } else {
        let _ = run_command_timeout(
            "systemctl",
            &["--user", "disable", "--now", SYSTEMD_UNIT_NAME],
            EXTERNAL_CMD_TIMEOUT,
        )
        .await;
        if let Ok(home) = std::env::var("HOME") {
            let unit_path = PathBuf::from(home)
                .join(".config/systemd/user")
                .join(SYSTEMD_UNIT_NAME);
            if unit_path.exists() {
                fs::remove_file(&unit_path)
                    .with_context(|| format!("failed removing {}", unit_path.display()))?;
            }
        }
        let _ = run_command_timeout(
            "systemctl",
            &["--user", "daemon-reload"],
            EXTERNAL_CMD_TIMEOUT,
        )
        .await;
        println!("[OK] Uninstalled user unit {SYSTEMD_UNIT_NAME}.");
    }
    Ok(())
}

// =============================================================================
// Charts, Overview, Export, Backup, DB, Config, Version
// =============================================================================

/// Renders a single-metric dark-mode PNG chart to `output`, using SQLite history
/// with a live `Collector` fallback so it works cleanly even on a fresh install.
pub async fn cmd_chart(
    config_path: &Path,
    metric: &str,
    hours: f64,
    output: &Path,
) -> Result<()> {
    let mk = MetricKey::from_str_loose(metric).ok_or_else(|| {
        anyhow!(
            "unknown metric '{metric}'. Supported metrics: {}",
            MetricKey::all_codes().join(", ")
        )
    })?;
    if !hours.is_finite() || hours <= 0.0 {
        bail!("--hours must be a positive finite number (got {hours})");
    }

    let config = SharedConfig::load(config_path)?;
    let cfg = config.get();
    let storage = Storage::open(&config.db_path())?;

    let until_ts = Utc::now().timestamp();
    let span_secs = (hours * 3600.0).round().max(60.0) as i64;
    let since_ts = until_ts.saturating_sub(span_secs);

    let mut points = storage.query_series(mk, since_ts, until_ts)?;
    let host = detect_host_info();

    if points.len() < 2 {
        let live_samples = capture_live_fallback_samples(&cfg).await?;
        let live_pts: Vec<SeriesPoint> = live_samples
            .iter()
            .filter_map(|s| {
                mk.extract_from_sample(s).map(|v| SeriesPoint {
                    ts: s.ts,
                    value: v,
                    max_value: None,
                })
            })
            .collect();
        if live_pts.len() >= points.len() {
            points = live_pts;
        }
    }

    let host_label = cfg
        .general
        .host_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&host.hostname);
    let threshold = threshold_for_metric(mk, &cfg.thresholds, host.cpu_cores);
    let window_label = format_window_label(hours);

    let png = render_metric_chart(mk, &points, threshold, &window_label, host_label)?;
    write_output_file(output, &png)?;
    println!(
        "Wrote {} chart ({}, {} points) to {}",
        mk.code(),
        format_bytes(png.len() as u64),
        points.len(),
        output.display()
    );
    Ok(())
}

/// Renders the 4-panel dark-mode system overview PNG to `output`.
pub async fn cmd_overview(config_path: &Path, hours: f64, output: &Path) -> Result<()> {
    if !hours.is_finite() || hours <= 0.0 {
        bail!("--hours must be a positive finite number (got {hours})");
    }

    let config = SharedConfig::load(config_path)?;
    let cfg = config.get();
    let storage = Storage::open(&config.db_path())?;

    let until_ts = Utc::now().timestamp();
    let span_secs = (hours * 3600.0).round().max(60.0) as i64;
    let since_ts = until_ts.saturating_sub(span_secs);

    let mut cpu = storage.query_series(MetricKey::Cpu, since_ts, until_ts)?;
    let mut ram = storage.query_series(MetricKey::Ram, since_ts, until_ts)?;
    let mut disk_read = storage.query_series(MetricKey::DiskRead, since_ts, until_ts)?;
    let mut disk_write = storage.query_series(MetricKey::DiskWrite, since_ts, until_ts)?;
    let mut net_rx = storage.query_series(MetricKey::NetRx, since_ts, until_ts)?;
    let mut net_tx = storage.query_series(MetricKey::NetTx, since_ts, until_ts)?;

    if cpu.len() < 2 || ram.len() < 2 {
        let live_samples = capture_live_fallback_samples(&cfg).await?;
        let extract = |mk: MetricKey| -> Vec<SeriesPoint> {
            live_samples
                .iter()
                .filter_map(|s| {
                    mk.extract_from_sample(s).map(|v| SeriesPoint {
                        ts: s.ts,
                        value: v,
                        max_value: None,
                    })
                })
                .collect()
        };
        if cpu.len() < 2 {
            cpu = extract(MetricKey::Cpu);
        }
        if ram.len() < 2 {
            ram = extract(MetricKey::Ram);
        }
        if disk_read.len() < 2 {
            disk_read = extract(MetricKey::DiskRead);
        }
        if disk_write.len() < 2 {
            disk_write = extract(MetricKey::DiskWrite);
        }
        if net_rx.len() < 2 {
            net_rx = extract(MetricKey::NetRx);
        }
        if net_tx.len() < 2 {
            net_tx = extract(MetricKey::NetTx);
        }
    }

    let host = detect_host_info();
    let host_label = cfg
        .general
        .host_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&host.hostname);
    let window_label = format_window_label(hours);

    let png = render_overview_chart(
        host_label,
        &window_label,
        &cpu,
        &ram,
        &disk_read,
        &disk_write,
        &net_rx,
        &net_tx,
        &cfg.thresholds,
    )?;
    write_output_file(output, &png)?;
    println!(
        "Wrote 4-panel overview chart ({}) to {}",
        format_bytes(png.len() as u64),
        output.display()
    );
    Ok(())
}

/// Captures 2 genuine live samples separated by ~1.05s for fresh-install chart fallback.
async fn capture_live_fallback_samples(cfg: &Config) -> Result<Vec<crate::models::Sample>> {
    let cfg_clone = cfg.clone();
    tokio::task::spawn_blocking(move || {
        let collector = Collector::new(&cfg_clone);
        let s1 = collector
            .latest_sample()
            .unwrap_or_else(|| collector.tick(&cfg_clone));
        std::thread::sleep(Duration::from_millis(1050));
        let s2 = collector.tick(&cfg_clone);
        vec![s1, s2]
    })
    .await
    .context("live fallback sampling task failed")
}

/// Exports metrics for `date_iso` (`YYYY-MM-DD`) as CSV to stdout.
pub fn cmd_export(config_path: &Path, date_iso: &str) -> Result<()> {
    let config = SharedConfig::load(config_path)?;
    let storage = Storage::open(&config.db_path())?;
    match storage.export_csv_for_date(date_iso)? {
        Some(csv) => {
            print!("{csv}");
            Ok(())
        }
        None => bail!("no metrics found for date {date_iso}"),
    }
}

/// Creates a consistent, compacted online SQLite backup at `dest`.
pub fn cmd_backup(config_path: &Path, dest: &Path) -> Result<()> {
    let config = SharedConfig::load(config_path)?;
    let storage = Storage::open(&config.db_path())?;
    let size = storage.online_backup(dest)?;
    println!(
        "Backup created at {} ({})",
        dest.display(),
        format_bytes(size)
    );
    Ok(())
}

/// Prints SQLite database statistics and retention settings.
pub fn cmd_db_stats(config_path: &Path) -> Result<()> {
    let config = SharedConfig::load(config_path)?;
    let cfg = config.get();
    let storage = Storage::open(&config.db_path())?;
    let st = storage.stats()?;

    println!("SQLite Database Stats");
    println!("  Path           : {}", st.path);
    println!("  Size           : {}", format_bytes(st.size_bytes));
    println!("  metrics_1m     : {} rows (retention {}d)", st.raw_rows, cfg.storage.raw_retention_days);
    println!("  metrics_5m     : {} rows (retention {}d)", st.rollup_5m_rows, cfg.storage.rollup_5m_retention_days);
    println!("  metrics_1h     : {} rows (retention {}d)", st.rollup_1h_rows, cfg.storage.rollup_1h_retention_days);
    println!("  alert_events   : {}", st.alert_events);
    println!("  outbox_pending : {}", st.outbox_pending);
    println!("  active_watches : {}", st.active_watches);
    println!("  First sample   : {}", format_opt_ts(st.first_ts));
    println!("  Latest sample  : {}", format_opt_ts(st.last_ts));
    Ok(())
}

/// Triggers immediate 5m/1h rollups and retention pruning.
pub fn cmd_db_prune(config_path: &Path) -> Result<()> {
    let config = SharedConfig::load(config_path)?;
    let cfg = config.get();
    let storage = Storage::open(&config.db_path())?;
    let pruned = storage.run_rollups_and_prune(&cfg.storage)?;
    let st = storage.stats()?;
    println!(
        "Rollups & retention prune complete: removed {pruned} expired row(s). DB size: {} (1m:{}, 5m:{}, 1h:{})",
        format_bytes(st.size_bytes),
        st.raw_rows,
        st.rollup_5m_rows,
        st.rollup_1h_rows
    );
    Ok(())
}

/// Prints the effective configuration as pretty-formatted TOML.
pub fn cmd_config_show(config_path: &Path) -> Result<()> {
    let config = SharedConfig::load(config_path)?;
    let body = toml::to_string_pretty(&config.get()).context("failed serializing config")?;
    print!("{body}");
    Ok(())
}

/// Prints a single config key (or section) value.
pub fn cmd_config_get(config_path: &Path, key: &str) -> Result<()> {
    let config = SharedConfig::load(config_path)?;
    let val = config_get_key(&config.get(), key)?;
    println!("{val}");
    Ok(())
}

/// Updates a single config key in `config.toml` atomically.
pub fn cmd_config_set(config_path: &Path, key: &str, value: &str) -> Result<()> {
    let config = SharedConfig::load(config_path)?;
    let mut cfg = config.get();
    let new_val = config_set_key(&mut cfg, key, value)?;
    save_config_atomic(config.path(), &cfg)?;
    println!("Updated {key} = {new_val} ({})", config.path().display());
    Ok(())
}

/// Prints version, target architecture, and Linux kernel release.
pub fn cmd_version() {
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    println!(
        "sysmon {} ({}, kernel {})",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::ARCH,
        kernel
    );
}

// =============================================================================
// Typed Config Key Get/Set Helpers
// =============================================================================

/// Reads a dotted configuration key (or section name) from `Config`.
pub fn config_get_key(cfg: &Config, key: &str) -> Result<String> {
    let norm = key.trim().to_ascii_lowercase();
    let val = match norm.as_str() {
        // Whole sections
        "general" => toml::to_string_pretty(&cfg.general)?,
        "storage" => toml::to_string_pretty(&cfg.storage)?,
        "alerts" => toml::to_string_pretty(&cfg.alerts)?,
        "thresholds" => toml::to_string_pretty(&cfg.thresholds)?,
        "watchers" => toml::to_string_pretty(&cfg.watchers)?,
        "telegram" => toml::to_string_pretty(&cfg.telegram)?,

        // general
        "general.host_label" => cfg.general.host_label.clone().unwrap_or_default(),
        "general.data_dir" => cfg.general.data_dir.clone(),
        "general.sample_interval_secs" => cfg.general.sample_interval_secs.to_string(),
        "general.ring_buffer_minutes" => cfg.general.ring_buffer_minutes.to_string(),
        "general.power_model.enabled" => cfg.general.power_model.enabled.to_string(),
        "general.power_model.idle_watts" => cfg.general.power_model.idle_watts.to_string(),
        "general.power_model.load_watts" => cfg.general.power_model.load_watts.to_string(),

        // storage
        "storage.raw_retention_days" => cfg.storage.raw_retention_days.to_string(),
        "storage.rollup_5m_retention_days" => cfg.storage.rollup_5m_retention_days.to_string(),
        "storage.rollup_1h_retention_days" => cfg.storage.rollup_1h_retention_days.to_string(),
        "storage.auto_migrate_v1" => cfg.storage.auto_migrate_v1.to_string(),

        // alerts
        "alerts.enabled" => cfg.alerts.enabled.to_string(),
        "alerts.cooldown_minutes" => cfg.alerts.cooldown_minutes.to_string(),
        "alerts.send_recovery" => cfg.alerts.send_recovery.to_string(),
        "alerts.sustain_secs" => cfg.alerts.sustain_secs.to_string(),
        "alerts.hysteresis_margin" => cfg.alerts.hysteresis_margin.to_string(),
        "alerts.ram_rapid_climb_pct" => cfg.alerts.ram_rapid_climb_pct.to_string(),
        "alerts.ram_rapid_climb_window_mins" => cfg.alerts.ram_rapid_climb_window_mins.to_string(),
        "alerts.disk_full_warn_days" => cfg.alerts.disk_full_warn_days.to_string(),

        // thresholds
        "thresholds.cpu_load" => cfg.thresholds.cpu_load.to_string(),
        "thresholds.ram_usage" => cfg.thresholds.ram_usage.to_string(),
        "thresholds.disk_usage" => cfg.thresholds.disk_usage.to_string(),
        "thresholds.psi_cpu_some" => cfg.thresholds.psi_cpu_some.to_string(),
        "thresholds.psi_mem_some" => cfg.thresholds.psi_mem_some.to_string(),
        "thresholds.psi_io_some" => cfg.thresholds.psi_io_some.to_string(),
        "thresholds.temperature" => cfg.thresholds.temperature.to_string(),
        "thresholds.load_per_core" => cfg.thresholds.load_per_core.to_string(),

        // watchers
        "watchers.oom_and_reboot" => cfg.watchers.oom_and_reboot.to_string(),
        "watchers.ssh_login_alerts" => cfg.watchers.ssh_login_alerts.to_string(),
        "watchers.poll_interval_secs" => cfg.watchers.poll_interval_secs.to_string(),
        "watchers.system_services" => cfg.watchers.system_services.join(","),
        "watchers.user_services" => cfg.watchers.user_services.join(","),
        "watchers.required_processes" => cfg.watchers.required_processes.join(","),

        // telegram
        "telegram.poll_timeout_secs" => cfg.telegram.poll_timeout_secs.to_string(),
        "telegram.top_processes" => cfg.telegram.top_processes.to_string(),
        "telegram.dashboard_refresh_secs" => cfg.telegram.dashboard_refresh_secs.to_string(),
        "telegram.dashboard_duration_secs" => cfg.telegram.dashboard_duration_secs.to_string(),
        "telegram.daily_digest_time" => cfg.telegram.daily_digest_time.clone(),

        other => {
            if let Some(v) = cfg.thresholds.get_by_name(other) {
                v.to_string()
            } else {
                bail!("unknown config key '{key}'")
            }
        }
    };
    Ok(val)
}

/// Updates a dotted configuration key on `Config` with strict validation.
/// Returns the normalized string representation of the new value.
pub fn config_set_key(cfg: &mut Config, key: &str, value: &str) -> Result<String> {
    let norm = key.trim().to_ascii_lowercase();
    let v = value.trim();

    match norm.as_str() {
        // general
        "general.host_label" => {
            if v.is_empty() || v.eq_ignore_ascii_case("none") || v.eq_ignore_ascii_case("null") {
                cfg.general.host_label = None;
                Ok("<unset>".to_string())
            } else {
                cfg.general.host_label = Some(v.to_string());
                Ok(v.to_string())
            }
        }
        "general.data_dir" => {
            if v.is_empty() {
                bail!("general.data_dir cannot be empty");
            }
            cfg.general.data_dir = v.to_string();
            Ok(cfg.general.data_dir.clone())
        }
        "general.sample_interval_secs" => {
            let n = parse_u64_range(key, v, 1, 300)?;
            cfg.general.sample_interval_secs = n;
            Ok(n.to_string())
        }
        "general.ring_buffer_minutes" => {
            let n = parse_usize_range(key, v, 1, 1440)?;
            cfg.general.ring_buffer_minutes = n;
            Ok(n.to_string())
        }
        "general.power_model.enabled" => {
            let b = parse_bool_loose(key, v)?;
            cfg.general.power_model.enabled = b;
            Ok(b.to_string())
        }
        "general.power_model.idle_watts" => {
            let f = parse_nonneg_f64(key, v)?;
            cfg.general.power_model.idle_watts = f;
            Ok(f.to_string())
        }
        "general.power_model.load_watts" => {
            let f = parse_nonneg_f64(key, v)?;
            cfg.general.power_model.load_watts = f;
            Ok(f.to_string())
        }

        // storage
        "storage.raw_retention_days" => {
            let n = parse_u32(key, v)?;
            cfg.storage.raw_retention_days = n;
            Ok(n.to_string())
        }
        "storage.rollup_5m_retention_days" => {
            let n = parse_u32(key, v)?;
            cfg.storage.rollup_5m_retention_days = n;
            Ok(n.to_string())
        }
        "storage.rollup_1h_retention_days" => {
            let n = parse_u32(key, v)?;
            cfg.storage.rollup_1h_retention_days = n;
            Ok(n.to_string())
        }
        "storage.auto_migrate_v1" => {
            let b = parse_bool_loose(key, v)?;
            cfg.storage.auto_migrate_v1 = b;
            Ok(b.to_string())
        }

        // alerts
        "alerts.enabled" => {
            let b = parse_bool_loose(key, v)?;
            cfg.alerts.enabled = b;
            Ok(b.to_string())
        }
        "alerts.cooldown_minutes" => {
            let n = parse_u64_range(key, v, 0, 10_080)?;
            cfg.alerts.cooldown_minutes = n;
            Ok(n.to_string())
        }
        "alerts.send_recovery" => {
            let b = parse_bool_loose(key, v)?;
            cfg.alerts.send_recovery = b;
            Ok(b.to_string())
        }
        "alerts.sustain_secs" => {
            let n = parse_u64_range(key, v, 0, 86_400)?;
            cfg.alerts.sustain_secs = n;
            Ok(n.to_string())
        }
        "alerts.hysteresis_margin" => {
            let f = parse_nonneg_f64(key, v)?;
            cfg.alerts.hysteresis_margin = f;
            Ok(f.to_string())
        }
        "alerts.ram_rapid_climb_pct" => {
            let f = parse_nonneg_f64(key, v)?;
            cfg.alerts.ram_rapid_climb_pct = f;
            Ok(f.to_string())
        }
        "alerts.ram_rapid_climb_window_mins" => {
            let n = parse_u64_range(key, v, 0, 1440)?;
            cfg.alerts.ram_rapid_climb_window_mins = n;
            Ok(n.to_string())
        }
        "alerts.disk_full_warn_days" => {
            let f = parse_nonneg_f64(key, v)?;
            cfg.alerts.disk_full_warn_days = f;
            Ok(f.to_string())
        }

        // thresholds
        "thresholds.cpu_load" => {
            let f = parse_nonneg_f64(key, v)?;
            cfg.thresholds.cpu_load = f;
            Ok(f.to_string())
        }
        "thresholds.ram_usage" => {
            let f = parse_nonneg_f64(key, v)?;
            cfg.thresholds.ram_usage = f;
            Ok(f.to_string())
        }
        "thresholds.disk_usage" => {
            let f = parse_nonneg_f64(key, v)?;
            cfg.thresholds.disk_usage = f;
            Ok(f.to_string())
        }
        "thresholds.psi_cpu_some" => {
            let f = parse_nonneg_f64(key, v)?;
            cfg.thresholds.psi_cpu_some = f;
            Ok(f.to_string())
        }
        "thresholds.psi_mem_some" => {
            let f = parse_nonneg_f64(key, v)?;
            cfg.thresholds.psi_mem_some = f;
            Ok(f.to_string())
        }
        "thresholds.psi_io_some" => {
            let f = parse_nonneg_f64(key, v)?;
            cfg.thresholds.psi_io_some = f;
            Ok(f.to_string())
        }
        "thresholds.temperature" => {
            let f = parse_nonneg_f64(key, v)?;
            cfg.thresholds.temperature = f;
            Ok(f.to_string())
        }
        "thresholds.load_per_core" => {
            let f = parse_nonneg_f64(key, v)?;
            cfg.thresholds.load_per_core = f;
            Ok(f.to_string())
        }

        // watchers
        "watchers.oom_and_reboot" => {
            let b = parse_bool_loose(key, v)?;
            cfg.watchers.oom_and_reboot = b;
            Ok(b.to_string())
        }
        "watchers.ssh_login_alerts" => {
            let b = parse_bool_loose(key, v)?;
            cfg.watchers.ssh_login_alerts = b;
            Ok(b.to_string())
        }
        "watchers.poll_interval_secs" => {
            let n = parse_u64_range(key, v, 5, 3600)?;
            cfg.watchers.poll_interval_secs = n;
            Ok(n.to_string())
        }
        "watchers.system_services" => {
            let list = parse_csv_list(v);
            for u in &list {
                validate_unit_name(u)?;
            }
            cfg.watchers.system_services = list;
            Ok(cfg.watchers.system_services.join(","))
        }
        "watchers.user_services" => {
            let list = parse_csv_list(v);
            for u in &list {
                validate_unit_name(u)?;
            }
            cfg.watchers.user_services = list;
            Ok(cfg.watchers.user_services.join(","))
        }
        "watchers.required_processes" => {
            cfg.watchers.required_processes = parse_csv_list(v);
            Ok(cfg.watchers.required_processes.join(","))
        }

        // telegram
        "telegram.poll_timeout_secs" => {
            let n = parse_u64_range(key, v, 1, 120)?;
            cfg.telegram.poll_timeout_secs = n;
            Ok(n.to_string())
        }
        "telegram.top_processes" => {
            let n = parse_usize_range(key, v, 1, 50)?;
            cfg.telegram.top_processes = n;
            Ok(n.to_string())
        }
        "telegram.dashboard_refresh_secs" => {
            let n = parse_u64_range(key, v, 3, 300)?;
            cfg.telegram.dashboard_refresh_secs = n;
            Ok(n.to_string())
        }
        "telegram.dashboard_duration_secs" => {
            let n = parse_u64_range(key, v, 15, 86_400)?;
            cfg.telegram.dashboard_duration_secs = n;
            Ok(n.to_string())
        }
        "telegram.daily_digest_time" => {
            if !v.is_empty() && !is_valid_hhmm(v) {
                bail!("telegram.daily_digest_time must be HH:MM (24h) or empty to disable");
            }
            cfg.telegram.daily_digest_time = v.to_string();
            Ok(cfg.telegram.daily_digest_time.clone())
        }

        other => {
            if cfg.thresholds.get_by_name(other).is_some() {
                let f = parse_nonneg_f64(key, v)?;
                if cfg.thresholds.set_by_name(other, f).is_some() {
                    return Ok(f.to_string());
                }
            }
            bail!("unknown config key '{key}'")
        }
    }
}

fn parse_bool_loose(key: &str, v: &str) -> Result<bool> {
    match v.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => bail!("invalid boolean value '{v}' for {key} (expected true/false)"),
    }
}

fn parse_nonneg_f64(key: &str, v: &str) -> Result<f64> {
    let f: f64 = v
        .parse()
        .with_context(|| format!("invalid number '{v}' for {key}"))?;
    if !f.is_finite() || f < 0.0 {
        bail!("{key} must be a non-negative finite number");
    }
    Ok(f)
}

fn parse_u32(key: &str, v: &str) -> Result<u32> {
    v.parse::<u32>()
        .with_context(|| format!("invalid unsigned integer '{v}' for {key}"))
}

fn parse_u64_range(key: &str, v: &str, min: u64, max: u64) -> Result<u64> {
    let n: u64 = v
        .parse()
        .with_context(|| format!("invalid integer '{v}' for {key}"))?;
    if n < min || n > max {
        bail!("{key} must be between {min} and {max} (got {n})");
    }
    Ok(n)
}

fn parse_usize_range(key: &str, v: &str, min: usize, max: usize) -> Result<usize> {
    let n: usize = v
        .parse()
        .with_context(|| format!("invalid integer '{v}' for {key}"))?;
    if n < min || n > max {
        bail!("{key} must be between {min} and {max} (got {n})");
    }
    Ok(n)
}

fn parse_csv_list(v: &str) -> Vec<String> {
    v.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

fn is_valid_hhmm(s: &str) -> bool {
    let Some((h_str, m_str)) = s.split_once(':') else {
        return false;
    };
    if h_str.len() != 2 || m_str.len() != 2 {
        return false;
    }
    matches!(
        (h_str.parse::<u32>(), m_str.parse::<u32>()),
        (Ok(h), Ok(m)) if h < 24 && m < 60
    )
}

// =============================================================================
// Misc Internal Helpers
// =============================================================================

fn resolve_absolute_path(p: &Path) -> Result<PathBuf> {
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .context("failed reading current working directory")?
            .join(p))
    }
}

fn detect_current_user() -> String {
    if let Ok(u) = std::env::var("USER") {
        if !u.trim().is_empty() {
            return u;
        }
    }
    if let Ok(u) = std::env::var("LOGNAME") {
        if !u.trim().is_empty() {
            return u;
        }
    }
    "ubuntu".to_string()
}

async fn check_user_linger(user: &str) -> Option<bool> {
    let output = run_command_timeout(
        "loginctl",
        &["show-user", user, "-p", "Linger", "--value"],
        Duration::from_secs(5),
    )
    .await
    .ok()?;
    if !output.status.success() {
        return None;
    }
    let val = String::from_utf8_lossy(&output.stdout).trim().to_ascii_lowercase();
    match val.as_str() {
        "yes" | "true" | "1" => Some(true),
        "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

async fn run_command_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<std::process::Output> {
    let child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("failed spawning `{program}`"))?;

    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(res) => res.with_context(|| format!("failed waiting for `{program}`")),
        Err(_) => bail!("`{program}` timed out after {}s", timeout.as_secs()),
    }
}

async fn run_status_checked(program: &str, args: &[&str]) -> Result<()> {
    let out = run_command_timeout(program, args, EXTERNAL_CMD_TIMEOUT).await?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "`{program} {}` failed ({}): {}",
            args.join(" "),
            out.status,
            stderr.trim()
        );
    }
    Ok(())
}

fn threshold_for_metric(
    mk: MetricKey,
    t: &ThresholdsConfig,
    cpu_cores: usize,
) -> Option<f64> {
    match mk {
        MetricKey::Cpu => Some(t.cpu_load),
        MetricKey::Ram => Some(t.ram_usage),
        MetricKey::Disk => Some(t.disk_usage),
        MetricKey::PsiCpu => Some(t.psi_cpu_some),
        MetricKey::PsiMem => Some(t.psi_mem_some),
        MetricKey::PsiIo => Some(t.psi_io_some),
        MetricKey::Temp => Some(t.temperature),
        MetricKey::Load => Some(t.load_per_core * cpu_cores.max(1) as f64),
        _ => None,
    }
}

fn format_window_label(hours: f64) -> String {
    if hours >= 48.0 && (hours % 24.0).abs() < 1e-6 {
        format!("Last {}d", (hours / 24.0).round() as u64)
    } else if hours >= 1.0 && (hours - hours.round()).abs() < 1e-6 {
        format!("Last {}h", hours.round() as u64)
    } else if hours >= 1.0 {
        format!("Last {:.1}h", hours)
    } else {
        format!("Last {}m", (hours * 60.0).round().max(1.0) as u64)
    }
}

fn write_output_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed creating directory {}", parent.display()))?;
        }
    }
    fs::write(path, bytes).with_context(|| format!("failed writing {}", path.display()))
}

fn format_opt_ts(ts: Option<i64>) -> String {
    match ts {
        Some(t) => DateTime::<Utc>::from_timestamp(t, 0)
            .map(|dt| {
                dt.with_timezone(&Local)
                    .format("%Y-%m-%d %H:%M:%S %Z")
                    .to_string()
            })
            .unwrap_or_else(|| t.to_string()),
        None => "-".to_string(),
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else if max_chars <= 1 {
        s.chars().take(max_chars).collect()
    } else {
        let mut out: String = s.chars().take(max_chars - 1).collect();
        out.push('…');
        out
    }
}

// =============================================================================
// Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_systemd_unit_user_mode() {
        let unit = render_systemd_unit(
            Path::new("/usr/local/bin/sysmon"),
            Path::new("/home/ubuntu/sysmon/config.toml"),
            Path::new("/home/ubuntu/sysmon"),
            Path::new("/home/ubuntu/sysmon/data"),
            Path::new("/home/ubuntu/sysmon"),
            "ubuntu",
            false,
        );

        assert!(unit.contains("Type=notify"));
        assert!(unit.contains("WatchdogSec=60"));
        assert!(unit.contains("Restart=always"));
        assert!(unit.contains("RestartSec=5"));
        assert!(unit.contains("NoNewPrivileges=yes"));
        assert!(unit.contains("LockPersonality=yes"));
        assert!(unit.contains("UMask=0077"));
        assert!(unit.contains(
            "ExecStart=/usr/local/bin/sysmon --config /home/ubuntu/sysmon/config.toml daemon"
        ));
        assert!(unit.contains("WantedBy=default.target"));

        // System-only directives must NOT be present in user unit.
        assert!(!unit.contains("User="));
        assert!(!unit.contains("ProtectSystem=strict"));
        assert!(!unit.contains("ProtectHome=read-only"));
        assert!(!unit.contains("ReadWritePaths="));
        assert!(!unit.contains("CapabilityBoundingSet="));
    }

    #[test]
    fn test_render_systemd_unit_system_hardened_mode() {
        let unit = render_systemd_unit(
            Path::new("/usr/local/bin/sysmon"),
            Path::new("/etc/sysmon/config.toml"),
            Path::new("/etc/sysmon"),
            Path::new("/var/lib/sysmon"),
            Path::new("/etc/sysmon"),
            "sysmon",
            true,
        );

        assert!(unit.contains("Type=notify"));
        assert!(unit.contains("WatchdogSec=60"));
        assert!(unit.contains("Restart=always"));
        assert!(unit.contains("RestartSec=5"));
        assert!(unit.contains("NoNewPrivileges=yes"));
        assert!(unit.contains("LockPersonality=yes"));
        assert!(unit.contains("UMask=0077"));

        assert!(unit.contains("User=sysmon"));
        assert!(unit.contains("ProtectSystem=strict"));
        assert!(unit.contains("ProtectHome=read-only"));
        assert!(unit.contains("ReadWritePaths=/var/lib/sysmon /etc/sysmon"));
        assert!(unit.contains("PrivateTmp=yes"));
        assert!(unit.contains("ProtectKernelTunables=yes"));
        assert!(unit.contains("ProtectKernelModules=yes"));
        assert!(unit.contains("ProtectControlGroups=yes"));
        assert!(unit.contains("RestrictSUIDSGID=yes"));
        assert!(unit.contains("CapabilityBoundingSet="));
        assert!(unit.contains("WantedBy=multi-user.target"));
    }

    #[test]
    fn test_sd_notify_noop_when_unset_or_empty() {
        // Empty socket spec is always a clean no-op without touching process env.
        assert_eq!(sd_notify_to_socket(OsStr::new(""), "READY=1").unwrap(), false);

        // If NOTIFY_SOCKET is not set in the test environment, sd_notify returns Ok(false).
        if std::env::var_os("NOTIFY_SOCKET").is_none() {
            assert_eq!(sd_notify("READY=1").unwrap(), false);
            assert_eq!(sd_notify("WATCHDOG=1").unwrap(), false);
            assert_eq!(sd_notify("STOPPING=1").unwrap(), false);
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_sd_notify_delivers_datagram_to_unix_socket() {
        use std::os::unix::net::UnixDatagram;

        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("notify.sock");
        let receiver = UnixDatagram::bind(&sock_path).expect("bind unix datagram");
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set timeout");

        let sent = sd_notify_to_socket(sock_path.as_os_str(), "READY=1").expect("sd_notify");
        assert!(sent);

        let mut buf = [0u8; 64];
        let n = receiver.recv(&mut buf).expect("recv datagram");
        assert_eq!(&buf[..n], b"READY=1");
    }

    #[test]
    fn test_config_get_and_set_helpers() {
        let mut cfg = Config::default();

        // Read defaults
        assert_eq!(config_get_key(&cfg, "thresholds.cpu_load").unwrap(), "90");
        assert_eq!(config_get_key(&cfg, "alerts.enabled").unwrap(), "true");
        assert_eq!(config_get_key(&cfg, "general.host_label").unwrap(), "");
        assert_eq!(
            config_get_key(&cfg, "telegram.daily_digest_time").unwrap(),
            "08:30"
        );

        // Set numeric, bool, optional string, list, and time keys
        assert_eq!(
            config_set_key(&mut cfg, "thresholds.cpu_load", "82.5").unwrap(),
            "82.5"
        );
        assert_eq!(cfg.thresholds.cpu_load, 82.5);
        assert_eq!(config_get_key(&cfg, "thresholds.cpu_load").unwrap(), "82.5");

        assert_eq!(
            config_set_key(&mut cfg, "alerts.enabled", "false").unwrap(),
            "false"
        );
        assert!(!cfg.alerts.enabled);

        assert_eq!(
            config_set_key(&mut cfg, "general.host_label", "edge-node-01").unwrap(),
            "edge-node-01"
        );
        assert_eq!(cfg.general.host_label.as_deref(), Some("edge-node-01"));
        assert_eq!(
            config_set_key(&mut cfg, "general.host_label", "none").unwrap(),
            "<unset>"
        );
        assert_eq!(cfg.general.host_label, None);

        assert_eq!(
            config_set_key(
                &mut cfg,
                "watchers.system_services",
                "ssh.service, tailscaled.service"
            )
            .unwrap(),
            "ssh.service,tailscaled.service"
        );
        assert_eq!(
            cfg.watchers.system_services,
            vec!["ssh.service".to_string(), "tailscaled.service".to_string()]
        );

        assert_eq!(
            config_set_key(&mut cfg, "telegram.daily_digest_time", "09:15").unwrap(),
            "09:15"
        );
        assert_eq!(cfg.telegram.daily_digest_time, "09:15");

        // Short threshold alias works too
        assert_eq!(config_set_key(&mut cfg, "ram", "78").unwrap(), "78");
        assert_eq!(cfg.thresholds.ram_usage, 78.0);

        // Validation errors
        assert!(config_set_key(&mut cfg, "thresholds.cpu_load", "-5").is_err());
        assert!(config_set_key(&mut cfg, "thresholds.cpu_load", "NaN").is_err());
        assert!(config_set_key(&mut cfg, "alerts.enabled", "maybe").is_err());
        assert!(config_set_key(&mut cfg, "general.sample_interval_secs", "0").is_err());
        assert!(config_set_key(&mut cfg, "telegram.daily_digest_time", "25:99").is_err());
        assert!(config_set_key(&mut cfg, "watchers.system_services", "bad;unit").is_err());
        assert!(config_get_key(&cfg, "nonexistent.key").is_err());
        assert!(config_set_key(&mut cfg, "nonexistent.key", "1").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn test_write_env_file_secure_sets_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let env_path = dir.path().join(".env");
        write_env_file_secure(&env_path, "123:abc", 987654, &[111, 222]).expect("write .env");

        let meta = fs::metadata(&env_path).expect("stat .env");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        let loaded = Secrets::load_from_env_and_file(&env_path).expect("load .env");
        assert_eq!(loaded.bot_token, "123:abc");
        assert_eq!(loaded.chat_id, 987654);
        assert!(loaded.authorized_users.contains(&111));
        assert!(loaded.authorized_users.contains(&222));
    }

    #[test]
    fn test_format_window_label() {
        assert_eq!(format_window_label(0.5), "Last 30m");
        assert_eq!(format_window_label(1.0), "Last 1h");
        assert_eq!(format_window_label(24.0), "Last 24h");
        assert_eq!(format_window_label(72.0), "Last 3d");
        assert_eq!(format_window_label(1.5), "Last 1.5h");
    }
}
