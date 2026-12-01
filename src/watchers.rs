use std::collections::{HashMap, HashSet};
use std::process::Stdio;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde_json::json;
use tokio::net::TcpStream;
use tokio::process::Command;

use crate::alerts::{escape_html, format_bytes, format_duration, host_display};
use crate::config::{Config, ProbeConfig};
use crate::models::{AlertStateRecord, HostInfo, ProbeResult, Sample, ServiceScope, ServiceStatus};
use crate::storage::Storage;

const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(5);
const JOURNALCTL_TIMEOUT: Duration = Duration::from_secs(10);
const APT_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_UNIT_NAME_LEN: usize = 256;
const MAX_APT_SAMPLES: usize = 25;

/// Internal persistence abstraction so `WatcherCoordinator` works directly with `Storage`
/// while remaining unit-testable with an in-memory mock store.
pub(crate) trait WatcherStore {
    fn get_kv(&self, key: &str) -> Result<Option<String>>;
    fn set_kv(&self, key: &str, value: &str) -> Result<()>;
    fn get_alert_state(&self, key: &str) -> Result<Option<AlertStateRecord>>;
    fn insert_alert_event(
        &self,
        ts: i64,
        metric: &str,
        event: &str,
        value: Option<f64>,
        threshold: Option<f64>,
        detail: Option<&str>,
    ) -> Result<()>;
    fn enqueue_outbox(
        &self,
        chat_id: i64,
        text_html: &str,
        reply_markup_json: Option<&str>,
    ) -> Result<i64>;
}

impl WatcherStore for Storage {
    fn get_kv(&self, key: &str) -> Result<Option<String>> {
        Storage::get_kv(self, key)
    }

    fn set_kv(&self, key: &str, value: &str) -> Result<()> {
        Storage::set_kv(self, key, value)
    }

    fn get_alert_state(&self, key: &str) -> Result<Option<AlertStateRecord>> {
        Storage::get_alert_state(self, key)
    }

    fn insert_alert_event(
        &self,
        ts: i64,
        metric: &str,
        event: &str,
        value: Option<f64>,
        threshold: Option<f64>,
        detail: Option<&str>,
    ) -> Result<()> {
        Storage::insert_alert_event(self, ts, metric, event, value, threshold, detail)
    }

    fn enqueue_outbox(
        &self,
        chat_id: i64,
        text_html: &str,
        reply_markup_json: Option<&str>,
    ) -> Result<i64> {
        Storage::enqueue_outbox(self, chat_id, text_html, reply_markup_json)
    }
}

/// Strictly validates a systemd unit name against `^[A-Za-z0-9@:._-]+$`.
pub fn validate_unit_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_UNIT_NAME_LEN {
        bail!("invalid systemd unit name length");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b':' | b'.' | b'_' | b'-'))
    {
        bail!("invalid characters in systemd unit name: {name}");
    }
    Ok(())
}

async fn run_readonly_cmd(
    program: &str,
    args: &[String],
    envs: &[(&str, &str)],
    timeout: Duration,
) -> Result<std::process::Output> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_remove("NOTIFY_SOCKET")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for (k, v) in envs {
        cmd.env(k, v);
    }

    let child = cmd
        .spawn()
        .with_context(|| format!("failed spawning read-only command `{program}`"))?;

    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(res) => res.with_context(|| format!("failed waiting on `{program}`")),
        Err(_) => bail!("command `{program}` timed out after {}s", timeout.as_secs()),
    }
}

/// Read-only query of a single systemd unit via `systemctl [--user] show`.
pub async fn query_systemd_unit(name: &str, scope: ServiceScope) -> ServiceStatus {
    if validate_unit_name(name).is_err() {
        return ServiceStatus {
            name: name.to_string(),
            scope,
            load_state: "invalid".to_string(),
            active_state: "unknown".to_string(),
            sub_state: "invalid-unit-name".to_string(),
            memory_bytes: None,
            main_pid: None,
            restarts: None,
        };
    }

    let mut args = Vec::with_capacity(6);
    if scope == ServiceScope::User {
        args.push("--user".to_string());
    }
    args.push("show".to_string());
    args.push("--property=LoadState,ActiveState,SubState,MemoryCurrent,MainPID,NRestarts".to_string());
    args.push("--".to_string());
    args.push(name.to_string());

    match run_readonly_cmd("systemctl", &args, &[], SYSTEMCTL_TIMEOUT).await {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if !stdout.trim().is_empty() {
                parse_systemctl_show(name, scope, &stdout)
            } else {
                let stderr = String::from_utf8_lossy(&output.stderr);
                let reason = stderr.lines().next().unwrap_or("empty-output").trim();
                ServiceStatus {
                    name: name.to_string(),
                    scope,
                    load_state: "unavailable".to_string(),
                    active_state: "unknown".to_string(),
                    sub_state: truncate_chars(reason, 64),
                    memory_bytes: None,
                    main_pid: None,
                    restarts: None,
                }
            }
        }
        Err(e) => ServiceStatus {
            name: name.to_string(),
            scope,
            load_state: "error".to_string(),
            active_state: "unknown".to_string(),
            sub_state: truncate_chars(&e.to_string(), 64),
            memory_bytes: None,
            main_pid: None,
            restarts: None,
        },
    }
}

/// Pure parser for `systemctl show` key=value output.
pub fn parse_systemctl_show(name: &str, scope: ServiceScope, stdout: &str) -> ServiceStatus {
    let mut load_state = "unknown".to_string();
    let mut active_state = "unknown".to_string();
    let mut sub_state = "unknown".to_string();
    let mut memory_bytes: Option<u64> = None;
    let mut main_pid: Option<u32> = None;
    let mut restarts: Option<u32> = None;

    for line in stdout.lines() {
        let Some((key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let val = raw_val.trim();
        match key.trim() {
            "LoadState" if !val.is_empty() => load_state = val.to_string(),
            "ActiveState" if !val.is_empty() => active_state = val.to_string(),
            "SubState" if !val.is_empty() => sub_state = val.to_string(),
            "MemoryCurrent" => {
                memory_bytes = parse_systemd_memory(val);
            }
            "MainPID" => {
                main_pid = val.parse::<u32>().ok().filter(|&pid| pid > 0);
            }
            "NRestarts" => {
                restarts = val.parse::<u32>().ok();
            }
            _ => {}
        }
    }

    ServiceStatus {
        name: name.to_string(),
        scope,
        load_state,
        active_state,
        sub_state,
        memory_bytes,
        main_pid,
        restarts,
    }
}

fn parse_systemd_memory(val: &str) -> Option<u64> {
    if val.is_empty() || val == "[not set]" || val.eq_ignore_ascii_case("infinity") {
        return None;
    }
    let parsed = val.parse::<u64>().ok()?;
    if parsed == u64::MAX {
        None
    } else {
        Some(parsed)
    }
}

/// Read-only list of failed systemd units for the requested scope.
pub async fn list_failed_units(scope: ServiceScope) -> Vec<String> {
    let mut args = Vec::with_capacity(6);
    if scope == ServiceScope::User {
        args.push("--user".to_string());
    }
    args.push("--no-legend".to_string());
    args.push("--no-pager".to_string());
    args.push("--plain".to_string());
    args.push("--state=failed".to_string());
    args.push("list-units".to_string());

    match run_readonly_cmd("systemctl", &args, &[], SYSTEMCTL_TIMEOUT).await {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            parse_failed_units(&stdout)
        }
        Err(_) => Vec::new(),
    }
}

pub fn parse_failed_units(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim().trim_start_matches('●').trim_start_matches('*').trim();
            let unit = trimmed.split_whitespace().next()?;
            if validate_unit_name(unit).is_ok() {
                Some(unit.to_string())
            } else {
                None
            }
        })
        .collect()
}

/// Read-only tail of a unit's journal logs via `journalctl`.
pub async fn read_journal(unit: &str, scope: ServiceScope, lines: usize) -> Result<String> {
    validate_unit_name(unit)?;
    let clamped = lines.clamp(1, 200);

    let mut args = Vec::with_capacity(7);
    if scope == ServiceScope::User {
        args.push("--user".to_string());
    }
    args.push(format!("--unit={unit}"));
    args.push("-n".to_string());
    args.push(clamped.to_string());
    args.push("--no-pager".to_string());
    args.push("--output=short-iso".to_string());

    let output = run_readonly_cmd("journalctl", &args, &[], JOURNALCTL_TIMEOUT).await?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    if !output.status.success() && stdout.trim().is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("journalctl failed: {}", stderr.trim());
    }
    Ok(stdout)
}

/// Strictly read-only check of pending upgradable APT packages (`apt list --upgradable`).
/// Never runs `apt update` or `apt upgrade`.
pub async fn check_apt_updates() -> Result<(usize, Vec<String>)> {
    let args = vec!["list".to_string(), "--upgradable".to_string()];
    let output = run_readonly_cmd("apt", &args, &[("LC_ALL", "C")], APT_TIMEOUT).await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("apt list --upgradable failed: {}", stderr.trim());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_apt_upgradable(&stdout))
}

pub fn parse_apt_upgradable(stdout: &str) -> (usize, Vec<String>) {
    let mut total = 0usize;
    let mut samples = Vec::new();
    for raw in stdout.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("Listing") || line.starts_with("WARNING:") {
            continue;
        }
        if let Some((pkg, _rest)) = line.split_once('/') {
            let pkg = pkg.trim();
            if !pkg.is_empty() {
                total += 1;
                if samples.len() < MAX_APT_SAMPLES {
                    samples.push(pkg.to_string());
                }
            }
        }
    }
    (total, samples)
}

/// Executes a read-only TCP or HTTP connectivity probe.
pub async fn run_probe(client: &reqwest::Client, cfg: &ProbeConfig) -> ProbeResult {
    let checked_ts = Utc::now().timestamp();
    let timeout = Duration::from_millis(cfg.timeout_ms.clamp(100, 60_000));
    let start = Instant::now();
    let kind = cfg.kind.trim().to_ascii_lowercase();

    let (ok, detail) = match kind.as_str() {
        "tcp" => match tokio::time::timeout(timeout, TcpStream::connect(&cfg.target)).await {
            Ok(Ok(_stream)) => (true, "connected".to_string()),
            Ok(Err(e)) => (false, format!("tcp error: {e}")),
            Err(_) => (false, format!("timeout after {}ms", timeout.as_millis())),
        },
        "http" | "https" => match client.get(&cfg.target).timeout(timeout).send().await {
            Ok(resp) => {
                let code = resp.status().as_u16();
                let matched = if cfg.expected_status == 0 {
                    (200..300).contains(&code)
                } else {
                    code == cfg.expected_status
                };
                if matched {
                    (true, format!("HTTP {code}"))
                } else if cfg.expected_status == 0 {
                    (false, format!("HTTP {code} (expected 2xx)"))
                } else {
                    (
                        false,
                        format!("HTTP {code} (expected {})", cfg.expected_status),
                    )
                }
            }
            Err(e) => {
                if e.is_timeout() {
                    (false, format!("timeout after {}ms", timeout.as_millis()))
                } else {
                    (false, format!("http error: {e}"))
                }
            }
        },
        _ => (false, format!("unsupported probe kind: {}", cfg.kind)),
    };

    let latency_ms = start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;

    ProbeResult {
        name: cfg.name.clone(),
        kind: cfg.kind.clone(),
        target: cfg.target.clone(),
        ok,
        latency_ms,
        detail,
        checked_ts,
    }
}

/// Best-effort read-only lookup of recent kernel OOM killer messages via `journalctl -k`.
pub async fn read_recent_oom_detail() -> Option<String> {
    let args = vec![
        "-k".to_string(),
        "-n".to_string(),
        "30".to_string(),
        "--no-pager".to_string(),
        "--output=short-iso".to_string(),
    ];
    let output = run_readonly_cmd("journalctl", &args, &[], SYSTEMCTL_TIMEOUT)
        .await
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    filter_oom_lines(&stdout)
}

pub fn filter_oom_lines(stdout: &str) -> Option<String> {
    let matched: Vec<&str> = stdout
        .lines()
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("out of memory") || lower.contains("killed process")
        })
        .collect();
    if matched.is_empty() {
        None
    } else {
        let start = matched.len().saturating_sub(5);
        Some(matched[start..].join("\n"))
    }
}

/// Best-effort read-only scan for new SSH login acceptances since `since_ts`.
pub async fn read_new_ssh_logins(since_ts: i64) -> Vec<String> {
    let since_arg = format!("@{}", since_ts.max(0));
    let args = vec![
        "-u".to_string(),
        "ssh".to_string(),
        "-u".to_string(),
        "sshd".to_string(),
        "--since".to_string(),
        since_arg,
        "--no-pager".to_string(),
        "--output=short-iso".to_string(),
    ];

    match run_readonly_cmd("journalctl", &args, &[], SYSTEMCTL_TIMEOUT).await {
        Ok(output) if output.status.success() => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            filter_ssh_login_lines(&stdout)
        }
        _ => Vec::new(),
    }
}

pub fn filter_ssh_login_lines(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter(|line| {
            line.contains("Accepted publickey")
                || line.contains("Accepted password")
                || line.contains("Accepted keyboard-interactive")
        })
        .map(|l| l.trim().to_string())
        .collect()
}

#[derive(Debug)]
struct WatcherState {
    prev_services: HashMap<String, (bool, Option<u32>)>,
    prev_probes: HashMap<String, bool>,
    prev_required_procs: HashMap<String, bool>,
    prev_oom_kills: Option<u64>,
    last_ssh_check_ts: i64,
    seen_ssh_lines: HashSet<String>,
    cached_services: Vec<ServiceStatus>,
    cached_probes: Vec<ProbeResult>,
    boot_checked: bool,
    local_hostname: String,
}

impl Default for WatcherState {
    fn default() -> Self {
        let local_hostname = std::fs::read_to_string("/etc/hostname")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "host".to_string());
        Self {
            prev_services: HashMap::new(),
            prev_probes: HashMap::new(),
            prev_required_procs: HashMap::new(),
            prev_oom_kills: None,
            last_ssh_check_ts: Utc::now().timestamp(),
            seen_ssh_lines: HashSet::new(),
            cached_services: Vec::new(),
            cached_probes: Vec::new(),
            boot_checked: false,
            local_hostname,
        }
    }
}

/// Stateful coordinator for read-only systemd, process, probe, boot, OOM, and SSH watchers.
pub struct WatcherCoordinator {
    state: Mutex<WatcherState>,
}

impl Default for WatcherCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl WatcherCoordinator {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(WatcherState::default()),
        }
    }

    pub fn cached_services(&self) -> Vec<ServiceStatus> {
        self.state
            .lock()
            .map(|s| s.cached_services.clone())
            .unwrap_or_default()
    }

    pub fn cached_probes(&self) -> Vec<ProbeResult> {
        self.state
            .lock()
            .map(|s| s.cached_probes.clone())
            .unwrap_or_default()
    }

    /// Detects host reboots via `kv_state["last_boot_id"]` and OOM kills via `oom_kills_total` delta.
    pub async fn check_boot_and_oom(
        &self,
        host: &HostInfo,
        sample: &Sample,
        storage: &Storage,
        cfg: &Config,
        chat_id: i64,
    ) {
        self.check_boot_and_oom_with_store(host, sample, storage, cfg, chat_id, true)
            .await;
    }

    pub(crate) async fn check_boot_and_oom_with_store<S: WatcherStore>(
        &self,
        host: &HostInfo,
        sample: &Sample,
        store: &S,
        cfg: &Config,
        chat_id: i64,
        query_kernel_journal: bool,
    ) {
        let now = sample.ts;
        let host_name = escape_html(host_display(host, cfg));

        // 1. Reboot detection (checked once per process lifetime against persisted boot_id).
        let should_check_boot = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !guard.boot_checked && !host.boot_id.is_empty() {
                guard.boot_checked = true;
                true
            } else {
                false
            }
        };

        if should_check_boot {
            let prev_boot = store.get_kv("last_boot_id").ok().flatten();
            if let Some(old_id) = prev_boot {
                if !old_id.is_empty() && old_id != host.boot_id {
                    let detail = format!(
                        "Host rebooted (boot_id changed from {} to {}, uptime {})",
                        truncate_chars(&old_id, 12),
                        truncate_chars(&host.boot_id, 12),
                        format_duration(sample.uptime_secs as i64),
                    );
                    if let Err(e) =
                        store.insert_alert_event(now, "system", "reboot", None, None, Some(&detail))
                    {
                        tracing::warn!("failed inserting reboot alert_event: {e}");
                    }

                    if cfg.watchers.oom_and_reboot
                        && cfg.alerts.enabled
                        && chat_id != 0
                        && !is_muted(store, "system", now)
                    {
                        let html = format!(
                            "🔄 <b>HOST REBOOT DETECTED</b> on <b>{host_name}</b>\n\
                             • Uptime: <code>{}</code>\n\
                             • Kernel: <code>{}</code>\n\
                             • Boot ID: <code>{}</code>",
                            format_duration(sample.uptime_secs as i64),
                            escape_html(&host.kernel),
                            escape_html(&truncate_chars(&host.boot_id, 16)),
                        );
                        let markup = json!({
                            "inline_keyboard": [[
                                {"text": "📊 Status", "callback_data": "view:status"},
                                {"text": "🧩 Services", "callback_data": "view:services"}
                            ]]
                        })
                        .to_string();
                        if let Err(e) = store.enqueue_outbox(chat_id, &html, Some(&markup)) {
                            tracing::warn!("failed enqueueing reboot alert: {e}");
                        }
                    }
                }
            }
            if let Err(e) = store.set_kv("last_boot_id", &host.boot_id) {
                tracing::warn!("failed persisting last_boot_id: {e}");
            }
        }

        // 2. OOM kill delta detection.
        let oom_delta = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match guard.prev_oom_kills {
                None => {
                    guard.prev_oom_kills = Some(sample.oom_kills_total);
                    0
                }
                Some(prev) if sample.oom_kills_total > prev => {
                    let delta = sample.oom_kills_total - prev;
                    guard.prev_oom_kills = Some(sample.oom_kills_total);
                    delta
                }
                Some(prev) if sample.oom_kills_total < prev => {
                    // Counter reset (e.g. after reboot)
                    guard.prev_oom_kills = Some(sample.oom_kills_total);
                    0
                }
                Some(_) => 0,
            }
        };

        if oom_delta > 0 {
            let kernel_detail = if query_kernel_journal {
                read_recent_oom_detail().await
            } else {
                None
            };

            let event_detail = kernel_detail.clone().unwrap_or_else(|| {
                format!(
                    "OOM killer terminated {oom_delta} process(es) (total since boot: {})",
                    sample.oom_kills_total
                )
            });

            if let Err(e) = store.insert_alert_event(
                now,
                "oom",
                "oom",
                Some(oom_delta as f64),
                None,
                Some(&event_detail),
            ) {
                tracing::warn!("failed inserting OOM alert_event: {e}");
            }

            if cfg.watchers.oom_and_reboot
                && cfg.alerts.enabled
                && chat_id != 0
                && !is_muted(store, "oom", now)
            {
                let mut html = format!(
                    "💀 <b>OOM KILLER TRIGGERED</b> on <b>{host_name}</b>\n\
                     • New OOM kills: <b>+{oom_delta}</b> (total since boot: <code>{}</code>)\n\
                     • RAM: <b>{:.1}%</b> ({} / {}, avail {})",
                    sample.oom_kills_total,
                    sample.mem.used_pct,
                    format_bytes(sample.mem.used_bytes),
                    format_bytes(sample.mem.total_bytes),
                    format_bytes(sample.mem.available_bytes),
                );
                if let Some(excerpt) = kernel_detail {
                    let clipped = truncate_chars(&excerpt, 900);
                    html.push_str(&format!(
                        "\n\n<b>Kernel Log:</b>\n<pre>{}</pre>",
                        escape_html(&clipped)
                    ));
                }
                let markup = json!({
                    "inline_keyboard": [[
                        {"text": "📊 1h RAM Chart", "callback_data": "chart:ram:1"},
                        {"text": "🧠 Top Procs", "callback_data": "view:top"}
                    ]]
                })
                .to_string();
                if let Err(e) = store.enqueue_outbox(chat_id, &html, Some(&markup)) {
                    tracing::warn!("failed enqueueing OOM alert: {e}");
                }
            }
        }
    }

    /// Polls configured systemd services (system + user), required processes, probes,
    /// and optional SSH login events; updates caches and alerts on state transitions.
    pub async fn poll_all(
        &self,
        cfg: &Config,
        storage: &Storage,
        client: &reqwest::Client,
        has_process: &(dyn Fn(&str) -> bool + Send + Sync),
        chat_id: i64,
    ) {
        let now = Utc::now().timestamp();
        let host_label = self.effective_host_label(cfg);

        // 1. Poll systemd services (system + user)
        let mut services =
            Vec::with_capacity(cfg.watchers.system_services.len() + cfg.watchers.user_services.len());
        for unit in &cfg.watchers.system_services {
            services.push(query_systemd_unit(unit, ServiceScope::System).await);
        }
        for unit in &cfg.watchers.user_services {
            services.push(query_systemd_unit(unit, ServiceScope::User).await);
        }
        self.process_service_results(services, cfg, storage, chat_id, now, &host_label, true)
            .await;

        // 2. Poll required processes
        self.process_required_processes(cfg, storage, has_process, chat_id, now, &host_label);

        // 3. Poll TCP/HTTP probes
        let mut probes = Vec::with_capacity(cfg.watchers.probes.len());
        for probe_cfg in &cfg.watchers.probes {
            probes.push(run_probe(client, probe_cfg).await);
        }
        self.process_probe_results(probes, cfg, storage, chat_id, now, &host_label);

        // 4. Optional SSH login alerts
        if cfg.watchers.ssh_login_alerts {
            let since_ts = {
                let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                guard.last_ssh_check_ts
            };
            let lines = read_new_ssh_logins(since_ts).await;
            self.process_ssh_login_lines(lines, cfg, storage, chat_id, now, &host_label);
        }
    }

    fn effective_host_label(&self, cfg: &Config) -> String {
        if let Some(label) = cfg
            .general
            .host_label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return label.to_string();
        }
        self.state
            .lock()
            .map(|s| s.local_hostname.clone())
            .unwrap_or_else(|_| "host".to_string())
    }

    pub(crate) async fn process_service_results<S: WatcherStore>(
        &self,
        services: Vec<ServiceStatus>,
        cfg: &Config,
        store: &S,
        chat_id: i64,
        now: i64,
        host_label: &str,
        fetch_journal_on_down: bool,
    ) {
        enum ServiceEvent {
            Down {
                svc: ServiceStatus,
                key: String,
                restart_delta: Option<u32>,
            },
            Recovered {
                svc: ServiceStatus,
                key: String,
            },
            RestartSpike {
                svc: ServiceStatus,
                key: String,
                delta: u32,
                total: u32,
            },
        }

        let mut events = Vec::new();
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.cached_services = services.clone();

            for svc in services {
                let key = format!("svc:{}:{}", svc.scope.as_str(), svc.name);
                let healthy = svc.is_healthy();
                let prev = guard.prev_services.insert(key.clone(), (healthy, svc.restarts));

                let Some((was_healthy, prev_restarts)) = prev else {
                    continue;
                };

                let restart_delta = match (prev_restarts, svc.restarts) {
                    (Some(old), Some(curr)) if curr > old => Some(curr - old),
                    _ => None,
                };

                if was_healthy && !healthy {
                    events.push(ServiceEvent::Down {
                        svc,
                        key,
                        restart_delta,
                    });
                } else if !was_healthy && healthy {
                    events.push(ServiceEvent::Recovered { svc, key });
                } else if let Some(delta) = restart_delta {
                    events.push(ServiceEvent::RestartSpike {
                        total: svc.restarts.unwrap_or(delta),
                        svc,
                        key,
                        delta,
                    });
                }
            }
        }

        let host_esc = escape_html(host_label);
        for ev in events {
            match ev {
                ServiceEvent::Down {
                    svc,
                    key,
                    restart_delta,
                } => {
                    let detail = format!(
                        "{} ({}) is {}/{} (load: {})",
                        svc.name,
                        svc.scope.as_str(),
                        svc.active_state,
                        svc.sub_state,
                        svc.load_state,
                    );
                    if let Err(e) =
                        store.insert_alert_event(now, &key, "service", None, None, Some(&detail))
                    {
                        tracing::warn!("failed inserting service down event for {key}: {e}");
                    }

                    if cfg.alerts.enabled && chat_id != 0 && !is_muted(store, &key, now) {
                        let journal_excerpt = if fetch_journal_on_down {
                            read_journal(&svc.name, svc.scope, 6)
                                .await
                                .ok()
                                .filter(|s| !s.trim().is_empty())
                        } else {
                            None
                        };

                        let mut html = format!(
                            "🔴 <b>SERVICE DOWN: {}</b> on <b>{host_esc}</b>\n\
                             • Scope: <code>{}</code>\n\
                             • State: <b>{} / {}</b> (load: <code>{}</code>)",
                            escape_html(&svc.name),
                            svc.scope.as_str(),
                            escape_html(&svc.active_state),
                            escape_html(&svc.sub_state),
                            escape_html(&svc.load_state),
                        );
                        if let Some(delta) = restart_delta {
                            html.push_str(&format!("\n• Restarts: <code>+{delta}</code>"));
                        }
                        if let Some(log) = journal_excerpt {
                            let clipped = truncate_chars(log.trim(), 700);
                            html.push_str(&format!(
                                "\n\n<b>Recent Logs:</b>\n<pre>{}</pre>",
                                escape_html(&clipped)
                            ));
                        }
                        let markup = json!({
                            "inline_keyboard": [[
                                {"text": "🧩 Services", "callback_data": "view:services"},
                                {"text": "🔕 Mute 1h", "callback_data": format!("mute:{key}:60")}
                            ]]
                        })
                        .to_string();
                        if let Err(e) = store.enqueue_outbox(chat_id, &html, Some(&markup)) {
                            tracing::warn!("failed enqueueing service down alert for {key}: {e}");
                        }
                    }
                }
                ServiceEvent::Recovered { svc, key } => {
                    let detail = format!(
                        "{} ({}) recovered to {}/{}",
                        svc.name,
                        svc.scope.as_str(),
                        svc.active_state,
                        svc.sub_state,
                    );
                    if let Err(e) =
                        store.insert_alert_event(now, &key, "recovery", None, None, Some(&detail))
                    {
                        tracing::warn!("failed inserting service recovery event for {key}: {e}");
                    }

                    if cfg.alerts.enabled
                        && cfg.alerts.send_recovery
                        && chat_id != 0
                        && !is_muted(store, &key, now)
                    {
                        let html = format!(
                            "✅ <b>SERVICE RECOVERED: {}</b> on <b>{host_esc}</b>\n\
                             • Scope: <code>{}</code>\n\
                             • State: <b>{} / {}</b>",
                            escape_html(&svc.name),
                            svc.scope.as_str(),
                            escape_html(&svc.active_state),
                            escape_html(&svc.sub_state),
                        );
                        if let Err(e) = store.enqueue_outbox(chat_id, &html, None) {
                            tracing::warn!(
                                "failed enqueueing service recovery alert for {key}: {e}"
                            );
                        }
                    }
                }
                ServiceEvent::RestartSpike {
                    svc,
                    key,
                    delta,
                    total,
                } => {
                    let detail = format!(
                        "{} ({}) restarted +{delta}x (total {total}, state {}/{})",
                        svc.name,
                        svc.scope.as_str(),
                        svc.active_state,
                        svc.sub_state,
                    );
                    if let Err(e) = store.insert_alert_event(
                        now,
                        &key,
                        "service",
                        Some(delta as f64),
                        None,
                        Some(&detail),
                    ) {
                        tracing::warn!("failed inserting restart-spike event for {key}: {e}");
                    }

                    if cfg.alerts.enabled && chat_id != 0 && !is_muted(store, &key, now) {
                        let html = format!(
                            "🔁 <b>SERVICE RESTART SPIKE: {}</b> on <b>{host_esc}</b>\n\
                             • Scope: <code>{}</code>\n\
                             • Restarts: <b>+{delta}</b> (total: <code>{total}</code>)\n\
                             • Current state: <code>{} / {}</code>",
                            escape_html(&svc.name),
                            svc.scope.as_str(),
                            escape_html(&svc.active_state),
                            escape_html(&svc.sub_state),
                        );
                        let markup = json!({
                            "inline_keyboard": [[
                                {"text": "🧩 Services", "callback_data": "view:services"},
                                {"text": "🔕 Mute 1h", "callback_data": format!("mute:{key}:60")}
                            ]]
                        })
                        .to_string();
                        if let Err(e) = store.enqueue_outbox(chat_id, &html, Some(&markup)) {
                            tracing::warn!("failed enqueueing restart-spike alert for {key}: {e}");
                        }
                    }
                }
            }
        }
    }

    pub(crate) fn process_required_processes<S: WatcherStore>(
        &self,
        cfg: &Config,
        store: &S,
        has_process: &(dyn Fn(&str) -> bool + Send + Sync),
        chat_id: i64,
        now: i64,
        host_label: &str,
    ) {
        let mut transitions = Vec::new();
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            for proc_name in &cfg.watchers.required_processes {
                let present = has_process(proc_name);
                if let Some(was_present) = guard.prev_required_procs.insert(proc_name.clone(), present) {
                    if was_present != present {
                        transitions.push((proc_name.clone(), present));
                    }
                }
            }
        }

        let host_esc = escape_html(host_label);
        for (proc_name, present) in transitions {
            let key = format!("proc:{proc_name}");
            if !present {
                let detail = format!("Required process `{proc_name}` is not running");
                if let Err(e) =
                    store.insert_alert_event(now, &key, "service", None, None, Some(&detail))
                {
                    tracing::warn!("failed inserting process-down event for {key}: {e}");
                }
                if cfg.alerts.enabled && chat_id != 0 && !is_muted(store, &key, now) {
                    let html = format!(
                        "🔴 <b>PROCESS MISSING: {}</b> on <b>{host_esc}</b>\n\
                         • Required process is no longer running.",
                        escape_html(&proc_name),
                    );
                    let markup = json!({
                        "inline_keyboard": [[
                            {"text": "🧠 Top Procs", "callback_data": "view:top"},
                            {"text": "🔕 Mute 1h", "callback_data": format!("mute:{key}:60")}
                        ]]
                    })
                    .to_string();
                    if let Err(e) = store.enqueue_outbox(chat_id, &html, Some(&markup)) {
                        tracing::warn!("failed enqueueing process-missing alert for {key}: {e}");
                    }
                }
            } else {
                let detail = format!("Required process `{proc_name}` is running again");
                if let Err(e) =
                    store.insert_alert_event(now, &key, "recovery", None, None, Some(&detail))
                {
                    tracing::warn!("failed inserting process-recovery event for {key}: {e}");
                }
                if cfg.alerts.enabled
                    && cfg.alerts.send_recovery
                    && chat_id != 0
                    && !is_muted(store, &key, now)
                {
                    let html = format!(
                        "✅ <b>PROCESS RECOVERED: {}</b> on <b>{host_esc}</b>\n\
                         • Required process is back online.",
                        escape_html(&proc_name),
                    );
                    if let Err(e) = store.enqueue_outbox(chat_id, &html, None) {
                        tracing::warn!("failed enqueueing process-recovery alert for {key}: {e}");
                    }
                }
            }
        }
    }

    pub(crate) fn process_probe_results<S: WatcherStore>(
        &self,
        probes: Vec<ProbeResult>,
        cfg: &Config,
        store: &S,
        chat_id: i64,
        now: i64,
        host_label: &str,
    ) {
        let mut transitions = Vec::new();
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.cached_probes = probes.clone();
            for res in probes {
                if let Some(was_ok) = guard.prev_probes.insert(res.name.clone(), res.ok) {
                    if was_ok != res.ok {
                        transitions.push(res);
                    }
                }
            }
        }

        let host_esc = escape_html(host_label);
        for res in transitions {
            let key = format!("probe:{}", res.name);
            if !res.ok {
                let detail = format!(
                    "Probe {} ({} {}) failed: {} ({}ms)",
                    res.name, res.kind, res.target, res.detail, res.latency_ms
                );
                if let Err(e) = store.insert_alert_event(
                    now,
                    &key,
                    "probe",
                    Some(res.latency_ms as f64),
                    None,
                    Some(&detail),
                ) {
                    tracing::warn!("failed inserting probe-down event for {key}: {e}");
                }
                if cfg.alerts.enabled && chat_id != 0 && !is_muted(store, &key, now) {
                    let html = format!(
                        "🔴 <b>PROBE FAILED: {}</b> on <b>{host_esc}</b>\n\
                         • Target: <code>{} ({})</code>\n\
                         • Error: <code>{}</code> ({}ms)",
                        escape_html(&res.name),
                        escape_html(&res.target),
                        escape_html(&res.kind),
                        escape_html(&res.detail),
                        res.latency_ms,
                    );
                    let markup = json!({
                        "inline_keyboard": [[
                            {"text": "🔌 Probes", "callback_data": "view:probes"},
                            {"text": "🔕 Mute 1h", "callback_data": format!("mute:{key}:60")}
                        ]]
                    })
                    .to_string();
                    if let Err(e) = store.enqueue_outbox(chat_id, &html, Some(&markup)) {
                        tracing::warn!("failed enqueueing probe-failed alert for {key}: {e}");
                    }
                }
            } else {
                let detail = format!(
                    "Probe {} ({}) recovered: {} ({}ms)",
                    res.name, res.target, res.detail, res.latency_ms
                );
                if let Err(e) = store.insert_alert_event(
                    now,
                    &key,
                    "recovery",
                    Some(res.latency_ms as f64),
                    None,
                    Some(&detail),
                ) {
                    tracing::warn!("failed inserting probe-recovery event for {key}: {e}");
                }
                if cfg.alerts.enabled
                    && cfg.alerts.send_recovery
                    && chat_id != 0
                    && !is_muted(store, &key, now)
                {
                    let html = format!(
                        "✅ <b>PROBE RECOVERED: {}</b> on <b>{host_esc}</b>\n\
                         • Target: <code>{}</code>\n\
                         • Status: <b>{}</b> ({}ms)",
                        escape_html(&res.name),
                        escape_html(&res.target),
                        escape_html(&res.detail),
                        res.latency_ms,
                    );
                    if let Err(e) = store.enqueue_outbox(chat_id, &html, None) {
                        tracing::warn!("failed enqueueing probe-recovery alert for {key}: {e}");
                    }
                }
            }
        }
    }

    pub(crate) fn process_ssh_login_lines<S: WatcherStore>(
        &self,
        lines: Vec<String>,
        cfg: &Config,
        store: &S,
        chat_id: i64,
        now: i64,
        host_label: &str,
    ) {
        let new_lines: Vec<String> = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut fresh = Vec::new();
            for line in &lines {
                if !guard.seen_ssh_lines.contains(line) {
                    fresh.push(line.clone());
                }
            }
            // Advance watermark and retain only current batch to deduplicate inclusive --since boundary.
            guard.last_ssh_check_ts = now;
            guard.seen_ssh_lines = lines.into_iter().collect();
            fresh
        };

        if new_lines.is_empty() {
            return;
        }

        let host_esc = escape_html(host_label);
        for line in &new_lines {
            if let Err(e) = store.insert_alert_event(now, "ssh", "ssh", None, None, Some(line)) {
                tracing::warn!("failed inserting ssh login event: {e}");
            }
        }

        if cfg.alerts.enabled && chat_id != 0 && !is_muted(store, "ssh", now) {
            let body: String = new_lines
                .iter()
                .take(10)
                .map(|l| escape_html(&truncate_chars(l, 200)))
                .collect::<Vec<_>>()
                .join("\n");
            let extra = if new_lines.len() > 10 {
                format!("\n<i>...and {} more</i>", new_lines.len() - 10)
            } else {
                String::new()
            };
            let html = format!(
                "🔐 <b>SSH LOGIN</b> on <b>{host_esc}</b>\n<pre>{body}</pre>{extra}"
            );
            let markup = json!({
                "inline_keyboard": [[
                    {"text": "🔕 Mute SSH 1h", "callback_data": "mute:ssh:60"}
                ]]
            })
            .to_string();
            if let Err(e) = store.enqueue_outbox(chat_id, &html, Some(&markup)) {
                tracing::warn!("failed enqueueing ssh login alert: {e}");
            }
        }
    }
}

fn is_muted<S: WatcherStore>(store: &S, key: &str, now: i64) -> bool {
    if let Ok(Some(global)) = store.get_alert_state("all") {
        if matches!(global.muted_until_ts, Some(until) if until > now) {
            return true;
        }
    }
    if let Ok(Some(rec)) = store.get_alert_state(key) {
        if matches!(rec.muted_until_ts, Some(until) if until > now) {
            return true;
        }
    }
    false
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Capabilities, CpuStats, DiskIoRate, LoadAvg, MemStats, NetRate};
    use tokio::net::TcpListener;

    #[derive(Default)]
    struct MockWatcherStore {
        kv: Mutex<HashMap<String, String>>,
        states: Mutex<HashMap<String, AlertStateRecord>>,
        events: Mutex<Vec<(i64, String, String, Option<f64>, Option<String>)>>,
        outbox: Mutex<Vec<(i64, String, Option<String>)>>,
    }

    impl WatcherStore for MockWatcherStore {
        fn get_kv(&self, key: &str) -> Result<Option<String>> {
            Ok(self.kv.lock().unwrap().get(key).cloned())
        }

        fn set_kv(&self, key: &str, value: &str) -> Result<()> {
            self.kv
                .lock()
                .unwrap()
                .insert(key.to_string(), value.to_string());
            Ok(())
        }

        fn get_alert_state(&self, key: &str) -> Result<Option<AlertStateRecord>> {
            Ok(self.states.lock().unwrap().get(key).cloned())
        }

        fn insert_alert_event(
            &self,
            ts: i64,
            metric: &str,
            event: &str,
            value: Option<f64>,
            _threshold: Option<f64>,
            detail: Option<&str>,
        ) -> Result<()> {
            self.events.lock().unwrap().push((
                ts,
                metric.to_string(),
                event.to_string(),
                value,
                detail.map(str::to_string),
            ));
            Ok(())
        }

        fn enqueue_outbox(
            &self,
            chat_id: i64,
            text_html: &str,
            reply_markup_json: Option<&str>,
        ) -> Result<i64> {
            let mut out = self.outbox.lock().unwrap();
            out.push((
                chat_id,
                text_html.to_string(),
                reply_markup_json.map(str::to_string),
            ));
            Ok(out.len() as i64)
        }
    }

    #[test]
    fn test_validate_unit_name() {
        assert!(validate_unit_name("ssh.service").is_ok());
        assert!(validate_unit_name("user@1000.service").is_ok());
        assert!(validate_unit_name("kokoro-tts_v2:0.service").is_ok());
        assert!(validate_unit_name("-.mount").is_ok());

        assert!(validate_unit_name("").is_err());
        assert!(validate_unit_name("ssh.service; rm -rf /").is_err());
        assert!(validate_unit_name("foo bar.service").is_err());
        assert!(validate_unit_name("foo/bar.service").is_err());
        assert!(validate_unit_name("foo$(id).service").is_err());
        assert!(validate_unit_name(&"a".repeat(257)).is_err());
    }

    #[test]
    fn test_parse_systemctl_show() {
        let sample_out = "\
LoadState=loaded
ActiveState=active
SubState=running
MemoryCurrent=1687552
MainPID=50383
NRestarts=2
";
        let st = parse_systemctl_show("ssh.service", ServiceScope::System, sample_out);
        assert_eq!(st.load_state, "loaded");
        assert_eq!(st.active_state, "active");
        assert_eq!(st.sub_state, "running");
        assert_eq!(st.memory_bytes, Some(1_687_552));
        assert_eq!(st.main_pid, Some(50383));
        assert_eq!(st.restarts, Some(2));
        assert!(st.is_healthy());

        let unset_out = "\
LoadState=not-found
ActiveState=inactive
SubState=dead
MemoryCurrent=[not set]
MainPID=0
NRestarts=0
";
        let st2 = parse_systemctl_show("missing.service", ServiceScope::User, unset_out);
        assert_eq!(st2.load_state, "not-found");
        assert!(!st2.is_healthy());
        assert_eq!(st2.memory_bytes, None);
        assert_eq!(st2.main_pid, None);
        assert_eq!(st2.restarts, Some(0));

        let inf_out = "MemoryCurrent=infinity\n";
        let st3 = parse_systemctl_show("x.service", ServiceScope::System, inf_out);
        assert_eq!(st3.memory_bytes, None);

        let max_out = format!("MemoryCurrent={}\n", u64::MAX);
        let st4 = parse_systemctl_show("x.service", ServiceScope::System, &max_out);
        assert_eq!(st4.memory_bytes, None);
    }

    #[test]
    fn test_filter_ssh_login_lines() {
        let log = "\
2026-12-01T10:00:01+0000 host sshd[101]: Invalid user admin from 1.2.3.4 port 5555
2026-12-01T10:01:02+0000 host sshd[102]: Accepted publickey for ubuntu from 100.64.0.1 port 51234 ssh2: ED25519 SHA256:abc
2026-12-01T10:02:03+0000 host sshd[103]: Accepted password for deploy from 10.0.0.5 port 43210 ssh2
2026-12-01T10:03:04+0000 host sshd[104]: Accepted keyboard-interactive/pam for ops from 10.0.0.6 port 43211 ssh2
2026-12-01T10:04:05+0000 host sshd[105]: Disconnected from user ubuntu
";
        let matched = filter_ssh_login_lines(log);
        assert_eq!(matched.len(), 3);
        assert!(matched[0].contains("Accepted publickey"));
        assert!(matched[1].contains("Accepted password"));
        assert!(matched[2].contains("Accepted keyboard-interactive"));
    }

    #[test]
    fn test_parse_apt_upgradable() {
        let out = "\
Listing...
curl/noble-updates 8.5.0-2ubuntu10.6 amd64 [upgradable from: 8.5.0-2ubuntu10.5]
openssl/noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]
";
        let (count, samples) = parse_apt_upgradable(out);
        assert_eq!(count, 2);
        assert_eq!(samples, vec!["curl", "openssl"]);
    }

    #[tokio::test]
    async fn test_tcp_probe_against_local_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let client = reqwest::Client::new();
        let cfg = ProbeConfig {
            name: "local-tcp".to_string(),
            kind: "tcp".to_string(),
            target: addr.to_string(),
            timeout_ms: 2000,
            expected_status: 0,
        };

        let res = run_probe(&client, &cfg).await;
        assert!(res.ok, "expected tcp probe success, got: {}", res.detail);
        assert_eq!(res.name, "local-tcp");
        assert!(res.latency_ms < 2000);
        let _ = accept_task.await;
    }

    #[tokio::test]
    async fn test_boot_and_oom_watcher_transitions() {
        let coord = WatcherCoordinator::new();
        let store = MockWatcherStore::default();
        store.set_kv("last_boot_id", "old-boot-id").unwrap();

        let host = HostInfo {
            hostname: "node-1".to_string(),
            os_pretty: "Ubuntu".to_string(),
            kernel: "6.8.0".to_string(),
            arch: "x86_64".to_string(),
            cpu_model: "CPU".to_string(),
            cpu_cores: 4,
            mem_total_bytes: 8 * 1024 * 1024 * 1024,
            swap_total_bytes: 0,
            boot_time_unix: 1000,
            boot_id: "new-boot-id".to_string(),
            capabilities: Capabilities::default(),
        };
        let cfg = Config::default();

        let mut sample = Sample {
            ts: 2000,
            uptime_secs: 120.0,
            cpu: CpuStats::default(),
            mem: MemStats::default(),
            psi: None,
            load: LoadAvg::default(),
            disk_root_pct: 20.0,
            disk_root_used_bytes: 0,
            disk_root_total_bytes: 0,
            disk_io: DiskIoRate::default(),
            net: NetRate::default(),
            temperature_c: None,
            power_w: None,
            procs_total: 100,
            procs_running: 1,
            procs_blocked: 0,
            open_fds: None,
            max_fds: None,
            oom_kills_total: 1,
        };

        // First call: detects reboot (old-boot-id -> new-boot-id) and initializes OOM baseline=1
        coord
            .check_boot_and_oom_with_store(&host, &sample, &store, &cfg, 77, false)
            .await;
        assert_eq!(store.get_kv("last_boot_id").unwrap().as_deref(), Some("new-boot-id"));
        assert_eq!(store.outbox.lock().unwrap().len(), 1);
        assert!(store.outbox.lock().unwrap()[0].1.contains("HOST REBOOT DETECTED"));

        // Second call: oom_kills_total increments 1 -> 3 -> fires OOM alert (+2)
        sample.ts = 2005;
        sample.oom_kills_total = 3;
        coord
            .check_boot_and_oom_with_store(&host, &sample, &store, &cfg, 77, false)
            .await;
        assert_eq!(store.outbox.lock().unwrap().len(), 2);
        assert!(store.outbox.lock().unwrap()[1].1.contains("OOM KILLER TRIGGERED"));
        assert!(store.outbox.lock().unwrap()[1].1.contains("+2"));
    }

    #[tokio::test]
    async fn test_service_down_recovery_and_restart_spike() {
        let coord = WatcherCoordinator::new();
        let store = MockWatcherStore::default();
        let cfg = Config::default();

        let mk_svc = |active: &str, restarts: u32| ServiceStatus {
            name: "app.service".to_string(),
            scope: ServiceScope::System,
            load_state: "loaded".to_string(),
            active_state: active.to_string(),
            sub_state: if active == "active" { "running" } else { "failed" }.to_string(),
            memory_bytes: Some(1024),
            main_pid: Some(10),
            restarts: Some(restarts),
        };

        // Baseline: active, 0 restarts
        coord
            .process_service_results(vec![mk_svc("active", 0)], &cfg, &store, 55, 100, "srv", false)
            .await;
        assert!(store.outbox.lock().unwrap().is_empty());
        assert_eq!(coord.cached_services().len(), 1);

        // Restart spike while staying active (0 -> 2)
        coord
            .process_service_results(vec![mk_svc("active", 2)], &cfg, &store, 55, 130, "srv", false)
            .await;
        assert_eq!(store.outbox.lock().unwrap().len(), 1);
        assert!(store.outbox.lock().unwrap()[0].1.contains("RESTART SPIKE"));

        // Transition down (active -> failed)
        coord
            .process_service_results(vec![mk_svc("failed", 2)], &cfg, &store, 55, 160, "srv", false)
            .await;
        assert_eq!(store.outbox.lock().unwrap().len(), 2);
        assert!(store.outbox.lock().unwrap()[1].1.contains("SERVICE DOWN"));

        // Transition recovered (failed -> active)
        coord
            .process_service_results(vec![mk_svc("active", 2)], &cfg, &store, 55, 190, "srv", false)
            .await;
        assert_eq!(store.outbox.lock().unwrap().len(), 3);
        assert!(store.outbox.lock().unwrap()[2].1.contains("SERVICE RECOVERED"));
    }
}
