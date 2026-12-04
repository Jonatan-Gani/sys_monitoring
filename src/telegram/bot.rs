use crate::analytics::{compute_ring_rolling_stress, compute_stress_from_sample};
use crate::charts;
use crate::config::{Config, Secrets, SharedConfig, ThresholdsConfig};
use crate::models::{HostInfo, MetricKey, Sample, SeriesPoint, ServiceScope, ServiceStatus, WatchOp};
use crate::storage::Storage;
use crate::telegram::format::{
    self, chart_timeframe_keyboard, format_bytes_f64, format_uptime, html_escape,
    overview_timeframe_keyboard,
};
use crate::telegram::{flush_outbox_once, CallbackQuery, Message, TelegramApiError, TelegramClient};
use crate::watchers::{self, WatcherCoordinator};
use chrono::{Duration as ChronoDuration, Local, Timelike, Utc};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const UNAUTH_WARN_COOLDOWN_SECS: i64 = 600;
const UNAUTH_MAP_MAX_ENTRIES: usize = 1024;
const OUTBOX_FLUSH_INTERVAL_SECS: u64 = 3;
const DASHBOARD_TICK_INTERVAL_SECS: u64 = 5;
const DIGEST_CHECK_INTERVAL_SECS: u64 = 30;
const DIGEST_RETRY_BACKOFF_SECS: i64 = 300;
const TELEGRAM_MAX_HTML_CHARS: usize = 4000;
const MIB: f64 = 1024.0 * 1024.0;

/// Shared runtime context passed into the Telegram bot, callback handlers, and background tasks.
#[derive(Clone)]
pub struct BotContext {
    pub config: SharedConfig,
    pub secrets: Secrets,
    pub collector: crate::collector::Collector,
    pub storage: Storage,
    pub watchers: Arc<WatcherCoordinator>,
    pub tg: TelegramClient,
    pub http: reqwest::Client,
}

#[derive(Debug, Clone)]
struct LiveDashboard {
    chat_id: i64,
    message_id: i64,
    expires_ts: i64,
    next_refresh_ts: i64,
    refresh_secs: i64,
}

#[derive(Clone)]
struct BotRuntime {
    ctx: BotContext,
    dashboards: Arc<Mutex<HashMap<i64, LiveDashboard>>>,
}

struct UnauthRateLimiter {
    last_warn: HashMap<i64, i64>,
}

impl UnauthRateLimiter {
    fn new() -> Self {
        Self {
            last_warn: HashMap::new(),
        }
    }

    fn should_warn(&mut self, user_id: i64, now_ts: i64) -> bool {
        if let Some(&prev) = self.last_warn.get(&user_id) {
            if now_ts.saturating_sub(prev) < UNAUTH_WARN_COOLDOWN_SECS {
                return false;
            }
        }
        if self.last_warn.len() >= UNAUTH_MAP_MAX_ENTRIES && !self.last_warn.contains_key(&user_id) {
            let cutoff = now_ts.saturating_sub(UNAUTH_WARN_COOLDOWN_SECS);
            self.last_warn.retain(|_, ts| *ts >= cutoff);
            if self.last_warn.len() >= UNAUTH_MAP_MAX_ENTRIES {
                if let Some((&oldest_key, _)) = self.last_warn.iter().min_by_key(|(_, ts)| **ts) {
                    self.last_warn.remove(&oldest_key);
                }
            }
        }
        self.last_warn.insert(user_id, now_ts);
        true
    }
}

/// Parsed time window specification for charts & historical summaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowSpec {
    pub secs: i64,
    pub label: String,
}

/// Parses window strings such as `"15m"`, `"1h"`, `"6h"`, `"24h"`, `"72h"`, `"7d"`, `"30d"`,
/// as well as bare hour integers like `"1"` or `"24"` (used by alert quick-chart callbacks).
pub fn parse_window(raw: &str) -> Option<WindowSpec> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }

    const MAX_SECS: i64 = 730 * 86_400;

    if let Some(num) = s.strip_suffix('m') {
        let mins: i64 = num.parse().ok()?;
        if mins <= 0 {
            return None;
        }
        let secs = mins.checked_mul(60)?;
        if secs > MAX_SECS {
            return None;
        }
        return Some(WindowSpec {
            secs,
            label: format!("{mins}m"),
        });
    }

    if let Some(num) = s.strip_suffix('h') {
        let hours: i64 = num.parse().ok()?;
        if hours <= 0 {
            return None;
        }
        let secs = hours.checked_mul(3600)?;
        if secs > MAX_SECS {
            return None;
        }
        return Some(WindowSpec {
            secs,
            label: format!("{hours}h"),
        });
    }

    if let Some(num) = s.strip_suffix('d') {
        let days: i64 = num.parse().ok()?;
        if days <= 0 {
            return None;
        }
        let secs = days.checked_mul(86_400)?;
        if secs > MAX_SECS {
            return None;
        }
        return Some(WindowSpec {
            secs,
            label: format!("{days}d"),
        });
    }

    // Bare integer -> hours (e.g. `chart:cpu:1` from alerts.rs or `/summary 12`).
    let hours: i64 = s.parse().ok()?;
    if hours <= 0 {
        return None;
    }
    let secs = hours.checked_mul(3600)?;
    if secs > MAX_SECS {
        return None;
    }
    let label = if hours >= 48 && hours % 24 == 0 {
        format!("{}d", hours / 24)
    } else {
        format!("{hours}h")
    };
    Some(WindowSpec { secs, label })
}

/// Parses a Telegram slash command, stripping an optional `@botname` suffix cleanly.
pub fn parse_command(text: &str) -> Option<(String, Vec<String>)> {
    let trimmed = text.trim();
    if !trimmed.starts_with('/') {
        return None;
    }

    let mut parts = trimmed.split_whitespace();
    let head = parts.next()?;
    let without_slash = head.strip_prefix('/')?;
    let cmd = without_slash
        .split_once('@')
        .map(|(c, _)| c)
        .unwrap_or(without_slash)
        .to_ascii_lowercase();

    if cmd.is_empty() {
        return None;
    }

    let args: Vec<String> = parts.map(str::to_string).collect();
    Some((cmd, args))
}

/// Parses a local `"HH:MM"` daily digest schedule string.
pub fn parse_hhmm(raw: &str) -> Option<(u32, u32)> {
    let s = raw.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("off") || s.eq_ignore_ascii_case("none") {
        return None;
    }
    let (h_str, m_str) = s.split_once(':')?;
    let h: u32 = h_str.trim().parse().ok()?;
    let m: u32 = m_str.trim().parse().ok()?;
    if h <= 23 && m <= 59 {
        Some((h, m))
    } else {
        None
    }
}

/// Merges persisted database series points with live in-memory ring-buffer samples
/// newer than the latest DB timestamp so charts always show up-to-the-second telemetry.
pub fn merge_series_with_ring(
    metric: MetricKey,
    mut db_points: Vec<SeriesPoint>,
    ring_samples: &[Sample],
    since_ts: i64,
) -> Vec<SeriesPoint> {
    db_points.retain(|p| p.ts >= since_ts && p.value.is_finite());
    db_points.sort_by_key(|p| p.ts);

    let last_db_ts = db_points.last().map(|p| p.ts);

    for sample in ring_samples {
        if sample.ts < since_ts {
            continue;
        }
        if let Some(last_ts) = last_db_ts {
            if sample.ts <= last_ts {
                continue;
            }
        }
        if let Some(val) = metric.extract_from_sample(sample) {
            if val.is_finite() {
                db_points.push(SeriesPoint {
                    ts: sample.ts,
                    value: val,
                    max_value: None,
                });
            }
        }
    }

    db_points.sort_by_key(|p| p.ts);
    db_points
}

/// Builds a time series for `metric` spanning `[now_ts - window_secs, now_ts]`.
/// Short windows (`<= 15m`) pull directly from the live high-resolution ring buffer;
/// longer windows query SQLite tiered rollups and append newer live ring samples.
pub fn build_series(
    collector: &crate::collector::Collector,
    storage: &Storage,
    metric: MetricKey,
    window_secs: i64,
    now_ts: i64,
) -> Vec<SeriesPoint> {
    let span = window_secs.max(60);
    let since_ts = now_ts.saturating_sub(span);
    let ring = collector.ring_samples(since_ts);

    if span <= 15 * 60 {
        let live = merge_series_with_ring(metric, Vec::new(), &ring, since_ts);
        if live.len() >= 2 {
            return live;
        }
        // Fallback right after daemon startup if the ring buffer has < 2 samples yet.
        let db = storage
            .query_series(metric, since_ts, now_ts)
            .unwrap_or_default();
        return merge_series_with_ring(metric, db, &ring, since_ts);
    }

    let db = storage
        .query_series(metric, since_ts, now_ts)
        .unwrap_or_default();
    merge_series_with_ring(metric, db, &ring, since_ts)
}

/// Main daemon entry point for the Telegram bot, outbox flusher, live dashboard ticker,
/// and daily digest scheduler. Exits cleanly when `shutdown` flips to `true`.
pub async fn run_bot(ctx: BotContext, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    if let Err(e) = ctx.tg.set_my_commands().await {
        tracing::warn!("failed setting Telegram bot command menu: {e}");
    }

    let mut offset: Option<i64> = ctx
        .storage
        .get_kv("bot_offset")
        .ok()
        .flatten()
        .and_then(|v| v.trim().parse::<i64>().ok());

    let runtime = BotRuntime {
        ctx: ctx.clone(),
        dashboards: Arc::new(Mutex::new(HashMap::new())),
    };

    // Subtask (a): Durable outbox flusher (every 3s)
    let outbox_ctx = ctx.clone();
    let outbox_shutdown = shutdown.clone();
    let outbox_handle = tokio::spawn(async move {
        run_outbox_loop(outbox_ctx, outbox_shutdown).await;
    });

    // Subtask (b): Live dashboard ticker (every 5s)
    let dash_rt = runtime.clone();
    let dash_shutdown = shutdown.clone();
    let dash_handle = tokio::spawn(async move {
        run_dashboard_loop(dash_rt, dash_shutdown).await;
    });

    // Subtask (c): Daily digest scheduler (every 30s)
    let digest_ctx = ctx.clone();
    let digest_shutdown = shutdown.clone();
    let digest_handle = tokio::spawn(async move {
        run_daily_digest_loop(digest_ctx, digest_shutdown).await;
    });

    let mut unauth_limiter = UnauthRateLimiter::new();
    let mut poll_error_backoff_secs: u64 = 2;

    tracing::info!("Telegram bot long-poll loop started");

    loop {
        if *shutdown.borrow() {
            break;
        }

        let poll_timeout = ctx.config.get().telegram.poll_timeout_secs.clamp(5, 50);

        let updates_res = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            res = ctx.tg.get_updates(offset, poll_timeout) => res,
        };

        match updates_res {
            Ok(updates) => {
                poll_error_backoff_secs = 2;
                if updates.is_empty() {
                    continue;
                }

                let mut max_id: Option<i64> = None;
                for upd in &updates {
                    max_id = Some(max_id.map_or(upd.update_id, |m| m.max(upd.update_id)));
                }
                if let Some(id) = max_id {
                    let next_off = id.saturating_add(1);
                    offset = Some(next_off);
                    if let Err(e) = ctx.storage.set_kv("bot_offset", &next_off.to_string()) {
                        tracing::warn!("failed persisting bot_offset: {e}");
                    }
                }

                let now_ts = Utc::now().timestamp();
                for upd in updates {
                    if let Some(msg) = upd.message {
                        let user_id = msg.from.as_ref().map(|u| u.id).unwrap_or(msg.chat.id);
                        if !is_authorized(&ctx.secrets, user_id) {
                            if unauth_limiter.should_warn(user_id, now_ts) {
                                tracing::warn!(
                                    user_id,
                                    chat_id = msg.chat.id,
                                    "silently dropped message from unauthorized Telegram user"
                                );
                            }
                            continue;
                        }
                        let rt = runtime.clone();
                        tokio::spawn(async move {
                            handle_message(rt, msg).await;
                        });
                    } else if let Some(cb) = upd.callback_query {
                        let user_id = cb.from.id;
                        if !is_authorized(&ctx.secrets, user_id) {
                            if unauth_limiter.should_warn(user_id, now_ts) {
                                tracing::warn!(
                                    user_id,
                                    "silently dropped callback from unauthorized Telegram user"
                                );
                            }
                            continue;
                        }
                        let rt = runtime.clone();
                        tokio::spawn(async move {
                            handle_callback(rt, cb).await;
                        });
                    }
                }
            }
            Err(e) => {
                tracing::warn!(
                    backoff_secs = poll_error_backoff_secs,
                    "Telegram getUpdates failed: {e}"
                );
                let sleep_dur = Duration::from_secs(poll_error_backoff_secs);
                poll_error_backoff_secs = (poll_error_backoff_secs.saturating_mul(2)).min(30);
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(sleep_dur) => {}
                }
            }
        }
    }

    tracing::info!("Telegram bot shutting down background tasks");
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        let _ = tokio::join!(outbox_handle, dash_handle, digest_handle);
    })
    .await;
}

fn is_authorized(secrets: &Secrets, user_id: i64) -> bool {
    secrets.authorized_users.contains(&user_id)
}

// =============================================================================
// Background Subtasks
// =============================================================================

async fn run_outbox_loop(ctx: BotContext, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(OUTBOX_FLUSH_INTERVAL_SECS));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                if *shutdown.borrow() {
                    break;
                }
                let sent = flush_outbox_once(&ctx.tg, &ctx.storage).await;
                if sent > 0 {
                    tracing::debug!(sent, "flushed Telegram outbox messages");
                }
            }
        }
    }
}

async fn run_dashboard_loop(rt: BotRuntime, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(DASHBOARD_TICK_INTERVAL_SECS));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                if *shutdown.borrow() {
                    break;
                }
                tick_dashboards(&rt).await;
            }
        }
    }
}

async fn tick_dashboards(rt: &BotRuntime) {
    let now = Utc::now().timestamp();
    let mut to_refresh = Vec::new();
    let mut to_expire = Vec::new();

    {
        let mut guard = rt.dashboards.lock().unwrap_or_else(|e| e.into_inner());
        let expired_keys: Vec<i64> = guard
            .iter()
            .filter(|(_, d)| now >= d.expires_ts)
            .map(|(k, _)| *k)
            .collect();

        for k in expired_keys {
            if let Some(d) = guard.remove(&k) {
                to_expire.push(d);
            }
        }

        for d in guard.values_mut() {
            if now >= d.next_refresh_ts {
                d.next_refresh_ts = now.saturating_add(d.refresh_secs.max(5));
                to_refresh.push(d.clone());
            }
        }
    }

    for dash in to_expire {
        if let Some((html, kb)) = build_stopped_dashboard_message(&rt.ctx, "Live dashboard expired") {
            let _ = rt
                .ctx
                .tg
                .edit_message(dash.chat_id, dash.message_id, &html, Some(&kb))
                .await;
        }
    }

    for dash in to_refresh {
        let remaining = dash.expires_ts.saturating_sub(now).max(0);
        if let Some((html, kb)) = build_live_dashboard_message(&rt.ctx, dash.refresh_secs, remaining)
        {
            if let Err(e) = rt
                .ctx
                .tg
                .edit_message(dash.chat_id, dash.message_id, &html, Some(&kb))
                .await
            {
                if is_permanent_edit_error(&e) {
                    tracing::info!(
                        chat_id = dash.chat_id,
                        message_id = dash.message_id,
                        "stopping live dashboard after permanent Telegram edit error: {e}"
                    );
                    let mut guard = rt.dashboards.lock().unwrap_or_else(|e| e.into_inner());
                    if guard
                        .get(&dash.chat_id)
                        .is_some_and(|cur| cur.message_id == dash.message_id)
                    {
                        guard.remove(&dash.chat_id);
                    }
                } else {
                    tracing::debug!(
                        chat_id = dash.chat_id,
                        "transient live dashboard edit error: {e}"
                    );
                }
            }
        }
    }
}

fn is_permanent_edit_error(err: &anyhow::Error) -> bool {
    if let Some(TelegramApiError::Api { code, description }) =
        err.downcast_ref::<TelegramApiError>()
    {
        if *code == 403 {
            return true;
        }
        let lower = description.to_ascii_lowercase();
        return *code == 400
            && (lower.contains("message to edit not found")
                || lower.contains("message can't be edited")
                || lower.contains("chat not found"));
    }
    false
}

async fn run_daily_digest_loop(ctx: BotContext, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(DIGEST_CHECK_INTERVAL_SECS));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut next_retry_ts: i64 = 0;

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                if *shutdown.borrow() {
                    break;
                }
                let now_utc = Utc::now().timestamp();
                if now_utc < next_retry_ts || ctx.secrets.chat_id == 0 {
                    continue;
                }

                let cfg = ctx.config.get();
                let Some((target_h, target_m)) = parse_hhmm(&cfg.telegram.daily_digest_time) else {
                    continue;
                };

                let now_local = Local::now();
                if (now_local.hour(), now_local.minute()) < (target_h, target_m) {
                    continue;
                }

                let today = now_local.format("%Y-%m-%d").to_string();
                let last_sent = ctx.storage.get_kv("last_digest_date").ok().flatten();
                if last_sent.as_deref() == Some(today.as_str()) {
                    continue;
                }

                tracing::info!(date = %today, "generating scheduled 24h daily digest");
                match send_daily_digest(&ctx, &cfg, &today).await {
                    Ok(()) => {
                        if let Err(e) = ctx.storage.set_kv("last_digest_date", &today) {
                            tracing::warn!("failed persisting last_digest_date: {e}");
                        }
                        tracing::info!(date = %today, "daily digest sent successfully");
                    }
                    Err(e) => {
                        tracing::warn!("daily digest send failed (will retry in {DIGEST_RETRY_BACKOFF_SECS}s): {e}");
                        next_retry_ts = Utc::now().timestamp().saturating_add(DIGEST_RETRY_BACKOFF_SECS);
                    }
                }
            }
        }
    }
}

async fn send_daily_digest(ctx: &BotContext, cfg: &Config, date_label: &str) -> anyhow::Result<()> {
    let now_ts = Utc::now().timestamp();
    let since_ts = now_ts.saturating_sub(86_400);
    let host = ctx.collector.host_info();
    let host_label = host_display_name(&host, cfg).to_string();

    let collector = ctx.collector.clone();
    let storage = ctx.storage.clone();
    let thresholds = cfg.thresholds.clone();
    let host_for_chart = host_label.clone();

    let png = tokio::task::spawn_blocking(move || {
        let cpu = build_series(&collector, &storage, MetricKey::Cpu, 86_400, now_ts);
        let ram = build_series(&collector, &storage, MetricKey::Ram, 86_400, now_ts);
        let disk_r = build_series(&collector, &storage, MetricKey::DiskRead, 86_400, now_ts);
        let disk_w = build_series(&collector, &storage, MetricKey::DiskWrite, 86_400, now_ts);
        let net_rx = build_series(&collector, &storage, MetricKey::NetRx, 86_400, now_ts);
        let net_tx = build_series(&collector, &storage, MetricKey::NetTx, 86_400, now_ts);
        charts::render_overview_chart(
            &host_for_chart,
            "24h",
            &cpu,
            &ram,
            &disk_r,
            &disk_w,
            &net_rx,
            &net_tx,
            &thresholds,
        )
    })
    .await??;

    let analytics = {
        let storage_c = ctx.storage.clone();
        let host_c = host.clone();
        let cfg_c = cfg.clone();
        tokio::task::spawn_blocking(move || {
            storage_c.analyze_window(since_ts, Some(now_ts), &host_c, &cfg_c)
        })
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default()
    };
    let services = ctx.watchers.cached_services();
    let probes = ctx.watchers.cached_probes();
    let recent_alerts = ctx
        .storage
        .recent_alert_events(250)
        .unwrap_or_default()
        .into_iter()
        .filter(|ev| ev.ts >= since_ts)
        .count();
    let forecast = ctx.storage.disk_forecast(7).ok().flatten();

    let mut caption = format!(
        "☀️ <b>Daily Digest — {}</b> (<code>{}</code>)\n",
        html_escape(&host_label),
        html_escape(date_label)
    );

    if analytics.sample_count > 0 {
        let b = &analytics.baseline_7d;
        let b_days = b.window_days.max(1);
        let ep_count = analytics.episodes.len();
        let stress_icon = if ep_count == 0 {
            "🟢"
        } else if analytics.stressed_pct() >= 10.0 {
            "🔴"
        } else {
            "🟡"
        };
        let _ = writeln!(
            caption,
            "• {stress_icon} <b>Stress (24h):</b> p50 {:.1} · p95 <b>{:.1}</b> (<i>{b_days}d p95 {:.1}</i>) · <b>{ep_count}</b> episodes ({}m)",
            analytics.stress.p50,
            analytics.stress.p95,
            analytics.threshold_used,
            analytics.stressed_mins
        );
        if ep_count > 0 {
            let _ = writeln!(
                caption,
                "• <b>Top Stress Driver:</b> {} {}",
                analytics.dominant_driver.emoji(),
                html_escape(analytics.dominant_driver.label())
            );
        }
        let cpu_delta = if b.sample_count > 0 {
            format!(" ({:+.1} vs {b_days}d)", analytics.cpu.mean - b.cpu.mean)
        } else {
            String::new()
        };
        let ram_delta = if b.sample_count > 0 {
            format!(" ({:+.1} vs {b_days}d)", analytics.ram.mean - b.ram.mean)
        } else {
            String::new()
        };
        let _ = writeln!(
            caption,
            "• <b>CPU:</b> p50 {:.1}% · p95 <b>{:.1}%</b>{cpu_delta}",
            analytics.cpu.p50, analytics.cpu.p95
        );
        let _ = writeln!(
            caption,
            "• <b>RAM:</b> p50 {:.1}% · p95 <b>{:.1}%</b>{ram_delta}",
            analytics.ram.p50, analytics.ram.p95
        );
        let _ = writeln!(
            caption,
            "• <b>Disk /:</b> {:.1}% (max {:.1}%) · <b>Load/c p95:</b> {:.2}",
            analytics.disk_avg, analytics.disk_max, analytics.load_per_core.p95
        );
        let _ = writeln!(
            caption,
            "• <b>Net 24h:</b> ↓ {} · ↑ {}",
            format_bytes_f64(analytics.net_rx_total_mb * MIB),
            format_bytes_f64(analytics.net_tx_total_mb * MIB)
        );
    } else {
        caption.push_str("• <i>Collecting 24h baseline metrics...</i>\n");
    }

    if let Some(f) = forecast {
        if let Some(days) = f.days_until_full.filter(|d| d.is_finite() && *d < 30.0) {
            let _ = writeln!(
                caption,
                "• <b>Disk ETA:</b> ~{:.1}d ({:+.2}%/day)",
                days, f.slope_pct_per_day
            );
        }
    }

    if !services.is_empty() {
        let up = services.iter().filter(|s| s.is_healthy()).count();
        let icon = if up == services.len() { "🟢" } else { "🔴" };
        let _ = writeln!(caption, "• {icon} <b>Services:</b> {up}/{} active", services.len());
    }
    if !probes.is_empty() {
        let ok = probes.iter().filter(|p| p.ok).count();
        let icon = if ok == probes.len() { "🟢" } else { "🔴" };
        let _ = writeln!(caption, "• {icon} <b>Probes:</b> {ok}/{} ok", probes.len());
    }

    let alert_icon = if recent_alerts == 0 { "✅" } else { "🚨" };
    let _ = write!(caption, "• {alert_icon} <b>Alerts (24h):</b> {recent_alerts}");

    let kb = overview_timeframe_keyboard();
    ctx.tg
        .send_photo_png(
            ctx.secrets.chat_id,
            png,
            &format!("digest-{date_label}.png"),
            Some(&caption),
            Some(&kb),
        )
        .await?;

    Ok(())
}

// =============================================================================
// Command Dispatch
// =============================================================================

async fn handle_message(rt: BotRuntime, msg: Message) {
    let Some(text) = msg.text.as_deref() else {
        return;
    };
    let Some((cmd, args)) = parse_command(text) else {
        return;
    };

    let chat_id = msg.chat.id;
    let ctx = &rt.ctx;

    match cmd.as_str() {
        "start" | "menu" | "status" => cmd_status(ctx, chat_id, None).await,
        "detail" => cmd_detail(ctx, chat_id, None).await,
        "overview" => {
            let raw = args.first().map(String::as_str).unwrap_or("24h");
            match parse_window(raw) {
                Some(win) => cmd_overview(ctx, chat_id, win).await,
                None => {
                    send_text(
                        ctx,
                        chat_id,
                        "⚠️ Invalid window. Try <code>/overview 1h</code>, <code>6h</code>, <code>24h</code>, or <code>7d</code>.",
                        None,
                    )
                    .await;
                }
            }
        }
        "chart" => cmd_chart(ctx, chat_id, &args).await,
        "dashboard" => cmd_dashboard(&rt, chat_id, &args).await,
        "top" => {
            let mode = args.first().map(String::as_str).unwrap_or("cpu");
            cmd_top(ctx, chat_id, mode, None).await;
        }
        "disks" | "disk" | "diskio" => cmd_disks(ctx, chat_id, None).await,
        "net" | "network" => cmd_net(ctx, chat_id, None).await,
        "listening" | "ports" => cmd_listening(ctx, chat_id).await,
        "conns" | "connections" => cmd_conns(ctx, chat_id).await,
        "uptime" => cmd_uptime(ctx, chat_id).await,
        "services" => cmd_services(ctx, chat_id, None).await,
        "service" => cmd_service_single(ctx, chat_id, &args).await,
        "failed" => cmd_failed(ctx, chat_id).await,
        "probes" => cmd_probes(ctx, chat_id, None).await,
        "journal" => cmd_journal(ctx, chat_id, &args).await,
        "updates" => cmd_updates(ctx, chat_id).await,
        "summary" => {
            let raw = args.first().map(String::as_str).unwrap_or("24h");
            match parse_window(raw) {
                Some(win) => cmd_summary(ctx, chat_id, win, None).await,
                None => {
                    send_text(
                        ctx,
                        chat_id,
                        "⚠️ Invalid window. Try <code>/summary 6h</code>, <code>24h</code>, <code>72h</code>, <code>7d</code>, or <code>30d</code>.",
                        None,
                    )
                    .await;
                }
            }
        }
        "health" => cmd_health(ctx, chat_id).await,
        "stress" | "analytics" => cmd_stress(ctx, chat_id, None).await,
        "alerts_log" => cmd_alerts_log(ctx, chat_id, &args, None).await,
        "db" => cmd_db(ctx, chat_id).await,
        "latest" => cmd_export_latest(ctx, chat_id).await,
        "export" => cmd_export(ctx, chat_id, &args).await,
        "getlog" => cmd_getlog_years(ctx, chat_id, None).await,
        "alerts" => cmd_alerts(ctx, chat_id, &args).await,
        "settings" => cmd_settings(ctx, chat_id, None).await,
        "mute" => cmd_mute(ctx, chat_id, &args).await,
        "unmute" => cmd_unmute(ctx, chat_id, &args).await,
        "threshold" | "set" => cmd_threshold(ctx, chat_id, &args).await,
        "watch" => cmd_watch(ctx, chat_id, &args).await,
        "watches" => cmd_watch_list(ctx, chat_id).await,
        "unwatch" => cmd_unwatch(ctx, chat_id, &args).await,
        "help" => {
            let html = format::render_help();
            send_text(ctx, chat_id, &html, None).await;
        }
        _ => {
            send_text(
                ctx,
                chat_id,
                "❓ Unknown command. Send /help for available read-only commands.",
                None,
            )
            .await;
        }
    }
}

// =============================================================================
// Inline Callback Router
// =============================================================================

async fn handle_callback(rt: BotRuntime, cb: CallbackQuery) {
    let ctx = &rt.ctx;
    let data = cb.data.as_deref().unwrap_or("").trim();
    let chat_id = cb
        .message
        .as_ref()
        .map(|m| m.chat.id)
        .unwrap_or(ctx.secrets.chat_id);
    let message_id = cb.message.as_ref().map(|m| m.message_id);

    // Fast-path callbacks that provide immediate toast text via answer_callback.
    if data == "noop" || data.is_empty() {
        let _ = ctx.tg.answer_callback(&cb.id, None, false).await;
        return;
    }

    if data == "alerts:toggle" {
        let res = ctx.config.update(|c| {
            c.alerts.enabled = !c.alerts.enabled;
            c.alerts.enabled
        });
        match res {
            Ok(enabled) => {
                let toast = if enabled {
                    "🔔 Alerts enabled"
                } else {
                    "🔕 Alerts disabled"
                };
                let _ = ctx.tg.answer_callback(&cb.id, Some(toast), false).await;
                cmd_settings(ctx, chat_id, message_id).await;
            }
            Err(e) => {
                tracing::warn!("failed toggling alerts: {e}");
                let _ = ctx
                    .tg
                    .answer_callback(&cb.id, Some("Failed saving config"), true)
                    .await;
            }
        }
        return;
    }

    if let Some(mins_raw) = data.strip_prefix("alerts:mute:") {
        let mins = mins_raw.parse::<i64>().unwrap_or(60).clamp(1, 43_200);
        let until = Utc::now().timestamp().saturating_add(mins.saturating_mul(60));
        match ctx.storage.mute_alert("all", Some(until)) {
            Ok(()) => {
                let toast = format!("🔇 All alerts muted for {mins}m");
                let _ = ctx.tg.answer_callback(&cb.id, Some(&toast), false).await;
            }
            Err(e) => {
                tracing::warn!("failed muting all alerts: {e}");
                let _ = ctx
                    .tg
                    .answer_callback(&cb.id, Some("Failed muting alerts"), true)
                    .await;
            }
        }
        return;
    }

    if let Some(rest) = data.strip_prefix("mute:") {
        if let Some((key, mins_raw)) = rest.rsplit_once(':') {
            let mins = mins_raw.parse::<i64>().unwrap_or(60).clamp(1, 43_200);
            let until = Utc::now().timestamp().saturating_add(mins.saturating_mul(60));
            match mute_key_with_aliases(&ctx.storage, key, Some(until)) {
                Ok(()) => {
                    let toast = format!("🔇 Muted {key} for {mins}m");
                    let _ = ctx.tg.answer_callback(&cb.id, Some(&toast), false).await;
                }
                Err(e) => {
                    tracing::warn!("failed muting {key}: {e}");
                    let _ = ctx
                        .tg
                        .answer_callback(&cb.id, Some("Failed muting alert"), true)
                        .await;
                }
            }
        } else {
            let _ = ctx
                .tg
                .answer_callback(&cb.id, Some("Invalid mute payload"), false)
                .await;
        }
        return;
    }

    if data == "dash:stop" {
        {
            let mut guard = rt.dashboards.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(&chat_id);
        }
        let _ = ctx
            .tg
            .answer_callback(&cb.id, Some("⏹ Live dashboard stopped"), false)
            .await;
        if let Some(mid) = message_id {
            if let Some((html, kb)) =
                build_stopped_dashboard_message(ctx, "Live dashboard stopped")
            {
                let _ = ctx.tg.edit_message(chat_id, mid, &html, Some(&kb)).await;
            }
        }
        return;
    }

    if data == "dash:now" {
        let _ = ctx
            .tg
            .answer_callback(&cb.id, Some("🔄 Refreshing…"), false)
            .await;
        let now = Utc::now().timestamp();
        let cfg = ctx.config.get();
        let default_refresh = cfg.telegram.dashboard_refresh_secs.clamp(5, 300) as i64;
        let (refresh_secs, remaining) = {
            let mut guard = rt.dashboards.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(dash) = guard.get_mut(&chat_id) {
                dash.next_refresh_ts = now.saturating_add(dash.refresh_secs.max(5));
                (dash.refresh_secs, dash.expires_ts.saturating_sub(now).max(0))
            } else {
                (default_refresh, 0)
            }
        };
        if let Some(mid) = message_id {
            if remaining > 0 {
                if let Some((html, kb)) =
                    build_live_dashboard_message(ctx, refresh_secs, remaining)
                {
                    let _ = ctx.tg.edit_message(chat_id, mid, &html, Some(&kb)).await;
                }
            } else if let Some((html, kb)) =
                build_stopped_dashboard_message(ctx, "Live dashboard stopped")
            {
                let _ = ctx.tg.edit_message(chat_id, mid, &html, Some(&kb)).await;
            }
        }
        return;
    }

    // For all other callbacks (especially chart rendering, systemd queries, log export),
    // answer the callback concurrently/immediately so Telegram's loading spinner clears right away.
    let toast_hint: Option<&str> = if data.starts_with("chart:") {
        Some("📊 Rendering chart…")
    } else if data.starts_with("log:day:") {
        Some("📄 Exporting CSV…")
    } else {
        None
    };
    let tg_ack = ctx.tg.clone();
    let cb_id = cb.id.clone();
    let toast_owned = toast_hint.map(str::to_string);
    tokio::spawn(async move {
        let _ = tg_ack
            .answer_callback(&cb_id, toast_owned.as_deref(), false)
            .await;
    });

    match data {
        "nav:status" => cmd_status(ctx, chat_id, message_id).await,
        "nav:stress" => cmd_stress(ctx, chat_id, message_id).await,
        "view:status" => cmd_status(ctx, chat_id, None).await,
        "nav:detail" => cmd_detail(ctx, chat_id, message_id).await,
        "view:top" => cmd_top(ctx, chat_id, "cpu", None).await,
        "nav:services" => cmd_services(ctx, chat_id, message_id).await,
        "view:services" => cmd_services(ctx, chat_id, None).await,
        "nav:probes" => cmd_probes(ctx, chat_id, message_id).await,
        "view:probes" => cmd_probes(ctx, chat_id, None).await,
        "nav:disks" => cmd_disks(ctx, chat_id, message_id).await,
        "nav:net" => cmd_net(ctx, chat_id, message_id).await,
        "nav:settings" => cmd_settings(ctx, chat_id, message_id).await,
        "nav:alerts" => cmd_alerts_log(ctx, chat_id, &[], message_id).await,
        "nav:logs" => cmd_getlog_years(ctx, chat_id, message_id).await,
        _ => {
            if let Some(mode) = data.strip_prefix("nav:top:") {
                cmd_top(ctx, chat_id, mode, message_id).await;
            } else if let Some(win_raw) = data.strip_prefix("summary:") {
                if let Some(win) = parse_window(win_raw) {
                    cmd_summary(ctx, chat_id, win, message_id).await;
                }
            } else if let Some(win_raw) = data.strip_prefix("chart:overview:") {
                let win = parse_window(win_raw).unwrap_or(WindowSpec {
                    secs: 86_400,
                    label: "24h".to_string(),
                });
                cmd_overview(ctx, chat_id, win).await;
            } else if let Some(rest) = data.strip_prefix("chart:") {
                if let Some((metric_raw, win_raw)) = rest.rsplit_once(':') {
                    if let Some(metric) = MetricKey::from_str_loose(metric_raw) {
                        let win = parse_window(win_raw).unwrap_or(WindowSpec {
                            secs: 21_600,
                            label: "6h".to_string(),
                        });
                        render_and_send_metric_chart(ctx, chat_id, metric, win).await;
                    }
                }
            } else if let Some(year) = data.strip_prefix("log:year:") {
                cmd_getlog_months(ctx, chat_id, year, message_id).await;
            } else if let Some(rest) = data.strip_prefix("log:month:") {
                if let Some((year, month)) = rest.split_once(':') {
                    cmd_getlog_days(ctx, chat_id, year, month, message_id).await;
                }
            } else if let Some(date_iso) = data.strip_prefix("log:day:") {
                export_and_send_csv_for_date(ctx, chat_id, date_iso).await;
            } else {
                tracing::debug!(callback_data = data, "unhandled callback query");
            }
        }
    }
}

// =============================================================================
// Command & View Implementations
// =============================================================================

async fn cmd_status(ctx: &BotContext, chat_id: i64, edit_msg_id: Option<i64>) {
    let Some(sample) = ctx.collector.latest_sample() else {
        send_or_edit(
            ctx,
            chat_id,
            edit_msg_id,
            "⏳ Collecting initial telemetry sample, please try again in a few seconds.",
            None,
        )
        .await;
        return;
    };
    let host = ctx.collector.host_info();
    let cfg = ctx.config.get();
    let services = ctx.watchers.cached_services();
    let probes = ctx.watchers.cached_probes();
    let forecast = ctx.storage.disk_forecast(7).ok().flatten();

    let (html, kb) =
        format::render_status_card(&host, &sample, &cfg, &services, &probes, forecast.as_ref());
    send_or_edit(ctx, chat_id, edit_msg_id, &html, Some(&kb)).await;
}

async fn cmd_detail(ctx: &BotContext, chat_id: i64, edit_msg_id: Option<i64>) {
    let Some(sample) = ctx.collector.latest_sample() else {
        send_or_edit(
            ctx,
            chat_id,
            edit_msg_id,
            "⏳ Collecting initial telemetry sample...",
            None,
        )
        .await;
        return;
    };
    let host = ctx.collector.host_info();
    let html = format::render_detail_card(&host, &sample);
    let kb = back_refresh_keyboard("nav:detail");
    send_or_edit(ctx, chat_id, edit_msg_id, &html, Some(&kb)).await;
}

async fn cmd_overview(ctx: &BotContext, chat_id: i64, win: WindowSpec) {
    let now_ts = Utc::now().timestamp();
    let cfg = ctx.config.get();
    let host = ctx.collector.host_info();
    let host_label = host_display_name(&host, &cfg).to_string();
    let win_label = win.label.clone();
    let span = win.secs;

    let collector = ctx.collector.clone();
    let storage = ctx.storage.clone();
    let thresholds = cfg.thresholds.clone();
    let host_for_chart = host_label.clone();
    let label_for_chart = win_label.clone();

    let rendered = tokio::task::spawn_blocking(move || {
        let cpu = build_series(&collector, &storage, MetricKey::Cpu, span, now_ts);
        let ram = build_series(&collector, &storage, MetricKey::Ram, span, now_ts);
        let disk_r = build_series(&collector, &storage, MetricKey::DiskRead, span, now_ts);
        let disk_w = build_series(&collector, &storage, MetricKey::DiskWrite, span, now_ts);
        let net_rx = build_series(&collector, &storage, MetricKey::NetRx, span, now_ts);
        let net_tx = build_series(&collector, &storage, MetricKey::NetTx, span, now_ts);
        charts::render_overview_chart(
            &host_for_chart,
            &label_for_chart,
            &cpu,
            &ram,
            &disk_r,
            &disk_w,
            &net_rx,
            &net_tx,
            &thresholds,
        )
    })
    .await;

    match rendered {
        Ok(Ok(png)) => {
            let mut caption = format!(
                "📊 <b>{} — {} System Overview</b>",
                html_escape(&host_label),
                html_escape(&win_label)
            );
            if let Some(s) = ctx.collector.latest_sample() {
                let _ = write!(
                    caption,
                    "\n<i>Now: CPU {:.1}% · RAM {:.1}% · Disk {:.1}% · Load {:.2}</i>",
                    s.cpu.total_pct, s.mem.used_pct, s.disk_root_pct, s.load.one
                );
            }
            let kb = overview_timeframe_keyboard();
            if let Err(e) = ctx
                .tg
                .send_photo_png(
                    chat_id,
                    png,
                    &format!("overview-{win_label}.png"),
                    Some(&caption),
                    Some(&kb),
                )
                .await
            {
                tracing::warn!(chat_id, "failed sending overview PNG: {e}");
                send_text(
                    ctx,
                    chat_id,
                    &format!("⚠️ Failed sending overview chart: {}", html_escape(&e.to_string())),
                    None,
                )
                .await;
            }
        }
        Ok(Err(e)) => {
            tracing::warn!("overview PNG render failed: {e}");
            send_text(
                ctx,
                chat_id,
                &format!("⚠️ Failed rendering overview chart: {}", html_escape(&e.to_string())),
                None,
            )
            .await;
        }
        Err(e) => {
            tracing::warn!("overview render task panicked/cancelled: {e}");
        }
    }
}

async fn cmd_chart(ctx: &BotContext, chat_id: i64, args: &[String]) {
    if args.is_empty() {
        let codes = MetricKey::all_codes().join(", ");
        let html = format!(
            "📊 <b>Usage:</b> <code>/chart &lt;metric&gt; [15m|1h|6h|24h|7d|30d]</code>\n\
             <b>Metrics:</b> <code>{codes}</code>\n\
             <i>Example:</i> <code>/chart cpu 6h</code>"
        );
        send_text(ctx, chat_id, &html, None).await;
        return;
    }

    let Some(metric) = MetricKey::from_str_loose(&args[0]) else {
        let codes = MetricKey::all_codes().join(", ");
        let html = format!(
            "⚠️ Unknown metric <code>{}</code>.\n<b>Valid metrics:</b> <code>{codes}</code>",
            html_escape(&args[0])
        );
        send_text(ctx, chat_id, &html, None).await;
        return;
    };

    let win = if let Some(raw_win) = args.get(1) {
        match parse_window(raw_win) {
            Some(w) => w,
            None => {
                send_text(
                    ctx,
                    chat_id,
                    "⚠️ Invalid timeframe. Try <code>15m</code>, <code>1h</code>, <code>6h</code>, <code>24h</code>, <code>7d</code>, or <code>30d</code>.",
                    None,
                )
                .await;
                return;
            }
        }
    } else {
        WindowSpec {
            secs: 21_600,
            label: "6h".to_string(),
        }
    };

    render_and_send_metric_chart(ctx, chat_id, metric, win).await;
}

async fn render_and_send_metric_chart(
    ctx: &BotContext,
    chat_id: i64,
    metric: MetricKey,
    win: WindowSpec,
) {
    let now_ts = Utc::now().timestamp();
    let cfg = ctx.config.get();
    let host = ctx.collector.host_info();
    let host_label = host_display_name(&host, &cfg).to_string();
    let threshold = threshold_for_metric(metric, &cfg, host.cpu_cores);

    let collector = ctx.collector.clone();
    let storage = ctx.storage.clone();
    let win_label = win.label.clone();
    let span = win.secs;
    let host_for_chart = host_label.clone();
    let label_for_chart = win_label.clone();

    let rendered = tokio::task::spawn_blocking(move || {
        let points = build_series(&collector, &storage, metric, span, now_ts);
        let count = points.len();
        let png = charts::render_metric_chart(
            metric,
            &points,
            threshold,
            &label_for_chart,
            &host_for_chart,
        )?;
        Ok::<(Vec<u8>, usize), anyhow::Error>((png, count))
    })
    .await;

    match rendered {
        Ok(Ok((png, count))) => {
            let caption = format!(
                "📈 <b>{} — {}</b> (<code>{}</code> • {} pts)",
                html_escape(&host_label),
                html_escape(metric.label()),
                html_escape(&win_label),
                count
            );
            let kb = chart_timeframe_keyboard(metric.code());
            if let Err(e) = ctx
                .tg
                .send_photo_png(
                    chat_id,
                    png,
                    &format!("chart-{}-{win_label}.png", metric.code()),
                    Some(&caption),
                    Some(&kb),
                )
                .await
            {
                tracing::warn!(chat_id, metric = metric.code(), "failed sending chart PNG: {e}");
                send_text(
                    ctx,
                    chat_id,
                    &format!("⚠️ Failed sending chart: {}", html_escape(&e.to_string())),
                    None,
                )
                .await;
            }
        }
        Ok(Err(e)) => {
            tracing::warn!(metric = metric.code(), "metric chart render failed: {e}");
            send_text(
                ctx,
                chat_id,
                &format!("⚠️ Failed rendering chart: {}", html_escape(&e.to_string())),
                None,
            )
            .await;
        }
        Err(e) => {
            tracing::warn!("chart render task failed: {e}");
        }
    }
}

async fn cmd_dashboard(rt: &BotRuntime, chat_id: i64, args: &[String]) {
    let ctx = &rt.ctx;
    if let Some(arg) = args.first() {
        let low = arg.to_ascii_lowercase();
        if low == "off" || low == "stop" {
            let removed = {
                let mut guard = rt.dashboards.lock().unwrap_or_else(|e| e.into_inner());
                guard.remove(&chat_id)
            };
            if let Some(dash) = removed {
                if let Some((html, kb)) =
                    build_stopped_dashboard_message(ctx, "Live dashboard stopped")
                {
                    let _ = ctx
                        .tg
                        .edit_message(dash.chat_id, dash.message_id, &html, Some(&kb))
                        .await;
                }
                send_text(ctx, chat_id, "⏹ Live dashboard stopped.", None).await;
            } else {
                send_text(ctx, chat_id, "ℹ️ No active live dashboard in this chat.", None).await;
            }
            return;
        }
    }

    let cfg = ctx.config.get();
    let refresh_secs = cfg.telegram.dashboard_refresh_secs.clamp(5, 300) as i64;
    let duration_secs = cfg.telegram.dashboard_duration_secs.clamp(30, 3600) as i64;

    let Some((html, kb)) = build_live_dashboard_message(ctx, refresh_secs, duration_secs) else {
        send_text(
            ctx,
            chat_id,
            "⏳ Collecting initial telemetry sample, please try again shortly.",
            None,
        )
        .await;
        return;
    };

    match ctx.tg.send_message(chat_id, &html, Some(&kb)).await {
        Ok(message_id) => {
            let now = Utc::now().timestamp();
            let dash = LiveDashboard {
                chat_id,
                message_id,
                expires_ts: now.saturating_add(duration_secs),
                next_refresh_ts: now.saturating_add(refresh_secs),
                refresh_secs,
            };
            let mut guard = rt.dashboards.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(chat_id, dash);
        }
        Err(e) => {
            tracing::warn!(chat_id, "failed starting live dashboard: {e}");
        }
    }
}

fn build_live_dashboard_message(
    ctx: &BotContext,
    refresh_secs: i64,
    remaining_secs: i64,
) -> Option<(String, Value)> {
    let sample = ctx.collector.latest_sample()?;
    let host = ctx.collector.host_info();
    let cfg = ctx.config.get();
    let services = ctx.watchers.cached_services();
    let probes = ctx.watchers.cached_probes();
    let forecast = ctx.storage.disk_forecast(7).ok().flatten();

    let (mut html, _) =
        format::render_status_card(&host, &sample, &cfg, &services, &probes, forecast.as_ref());

    let rem_str = format_uptime(remaining_secs as f64);
    let _ = write!(
        html,
        "\n\n📡 <i>Live dashboard • every {}s • {} left</i>",
        refresh_secs, rem_str
    );

    let kb = json!({
        "inline_keyboard": [[
            { "text": "⏹ Stop", "callback_data": "dash:stop" },
            { "text": "🔄 Now",  "callback_data": "dash:now" }
        ]]
    });

    Some((html, kb))
}

fn build_stopped_dashboard_message(ctx: &BotContext, note: &str) -> Option<(String, Value)> {
    let sample = ctx.collector.latest_sample()?;
    let host = ctx.collector.host_info();
    let cfg = ctx.config.get();
    let services = ctx.watchers.cached_services();
    let probes = ctx.watchers.cached_probes();
    let forecast = ctx.storage.disk_forecast(7).ok().flatten();

    let (mut html, kb) =
        format::render_status_card(&host, &sample, &cfg, &services, &probes, forecast.as_ref());
    let _ = write!(html, "\n\n⏹ <i>{}</i>", html_escape(note));
    Some((html, kb))
}

async fn cmd_top(ctx: &BotContext, chat_id: i64, mode: &str, edit_msg_id: Option<i64>) {
    let limit = ctx.config.get().telegram.top_processes.clamp(3, 25);
    let (html, kb) = match mode.trim().to_ascii_lowercase().as_str() {
        "mem" | "ram" => {
            let procs = ctx.collector.top_processes(true, limit);
            format::render_top_procs(&procs, "mem")
        }
        "group" | "gcpu" | "group_cpu" => {
            let groups = ctx.collector.grouped_processes(false, limit);
            format::render_top_groups(&groups, "cpu")
        }
        "gmem" | "gram" | "group_mem" => {
            let groups = ctx.collector.grouped_processes(true, limit);
            format::render_top_groups(&groups, "mem")
        }
        _ => {
            let procs = ctx.collector.top_processes(false, limit);
            format::render_top_procs(&procs, "cpu")
        }
    };
    send_or_edit(ctx, chat_id, edit_msg_id, &html, Some(&kb)).await;
}

async fn cmd_disks(ctx: &BotContext, chat_id: i64, edit_msg_id: Option<i64>) {
    let mounts = ctx.collector.disk_mounts();
    let devices = ctx.collector.disk_devices();
    let forecast = ctx.storage.disk_forecast(7).ok().flatten();
    let html = format::render_disks(&mounts, &devices, forecast.as_ref());
    let kb = back_refresh_keyboard("nav:disks");
    send_or_edit(ctx, chat_id, edit_msg_id, &html, Some(&kb)).await;
}

async fn cmd_net(ctx: &BotContext, chat_id: i64, edit_msg_id: Option<i64>) {
    let Some(sample) = ctx.collector.latest_sample() else {
        send_or_edit(
            ctx,
            chat_id,
            edit_msg_id,
            "⏳ Collecting initial telemetry sample...",
            None,
        )
        .await;
        return;
    };
    let ifaces = ctx.collector.net_interfaces();
    let html = format::render_net(&sample, &ifaces);
    let kb = back_refresh_keyboard("nav:net");
    send_or_edit(ctx, chat_id, edit_msg_id, &html, Some(&kb)).await;
}

async fn cmd_listening(ctx: &BotContext, chat_id: i64) {
    let collector = ctx.collector.clone();
    let sockets = tokio::task::spawn_blocking(move || collector.listening_sockets())
        .await
        .unwrap_or_default();
    let html = format::render_listening(&sockets);
    send_text(ctx, chat_id, &html, None).await;
}

async fn cmd_conns(ctx: &BotContext, chat_id: i64) {
    let collector = ctx.collector.clone();
    let conns = tokio::task::spawn_blocking(move || collector.established_conns())
        .await
        .unwrap_or_default();
    let html = format::render_conns(&conns);
    send_text(ctx, chat_id, &html, None).await;
}

async fn cmd_uptime(ctx: &BotContext, chat_id: i64) {
    let host = ctx.collector.host_info();
    let cfg = ctx.config.get();
    let label = html_escape(host_display_name(&host, &cfg));
    let boot = chrono::DateTime::<Utc>::from_timestamp(host.boot_time_unix, 0)
        .map(|dt| dt.with_timezone(&Local).format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| "unknown".to_string());

    let html = if let Some(s) = ctx.collector.latest_sample() {
        format!(
            "⏱ <b>Uptime — {label}</b>\n\
             • <b>Up:</b> <code>{}</code>\n\
             • <b>Booted:</b> <code>{}</code>\n\
             • <b>Load:</b> <code>{:.2} / {:.2} / {:.2}</code> ({} cores)\n\
             • <b>Kernel:</b> <code>{}</code> ({})",
            format_uptime(s.uptime_secs),
            html_escape(&boot),
            s.load.one,
            s.load.five,
            s.load.fifteen,
            host.cpu_cores,
            html_escape(&host.kernel),
            html_escape(&host.arch)
        )
    } else {
        format!(
            "⏱ <b>Uptime — {label}</b>\n• <b>Booted:</b> <code>{}</code>\n• <b>Kernel:</b> <code>{}</code>",
            html_escape(&boot),
            html_escape(&host.kernel)
        )
    };
    send_text(ctx, chat_id, &html, None).await;
}

async fn cmd_services(ctx: &BotContext, chat_id: i64, edit_msg_id: Option<i64>) {
    let cfg = ctx.config.get();
    let mut services =
        Vec::with_capacity(cfg.watchers.system_services.len() + cfg.watchers.user_services.len());
    for unit in &cfg.watchers.system_services {
        services.push(watchers::query_systemd_unit(unit, ServiceScope::System).await);
    }
    for unit in &cfg.watchers.user_services {
        services.push(watchers::query_systemd_unit(unit, ServiceScope::User).await);
    }
    let (failed_sys, failed_user) = tokio::join!(
        watchers::list_failed_units(ServiceScope::System),
        watchers::list_failed_units(ServiceScope::User),
    );
    let html = format::render_services(&services, &failed_sys, &failed_user);
    let kb = back_refresh_keyboard("nav:services");
    send_or_edit(ctx, chat_id, edit_msg_id, &html, Some(&kb)).await;
}

async fn cmd_service_single(ctx: &BotContext, chat_id: i64, args: &[String]) {
    let Some(unit) = args.first() else {
        send_text(
            ctx,
            chat_id,
            "🧩 <b>Usage:</b> <code>/service &lt;unit&gt;</code>\n<i>Example:</i> <code>/service ssh.service</code>",
            None,
        )
        .await;
        return;
    };

    if let Err(e) = watchers::validate_unit_name(unit) {
        send_text(
            ctx,
            chat_id,
            &format!("⚠️ Invalid unit name: {}", html_escape(&e.to_string())),
            None,
        )
        .await;
        return;
    }

    let mut st: ServiceStatus = watchers::query_systemd_unit(unit, ServiceScope::System).await;
    if st.load_state == "not-found" || st.load_state == "unavailable" {
        let user_st = watchers::query_systemd_unit(unit, ServiceScope::User).await;
        if user_st.load_state != "not-found" && user_st.load_state != "unavailable" {
            st = user_st;
        }
    }

    let icon = if st.is_healthy() {
        "🟢"
    } else if st.load_state == "not-found" {
        "⚪"
    } else {
        "🔴"
    };

    let mut html = format!(
        "{icon} <b>Service: <code>{}</code></b> <i>(read-only)</i>\n\
         • <b>Scope:</b> <code>{}</code>\n\
         • <b>Load:</b> <code>{}</code>\n\
         • <b>State:</b> <b>{} / {}</b>",
        html_escape(&st.name),
        st.scope.as_str(),
        html_escape(&st.load_state),
        html_escape(&st.active_state),
        html_escape(&st.sub_state),
    );

    if let Some(pid) = st.main_pid {
        let _ = write!(html, "\n• <b>Main PID:</b> <code>{pid}</code>");
    }
    if let Some(mem) = st.memory_bytes {
        let _ = write!(html, "\n• <b>Memory:</b> <code>{}</code>", format::format_bytes(mem));
    }
    if let Some(restarts) = st.restarts {
        let _ = write!(html, "\n• <b>Restarts:</b> <code>{restarts}</code>");
    }

    send_text(ctx, chat_id, &html, None).await;
}

async fn cmd_failed(ctx: &BotContext, chat_id: i64) {
    let (failed_sys, failed_user) = tokio::join!(
        watchers::list_failed_units(ServiceScope::System),
        watchers::list_failed_units(ServiceScope::User),
    );

    let mut out = String::from("🧩 <b>Failed Systemd Units</b> <i>(read-only)</i>\n");
    if failed_sys.is_empty() && failed_user.is_empty() {
        out.push_str("✅ No failed system or user units detected.");
    } else {
        if !failed_sys.is_empty() {
            let list: Vec<String> = failed_sys.iter().take(25).map(|u| html_escape(u)).collect();
            let _ = writeln!(
                out,
                "\n🔴 <b>System ({}):</b>\n<code>{}</code>",
                failed_sys.len(),
                list.join("\n")
            );
        }
        if !failed_user.is_empty() {
            let list: Vec<String> = failed_user.iter().take(25).map(|u| html_escape(u)).collect();
            let _ = writeln!(
                out,
                "\n🟠 <b>User (--user) ({}):</b>\n<code>{}</code>",
                failed_user.len(),
                list.join("\n")
            );
        }
    }
    send_text(ctx, chat_id, out.trim_end(), None).await;
}

async fn cmd_probes(ctx: &BotContext, chat_id: i64, edit_msg_id: Option<i64>) {
    let cfg = ctx.config.get();
    let results = if cfg.watchers.probes.is_empty() {
        ctx.watchers.cached_probes()
    } else {
        let mut handles = Vec::with_capacity(cfg.watchers.probes.len());
        for p in cfg.watchers.probes {
            let client = ctx.http.clone();
            handles.push(tokio::spawn(async move {
                watchers::run_probe(&client, &p).await
            }));
        }
        let mut live = Vec::with_capacity(handles.len());
        for h in handles {
            if let Ok(res) = h.await {
                live.push(res);
            }
        }
        live
    };

    let html = format::render_probes(&results);
    let kb = back_refresh_keyboard("nav:probes");
    send_or_edit(ctx, chat_id, edit_msg_id, &html, Some(&kb)).await;
}

async fn cmd_journal(ctx: &BotContext, chat_id: i64, args: &[String]) {
    let Some(unit) = args.first() else {
        send_text(
            ctx,
            chat_id,
            "📜 <b>Usage:</b> <code>/journal &lt;unit&gt; [lines]</code>\n<i>Example:</i> <code>/journal ssh.service 30</code>",
            None,
        )
        .await;
        return;
    };

    if let Err(e) = watchers::validate_unit_name(unit) {
        send_text(
            ctx,
            chat_id,
            &format!("⚠️ Invalid unit name: {}", html_escape(&e.to_string())),
            None,
        )
        .await;
        return;
    }

    let lines = args
        .get(1)
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(30)
        .clamp(1, 100);

    let (scope_used, log_res) = match watchers::read_journal(unit, ServiceScope::System, lines).await
    {
        Ok(out) if !out.trim().is_empty() => (ServiceScope::System, Ok(out)),
        sys_res => match watchers::read_journal(unit, ServiceScope::User, lines).await {
            Ok(user_out) if !user_out.trim().is_empty() => (ServiceScope::User, Ok(user_out)),
            Ok(_) => (ServiceScope::System, sys_res),
            Err(user_err) => {
                if let Ok(sys_out) = sys_res {
                    (ServiceScope::System, Ok(sys_out))
                } else {
                    (ServiceScope::User, Err(user_err))
                }
            }
        },
    };

    match log_res {
        Ok(raw) if !raw.trim().is_empty() => {
            let header = format!(
                "📜 <b>Journal: <code>{}</code></b> [{} • last {} lines]\n",
                html_escape(unit),
                scope_used.as_str(),
                lines
            );
            let html = format_truncated_pre_tail(&header, raw.trim(), TELEGRAM_MAX_HTML_CHARS);
            send_text(ctx, chat_id, &html, None).await;
        }
        Ok(_) => {
            send_text(
                ctx,
                chat_id,
                &format!(
                    "📜 <b>Journal: <code>{}</code></b>\n<i>No journal entries found in system or user journal.</i>",
                    html_escape(unit)
                ),
                None,
            )
            .await;
        }
        Err(e) => {
            send_text(
                ctx,
                chat_id,
                &format!(
                    "⚠️ Could not read journal for <code>{}</code>: {}",
                    html_escape(unit),
                    html_escape(&e.to_string())
                ),
                None,
            )
            .await;
        }
    }
}

async fn cmd_updates(ctx: &BotContext, chat_id: i64) {
    match watchers::check_apt_updates().await {
        Ok((0, _)) => {
            send_text(
                ctx,
                chat_id,
                "📦 <b>APT Updates</b> <i>(read-only)</i>\n✅ All installed packages are up to date.",
                None,
            )
            .await;
        }
        Ok((total, pkgs)) => {
            let mut html = format!(
                "📦 <b>APT Updates</b> <i>(read-only)</i>\n<b>{total}</b> upgradable package(s):\n<pre>{}</pre>",
                html_escape(&pkgs.join("\n"))
            );
            if total > pkgs.len() {
                let _ = write!(html, "\n<i>… and {} more</i>", total - pkgs.len());
            }
            send_text(ctx, chat_id, &html, None).await;
        }
        Err(e) => {
            send_text(
                ctx,
                chat_id,
                &format!(
                    "⚠️ Could not check APT updates: {}",
                    html_escape(&e.to_string())
                ),
                None,
            )
            .await;
        }
    }
}

async fn cmd_summary(ctx: &BotContext, chat_id: i64, win: WindowSpec, edit_msg_id: Option<i64>) {
    let now_ts = Utc::now().timestamp();
    let since_ts = now_ts.saturating_sub(win.secs);
    let cfg = ctx.config.get();
    let host = ctx.collector.host_info();
    let host_label = host_display_name(&host, &cfg).to_string();

    let storage_c = ctx.storage.clone();
    let host_c = host.clone();
    let cfg_c = cfg.clone();
    let analytics = tokio::task::spawn_blocking(move || {
        storage_c.analyze_window(since_ts, Some(now_ts), &host_c, &cfg_c)
    })
    .await
    .ok()
    .and_then(|r| r.ok())
    .unwrap_or_default();

    let (html, kb) = format::render_analytics_summary(&analytics, &host_label);
    send_or_edit(ctx, chat_id, edit_msg_id, &html, Some(&kb)).await;
}

async fn cmd_stress(ctx: &BotContext, chat_id: i64, edit_msg_id: Option<i64>) {
    let Some(sample) = ctx.collector.latest_sample() else {
        send_text(ctx, chat_id, "⏳ Collecting initial telemetry sample...", None).await;
        return;
    };
    let host = ctx.collector.host_info();
    let cfg = ctx.config.get();
    let win_secs = (cfg.alerts.stress_window_mins.max(1) as i64).saturating_mul(60);
    let ring = ctx
        .collector
        .ring_samples(sample.ts.saturating_sub(win_secs));
    let rolling = compute_ring_rolling_stress(&ring, sample.ts, win_secs, host.cpu_cores)
        .unwrap_or_else(|| compute_stress_from_sample(&sample, host.cpu_cores));

    let now_ts = Utc::now().timestamp();
    let since_24h = now_ts.saturating_sub(86_400);
    let storage_c = ctx.storage.clone();
    let host_c = host.clone();
    let cfg_c = cfg.clone();
    let analytics_24h = tokio::task::spawn_blocking(move || {
        storage_c.analyze_window(since_24h, Some(now_ts), &host_c, &cfg_c)
    })
    .await
    .ok()
    .and_then(|r| r.ok())
    .unwrap_or_default();

    let (html, kb) = format::render_stress_card(&host, &sample, &rolling, &analytics_24h, &cfg);
    send_or_edit(ctx, chat_id, edit_msg_id, &html, Some(&kb)).await;
}

async fn cmd_health(ctx: &BotContext, chat_id: i64) {
    let Some(sample) = ctx.collector.latest_sample() else {
        send_text(ctx, chat_id, "⏳ Collecting initial telemetry sample...", None).await;
        return;
    };
    let host = ctx.collector.host_info();
    let cfg = ctx.config.get();
    let services = ctx.watchers.cached_services();
    let probes = ctx.watchers.cached_probes();
    let win_secs = (cfg.alerts.stress_window_mins.max(1) as i64).saturating_mul(60);
    let ring = ctx
        .collector
        .ring_samples(sample.ts.saturating_sub(win_secs));
    let rolling = compute_ring_rolling_stress(&ring, sample.ts, win_secs, host.cpu_cores)
        .unwrap_or_else(|| compute_stress_from_sample(&sample, host.cpu_cores));

    let storage_c = ctx.storage.clone();
    let host_c = host.clone();
    let cfg_c = cfg.clone();
    let baseline = tokio::task::spawn_blocking(move || {
        storage_c.compute_rolling_baseline(&host_c, &cfg_c)
    })
    .await
    .ok()
    .and_then(|r| r.ok());

    let html = format::render_health_calibrated(
        &host,
        &sample,
        &rolling,
        baseline.as_ref(),
        &cfg,
        &services,
        &probes,
    );
    send_text(ctx, chat_id, &html, None).await;
}

async fn cmd_alerts_log(
    ctx: &BotContext,
    chat_id: i64,
    args: &[String],
    edit_msg_id: Option<i64>,
) {
    let limit = args
        .first()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(15)
        .clamp(1, 50);

    let events = ctx.storage.recent_alert_events(limit).unwrap_or_default();
    let html = format::render_alerts_log(&events);
    let kb = json!({
        "inline_keyboard": [[
            { "text": "⚙️ Settings", "callback_data": "nav:settings" },
            { "text": "⬅️ Status",   "callback_data": "nav:status" }
        ]]
    });
    send_or_edit(ctx, chat_id, edit_msg_id, &html, Some(&kb)).await;
}

async fn cmd_db(ctx: &BotContext, chat_id: i64) {
    match ctx.storage.stats() {
        Ok(stats) => {
            let html = format::render_db_stats(&stats);
            send_text(ctx, chat_id, &html, None).await;
        }
        Err(e) => {
            send_text(
                ctx,
                chat_id,
                &format!("⚠️ Failed reading DB stats: {}", html_escape(&e.to_string())),
                None,
            )
            .await;
        }
    }
}

async fn cmd_export_latest(ctx: &BotContext, chat_id: i64) {
    let today = Local::now().format("%Y-%m-%d").to_string();
    let yesterday = (Local::now() - ChronoDuration::days(1))
        .format("%Y-%m-%d")
        .to_string();

    if let Ok(Some(csv)) = ctx.storage.export_csv_for_date(&today) {
        send_csv_document(ctx, chat_id, &today, csv).await;
        return;
    }
    if let Ok(Some(csv)) = ctx.storage.export_csv_for_date(&yesterday) {
        send_csv_document(ctx, chat_id, &yesterday, csv).await;
        return;
    }
    if let Ok(dates) = ctx.storage.available_dates() {
        if let Some(latest_date) = dates.first() {
            export_and_send_csv_for_date(ctx, chat_id, latest_date).await;
            return;
        }
    }

    send_text(
        ctx,
        chat_id,
        "ℹ️ No telemetry history recorded in SQLite yet.",
        None,
    )
    .await;
}

async fn cmd_export(ctx: &BotContext, chat_id: i64, args: &[String]) {
    let Some(date_iso) = args.first() else {
        cmd_export_latest(ctx, chat_id).await;
        return;
    };
    export_and_send_csv_for_date(ctx, chat_id, date_iso).await;
}

async fn export_and_send_csv_for_date(ctx: &BotContext, chat_id: i64, date_iso: &str) {
    let date_owned = date_iso.trim().to_string();
    let storage = ctx.storage.clone();
    let date_for_task = date_owned.clone();

    let res = tokio::task::spawn_blocking(move || storage.export_csv_for_date(&date_for_task))
        .await;

    match res {
        Ok(Ok(Some(csv))) => send_csv_document(ctx, chat_id, &date_owned, csv).await,
        Ok(Ok(None)) => {
            send_text(
                ctx,
                chat_id,
                &format!(
                    "ℹ️ No telemetry rows found for <code>{}</code>.",
                    html_escape(&date_owned)
                ),
                None,
            )
            .await;
        }
        Ok(Err(e)) => {
            send_text(
                ctx,
                chat_id,
                &format!(
                    "⚠️ Export failed: {}\n<i>Use format</i> <code>/export YYYY-MM-DD</code>",
                    html_escape(&e.to_string())
                ),
                None,
            )
            .await;
        }
        Err(e) => {
            tracing::warn!("CSV export task failed: {e}");
        }
    }
}

async fn send_csv_document(ctx: &BotContext, chat_id: i64, date_iso: &str, csv: String) {
    let rows = csv.lines().count().saturating_sub(1);
    let host = ctx.collector.host_info();
    let cfg = ctx.config.get();
    let label = host_display_name(&host, &cfg);
    let caption = format!(
        "📄 <b>{} — Telemetry CSV ({})</b>\n<i>{} rows exported</i>",
        html_escape(label),
        html_escape(date_iso),
        rows
    );
    let filename = format!("sysmon-{date_iso}.csv");
    if let Err(e) = ctx
        .tg
        .send_document_bytes(
            chat_id,
            csv.into_bytes(),
            &filename,
            "text/csv",
            Some(&caption),
        )
        .await
    {
        tracing::warn!(chat_id, date = date_iso, "failed sending CSV document: {e}");
        send_text(
            ctx,
            chat_id,
            &format!("⚠️ Failed sending CSV file: {}", html_escape(&e.to_string())),
            None,
        )
        .await;
    }
}

// =============================================================================
// Interactive /getlog Date Browser (Year -> Month -> Day)
// =============================================================================

async fn cmd_getlog_years(ctx: &BotContext, chat_id: i64, edit_msg_id: Option<i64>) {
    let dates = ctx.storage.available_dates().unwrap_or_default();
    if dates.is_empty() {
        send_or_edit(
            ctx,
            chat_id,
            edit_msg_id,
            "📁 <b>Telemetry Archive</b>\n<i>No persisted daily logs available yet.</i>",
            None,
        )
        .await;
        return;
    }

    let years = group_dates_by_year(&dates);
    let mut rows: Vec<Vec<Value>> = Vec::new();
    let mut current_row = Vec::new();
    for (year, count) in years.into_iter().rev() {
        current_row.push(json!({
            "text": format!("📅 {year} ({count}d)"),
            "callback_data": format!("log:year:{year}")
        }));
        if current_row.len() == 2 {
            rows.push(std::mem::take(&mut current_row));
        }
    }
    if !current_row.is_empty() {
        rows.push(current_row);
    }
    rows.push(vec![json!({ "text": "⬅️ Status", "callback_data": "nav:status" })]);

    let kb = json!({ "inline_keyboard": rows });
    let html = format!(
        "📁 <b>Telemetry CSV Archive</b>\n<i>{} day(s) available. Select a year:</i>",
        dates.len()
    );
    send_or_edit(ctx, chat_id, edit_msg_id, &html, Some(&kb)).await;
}

async fn cmd_getlog_months(ctx: &BotContext, chat_id: i64, year: &str, edit_msg_id: Option<i64>) {
    let dates = ctx.storage.available_dates().unwrap_or_default();
    let months = group_dates_by_month(&dates, year);
    if months.is_empty() {
        cmd_getlog_years(ctx, chat_id, edit_msg_id).await;
        return;
    }

    let mut rows: Vec<Vec<Value>> = Vec::new();
    let mut current_row = Vec::new();
    for (month, count) in months.into_iter().rev() {
        let label = format!("{} ({count}d)", month_short_name(&month));
        current_row.push(json!({
            "text": label,
            "callback_data": format!("log:month:{year}:{month}")
        }));
        if current_row.len() == 3 {
            rows.push(std::mem::take(&mut current_row));
        }
    }
    if !current_row.is_empty() {
        rows.push(current_row);
    }
    rows.push(vec![
        json!({ "text": "⬅️ Years", "callback_data": "nav:logs" }),
        json!({ "text": "🏠 Status", "callback_data": "nav:status" }),
    ]);

    let kb = json!({ "inline_keyboard": rows });
    let html = format!(
        "📁 <b>Telemetry Archive — {}</b>\n<i>Select a month:</i>",
        html_escape(year)
    );
    send_or_edit(ctx, chat_id, edit_msg_id, &html, Some(&kb)).await;
}

async fn cmd_getlog_days(
    ctx: &BotContext,
    chat_id: i64,
    year: &str,
    month: &str,
    edit_msg_id: Option<i64>,
) {
    let dates = ctx.storage.available_dates().unwrap_or_default();
    let days = filter_dates_for_month(&dates, year, month);
    if days.is_empty() {
        cmd_getlog_months(ctx, chat_id, year, edit_msg_id).await;
        return;
    }

    let mut rows: Vec<Vec<Value>> = Vec::new();
    let mut current_row = Vec::new();
    for date_iso in &days {
        let day_label = date_iso.rsplit_once('-').map(|(_, d)| d).unwrap_or(date_iso);
        current_row.push(json!({
            "text": day_label,
            "callback_data": format!("log:day:{date_iso}")
        }));
        if current_row.len() == 5 {
            rows.push(std::mem::take(&mut current_row));
        }
    }
    if !current_row.is_empty() {
        rows.push(current_row);
    }
    rows.push(vec![
        json!({ "text": "⬅️ Months", "callback_data": format!("log:year:{year}") }),
        json!({ "text": "🏠 Status", "callback_data": "nav:status" }),
    ]);

    let kb = json!({ "inline_keyboard": rows });
    let html = format!(
        "📁 <b>Telemetry Archive — {}-{}</b>\n<i>Tap a day to download its CSV export:</i>",
        html_escape(year),
        html_escape(month)
    );
    send_or_edit(ctx, chat_id, edit_msg_id, &html, Some(&kb)).await;
}

fn group_dates_by_year(dates: &[String]) -> BTreeMap<String, usize> {
    let mut map = BTreeMap::new();
    for d in dates {
        if let Some((y, _)) = d.split_once('-') {
            if y.len() == 4 {
                *map.entry(y.to_string()).or_insert(0) += 1;
            }
        }
    }
    map
}

fn group_dates_by_month(dates: &[String], year: &str) -> BTreeMap<String, usize> {
    let mut map = BTreeMap::new();
    let prefix = format!("{year}-");
    for d in dates {
        if let Some(rest) = d.strip_prefix(&prefix) {
            if let Some((m, _)) = rest.split_once('-') {
                if m.len() == 2 {
                    *map.entry(m.to_string()).or_insert(0) += 1;
                }
            }
        }
    }
    map
}

fn filter_dates_for_month(dates: &[String], year: &str, month: &str) -> Vec<String> {
    let prefix = format!("{year}-{month}-");
    dates
        .iter()
        .filter(|d| d.starts_with(&prefix))
        .cloned()
        .collect()
}

fn month_short_name(mm: &str) -> &'static str {
    match mm {
        "01" => "Jan",
        "02" => "Feb",
        "03" => "Mar",
        "04" => "Apr",
        "05" => "May",
        "06" => "Jun",
        "07" => "Jul",
        "08" => "Aug",
        "09" => "Sep",
        "10" => "Oct",
        "11" => "Nov",
        "12" => "Dec",
        _ => "Mon",
    }
}

// =============================================================================
// Monitor-Internal Preferences (Alerts, Mute, Thresholds, Watches)
// =============================================================================

async fn cmd_settings(ctx: &BotContext, chat_id: i64, edit_msg_id: Option<i64>) {
    let cfg = ctx.config.get();
    let watches = ctx.storage.list_watches(Some(chat_id)).unwrap_or_default();
    let (html, kb) = format::render_settings(&cfg, &watches);
    send_or_edit(ctx, chat_id, edit_msg_id, &html, Some(&kb)).await;
}

async fn cmd_alerts(ctx: &BotContext, chat_id: i64, args: &[String]) {
    let Some(sub) = args.first().map(|s| s.to_ascii_lowercase()) else {
        cmd_settings(ctx, chat_id, None).await;
        return;
    };

    match sub.as_str() {
        "on" | "enable" | "enabled" => match ctx.config.update(|c| c.alerts.enabled = true) {
            Ok(()) => {
                send_text(ctx, chat_id, "🔔 Alerts are now <b>ENABLED</b>.", None).await;
                cmd_settings(ctx, chat_id, None).await;
            }
            Err(e) => {
                send_text(
                    ctx,
                    chat_id,
                    &format!("⚠️ Failed updating config: {}", html_escape(&e.to_string())),
                    None,
                )
                .await;
            }
        },
        "off" | "disable" | "disabled" => match ctx.config.update(|c| c.alerts.enabled = false) {
            Ok(()) => {
                send_text(ctx, chat_id, "🔕 Alerts are now <b>DISABLED</b>.", None).await;
                cmd_settings(ctx, chat_id, None).await;
            }
            Err(e) => {
                send_text(
                    ctx,
                    chat_id,
                    &format!("⚠️ Failed updating config: {}", html_escape(&e.to_string())),
                    None,
                )
                .await;
            }
        },
        "status" => cmd_settings(ctx, chat_id, None).await,
        "log" => cmd_alerts_log(ctx, chat_id, &args[1..], None).await,
        _ => {
            send_text(
                ctx,
                chat_id,
                "⚙️ <b>Usage:</b> <code>/alerts [on|off|status|log]</code>",
                None,
            )
            .await;
        }
    }
}

async fn cmd_mute(ctx: &BotContext, chat_id: i64, args: &[String]) {
    let (metric, mins): (String, i64) = match args.len() {
        0 => ("all".to_string(), 60),
        1 => {
            if let Ok(m) = args[0].parse::<i64>() {
                ("all".to_string(), m)
            } else {
                (args[0].trim().to_ascii_lowercase(), 60)
            }
        }
        _ => {
            let Ok(m) = args[1].parse::<i64>() else {
                send_text(
                    ctx,
                    chat_id,
                    "⚠️ Invalid minutes. <b>Usage:</b> <code>/mute &lt;metric|all&gt; [minutes]</code>",
                    None,
                )
                .await;
                return;
            };
            (args[0].trim().to_ascii_lowercase(), m)
        }
    };

    if mins <= 0 || mins > 43_200 {
        send_text(
            ctx,
            chat_id,
            "⚠️ Mute duration must be between <code>1</code> and <code>43200</code> minutes (30 days).",
            None,
        )
        .await;
        return;
    }

    let until = Utc::now().timestamp().saturating_add(mins.saturating_mul(60));
    match mute_key_with_aliases(&ctx.storage, &metric, Some(until)) {
        Ok(()) => {
            let until_local = chrono::DateTime::<Utc>::from_timestamp(until, 0)
                .map(|dt| dt.with_timezone(&Local).format("%H:%M").to_string())
                .unwrap_or_else(|| "later".to_string());
            send_text(
                ctx,
                chat_id,
                &format!(
                    "🔇 Muted <code>{}</code> for <b>{}m</b> (until <code>{}</code>).",
                    html_escape(&metric),
                    mins,
                    html_escape(&until_local)
                ),
                None,
            )
            .await;
        }
        Err(e) => {
            send_text(
                ctx,
                chat_id,
                &format!("⚠️ Failed muting alert: {}", html_escape(&e.to_string())),
                None,
            )
            .await;
        }
    }
}

async fn cmd_unmute(ctx: &BotContext, chat_id: i64, args: &[String]) {
    let target = args
        .first()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "all".to_string());

    let res = if target == "all" {
        let mut last_err = None;
        for key in [
            "all",
            "system_stress",
            "stress",
            "cpu_load",
            "cpu",
            "ram_usage",
            "ram",
            "disk_usage",
            "disk",
            "load_per_core",
            "load",
            "psi_cpu_some",
            "psi_cpu",
            "psi_mem_some",
            "psi_mem",
            "psi_io_some",
            "psi_io",
            "temperature",
            "temp",
            "ram_rapid_climb",
            "disk_forecast",
            "oom",
            "ssh",
            "system",
        ] {
            if let Err(e) = ctx.storage.mute_alert(key, None) {
                last_err = Some(e);
            }
        }
        match last_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    } else {
        mute_key_with_aliases(&ctx.storage, &target, None)
    };

    match res {
        Ok(()) => {
            send_text(
                ctx,
                chat_id,
                &format!("🔔 Unmuted <code>{}</code>.", html_escape(&target)),
                None,
            )
            .await;
        }
        Err(e) => {
            send_text(
                ctx,
                chat_id,
                &format!("⚠️ Failed unmuting: {}", html_escape(&e.to_string())),
                None,
            )
            .await;
        }
    }
}

fn mute_key_with_aliases(storage: &Storage, key: &str, until: Option<i64>) -> anyhow::Result<()> {
    let norm = key.trim().to_ascii_lowercase();
    storage.mute_alert(&norm, until)?;
    if let Some(pair) = alert_key_alias(&norm) {
        storage.mute_alert(pair, until)?;
    }
    Ok(())
}

fn alert_key_alias(key: &str) -> Option<&'static str> {
    match key {
        "stress" => Some("system_stress"),
        "system_stress" => Some("stress"),
        "cpu" => Some("cpu_load"),
        "cpu_load" => Some("cpu"),
        "ram" | "mem" | "memory" => Some("ram_usage"),
        "ram_usage" => Some("ram"),
        "disk" => Some("disk_usage"),
        "disk_usage" => Some("disk"),
        "load" => Some("load_per_core"),
        "load_per_core" => Some("load"),
        "psi_cpu" => Some("psi_cpu_some"),
        "psi_cpu_some" => Some("psi_cpu"),
        "psi_mem" => Some("psi_mem_some"),
        "psi_mem_some" => Some("psi_mem"),
        "psi_io" => Some("psi_io_some"),
        "psi_io_some" => Some("psi_io"),
        "temp" => Some("temperature"),
        "temperature" => Some("temp"),
        _ => None,
    }
}

async fn cmd_threshold(ctx: &BotContext, chat_id: i64, args: &[String]) {
    if args.len() < 2 {
        let names = ThresholdsConfig::list_names().join(", ");
        let html = format!(
            "⚙️ <b>Usage:</b> <code>/threshold &lt;name&gt; &lt;value&gt;</code>\n\
             <b>Names:</b> <code>{names}</code>\n\
             <i>Example:</i> <code>/threshold ram_usage 85</code>"
        );
        send_text(ctx, chat_id, &html, None).await;
        return;
    }

    let name = &args[0];
    let Ok(val) = args[1].parse::<f64>() else {
        send_text(
            ctx,
            chat_id,
            "⚠️ Threshold value must be a valid non-negative number.",
            None,
        )
        .await;
        return;
    };

    if !val.is_finite() || val < 0.0 {
        send_text(
            ctx,
            chat_id,
            "⚠️ Threshold value must be finite and ≥ 0.",
            None,
        )
        .await;
        return;
    }

    match ctx.config.update(|c| c.thresholds.set_by_name(name, val)) {
        Ok(Some((canonical, old))) => {
            send_text(
                ctx,
                chat_id,
                &format!(
                    "✅ Updated threshold <code>{}</code>: <code>{old:.2}</code> → <code>{val:.2}</code>",
                    html_escape(&canonical)
                ),
                None,
            )
            .await;
        }
        Ok(None) => {
            let names = ThresholdsConfig::list_names().join(", ");
            send_text(
                ctx,
                chat_id,
                &format!(
                    "⚠️ Unknown threshold <code>{}</code>.\n<b>Valid names:</b> <code>{names}</code>",
                    html_escape(name)
                ),
                None,
            )
            .await;
        }
        Err(e) => {
            send_text(
                ctx,
                chat_id,
                &format!("⚠️ Failed saving config: {}", html_escape(&e.to_string())),
                None,
            )
            .await;
        }
    }
}

async fn cmd_watch(ctx: &BotContext, chat_id: i64, args: &[String]) {
    if args.is_empty() || args[0].eq_ignore_ascii_case("list") {
        cmd_watch_list(ctx, chat_id).await;
        return;
    }

    if args[0].eq_ignore_ascii_case("clear") || args[0].eq_ignore_ascii_case("del") {
        cmd_unwatch(ctx, chat_id, &args[1..]).await;
        return;
    }

    let Some((metric_raw, op, target)) = parse_watch_expr(args) else {
        let codes = MetricKey::all_codes().join(", ");
        let html = format!(
            "👁 <b>Usage:</b>\n\
             • <code>/watch &lt;metric&gt; &lt;&gt;|&gt;=|&lt;|&lt;=&gt; &lt;value&gt;</code>\n\
             • <code>/watch list</code>\n\
             • <code>/watch clear &lt;id|all&gt;</code>\n\
             <b>Metrics:</b> <code>{codes}</code>"
        );
        send_text(ctx, chat_id, &html, None).await;
        return;
    };

    let Some(mk) = MetricKey::from_str_loose(&metric_raw) else {
        let codes = MetricKey::all_codes().join(", ");
        send_text(
            ctx,
            chat_id,
            &format!(
                "⚠️ Unknown metric <code>{}</code>.\n<b>Metrics:</b> <code>{codes}</code>",
                html_escape(&metric_raw)
            ),
            None,
        )
        .await;
        return;
    };

    let stored_metric = if metric_raw.eq_ignore_ascii_case("load_per_core") {
        "load_per_core"
    } else {
        mk.code()
    };

    match ctx.storage.add_watch(chat_id, stored_metric, op, target) {
        Ok(id) => {
            send_text(
                ctx,
                chat_id,
                &format!(
                    "👁 Watch <code>#{id}</code> created: <code>{} {} {:.2}{}</code>\n<i>One-shot rule: auto-clears after triggering.</i>",
                    html_escape(stored_metric),
                    html_escape(op.as_str()),
                    target,
                    html_escape(mk.unit())
                ),
                None,
            )
            .await;
        }
        Err(e) => {
            send_text(
                ctx,
                chat_id,
                &format!("⚠️ Failed adding watch rule: {}", html_escape(&e.to_string())),
                None,
            )
            .await;
        }
    }
}

async fn cmd_watch_list(ctx: &BotContext, chat_id: i64) {
    let rules = ctx.storage.list_watches(Some(chat_id)).unwrap_or_default();
    if rules.is_empty() {
        send_text(
            ctx,
            chat_id,
            "👁 <b>Active Watches</b>\n<i>None configured.</i>\nAdd one with <code>/watch cpu &gt; 80</code>",
            None,
        )
        .await;
        return;
    }

    let mut out = format!("👁 <b>Active Watches ({})</b>\n", rules.len());
    for r in &rules {
        let _ = writeln!(
            out,
            "• <code>#{}</code> <code>{} {} {:.2}</code>",
            r.id,
            html_escape(&r.metric),
            html_escape(r.op.as_str()),
            r.target
        );
    }
    out.push_str("\n<i>Remove with</i> <code>/watch clear &lt;id|all&gt;</code>");
    send_text(ctx, chat_id, &out, None).await;
}

async fn cmd_unwatch(ctx: &BotContext, chat_id: i64, args: &[String]) {
    let Some(target) = args.first() else {
        send_text(
            ctx,
            chat_id,
            "👁 <b>Usage:</b> <code>/watch clear &lt;id|all&gt;</code>",
            None,
        )
        .await;
        return;
    };

    if target.eq_ignore_ascii_case("all") {
        match ctx.storage.clear_watches(chat_id) {
            Ok(count) => {
                send_text(
                    ctx,
                    chat_id,
                    &format!("🗑 Cleared <b>{count}</b> watch rule(s)."),
                    None,
                )
                .await;
            }
            Err(e) => {
                send_text(
                    ctx,
                    chat_id,
                    &format!("⚠️ Failed clearing watches: {}", html_escape(&e.to_string())),
                    None,
                )
                .await;
            }
        }
        return;
    }

    let Ok(id) = target.trim_start_matches('#').parse::<i64>() else {
        send_text(
            ctx,
            chat_id,
            "⚠️ Provide a numeric watch ID or <code>all</code>.",
            None,
        )
        .await;
        return;
    };

    match ctx.storage.delete_watch(id, Some(chat_id)) {
        Ok(true) => {
            send_text(ctx, chat_id, &format!("🗑 Deleted watch <code>#{id}</code>."), None).await;
        }
        Ok(false) => {
            send_text(
                ctx,
                chat_id,
                &format!("ℹ️ Watch <code>#{id}</code> not found."),
                None,
            )
            .await;
        }
        Err(e) => {
            send_text(
                ctx,
                chat_id,
                &format!("⚠️ Failed deleting watch: {}", html_escape(&e.to_string())),
                None,
            )
            .await;
        }
    }
}

/// Parses watch arguments in spaced (`["cpu", ">", "80"]`) or compact (`["cpu>=80"]`) form.
pub fn parse_watch_expr(args: &[String]) -> Option<(String, WatchOp, f64)> {
    if args.len() >= 3 {
        let metric = args[0].trim().to_ascii_lowercase();
        let op = WatchOp::parse(&args[1])?;
        let target: f64 = args[2].trim().parse().ok()?;
        if !metric.is_empty() && target.is_finite() {
            return Some((metric, op, target));
        }
        return None;
    }

    // Compact form like `cpu>=80` or `ram>85`
    if args.len() == 1 {
        let raw = args[0].trim();
        for op_str in [">=", "<=", ">", "<"] {
            if let Some((lhs, rhs)) = raw.split_once(op_str) {
                let metric = lhs.trim().to_ascii_lowercase();
                let op = WatchOp::parse(op_str)?;
                let target: f64 = rhs.trim().parse().ok()?;
                if !metric.is_empty() && target.is_finite() {
                    return Some((metric, op, target));
                }
            }
        }
    }

    None
}

// =============================================================================
// Shared Formatting & Telegram Delivery Helpers
// =============================================================================

fn host_display_name<'a>(host: &'a HostInfo, cfg: &'a Config) -> &'a str {
    cfg.general
        .host_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&host.hostname)
}

fn threshold_for_metric(metric: MetricKey, cfg: &Config, cpu_cores: usize) -> Option<f64> {
    match metric {
        MetricKey::Cpu => Some(cfg.thresholds.cpu_load),
        MetricKey::Ram => Some(cfg.thresholds.ram_usage),
        MetricKey::Disk => Some(cfg.thresholds.disk_usage),
        MetricKey::Load => Some(cfg.thresholds.load_per_core * cpu_cores.max(1) as f64),
        MetricKey::PsiCpu => Some(cfg.thresholds.psi_cpu_some),
        MetricKey::PsiMem => Some(cfg.thresholds.psi_mem_some),
        MetricKey::PsiIo => Some(cfg.thresholds.psi_io_some),
        MetricKey::Temp => Some(cfg.thresholds.temperature),
        _ => None,
    }
}

fn back_refresh_keyboard(refresh_cb: &str) -> Value {
    json!({
        "inline_keyboard": [[
            { "text": "🔄 Refresh", "callback_data": refresh_cb },
            { "text": "⬅️ Status",  "callback_data": "nav:status" }
        ]]
    })
}

/// Safely escapes `raw_body` inside `<pre>...</pre>`, keeping the tail (newest lines)
/// so the resulting HTML string never exceeds `max_total_chars` (Telegram 4096-char limit).
pub fn format_truncated_pre_tail(header_html: &str, raw_body: &str, max_total_chars: usize) -> String {
    let wrapper_overhead = "<pre></pre>".len() + 24;
    let header_len = header_html.chars().count();
    let budget = max_total_chars.saturating_sub(header_len + wrapper_overhead);
    if budget == 0 {
        return header_html.chars().take(max_total_chars).collect();
    }

    let escaped_full = html_escape(raw_body);
    if escaped_full.chars().count() <= budget {
        return format!("{header_html}<pre>{escaped_full}</pre>");
    }

    // Keep the most recent lines from the tail without splitting HTML entities.
    let prefix = "… (truncated)\n";
    let line_budget = budget.saturating_sub(prefix.chars().count());
    let mut kept_rev: Vec<String> = Vec::new();
    let mut used = 0usize;

    for line in raw_body.lines().rev() {
        let esc = html_escape(line);
        let len = esc.chars().count();
        let sep = usize::from(!kept_rev.is_empty());
        if used + len + sep <= line_budget {
            used += len + sep;
            kept_rev.push(esc);
        } else if kept_rev.is_empty() {
            // Single line longer than budget: take tail of raw chars safely and escape.
            let mut tail_chars: Vec<char> = Vec::new();
            let mut acc = 0usize;
            for ch in line.chars().rev() {
                let ch_len = match ch {
                    '&' => 5,
                    '<' | '>' => 4,
                    _ => 1,
                };
                if acc + ch_len > line_budget {
                    break;
                }
                acc += ch_len;
                tail_chars.push(ch);
            }
            tail_chars.reverse();
            let tail_raw: String = tail_chars.into_iter().collect();
            kept_rev.push(html_escape(&tail_raw));
            break;
        } else {
            break;
        }
    }

    kept_rev.reverse();
    let body = kept_rev.join("\n");
    format!("{header_html}<pre>{prefix}{body}</pre>")
}

async fn send_text(ctx: &BotContext, chat_id: i64, html: &str, kb: Option<&Value>) {
    if let Err(e) = ctx.tg.send_message(chat_id, html, kb).await {
        tracing::warn!(chat_id, "Telegram send_message failed: {e}");
    }
}

async fn send_or_edit(
    ctx: &BotContext,
    chat_id: i64,
    edit_msg_id: Option<i64>,
    html: &str,
    kb: Option<&Value>,
) {
    if let Some(mid) = edit_msg_id {
        if let Err(e) = ctx.tg.edit_message(chat_id, mid, html, kb).await {
            tracing::debug!(
                chat_id,
                message_id = mid,
                "edit_message failed; falling back to send_message: {e}"
            );
            send_text(ctx, chat_id, html, kb).await;
        }
    } else {
        send_text(ctx, chat_id, html, kb).await;
    }
}

// =============================================================================
// Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{CpuStats, DiskIoRate, LoadAvg, MemStats, NetRate};

    fn assert_clone_send_sync<T: Clone + Send + Sync>() {}

    #[test]
    fn bot_context_is_clone_send_sync() {
        assert_clone_send_sync::<BotContext>();
    }

    #[test]
    fn test_parse_window_variants() {
        assert_eq!(
            parse_window("15m"),
            Some(WindowSpec {
                secs: 900,
                label: "15m".to_string()
            })
        );
        assert_eq!(
            parse_window("1h"),
            Some(WindowSpec {
                secs: 3600,
                label: "1h".to_string()
            })
        );
        assert_eq!(
            parse_window("6h"),
            Some(WindowSpec {
                secs: 21_600,
                label: "6h".to_string()
            })
        );
        assert_eq!(
            parse_window("24h"),
            Some(WindowSpec {
                secs: 86_400,
                label: "24h".to_string()
            })
        );
        assert_eq!(
            parse_window("7d"),
            Some(WindowSpec {
                secs: 7 * 86_400,
                label: "7d".to_string()
            })
        );
        assert_eq!(
            parse_window("30d"),
            Some(WindowSpec {
                secs: 30 * 86_400,
                label: "30d".to_string()
            })
        );
        // Bare integer hours from alerts.rs (`chart:cpu:1`)
        assert_eq!(
            parse_window("1"),
            Some(WindowSpec {
                secs: 3600,
                label: "1h".to_string()
            })
        );
        assert_eq!(
            parse_window(" 72 "),
            Some(WindowSpec {
                secs: 72 * 3600,
                label: "3d".to_string()
            })
        );
        // Invalid inputs
        assert_eq!(parse_window(""), None);
        assert_eq!(parse_window("0h"), None);
        assert_eq!(parse_window("-5h"), None);
        assert_eq!(parse_window("abc"), None);
        assert_eq!(parse_window("9999d"), None);
    }

    #[test]
    fn test_parse_command_strips_bot_mention_and_splits_args() {
        assert_eq!(
            parse_command("/status"),
            Some(("status".to_string(), vec![]))
        );
        assert_eq!(
            parse_command("/Status@MySysmonBot"),
            Some(("status".to_string(), vec![]))
        );
        assert_eq!(
            parse_command("  /chart@sysmon_v2_bot   cpu   6h "),
            Some((
                "chart".to_string(),
                vec!["cpu".to_string(), "6h".to_string()]
            ))
        );
        assert_eq!(
            parse_command("/watch ram >= 85.5"),
            Some((
                "watch".to_string(),
                vec!["ram".to_string(), ">=".to_string(), "85.5".to_string()]
            ))
        );
        assert_eq!(parse_command("hello world"), None);
        assert_eq!(parse_command("/"), None);
        assert_eq!(parse_command("/@bot"), None);
    }

    #[test]
    fn test_parse_watch_expr_spaced_and_compact() {
        assert_eq!(
            parse_watch_expr(&["cpu".into(), ">".into(), "80".into()]),
            Some(("cpu".to_string(), WatchOp::Gt, 80.0))
        );
        assert_eq!(
            parse_watch_expr(&["ram>=90.5".into()]),
            Some(("ram".to_string(), WatchOp::Gte, 90.5))
        );
        assert_eq!(
            parse_watch_expr(&["temp<45".into()]),
            Some(("temp".to_string(), WatchOp::Lt, 45.0))
        );
        assert_eq!(parse_watch_expr(&["cpu".into(), "==".into(), "50".into()]), None);
    }

    #[test]
    fn test_parse_hhmm() {
        assert_eq!(parse_hhmm("08:30"), Some((8, 30)));
        assert_eq!(parse_hhmm("00:00"), Some((0, 0)));
        assert_eq!(parse_hhmm("23:59"), Some((23, 59)));
        assert_eq!(parse_hhmm("24:00"), None);
        assert_eq!(parse_hhmm("12:60"), None);
        assert_eq!(parse_hhmm("off"), None);
        assert_eq!(parse_hhmm(""), None);
    }

    fn make_test_sample(ts: i64, cpu_pct: f64, ram_pct: f64) -> Sample {
        Sample {
            ts,
            uptime_secs: 1000.0,
            cpu: CpuStats {
                total_pct: cpu_pct,
                ..CpuStats::default()
            },
            mem: MemStats {
                total_bytes: 8 * 1024 * 1024 * 1024,
                used_pct: ram_pct,
                ..MemStats::default()
            },
            psi: None,
            load: LoadAvg {
                one: 1.0,
                five: 0.9,
                fifteen: 0.8,
            },
            disk_root_pct: 40.0,
            disk_root_used_bytes: 40,
            disk_root_total_bytes: 100,
            disk_io: DiskIoRate::default(),
            net: NetRate::default(),
            temperature_c: None,
            power_w: None,
            procs_total: 100,
            procs_running: 1,
            procs_blocked: 0,
            open_fds: None,
            max_fds: None,
            oom_kills_total: 0,
        }
    }

    #[test]
    fn test_merge_series_with_ring_appends_only_newer_samples() {
        let db = vec![
            SeriesPoint {
                ts: 100,
                value: 10.0,
                max_value: Some(12.0),
            },
            SeriesPoint {
                ts: 160,
                value: 20.0,
                max_value: Some(25.0),
            },
        ];
        let ring = vec![
            make_test_sample(150, 18.0, 50.0), // older than last DB ts -> skipped
            make_test_sample(160, 21.0, 51.0), // equal to last DB ts -> skipped
            make_test_sample(165, 30.0, 52.0), // newer -> appended
            make_test_sample(170, 35.0, 53.0), // newer -> appended
        ];

        let merged = merge_series_with_ring(MetricKey::Cpu, db, &ring, 100);
        assert_eq!(merged.len(), 4);
        assert_eq!(merged[0].ts, 100);
        assert_eq!(merged[1].ts, 160);
        assert_eq!(merged[2].ts, 165);
        assert!((merged[2].value - 30.0).abs() < 1e-6);
        assert_eq!(merged[3].ts, 170);
        assert!((merged[3].value - 35.0).abs() < 1e-6);
    }

    #[test]
    fn test_merge_series_with_empty_db_uses_ring() {
        let ring = vec![
            make_test_sample(90, 5.0, 40.0),  // before since_ts -> skipped
            make_test_sample(105, 15.0, 45.0),
            make_test_sample(110, 25.0, 55.0),
        ];

        let merged = merge_series_with_ring(MetricKey::Ram, Vec::new(), &ring, 100);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].ts, 105);
        assert!((merged[0].value - 45.0).abs() < 1e-6);
        assert_eq!(merged[1].ts, 110);
        assert!((merged[1].value - 55.0).abs() < 1e-6);
    }

    #[test]
    fn test_format_truncated_pre_tail_respects_limit_and_escapes_html() {
        let header = "📜 <b>Journal</b>\n";
        let mut raw = String::new();
        for i in 0..300 {
            let _ = writeln!(raw, "2026-12-01 line #{i} <tag> & more text here");
        }
        let html = format_truncated_pre_tail(header, &raw, 1000);
        assert!(html.chars().count() <= 1000);
        assert!(html.contains("&lt;tag&gt; &amp;"));
        assert!(html.contains("line #299"));
        assert!(html.ends_with("</pre>"));
    }

    #[test]
    fn test_unauth_rate_limiter_cooldown_and_cap() {
        let mut lim = UnauthRateLimiter::new();
        assert!(lim.should_warn(42, 1000));
        assert!(!lim.should_warn(42, 1200)); // within 600s
        assert!(lim.should_warn(42, 1600)); // cooldown elapsed

        for uid in 100..(100 + UNAUTH_MAP_MAX_ENTRIES as i64 + 50) {
            let _ = lim.should_warn(uid, 2000 + uid);
        }
        assert!(lim.last_warn.len() <= UNAUTH_MAP_MAX_ENTRIES);
    }

    #[test]
    fn test_date_browser_grouping() {
        let dates = vec![
            "2026-12-02".to_string(),
            "2026-12-01".to_string(),
            "2026-11-30".to_string(),
            "2025-12-31".to_string(),
        ];
        let years = group_dates_by_year(&dates);
        assert_eq!(years.get("2026"), Some(&3));
        assert_eq!(years.get("2025"), Some(&1));

        let months = group_dates_by_month(&dates, "2026");
        assert_eq!(months.get("12"), Some(&2));
        assert_eq!(months.get("11"), Some(&1));

        let days = filter_dates_for_month(&dates, "2026", "12");
        assert_eq!(days, vec!["2026-12-02".to_string(), "2026-12-01".to_string()]);
    }
}
