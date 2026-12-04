use std::sync::{Arc, RwLock};

use anyhow::Result;
use chrono::Utc;
use serde_json::json;

use crate::analytics::{
    compute_ring_rolling_stress, compute_stress_from_sample, RollingBaseline, StressBreakdown,
    StressDriver,
};
use crate::config::Config;
use crate::models::{
    AlertStateRecord, DiskForecast, HostInfo, MetricKey, ProcessGroup, Sample, WatchRule,
};
use crate::storage::Storage;

const DAILY_COOLDOWN_SECS: i64 = 86_400;

/// Escape special HTML characters for Telegram `parse_mode = "HTML"`.
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Internal persistence abstraction so `AlertEngine` works directly with `Storage`
/// while remaining fully unit-testable with an in-memory mock store.
pub(crate) trait AlertStore {
    fn get_alert_state(&self, key: &str) -> Result<Option<AlertStateRecord>>;
    fn upsert_alert_state(&self, rec: &AlertStateRecord) -> Result<()>;
    fn insert_alert_event(
        &self,
        ts: i64,
        metric: &str,
        event: &str,
        value: Option<f64>,
        threshold: Option<f64>,
        detail: Option<&str>,
    ) -> Result<()>;
    fn list_watches(&self, chat_id: Option<i64>) -> Result<Vec<WatchRule>>;
    fn delete_watch(&self, id: i64, chat_id: Option<i64>) -> Result<bool>;
    fn enqueue_outbox(
        &self,
        chat_id: i64,
        text_html: &str,
        reply_markup_json: Option<&str>,
    ) -> Result<i64>;
    fn disk_forecast(&self, lookback_days: i64) -> Result<Option<DiskForecast>>;
}

impl AlertStore for Storage {
    fn get_alert_state(&self, key: &str) -> Result<Option<AlertStateRecord>> {
        Storage::get_alert_state(self, key)
    }

    fn upsert_alert_state(&self, rec: &AlertStateRecord) -> Result<()> {
        Storage::upsert_alert_state(self, rec)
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

    fn list_watches(&self, chat_id: Option<i64>) -> Result<Vec<WatchRule>> {
        Storage::list_watches(self, chat_id)
    }

    fn delete_watch(&self, id: i64, chat_id: Option<i64>) -> Result<bool> {
        Storage::delete_watch(self, id, chat_id)
    }

    fn enqueue_outbox(
        &self,
        chat_id: i64,
        text_html: &str,
        reply_markup_json: Option<&str>,
    ) -> Result<i64> {
        Storage::enqueue_outbox(self, chat_id, text_html, reply_markup_json)
    }

    fn disk_forecast(&self, lookback_days: i64) -> Result<Option<DiskForecast>> {
        Storage::disk_forecast(self, lookback_days)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcSort {
    Cpu,
    Ram,
    None,
}

#[derive(Debug, Clone, Copy)]
struct MetricSpec {
    key: &'static str,
    short_code: &'static str,
    label: &'static str,
    unit: &'static str,
    is_percentage: bool,
    proc_sort: ProcSort,
    value: f64,
    threshold: f64,
}

/// Outcome of advancing a single metric's sustain/hysteresis/cooldown state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionAction {
    None,
    FireBreach { sustained_secs: i64, muted: bool },
    FireContinued { sustained_secs: i64 },
    FireRecovery { incident_secs: i64, muted: bool },
}

/// Alert evaluation engine backed by SQLite `Storage` with a cached rolling 7-day baseline.
#[derive(Debug, Default, Clone)]
pub struct AlertEngine {
    baseline: Arc<RwLock<Option<RollingBaseline>>>,
}

impl AlertEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Recomputes and caches the rolling multi-day baseline from SQLite.
    pub fn refresh_baseline(&self, host: &HostInfo, cfg: &Config, storage: &Storage) {
        match storage.compute_rolling_baseline(host, cfg) {
            Ok(b) => {
                self.set_baseline(b);
            }
            Err(e) => {
                tracing::warn!("failed refreshing rolling stress baseline: {e}");
            }
        }
    }

    pub fn set_baseline(&self, baseline: RollingBaseline) {
        if let Ok(mut guard) = self.baseline.write() {
            *guard = Some(baseline);
        }
    }

    pub fn cached_baseline(&self) -> Option<RollingBaseline> {
        self.baseline.read().ok().and_then(|g| g.clone())
    }

    /// Evaluates all threshold metrics (with sustain, hysteresis, cooldown, and mute),
    /// rapid RAM climb detection, and persistent one-shot `/watch` rules.
    pub fn evaluate_sample(
        &self,
        sample: &Sample,
        ring: &[Sample],
        top_procs: &[ProcessGroup],
        host: &HostInfo,
        cfg: &Config,
        storage: &Storage,
        chat_id: i64,
    ) {
        self.evaluate_sample_with_store(sample, ring, top_procs, host, cfg, storage, chat_id);
    }

    /// Evaluates 7-day linear disk forecast and alerts with a 24-hour cooldown
    /// when estimated days until full is at or below `cfg.alerts.disk_full_warn_days`.
    pub fn evaluate_disk_forecast(
        &self,
        host: &HostInfo,
        cfg: &Config,
        storage: &Storage,
        chat_id: i64,
    ) {
        let now = Utc::now().timestamp();
        self.evaluate_disk_forecast_with_store(now, host, cfg, storage, chat_id);
    }

    pub(crate) fn evaluate_sample_with_store<S: AlertStore>(
        &self,
        sample: &Sample,
        ring: &[Sample],
        top_procs: &[ProcessGroup],
        host: &HostInfo,
        cfg: &Config,
        store: &S,
        chat_id: i64,
    ) {
        if cfg.alerts.enabled {
            let specs = build_metric_specs(sample, host, cfg);
            for spec in specs {
                self.evaluate_single_metric(&spec, sample, top_procs, host, cfg, store, chat_id);
            }
            self.evaluate_calibrated_stress(sample, ring, top_procs, host, cfg, store, chat_id);
            self.evaluate_rapid_ram_climb(sample, ring, top_procs, host, cfg, store, chat_id);
        }

        // Persistent one-shot user /watch rules are always evaluated so explicit watches fire.
        self.evaluate_watches(sample, host, cfg, store);
    }

    fn evaluate_single_metric<S: AlertStore>(
        &self,
        spec: &MetricSpec,
        sample: &Sample,
        top_procs: &[ProcessGroup],
        host: &HostInfo,
        cfg: &Config,
        store: &S,
        chat_id: i64,
    ) {
        if !spec.value.is_finite() || !spec.threshold.is_finite() || spec.threshold <= 0.0 {
            return;
        }

        let now = sample.ts;
        let sustain_secs = cfg.alerts.sustain_secs as i64;
        let cooldown_secs = (cfg.alerts.cooldown_minutes as i64).saturating_mul(60);
        let recover_threshold =
            compute_recover_threshold(spec.threshold, spec.is_percentage, cfg.alerts.hysteresis_margin);

        let existing = match store.get_alert_state(spec.key) {
            Ok(opt) => opt,
            Err(e) => {
                tracing::warn!("failed loading alert state for {}: {e}", spec.key);
                None
            }
        };

        let mut state = existing.clone().unwrap_or_else(|| default_alert_state(spec.key));
        let muted = is_metric_muted(store, &state, spec.short_code, now);

        let action = step_threshold_state(
            &mut state,
            now,
            spec.value,
            spec.threshold,
            recover_threshold,
            sustain_secs,
            cooldown_secs,
            muted,
        );

        let state_changed = existing
            .as_ref()
            .map(|prev| !alert_state_eq(prev, &state))
            .unwrap_or_else(|| {
                state.active
                    || state.breach_since_ts.is_some()
                    || state.recovery_since_ts.is_some()
                    || state.last_sent_ts.is_some()
            });

        if state_changed {
            if let Err(e) = store.upsert_alert_state(&state) {
                tracing::warn!("failed persisting alert state for {}: {e}", spec.key);
            }
        }

        match action {
            TransitionAction::None => {}
            TransitionAction::FireBreach {
                sustained_secs,
                muted,
            } => {
                let detail = if muted {
                    format!(
                        "{} reached {} (threshold {}, sustained {}, muted)",
                        spec.label,
                        format_metric_value(spec.value, spec.unit),
                        format_metric_value(spec.threshold, spec.unit),
                        format_duration(sustained_secs),
                    )
                } else {
                    format!(
                        "{} reached {} (threshold {}, sustained {})",
                        spec.label,
                        format_metric_value(spec.value, spec.unit),
                        format_metric_value(spec.threshold, spec.unit),
                        format_duration(sustained_secs),
                    )
                };
                if let Err(e) = store.insert_alert_event(
                    now,
                    spec.key,
                    "breach",
                    Some(spec.value),
                    Some(spec.threshold),
                    Some(&detail),
                ) {
                    tracing::warn!("failed inserting breach alert_event for {}: {e}", spec.key);
                }

                if !muted && chat_id != 0 {
                    let html = render_incident_card(
                        IncidentKind::Breach { sustained_secs },
                        spec,
                        sample,
                        top_procs,
                        host,
                        cfg,
                    );
                    let markup = incident_keyboard_json(spec.short_code, spec.key);
                    if let Err(e) = store.enqueue_outbox(chat_id, &html, Some(&markup)) {
                        tracing::warn!("failed enqueueing breach alert for {}: {e}", spec.key);
                    }
                }
            }
            TransitionAction::FireContinued { sustained_secs } => {
                let detail = format!(
                    "{} still high at {} (threshold {}, sustained {})",
                    spec.label,
                    format_metric_value(spec.value, spec.unit),
                    format_metric_value(spec.threshold, spec.unit),
                    format_duration(sustained_secs),
                );
                if let Err(e) = store.insert_alert_event(
                    now,
                    spec.key,
                    "continued",
                    Some(spec.value),
                    Some(spec.threshold),
                    Some(&detail),
                ) {
                    tracing::warn!("failed inserting continued alert_event for {}: {e}", spec.key);
                }

                if chat_id != 0 {
                    let html = render_incident_card(
                        IncidentKind::Continued { sustained_secs },
                        spec,
                        sample,
                        top_procs,
                        host,
                        cfg,
                    );
                    let markup = incident_keyboard_json(spec.short_code, spec.key);
                    if let Err(e) = store.enqueue_outbox(chat_id, &html, Some(&markup)) {
                        tracing::warn!("failed enqueueing continued alert for {}: {e}", spec.key);
                    }
                }
            }
            TransitionAction::FireRecovery {
                incident_secs,
                muted,
            } => {
                let detail = format!(
                    "{} recovered to {} (threshold {}, duration {})",
                    spec.label,
                    format_metric_value(spec.value, spec.unit),
                    format_metric_value(spec.threshold, spec.unit),
                    format_duration(incident_secs),
                );
                if let Err(e) = store.insert_alert_event(
                    now,
                    spec.key,
                    "recovery",
                    Some(spec.value),
                    Some(spec.threshold),
                    Some(&detail),
                ) {
                    tracing::warn!("failed inserting recovery alert_event for {}: {e}", spec.key);
                }

                if cfg.alerts.send_recovery && !muted && chat_id != 0 {
                    let html = render_incident_card(
                        IncidentKind::Recovery { incident_secs },
                        spec,
                        sample,
                        top_procs,
                        host,
                        cfg,
                    );
                    let markup = incident_keyboard_json(spec.short_code, spec.key);
                    if let Err(e) = store.enqueue_outbox(chat_id, &html, Some(&markup)) {
                        tracing::warn!("failed enqueueing recovery alert for {}: {e}", spec.key);
                    }
                }
            }
        }
    }

    fn evaluate_calibrated_stress<S: AlertStore>(
        &self,
        sample: &Sample,
        ring: &[Sample],
        top_procs: &[ProcessGroup],
        host: &HostInfo,
        cfg: &Config,
        store: &S,
        chat_id: i64,
    ) {
        let win_mins = cfg.alerts.stress_window_mins.max(1);
        let win_secs = (win_mins as i64).saturating_mul(60);
        let rolling = compute_ring_rolling_stress(ring, sample.ts, win_secs, host.cpu_cores)
            .unwrap_or_else(|| compute_stress_from_sample(sample, host.cpu_cores));

        let baseline = self.cached_baseline();
        let threshold = baseline
            .as_ref()
            .map(|b| {
                b.effective_stress_threshold(
                    cfg.alerts.stress_min_floor,
                    cfg.alerts.stress_fallback_threshold,
                )
            })
            .unwrap_or_else(|| {
                cfg.alerts
                    .stress_fallback_threshold
                    .clamp(cfg.alerts.stress_min_floor.clamp(10.0, 90.0), 92.0)
            });

        if !rolling.total.is_finite() || !threshold.is_finite() || threshold <= 0.0 {
            return;
        }

        let key = "system_stress";
        let short_code = "stress";
        let now = sample.ts;
        let sustain_secs = cfg.alerts.stress_sustain_secs as i64;
        let cooldown_secs = (cfg.alerts.cooldown_minutes as i64).saturating_mul(60);
        let recover_threshold =
            compute_recover_threshold(threshold, true, cfg.alerts.hysteresis_margin);

        let existing = match store.get_alert_state(key) {
            Ok(opt) => opt,
            Err(e) => {
                tracing::warn!("failed loading alert state for {key}: {e}");
                None
            }
        };

        let mut state = existing.clone().unwrap_or_else(|| default_alert_state(key));
        let muted = is_metric_muted(store, &state, short_code, now);

        let action = step_threshold_state(
            &mut state,
            now,
            rolling.total,
            threshold,
            recover_threshold,
            sustain_secs,
            cooldown_secs,
            muted,
        );

        let state_changed = existing
            .as_ref()
            .map(|prev| !alert_state_eq(prev, &state))
            .unwrap_or_else(|| {
                state.active
                    || state.breach_since_ts.is_some()
                    || state.recovery_since_ts.is_some()
                    || state.last_sent_ts.is_some()
            });

        if state_changed {
            if let Err(e) = store.upsert_alert_state(&state) {
                tracing::warn!("failed persisting alert state for {key}: {e}");
            }
        }

        let driver = rolling.driver;
        let chart_metric = driver.chart_metric_code();

        match action {
            TransitionAction::None => {}
            TransitionAction::FireBreach {
                sustained_secs,
                muted,
            } => {
                let detail = format!(
                    "Sustained {} ({}m MA {:.1} >= p95 {:.1}, sustained {}{})",
                    driver.label(),
                    win_mins,
                    rolling.total,
                    threshold,
                    format_duration(sustained_secs),
                    if muted { ", muted" } else { "" },
                );
                if let Err(e) = store.insert_alert_event(
                    now,
                    key,
                    "stress",
                    Some(rolling.total),
                    Some(threshold),
                    Some(&detail),
                ) {
                    tracing::warn!("failed inserting stress alert_event: {e}");
                }

                if !muted && chat_id != 0 {
                    let html = render_stress_incident_card(
                        IncidentKind::Breach { sustained_secs },
                        &rolling,
                        threshold,
                        baseline.as_ref(),
                        win_mins,
                        sample,
                        top_procs,
                        host,
                        cfg,
                    );
                    let markup = incident_keyboard_json(chart_metric, key);
                    if let Err(e) = store.enqueue_outbox(chat_id, &html, Some(&markup)) {
                        tracing::warn!("failed enqueueing stress breach alert: {e}");
                    }
                }
            }
            TransitionAction::FireContinued { sustained_secs } => {
                let detail = format!(
                    "Sustained {} still elevated ({}m MA {:.1} >= p95 {:.1}, sustained {})",
                    driver.label(),
                    win_mins,
                    rolling.total,
                    threshold,
                    format_duration(sustained_secs),
                );
                if let Err(e) = store.insert_alert_event(
                    now,
                    key,
                    "continued",
                    Some(rolling.total),
                    Some(threshold),
                    Some(&detail),
                ) {
                    tracing::warn!("failed inserting continued stress alert_event: {e}");
                }

                if chat_id != 0 {
                    let html = render_stress_incident_card(
                        IncidentKind::Continued { sustained_secs },
                        &rolling,
                        threshold,
                        baseline.as_ref(),
                        win_mins,
                        sample,
                        top_procs,
                        host,
                        cfg,
                    );
                    let markup = incident_keyboard_json(chart_metric, key);
                    if let Err(e) = store.enqueue_outbox(chat_id, &html, Some(&markup)) {
                        tracing::warn!("failed enqueueing continued stress alert: {e}");
                    }
                }
            }
            TransitionAction::FireRecovery {
                incident_secs,
                muted,
            } => {
                let detail = format!(
                    "System stress recovered to {:.1} (threshold {:.1}, duration {})",
                    rolling.total,
                    threshold,
                    format_duration(incident_secs),
                );
                if let Err(e) = store.insert_alert_event(
                    now,
                    key,
                    "recovery",
                    Some(rolling.total),
                    Some(threshold),
                    Some(&detail),
                ) {
                    tracing::warn!("failed inserting stress recovery alert_event: {e}");
                }

                if cfg.alerts.send_recovery && !muted && chat_id != 0 {
                    let html = render_stress_incident_card(
                        IncidentKind::Recovery { incident_secs },
                        &rolling,
                        threshold,
                        baseline.as_ref(),
                        win_mins,
                        sample,
                        top_procs,
                        host,
                        cfg,
                    );
                    let markup = incident_keyboard_json(chart_metric, key);
                    if let Err(e) = store.enqueue_outbox(chat_id, &html, Some(&markup)) {
                        tracing::warn!("failed enqueueing stress recovery alert: {e}");
                    }
                }
            }
        }
    }

    fn evaluate_rapid_ram_climb<S: AlertStore>(
        &self,
        sample: &Sample,
        ring: &[Sample],
        top_procs: &[ProcessGroup],
        host: &HostInfo,
        cfg: &Config,
        store: &S,
        chat_id: i64,
    ) {
        let climb_threshold = cfg.alerts.ram_rapid_climb_pct;
        let window_mins = cfg.alerts.ram_rapid_climb_window_mins;
        if !climb_threshold.is_finite() || climb_threshold <= 0.0 || window_mins == 0 {
            return;
        }
        if !sample.mem.used_pct.is_finite() {
            return;
        }
        // Ignore harmless RAM jumps when overall memory usage is comfortably low (e.g. 16% -> 36%).
        if cfg.alerts.ram_rapid_climb_min_pct.is_finite()
            && sample.mem.used_pct < cfg.alerts.ram_rapid_climb_min_pct
        {
            return;
        }

        let now = sample.ts;
        let window_secs = (window_mins as i64).saturating_mul(60);
        let cutoff = now.saturating_sub(window_secs);

        let min_entry = ring
            .iter()
            .filter(|s| s.ts >= cutoff && s.ts <= now && s.mem.used_pct.is_finite())
            .min_by(|a, b| a.mem.used_pct.total_cmp(&b.mem.used_pct));

        let Some(min_sample) = min_entry else {
            return;
        };

        let delta = sample.mem.used_pct - min_sample.mem.used_pct;
        if delta < climb_threshold {
            return;
        }

        let key = "ram_rapid_climb";
        let cooldown_secs = (cfg.alerts.cooldown_minutes as i64).saturating_mul(60);

        let mut state = match store.get_alert_state(key) {
            Ok(Some(s)) => s,
            Ok(None) => default_alert_state(key),
            Err(e) => {
                tracing::warn!("failed loading alert state for {key}: {e}");
                default_alert_state(key)
            }
        };

        if is_metric_muted(store, &state, "ram", now) {
            return;
        }

        let cooldown_elapsed = match state.last_sent_ts {
            None => true,
            Some(last) => now.saturating_sub(last) >= cooldown_secs,
        };
        if !cooldown_elapsed {
            return;
        }

        state.active = true;
        state.last_sent_ts = Some(now);
        if let Err(e) = store.upsert_alert_state(&state) {
            tracing::warn!("failed persisting alert state for {key}: {e}");
        }

        let elapsed = now.saturating_sub(min_sample.ts).max(0);
        let detail = format!(
            "RAM climbed +{:.1}% ({:.1}% -> {:.1}%) in {}",
            delta,
            min_sample.mem.used_pct,
            sample.mem.used_pct,
            format_duration(elapsed),
        );
        if let Err(e) = store.insert_alert_event(
            now,
            key,
            "predictive",
            Some(delta),
            Some(climb_threshold),
            Some(&detail),
        ) {
            tracing::warn!("failed inserting predictive alert_event for {key}: {e}");
        }

        if chat_id == 0 {
            return;
        }

        let host_name = escape_html(host_display(host, cfg));
        let mut html = String::with_capacity(512);
        html.push_str(&format!(
            "📈 <b>PREDICTIVE: Rapid RAM Climb</b> on <b>{host_name}</b>\n\
             • Climb: <b>+{delta:.1}%</b> in <code>{}</code> (window: <code>{window_mins}m</code>, threshold: <code>+{climb_threshold:.1}%</code>)\n\
             • RAM: <b>{:.1}% → {:.1}%</b> ({} / {}, avail {})\n",
            format_duration(elapsed),
            min_sample.mem.used_pct,
            sample.mem.used_pct,
            format_bytes(sample.mem.used_bytes),
            format_bytes(sample.mem.total_bytes),
            format_bytes(sample.mem.available_bytes),
        ));
        if sample.mem.swap_total_bytes > 0 {
            html.push_str(&format!(
                "• Swap: <code>{} / {} ({:.1}%)</code>\n",
                format_bytes(sample.mem.swap_used_bytes),
                format_bytes(sample.mem.swap_total_bytes),
                sample.mem.swap_pct,
            ));
        }
        append_psi_line(&mut html, sample);
        append_top_procs(&mut html, top_procs, ProcSort::Ram);

        let markup = incident_keyboard_json("ram", key);
        if let Err(e) = store.enqueue_outbox(chat_id, &html, Some(&markup)) {
            tracing::warn!("failed enqueueing rapid RAM climb alert: {e}");
        }
    }

    fn evaluate_watches<S: AlertStore>(
        &self,
        sample: &Sample,
        host: &HostInfo,
        cfg: &Config,
        store: &S,
    ) {
        let rules = match store.list_watches(None) {
            Ok(list) => list,
            Err(e) => {
                tracing::warn!("failed listing watch rules: {e}");
                return;
            }
        };

        if rules.is_empty() {
            return;
        }

        let host_name = escape_html(host_display(host, cfg));

        for rule in rules {
            let Some(mk) = MetricKey::from_str_loose(&rule.metric) else {
                continue;
            };
            let val = if rule.metric.trim().eq_ignore_ascii_case("load_per_core") {
                Some(sample.load.one / host.cpu_cores.max(1) as f64)
            } else {
                mk.extract_from_sample(sample)
            };

            let Some(current) = val else {
                continue;
            };
            if !current.is_finite() || !rule.op.matches(current, rule.target) {
                continue;
            }

            let unit = if rule.metric.trim().eq_ignore_ascii_case("load_per_core") {
                " /core"
            } else {
                mk.unit()
            };

            let detail = format!(
                "watch #{} triggered: {} {} {}{unit} (current: {:.2}{unit})",
                rule.id,
                rule.metric,
                rule.op.as_str(),
                rule.target,
                current,
            );

            if let Err(e) = store.insert_alert_event(
                sample.ts,
                &rule.metric,
                "watch",
                Some(current),
                Some(rule.target),
                Some(&detail),
            ) {
                tracing::warn!("failed inserting watch alert_event #{}: {e}", rule.id);
            }

            if rule.chat_id != 0 {
                let metric_esc = escape_html(&rule.metric);
                let op_esc = escape_html(rule.op.as_str());
                let html = format!(
                    "🔔 <b>WATCH TRIGGERED (#{})</b> on <b>{host_name}</b>\n\
                     • Rule: <code>{metric_esc} {op_esc} {:.2}{unit}</code>\n\
                     • Current: <b>{:.2}{unit}</b>\n\
                     <i>This one-shot watch rule has been automatically cleared.</i>",
                    rule.id, rule.target, current,
                );
                let markup = json!({
                    "inline_keyboard": [[
                        {"text": "📊 1h Chart", "callback_data": format!("chart:{}:1", mk.code())},
                        {"text": "🧠 Top Procs", "callback_data": "view:top"}
                    ]]
                })
                .to_string();

                if let Err(e) = store.enqueue_outbox(rule.chat_id, &html, Some(&markup)) {
                    tracing::warn!("failed enqueueing watch alert #{}: {e}", rule.id);
                }
            }

            if let Err(e) = store.delete_watch(rule.id, Some(rule.chat_id)) {
                tracing::warn!("failed deleting triggered watch rule #{}: {e}", rule.id);
            }
        }
    }

    pub(crate) fn evaluate_disk_forecast_with_store<S: AlertStore>(
        &self,
        now: i64,
        host: &HostInfo,
        cfg: &Config,
        store: &S,
        chat_id: i64,
    ) {
        if !cfg.alerts.enabled
            || !cfg.alerts.disk_full_warn_days.is_finite()
            || cfg.alerts.disk_full_warn_days <= 0.0
        {
            return;
        }

        let forecast = match store.disk_forecast(7) {
            Ok(Some(f)) => f,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!("failed computing disk forecast: {e}");
                return;
            }
        };

        let key = "disk_forecast";
        let mut state = match store.get_alert_state(key) {
            Ok(Some(s)) => s,
            Ok(None) => default_alert_state(key),
            Err(e) => {
                tracing::warn!("failed loading alert state for {key}: {e}");
                default_alert_state(key)
            }
        };

        let should_warn = match forecast.days_until_full {
            Some(days) => {
                days.is_finite() && days >= 0.0 && days <= cfg.alerts.disk_full_warn_days
            }
            None => false,
        };

        if !should_warn {
            if state.active {
                state.active = false;
                if let Err(e) = store.upsert_alert_state(&state) {
                    tracing::warn!("failed clearing active state for {key}: {e}");
                }
            }
            return;
        }

        let days = forecast.days_until_full.unwrap_or(0.0);

        if is_metric_muted(store, &state, "disk", now) {
            return;
        }

        let cooldown_elapsed = match state.last_sent_ts {
            None => true,
            Some(last) => now.saturating_sub(last) >= DAILY_COOLDOWN_SECS,
        };
        if !cooldown_elapsed {
            return;
        }

        state.active = true;
        state.last_sent_ts = Some(now);
        if let Err(e) = store.upsert_alert_state(&state) {
            tracing::warn!("failed persisting alert state for {key}: {e}");
        }

        let detail = format!(
            "Root disk at {:.1}% (+{:.2}%/day), projected full in {:.1} days (warn <= {:.1}d)",
            forecast.current_pct,
            forecast.slope_pct_per_day,
            days,
            cfg.alerts.disk_full_warn_days,
        );
        if let Err(e) = store.insert_alert_event(
            now,
            key,
            "predictive",
            Some(days),
            Some(cfg.alerts.disk_full_warn_days),
            Some(&detail),
        ) {
            tracing::warn!("failed inserting disk_forecast alert_event: {e}");
        }

        if chat_id == 0 {
            return;
        }

        let host_name = escape_html(host_display(host, cfg));
        let html = format!(
            "💾 <b>PREDICTIVE: Disk Filling Soon</b> on <b>{host_name}</b>\n\
             • Current root disk: <b>{:.1}%</b>\n\
             • 7-day trend: <code>+{:.2}% / day</code>\n\
             • Estimated full in: <b>{:.1} days</b> (warn threshold: <code>{:.1} days</code>)",
            forecast.current_pct,
            forecast.slope_pct_per_day,
            days,
            cfg.alerts.disk_full_warn_days,
        );
        let markup = incident_keyboard_json("disk", key);
        if let Err(e) = store.enqueue_outbox(chat_id, &html, Some(&markup)) {
            tracing::warn!("failed enqueueing disk forecast alert: {e}");
        }
    }
}

/// Pure state-machine step for a single threshold metric with sustain, hysteresis, cooldown, and mute.
#[allow(clippy::too_many_arguments)]
pub fn step_threshold_state(
    state: &mut AlertStateRecord,
    now: i64,
    value: f64,
    threshold: f64,
    recover_threshold: f64,
    sustain_secs: i64,
    cooldown_secs: i64,
    muted: bool,
) -> TransitionAction {
    let sustain = sustain_secs.max(0);
    let cooldown = cooldown_secs.max(0);

    if !state.active {
        if value >= threshold {
            state.recovery_since_ts = None;
            let breach_since = match state.breach_since_ts {
                Some(ts) => ts,
                None => {
                    state.breach_since_ts = Some(now);
                    now
                }
            };
            let sustained = now.saturating_sub(breach_since);
            if sustained >= sustain {
                state.active = true;
                if !muted {
                    state.last_sent_ts = Some(now);
                }
                return TransitionAction::FireBreach {
                    sustained_secs: sustained,
                    muted,
                };
            }
        } else {
            state.breach_since_ts = None;
            state.recovery_since_ts = None;
        }
        TransitionAction::None
    } else if value <= recover_threshold {
        let recovery_since = match state.recovery_since_ts {
            Some(ts) => ts,
            None => {
                state.recovery_since_ts = Some(now);
                now
            }
        };
        let recovery_sustained = now.saturating_sub(recovery_since);
        if recovery_sustained >= sustain {
            let incident_secs = state
                .breach_since_ts
                .map(|b| now.saturating_sub(b))
                .unwrap_or(0);
            state.active = false;
            state.breach_since_ts = None;
            state.recovery_since_ts = None;
            return TransitionAction::FireRecovery {
                incident_secs,
                muted,
            };
        }
        TransitionAction::None
    } else {
        // Still elevated (either inside hysteresis band or still breaching threshold).
        state.recovery_since_ts = None;
        if value >= threshold && !muted {
            let cooldown_elapsed = match state.last_sent_ts {
                None => true,
                Some(last) => now.saturating_sub(last) >= cooldown,
            };
            if cooldown_elapsed {
                state.last_sent_ts = Some(now);
                let sustained = state
                    .breach_since_ts
                    .map(|b| now.saturating_sub(b))
                    .unwrap_or(0);
                return TransitionAction::FireContinued {
                    sustained_secs: sustained,
                };
            }
        }
        TransitionAction::None
    }
}

/// Compute hysteresis recovery threshold:
/// - Percentage metrics: `threshold - hysteresis_margin` (clamped at 0.0)
/// - Non-percent metrics (e.g. `load_per_core`, `temperature`): `threshold * 0.85`
pub fn compute_recover_threshold(threshold: f64, is_percentage: bool, hysteresis_margin: f64) -> f64 {
    if is_percentage {
        (threshold - hysteresis_margin.max(0.0)).max(0.0)
    } else {
        (threshold * 0.85).max(0.0)
    }
}

fn build_metric_specs(sample: &Sample, host: &HostInfo, cfg: &Config) -> Vec<MetricSpec> {
    let cores = host.cpu_cores.max(1) as f64;
    let mut specs = Vec::with_capacity(8);

    // Hard safety guardrails are always active.
    specs.push(MetricSpec {
        key: "ram_usage",
        short_code: "ram",
        label: "RAM Usage",
        unit: "%",
        is_percentage: true,
        proc_sort: ProcSort::Ram,
        value: sample.mem.used_pct,
        threshold: cfg.thresholds.ram_usage,
    });

    specs.push(MetricSpec {
        key: "disk_usage",
        short_code: "disk",
        label: "Root Disk Usage",
        unit: "%",
        is_percentage: true,
        proc_sort: ProcSort::None,
        value: sample.disk_root_pct,
        threshold: cfg.thresholds.disk_usage,
    });

    if let Some(psi) = &sample.psi {
        specs.push(MetricSpec {
            key: "psi_mem_some",
            short_code: "psi_mem",
            label: "Memory Pressure (PSI some10)",
            unit: "%",
            is_percentage: true,
            proc_sort: ProcSort::Ram,
            value: psi.mem_some_avg10,
            threshold: cfg.thresholds.psi_mem_some,
        });
    }

    if let Some(temp_c) = sample.temperature_c {
        specs.push(MetricSpec {
            key: "temperature",
            short_code: "temp",
            label: "CPU Temperature",
            unit: "°C",
            is_percentage: false,
            proc_sort: ProcSort::Cpu,
            value: temp_c,
            threshold: cfg.thresholds.temperature,
        });
    }

    // Legacy raw-utilization thresholds are opt-in because calibrated sustained stress
    // replaces noisy CPU/load/PSI spikes by default.
    if cfg.alerts.legacy_static_alerts {
        specs.push(MetricSpec {
            key: "cpu_load",
            short_code: "cpu",
            label: "CPU Usage",
            unit: "%",
            is_percentage: true,
            proc_sort: ProcSort::Cpu,
            value: sample.cpu.total_pct,
            threshold: cfg.thresholds.cpu_load,
        });

        specs.push(MetricSpec {
            key: "load_per_core",
            short_code: "load",
            label: "Load per Core (1m)",
            unit: " /core",
            is_percentage: false,
            proc_sort: ProcSort::Cpu,
            value: sample.load.one / cores,
            threshold: cfg.thresholds.load_per_core,
        });

        if let Some(psi) = &sample.psi {
            specs.push(MetricSpec {
                key: "psi_cpu_some",
                short_code: "psi_cpu",
                label: "CPU Pressure (PSI some10)",
                unit: "%",
                is_percentage: true,
                proc_sort: ProcSort::Cpu,
                value: psi.cpu_some_avg10,
                threshold: cfg.thresholds.psi_cpu_some,
            });

            specs.push(MetricSpec {
                key: "psi_io_some",
                short_code: "psi_io",
                label: "I/O Pressure (PSI some10)",
                unit: "%",
                is_percentage: true,
                proc_sort: ProcSort::Cpu,
                value: psi.io_some_avg10,
                threshold: cfg.thresholds.psi_io_some,
            });
        }
    }

    specs
}

fn default_alert_state(key: &str) -> AlertStateRecord {
    AlertStateRecord {
        key: key.to_string(),
        active: false,
        breach_since_ts: None,
        recovery_since_ts: None,
        last_sent_ts: None,
        muted_until_ts: None,
    }
}

fn alert_state_eq(a: &AlertStateRecord, b: &AlertStateRecord) -> bool {
    a.key == b.key
        && a.active == b.active
        && a.breach_since_ts == b.breach_since_ts
        && a.recovery_since_ts == b.recovery_since_ts
        && a.last_sent_ts == b.last_sent_ts
        && a.muted_until_ts == b.muted_until_ts
}

fn is_timestamp_muted(muted_until: Option<i64>, now: i64) -> bool {
    matches!(muted_until, Some(until) if until > now)
}

fn is_metric_muted<S: AlertStore>(
    store: &S,
    state: &AlertStateRecord,
    short_code: &str,
    now: i64,
) -> bool {
    if is_timestamp_muted(state.muted_until_ts, now) {
        return true;
    }
    if let Ok(Some(global)) = store.get_alert_state("all") {
        if is_timestamp_muted(global.muted_until_ts, now) {
            return true;
        }
    }
    if short_code != state.key {
        if let Ok(Some(alias)) = store.get_alert_state(short_code) {
            if is_timestamp_muted(alias.muted_until_ts, now) {
                return true;
            }
        }
    }
    false
}

#[derive(Debug, Clone, Copy)]
enum IncidentKind {
    Breach { sustained_secs: i64 },
    Continued { sustained_secs: i64 },
    Recovery { incident_secs: i64 },
}

fn render_incident_card(
    kind: IncidentKind,
    spec: &MetricSpec,
    sample: &Sample,
    top_procs: &[ProcessGroup],
    host: &HostInfo,
    cfg: &Config,
) -> String {
    let host_name = escape_html(host_display(host, cfg));
    let label = escape_html(spec.label);
    let val_str = format_metric_value(spec.value, spec.unit);
    let thr_str = format_metric_value(spec.threshold, spec.unit);

    let mut html = String::with_capacity(640);
    match kind {
        IncidentKind::Breach { sustained_secs } => {
            html.push_str(&format!(
                "🚨 <b>ALERT: {label}</b> on <b>{host_name}</b>\n\
                 • Value: <b>{val_str}</b> (threshold: <code>{thr_str}</code>)\n\
                 • Sustained: <code>{}</code>\n",
                format_duration(sustained_secs),
            ));
        }
        IncidentKind::Continued { sustained_secs } => {
            html.push_str(&format!(
                "⚠️ <b>STILL HIGH: {label}</b> on <b>{host_name}</b>\n\
                 • Value: <b>{val_str}</b> (threshold: <code>{thr_str}</code>)\n\
                 • Sustained: <code>{}</code>\n",
                format_duration(sustained_secs),
            ));
        }
        IncidentKind::Recovery { incident_secs } => {
            html.push_str(&format!(
                "✅ <b>RECOVERED: {label}</b> on <b>{host_name}</b>\n\
                 • Value: <b>{val_str}</b> (threshold: <code>{thr_str}</code>)\n\
                 • Incident duration: <code>{}</code>\n",
                format_duration(incident_secs),
            ));
        }
    }

    // Metric-specific quick context
    match spec.key {
        "cpu_load" | "load_per_core" | "psi_cpu_some" => {
            html.push_str(&format!(
                "• CPU: <code>usr {:.1}% · sys {:.1}% · iowait {:.1}% · steal {:.1}%</code>\n\
                 • Load: <code>{:.2} / {:.2} / {:.2}</code> ({} cores)\n",
                sample.cpu.user_pct,
                sample.cpu.system_pct,
                sample.cpu.iowait_pct,
                sample.cpu.steal_pct,
                sample.load.one,
                sample.load.five,
                sample.load.fifteen,
                host.cpu_cores.max(1),
            ));
        }
        "ram_usage" | "psi_mem_some" => {
            html.push_str(&format!(
                "• Memory: <code>{} / {}</code> (avail <code>{}</code>)\n",
                format_bytes(sample.mem.used_bytes),
                format_bytes(sample.mem.total_bytes),
                format_bytes(sample.mem.available_bytes),
            ));
            if sample.mem.swap_total_bytes > 0 {
                html.push_str(&format!(
                    "• Swap: <code>{} / {} ({:.1}%)</code>\n",
                    format_bytes(sample.mem.swap_used_bytes),
                    format_bytes(sample.mem.swap_total_bytes),
                    sample.mem.swap_pct,
                ));
            }
        }
        "disk_usage" => {
            html.push_str(&format!(
                "• Root FS: <code>{} / {}</code>\n",
                format_bytes(sample.disk_root_used_bytes),
                format_bytes(sample.disk_root_total_bytes),
            ));
        }
        "psi_io_some" => {
            html.push_str(&format!(
                "• Disk I/O: <code>R {:.1} MB/s · W {:.1} MB/s</code>\n",
                sample.disk_io.read_bytes_per_sec / (1024.0 * 1024.0),
                sample.disk_io.write_bytes_per_sec / (1024.0 * 1024.0),
            ));
        }
        _ => {}
    }

    append_psi_line(&mut html, sample);

    if !matches!(kind, IncidentKind::Recovery { .. }) {
        append_top_procs(&mut html, top_procs, spec.proc_sort);
    }

    html
}

#[allow(clippy::too_many_arguments)]
fn render_stress_incident_card(
    kind: IncidentKind,
    rolling: &StressBreakdown,
    threshold: f64,
    baseline: Option<&RollingBaseline>,
    win_mins: u64,
    sample: &Sample,
    top_procs: &[ProcessGroup],
    host: &HostInfo,
    cfg: &Config,
) -> String {
    let host_name = escape_html(host_display(host, cfg));
    let driver = rolling.driver;
    let driver_label = escape_html(driver.label());

    let baseline_note = match baseline {
        Some(b) if b.calibrated => format!(
            "{}d p95: {:.1} · {}d MA: {:.1}",
            b.window_days, threshold, b.window_days, b.stress.mean
        ),
        Some(b) => format!(
            "warm-up ({:.1}h) · fallback: {:.1}",
            b.span_hours, threshold
        ),
        None => format!("fallback: {:.1}", threshold),
    };

    let mut html = String::with_capacity(768);
    match kind {
        IncidentKind::Breach { sustained_secs } => {
            html.push_str(&format!(
                "{} <b>SUSTAINED STRESS: {driver_label}</b> on <b>{host_name}</b>\n\
                 • Rolling {win_mins}m Stress: <b>{:.1}/100</b> (<code>{baseline_note}</code>)\n\
                 • Sustained: <code>{}</code>\n",
                driver.emoji(),
                rolling.total,
                format_duration(sustained_secs),
            ));
        }
        IncidentKind::Continued { sustained_secs } => {
            html.push_str(&format!(
                "⚠️ <b>STILL STRESSED: {driver_label}</b> on <b>{host_name}</b>\n\
                 • Rolling {win_mins}m Stress: <b>{:.1}/100</b> (<code>{baseline_note}</code>)\n\
                 • Sustained: <code>{}</code>\n",
                rolling.total,
                format_duration(sustained_secs),
            ));
        }
        IncidentKind::Recovery { incident_secs } => {
            html.push_str(&format!(
                "✅ <b>STRESS RECOVERED</b> on <b>{host_name}</b>\n\
                 • Rolling {win_mins}m Stress: <b>{:.1}/100</b> (<code>{baseline_note}</code>)\n\
                 • Episode duration: <code>{}</code>\n",
                rolling.total,
                format_duration(incident_secs),
            ));
        }
    }

    html.push_str(&format!(
        "• Drivers: <code>CPU {:.0} · Mem {:.0} · IO {:.0}{}</code>\n",
        rolling.cpu,
        rolling.mem,
        rolling.io,
        if sample.temperature_c.is_some() {
            format!(" · Temp {:.0}", rolling.thermal)
        } else {
            String::new()
        }
    ));

    html.push_str(&format!(
        "• Live: <code>CPU {:.1}% · Load5 {:.2} ({}c) · RAM {:.1}%</code>\n",
        sample.cpu.total_pct,
        sample.load.five,
        host.cpu_cores.max(1),
        sample.mem.used_pct,
    ));
    append_psi_line(&mut html, sample);

    if !matches!(kind, IncidentKind::Recovery { .. }) {
        let sort = match driver {
            StressDriver::MemoryPressure => ProcSort::Ram,
            _ => ProcSort::Cpu,
        };
        append_top_procs(&mut html, top_procs, sort);
    }

    html
}

fn append_psi_line(html: &mut String, sample: &Sample) {
    if let Some(psi) = &sample.psi {
        html.push_str(&format!(
            "• PSI (some10): <code>CPU {:.1}% · Mem {:.1}% · IO {:.1}%</code>\n",
            psi.cpu_some_avg10, psi.mem_some_avg10, psi.io_some_avg10,
        ));
    }
}

fn append_top_procs(html: &mut String, top_procs: &[ProcessGroup], sort: ProcSort) {
    if top_procs.is_empty() || sort == ProcSort::None {
        return;
    }

    let mut ranked: Vec<&ProcessGroup> = top_procs.iter().collect();
    match sort {
        ProcSort::Cpu => {
            ranked.sort_by(|a, b| {
                b.cpu_pct
                    .total_cmp(&a.cpu_pct)
                    .then_with(|| b.mem_rss_bytes.cmp(&a.mem_rss_bytes))
            });
            html.push_str("\n<b>Top Processes (CPU):</b>\n<pre>");
        }
        ProcSort::Ram => {
            ranked.sort_by(|a, b| {
                b.mem_rss_bytes
                    .cmp(&a.mem_rss_bytes)
                    .then_with(|| b.cpu_pct.total_cmp(&a.cpu_pct))
            });
            html.push_str("\n<b>Top Processes (RAM):</b>\n<pre>");
        }
        ProcSort::None => return,
    }

    for proc_group in ranked.into_iter().take(5) {
        let truncated: String = proc_group.name.chars().take(20).collect();
        let name = escape_html(&truncated);
        let count_suffix = if proc_group.count > 1 {
            format!(" (x{})", proc_group.count)
        } else {
            String::new()
        };
        let label = format!("{name}{count_suffix}");
        let mem = format_bytes(proc_group.mem_rss_bytes);
        match sort {
            ProcSort::Cpu => {
                html.push_str(&format!(
                    "{:<24} {:>5.1}% CPU  {:>8}\n",
                    label, proc_group.cpu_pct, mem
                ));
            }
            ProcSort::Ram => {
                html.push_str(&format!(
                    "{:<24} {:>8} ({:>4.1}%)  {:>5.1}% CPU\n",
                    label, mem, proc_group.mem_pct, proc_group.cpu_pct
                ));
            }
            ProcSort::None => {}
        }
    }
    html.push_str("</pre>");
}

fn incident_keyboard_json(chart_metric: &str, mute_key: &str) -> String {
    json!({
        "inline_keyboard": [[
            {"text": "📊 1h Chart", "callback_data": format!("chart:{chart_metric}:1")},
            {"text": "🧠 Top Procs", "callback_data": "view:top"},
            {"text": "🔕 Mute 1h", "callback_data": format!("mute:{mute_key}:60")}
        ]]
    })
    .to_string()
}

pub(crate) fn host_display<'a>(host: &'a HostInfo, cfg: &'a Config) -> &'a str {
    cfg.general
        .host_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&host.hostname)
}

fn format_metric_value(val: f64, unit: &str) -> String {
    if unit == " /core" {
        format!("{val:.2}{unit}")
    } else {
        format!("{val:.1}{unit}")
    }
}

pub(crate) fn format_duration(secs: i64) -> String {
    let secs = secs.max(0);
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        let m = secs / 60;
        let s = secs % 60;
        if s == 0 {
            format!("{m}m")
        } else {
            format!("{m}m {s}s")
        }
    } else if secs < 86_400 {
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        format!("{h}h {m:02}m")
    } else {
        let d = secs / 86_400;
        let h = (secs % 86_400) / 3600;
        format!("{d}d {h}h")
    }
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} TiB", b / TB)
    } else if b >= GB {
        format!("{:.2} GiB", b / GB)
    } else if b >= MB {
        format!("{:.1} MiB", b / MB)
    } else if b >= KB {
        format!("{:.0} KiB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        Capabilities, CpuStats, DiskIoRate, LoadAvg, MemStats, NetRate, PsiStats, WatchOp,
    };
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MockStore {
        states: Mutex<HashMap<String, AlertStateRecord>>,
        events: Mutex<Vec<(i64, String, String, Option<f64>, Option<f64>, Option<String>)>>,
        outbox: Mutex<Vec<(i64, String, Option<String>)>>,
        watches: Mutex<Vec<WatchRule>>,
        forecast: Mutex<Option<DiskForecast>>,
    }

    impl MockStore {
        fn set_mute(&self, key: &str, muted_until_ts: Option<i64>) {
            let mut map = self.states.lock().unwrap();
            let entry = map
                .entry(key.to_string())
                .or_insert_with(|| default_alert_state(key));
            entry.muted_until_ts = muted_until_ts;
        }

        fn outbox_items(&self) -> Vec<(i64, String, Option<String>)> {
            self.outbox.lock().unwrap().clone()
        }

        fn event_list(
            &self,
        ) -> Vec<(i64, String, String, Option<f64>, Option<f64>, Option<String>)> {
            self.events.lock().unwrap().clone()
        }
    }

    impl AlertStore for MockStore {
        fn get_alert_state(&self, key: &str) -> Result<Option<AlertStateRecord>> {
            Ok(self.states.lock().unwrap().get(key).cloned())
        }

        fn upsert_alert_state(&self, rec: &AlertStateRecord) -> Result<()> {
            self.states
                .lock()
                .unwrap()
                .insert(rec.key.clone(), rec.clone());
            Ok(())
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
            self.events.lock().unwrap().push((
                ts,
                metric.to_string(),
                event.to_string(),
                value,
                threshold,
                detail.map(str::to_string),
            ));
            Ok(())
        }

        fn list_watches(&self, chat_id: Option<i64>) -> Result<Vec<WatchRule>> {
            let list = self.watches.lock().unwrap();
            Ok(match chat_id {
                Some(cid) => list.iter().filter(|w| w.chat_id == cid).cloned().collect(),
                None => list.clone(),
            })
        }

        fn delete_watch(&self, id: i64, chat_id: Option<i64>) -> Result<bool> {
            let mut list = self.watches.lock().unwrap();
            let before = list.len();
            list.retain(|w| !(w.id == id && chat_id.map_or(true, |c| w.chat_id == c)));
            Ok(list.len() < before)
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

        fn disk_forecast(&self, _lookback_days: i64) -> Result<Option<DiskForecast>> {
            Ok(self.forecast.lock().unwrap().clone())
        }
    }

    fn test_host() -> HostInfo {
        HostInfo {
            hostname: "prod-box-01".to_string(),
            os_pretty: "Ubuntu 24.04".to_string(),
            kernel: "6.8.0".to_string(),
            arch: "x86_64".to_string(),
            cpu_model: "Test CPU".to_string(),
            cpu_cores: 4,
            mem_total_bytes: 16 * 1024 * 1024 * 1024,
            swap_total_bytes: 0,
            boot_time_unix: 1_700_000_000,
            boot_id: "boot-uuid-1".to_string(),
            capabilities: Capabilities::default(),
        }
    }

    fn test_sample(ts: i64, cpu_pct: f64, ram_pct: f64) -> Sample {
        let total_mem = 16 * 1024 * 1024 * 1024u64;
        let used_mem = ((total_mem as f64) * (ram_pct / 100.0)) as u64;
        Sample {
            ts,
            uptime_secs: 3600.0,
            cpu: CpuStats {
                total_pct: cpu_pct,
                user_pct: cpu_pct * 0.7,
                system_pct: cpu_pct * 0.2,
                iowait_pct: cpu_pct * 0.1,
                steal_pct: 0.0,
                irq_pct: 0.0,
                per_core_pct: vec![cpu_pct; 4],
            },
            mem: MemStats {
                total_bytes: total_mem,
                available_bytes: total_mem.saturating_sub(used_mem),
                used_bytes: used_mem,
                used_pct: ram_pct,
                cached_bytes: 0,
                buffers_bytes: 0,
                reclaimable_bytes: 0,
                swap_total_bytes: 0,
                swap_used_bytes: 0,
                swap_pct: 0.0,
            },
            psi: Some(PsiStats {
                cpu_some_avg10: 5.0,
                cpu_some_avg60: 4.0,
                mem_some_avg10: 1.0,
                mem_full_avg10: 0.0,
                io_some_avg10: 2.0,
                io_full_avg10: 0.0,
            }),
            load: LoadAvg {
                one: 1.0,
                five: 0.8,
                fifteen: 0.6,
            },
            disk_root_pct: 40.0,
            disk_root_used_bytes: 40 * 1024 * 1024 * 1024,
            disk_root_total_bytes: 100 * 1024 * 1024 * 1024,
            disk_io: DiskIoRate::default(),
            net: NetRate::default(),
            temperature_c: None,
            power_w: None,
            procs_total: 120,
            procs_running: 2,
            procs_blocked: 0,
            open_fds: Some(1200),
            max_fds: Some(65536),
            oom_kills_total: 0,
        }
    }

    fn test_procs() -> Vec<ProcessGroup> {
        vec![
            ProcessGroup {
                name: "rustc<test>".to_string(),
                count: 2,
                cpu_pct: 78.5,
                mem_rss_bytes: 2 * 1024 * 1024 * 1024,
                mem_pct: 12.5,
            },
            ProcessGroup {
                name: "postgres".to_string(),
                count: 5,
                cpu_pct: 12.0,
                mem_rss_bytes: 4 * 1024 * 1024 * 1024,
                mem_pct: 25.0,
            },
        ]
    }

    #[test]
    fn test_escape_html() {
        assert_eq!(
            escape_html("<script>&\"hello\"</script>"),
            "&lt;script&gt;&amp;&quot;hello&quot;&lt;/script&gt;"
        );
    }

    #[test]
    fn test_sustain_hysteresis_cooldown_and_recovery() {
        let engine = AlertEngine::new();
        let store = MockStore::default();
        let host = test_host();
        let procs = test_procs();
        let mut cfg = Config::default();
        cfg.alerts.legacy_static_alerts = true;
        cfg.alerts.sustain_secs = 60;
        cfg.alerts.hysteresis_margin = 7.0;
        cfg.alerts.cooldown_minutes = 30;
        cfg.thresholds.cpu_load = 90.0;

        // t=1000: first breach -> should NOT fire yet (0s < 60s)
        engine.evaluate_sample_with_store(&test_sample(1000, 95.0, 30.0), &[], &procs, &host, &cfg, &store, 42);
        assert!(store.outbox_items().is_empty());

        // t=1030: still breaching (30s < 60s) -> still no alert
        engine.evaluate_sample_with_store(&test_sample(1030, 94.0, 30.0), &[], &procs, &host, &cfg, &store, 42);
        assert!(store.outbox_items().is_empty());

        // t=1060: sustained 60s -> fires breach Incident Card!
        engine.evaluate_sample_with_store(&test_sample(1060, 96.0, 30.0), &[], &procs, &host, &cfg, &store, 42);
        let out = store.outbox_items();
        assert_eq!(out.len(), 1);
        assert!(out[0].1.contains("ALERT: CPU Usage"));
        assert!(out[0].1.contains("prod-box-01"));
        assert!(out[0].1.contains("rustc&lt;test&gt;"));
        assert!(out[0].1.contains("PSI (some10)"));
        let markup = out[0].2.as_deref().unwrap();
        assert!(markup.contains("chart:cpu:1"));
        assert!(markup.contains("view:top"));
        assert!(markup.contains("mute:cpu_load:60"));

        // t=1120: still breaching, inside 30m cooldown -> no reminder
        engine.evaluate_sample_with_store(&test_sample(1120, 95.0, 30.0), &[], &procs, &host, &cfg, &store, 42);
        assert_eq!(store.outbox_items().len(), 1);

        // t=2860 (1060 + 1800): cooldown elapsed -> fires continued reminder
        engine.evaluate_sample_with_store(&test_sample(2860, 93.0, 30.0), &[], &procs, &host, &cfg, &store, 42);
        assert_eq!(store.outbox_items().len(), 2);
        assert!(store.outbox_items()[1].1.contains("STILL HIGH: CPU Usage"));

        // t=2900: drops to 86% (between 83% recover threshold and 90% threshold) -> hysteresis holds active!
        engine.evaluate_sample_with_store(&test_sample(2900, 86.0, 30.0), &[], &procs, &host, &cfg, &store, 42);
        engine.evaluate_sample_with_store(&test_sample(3000, 85.0, 30.0), &[], &procs, &host, &cfg, &store, 42);
        assert_eq!(store.outbox_items().len(), 2);
        assert!(store.get_alert_state("cpu_load").unwrap().unwrap().active);

        // t=3100: drops to 80% (<= 83%) -> starts recovery sustain timer
        engine.evaluate_sample_with_store(&test_sample(3100, 80.0, 30.0), &[], &procs, &host, &cfg, &store, 42);
        assert_eq!(store.outbox_items().len(), 2);

        // t=3160: stayed <= 83% for 60s -> fires recovery!
        engine.evaluate_sample_with_store(&test_sample(3160, 75.0, 30.0), &[], &procs, &host, &cfg, &store, 42);
        assert_eq!(store.outbox_items().len(), 3);
        assert!(store.outbox_items()[2].1.contains("RECOVERED: CPU Usage"));
        assert!(!store.get_alert_state("cpu_load").unwrap().unwrap().active);
    }

    #[test]
    fn test_mute_metric_and_global_mute() {
        let engine = AlertEngine::new();
        let store = MockStore::default();
        let host = test_host();
        let mut cfg = Config::default();
        cfg.alerts.legacy_static_alerts = true;
        cfg.alerts.sustain_secs = 0;

        // Global mute suppresses alerts until t=2000
        store.set_mute("all", Some(2000));
        engine.evaluate_sample_with_store(&test_sample(1500, 95.0, 30.0), &[], &[], &host, &cfg, &store, 42);
        assert!(store.outbox_items().is_empty());
        // State still tracked active & event recorded
        assert!(store.get_alert_state("cpu_load").unwrap().unwrap().active);
        assert_eq!(store.event_list().len(), 1);

        // After global mute expires at t=2100, continued alert fires since last_sent_ts was None
        engine.evaluate_sample_with_store(&test_sample(2100, 95.0, 30.0), &[], &[], &host, &cfg, &store, 42);
        assert_eq!(store.outbox_items().len(), 1);

        // Metric-specific mute via short alias ("ram") suppresses RAM alert
        // (keep CPU in cooldown at 95% so CPU doesn't emit a recovery message)
        store.set_mute("ram", Some(3000));
        engine.evaluate_sample_with_store(&test_sample(2200, 95.0, 92.0), &[], &[], &host, &cfg, &store, 42);
        assert_eq!(store.outbox_items().len(), 1); // no RAM alert sent
        assert!(store.get_alert_state("ram_usage").unwrap().unwrap().active);
    }

    #[test]
    fn test_rapid_ram_climb() {
        let engine = AlertEngine::new();
        let store = MockStore::default();
        let host = test_host();
        let procs = test_procs();
        let mut cfg = Config::default();
        cfg.thresholds.ram_usage = 95.0; // keep below static threshold to test predictive climb
        cfg.alerts.ram_rapid_climb_pct = 18.0;
        cfg.alerts.ram_rapid_climb_window_mins = 10;
        cfg.alerts.ram_rapid_climb_min_pct = 65.0;
        cfg.alerts.cooldown_minutes = 30;

        // Low-RAM jump (16% -> 38%) is ignored by ram_rapid_climb_min_pct!
        let low_ring = vec![test_sample(900, 10.0, 16.0)];
        let low_curr = test_sample(1000, 10.0, 38.0);
        engine.evaluate_sample_with_store(&low_curr, &low_ring, &procs, &host, &cfg, &store, 42);
        assert!(store.outbox_items().is_empty());

        let ring = vec![
            test_sample(1000, 10.0, 46.0),
            test_sample(1100, 10.0, 52.0),
            test_sample(1200, 10.0, 60.0),
        ];
        let curr = test_sample(1300, 10.0, 68.0); // +22% in 5m and >= 65% floor -> triggers!

        engine.evaluate_sample_with_store(&curr, &ring, &procs, &host, &cfg, &store, 42);
        let out = store.outbox_items();
        assert_eq!(out.len(), 1);
        assert!(out[0].1.contains("Rapid RAM Climb"));
        assert!(out[0].1.contains("postgres"));
        assert!(out[0].2.as_deref().unwrap().contains("chart:ram:1"));

        // Second evaluation inside cooldown does not re-send
        let curr2 = test_sample(1360, 10.0, 70.0);
        engine.evaluate_sample_with_store(&curr2, &ring, &procs, &host, &cfg, &store, 42);
        assert_eq!(store.outbox_items().len(), 1);
    }

    #[test]
    fn test_watch_rules_fire_and_delete() {
        let engine = AlertEngine::new();
        let store = MockStore::default();
        let host = test_host();
        let cfg = Config::default();

        store.watches.lock().unwrap().push(WatchRule {
            id: 7,
            chat_id: 999,
            metric: "ram".to_string(),
            op: WatchOp::Gte,
            target: 60.0,
            created_ts: 900,
        });

        // Below target -> stays armed
        engine.evaluate_sample_with_store(&test_sample(1000, 10.0, 55.0), &[], &[], &host, &cfg, &store, 42);
        assert!(store.outbox_items().is_empty());
        assert_eq!(store.list_watches(None).unwrap().len(), 1);

        // Meets target -> fires to rule.chat_id (999), logs event, deletes rule
        engine.evaluate_sample_with_store(&test_sample(1010, 10.0, 61.5), &[], &[], &host, &cfg, &store, 42);
        let out = store.outbox_items();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, 999);
        assert!(out[0].1.contains("WATCH TRIGGERED (#7)"));
        assert!(store.list_watches(None).unwrap().is_empty());
        assert_eq!(store.event_list().len(), 1);
        assert_eq!(store.event_list()[0].2, "watch");
    }

    #[test]
    fn test_disk_forecast_daily_cooldown() {
        let engine = AlertEngine::new();
        let store = MockStore::default();
        let host = test_host();
        let mut cfg = Config::default();
        cfg.alerts.disk_full_warn_days = 7.0;

        *store.forecast.lock().unwrap() = Some(DiskForecast {
            current_pct: 82.0,
            slope_pct_per_day: 3.5,
            days_until_full: Some(5.1),
        });

        engine.evaluate_disk_forecast_with_store(10_000, &host, &cfg, &store, 42);
        assert_eq!(store.outbox_items().len(), 1);
        assert!(store.outbox_items()[0].1.contains("Disk Filling Soon"));

        // 12 hours later -> still in daily cooldown
        engine.evaluate_disk_forecast_with_store(10_000 + 43_200, &host, &cfg, &store, 42);
        assert_eq!(store.outbox_items().len(), 1);

        // 24 hours later -> fires again
        engine.evaluate_disk_forecast_with_store(10_000 + 86_400, &host, &cfg, &store, 42);
        assert_eq!(store.outbox_items().len(), 2);
    }

    #[test]
    fn test_non_percent_hysteresis_and_optional_temp() {
        assert!((compute_recover_threshold(90.0, true, 7.0) - 83.0).abs() < 1e-6);
        assert!((compute_recover_threshold(2.0, false, 7.0) - 1.7).abs() < 1e-6);

        let host = test_host();
        let cfg = Config::default();
        let mut s = test_sample(1000, 10.0, 20.0);
        s.temperature_c = None;
        s.psi = None;
        let specs = build_metric_specs(&s, &host, &cfg);
        // Default mode: hard guardrails only (ram_usage, disk_usage) when psi & temp are None
        assert_eq!(specs.len(), 2);

        s.temperature_c = Some(78.0);
        let specs_with_temp = build_metric_specs(&s, &host, &cfg);
        assert_eq!(specs_with_temp.len(), 3);
        assert!(specs_with_temp.iter().any(|m| m.key == "temperature"));
    }

    #[test]
    fn test_calibrated_stress_ignores_uncontended_cpu_and_alerts_on_sustained_contention() {
        let engine = AlertEngine::new();
        let mut baseline = RollingBaseline::default();
        baseline.window_days = 7;
        baseline.sustain_window_mins = 5;
        baseline.calibrated = true;
        baseline.span_hours = 168.0;
        baseline.stress.count = 1000;
        baseline.stress.mean = 12.0;
        baseline.stress.p95 = 48.0;
        engine.set_baseline(baseline);

        let store = MockStore::default();
        let host = test_host();
        let procs = test_procs();
        let mut cfg = Config::default();
        cfg.alerts.stress_window_mins = 5;
        cfg.alerts.stress_sustain_secs = 120;
        cfg.alerts.stress_min_floor = 35.0;

        // 1. Productive 95% CPU with low PSI & normal load -> ZERO alerts!
        let mut busy_ring = Vec::new();
        for t in (1000..=1300).step_by(30) {
            let s = test_sample(t, 95.0, 30.0);
            busy_ring.push(s.clone());
            engine.evaluate_sample_with_store(&s, &busy_ring, &procs, &host, &cfg, &store, 42);
        }
        assert!(
            store.outbox_items().is_empty(),
            "productive CPU work without contention must not alert"
        );

        // 2. Real sustained CPU contention (high PSI + high load_5m) > 7d p95 (48.0) for 120s -> ONE consolidated stress alert!
        let mut stressed_ring = Vec::new();
        for t in (2000..=2180).step_by(30) {
            let mut s = test_sample(t, 98.0, 32.0);
            s.load.five = 10.0; // 2.5 / core
            s.psi.as_mut().unwrap().cpu_some_avg10 = 62.0;
            s.psi.as_mut().unwrap().cpu_some_avg60 = 60.0;
            stressed_ring.push(s.clone());
            engine.evaluate_sample_with_store(&s, &stressed_ring, &procs, &host, &cfg, &store, 42);
        }

        let out = store.outbox_items();
        assert_eq!(out.len(), 1);
        assert!(out[0].1.contains("SUSTAINED STRESS: CPU Contention"));
        assert!(out[0].1.contains("7d p95: 48.0"));
        assert!(out[0].1.contains("rustc&lt;test&gt;"));
    }
}
