use crate::analytics::{
    compute_stress_from_sample, RollingBaseline, StressBreakdown, WindowAnalytics,
};
use crate::config::Config;
use crate::models::{
    AlertEvent, DbStats, DiskDeviceIo, DiskForecast, DiskMount, HostInfo, ListeningSocket,
    NetInterfaceInfo, ProbeResult, ProcessGroup, ProcessInfo, RemoteConnSummary, Sample,
    ServiceStatus, WatchRule, WindowSummary,
};
use chrono::{DateTime, Local, Utc};
use serde_json::{json, Value};
use std::fmt::Write as _;

const KIB: f64 = 1024.0;
const MIB: f64 = 1024.0 * 1024.0;
const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;

/// Escapes special HTML characters (`&`, `<`, `>`) for Telegram `parse_mode = "HTML"`.
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Formats an unsigned byte count into human-readable base-1024 units.
pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    format_bytes_f64(bytes as f64)
}

/// Formats a floating-point byte count into human-readable base-1024 units.
pub fn format_bytes_f64(bytes: f64) -> String {
    if !bytes.is_finite() || bytes <= 0.0 {
        return "0 B".to_string();
    }
    if bytes < KIB {
        format!("{:.0} B", bytes)
    } else if bytes < MIB {
        format!("{:.1} KB", bytes / KIB)
    } else if bytes < GIB {
        format!("{:.1} MB", bytes / MIB)
    } else if bytes < TIB {
        format!("{:.2} GB", bytes / GIB)
    } else {
        format!("{:.2} TB", bytes / TIB)
    }
}

/// Formats uptime seconds into a compact human-readable string (e.g. `4d 12h 05m`).
pub fn format_uptime(secs: f64) -> String {
    let total = if secs.is_finite() && secs > 0.0 {
        secs as u64
    } else {
        0
    };
    let days = total / 86_400;
    let hours = (total % 86_400) / 3_600;
    let mins = (total % 3_600) / 60;
    let rem_secs = total % 60;

    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else if mins > 0 {
        format!("{mins}m {rem_secs}s")
    } else {
        format!("{rem_secs}s")
    }
}

/// Returns a traffic-light badge comparing `value` against `danger` threshold:
/// `🔴` >= 100%, `🟡` >= 85%, `🟢` otherwise.
pub fn status_badge(value: f64, danger: f64) -> &'static str {
    if !value.is_finite() || !danger.is_finite() || danger <= 0.0 {
        return "🟢";
    }
    if value >= danger {
        "🔴"
    } else if value >= danger * 0.85 {
        "🟡"
    } else {
        "🟢"
    }
}

fn format_gb_short(bytes: u64) -> String {
    let gb = bytes as f64 / GIB;
    if gb >= 100.0 {
        format!("{gb:.0}G")
    } else {
        format!("{gb:.1}G")
    }
}

fn format_ts_local(ts: i64) -> String {
    DateTime::<Utc>::from_timestamp(ts, 0)
        .map(|dt| {
            dt.with_timezone(&Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|| "unknown".to_string())
}

fn format_ts_short(ts: i64) -> String {
    DateTime::<Utc>::from_timestamp(ts, 0)
        .map(|dt| dt.with_timezone(&Local).format("%m-%d %H:%M").to_string())
        .unwrap_or_else(|| "-".to_string())
}

fn format_time_hms(ts: i64) -> String {
    DateTime::<Utc>::from_timestamp(ts, 0)
        .map(|dt| dt.with_timezone(&Local).format("%H:%M:%S").to_string())
        .unwrap_or_else(|| "--:--:--".to_string())
}

fn trunc_chars(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else if max_chars == 1 {
        "…".to_string()
    } else {
        let mut out: String = s.chars().take(max_chars - 1).collect();
        out.push('…');
        out
    }
}

fn host_display_name<'a>(host: &'a HostInfo, cfg: &'a Config) -> &'a str {
    cfg.general
        .host_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&host.hostname)
}

fn worst_badge<'a>(badges: &[&'a str]) -> &'a str {
    if badges.contains(&"🔴") {
        "🔴"
    } else if badges.contains(&"🟡") {
        "🟡"
    } else {
        "🟢"
    }
}

/// Renders the primary live status card (HTML + inline navigation keyboard).
pub fn render_status_card(
    host: &HostInfo,
    sample: &Sample,
    cfg: &Config,
    services: &[ServiceStatus],
    probes: &[ProbeResult],
    forecast: Option<&DiskForecast>,
) -> (String, Value) {
    let title = html_escape(host_display_name(host, cfg));
    let uptime = format_uptime(sample.uptime_secs);
    let clock = format_time_hms(sample.ts);

    let cores = host.cpu_cores.max(1);
    let cpu_badge = status_badge(sample.cpu.total_pct, cfg.thresholds.cpu_load);
    let load_danger = cfg.thresholds.load_per_core * cores as f64;
    let load_badge = status_badge(sample.load.one, load_danger);
    let ram_badge = status_badge(sample.mem.used_pct, cfg.thresholds.ram_usage);
    let disk_badge = status_badge(sample.disk_root_pct, cfg.thresholds.disk_usage);

    let mut grid = String::new();

    let _ = writeln!(
        grid,
        "{cpu_badge} CPU   : {:5.1}% (u{:.0} s{:.0} io{:.0})",
        sample.cpu.total_pct, sample.cpu.user_pct, sample.cpu.system_pct, sample.cpu.iowait_pct
    );

    let _ = writeln!(
        grid,
        "{load_badge} Load  : {:.2} / {:.2} / {:.2} ({cores}c)",
        sample.load.one, sample.load.five, sample.load.fifteen
    );

    let ram_used_g = format_gb_short(sample.mem.used_bytes);
    let ram_tot_g = format_gb_short(sample.mem.total_bytes);
    let ram_avail_g = format_gb_short(sample.mem.available_bytes);
    if host.capabilities.has_swap {
        let _ = writeln!(
            grid,
            "{ram_badge} RAM   : {:5.1}% {ram_used_g}/{ram_tot_g} av {ram_avail_g}",
            sample.mem.used_pct
        );
        let swap_badge = status_badge(sample.mem.swap_pct, 80.0);
        let swap_used_g = format_gb_short(sample.mem.swap_used_bytes);
        let swap_tot_g = format_gb_short(sample.mem.swap_total_bytes);
        let _ = writeln!(
            grid,
            "{swap_badge} Swap  : {:5.1}% {swap_used_g}/{swap_tot_g}",
            sample.mem.swap_pct
        );
    } else {
        let _ = writeln!(
            grid,
            "{ram_badge} RAM   : {:5.1}% {ram_used_g}/{ram_tot_g} av {ram_avail_g} (0 swap)",
            sample.mem.used_pct
        );
    }

    if let Some(psi) = &sample.psi {
        let psi_badge = worst_badge(&[
            status_badge(psi.cpu_some_avg10, cfg.thresholds.psi_cpu_some),
            status_badge(psi.mem_some_avg10, cfg.thresholds.psi_mem_some),
            status_badge(psi.io_some_avg10, cfg.thresholds.psi_io_some),
        ]);
        let _ = writeln!(
            grid,
            "{psi_badge} PSI   : c{:.1} m{:.1} io{:.1}%",
            psi.cpu_some_avg10, psi.mem_some_avg10, psi.io_some_avg10
        );
    }

    if let Some(temp) = sample.temperature_c {
        let temp_badge = status_badge(temp, cfg.thresholds.temperature);
        let _ = writeln!(grid, "{temp_badge} Temp  : {temp:5.1}°C");
    }

    if let Some(power) = sample.power_w {
        let _ = writeln!(grid, "⚡ Power : {power:5.1} W");
    }

    let disk_used_g = format_gb_short(sample.disk_root_used_bytes);
    let disk_tot_g = format_gb_short(sample.disk_root_total_bytes);
    let eta_note = forecast
        .and_then(|f| f.days_until_full)
        .filter(|d| d.is_finite() && *d >= 0.0 && *d < 30.0)
        .map(|d| format!(" ETA {:.0}d", d))
        .unwrap_or_default();
    let _ = writeln!(
        grid,
        "{disk_badge} Disk/ : {:5.1}% {disk_used_g}/{disk_tot_g}{eta_note}",
        sample.disk_root_pct
    );

    let d_read_mbs = sample.disk_io.read_bytes_per_sec / MIB;
    let d_write_mbs = sample.disk_io.write_bytes_per_sec / MIB;
    let _ = writeln!(
        grid,
        "💾 DskIO : R {d_read_mbs:.1} / W {d_write_mbs:.1} MB/s"
    );

    let net_rx_mbs = sample.net.rx_bytes_per_sec / MIB;
    let net_tx_mbs = sample.net.tx_bytes_per_sec / MIB;
    let _ = writeln!(
        grid,
        "🌐 Net   : ↓ {net_rx_mbs:.2} / ↑ {net_tx_mbs:.2} MB/s"
    );

    if sample.oom_kills_total > 0 {
        let _ = write!(
            grid,
            "🔴 Procs : {} ({} run, {} blk) OOM:{}",
            sample.procs_total, sample.procs_running, sample.procs_blocked, sample.oom_kills_total
        );
    } else {
        let _ = write!(
            grid,
            "⚙  Procs : {} ({} run, {} blk)",
            sample.procs_total, sample.procs_running, sample.procs_blocked
        );
    }

    let mut out = format!(
        "🖥 <b>{title}</b>  <i>up {uptime} • {clock}</i>\n<pre>{}</pre>",
        html_escape(&grid)
    );

    if !services.is_empty() {
        let healthy = services.iter().filter(|s| s.is_healthy()).count();
        let total = services.len();
        if healthy == total {
            let _ = write!(out, "\n🟢 <b>Services:</b> {healthy}/{total} up");
        } else {
            let down_names: Vec<String> = services
                .iter()
                .filter(|s| !s.is_healthy())
                .take(4)
                .map(|s| html_escape(&s.name))
                .collect();
            let _ = write!(
                out,
                "\n🔴 <b>Services:</b> {healthy}/{total} up (down: {})",
                down_names.join(", ")
            );
        }
    }

    if !probes.is_empty() {
        let ok_count = probes.iter().filter(|p| p.ok).count();
        let total = probes.len();
        if ok_count == total {
            let _ = write!(out, "\n🟢 <b>Probes:</b> {ok_count}/{total} ok");
        } else {
            let failing: Vec<String> = probes
                .iter()
                .filter(|p| !p.ok)
                .take(4)
                .map(|p| html_escape(&p.name))
                .collect();
            let _ = write!(
                out,
                "\n🔴 <b>Probes:</b> {ok_count}/{total} ok (fail: {})",
                failing.join(", ")
            );
        }
    }

    let keyboard = json!({
        "inline_keyboard": [
            [
                { "text": "🔄 Refresh", "callback_data": "nav:status" },
                { "text": "📊 Overview PNG", "callback_data": "chart:overview:24h" }
            ],
            [
                { "text": "🧠 Top Procs", "callback_data": "nav:top:cpu" },
                { "text": "🧩 Services", "callback_data": "nav:services" }
            ],
            [
                { "text": "💾 Disks", "callback_data": "nav:disks" },
                { "text": "🌐 Network", "callback_data": "nav:net" }
            ],
            [
                { "text": "🔥 Stress", "callback_data": "nav:stress" },
                { "text": "📈 24h Summary", "callback_data": "summary:24h" },
                { "text": "⚙️ Alerts", "callback_data": "nav:settings" }
            ]
        ]
    });

    (out, keyboard)
}

/// Renders a detailed telemetry card covering host specs, CPU breakdown, RAM, PSI, I/O, FDs & capabilities.
pub fn render_detail_card(host: &HostInfo, sample: &Sample) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "🔬 <b>Detailed Telemetry — {}</b>",
        html_escape(&host.hostname)
    );
    let _ = writeln!(
        out,
        "<i>{} • {} ({})</i>",
        html_escape(&host.os_pretty),
        html_escape(&host.kernel),
        html_escape(&host.arch)
    );
    let _ = writeln!(
        out,
        "<i>CPU: {} ({} cores) • Up {}</i>",
        html_escape(trunc_chars(&host.cpu_model, 48).as_str()),
        host.cpu_cores,
        format_uptime(sample.uptime_secs)
    );

    let mut pre = String::new();
    let _ = writeln!(
        pre,
        "CPU   : {:5.1}%  usr {:4.1} sys {:4.1}",
        sample.cpu.total_pct, sample.cpu.user_pct, sample.cpu.system_pct
    );
    let _ = writeln!(
        pre,
        "        io {:4.1}  stl {:4.1} irq {:4.1}",
        sample.cpu.iowait_pct, sample.cpu.steal_pct, sample.cpu.irq_pct
    );
    if !sample.cpu.per_core_pct.is_empty() {
        let mut core_line = String::from("Cores :");
        for (idx, pct) in sample.cpu.per_core_pct.iter().take(16).enumerate() {
            let _ = write!(core_line, " c{idx}:{pct:.0}%");
            if (idx + 1) % 4 == 0 && idx + 1 < sample.cpu.per_core_pct.len().min(16) {
                core_line.push_str("\n       ");
            }
        }
        if sample.cpu.per_core_pct.len() > 16 {
            let _ = write!(core_line, " (+{})", sample.cpu.per_core_pct.len() - 16);
        }
        let _ = writeln!(pre, "{core_line}");
    }

    let _ = writeln!(
        pre,
        "Load  : {:.2} / {:.2} / {:.2}",
        sample.load.one, sample.load.five, sample.load.fifteen
    );
    let _ = writeln!(
        pre,
        "RAM   : {} / {} ({:.1}%)",
        format_bytes(sample.mem.used_bytes),
        format_bytes(sample.mem.total_bytes),
        sample.mem.used_pct
    );
    let _ = writeln!(
        pre,
        "        avail {}  cache {}",
        format_bytes(sample.mem.available_bytes),
        format_bytes(sample.mem.cached_bytes)
    );
    let _ = writeln!(
        pre,
        "        buf {}  recl {}",
        format_bytes(sample.mem.buffers_bytes),
        format_bytes(sample.mem.reclaimable_bytes)
    );

    if host.capabilities.has_swap {
        let _ = writeln!(
            pre,
            "Swap  : {} / {} ({:.1}%)",
            format_bytes(sample.mem.swap_used_bytes),
            format_bytes(sample.mem.swap_total_bytes),
            sample.mem.swap_pct
        );
    } else {
        let _ = writeln!(pre, "Swap  : disabled (0 swap)");
    }

    if let Some(psi) = &sample.psi {
        let _ = writeln!(
            pre,
            "PSI   : cpu {:.1}% (60s {:.1}%)",
            psi.cpu_some_avg10, psi.cpu_some_avg60
        );
        let _ = writeln!(
            pre,
            "        mem some {:.1}% / full {:.1}%",
            psi.mem_some_avg10, psi.mem_full_avg10
        );
        let _ = writeln!(
            pre,
            "        io  some {:.1}% / full {:.1}%",
            psi.io_some_avg10, psi.io_full_avg10
        );
    }

    if let Some(temp) = sample.temperature_c {
        let _ = writeln!(pre, "Temp  : {:.1}°C", temp);
    }
    if let Some(power) = sample.power_w {
        let _ = writeln!(pre, "Power : {:.2} W", power);
    }

    let _ = writeln!(
        pre,
        "Disk/ : {} / {} ({:.1}%)",
        format_bytes(sample.disk_root_used_bytes),
        format_bytes(sample.disk_root_total_bytes),
        sample.disk_root_pct
    );
    let _ = writeln!(
        pre,
        "DskIO : R {:.2} / W {:.2} MB/s ({:.0}/{:.0} IOPS)",
        sample.disk_io.read_bytes_per_sec / MIB,
        sample.disk_io.write_bytes_per_sec / MIB,
        sample.disk_io.read_iops,
        sample.disk_io.write_iops
    );
    let _ = writeln!(
        pre,
        "        tot R {} / W {}",
        format_bytes(sample.disk_io.total_read_bytes),
        format_bytes(sample.disk_io.total_write_bytes)
    );
    let _ = writeln!(
        pre,
        "Net   : ↓ {:.2} / ↑ {:.2} MB/s",
        sample.net.rx_bytes_per_sec / MIB,
        sample.net.tx_bytes_per_sec / MIB
    );
    let _ = writeln!(
        pre,
        "        tot ↓ {} / ↑ {}",
        format_bytes(sample.net.total_rx_bytes),
        format_bytes(sample.net.total_tx_bytes)
    );
    if sample.net.rx_errors > 0
        || sample.net.tx_errors > 0
        || sample.net.rx_drops > 0
        || sample.net.tx_drops > 0
    {
        let _ = writeln!(
            pre,
            "        err rx:{} tx:{}  drop rx:{} tx:{}",
            sample.net.rx_errors, sample.net.tx_errors, sample.net.rx_drops, sample.net.tx_drops
        );
    }

    let _ = writeln!(
        pre,
        "Procs : {} total ({} run, {} blk)  OOM:{}",
        sample.procs_total, sample.procs_running, sample.procs_blocked, sample.oom_kills_total
    );

    if let (Some(open), Some(max)) = (sample.open_fds, sample.max_fds) {
        let pct = if max > 0 {
            (open as f64 / max as f64) * 100.0
        } else {
            0.0
        };
        let _ = writeln!(pre, "FDs   : {open} / {max} ({pct:.1}%)");
    } else if let Some(open) = sample.open_fds {
        let _ = writeln!(pre, "FDs   : {open} open");
    }

    let _ = write!(pre, "Boot  : {}", format_ts_local(host.boot_time_unix));

    let _ = write!(out, "<pre>{}</pre>", html_escape(&pre));
    out
}

/// Renders top individual processes sorted by `sort_by` (`"cpu"` or `"mem"`) with inline toggle buttons.
pub fn render_top_procs(procs: &[ProcessInfo], sort_by: &str) -> (String, Value) {
    let sort_norm = if sort_by.eq_ignore_ascii_case("mem") {
        "mem"
    } else {
        "cpu"
    };
    let sort_label = if sort_norm == "mem" { "MEM" } else { "CPU" };

    let mut out = format!("🧠 <b>Top Processes</b> (sorted by <b>{sort_label}</b>)\n");

    if procs.is_empty() {
        out.push_str("<i>No process samples available yet.</i>");
    } else {
        let mut table = String::from("  PID  CPU%   RSS     THR NAME\n");
        for p in procs.iter().take(20) {
            let rss = format_bytes(p.mem_rss_bytes);
            let name = trunc_chars(&p.name, 16);
            let _ = writeln!(
                table,
                "{:>5} {:5.1} {:>7} {:>3} {}",
                p.pid, p.cpu_pct, rss, p.threads, name
            );
        }
        let _ = write!(out, "<pre>{}</pre>", html_escape(table.trim_end()));
    }

    let cpu_btn = if sort_norm == "cpu" { "✓ CPU" } else { "CPU" };
    let mem_btn = if sort_norm == "mem" { "✓ MEM" } else { "MEM" };

    let keyboard = json!({
        "inline_keyboard": [
            [
                { "text": cpu_btn, "callback_data": "nav:top:cpu" },
                { "text": mem_btn, "callback_data": "nav:top:mem" },
                { "text": "Grouped", "callback_data": format!("nav:top:group_{sort_norm}") }
            ],
            [
                { "text": "🔄 Refresh", "callback_data": format!("nav:top:{sort_norm}") },
                { "text": "⬅️ Back", "callback_data": "nav:status" }
            ]
        ]
    });

    (out, keyboard)
}

/// Renders top process groups aggregated by name with inline toggle buttons.
pub fn render_top_groups(groups: &[ProcessGroup], sort_by: &str) -> (String, Value) {
    let sort_norm = if sort_by.eq_ignore_ascii_case("mem") {
        "mem"
    } else {
        "cpu"
    };
    let sort_label = if sort_norm == "mem" { "MEM" } else { "CPU" };

    let mut out = format!("🧠 <b>Top Process Groups</b> (sorted by <b>{sort_label}</b>)\n");

    if groups.is_empty() {
        out.push_str("<i>No process groups available yet.</i>");
    } else {
        let mut table = String::from("CNT  CPU%  MEM%    RSS   GROUP\n");
        for g in groups.iter().take(20) {
            let rss = format_bytes(g.mem_rss_bytes);
            let name = trunc_chars(&g.name, 16);
            let _ = writeln!(
                table,
                "{:>3} {:5.1} {:5.1} {:>8} {}",
                g.count, g.cpu_pct, g.mem_pct, rss, name
            );
        }
        let _ = write!(out, "<pre>{}</pre>", html_escape(table.trim_end()));
    }

    let cpu_btn = if sort_norm == "cpu" { "✓ CPU" } else { "CPU" };
    let mem_btn = if sort_norm == "mem" { "✓ MEM" } else { "MEM" };

    let keyboard = json!({
        "inline_keyboard": [
            [
                { "text": cpu_btn, "callback_data": "nav:top:group_cpu" },
                { "text": mem_btn, "callback_data": "nav:top:group_mem" },
                { "text": "Individual", "callback_data": format!("nav:top:{sort_norm}") }
            ],
            [
                { "text": "🔄 Refresh", "callback_data": format!("nav:top:group_{sort_norm}") },
                { "text": "⬅️ Back", "callback_data": "nav:status" }
            ]
        ]
    });

    (out, keyboard)
}

/// Renders mounted filesystems, block device I/O throughput, and optional root disk forecast.
pub fn render_disks(
    mounts: &[DiskMount],
    devices: &[DiskDeviceIo],
    forecast: Option<&DiskForecast>,
) -> String {
    let mut out = String::from("💾 <b>Disks &amp; Storage</b>\n");

    if mounts.is_empty() {
        out.push_str("<i>No disk mounts detected.</i>\n");
    } else {
        let mut table = String::from("MOUNT        USED/TOT    USE%  INOD\n");
        for m in mounts.iter().take(15) {
            let mp = trunc_chars(&m.mountpoint, 11);
            let used = format_gb_short(m.used_bytes);
            let tot = format_gb_short(m.total_bytes);
            let pair = format!("{used}/{tot}");
            let inod = m
                .inodes_used_pct
                .map(|v| format!("{v:4.0}%"))
                .unwrap_or_else(|| "   - ".to_string());
            let _ = writeln!(table, "{:<11} {:>11} {:5.1}% {inod}", mp, pair, m.used_pct);
        }
        let _ = writeln!(out, "<pre>{}</pre>", html_escape(table.trim_end()));
    }

    if let Some(f) = forecast {
        let eta = match f.days_until_full {
            Some(d) if d.is_finite() && d >= 0.0 => format!("~{:.1} days until 100%", d),
            _ => "stable / not filling".to_string(),
        };
        let _ = writeln!(
            out,
            "📈 <b>Root Forecast:</b> {:.1}% now, {:+.2}%/day ({})",
            f.current_pct, f.slope_pct_per_day, eta
        );
    }

    if !devices.is_empty() {
        let mut io_table = String::from("DEV       R MB/s  W MB/s   TOT R/W\n");
        for d in devices.iter().take(12) {
            let name = trunc_chars(&d.name, 8);
            let r_mbs = d.read_bytes_per_sec / MIB;
            let w_mbs = d.write_bytes_per_sec / MIB;
            let tot = format!(
                "{}/{}",
                format_gb_short(d.read_bytes_total),
                format_gb_short(d.write_bytes_total)
            );
            let _ = writeln!(
                io_table,
                "{:<8} {:7.2} {:7.2} {:>9}",
                name, r_mbs, w_mbs, tot
            );
        }
        let _ = write!(
            out,
            "\n<b>Block Device I/O</b>\n<pre>{}</pre>",
            html_escape(io_table.trim_end())
        );
    }

    out.trim_end().to_string()
}

/// Renders aggregate network stats and per-interface breakdown.
pub fn render_net(sample: &Sample, ifaces: &[NetInterfaceInfo]) -> String {
    let mut out = String::from("🌐 <b>Network Telemetry</b>\n");
    let rx_mbs = sample.net.rx_bytes_per_sec / MIB;
    let tx_mbs = sample.net.tx_bytes_per_sec / MIB;
    let _ = writeln!(
        out,
        "<b>Aggregate:</b> ↓ {:.2} MB/s • ↑ {:.2} MB/s\n<b>Since boot:</b> ↓ {} • ↑ {} (err {}/{}, drop {}/{})",
        rx_mbs,
        tx_mbs,
        format_bytes(sample.net.total_rx_bytes),
        format_bytes(sample.net.total_tx_bytes),
        sample.net.rx_errors,
        sample.net.tx_errors,
        sample.net.rx_drops,
        sample.net.tx_drops
    );

    if ifaces.is_empty() {
        out.push_str("\n<i>No active non-loopback interfaces reported.</i>");
    } else {
        let mut table = String::from("IFACE    IP               ↓/↑ MB/s\n");
        for iface in ifaces.iter().take(12) {
            let name = trunc_chars(&iface.name, 8);
            let ip = trunc_chars(iface.ipv4.as_deref().unwrap_or("-"), 15);
            let rx = iface.rx_bytes_per_sec / MIB;
            let tx = iface.tx_bytes_per_sec / MIB;
            let _ = writeln!(table, "{:<8} {:<15} {:4.2}/{:4.2}", name, ip, rx, tx);
            let _ = writeln!(
                table,
                "         tot ↓{:<8} ↑{:<8} e:{} d:{}",
                format_bytes(iface.rx_bytes_total),
                format_bytes(iface.tx_bytes_total),
                iface.errors,
                iface.drops
            );
        }
        let _ = write!(out, "\n<pre>{}</pre>", html_escape(table.trim_end()));
    }

    out
}

/// Renders listening TCP/UDP sockets.
pub fn render_listening(sockets: &[ListeningSocket]) -> String {
    let mut out = format!("🔌 <b>Listening Ports</b> ({})\n", sockets.len());
    if sockets.is_empty() {
        out.push_str("<i>No listening sockets found.</i>");
        return out;
    }

    let max_rows = 35;
    let mut table = String::from("PROTO ADDR:PORT             PID   PROC\n");
    for s in sockets.iter().take(max_rows) {
        let addr_port = trunc_chars(&format!("{}:{}", s.local_addr, s.port), 20);
        let pid = s
            .pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".to_string());
        let proc_name = trunc_chars(s.process.as_deref().unwrap_or("-"), 11);
        let _ = writeln!(
            table,
            "{:<5} {:<20} {:>5} {}",
            trunc_chars(&s.proto, 5),
            addr_port,
            pid,
            proc_name
        );
    }

    let _ = write!(out, "<pre>{}</pre>", html_escape(table.trim_end()));
    if sockets.len() > max_rows {
        let _ = write!(
            out,
            "\n<i>… and {} more sockets</i>",
            sockets.len() - max_rows
        );
    }
    out
}

/// Renders active remote peer connections grouped by remote IP.
pub fn render_conns(conns: &[RemoteConnSummary]) -> String {
    let total: usize = conns.iter().map(|c| c.count).sum();
    let mut out = format!(
        "🔗 <b>Active Remote Connections</b> ({total} across {} IPs)\n",
        conns.len()
    );
    if conns.is_empty() {
        out.push_str("<i>No established remote connections.</i>");
        return out;
    }

    let max_rows = 30;
    let mut table = String::from("REMOTE IP                        CONNS\n");
    for c in conns.iter().take(max_rows) {
        let ip = trunc_chars(&c.remote_ip, 32);
        let _ = writeln!(table, "{:<32} {:>5}", ip, c.count);
    }
    let _ = write!(out, "<pre>{}</pre>", html_escape(table.trim_end()));
    if conns.len() > max_rows {
        let _ = write!(
            out,
            "\n<i>… and {} more remote IPs</i>",
            conns.len() - max_rows
        );
    }
    out
}

/// Renders monitored systemd services and any failed system/user units (strictly read-only).
pub fn render_services(
    services: &[ServiceStatus],
    failed_sys: &[String],
    failed_user: &[String],
) -> String {
    let mut out = String::from("🧩 <b>Systemd Services</b> <i>(read-only)</i>\n");

    if services.is_empty() {
        out.push_str("<i>No watched services configured.</i>\n");
    } else {
        for s in services {
            let icon = if s.is_healthy() { "🟢" } else { "🔴" };
            let name = html_escape(&s.name);
            let scope = s.scope.as_str();
            let state = html_escape(&format!("{}/{}", s.active_state, s.sub_state));
            let mut extras = Vec::new();
            if let Some(pid) = s.main_pid.filter(|p| *p > 0) {
                extras.push(format!("pid {pid}"));
            }
            if let Some(mem) = s.memory_bytes {
                extras.push(format_bytes(mem));
            }
            if let Some(restarts) = s.restarts.filter(|r| *r > 0) {
                extras.push(format!("{restarts} restarts"));
            }
            let extra_str = if extras.is_empty() {
                String::new()
            } else {
                format!(" • {}", extras.join(", "))
            };
            let _ = writeln!(
                out,
                "{icon} <code>{name}</code> [{scope}] {state}{extra_str}"
            );
        }
    }

    if !failed_sys.is_empty() {
        let items: Vec<String> = failed_sys.iter().take(10).map(|u| html_escape(u)).collect();
        let _ = writeln!(
            out,
            "\n🔴 <b>Failed System Units ({}):</b>\n<code>{}</code>",
            failed_sys.len(),
            items.join("\n")
        );
    }

    if !failed_user.is_empty() {
        let items: Vec<String> = failed_user
            .iter()
            .take(10)
            .map(|u| html_escape(u))
            .collect();
        let _ = writeln!(
            out,
            "\n🟠 <b>Failed User Units ({}):</b>\n<code>{}</code>",
            failed_user.len(),
            items.join("\n")
        );
    }

    if failed_sys.is_empty() && failed_user.is_empty() {
        out.push_str("\n✅ No failed systemd units detected.");
    }

    out.trim_end().to_string()
}

/// Renders HTTP/TCP probe results.
pub fn render_probes(probes: &[ProbeResult]) -> String {
    let mut out = String::from("🩺 <b>Endpoint Probes</b>\n");
    if probes.is_empty() {
        out.push_str("<i>No probes configured in config.toml.</i>");
        return out;
    }

    let ok_count = probes.iter().filter(|p| p.ok).count();
    let _ = writeln!(out, "<i>{ok_count}/{} healthy</i>\n", probes.len());

    for p in probes {
        let icon = if p.ok { "🟢" } else { "🔴" };
        let name = html_escape(&p.name);
        let kind = html_escape(&p.kind.to_ascii_uppercase());
        let target = html_escape(trunc_chars(&p.target, 36).as_str());
        let detail = html_escape(trunc_chars(&p.detail, 60).as_str());
        let checked = format_time_hms(p.checked_ts);
        let _ = writeln!(
            out,
            "{icon} <b>{name}</b> [{kind}] <code>{target}</code>\n   {} ms • {detail} <i>({checked})</i>",
            p.latency_ms
        );
    }

    out.trim_end().to_string()
}

fn window_code_from_hours(hours: u64) -> String {
    match hours {
        1 => "1h".to_string(),
        6 => "6h".to_string(),
        24 => "24h".to_string(),
        72 => "72h".to_string(),
        168 => "7d".to_string(),
        720 => "30d".to_string(),
        h if h % 24 == 0 && h >= 48 => format!("{}d", h / 24),
        h => format!("{h}h"),
    }
}

/// Renders a historical window summary with timeframe selector buttons.
pub fn render_summary(
    window_hours: u64,
    summary: &WindowSummary,
    host_label: &str,
) -> (String, Value) {
    let code = window_code_from_hours(window_hours);
    let label = html_escape(host_label);

    let mut out = format!("📈 <b>{label} — {code} Summary</b>\n");

    if summary.sample_count == 0 {
        out.push_str("<i>No historical samples recorded for this window yet.</i>");
    } else {
        let mut pre = String::new();
        let _ = writeln!(pre, "Metric    Min    Avg    Max");
        let _ = writeln!(
            pre,
            "CPU %   {:5.1}  {:5.1}  {:5.1}",
            summary.cpu_min, summary.cpu_avg, summary.cpu_max
        );
        let _ = writeln!(
            pre,
            "RAM %   {:5.1}  {:5.1}  {:5.1}",
            summary.ram_min, summary.ram_avg, summary.ram_max
        );
        let _ = writeln!(
            pre,
            "Disk %  {:5.1}  {:5.1}  {:5.1}",
            summary.disk_min, summary.disk_avg, summary.disk_max
        );
        let _ = writeln!(
            pre,
            "Load1       -  {:5.2}  {:5.2}",
            summary.load_avg, summary.load_max
        );

        if summary.psi_cpu_max.is_some()
            || summary.psi_mem_max.is_some()
            || summary.psi_io_max.is_some()
        {
            let c = summary
                .psi_cpu_max
                .map(|v| format!("{v:.1}%"))
                .unwrap_or_else(|| "-".into());
            let m = summary
                .psi_mem_max
                .map(|v| format!("{v:.1}%"))
                .unwrap_or_else(|| "-".into());
            let io = summary
                .psi_io_max
                .map(|v| format!("{v:.1}%"))
                .unwrap_or_else(|| "-".into());
            let _ = writeln!(pre, "PSI max c:{c} m:{m} io:{io}");
        }

        if let (Some(t_avg), Some(t_max)) = (summary.temp_avg, summary.temp_max) {
            let _ = writeln!(pre, "Temp °C     -  {:5.1}  {:5.1}", t_avg, t_max);
        } else if let Some(t_max) = summary.temp_max {
            let _ = writeln!(pre, "Temp °C     -      -  {:5.1}", t_max);
        }

        let _ = writeln!(
            pre,
            "Disk IO avg R {:.2} / W {:.2} MB/s",
            summary.disk_read_avg_mbs, summary.disk_write_avg_mbs
        );
        let _ = writeln!(
            pre,
            "Net tot ↓ {} / ↑ {}",
            format_bytes_f64(summary.net_rx_total_mb * MIB),
            format_bytes_f64(summary.net_tx_total_mb * MIB)
        );
        let _ = write!(pre, "Samples {}", summary.sample_count);

        let _ = write!(out, "<pre>{}</pre>", html_escape(&pre));
    }

    let btn = |w: &str, h: u64| {
        let text = if window_hours == h {
            format!("✓ {w}")
        } else {
            w.to_string()
        };
        json!({ "text": text, "callback_data": format!("summary:{w}") })
    };

    let overview_window = match window_hours {
        h if h <= 1 => "1h",
        h if h <= 6 => "6h",
        h if h <= 24 => "24h",
        _ => "7d",
    };

    let keyboard = json!({
        "inline_keyboard": [
            [
                btn("6h", 6),
                btn("24h", 24),
                btn("72h", 72),
                btn("7d", 168),
                btn("30d", 720)
            ],
            [
                { "text": "📊 Overview PNG", "callback_data": format!("chart:overview:{overview_window}") },
                { "text": "⬅️ Status", "callback_data": "nav:status" }
            ]
        ]
    });

    (out, keyboard)
}

fn fmt_delta(val: f64, baseline: f64, has_baseline: bool) -> String {
    if !has_baseline || !val.is_finite() || !baseline.is_finite() {
        return "   -".to_string();
    }
    let d = val - baseline;
    if d.abs() < 0.05 {
        "  0.0".to_string()
    } else {
        format!("{:+5.1}", d)
    }
}

fn stress_bar(val: f64) -> String {
    let filled = ((val.clamp(0.0, 100.0) / 10.0).round() as usize).min(10);
    format!("{}{}", "█".repeat(filled), "░".repeat(10 - filled))
}

/// Renders calibrated percentile + rolling-baseline analytics for `/summary`.
pub fn render_analytics_summary(analytics: &WindowAnalytics, host_label: &str) -> (String, Value) {
    let window_hours = analytics.window_hours;
    let code = window_code_from_hours(window_hours);
    let label = html_escape(host_label);
    let b = &analytics.baseline_7d;
    let has_base = b.sample_count > 0;
    let b_days = b.window_days.max(1);
    let win_mins = b.sustain_window_mins.max(1);

    let mut out = format!("📈 <b>{label} — {code} Analytics</b>\n");

    if analytics.sample_count == 0 {
        out.push_str("<i>No historical samples recorded for this window yet.</i>");
    } else {
        let ep_count = analytics.episodes.len();
        let stress_icon = if ep_count == 0 {
            "🟢"
        } else if analytics.stressed_pct() >= 10.0 {
            "🔴"
        } else {
            "🟡"
        };
        let cal_tag = if b.calibrated {
            format!("{b_days}d p95 {:.1}", analytics.threshold_used)
        } else {
            format!("warm-up {:.1}", analytics.threshold_used)
        };
        let _ = writeln!(
            out,
            "{stress_icon} <b>Stress ({win_mins}m MA):</b> p50 <b>{:.1}</b> · p95 <b>{:.1}</b> · max {:.1} <i>({cal_tag})</i>",
            analytics.stress.p50, analytics.stress.p95, analytics.stress.max
        );
        if ep_count == 0 {
            let _ = writeln!(
                out,
                "• <b>Abnormal episodes:</b> 0 (0m above calibrated p95)"
            );
        } else {
            let _ = writeln!(
                out,
                "• <b>Abnormal episodes:</b> <b>{}</b> ({}m / {:.1}% of window · driver: <b>{}</b>)",
                ep_count,
                analytics.stressed_mins,
                analytics.stressed_pct(),
                html_escape(analytics.dominant_driver.short_label()),
            );
        }

        let mut pre = String::new();
        let _ = writeln!(pre, "Metric    p50    p95    p99  Δ{b_days}d");
        let _ = writeln!(
            pre,
            "Stress  {:5.1}  {:5.1}  {:5.1} {}",
            analytics.stress.p50,
            analytics.stress.p95,
            analytics.stress.p99,
            fmt_delta(analytics.stress.mean, b.stress.mean, has_base),
        );
        let _ = writeln!(
            pre,
            "CPU %   {:5.1}  {:5.1}  {:5.1} {}",
            analytics.cpu.p50,
            analytics.cpu.p95,
            analytics.cpu.p99,
            fmt_delta(analytics.cpu.mean, b.cpu.mean, has_base),
        );
        let _ = writeln!(
            pre,
            "RAM %   {:5.1}  {:5.1}  {:5.1} {}",
            analytics.ram.p50,
            analytics.ram.p95,
            analytics.ram.p99,
            fmt_delta(analytics.ram.mean, b.ram.mean, has_base),
        );
        let _ = writeln!(
            pre,
            "Load/c  {:5.2}  {:5.2}  {:5.2} {}",
            analytics.load_per_core.p50,
            analytics.load_per_core.p95,
            analytics.load_per_core.p99,
            fmt_delta(analytics.load_per_core.mean, b.load_per_core.mean, has_base),
        );
        let _ = writeln!(
            pre,
            "Disk %  avg {:4.1}  max {:4.1}",
            analytics.disk_avg, analytics.disk_max
        );

        if analytics.psi_cpu_p95.is_some()
            || analytics.psi_mem_p95.is_some()
            || analytics.psi_io_p95.is_some()
        {
            let c = analytics
                .psi_cpu_p95
                .map(|v| format!("{v:.1}%"))
                .unwrap_or_else(|| "-".into());
            let m = analytics
                .psi_mem_p95
                .map(|v| format!("{v:.1}%"))
                .unwrap_or_else(|| "-".into());
            let io = analytics
                .psi_io_p95
                .map(|v| format!("{v:.1}%"))
                .unwrap_or_else(|| "-".into());
            let _ = writeln!(pre, "PSI p95 c:{c} m:{m} io:{io}");
        }

        if let (Some(t_p95), Some(t_max)) = (analytics.temp_p95, analytics.temp_max) {
            let _ = writeln!(pre, "Temp °C p95 {:4.1}  max {:4.1}", t_p95, t_max);
        }

        let _ = writeln!(
            pre,
            "Disk IO R {:.2} / W {:.2} MB/s",
            analytics.disk_read_avg_mbs, analytics.disk_write_avg_mbs
        );
        let _ = write!(
            pre,
            "Net tot ↓ {} / ↑ {}",
            format_bytes_f64(analytics.net_rx_total_mb * MIB),
            format_bytes_f64(analytics.net_tx_total_mb * MIB)
        );

        let _ = write!(out, "<pre>{}</pre>", html_escape(&pre));

        if !analytics.episodes.is_empty() {
            out.push_str("\n<b>Recent Abnormal Episodes:</b>\n");
            for ep in analytics.episodes.iter().rev().take(3) {
                let ts = format_ts_short(ep.start_ts);
                let _ = writeln!(
                    out,
                    "• <code>{ts}</code> {} <b>{}</b> — {}m (peak {:.1})",
                    ep.driver.emoji(),
                    html_escape(ep.driver.short_label()),
                    ep.duration_mins,
                    ep.peak_stress,
                );
            }
        }
    }

    let btn = |w: &str, h: u64| {
        let text = if window_hours == h {
            format!("✓ {w}")
        } else {
            w.to_string()
        };
        json!({ "text": text, "callback_data": format!("summary:{w}") })
    };

    let overview_window = match window_hours {
        h if h <= 1 => "1h",
        h if h <= 6 => "6h",
        h if h <= 24 => "24h",
        _ => "7d",
    };

    let keyboard = json!({
        "inline_keyboard": [
            [
                btn("6h", 6),
                btn("24h", 24),
                btn("72h", 72),
                btn("7d", 168),
                btn("30d", 720)
            ],
            [
                { "text": "🔥 Stress View", "callback_data": "nav:stress" },
                { "text": "📊 Overview PNG", "callback_data": format!("chart:overview:{overview_window}") },
                { "text": "⬅️ Status", "callback_data": "nav:status" }
            ]
        ]
    });

    (out.trim_end().to_string(), keyboard)
}

/// Renders the dedicated `/stress` live contention & 7-day calibration card.
pub fn render_stress_card(
    host: &HostInfo,
    sample: &Sample,
    rolling: &StressBreakdown,
    analytics_24h: &WindowAnalytics,
    cfg: &Config,
) -> (String, Value) {
    let label = html_escape(host_display_name(host, cfg));
    let b = &analytics_24h.baseline_7d;
    let threshold = analytics_24h.threshold_used;
    let win_mins = cfg.alerts.stress_window_mins.max(1);
    let badge = status_badge(rolling.total, threshold);

    let cal_status = if b.calibrated {
        format!(
            "calibrated ({}d · {} samples)",
            b.window_days, b.sample_count
        )
    } else {
        format!(
            "warming up ({:.1}h / {}h min)",
            b.span_hours, cfg.alerts.baseline_min_hours
        )
    };

    let mut out = format!(
        "🔥 <b>Sustained Stress — {label}</b>\n\
         {badge} <b>{win_mins}m Stress: {:.1}/100</b> ({}) • <b>{}</b>\n\
         <i>Baseline: {}</i>\n",
        rolling.total,
        if rolling.total >= threshold {
            "ABNORMAL"
        } else if rolling.total >= threshold * 0.85 {
            "ELEVATED"
        } else {
            "NOMINAL"
        },
        html_escape(rolling.driver.label()),
        html_escape(&cal_status),
    );

    let mut pre = String::new();
    let _ = writeln!(
        pre,
        "CPU Cont : {:5.1} [{}]",
        rolling.cpu,
        stress_bar(rolling.cpu)
    );
    let _ = writeln!(
        pre,
        "Mem Pres : {:5.1} [{}]",
        rolling.mem,
        stress_bar(rolling.mem)
    );
    let _ = writeln!(
        pre,
        "IO Stall : {:5.1} [{}]",
        rolling.io,
        stress_bar(rolling.io)
    );
    if sample.temperature_c.is_some() {
        let _ = writeln!(
            pre,
            "Thermal  : {:5.1} [{}]",
            rolling.thermal,
            stress_bar(rolling.thermal)
        );
    }
    let _ = writeln!(
        pre,
        "{}d Base  : MA {:4.1} · p50 {:4.1} · p95 {:4.1} · p99 {:4.1}",
        b.window_days.max(1),
        b.stress.mean,
        b.stress.p50,
        b.stress.p95,
        b.stress.p99
    );
    let _ = write!(
        pre,
        "Alert >= : {:4.1} (floor {:.0}, sustain {}s)",
        threshold, cfg.alerts.stress_min_floor, cfg.alerts.stress_sustain_secs
    );

    let _ = writeln!(out, "<pre>{}</pre>", html_escape(&pre));

    if analytics_24h.episodes.is_empty() {
        out.push_str("✅ <b>Last 24h:</b> No abnormal sustained-stress episodes.");
    } else {
        let _ = writeln!(
            out,
            "<b>Last 24h Episodes ({} · {}m total):</b>",
            analytics_24h.episodes.len(),
            analytics_24h.stressed_mins
        );
        for ep in analytics_24h.episodes.iter().rev().take(5) {
            let ts = format_ts_short(ep.start_ts);
            let _ = writeln!(
                out,
                "• <code>{ts}</code> {} <b>{}</b> — {}m (avg {:.1}, peak {:.1})",
                ep.driver.emoji(),
                html_escape(ep.driver.short_label()),
                ep.duration_mins,
                ep.avg_stress,
                ep.peak_stress,
            );
        }
    }

    let keyboard = json!({
        "inline_keyboard": [
            [
                { "text": "🔄 Refresh", "callback_data": "nav:stress" },
                { "text": "📈 24h Analytics", "callback_data": "summary:24h" }
            ],
            [
                { "text": "⚙️ Alert Settings", "callback_data": "nav:settings" },
                { "text": "⬅️ Status", "callback_data": "nav:status" }
            ]
        ]
    });

    (out.trim_end().to_string(), keyboard)
}

/// Computes a 0-100 health score anchored on calibrated composite stress (contention)
/// plus hard safety guardrails — productive CPU utilization alone does not penalize health.
pub fn compute_calibrated_health_score(
    host: &HostInfo,
    sample: &Sample,
    rolling: &StressBreakdown,
    baseline: Option<&RollingBaseline>,
    cfg: &Config,
    services: &[ServiceStatus],
    probes: &[ProbeResult],
) -> (u8, Vec<String>) {
    let mut score: f64 = 100.0;
    let mut notes = Vec::new();

    let threshold = baseline
        .map(|b| {
            b.effective_stress_threshold(
                cfg.alerts.stress_min_floor,
                cfg.alerts.stress_fallback_threshold,
            )
        })
        .unwrap_or(cfg.alerts.stress_fallback_threshold);

    // 1. Calibrated Sustained Stress (replaces raw CPU% penalty)
    if rolling.total >= threshold {
        let excess = (rolling.total - threshold).max(0.0);
        let penalty = (20.0 + excess * 0.4).min(35.0);
        score -= penalty;
        notes.push(format!(
            "Abnormal {} stress: {:.1}/100 (≥ 7d p95 {:.1})",
            rolling.driver.short_label(),
            rolling.total,
            threshold
        ));
    } else if rolling.total >= threshold * 0.85 {
        score -= 10.0;
        notes.push(format!(
            "Elevated {} stress: {:.1}/100",
            rolling.driver.short_label(),
            rolling.total
        ));
    }

    // 2. Hard Guardrails: RAM, Disk, Memory PSI, Thermal, Swap, OOM
    let ram_t = cfg.thresholds.ram_usage;
    if ram_t > 0.0 && sample.mem.used_pct >= ram_t {
        score -= 25.0;
        notes.push(format!(
            "RAM critical: {:.1}% (≥ {:.0}%)",
            sample.mem.used_pct, ram_t
        ));
    } else if ram_t > 0.0 && sample.mem.used_pct >= ram_t * 0.90 {
        score -= 10.0;
        notes.push(format!("RAM high: {:.1}%", sample.mem.used_pct));
    }

    let disk_t = cfg.thresholds.disk_usage;
    if disk_t > 0.0 && sample.disk_root_pct >= disk_t {
        score -= 25.0;
        notes.push(format!(
            "Root disk critical: {:.1}% (≥ {:.0}%)",
            sample.disk_root_pct, disk_t
        ));
    } else if disk_t > 0.0 && sample.disk_root_pct >= disk_t * 0.88 {
        score -= 10.0;
        notes.push(format!("Root disk filling: {:.1}%", sample.disk_root_pct));
    }

    if let Some(psi) = &sample.psi {
        if cfg.thresholds.psi_mem_some > 0.0 && psi.mem_some_avg10 >= cfg.thresholds.psi_mem_some {
            score -= 15.0;
            notes.push(format!("Memory PSI pressure: {:.1}%", psi.mem_some_avg10));
        }
    }

    if let Some(temp) = sample.temperature_c {
        let temp_t = cfg.thresholds.temperature;
        if temp_t > 0.0 && temp >= temp_t {
            score -= 15.0;
            notes.push(format!("Temperature high: {:.1}°C (≥ {:.0}°C)", temp, temp_t));
        }
    }

    if host.capabilities.has_swap && sample.mem.swap_total_bytes > 0 && sample.mem.swap_pct >= 80.0 {
        score -= 10.0;
        notes.push(format!("Heavy swap usage: {:.1}%", sample.mem.swap_pct));
    }

    if sample.oom_kills_total > 0 {
        score -= 10.0;
        notes.push(format!("OOM kills since boot: {}", sample.oom_kills_total));
    }

    let failed_services: Vec<&str> = services
        .iter()
        .filter(|s| !s.is_healthy())
        .map(|s| s.name.as_str())
        .collect();
    if !failed_services.is_empty() {
        score -= ((failed_services.len() as f64) * 15.0).min(30.0);
        notes.push(format!("Services down: {}", failed_services.join(", ")));
    }

    let failed_probes: Vec<&str> = probes
        .iter()
        .filter(|p| !p.ok)
        .map(|p| p.name.as_str())
        .collect();
    if !failed_probes.is_empty() {
        score -= ((failed_probes.len() as f64) * 10.0).min(20.0);
        notes.push(format!("Probes failing: {}", failed_probes.join(", ")));
    }

    (score.clamp(0.0, 100.0).round() as u8, notes)
}

/// Renders the stress-calibrated 0-100 health score report for `/health`.
pub fn render_health_calibrated(
    host: &HostInfo,
    sample: &Sample,
    rolling: &StressBreakdown,
    baseline: Option<&RollingBaseline>,
    cfg: &Config,
    services: &[ServiceStatus],
    probes: &[ProbeResult],
) -> String {
    let (score, notes) =
        compute_calibrated_health_score(host, sample, rolling, baseline, cfg, services, probes);
    let (icon, grade) = match score {
        90..=100 => ("🟢", "Excellent"),
        75..=89 => ("🟢", "Good"),
        55..=74 => ("🟡", "Degraded"),
        _ => ("🔴", "Critical"),
    };

    let filled = (score as usize) / 10;
    let bar = format!("{}{}", "█".repeat(filled), "░".repeat(10 - filled));
    let threshold = baseline
        .map(|b| {
            b.effective_stress_threshold(
                cfg.alerts.stress_min_floor,
                cfg.alerts.stress_fallback_threshold,
            )
        })
        .unwrap_or(cfg.alerts.stress_fallback_threshold);

    let label = html_escape(host_display_name(host, cfg));
    let mut out = format!(
        "🩺 <b>Health Score — {label}</b>\n{icon} <b>{score}/100 ({grade})</b> <code>[{bar}]</code>\n"
    );

    let live_stress = compute_stress_from_sample(sample, host.cpu_cores);
    let mut checks = String::new();
    let _ = writeln!(
        checks,
        "{} Stress  : {:5.1}/100 (p95 {:.1}, {})",
        status_badge(rolling.total, threshold),
        rolling.total,
        threshold,
        rolling.driver.short_label()
    );
    let _ = writeln!(
        checks,
        "   Live    : CPU {:4.1}% · Cont {:.0} · Mem {:.0} · IO {:.0}",
        sample.cpu.total_pct, live_stress.cpu, live_stress.mem, live_stress.io
    );
    let _ = writeln!(
        checks,
        "{} RAM     : {:5.1}% (guard {:.0}%)",
        status_badge(sample.mem.used_pct, cfg.thresholds.ram_usage),
        sample.mem.used_pct,
        cfg.thresholds.ram_usage
    );
    let _ = writeln!(
        checks,
        "{} Disk /  : {:5.1}% (guard {:.0}%)",
        status_badge(sample.disk_root_pct, cfg.thresholds.disk_usage),
        sample.disk_root_pct,
        cfg.thresholds.disk_usage
    );
    if let Some(temp) = sample.temperature_c {
        let _ = writeln!(
            checks,
            "{} Thermal : {:5.1}°C (guard {:.0}°C)",
            status_badge(temp, cfg.thresholds.temperature),
            temp,
            cfg.thresholds.temperature
        );
    }
    if !services.is_empty() {
        let up = services.iter().filter(|s| s.is_healthy()).count();
        let b = if up == services.len() { "🟢" } else { "🔴" };
        let _ = writeln!(checks, "{b} Service : {up}/{} active", services.len());
    }
    if !probes.is_empty() {
        let ok = probes.iter().filter(|p| p.ok).count();
        let b = if ok == probes.len() { "🟢" } else { "🔴" };
        let _ = writeln!(checks, "{b} Probes  : {ok}/{} ok", probes.len());
    }

    let _ = writeln!(out, "<pre>{}</pre>", html_escape(checks.trim_end()));

    if notes.is_empty() {
        out.push_str("✅ System contention and all safety guardrails are nominal.");
    } else {
        out.push_str("<b>Findings:</b>\n");
        for note in &notes {
            let _ = writeln!(out, "• {}", html_escape(note));
        }
    }

    out.trim_end().to_string()
}
/// Computes a 0-100 health score and human-readable deduction notes using ONLY real metrics
/// present on the host (skips missing thermal sensors, missing PSI, and disabled swap).
pub fn compute_health_score(
    host: &HostInfo,
    sample: &Sample,
    cfg: &Config,
    services: &[ServiceStatus],
    probes: &[ProbeResult],
) -> (u8, Vec<String>) {
    let mut score: f64 = 100.0;
    let mut notes = Vec::new();

    // 1. CPU
    let cpu_t = cfg.thresholds.cpu_load;
    if cpu_t > 0.0 {
        if sample.cpu.total_pct >= cpu_t {
            score -= 20.0;
            notes.push(format!(
                "CPU high: {:.1}% (≥ {:.0}%)",
                sample.cpu.total_pct, cpu_t
            ));
        } else if sample.cpu.total_pct >= cpu_t * 0.85 {
            score -= 10.0;
            notes.push(format!("CPU elevated: {:.1}%", sample.cpu.total_pct));
        } else if sample.cpu.total_pct >= cpu_t * 0.70 {
            score -= 4.0;
        }
    }

    // 2. RAM
    let ram_t = cfg.thresholds.ram_usage;
    if ram_t > 0.0 {
        if sample.mem.used_pct >= ram_t {
            score -= 25.0;
            notes.push(format!(
                "RAM high: {:.1}% (≥ {:.0}%)",
                sample.mem.used_pct, ram_t
            ));
        } else if sample.mem.used_pct >= ram_t * 0.85 {
            score -= 12.0;
            notes.push(format!("RAM elevated: {:.1}%", sample.mem.used_pct));
        } else if sample.mem.used_pct >= ram_t * 0.70 {
            score -= 5.0;
        }
    }

    // 3. Disk /
    let disk_t = cfg.thresholds.disk_usage;
    if disk_t > 0.0 {
        if sample.disk_root_pct >= disk_t {
            score -= 25.0;
            notes.push(format!(
                "Root disk critical: {:.1}% (≥ {:.0}%)",
                sample.disk_root_pct, disk_t
            ));
        } else if sample.disk_root_pct >= disk_t * 0.85 {
            score -= 10.0;
            notes.push(format!("Root disk filling: {:.1}%", sample.disk_root_pct));
        }
    }

    // 4. Load per core
    let cores = host.cpu_cores.max(1) as f64;
    let load_per_core = sample.load.one / cores;
    let load_t = cfg.thresholds.load_per_core;
    if load_t > 0.0 {
        if load_per_core >= load_t {
            score -= 15.0;
            notes.push(format!(
                "Load/core high: {:.2} (≥ {:.2})",
                load_per_core, load_t
            ));
        } else if load_per_core >= load_t * 0.85 {
            score -= 7.0;
            notes.push(format!("Load/core elevated: {:.2}", load_per_core));
        }
    }

    // 5. PSI (only if available)
    if let Some(psi) = &sample.psi {
        if cfg.thresholds.psi_cpu_some > 0.0 && psi.cpu_some_avg10 >= cfg.thresholds.psi_cpu_some {
            score -= 10.0;
            notes.push(format!("CPU PSI pressure: {:.1}%", psi.cpu_some_avg10));
        } else if cfg.thresholds.psi_cpu_some > 0.0
            && psi.cpu_some_avg10 >= cfg.thresholds.psi_cpu_some * 0.85
        {
            score -= 5.0;
        }

        if cfg.thresholds.psi_mem_some > 0.0 && psi.mem_some_avg10 >= cfg.thresholds.psi_mem_some {
            score -= 15.0;
            notes.push(format!("Memory PSI pressure: {:.1}%", psi.mem_some_avg10));
        } else if cfg.thresholds.psi_mem_some > 0.0
            && psi.mem_some_avg10 >= cfg.thresholds.psi_mem_some * 0.85
        {
            score -= 7.0;
        }

        if cfg.thresholds.psi_io_some > 0.0 && psi.io_some_avg10 >= cfg.thresholds.psi_io_some {
            score -= 10.0;
            notes.push(format!("I/O PSI pressure: {:.1}%", psi.io_some_avg10));
        } else if cfg.thresholds.psi_io_some > 0.0
            && psi.io_some_avg10 >= cfg.thresholds.psi_io_some * 0.85
        {
            score -= 5.0;
        }
    }

    // 6. Thermal (only if real sensor reading present)
    if let Some(temp) = sample.temperature_c {
        let temp_t = cfg.thresholds.temperature;
        if temp_t > 0.0 {
            if temp >= temp_t {
                score -= 15.0;
                notes.push(format!(
                    "Temperature high: {:.1}°C (≥ {:.0}°C)",
                    temp, temp_t
                ));
            } else if temp >= temp_t * 0.85 {
                score -= 7.0;
                notes.push(format!("Temperature warm: {:.1}°C", temp));
            }
        }
    }

    // 7. Swap pressure (only if swap is present)
    if host.capabilities.has_swap && sample.mem.swap_total_bytes > 0 {
        if sample.mem.swap_pct >= 80.0 {
            score -= 10.0;
            notes.push(format!("Heavy swap usage: {:.1}%", sample.mem.swap_pct));
        } else if sample.mem.swap_pct >= 50.0 {
            score -= 5.0;
            notes.push(format!("Elevated swap usage: {:.1}%", sample.mem.swap_pct));
        }
    }

    // 8. OOM kills since boot
    if sample.oom_kills_total > 0 {
        score -= 10.0;
        notes.push(format!("OOM kills since boot: {}", sample.oom_kills_total));
    }

    // 9. Monitored systemd services
    let failed_services: Vec<&str> = services
        .iter()
        .filter(|s| !s.is_healthy())
        .map(|s| s.name.as_str())
        .collect();
    if !failed_services.is_empty() {
        let penalty = ((failed_services.len() as f64) * 15.0).min(30.0);
        score -= penalty;
        notes.push(format!("Services down: {}", failed_services.join(", ")));
    }

    // 10. Probes
    let failed_probes: Vec<&str> = probes
        .iter()
        .filter(|p| !p.ok)
        .map(|p| p.name.as_str())
        .collect();
    if !failed_probes.is_empty() {
        let penalty = ((failed_probes.len() as f64) * 10.0).min(20.0);
        score -= penalty;
        notes.push(format!("Probes failing: {}", failed_probes.join(", ")));
    }

    let final_score = score.clamp(0.0, 100.0).round() as u8;
    (final_score, notes)
}

/// Renders a 0-100 health score report using only real sensors/capabilities present on this host.
pub fn render_health(
    host: &HostInfo,
    sample: &Sample,
    cfg: &Config,
    services: &[ServiceStatus],
    probes: &[ProbeResult],
) -> String {
    let (score, notes) = compute_health_score(host, sample, cfg, services, probes);
    let (icon, grade) = match score {
        90..=100 => ("🟢", "Excellent"),
        75..=89 => ("🟢", "Good"),
        55..=74 => ("🟡", "Degraded"),
        _ => ("🔴", "Critical"),
    };

    let filled = (score as usize) / 10;
    let bar = format!("{}{}", "█".repeat(filled), "░".repeat(10 - filled));

    let label = html_escape(host_display_name(host, cfg));
    let mut out = format!(
        "🩺 <b>Health Score — {label}</b>\n{icon} <b>{score}/100 ({grade})</b> <code>[{bar}]</code>\n"
    );

    let cores = host.cpu_cores.max(1) as f64;
    let mut checks = String::new();
    let _ = writeln!(
        checks,
        "{} CPU     : {:5.1}% (lim {:.0}%)",
        status_badge(sample.cpu.total_pct, cfg.thresholds.cpu_load),
        sample.cpu.total_pct,
        cfg.thresholds.cpu_load
    );
    let _ = writeln!(
        checks,
        "{} RAM     : {:5.1}% (lim {:.0}%)",
        status_badge(sample.mem.used_pct, cfg.thresholds.ram_usage),
        sample.mem.used_pct,
        cfg.thresholds.ram_usage
    );
    let _ = writeln!(
        checks,
        "{} Disk /  : {:5.1}% (lim {:.0}%)",
        status_badge(sample.disk_root_pct, cfg.thresholds.disk_usage),
        sample.disk_root_pct,
        cfg.thresholds.disk_usage
    );
    let _ = writeln!(
        checks,
        "{} Load/c  : {:5.2}  (lim {:.2})",
        status_badge(sample.load.one / cores, cfg.thresholds.load_per_core),
        sample.load.one / cores,
        cfg.thresholds.load_per_core
    );
    if let Some(psi) = &sample.psi {
        let b = worst_badge(&[
            status_badge(psi.cpu_some_avg10, cfg.thresholds.psi_cpu_some),
            status_badge(psi.mem_some_avg10, cfg.thresholds.psi_mem_some),
            status_badge(psi.io_some_avg10, cfg.thresholds.psi_io_some),
        ]);
        let _ = writeln!(
            checks,
            "{b} PSI 10s : c{:.1} m{:.1} io{:.1}%",
            psi.cpu_some_avg10, psi.mem_some_avg10, psi.io_some_avg10
        );
    }
    if let Some(temp) = sample.temperature_c {
        let _ = writeln!(
            checks,
            "{} Thermal : {:5.1}°C (lim {:.0}°C)",
            status_badge(temp, cfg.thresholds.temperature),
            temp,
            cfg.thresholds.temperature
        );
    }
    if host.capabilities.has_swap && sample.mem.swap_total_bytes > 0 {
        let _ = writeln!(
            checks,
            "{} Swap    : {:5.1}%",
            status_badge(sample.mem.swap_pct, 80.0),
            sample.mem.swap_pct
        );
    }
    if !services.is_empty() {
        let up = services.iter().filter(|s| s.is_healthy()).count();
        let b = if up == services.len() { "🟢" } else { "🔴" };
        let _ = writeln!(checks, "{b} Service : {up}/{} active", services.len());
    }
    if !probes.is_empty() {
        let ok = probes.iter().filter(|p| p.ok).count();
        let b = if ok == probes.len() { "🟢" } else { "🔴" };
        let _ = writeln!(checks, "{b} Probes  : {ok}/{} ok", probes.len());
    }

    let _ = writeln!(out, "<pre>{}</pre>", html_escape(checks.trim_end()));

    if notes.is_empty() {
        out.push_str("✅ All active checks are within healthy limits.");
    } else {
        out.push_str("<b>Findings:</b>\n");
        for note in &notes {
            let _ = writeln!(out, "• {}", html_escape(note));
        }
    }

    out.trim_end().to_string()
}

/// Renders alert settings, thresholds, and active watch rules with a toggle keyboard.
pub fn render_settings(cfg: &Config, watches: &[WatchRule]) -> (String, Value) {
    let status = if cfg.alerts.enabled {
        "🔔 ENABLED"
    } else {
        "🔕 DISABLED"
    };
    let rec = if cfg.alerts.send_recovery {
        "on"
    } else {
        "off"
    };

    let mode_label = if cfg.alerts.legacy_static_alerts {
        "Calibrated Stress + Legacy Static"
    } else {
        "Calibrated 95p Stress + Guardrails"
    };

    let mut out = format!(
        "⚙️ <b>Alert Settings &amp; Watches</b>\n\
         <b>Alerts:</b> {status} ({mode_label})\n\
         <b>Stress:</b> {}d rolling p95 · {}m MA · sustain {}s · floor {:.0}\n\
         <b>Cooldown:</b> {}m • <b>Hysteresis:</b> {:.1} • <b>Recovery:</b> {rec}\n\
         <b>Predictive:</b> RAM +{:.0}%/{}m (≥{:.0}%) • Disk &lt; {:.0}d\n",
        cfg.alerts.baseline_days,
        cfg.alerts.stress_window_mins,
        cfg.alerts.stress_sustain_secs,
        cfg.alerts.stress_min_floor,
        cfg.alerts.cooldown_minutes,
        cfg.alerts.hysteresis_margin,
        cfg.alerts.ram_rapid_climb_pct,
        cfg.alerts.ram_rapid_climb_window_mins,
        cfg.alerts.ram_rapid_climb_min_pct,
        cfg.alerts.disk_full_warn_days
    );

    let t = &cfg.thresholds;
    let table = format!(
        "cpu_load      : {:5.1}%\n\
         ram_usage     : {:5.1}%\n\
         disk_usage    : {:5.1}%\n\
         load_per_core : {:5.2}\n\
         psi_cpu_some  : {:5.1}%\n\
         psi_mem_some  : {:5.1}%\n\
         psi_io_some   : {:5.1}%\n\
         temperature   : {:5.1}°C",
        t.cpu_load,
        t.ram_usage,
        t.disk_usage,
        t.load_per_core,
        t.psi_cpu_some,
        t.psi_mem_some,
        t.psi_io_some,
        t.temperature
    );
    let _ = writeln!(
        out,
        "\n<b>Thresholds</b>\n<pre>{}</pre>",
        html_escape(&table)
    );

    if watches.is_empty() {
        out.push_str("\n<b>Custom Watches:</b> <i>none (use /watch cpu &gt; 80)</i>");
    } else {
        out.push_str("\n<b>Custom Watches:</b>\n");
        for w in watches.iter().take(15) {
            let _ = writeln!(
                out,
                "• <code>#{}</code> {} {} {:.2}",
                w.id,
                html_escape(&w.metric),
                html_escape(w.op.as_str()),
                w.target
            );
        }
    }

    let toggle_label = if cfg.alerts.enabled {
        "🔕 Disable Alerts"
    } else {
        "🔔 Enable Alerts"
    };

    let keyboard = json!({
        "inline_keyboard": [
            [
                { "text": toggle_label, "callback_data": "alerts:toggle" },
                { "text": "🔇 Mute 1h", "callback_data": "alerts:mute:60" }
            ],
            [
                { "text": "📜 Alert Log", "callback_data": "nav:alerts" },
                { "text": "⬅️ Status", "callback_data": "nav:status" }
            ]
        ]
    });

    (out.trim_end().to_string(), keyboard)
}

/// Renders recent alert events log.
pub fn render_alerts_log(events: &[AlertEvent]) -> String {
    let mut out = format!("🚨 <b>Recent Alerts</b> ({})\n", events.len());
    if events.is_empty() {
        out.push_str("<i>No alert events recorded yet.</i>");
        return out;
    }

    for ev in events.iter().take(20) {
        let icon = match ev.event.as_str() {
            "breach" => "🔴",
            "stress" => "🔥",
            "continued" => "🟠",
            "recovery" => "🟢",
            "oom" => "💥",
            "reboot" => "🔄",
            "service" => "🧩",
            "probe" => "🩺",
            "ssh" => "🔐",
            "watch" => "👁",
            "predictive" => "🔮",
            _ => "⚠️",
        };
        let ts = format_ts_short(ev.ts);
        let metric = html_escape(&ev.metric);
        let event = html_escape(&ev.event);

        let val_part = match (ev.value, ev.threshold) {
            (Some(v), Some(th)) => format!(" {v:.1}/{th:.1}"),
            (Some(v), None) => format!(" {v:.1}"),
            _ => String::new(),
        };
        let detail_part = ev
            .detail
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|d| format!(" — {}", html_escape(trunc_chars(d, 70).as_str())))
            .unwrap_or_default();

        let _ = writeln!(
            out,
            "{icon} <code>{ts}</code> <b>{metric}</b> [{event}]{val_part}{detail_part}"
        );
    }

    out.trim_end().to_string()
}

/// Renders SQLite storage statistics and retention info.
pub fn render_db_stats(stats: &DbStats) -> String {
    let first = stats
        .first_ts
        .map(format_ts_local)
        .unwrap_or_else(|| "none".to_string());
    let last = stats
        .last_ts
        .map(format_ts_local)
        .unwrap_or_else(|| "none".to_string());

    let table = format!(
        "Size          : {}\n\
         Raw (1m) rows : {}\n\
         5m rollups    : {}\n\
         1h rollups    : {}\n\
         Alert events  : {}\n\
         Outbox queue  : {}\n\
         Active watches: {}\n\
         First sample  : {}\n\
         Latest sample : {}",
        format_bytes(stats.size_bytes),
        stats.raw_rows,
        stats.rollup_5m_rows,
        stats.rollup_1h_rows,
        stats.alert_events,
        stats.outbox_pending,
        stats.active_watches,
        first,
        last
    );

    format!(
        "🗄 <b>Database Stats</b>\n<code>{}</code>\n<pre>{}</pre>",
        html_escape(&stats.path),
        html_escape(&table)
    )
}

/// Renders the complete help message documenting all strictly read-only commands.
pub fn render_help() -> String {
    "📘 <b>sysmon v2 — Command Reference</b>\n\
     🔒 <i>Strictly read-only mode: this bot never kills processes, restarts services, or mutates server state.</i>\n\n\
     <b>Live Telemetry</b>\n\
     • /status — Compact live status card\n\
     • /detail — Full CPU, RAM, PSI, FD &amp; host breakdown\n\
     • /top [cpu|mem|group] — Top processes\n\
     • /health — Calibrated system health score (0–100)\n\
     • /stress — Live contention breakdown &amp; 7d p95 calibration\n\
     • /dashboard — Auto-refreshing live status card\n\n\
     <b>Infrastructure &amp; Network</b>\n\
     • /services — Monitored systemd units &amp; failed units\n\
     • /probes — HTTP &amp; TCP endpoint probe status\n\
     • /disks — Disk mounts, block I/O &amp; fill forecast\n\
     • /net — Network throughput &amp; interface stats\n\
     • /ports — Listening TCP/UDP sockets\n\
     • /conns — Active remote peer connections\n\n\
     <b>Charts &amp; History</b>\n\
     • /overview [1h|6h|24h|7d] — 4-panel PNG telemetry chart\n\
     • /chart &lt;metric&gt; [15m|1h|6h|24h|7d|30d] — Single metric PNG\n\
     • /summary [6h|24h|72h|7d|30d] — Percentiles (p50/p95/p99), 7d drift &amp; stress episodes\n\
     • /export [hours] — Export telemetry CSV document\n\n\
     <b>Alerts &amp; Watches (monitor-only)</b>\n\
     • /alerts — Recent alert history\n\
     • /settings — Alert config, thresholds &amp; watches\n\
     • /set &lt;threshold&gt; &lt;value&gt; — Update monitor alert threshold\n\
     • /watch &lt;metric&gt; &lt;op&gt; &lt;value&gt; — Add custom watch rule\n\
     • /watches — List active watch rules\n\
     • /unwatch &lt;id&gt; — Remove a watch rule\n\
     • /mute [minutes] — Temporarily silence alert notifications\n\
     • /db — SQLite database size &amp; row counts\n\
     • /help — Show this message"
        .to_string()
}

/// Builds the timeframe inline keyboard for a single metric chart.
pub fn chart_timeframe_keyboard(metric_code: &str) -> Value {
    json!({
        "inline_keyboard": [
            [
                { "text": "15m", "callback_data": format!("chart:{metric_code}:15m") },
                { "text": "1h",  "callback_data": format!("chart:{metric_code}:1h") },
                { "text": "6h",  "callback_data": format!("chart:{metric_code}:6h") }
            ],
            [
                { "text": "24h", "callback_data": format!("chart:{metric_code}:24h") },
                { "text": "7d",  "callback_data": format!("chart:{metric_code}:7d") },
                { "text": "30d", "callback_data": format!("chart:{metric_code}:30d") }
            ]
        ]
    })
}

/// Builds the timeframe inline keyboard for the 4-panel overview chart.
pub fn overview_timeframe_keyboard() -> Value {
    json!({
        "inline_keyboard": [
            [
                { "text": "1h",  "callback_data": "chart:overview:1h" },
                { "text": "6h",  "callback_data": "chart:overview:6h" },
                { "text": "24h", "callback_data": "chart:overview:24h" },
                { "text": "7d",  "callback_data": "chart:overview:7d" }
            ]
        ]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        Capabilities, CpuStats, DiskIoRate, LoadAvg, MemStats, NetRate, PsiStats, ServiceScope,
    };

    fn sample_host(has_swap: bool, has_thermal: bool, has_psi: bool) -> HostInfo {
        HostInfo {
            hostname: "prod-vm-01".to_string(),
            os_pretty: "Ubuntu 24.04 LTS".to_string(),
            kernel: "6.8.0-generic".to_string(),
            arch: "x86_64".to_string(),
            cpu_model: "AMD EPYC 7763".to_string(),
            cpu_cores: 4,
            mem_total_bytes: 16 * 1024 * 1024 * 1024,
            swap_total_bytes: if has_swap { 4 * 1024 * 1024 * 1024 } else { 0 },
            boot_time_unix: 1_700_000_000,
            boot_id: "boot-123".to_string(),
            capabilities: Capabilities {
                has_thermal,
                has_psi,
                has_swap,
                has_systemd: true,
                has_user_systemd: true,
                has_journalctl: true,
                has_apt: true,
                has_tailscale: true,
            },
        }
    }

    fn base_sample(with_psi: bool, with_temp: bool, with_swap: bool) -> Sample {
        Sample {
            ts: 1_700_100_000,
            uptime_secs: 90_061.0,
            cpu: CpuStats {
                total_pct: 22.5,
                user_pct: 15.0,
                system_pct: 5.5,
                iowait_pct: 2.0,
                steal_pct: 0.0,
                irq_pct: 0.0,
                per_core_pct: vec![20.0, 25.0, 22.0, 23.0],
            },
            mem: MemStats {
                total_bytes: 16 * 1024 * 1024 * 1024,
                available_bytes: 8 * 1024 * 1024 * 1024,
                used_bytes: 8 * 1024 * 1024 * 1024,
                used_pct: 50.0,
                cached_bytes: 2 * 1024 * 1024 * 1024,
                buffers_bytes: 256 * 1024 * 1024,
                reclaimable_bytes: 512 * 1024 * 1024,
                swap_total_bytes: if with_swap { 4 * 1024 * 1024 * 1024 } else { 0 },
                swap_used_bytes: if with_swap { 512 * 1024 * 1024 } else { 0 },
                swap_pct: if with_swap { 12.5 } else { 0.0 },
            },
            psi: if with_psi {
                Some(PsiStats {
                    cpu_some_avg10: 1.5,
                    cpu_some_avg60: 1.2,
                    mem_some_avg10: 0.2,
                    mem_full_avg10: 0.0,
                    io_some_avg10: 2.3,
                    io_full_avg10: 0.5,
                })
            } else {
                None
            },
            load: LoadAvg {
                one: 0.85,
                five: 0.70,
                fifteen: 0.55,
            },
            disk_root_pct: 62.0,
            disk_root_used_bytes: 62 * 1024 * 1024 * 1024,
            disk_root_total_bytes: 100 * 1024 * 1024 * 1024,
            disk_io: DiskIoRate {
                read_bytes_per_sec: 3.5 * MIB,
                write_bytes_per_sec: 1.2 * MIB,
                read_iops: 120.0,
                write_iops: 45.0,
                total_read_bytes: 10 * 1024 * 1024 * 1024,
                total_write_bytes: 5 * 1024 * 1024 * 1024,
            },
            net: NetRate {
                rx_bytes_per_sec: 2.0 * MIB,
                tx_bytes_per_sec: 0.5 * MIB,
                total_rx_bytes: 20 * 1024 * 1024 * 1024,
                total_tx_bytes: 8 * 1024 * 1024 * 1024,
                rx_errors: 0,
                tx_errors: 0,
                rx_drops: 0,
                tx_drops: 0,
            },
            temperature_c: if with_temp { Some(48.5) } else { None },
            power_w: None,
            procs_total: 142,
            procs_running: 2,
            procs_blocked: 0,
            open_fds: Some(1200),
            max_fds: Some(65536),
            oom_kills_total: 0,
        }
    }

    #[test]
    fn html_escape_handles_special_chars() {
        assert_eq!(html_escape("a < b & c > d"), "a &lt; b &amp; c &gt; d");
        assert_eq!(
            html_escape("<script>&</script>"),
            "&lt;script&gt;&amp;&lt;/script&gt;"
        );
        assert_eq!(html_escape("plain text 123"), "plain text 123");
    }

    #[test]
    fn byte_formatting_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.00 GB");
        assert_eq!(format_bytes(3 * 1024 * 1024 * 1024 * 1024), "3.00 TB");
        assert_eq!(format_bytes_f64(-10.0), "0 B");
        assert_eq!(format_bytes_f64(f64::NAN), "0 B");
    }

    #[test]
    fn uptime_formatting_ranges() {
        assert_eq!(format_uptime(0.0), "0s");
        assert_eq!(format_uptime(-5.0), "0s");
        assert_eq!(format_uptime(45.0), "45s");
        assert_eq!(format_uptime(125.0), "2m 5s");
        assert_eq!(format_uptime(3665.0), "1h 1m");
        assert_eq!(format_uptime(90_061.0), "1d 1h 1m");
    }

    #[test]
    fn status_badge_thresholds() {
        assert_eq!(status_badge(50.0, 90.0), "🟢");
        assert_eq!(status_badge(76.5, 90.0), "🟡");
        assert_eq!(status_badge(90.0, 90.0), "🔴");
        assert_eq!(status_badge(105.0, 90.0), "🔴");
        assert_eq!(status_badge(10.0, 0.0), "🟢");
    }

    #[test]
    fn status_card_with_swap_psi_thermal_and_eta() {
        let host = sample_host(true, true, true);
        let mut sample = base_sample(true, true, true);
        sample.power_w = Some(6.4);
        let cfg = Config::default();
        let services = vec![ServiceStatus {
            name: "ssh.service".into(),
            scope: ServiceScope::System,
            load_state: "loaded".into(),
            active_state: "active".into(),
            sub_state: "running".into(),
            memory_bytes: Some(12 * 1024 * 1024),
            main_pid: Some(420),
            restarts: Some(0),
        }];
        let probes = vec![ProbeResult {
            name: "api".into(),
            kind: "http".into(),
            target: "http://127.0.0.1:8080/health".into(),
            ok: true,
            latency_ms: 12,
            detail: "200 OK".into(),
            checked_ts: 1_700_100_000,
        }];
        let forecast = DiskForecast {
            current_pct: 62.0,
            slope_pct_per_day: 2.5,
            days_until_full: Some(15.2),
        };

        let (html, kb) =
            render_status_card(&host, &sample, &cfg, &services, &probes, Some(&forecast));
        assert!(html.contains("Swap  :"));
        assert!(html.contains("PSI   :"));
        assert!(html.contains("Temp  :"));
        assert!(html.contains("Power :"));
        assert!(html.contains("ETA 15d"));
        assert!(html.contains("1/1 up"));
        assert!(html.contains("1/1 ok"));
        assert!(kb["inline_keyboard"].as_array().unwrap().len() == 4);
    }

    #[test]
    fn status_card_without_swap_psi_thermal_or_power() {
        let host = sample_host(false, false, false);
        let sample = base_sample(false, false, false);
        let cfg = Config::default();

        let (html, _kb) = render_status_card(&host, &sample, &cfg, &[], &[], None);
        assert!(html.contains("(0 swap)"));
        assert!(!html.contains("Swap  :"));
        assert!(!html.contains("PSI   :"));
        assert!(!html.contains("Temp  :"));
        assert!(!html.contains("Power :"));
    }

    #[test]
    fn health_score_healthy_vs_degraded() {
        let cfg = Config::default();
        let host = sample_host(false, false, true);
        let healthy_sample = base_sample(true, false, false);

        let (score, notes) = compute_health_score(&host, &healthy_sample, &cfg, &[], &[]);
        assert_eq!(score, 100);
        assert!(notes.is_empty());

        let rendered = render_health(&host, &healthy_sample, &cfg, &[], &[]);
        assert!(rendered.contains("100/100"));
        assert!(!rendered.contains("Thermal"));
        assert!(!rendered.contains("Swap"));

        // Now degrade CPU, RAM, OOM, and a failed service
        let mut bad_sample = base_sample(true, false, false);
        bad_sample.cpu.total_pct = 95.0; // -20
        bad_sample.mem.used_pct = 90.0; // -25
        bad_sample.oom_kills_total = 1; // -10
        let services = vec![ServiceStatus {
            name: "t3code.service".into(),
            scope: ServiceScope::User,
            load_state: "loaded".into(),
            active_state: "failed".into(),
            sub_state: "failed".into(),
            memory_bytes: None,
            main_pid: None,
            restarts: Some(3),
        }]; // -15

        let (bad_score, bad_notes) = compute_health_score(&host, &bad_sample, &cfg, &services, &[]);
        assert_eq!(bad_score, 30);
        assert!(bad_notes.len() >= 4);
    }

    #[test]
    fn help_is_strictly_read_only() {
        let help = render_help();
        assert!(help.contains("read-only"));
        assert!(!help.contains("/restart"));
        assert!(!help.contains("/kill"));
        assert!(!help.contains("/stop"));
    }

    #[test]
    fn keyboards_have_expected_callbacks() {
        let chart_kb = chart_timeframe_keyboard("cpu");
        let rows = chart_kb["inline_keyboard"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0][0]["callback_data"], "chart:cpu:15m");
        assert_eq!(rows[1][2]["callback_data"], "chart:cpu:30d");

        let ov_kb = overview_timeframe_keyboard();
        let ov_rows = ov_kb["inline_keyboard"].as_array().unwrap();
        assert_eq!(ov_rows.len(), 1);
        assert_eq!(ov_rows[0].as_array().unwrap().len(), 4);
    }
}
