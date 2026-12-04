use serde::{Deserialize, Serialize};

use crate::models::{RollupRow, Sample};

/// Primary resource contention driver behind a stress score or episode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum StressDriver {
    #[default]
    Balanced,
    CpuContention,
    MemoryPressure,
    IoStall,
    Thermal,
}

impl StressDriver {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Balanced => "Nominal / Balanced",
            Self::CpuContention => "CPU Contention",
            Self::MemoryPressure => "Memory Pressure",
            Self::IoStall => "I/O Stall",
            Self::Thermal => "Thermal Pressure",
        }
    }

    pub fn short_label(&self) -> &'static str {
        match self {
            Self::Balanced => "Nominal",
            Self::CpuContention => "CPU Contention",
            Self::MemoryPressure => "Mem Pressure",
            Self::IoStall => "I/O Stall",
            Self::Thermal => "Thermal",
        }
    }

    pub fn emoji(&self) -> &'static str {
        match self {
            Self::Balanced => "🟢",
            Self::CpuContention => "🔥",
            Self::MemoryPressure => "🧠",
            Self::IoStall => "💾",
            Self::Thermal => "🌡️",
        }
    }

    pub fn chart_metric_code(&self) -> &'static str {
        match self {
            Self::Balanced | Self::CpuContention => "psi_cpu",
            Self::MemoryPressure => "ram",
            Self::IoStall => "psi_io",
            Self::Thermal => "temp",
        }
    }
}

/// Multi-signal composite stress breakdown (all scores normalized to 0..=100).
///
/// Unlike raw CPU utilization (where 90% CPU on a working host is normal),
/// each sub-score measures actual *contention, queuing, or saturation*.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct StressBreakdown {
    pub total: f64,
    pub cpu: f64,
    pub mem: f64,
    pub io: f64,
    pub thermal: f64,
    pub driver: StressDriver,
}

impl StressBreakdown {
    pub fn from_components(cpu: f64, mem: f64, io: f64, thermal: f64) -> Self {
        let cpu = sanitize(cpu).clamp(0.0, 100.0);
        let mem = sanitize(mem).clamp(0.0, 100.0);
        let io = sanitize(io).clamp(0.0, 100.0);
        let thermal = sanitize(thermal).clamp(0.0, 100.0);

        let mut ranked = [
            (cpu, StressDriver::CpuContention),
            (mem, StressDriver::MemoryPressure),
            (io, StressDriver::IoStall),
            (thermal, StressDriver::Thermal),
        ];
        ranked.sort_by(|a, b| b.0.total_cmp(&a.0));

        let peak = ranked[0].0;
        let secondary = ranked[1].0;
        // Peak-weighted blend: a severe single-subsystem bottleneck is not diluted,
        // while simultaneous multi-subsystem pressure compounds the score.
        let total = (0.80 * peak + 0.25 * secondary).clamp(0.0, 100.0);
        let driver = if peak < 15.0 {
            StressDriver::Balanced
        } else {
            ranked[0].1
        };

        Self {
            total,
            cpu,
            mem,
            io,
            thermal,
            driver,
        }
    }
}

/// Summary distribution (mean + exact linear-interpolated percentiles).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct MetricDistribution {
    pub count: usize,
    pub mean: f64,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
    pub max: f64,
}

impl MetricDistribution {
    pub fn from_values(values: &[f64]) -> Self {
        let mut clean: Vec<f64> = values.iter().copied().filter(|v| v.is_finite()).collect();
        if clean.is_empty() {
            return Self::default();
        }
        clean.sort_by(|a, b| a.total_cmp(b));
        let count = clean.len();
        let mean = clean.iter().sum::<f64>() / count as f64;
        Self {
            count,
            mean,
            p50: percentile_sorted(&clean, 0.50),
            p95: percentile_sorted(&clean, 0.95),
            p99: percentile_sorted(&clean, 0.99),
            max: clean[count - 1],
        }
    }
}

/// Rolling multi-day baseline (default 7 days) calibrated on smoothed sustained stress
/// and core telemetry distributions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RollingBaseline {
    pub computed_at: i64,
    pub window_days: u32,
    pub sustain_window_mins: u64,
    pub sample_count: usize,
    pub span_hours: f64,
    pub calibrated: bool,
    pub stress: MetricDistribution,
    pub cpu: MetricDistribution,
    pub ram: MetricDistribution,
    pub load_per_core: MetricDistribution,
    pub psi_cpu: MetricDistribution,
    pub psi_mem: MetricDistribution,
    pub psi_io: MetricDistribution,
}

impl RollingBaseline {
    /// Effective alert threshold for the rolling moving-average stress score:
    /// - When calibrated: `max(7d p95, min_floor)` capped at `92.0`.
    /// - During warm-up: `fallback.clamp(min_floor, 92.0)`.
    pub fn effective_stress_threshold(&self, min_floor: f64, fallback: f64) -> f64 {
        let floor = sanitize(min_floor).clamp(10.0, 90.0);
        let fb = sanitize(fallback).clamp(floor, 92.0);
        if self.calibrated && self.stress.count > 0 && self.stress.p95.is_finite() {
            self.stress.p95.max(floor).min(92.0)
        } else {
            fb
        }
    }
}

/// A contiguous abnormal sustained-stress episode above the calibrated p95 threshold.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StressEpisode {
    pub start_ts: i64,
    pub end_ts: i64,
    pub duration_mins: u64,
    pub peak_stress: f64,
    pub avg_stress: f64,
    pub driver: StressDriver,
}

/// Rich historical analytics for a requested window (e.g. 6h, 24h, 7d, 30d),
/// anchored against the rolling 7-day baseline.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WindowAnalytics {
    pub window_hours: u64,
    pub sample_count: usize,
    pub cpu: MetricDistribution,
    pub ram: MetricDistribution,
    pub disk_avg: f64,
    pub disk_max: f64,
    pub load_per_core: MetricDistribution,
    pub stress: MetricDistribution,
    pub psi_cpu_p95: Option<f64>,
    pub psi_mem_p95: Option<f64>,
    pub psi_io_p95: Option<f64>,
    pub temp_p95: Option<f64>,
    pub temp_max: Option<f64>,
    pub net_rx_total_mb: f64,
    pub net_tx_total_mb: f64,
    pub disk_read_avg_mbs: f64,
    pub disk_write_avg_mbs: f64,
    pub baseline_7d: RollingBaseline,
    pub threshold_used: f64,
    pub stressed_mins: u64,
    pub total_mins: u64,
    pub episodes: Vec<StressEpisode>,
    pub dominant_driver: StressDriver,
}

impl WindowAnalytics {
    pub fn stressed_pct(&self) -> f64 {
        if self.total_mins == 0 {
            0.0
        } else {
            (self.stressed_mins as f64 / self.total_mins as f64 * 100.0).clamp(0.0, 100.0)
        }
    }
}

/// Computes composite stress breakdown from a live high-resolution `Sample`.
pub fn compute_stress_from_sample(sample: &Sample, cpu_cores: usize) -> StressBreakdown {
    let cores = cpu_cores.max(1) as f64;
    let load_ratio = sample.load.five / cores;

    let psi_cpu = sample.psi.as_ref().map(|p| p.cpu_some_avg60.max(p.cpu_some_avg10 * 0.85));
    let psi_mem = sample
        .psi
        .as_ref()
        .map(|p| p.mem_some_avg10.max(p.mem_full_avg10 * 1.5));
    let psi_io = sample
        .psi
        .as_ref()
        .map(|p| p.io_some_avg10.max(p.io_full_avg10 * 1.35));

    let swap_pct = if sample.mem.swap_total_bytes > 0 {
        sample.mem.swap_pct
    } else {
        0.0
    };

    compute_stress_core(
        sample.cpu.total_pct,
        sample.cpu.iowait_pct,
        load_ratio,
        sample.mem.used_pct,
        swap_pct,
        psi_cpu,
        psi_mem,
        psi_io,
        sample.procs_blocked,
        cores,
        sample.temperature_c,
    )
}

/// Computes composite stress breakdown from a persisted SQLite `RollupRow`.
pub fn compute_stress_from_rollup(
    row: &RollupRow,
    cpu_cores: usize,
    swap_total_mb: f64,
) -> StressBreakdown {
    let cores = cpu_cores.max(1) as f64;
    let load_ratio = row.load_5m / cores;
    let swap_pct = if swap_total_mb > 1.0 {
        (row.swap_used_mb / swap_total_mb * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };

    compute_stress_core(
        row.cpu_avg,
        row.cpu_iowait_avg,
        load_ratio,
        row.ram_avg,
        swap_pct,
        row.psi_cpu_some,
        row.psi_mem_some,
        row.psi_io_some,
        0,
        cores,
        row.temperature_c,
    )
}

#[allow(clippy::too_many_arguments)]
fn compute_stress_core(
    cpu_pct: f64,
    iowait_pct: f64,
    load_5m_per_core: f64,
    ram_pct: f64,
    swap_pct: f64,
    psi_cpu: Option<f64>,
    psi_mem: Option<f64>,
    psi_io: Option<f64>,
    procs_blocked: u32,
    cores: f64,
    temperature_c: Option<f64>,
) -> StressBreakdown {
    let cpu_pct = sanitize(cpu_pct).clamp(0.0, 100.0);
    let iowait_pct = sanitize(iowait_pct).clamp(0.0, 100.0);
    let load_ratio = sanitize(load_5m_per_core).max(0.0);
    let ram_pct = sanitize(ram_pct).clamp(0.0, 100.0);
    let swap_pct = sanitize(swap_pct).clamp(0.0, 100.0);

    // 1. CPU Contention: saturation starts when 5m load exceeds ~0.85/core or PSI CPU climbs.
    // Pure busy CPU (e.g. 95% util with low PSI and load/core <= 1.0) stays low (< 20).
    let queue_score = ((load_ratio - 0.85) / 1.65).clamp(0.0, 1.0) * 100.0;
    let cpu_stress = match psi_cpu {
        Some(psi) => {
            let psi_score = (sanitize(psi) / 65.0).clamp(0.0, 1.0) * 100.0;
            let util_gate = ((cpu_pct - 55.0) / 45.0).clamp(0.0, 1.0);
            (0.55 * psi_score + 0.35 * queue_score + 0.10 * (cpu_pct * util_gate)).clamp(0.0, 100.0)
        }
        None => {
            let util_score = ((cpu_pct - 70.0) / 30.0).clamp(0.0, 1.0) * 100.0;
            (0.65 * queue_score + 0.35 * util_score).clamp(0.0, 100.0)
        }
    };

    // 2. Memory Pressure: low RAM (< 65%) with no PSI is 0 stress.
    let ram_pressure = ((ram_pct - 65.0) / 30.0).clamp(0.0, 1.0) * 100.0;
    let psi_mem_score = psi_mem
        .map(|p| (sanitize(p) / 20.0).clamp(0.0, 1.0) * 100.0)
        .unwrap_or(0.0);
    let swap_score = if swap_pct > 25.0 {
        ((swap_pct - 25.0) / 55.0).clamp(0.0, 1.0) * 100.0
    } else {
        0.0
    };
    let mem_stress = (0.50 * psi_mem_score + 0.35 * ram_pressure + 0.15 * swap_score)
        .max(ram_pressure * 0.85)
        .clamp(0.0, 100.0);

    // 3. I/O Stall: PSI IO + iowait + blocked tasks.
    let psi_io_score = psi_io
        .map(|p| (sanitize(p) / 40.0).clamp(0.0, 1.0) * 100.0)
        .unwrap_or(0.0);
    let iowait_score = (iowait_pct / 30.0).clamp(0.0, 1.0) * 100.0;
    let blocked_score = ((procs_blocked as f64) / cores.max(2.0)).clamp(0.0, 1.0) * 100.0;
    let io_stress = if psi_io.is_some() {
        (0.55 * psi_io_score + 0.35 * iowait_score + 0.10 * blocked_score).clamp(0.0, 100.0)
    } else {
        (0.75 * iowait_score + 0.25 * blocked_score).clamp(0.0, 100.0)
    };

    // 4. Thermal Pressure (only when a real sensor is present).
    let thermal_stress = temperature_c
        .filter(|t| t.is_finite())
        .map(|t| ((t - 65.0) / 25.0).clamp(0.0, 1.0) * 100.0)
        .unwrap_or(0.0);

    StressBreakdown::from_components(cpu_stress, mem_stress, io_stress, thermal_stress)
}

/// Computes the rolling moving-average `StressBreakdown` across in-memory ring samples
/// within `[now_ts - window_secs, now_ts]`.
pub fn compute_ring_rolling_stress(
    ring: &[Sample],
    now_ts: i64,
    window_secs: i64,
    cpu_cores: usize,
) -> Option<StressBreakdown> {
    let cutoff = now_ts.saturating_sub(window_secs.max(1));
    let mut count = 0usize;
    let mut sum_cpu = 0.0;
    let mut sum_mem = 0.0;
    let mut sum_io = 0.0;
    let mut sum_thermal = 0.0;

    for s in ring {
        if s.ts >= cutoff && s.ts <= now_ts {
            let b = compute_stress_from_sample(s, cpu_cores);
            sum_cpu += b.cpu;
            sum_mem += b.mem;
            sum_io += b.io;
            sum_thermal += b.thermal;
            count += 1;
        }
    }

    if count == 0 {
        return None;
    }

    let n = count as f64;
    Some(StressBreakdown::from_components(
        sum_cpu / n,
        sum_mem / n,
        sum_io / n,
        sum_thermal / n,
    ))
}

/// Computes a rolling multi-day baseline (default 7d) from chronological `RollupRow`s.
///
/// Crucially, the stress distribution is computed over the *rolling moving average*
/// (`sustain_window_mins`) so live smoothed stress is calibrated apples-to-apples
/// against its historical 7d p95 and 7d moving average.
pub fn compute_rolling_baseline(
    rows: &[RollupRow],
    cpu_cores: usize,
    swap_total_mb: f64,
    window_days: u32,
    sustain_window_mins: u64,
    min_hours: u64,
    now_ts: i64,
) -> RollingBaseline {
    if rows.is_empty() {
        return RollingBaseline {
            computed_at: now_ts,
            window_days,
            sustain_window_mins,
            ..RollingBaseline::default()
        };
    }

    let cores = cpu_cores.max(1) as f64;
    let span_secs = rows
        .last()
        .map(|r| r.ts)
        .unwrap_or(0)
        .saturating_sub(rows.first().map(|r| r.ts).unwrap_or(0))
        .max(0);
    let span_hours = span_secs as f64 / 3600.0;
    let calibrated = span_hours >= min_hours as f64 && rows.len() >= 30;

    let smoothed = compute_rolling_stress_series(rows, cpu_cores, swap_total_mb, sustain_window_mins);
    let stress_vals: Vec<f64> = smoothed.iter().map(|(_, b)| b.total).collect();

    let cpu_vals: Vec<f64> = rows.iter().map(|r| r.cpu_avg).collect();
    let ram_vals: Vec<f64> = rows.iter().map(|r| r.ram_avg).collect();
    let load_vals: Vec<f64> = rows.iter().map(|r| r.load_5m / cores).collect();
    let psi_cpu_vals: Vec<f64> = rows.iter().filter_map(|r| r.psi_cpu_some).collect();
    let psi_mem_vals: Vec<f64> = rows.iter().filter_map(|r| r.psi_mem_some).collect();
    let psi_io_vals: Vec<f64> = rows.iter().filter_map(|r| r.psi_io_some).collect();

    RollingBaseline {
        computed_at: now_ts,
        window_days,
        sustain_window_mins,
        sample_count: rows.len(),
        span_hours,
        calibrated,
        stress: MetricDistribution::from_values(&stress_vals),
        cpu: MetricDistribution::from_values(&cpu_vals),
        ram: MetricDistribution::from_values(&ram_vals),
        load_per_core: MetricDistribution::from_values(&load_vals),
        psi_cpu: MetricDistribution::from_values(&psi_cpu_vals),
        psi_mem: MetricDistribution::from_values(&psi_mem_vals),
        psi_io: MetricDistribution::from_values(&psi_io_vals),
    }
}

/// Computes rich analytics for a time window, including percentiles, rolling-baseline
/// deltas, time above calibrated 7d p95, and contiguous sustained-stress episodes.
#[allow(clippy::too_many_arguments)]
pub fn analyze_window(
    window_rows: &[RollupRow],
    baseline_7d: RollingBaseline,
    cpu_cores: usize,
    swap_total_mb: f64,
    window_hours: u64,
    sustain_window_mins: u64,
    min_floor: f64,
    fallback: f64,
) -> WindowAnalytics {
    let threshold_used = baseline_7d.effective_stress_threshold(min_floor, fallback);
    if window_rows.is_empty() {
        return WindowAnalytics {
            window_hours,
            baseline_7d,
            threshold_used,
            ..WindowAnalytics::default()
        };
    }

    let cores = cpu_cores.max(1) as f64;
    let smoothed =
        compute_rolling_stress_series(window_rows, cpu_cores, swap_total_mb, sustain_window_mins);
    let stress_vals: Vec<f64> = smoothed.iter().map(|(_, b)| b.total).collect();

    let cpu_vals: Vec<f64> = window_rows.iter().map(|r| r.cpu_avg).collect();
    let ram_vals: Vec<f64> = window_rows.iter().map(|r| r.ram_avg).collect();
    let load_vals: Vec<f64> = window_rows.iter().map(|r| r.load_5m / cores).collect();

    let psi_cpu_vals: Vec<f64> = window_rows.iter().filter_map(|r| r.psi_cpu_some).collect();
    let psi_mem_vals: Vec<f64> = window_rows.iter().filter_map(|r| r.psi_mem_some).collect();
    let psi_io_vals: Vec<f64> = window_rows.iter().filter_map(|r| r.psi_io_some).collect();
    let temp_vals: Vec<f64> = window_rows.iter().filter_map(|r| r.temperature_c).collect();

    let disk_avg = window_rows.iter().map(|r| r.disk_pct).sum::<f64>() / window_rows.len() as f64;
    let disk_max = window_rows
        .iter()
        .map(|r| r.disk_pct)
        .fold(0.0_f64, f64::max);
    let net_rx_total_mb: f64 = window_rows.iter().map(|r| r.net_rx_delta_mb).sum();
    let net_tx_total_mb: f64 = window_rows.iter().map(|r| r.net_tx_delta_mb).sum();
    let disk_read_avg_mbs =
        window_rows.iter().map(|r| r.disk_read_mbs).sum::<f64>() / window_rows.len() as f64;
    let disk_write_avg_mbs =
        window_rows.iter().map(|r| r.disk_write_mbs).sum::<f64>() / window_rows.len() as f64;

    let step_mins = estimate_step_mins(window_rows);
    let total_mins = (window_rows.len() as u64).saturating_mul(step_mins);

    let (episodes, stressed_mins, dominant_driver) =
        detect_stress_episodes(&smoothed, threshold_used, step_mins);

    let psi_cpu_p95 = if psi_cpu_vals.is_empty() {
        None
    } else {
        Some(MetricDistribution::from_values(&psi_cpu_vals).p95)
    };
    let psi_mem_p95 = if psi_mem_vals.is_empty() {
        None
    } else {
        Some(MetricDistribution::from_values(&psi_mem_vals).p95)
    };
    let psi_io_p95 = if psi_io_vals.is_empty() {
        None
    } else {
        Some(MetricDistribution::from_values(&psi_io_vals).p95)
    };
    let (temp_p95, temp_max) = if temp_vals.is_empty() {
        (None, None)
    } else {
        let d = MetricDistribution::from_values(&temp_vals);
        (Some(d.p95), Some(d.max))
    };

    WindowAnalytics {
        window_hours,
        sample_count: window_rows.len(),
        cpu: MetricDistribution::from_values(&cpu_vals),
        ram: MetricDistribution::from_values(&ram_vals),
        disk_avg,
        disk_max,
        load_per_core: MetricDistribution::from_values(&load_vals),
        stress: MetricDistribution::from_values(&stress_vals),
        psi_cpu_p95,
        psi_mem_p95,
        psi_io_p95,
        temp_p95,
        temp_max,
        net_rx_total_mb,
        net_tx_total_mb,
        disk_read_avg_mbs,
        disk_write_avg_mbs,
        baseline_7d,
        threshold_used,
        stressed_mins,
        total_mins,
        episodes,
        dominant_driver,
    }
}

/// Computes time-windowed moving-average stress for each chronological rollup row.
pub fn compute_rolling_stress_series(
    rows: &[RollupRow],
    cpu_cores: usize,
    swap_total_mb: f64,
    sustain_window_mins: u64,
) -> Vec<(i64, StressBreakdown)> {
    let win_secs = (sustain_window_mins.max(1) as i64).saturating_mul(60);
    let raw: Vec<(i64, StressBreakdown)> = rows
        .iter()
        .map(|r| (r.ts, compute_stress_from_rollup(r, cpu_cores, swap_total_mb)))
        .collect();

    let mut out = Vec::with_capacity(raw.len());
    let mut left = 0usize;
    let mut sum_cpu = 0.0;
    let mut sum_mem = 0.0;
    let mut sum_io = 0.0;
    let mut sum_thermal = 0.0;

    for (right, &(ts, b)) in raw.iter().enumerate() {
        sum_cpu += b.cpu;
        sum_mem += b.mem;
        sum_io += b.io;
        sum_thermal += b.thermal;

        let cutoff = ts.saturating_sub(win_secs);
        while left < right && raw[left].0 < cutoff {
            let old = raw[left].1;
            sum_cpu -= old.cpu;
            sum_mem -= old.mem;
            sum_io -= old.io;
            sum_thermal -= old.thermal;
            left += 1;
        }

        let count = (right - left + 1) as f64;
        let smoothed = StressBreakdown::from_components(
            sum_cpu / count,
            sum_mem / count,
            sum_io / count,
            sum_thermal / count,
        );
        out.push((ts, smoothed));
    }

    out
}

fn detect_stress_episodes(
    series: &[(i64, StressBreakdown)],
    threshold: f64,
    step_mins: u64,
) -> (Vec<StressEpisode>, u64, StressDriver) {
    let mut episodes = Vec::new();
    let mut stressed_points: u64 = 0;

    let mut driver_cpu_sum = 0.0;
    let mut driver_mem_sum = 0.0;
    let mut driver_io_sum = 0.0;
    let mut driver_thermal_sum = 0.0;

    let mut in_ep = false;
    let mut ep_start = 0i64;
    let mut ep_end = 0i64;
    let mut ep_points = 0u64;
    let mut ep_sum = 0.0;
    let mut ep_peak = 0.0;
    let mut ep_cpu = 0.0;
    let mut ep_mem = 0.0;
    let mut ep_io = 0.0;
    let mut ep_thermal = 0.0;

    let max_gap_secs = (step_mins.max(1) as i64).saturating_mul(60).saturating_mul(3);

    let flush = |episodes: &mut Vec<StressEpisode>,
                 ep_start: i64,
                 ep_end: i64,
                 ep_points: u64,
                 ep_sum: f64,
                 ep_peak: f64,
                 ep_cpu: f64,
                 ep_mem: f64,
                 ep_io: f64,
                 ep_thermal: f64| {
        if ep_points == 0 {
            return;
        }
        let duration_mins = (((ep_end.saturating_sub(ep_start)) / 60).max(0) as u64)
            .saturating_add(step_mins);
        let dom = StressBreakdown::from_components(
            ep_cpu / ep_points as f64,
            ep_mem / ep_points as f64,
            ep_io / ep_points as f64,
            ep_thermal / ep_points as f64,
        )
        .driver;
        episodes.push(StressEpisode {
            start_ts: ep_start,
            end_ts: ep_end,
            duration_mins,
            peak_stress: ep_peak,
            avg_stress: ep_sum / ep_points as f64,
            driver: dom,
        });
    };

    for &(ts, b) in series {
        if b.total >= threshold {
            stressed_points += 1;
            driver_cpu_sum += b.cpu;
            driver_mem_sum += b.mem;
            driver_io_sum += b.io;
            driver_thermal_sum += b.thermal;

            if in_ep && ts.saturating_sub(ep_end) > max_gap_secs {
                flush(
                    &mut episodes,
                    ep_start,
                    ep_end,
                    ep_points,
                    ep_sum,
                    ep_peak,
                    ep_cpu,
                    ep_mem,
                    ep_io,
                    ep_thermal,
                );
                in_ep = false;
            }

            if !in_ep {
                in_ep = true;
                ep_start = ts;
                ep_end = ts;
                ep_points = 1;
                ep_sum = b.total;
                ep_peak = b.total;
                ep_cpu = b.cpu;
                ep_mem = b.mem;
                ep_io = b.io;
                ep_thermal = b.thermal;
            } else {
                ep_end = ts;
                ep_points += 1;
                ep_sum += b.total;
                if b.total > ep_peak {
                    ep_peak = b.total;
                }
                ep_cpu += b.cpu;
                ep_mem += b.mem;
                ep_io += b.io;
                ep_thermal += b.thermal;
            }
        } else if in_ep {
            flush(
                &mut episodes,
                ep_start,
                ep_end,
                ep_points,
                ep_sum,
                ep_peak,
                ep_cpu,
                ep_mem,
                ep_io,
                ep_thermal,
            );
            in_ep = false;
        }
    }

    if in_ep {
        flush(
            &mut episodes,
            ep_start,
            ep_end,
            ep_points,
            ep_sum,
            ep_peak,
            ep_cpu,
            ep_mem,
            ep_io,
            ep_thermal,
        );
    }

    let stressed_mins = stressed_points.saturating_mul(step_mins);
    let dominant_driver = if stressed_points == 0 {
        StressDriver::Balanced
    } else {
        let n = stressed_points as f64;
        StressBreakdown::from_components(
            driver_cpu_sum / n,
            driver_mem_sum / n,
            driver_io_sum / n,
            driver_thermal_sum / n,
        )
        .driver
    };

    (episodes, stressed_mins, dominant_driver)
}

fn estimate_step_mins(rows: &[RollupRow]) -> u64 {
    if rows.len() < 2 {
        return 1;
    }
    let mut diffs: Vec<i64> = rows
        .windows(2)
        .map(|w| w[1].ts.saturating_sub(w[0].ts))
        .filter(|&d| d > 0)
        .collect();
    if diffs.is_empty() {
        return 1;
    }
    diffs.sort_unstable();
    let median_secs = diffs[diffs.len() / 2];
    ((median_secs + 30) / 60).clamp(1, 60) as u64
}

fn percentile_sorted(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let q = q.clamp(0.0, 1.0);
    let pos = q * (sorted.len() - 1) as f64;
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    if lo == hi {
        sorted[lo]
    } else {
        let frac = pos - lo as f64;
        sorted[lo] * (1.0 - frac) + sorted[hi] * frac
    }
}

#[inline]
fn sanitize(v: f64) -> f64 {
    if v.is_finite() {
        v
    } else {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{CpuStats, DiskIoRate, LoadAvg, MemStats, NetRate, PsiStats};

    fn make_sample(
        ts: i64,
        cpu: f64,
        load5: f64,
        psi_cpu: f64,
        ram: f64,
        psi_mem: f64,
        psi_io: f64,
    ) -> Sample {
        Sample {
            ts,
            uptime_secs: 1000.0,
            cpu: CpuStats {
                total_pct: cpu,
                user_pct: cpu,
                ..Default::default()
            },
            mem: MemStats {
                total_bytes: 16 * 1024 * 1024 * 1024,
                used_pct: ram,
                ..Default::default()
            },
            psi: Some(PsiStats {
                cpu_some_avg10: psi_cpu,
                cpu_some_avg60: psi_cpu,
                mem_some_avg10: psi_mem,
                mem_full_avg10: 0.0,
                io_some_avg10: psi_io,
                io_full_avg10: 0.0,
            }),
            load: LoadAvg {
                one: load5,
                five: load5,
                fifteen: load5,
            },
            disk_root_pct: 50.0,
            disk_root_used_bytes: 0,
            disk_root_total_bytes: 0,
            disk_io: DiskIoRate::default(),
            net: NetRate::default(),
            temperature_c: None,
            power_w: None,
            procs_total: 100,
            procs_running: 2,
            procs_blocked: 0,
            open_fds: None,
            max_fds: None,
            oom_kills_total: 0,
        }
    }

    #[test]
    fn productive_high_cpu_without_contention_stays_low_stress() {
        // 95% CPU on 4 cores, load_5m = 3.2 (0.8/core), low PSI (2%) -> productive work!
        let s = make_sample(1000, 95.0, 3.2, 2.0, 30.0, 0.0, 0.0);
        let b = compute_stress_from_sample(&s, 4);
        assert!(
            b.total < 20.0,
            "expected low stress for uncontended CPU work, got {:.1}",
            b.total
        );
    }

    #[test]
    fn contended_cpu_scores_high_stress_with_cpu_driver() {
        // 98% CPU on 4 cores, load_5m = 9.0 (2.25/core), PSI CPU 58% -> real contention
        let s = make_sample(1000, 98.0, 9.0, 58.0, 35.0, 0.0, 1.0);
        let b = compute_stress_from_sample(&s, 4);
        assert!(b.total >= 60.0, "expected high stress, got {:.1}", b.total);
        assert_eq!(b.driver, StressDriver::CpuContention);
    }

    #[test]
    fn memory_pressure_dominates_when_psi_mem_and_ram_high() {
        let s = make_sample(1000, 20.0, 0.5, 0.5, 92.0, 16.0, 0.0);
        let b = compute_stress_from_sample(&s, 4);
        assert!(b.total >= 60.0, "expected high mem stress, got {:.1}", b.total);
        assert_eq!(b.driver, StressDriver::MemoryPressure);
    }

    #[test]
    fn rolling_baseline_calibrates_p95_and_detects_episodes() {
        // 10 hours of 1m rows: mostly calm, with two 10-minute stress episodes.
        let mut rows = Vec::new();
        let base_ts = 1_700_000_000_i64;
        for m in 0..600_i64 {
            let stressed = (120..132).contains(&m) || (400..415).contains(&m);
            rows.push(RollupRow {
                ts: base_ts + m * 60,
                cpu_avg: if stressed { 98.0 } else { 5.0 },
                cpu_max: if stressed { 100.0 } else { 10.0 },
                ram_avg: 25.0,
                ram_max: 26.0,
                load_1m: if stressed { 10.0 } else { 0.4 },
                load_5m: if stressed { 9.5 } else { 0.4 },
                psi_cpu_some: Some(if stressed { 60.0 } else { 0.2 }),
                psi_mem_some: Some(0.0),
                psi_io_some: Some(0.0),
                ..Default::default()
            });
        }

        let baseline = compute_rolling_baseline(&rows, 4, 0.0, 7, 5, 6, base_ts + 600 * 60);
        assert!(baseline.calibrated);
        assert!(baseline.stress.p95 > 0.0);

        let analytics = analyze_window(&rows, baseline, 4, 0.0, 10, 5, 35.0, 55.0);
        assert_eq!(analytics.episodes.len(), 2);
        assert_eq!(analytics.dominant_driver, StressDriver::CpuContention);
        assert!(analytics.stressed_mins >= 20);
    }

    #[test]
    fn iowait_ratio_is_clamped_before_scaling() {
        // 90% iowait with 0% PSI I/O and 0 blocked procs:
        // iowait_score should cap at 100.0, so io_stress = 0.35 * 100.0 = 35.0 (not 100.0).
        let mut s = make_sample(1000, 10.0, 0.5, 0.0, 20.0, 0.0, 0.0);
        s.cpu.iowait_pct = 90.0;
        let b = compute_stress_from_sample(&s, 4);
        assert!(
            (b.io - 35.0).abs() < 1e-6,
            "expected io_stress = 35.0, got {:.2}",
            b.io
        );
    }

    #[test]
    fn percentile_interpolation_is_exact() {
        let d = MetricDistribution::from_values(&[10.0, 20.0, 30.0, 40.0, 50.0]);
        assert!((d.p50 - 30.0).abs() < 1e-6);
        assert!((d.mean - 30.0).abs() < 1e-6);
        assert!((d.max - 50.0).abs() < 1e-6);
    }
}
