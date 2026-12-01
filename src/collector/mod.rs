pub mod linux;
pub mod procs;

use crate::config::Config;
use crate::models::{
    CpuStats, DiskDeviceIo, DiskIoRate, DiskMount, HostInfo, ListeningSocket, NetInterfaceInfo,
    NetRate, ProcessGroup, ProcessInfo, RemoteConnSummary, RollupRow, Sample,
};
use chrono::Utc;
use linux::{DiskRawCounters, NetRawCounters, ProcStatSnapshot};
use procs::ProcessTracker;
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

const BYTES_PER_MB: f64 = 1024.0 * 1024.0;

/// Thread-safe, cheaply cloneable Linux telemetry collector.
#[derive(Clone)]
pub struct Collector {
    inner: Arc<CollectorInner>,
}

struct CollectorInner {
    host_info: HostInfo,
    state: RwLock<CollectorState>,
}

struct CollectorState {
    last_tick: Instant,
    prev_stat: Option<ProcStatSnapshot>,
    prev_disk: HashMap<String, DiskRawCounters>,
    prev_net: HashMap<String, NetRawCounters>,
    proc_tracker: ProcessTracker,
    ring: VecDeque<Sample>,
    processes: Vec<ProcessInfo>,
    disk_mounts: Vec<DiskMount>,
    disk_devices: Vec<DiskDeviceIo>,
    net_interfaces: Vec<NetInterfaceInfo>,
}

impl Collector {
    /// Detect static host info, seed CPU/disk/network/process baselines, and
    /// capture an initial telemetry sample after a brief 100ms baseline window.
    pub fn new(cfg: &Config) -> Self {
        let host_info = linux::detect_host_info();
        let prev_stat = linux::read_proc_stat();
        let prev_disk: HashMap<String, DiskRawCounters> = linux::read_diskstats()
            .into_iter()
            .map(|d| (d.name.clone(), d))
            .collect();
        let prev_net: HashMap<String, NetRawCounters> = linux::read_net_dev()
            .into_iter()
            .map(|n| (n.name.clone(), n))
            .collect();

        let mut proc_tracker = ProcessTracker::new();
        let _ = proc_tracker.sample_processes(host_info.mem_total_bytes, 0.0);
        let seed_instant = Instant::now();

        let collector = Self {
            inner: Arc::new(CollectorInner {
                host_info,
                state: RwLock::new(CollectorState {
                    last_tick: seed_instant,
                    prev_stat,
                    prev_disk,
                    prev_net,
                    proc_tracker,
                    ring: VecDeque::new(),
                    processes: Vec::new(),
                    disk_mounts: Vec::new(),
                    disk_devices: Vec::new(),
                    net_interfaces: Vec::new(),
                }),
            }),
        };

        std::thread::sleep(Duration::from_millis(100));
        let _ = collector.tick(cfg);
        collector
    }

    pub fn host_info(&self) -> HostInfo {
        self.inner.host_info.clone()
    }

    /// Sample all Linux telemetry, update in-memory snapshots & ring buffer, and return the newest `Sample`.
    pub fn tick(&self, cfg: &Config) -> Sample {
        let now_ts = Utc::now().timestamp();
        let now_inst = Instant::now();

        // Read all /proc and /sys sources before acquiring the write lock.
        let curr_stat = linux::read_proc_stat();
        let mem = linux::read_meminfo();
        let psi = if self.inner.host_info.capabilities.has_psi {
            linux::read_psi()
        } else {
            None
        };
        let (load, load_running, load_total) = linux::read_loadavg();
        let uptime_secs = linux::read_uptime_secs();
        let (open_fds, max_fds) = linux::read_open_fds();
        let oom_kills_total = linux::read_oom_kills();
        let temperature_c = if self.inner.host_info.capabilities.has_thermal {
            linux::read_temperature_c()
        } else {
            None
        };
        let disk_mounts = linux::list_disk_mounts();
        let curr_disks = linux::read_diskstats();
        let curr_nets = linux::read_net_dev();
        let ipv4_map = linux::get_ipv4_addrs();

        let (disk_root_pct, disk_root_used_bytes, disk_root_total_bytes) = disk_mounts
            .iter()
            .find(|m| m.mountpoint == "/")
            .or_else(|| disk_mounts.first())
            .map(|m| (m.used_pct, m.used_bytes, m.total_bytes))
            .unwrap_or((0.0, 0, 0));

        let mut guard = self
            .inner
            .state
            .write()
            .unwrap_or_else(|e| e.into_inner());

        let elapsed_secs = now_inst
            .duration_since(guard.last_tick)
            .as_secs_f64()
            .max(0.001);
        guard.last_tick = now_inst;

        // CPU stats
        let cpu = match (&guard.prev_stat, &curr_stat) {
            (Some(prev), Some(curr)) => linux::compute_cpu_stats(prev, curr),
            (_, Some(curr)) => CpuStats {
                per_core_pct: vec![0.0; curr.per_core.len()],
                ..CpuStats::default()
            },
            _ => CpuStats::default(),
        };
        let stat_running = curr_stat.as_ref().map(|s| s.procs_running).unwrap_or(0);
        let procs_blocked = curr_stat.as_ref().map(|s| s.procs_blocked).unwrap_or(0);
        if curr_stat.is_some() {
            guard.prev_stat = curr_stat;
        }

        // Disk I/O rates
        let mut disk_devices = Vec::with_capacity(curr_disks.len());
        let mut total_read_bytes = 0u64;
        let mut total_write_bytes = 0u64;
        let mut read_bps_sum = 0.0f64;
        let mut write_bps_sum = 0.0f64;
        let mut read_iops_sum = 0.0f64;
        let mut write_iops_sum = 0.0f64;
        let mut next_prev_disk = HashMap::with_capacity(curr_disks.len());

        for d in curr_disks {
            total_read_bytes = total_read_bytes.saturating_add(d.read_bytes);
            total_write_bytes = total_write_bytes.saturating_add(d.write_bytes);

            let (r_bps, w_bps, r_iops, w_iops) = if let Some(prev) = guard.prev_disk.get(&d.name) {
                (
                    d.read_bytes.saturating_sub(prev.read_bytes) as f64 / elapsed_secs,
                    d.write_bytes.saturating_sub(prev.write_bytes) as f64 / elapsed_secs,
                    d.read_ops.saturating_sub(prev.read_ops) as f64 / elapsed_secs,
                    d.write_ops.saturating_sub(prev.write_ops) as f64 / elapsed_secs,
                )
            } else {
                (0.0, 0.0, 0.0, 0.0)
            };

            read_bps_sum += r_bps;
            write_bps_sum += w_bps;
            read_iops_sum += r_iops;
            write_iops_sum += w_iops;

            disk_devices.push(DiskDeviceIo {
                name: d.name.clone(),
                read_bytes_total: d.read_bytes,
                write_bytes_total: d.write_bytes,
                read_bytes_per_sec: r_bps,
                write_bytes_per_sec: w_bps,
            });
            next_prev_disk.insert(d.name.clone(), d);
        }
        guard.prev_disk = next_prev_disk;

        let disk_io = DiskIoRate {
            read_bytes_per_sec: read_bps_sum,
            write_bytes_per_sec: write_bps_sum,
            read_iops: read_iops_sum,
            write_iops: write_iops_sum,
            total_read_bytes,
            total_write_bytes,
        };

        // Network I/O rates
        let mut net_interfaces = Vec::with_capacity(curr_nets.len());
        let mut total_rx_bytes = 0u64;
        let mut total_tx_bytes = 0u64;
        let mut rx_bps_sum = 0.0f64;
        let mut tx_bps_sum = 0.0f64;
        let mut rx_errors = 0u64;
        let mut tx_errors = 0u64;
        let mut rx_drops = 0u64;
        let mut tx_drops = 0u64;
        let mut next_prev_net = HashMap::with_capacity(curr_nets.len());

        for n in curr_nets {
            total_rx_bytes = total_rx_bytes.saturating_add(n.rx_bytes);
            total_tx_bytes = total_tx_bytes.saturating_add(n.tx_bytes);
            rx_errors = rx_errors.saturating_add(n.rx_errors);
            tx_errors = tx_errors.saturating_add(n.tx_errors);
            rx_drops = rx_drops.saturating_add(n.rx_drops);
            tx_drops = tx_drops.saturating_add(n.tx_drops);

            let (rx_bps, tx_bps) = if let Some(prev) = guard.prev_net.get(&n.name) {
                (
                    n.rx_bytes.saturating_sub(prev.rx_bytes) as f64 / elapsed_secs,
                    n.tx_bytes.saturating_sub(prev.tx_bytes) as f64 / elapsed_secs,
                )
            } else {
                (0.0, 0.0)
            };

            rx_bps_sum += rx_bps;
            tx_bps_sum += tx_bps;

            net_interfaces.push(NetInterfaceInfo {
                ipv4: ipv4_map.get(&n.name).cloned(),
                name: n.name.clone(),
                rx_bytes_total: n.rx_bytes,
                tx_bytes_total: n.tx_bytes,
                rx_bytes_per_sec: rx_bps,
                tx_bytes_per_sec: tx_bps,
                errors: n.rx_errors.saturating_add(n.tx_errors),
                drops: n.rx_drops.saturating_add(n.tx_drops),
            });
            next_prev_net.insert(n.name.clone(), n);
        }
        guard.prev_net = next_prev_net;

        let net = NetRate {
            rx_bytes_per_sec: rx_bps_sum,
            tx_bytes_per_sec: tx_bps_sum,
            total_rx_bytes,
            total_tx_bytes,
            rx_errors,
            tx_errors,
            rx_drops,
            tx_drops,
        };

        // Process table
        let processes = guard
            .proc_tracker
            .sample_processes(mem.total_bytes, elapsed_secs);

        let procs_total = if load_total > 0 {
            load_total
        } else {
            processes.len() as u32
        };
        let procs_running = if stat_running > 0 {
            stat_running
        } else {
            load_running
        };

        // Optional linear power model estimate
        let power_w = if cfg.general.power_model.enabled {
            let idle = cfg.general.power_model.idle_watts;
            let load_w = cfg.general.power_model.load_watts;
            let span = (load_w - idle).max(0.0);
            Some(idle + span * (cpu.total_pct / 100.0).clamp(0.0, 1.0))
        } else {
            None
        };

        let sample = Sample {
            ts: now_ts,
            uptime_secs,
            cpu,
            mem,
            psi,
            load,
            disk_root_pct,
            disk_root_used_bytes,
            disk_root_total_bytes,
            disk_io,
            net,
            temperature_c,
            power_w,
            procs_total,
            procs_running,
            procs_blocked,
            open_fds,
            max_fds,
            oom_kills_total,
        };

        guard.processes = processes;
        guard.disk_mounts = disk_mounts;
        guard.disk_devices = disk_devices;
        guard.net_interfaces = net_interfaces;
        guard.ring.push_back(sample.clone());

        // Prune ring buffer to configured retention window
        let retention_secs = (cfg.general.ring_buffer_minutes.max(1) as i64).saturating_mul(60);
        let cutoff = now_ts.saturating_sub(retention_secs);
        while guard.ring.len() > 2 {
            if guard.ring.front().is_some_and(|s| s.ts < cutoff) {
                guard.ring.pop_front();
            } else {
                break;
            }
        }
        // Hard safety cap against runaway memory if tick() is called rapidly
        let max_len = (cfg.general.ring_buffer_minutes.max(1) * 60)
            .saturating_div(cfg.general.sample_interval_secs.max(1) as usize)
            .saturating_add(128);
        while guard.ring.len() > max_len {
            guard.ring.pop_front();
        }

        sample
    }

    pub fn latest_sample(&self) -> Option<Sample> {
        let guard = self
            .inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard.ring.back().cloned()
    }

    pub fn ring_samples(&self, since_ts: i64) -> Vec<Sample> {
        let guard = self
            .inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard
            .ring
            .iter()
            .filter(|s| s.ts >= since_ts)
            .cloned()
            .collect()
    }

    /// Aggregate all in-memory samples with `ts >= since_ts` into a single `RollupRow`.
    pub fn aggregate_rollup(&self, since_ts: i64) -> Option<RollupRow> {
        let guard = self
            .inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner());

        let first_idx = guard.ring.iter().position(|s| s.ts >= since_ts)?;
        let prev_before = if first_idx > 0 {
            guard.ring.get(first_idx - 1)
        } else {
            None
        };
        let window: Vec<&Sample> = guard.ring.iter().skip(first_idx).collect();
        aggregate_samples_into_rollup(prev_before, &window)
    }

    pub fn top_processes(&self, sort_by_mem: bool, limit: usize) -> Vec<ProcessInfo> {
        let guard = self
            .inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let mut list = guard.processes.clone();
        if sort_by_mem {
            list.sort_by(|a, b| {
                b.mem_rss_bytes
                    .cmp(&a.mem_rss_bytes)
                    .then_with(|| b.cpu_pct.total_cmp(&a.cpu_pct))
            });
        } else {
            list.sort_by(|a, b| {
                b.cpu_pct
                    .total_cmp(&a.cpu_pct)
                    .then_with(|| b.mem_rss_bytes.cmp(&a.mem_rss_bytes))
            });
        }
        list.truncate(limit);
        list
    }

    pub fn grouped_processes(&self, sort_by_mem: bool, limit: usize) -> Vec<ProcessGroup> {
        let guard = self
            .inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let mut groups = procs::group_processes(&guard.processes);
        if sort_by_mem {
            groups.sort_by(|a, b| {
                b.mem_rss_bytes
                    .cmp(&a.mem_rss_bytes)
                    .then_with(|| b.cpu_pct.total_cmp(&a.cpu_pct))
            });
        } else {
            groups.sort_by(|a, b| {
                b.cpu_pct
                    .total_cmp(&a.cpu_pct)
                    .then_with(|| b.mem_rss_bytes.cmp(&a.mem_rss_bytes))
            });
        }
        groups.truncate(limit);
        groups
    }

    pub fn disk_mounts(&self) -> Vec<DiskMount> {
        let guard = self
            .inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard.disk_mounts.clone()
    }

    pub fn disk_devices(&self) -> Vec<DiskDeviceIo> {
        let guard = self
            .inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard.disk_devices.clone()
    }

    pub fn net_interfaces(&self) -> Vec<NetInterfaceInfo> {
        let guard = self
            .inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard.net_interfaces.clone()
    }

    pub fn listening_sockets(&self) -> Vec<ListeningSocket> {
        linux::list_listening_sockets()
    }

    pub fn established_conns(&self) -> Vec<RemoteConnSummary> {
        linux::list_established_conns()
    }

    /// Check whether a process matching `name` is currently running in the latest process snapshot.
    pub fn has_process_named(&self, name: &str) -> bool {
        let needle = name.trim();
        if needle.is_empty() {
            return false;
        }
        let guard = self
            .inner
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner());

        guard.processes.iter().any(|p| {
            if p.name.eq_ignore_ascii_case(needle) {
                return true;
            }
            if let Some(arg0) = p.cmdline.split_whitespace().next() {
                if let Some(fname) = Path::new(arg0).file_name().and_then(|f| f.to_str()) {
                    if fname.eq_ignore_ascii_case(needle) {
                        return true;
                    }
                }
            }
            // Linux TASK_COMM_LEN truncates `comm` to 15 bytes; allow cmdline substring match for longer names.
            needle.len() > 15 && p.cmdline.contains(needle)
        })
    }
}

pub(crate) fn aggregate_samples_into_rollup(
    prev_before_window: Option<&Sample>,
    window: &[&Sample],
) -> Option<RollupRow> {
    if window.is_empty() {
        return None;
    }

    let n = window.len() as f64;
    let last = *window.last()?;

    let mut cpu_sum = 0.0;
    let mut cpu_max = 0.0f64;
    let mut iowait_sum = 0.0;
    let mut steal_sum = 0.0;
    let mut ram_sum = 0.0;
    let mut ram_max = 0.0f64;
    let mut mem_avail_sum = 0.0;
    let mut swap_used_sum = 0.0;
    let mut disk_pct_sum = 0.0;
    let mut disk_read_sum = 0.0;
    let mut disk_write_sum = 0.0;
    let mut net_rx_sum = 0.0;
    let mut net_tx_sum = 0.0;
    let mut load_1m_sum = 0.0;
    let mut load_5m_sum = 0.0;
    let mut load_15m_sum = 0.0;
    let mut procs_running_sum = 0.0;

    let mut psi_cpu_sum = 0.0;
    let mut psi_mem_sum = 0.0;
    let mut psi_io_sum = 0.0;
    let mut psi_count = 0u64;

    let mut temp_sum = 0.0;
    let mut temp_count = 0u64;

    let mut power_sum = 0.0;
    let mut power_count = 0u64;

    for s in window {
        cpu_sum += s.cpu.total_pct;
        cpu_max = cpu_max.max(s.cpu.total_pct);
        iowait_sum += s.cpu.iowait_pct;
        steal_sum += s.cpu.steal_pct;

        ram_sum += s.mem.used_pct;
        ram_max = ram_max.max(s.mem.used_pct);
        mem_avail_sum += s.mem.available_bytes as f64 / BYTES_PER_MB;
        swap_used_sum += s.mem.swap_used_bytes as f64 / BYTES_PER_MB;

        disk_pct_sum += s.disk_root_pct;
        disk_read_sum += s.disk_io.read_bytes_per_sec / BYTES_PER_MB;
        disk_write_sum += s.disk_io.write_bytes_per_sec / BYTES_PER_MB;
        net_rx_sum += s.net.rx_bytes_per_sec / BYTES_PER_MB;
        net_tx_sum += s.net.tx_bytes_per_sec / BYTES_PER_MB;

        load_1m_sum += s.load.one;
        load_5m_sum += s.load.five;
        load_15m_sum += s.load.fifteen;
        procs_running_sum += s.procs_running as f64;

        if let Some(p) = &s.psi {
            psi_cpu_sum += p.cpu_some_avg10;
            psi_mem_sum += p.mem_some_avg10;
            psi_io_sum += p.io_some_avg10;
            psi_count += 1;
        }
        if let Some(t) = s.temperature_c {
            temp_sum += t;
            temp_count += 1;
        }
        if let Some(pw) = s.power_w {
            power_sum += pw;
            power_count += 1;
        }
    }

    // Sum positive network byte deltas across consecutive samples (counter-reset safe).
    let mut net_rx_delta_bytes = 0u64;
    let mut net_tx_delta_bytes = 0u64;
    let mut prev_opt = prev_before_window;
    for s in window {
        if let Some(prev) = prev_opt {
            net_rx_delta_bytes = net_rx_delta_bytes
                .saturating_add(s.net.total_rx_bytes.saturating_sub(prev.net.total_rx_bytes));
            net_tx_delta_bytes = net_tx_delta_bytes
                .saturating_add(s.net.total_tx_bytes.saturating_sub(prev.net.total_tx_bytes));
        }
        prev_opt = Some(*s);
    }

    Some(RollupRow {
        ts: last.ts,
        cpu_avg: cpu_sum / n,
        cpu_max,
        cpu_iowait_avg: iowait_sum / n,
        cpu_steal_avg: steal_sum / n,
        ram_avg: ram_sum / n,
        ram_max,
        mem_avail_mb: mem_avail_sum / n,
        swap_used_mb: swap_used_sum / n,
        disk_pct: disk_pct_sum / n,
        disk_read_mbs: disk_read_sum / n,
        disk_write_mbs: disk_write_sum / n,
        net_rx_mbs: net_rx_sum / n,
        net_tx_mbs: net_tx_sum / n,
        net_rx_delta_mb: net_rx_delta_bytes as f64 / BYTES_PER_MB,
        net_tx_delta_mb: net_tx_delta_bytes as f64 / BYTES_PER_MB,
        load_1m: load_1m_sum / n,
        load_5m: load_5m_sum / n,
        load_15m: load_15m_sum / n,
        psi_cpu_some: (psi_count > 0).then(|| psi_cpu_sum / psi_count as f64),
        psi_mem_some: (psi_count > 0).then(|| psi_mem_sum / psi_count as f64),
        psi_io_some: (psi_count > 0).then(|| psi_io_sum / psi_count as f64),
        temperature_c: (temp_count > 0).then(|| temp_sum / temp_count as f64),
        power_w: (power_count > 0).then(|| power_sum / power_count as f64),
        procs_total: last.procs_total,
        procs_running: (procs_running_sum / n).round() as u32,
        open_fds: last.open_fds,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{LoadAvg, MemStats, PsiStats};

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn test_collector_is_send_sync() {
        assert_send_sync::<Collector>();
    }

    #[test]
    fn test_aggregate_rollup_math() {
        let make_sample = |ts: i64, cpu: f64, ram: f64, rx_mb: u64, tx_mb: u64| Sample {
            ts,
            uptime_secs: 1000.0,
            cpu: CpuStats {
                total_pct: cpu,
                iowait_pct: 1.0,
                steal_pct: 0.5,
                ..CpuStats::default()
            },
            mem: MemStats {
                total_bytes: 1000 * 1024 * 1024,
                available_bytes: 500 * 1024 * 1024,
                used_bytes: 500 * 1024 * 1024,
                used_pct: ram,
                swap_used_bytes: 10 * 1024 * 1024,
                ..MemStats::default()
            },
            psi: Some(PsiStats {
                cpu_some_avg10: 2.0,
                mem_some_avg10: 1.0,
                io_some_avg10: 0.5,
                ..PsiStats::default()
            }),
            load: LoadAvg {
                one: 1.0,
                five: 0.8,
                fifteen: 0.5,
            },
            disk_root_pct: 42.0,
            disk_root_used_bytes: 42,
            disk_root_total_bytes: 100,
            disk_io: DiskIoRate {
                read_bytes_per_sec: 2.0 * BYTES_PER_MB,
                write_bytes_per_sec: 4.0 * BYTES_PER_MB,
                ..DiskIoRate::default()
            },
            net: NetRate {
                rx_bytes_per_sec: 1.0 * BYTES_PER_MB,
                tx_bytes_per_sec: 0.5 * BYTES_PER_MB,
                total_rx_bytes: rx_mb * 1024 * 1024,
                total_tx_bytes: tx_mb * 1024 * 1024,
                ..NetRate::default()
            },
            temperature_c: Some(50.0),
            power_w: None,
            procs_total: 120,
            procs_running: 2,
            procs_blocked: 0,
            open_fds: Some(500),
            max_fds: Some(100000),
            oom_kills_total: 0,
        };

        let s0 = make_sample(100, 10.0, 40.0, 100, 50);
        let s1 = make_sample(105, 20.0, 50.0, 105, 52);
        let s2 = make_sample(110, 60.0, 70.0, 112, 55);

        let row = aggregate_samples_into_rollup(Some(&s0), &[&s1, &s2]).expect("rollup");
        assert_eq!(row.ts, 110);
        assert!((row.cpu_avg - 40.0).abs() < 1e-6);
        assert!((row.cpu_max - 60.0).abs() < 1e-6);
        assert!((row.ram_avg - 60.0).abs() < 1e-6);
        assert!((row.ram_max - 70.0).abs() < 1e-6);
        assert!((row.net_rx_delta_mb - 12.0).abs() < 1e-6);
        assert!((row.net_tx_delta_mb - 5.0).abs() < 1e-6);
        assert_eq!(row.psi_cpu_some, Some(2.0));
        assert_eq!(row.temperature_c, Some(50.0));
        assert_eq!(row.power_w, None);
        assert_eq!(row.open_fds, Some(500));
    }

    #[test]
    fn test_live_host_smoke() {
        let cfg = Config::default();
        let collector = Collector::new(&cfg);

        let info = collector.host_info();
        assert!(!info.hostname.is_empty());
        assert!(info.cpu_cores >= 1);
        assert!(info.mem_total_bytes > 0);
        assert!(!info.cpu_model.is_empty());

        let s1 = collector.latest_sample().expect("initial sample");
        assert!(s1.uptime_secs > 0.0);
        assert!(s1.mem.total_bytes > 0);
        assert!((0.0..=100.0).contains(&s1.cpu.total_pct));
        assert_eq!(s1.cpu.per_core_pct.len(), info.cpu_cores);

        let s2 = collector.tick(&cfg);
        assert!(s2.ts >= s1.ts);
        assert!(collector.ring_samples(0).len() >= 2);

        let rollup = collector.aggregate_rollup(0).expect("rollup");
        assert!(rollup.cpu_max >= rollup.cpu_avg - 1e-6);

        let mounts = collector.disk_mounts();
        assert!(mounts.iter().any(|m| m.mountpoint == "/"));

        let top = collector.top_processes(true, 5);
        assert!(!top.is_empty());

        let grouped = collector.grouped_processes(true, 5);
        assert!(!grouped.is_empty());

        // Exercise on-demand socket/net/disk queries without panicking
        let _ = collector.disk_devices();
        let _ = collector.net_interfaces();
        let _ = collector.listening_sockets();
        let _ = collector.established_conns();
    }
}
