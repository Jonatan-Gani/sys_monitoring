use crate::models::{
    Capabilities, CpuStats, DiskMount, HostInfo, ListeningSocket, LoadAvg, MemStats, PsiStats,
    RemoteConnSummary,
};
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

const SECTOR_BYTES: u64 = 512;

/// Raw cumulative CPU jiffies parsed from a line of `/proc/stat`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuJiffies {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
    pub guest: u64,
    pub guest_nice: u64,
}

impl CpuJiffies {
    /// Total jiffies. Per `proc(5)`, `guest` is already included in `user` and
    /// `guest_nice` is already included in `nice`, so we do not double-count them.
    pub fn total(&self) -> u64 {
        self.user
            .saturating_add(self.nice)
            .saturating_add(self.system)
            .saturating_add(self.idle)
            .saturating_add(self.iowait)
            .saturating_add(self.irq)
            .saturating_add(self.softirq)
            .saturating_add(self.steal)
    }

    pub fn idle_total(&self) -> u64 {
        self.idle.saturating_add(self.iowait)
    }
}

/// Snapshot of `/proc/stat` needed to compute CPU deltas and process counts.
#[derive(Debug, Clone, Default)]
pub struct ProcStatSnapshot {
    pub total: CpuJiffies,
    pub per_core: Vec<CpuJiffies>,
    pub btime: i64,
    pub procs_running: u32,
    pub procs_blocked: u32,
}

/// Cumulative I/O counters for a single block device from `/proc/diskstats`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskRawCounters {
    pub name: String,
    pub read_ops: u64,
    pub read_bytes: u64,
    pub write_ops: u64,
    pub write_bytes: u64,
}

/// Cumulative counters for a single network interface from `/proc/net/dev`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetRawCounters {
    pub name: String,
    pub rx_bytes: u64,
    pub rx_errors: u64,
    pub rx_drops: u64,
    pub tx_bytes: u64,
    pub tx_errors: u64,
    pub tx_drops: u64,
}

/// Parsed raw socket entry from `/proc/net/{tcp,tcp6,udp,udp6}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSocketEntry {
    pub proto: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: u8,
    pub inode: u64,
}

/// Detect static host metadata and hardware/OS capabilities once on startup.
/// Purely read-only and forks zero child processes.
pub fn detect_host_info() -> HostInfo {
    let hostname = read_hostname();
    let os_pretty = fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|s| parse_os_release(&s))
        .unwrap_or_else(|| "Linux".to_string());
    let kernel = read_trimmed("/proc/sys/kernel/osrelease").unwrap_or_else(|| "unknown".to_string());
    let arch = std::env::consts::ARCH.to_string();

    let cpu_model = fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| parse_cpu_model(&s))
        .unwrap_or_else(|| arch.clone());

    let proc_stat = read_proc_stat();
    let cpu_cores = proc_stat
        .as_ref()
        .map(|s| s.per_core.len())
        .filter(|&n| n > 0)
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
        });
    let boot_time_unix = proc_stat.as_ref().map(|s| s.btime).unwrap_or(0);
    let boot_id = read_trimmed("/proc/sys/kernel/random/boot_id").unwrap_or_default();

    let mem = read_meminfo();
    let capabilities = Capabilities {
        has_thermal: read_temperature_c().is_some(),
        has_psi: fs::read_to_string("/proc/pressure/cpu").is_ok(),
        has_swap: mem.swap_total_bytes > 0,
        has_systemd: Path::new("/run/systemd/system").exists(),
        has_user_systemd: detect_user_systemd(),
        has_journalctl: binary_exists_in_path("journalctl"),
        has_apt: binary_exists_in_path("apt-get") || binary_exists_in_path("apt"),
        has_tailscale: binary_exists_in_path("tailscale")
            || Path::new("/run/tailscale/tailscaled.sock").exists(),
    };

    HostInfo {
        hostname,
        os_pretty,
        kernel,
        arch,
        cpu_model,
        cpu_cores,
        mem_total_bytes: mem.total_bytes,
        swap_total_bytes: mem.swap_total_bytes,
        boot_time_unix,
        boot_id,
        capabilities,
    }
}

fn read_trimmed(path: &str) -> Option<String> {
    let s = fs::read_to_string(path).ok()?;
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

fn read_hostname() -> String {
    if let Some(h) = read_trimmed("/proc/sys/kernel/hostname") {
        return h;
    }
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if rc == 0 {
        buf[buf.len() - 1] = 0;
        if let Ok(cstr) = unsafe { CStr::from_ptr(buf.as_ptr() as *const libc::c_char) }.to_str() {
            let t = cstr.trim();
            if !t.is_empty() {
                return t.to_string();
            }
        }
    }
    "unknown".to_string()
}

fn detect_user_systemd() -> bool {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        if !xdg.trim().is_empty() && Path::new(&xdg).join("systemd/private").exists() {
            return true;
        }
    }
    let uid = unsafe { libc::geteuid() };
    Path::new(&format!("/run/user/{uid}/systemd/private")).exists()
}

fn binary_exists_in_path(name: &str) -> bool {
    let path_var = std::env::var("PATH")
        .unwrap_or_else(|_| "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into());
    for dir in path_var.split(':') {
        if dir.is_empty() {
            continue;
        }
        let candidate = Path::new(dir).join(name);
        if candidate.is_file() {
            return true;
        }
    }
    false
}

/// Parse `/etc/os-release` into a human-friendly OS name.
pub fn parse_os_release(content: &str) -> Option<String> {
    let mut pretty = None;
    let mut name = None;
    let mut version = None;

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
            match k.trim() {
                "PRETTY_NAME" if !val.is_empty() => pretty = Some(val),
                "NAME" if !val.is_empty() => name = Some(val),
                "VERSION" if !val.is_empty() => version = Some(val),
                _ => {}
            }
        }
    }

    if pretty.is_some() {
        return pretty;
    }
    match (name, version) {
        (Some(n), Some(v)) => Some(format!("{n} {v}")),
        (Some(n), None) => Some(n),
        _ => None,
    }
}

/// Parse `/proc/cpuinfo` to determine CPU model name.
/// Handles x86_64 (`model name`), device-tree ARM (`Model` / `Hardware`),
/// and ARM64 servers where only `CPU implementer` + `CPU part` are present.
pub fn parse_cpu_model(content: &str) -> Option<String> {
    let mut model_name: Option<String> = None;
    let mut hardware: Option<String> = None;
    let mut model: Option<String> = None;
    let mut implementer: Option<String> = None;
    let mut part: Option<String> = None;
    let mut architecture: Option<String> = None;

    for line in content.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match key {
            "model name" if model_name.is_none() => model_name = Some(val.to_string()),
            "Model" if model.is_none() => model = Some(val.to_string()),
            "Hardware" if hardware.is_none() => hardware = Some(val.to_string()),
            "CPU implementer" if implementer.is_none() => implementer = Some(val.to_string()),
            "CPU part" if part.is_none() => part = Some(val.to_string()),
            "CPU architecture" if architecture.is_none() => architecture = Some(val.to_string()),
            _ => {}
        }
    }

    if let Some(m) = model_name {
        return Some(m);
    }
    if let Some(m) = model {
        return Some(m);
    }
    if let Some(h) = hardware {
        return Some(h);
    }
    if let (Some(impl_hex), Some(part_hex)) = (implementer.as_deref(), part.as_deref()) {
        if let Some(known) = lookup_arm_cpu(impl_hex, part_hex) {
            return Some(known.to_string());
        }
        let arch_str = architecture
            .as_deref()
            .map(|a| format!("ARMv{a}"))
            .unwrap_or_else(|| "ARM".to_string());
        return Some(format!("{arch_str} (impl {impl_hex}, part {part_hex})"));
    }
    None
}

fn lookup_arm_cpu(implementer: &str, part: &str) -> Option<&'static str> {
    let imp = implementer.to_ascii_lowercase();
    let prt = part.to_ascii_lowercase();
    match (imp.as_str(), prt.as_str()) {
        ("0x41", "0xd03") => Some("ARM Cortex-A53"),
        ("0x41", "0xd04") => Some("ARM Cortex-A35"),
        ("0x41", "0xd05") => Some("ARM Cortex-A55"),
        ("0x41", "0xd07") => Some("ARM Cortex-A57"),
        ("0x41", "0xd08") => Some("ARM Cortex-A72"),
        ("0x41", "0xd09") => Some("ARM Cortex-A73"),
        ("0x41", "0xd0a") => Some("ARM Cortex-A75"),
        ("0x41", "0xd0b") => Some("ARM Cortex-A76"),
        ("0x41", "0xd0c") => Some("ARM Neoverse-N1"),
        ("0x41", "0xd0d") => Some("ARM Cortex-A77"),
        ("0x41", "0xd40") => Some("ARM Neoverse-V1"),
        ("0x41", "0xd41") => Some("ARM Cortex-A78"),
        ("0x41", "0xd44") => Some("ARM Cortex-X1"),
        ("0x41", "0xd46") => Some("ARM Cortex-A510"),
        ("0x41", "0xd47") => Some("ARM Cortex-A710"),
        ("0x41", "0xd49") => Some("ARM Neoverse-N2"),
        ("0x41", "0xd4f") => Some("ARM Neoverse-V2"),
        ("0xc0", "0xac3") => Some("Ampere-1"),
        ("0xc0", "0xac4") => Some("Ampere-1A"),
        ("0x61", _) => Some("Apple Silicon"),
        _ => None,
    }
}

/// Parse `/proc/stat` text into a `ProcStatSnapshot`.
pub fn parse_proc_stat(content: &str) -> Option<ProcStatSnapshot> {
    let mut snap = ProcStatSnapshot::default();
    let mut saw_total = false;

    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(tag) = parts.next() else {
            continue;
        };

        if tag == "cpu" {
            if let Some(j) = parse_cpu_jiffies_fields(&mut parts) {
                snap.total = j;
                saw_total = true;
            }
        } else if let Some(rest) = tag.strip_prefix("cpu") {
            if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                if let Some(j) = parse_cpu_jiffies_fields(&mut parts) {
                    snap.per_core.push(j);
                }
            }
        } else if tag == "btime" {
            if let Some(v) = parts.next().and_then(|s| s.parse::<i64>().ok()) {
                snap.btime = v;
            }
        } else if tag == "procs_running" {
            if let Some(v) = parts.next().and_then(|s| s.parse::<u32>().ok()) {
                snap.procs_running = v;
            }
        } else if tag == "procs_blocked" {
            if let Some(v) = parts.next().and_then(|s| s.parse::<u32>().ok()) {
                snap.procs_blocked = v;
            }
        }
    }

    if saw_total {
        Some(snap)
    } else {
        None
    }
}

fn parse_cpu_jiffies_fields<'a>(iter: &mut impl Iterator<Item = &'a str>) -> Option<CpuJiffies> {
    let user = iter.next()?.parse::<u64>().ok()?;
    let nice = iter.next()?.parse::<u64>().ok()?;
    let system = iter.next()?.parse::<u64>().ok()?;
    let idle = iter.next()?.parse::<u64>().ok()?;
    let iowait = iter.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let irq = iter.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let softirq = iter.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let steal = iter.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let guest = iter.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let guest_nice = iter.next().and_then(|s| s.parse().ok()).unwrap_or(0);

    Some(CpuJiffies {
        user,
        nice,
        system,
        idle,
        iowait,
        irq,
        softirq,
        steal,
        guest,
        guest_nice,
    })
}

pub fn read_proc_stat() -> Option<ProcStatSnapshot> {
    let raw = fs::read_to_string("/proc/stat").ok()?;
    parse_proc_stat(&raw)
}

/// Compute aggregate and per-core CPU utilization percentages between two `/proc/stat` snapshots.
pub fn compute_cpu_stats(prev: &ProcStatSnapshot, curr: &ProcStatSnapshot) -> CpuStats {
    let (total_pct, user_pct, system_pct, iowait_pct, steal_pct, irq_pct) =
        compute_jiffies_breakdown(prev.total, curr.total);

    let per_core_pct = curr
        .per_core
        .iter()
        .enumerate()
        .map(|(idx, &c)| {
            if let Some(&p) = prev.per_core.get(idx) {
                compute_jiffies_breakdown(p, c).0
            } else {
                0.0
            }
        })
        .collect();

    CpuStats {
        total_pct,
        user_pct,
        system_pct,
        iowait_pct,
        steal_pct,
        irq_pct,
        per_core_pct,
    }
}

fn compute_jiffies_breakdown(prev: CpuJiffies, curr: CpuJiffies) -> (f64, f64, f64, f64, f64, f64) {
    let d_user = curr.user.saturating_sub(prev.user);
    let d_nice = curr.nice.saturating_sub(prev.nice);
    let d_system = curr.system.saturating_sub(prev.system);
    let d_idle = curr.idle.saturating_sub(prev.idle);
    let d_iowait = curr.iowait.saturating_sub(prev.iowait);
    let d_irq = curr.irq.saturating_sub(prev.irq);
    let d_softirq = curr.softirq.saturating_sub(prev.softirq);
    let d_steal = curr.steal.saturating_sub(prev.steal);

    let d_total = d_user
        .saturating_add(d_nice)
        .saturating_add(d_system)
        .saturating_add(d_idle)
        .saturating_add(d_iowait)
        .saturating_add(d_irq)
        .saturating_add(d_softirq)
        .saturating_add(d_steal);

    if d_total == 0 {
        return (0.0, 0.0, 0.0, 0.0, 0.0, 0.0);
    }

    let denom = d_total as f64;
    let d_idle_all = d_idle.saturating_add(d_iowait);
    let busy = d_total.saturating_sub(d_idle_all);

    let total_pct = (busy as f64 / denom * 100.0).clamp(0.0, 100.0);
    let user_pct = (d_user.saturating_add(d_nice) as f64 / denom * 100.0).clamp(0.0, 100.0);
    let system_pct = (d_system as f64 / denom * 100.0).clamp(0.0, 100.0);
    let iowait_pct = (d_iowait as f64 / denom * 100.0).clamp(0.0, 100.0);
    let steal_pct = (d_steal as f64 / denom * 100.0).clamp(0.0, 100.0);
    let irq_pct = (d_irq.saturating_add(d_softirq) as f64 / denom * 100.0).clamp(0.0, 100.0);

    (
        total_pct, user_pct, system_pct, iowait_pct, steal_pct, irq_pct,
    )
}

/// Parse `/proc/meminfo` text into `MemStats`.
/// Handles zero swap (`SwapTotal == 0`) cleanly with `swap_pct = 0.0`.
pub fn parse_meminfo(content: &str) -> MemStats {
    let mut mem_total_kb: u64 = 0;
    let mut mem_free_kb: u64 = 0;
    let mut mem_available_kb: Option<u64> = None;
    let mut buffers_kb: u64 = 0;
    let mut cached_kb: u64 = 0;
    let mut sreclaimable_kb: u64 = 0;
    let mut swap_total_kb: u64 = 0;
    let mut swap_free_kb: u64 = 0;

    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(val) = rest
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        match key.trim() {
            "MemTotal" => mem_total_kb = val,
            "MemFree" => mem_free_kb = val,
            "MemAvailable" => mem_available_kb = Some(val),
            "Buffers" => buffers_kb = val,
            "Cached" => cached_kb = val,
            "SReclaimable" => sreclaimable_kb = val,
            "SwapTotal" => swap_total_kb = val,
            "SwapFree" => swap_free_kb = val,
            _ => {}
        }
    }

    let total_bytes = mem_total_kb.saturating_mul(1024);
    let avail_kb = mem_available_kb.unwrap_or_else(|| {
        mem_free_kb
            .saturating_add(buffers_kb)
            .saturating_add(cached_kb)
            .saturating_add(sreclaimable_kb)
    });
    let available_bytes = avail_kb.saturating_mul(1024).min(total_bytes);
    let used_bytes = total_bytes.saturating_sub(available_bytes);
    let used_pct = if total_bytes > 0 {
        (used_bytes as f64 / total_bytes as f64 * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };

    let swap_total_bytes = swap_total_kb.saturating_mul(1024);
    let swap_free_bytes = swap_free_kb.saturating_mul(1024).min(swap_total_bytes);
    let swap_used_bytes = swap_total_bytes.saturating_sub(swap_free_bytes);
    let swap_pct = if swap_total_bytes > 0 {
        (swap_used_bytes as f64 / swap_total_bytes as f64 * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };

    MemStats {
        total_bytes,
        available_bytes,
        used_bytes,
        used_pct,
        cached_bytes: cached_kb.saturating_mul(1024),
        buffers_bytes: buffers_kb.saturating_mul(1024),
        reclaimable_bytes: sreclaimable_kb.saturating_mul(1024),
        swap_total_bytes,
        swap_used_bytes,
        swap_pct,
    }
}

pub fn read_meminfo() -> MemStats {
    fs::read_to_string("/proc/meminfo")
        .map(|s| parse_meminfo(&s))
        .unwrap_or_default()
}

/// Parse a single `/proc/pressure/{cpu,memory,io}` file into `(some(avg10, avg60), full(avg10))`.
fn parse_psi_file(content: &str) -> (Option<(f64, f64)>, Option<f64>) {
    let mut some = None;
    let mut full = None;

    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(kind) = parts.next() else {
            continue;
        };
        let mut avg10: Option<f64> = None;
        let mut avg60: Option<f64> = None;

        for tok in parts {
            if let Some(v) = tok.strip_prefix("avg10=") {
                avg10 = v.parse::<f64>().ok();
            } else if let Some(v) = tok.strip_prefix("avg60=") {
                avg60 = v.parse::<f64>().ok();
            }
        }

        match kind {
            "some" => {
                if let Some(a10) = avg10 {
                    some = Some((a10, avg60.unwrap_or(0.0)));
                }
            }
            "full" => {
                if let Some(a10) = avg10 {
                    full = Some(a10);
                }
            }
            _ => {}
        }
    }

    (some, full)
}

/// Parse PSI contents from `/proc/pressure/cpu`, `/proc/pressure/memory`, and `/proc/pressure/io`.
pub fn parse_psi(cpu: Option<&str>, mem: Option<&str>, io: Option<&str>) -> Option<PsiStats> {
    let cpu_parsed = cpu.map(parse_psi_file);
    let mem_parsed = mem.map(parse_psi_file);
    let io_parsed = io.map(parse_psi_file);

    let has_any = cpu_parsed.as_ref().is_some_and(|(s, _)| s.is_some())
        || mem_parsed
            .as_ref()
            .is_some_and(|(s, f)| s.is_some() || f.is_some())
        || io_parsed
            .as_ref()
            .is_some_and(|(s, f)| s.is_some() || f.is_some());

    if !has_any {
        return None;
    }

    let (cpu_some_avg10, cpu_some_avg60) = cpu_parsed.and_then(|(s, _)| s).unwrap_or((0.0, 0.0));
    let (mem_some_avg10, mem_full_avg10) = match mem_parsed {
        Some((s, f)) => (s.map(|v| v.0).unwrap_or(0.0), f.unwrap_or(0.0)),
        None => (0.0, 0.0),
    };
    let (io_some_avg10, io_full_avg10) = match io_parsed {
        Some((s, f)) => (s.map(|v| v.0).unwrap_or(0.0), f.unwrap_or(0.0)),
        None => (0.0, 0.0),
    };

    Some(PsiStats {
        cpu_some_avg10,
        cpu_some_avg60,
        mem_some_avg10,
        mem_full_avg10,
        io_some_avg10,
        io_full_avg10,
    })
}

pub fn read_psi() -> Option<PsiStats> {
    let cpu = fs::read_to_string("/proc/pressure/cpu").ok();
    let mem = fs::read_to_string("/proc/pressure/memory").ok();
    let io = fs::read_to_string("/proc/pressure/io").ok();
    parse_psi(cpu.as_deref(), mem.as_deref(), io.as_deref())
}

/// Parse `/proc/loadavg` returning `(LoadAvg, procs_running, procs_total)`.
pub fn parse_loadavg(content: &str) -> (LoadAvg, u32, u32) {
    let mut parts = content.split_whitespace();
    let one = parts
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0);
    let five = parts
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0);
    let fifteen = parts
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0);

    let (procs_running, procs_total) = parts
        .next()
        .and_then(|s| s.split_once('/'))
        .map(|(r, t)| (r.parse::<u32>().unwrap_or(0), t.parse::<u32>().unwrap_or(0)))
        .unwrap_or((0, 0));

    (
        LoadAvg { one, five, fifteen },
        procs_running,
        procs_total,
    )
}

pub fn read_loadavg() -> (LoadAvg, u32, u32) {
    fs::read_to_string("/proc/loadavg")
        .map(|s| parse_loadavg(&s))
        .unwrap_or_else(|_| (LoadAvg::default(), 0, 0))
}

/// Parse `/proc/uptime` returning uptime in seconds.
pub fn parse_uptime(content: &str) -> f64 {
    content
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(0.0)
}

pub fn read_uptime_secs() -> f64 {
    fs::read_to_string("/proc/uptime")
        .map(|s| parse_uptime(&s))
        .unwrap_or(0.0)
}

/// Parse `/proc/sys/fs/file-nr` returning `(open_fds, max_fds)`.
pub fn parse_file_nr(content: &str) -> (Option<u64>, Option<u64>) {
    let mut parts = content.split_whitespace();
    let allocated = parts.next().and_then(|s| s.parse::<u64>().ok());
    let unused = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let max = parts.next().and_then(|s| s.parse::<u64>().ok());
    let open = allocated.map(|a| a.saturating_sub(unused));
    (open, max)
}

pub fn read_open_fds() -> (Option<u64>, Option<u64>) {
    fs::read_to_string("/proc/sys/fs/file-nr")
        .map(|s| parse_file_nr(&s))
        .unwrap_or((None, None))
}

/// Parse `/proc/vmstat` for the cumulative `oom_kill` counter.
pub fn parse_oom_kills(content: &str) -> u64 {
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("oom_kill") {
            if let Some(v) = parts.next().and_then(|s| s.parse::<u64>().ok()) {
                return v;
            }
        }
    }
    0
}

pub fn read_oom_kills() -> u64 {
    fs::read_to_string("/proc/vmstat")
        .map(|s| parse_oom_kills(&s))
        .unwrap_or(0)
}

/// Read CPU/SoC temperature in Celsius from `/sys/class/hwmon` and `/sys/class/thermal`.
/// Returns `None` cleanly on virtual machines with no thermal sensors (e.g. only `cooling_device*`).
pub fn read_temperature_c() -> Option<f64> {
    let mut best: Option<(u8, f64)> = None;

    // 1. Scan /sys/class/hwmon/hwmon*
    if let Ok(entries) = fs::read_dir("/sys/class/hwmon") {
        for entry in entries.flatten() {
            let dir = entry.path();
            let driver_name = fs::read_to_string(dir.join("name"))
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();

            let Ok(files) = fs::read_dir(&dir) else {
                continue;
            };
            for file in files.flatten() {
                let fname = file.file_name();
                let Some(fname_str) = fname.to_str() else {
                    continue;
                };
                if !(fname_str.starts_with("temp") && fname_str.ends_with("_input")) {
                    continue;
                }
                let Some(temp_c) = read_millidegree_c(&file.path()) else {
                    continue;
                };
                let label_path = dir.join(fname_str.replace("_input", "_label"));
                let label = fs::read_to_string(label_path)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_default();
                let score = thermal_priority(&driver_name, &label);
                if best.map_or(true, |(bs, _)| score > bs) {
                    best = Some((score, temp_c));
                }
            }
        }
    }

    // 2. Scan /sys/class/thermal/thermal_zone* (explicitly skipping cooling_device*)
    if let Ok(entries) = fs::read_dir("/sys/class/thermal") {
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(fname_str) = fname.to_str() else {
                continue;
            };
            if !fname_str.starts_with("thermal_zone") {
                continue;
            }
            let dir = entry.path();
            let Some(temp_c) = read_millidegree_c(&dir.join("temp")) else {
                continue;
            };
            let ztype = fs::read_to_string(dir.join("type"))
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let score = thermal_priority(&ztype, "");
            if best.map_or(true, |(bs, _)| score > bs) {
                best = Some((score, temp_c));
            }
        }
    }

    best.map(|(_, t)| t)
}

fn read_millidegree_c(path: &Path) -> Option<f64> {
    let raw = fs::read_to_string(path).ok()?;
    let milli = raw.trim().parse::<i64>().ok()?;
    if milli == 0 {
        return None;
    }
    let c = milli as f64 / 1000.0;
    if (-40.0..=150.0).contains(&c) {
        Some(c)
    } else {
        None
    }
}

fn thermal_priority(source: &str, label: &str) -> u8 {
    let combined = format!("{source} {label}");
    if combined.contains("package id")
        || combined.contains("tctl")
        || combined.contains("tdie")
        || combined.contains("x86_pkg_temp")
    {
        return 100;
    }
    if combined.contains("coretemp")
        || combined.contains("k10temp")
        || combined.contains("zenpower")
        || combined.contains("cpu_thermal")
        || combined.contains("cpu-thermal")
        || combined.contains("soc_thermal")
        || combined.contains("soc-thermal")
        || combined.contains("bcm2835_thermal")
        || combined.contains("scpi_sensors")
    {
        return 90;
    }
    if combined.contains("cpu") || combined.contains("soc") || combined.contains("core") {
        return 80;
    }
    if combined.contains("acpitz") || combined.contains("acpi") || combined.contains("thermal") {
        return 50;
    }
    20
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MountEntry {
    device: String,
    mountpoint: String,
    fstype: String,
}

fn unescape_mount_field(s: &str) -> String {
    s.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn is_pseudo_fstype(fstype: &str) -> bool {
    matches!(
        fstype,
        "tmpfs"
            | "devtmpfs"
            | "devpts"
            | "sysfs"
            | "proc"
            | "cgroup"
            | "cgroup2"
            | "pstore"
            | "bpf"
            | "autofs"
            | "hugetlbfs"
            | "mqueue"
            | "debugfs"
            | "tracefs"
            | "fusectl"
            | "configfs"
            | "securityfs"
            | "efivarfs"
            | "squashfs"
            | "overlay"
            | "ramfs"
            | "nsfs"
            | "rpc_pipefs"
            | "binfmt_misc"
            | "selinuxfs"
            | "iso9660"
            | "fuse.lxcfs"
            | "fuse.portal"
            | "fuse.gvfsd-fuse"
            | "fuse.snapfuse"
    )
}

fn parse_real_mounts(content: &str) -> Vec<MountEntry> {
    let mut by_device: HashMap<String, MountEntry> = HashMap::new();

    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let (Some(dev_raw), Some(mp_raw), Some(fstype)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };

        if is_pseudo_fstype(fstype) {
            continue;
        }
        let device = unescape_mount_field(dev_raw);
        let mountpoint = unescape_mount_field(mp_raw);

        if device.starts_with("/dev/loop")
            || device == "none"
            || mountpoint.starts_with("/snap/")
            || mountpoint == "/snap"
            || mountpoint.starts_with("/proc/")
            || mountpoint.starts_with("/sys/")
            || mountpoint.starts_with("/dev/")
            || mountpoint.starts_with("/run/")
        {
            continue;
        }

        // Only keep real block devices or network filesystems (nfs/cifs/smb/zfs)
        let is_real = device.starts_with('/')
            || matches!(fstype, "zfs" | "nfs" | "nfs4" | "cifs" | "smb3" | "btrfs");
        if !is_real {
            continue;
        }

        let entry = MountEntry {
            device: device.clone(),
            mountpoint: mountpoint.clone(),
            fstype: fstype.to_string(),
        };

        // If the same device is bind-mounted multiple times, keep the primary (shortest, preferring "/") mountpoint.
        match by_device.get(&device) {
            Some(existing) => {
                if mountpoint == "/"
                    || (existing.mountpoint != "/"
                        && mountpoint.len() < existing.mountpoint.len())
                {
                    by_device.insert(device, entry);
                }
            }
            None => {
                by_device.insert(device, entry);
            }
        }
    }

    let mut list: Vec<MountEntry> = by_device.into_values().collect();
    list.sort_by(|a, b| {
        let a_root = a.mountpoint == "/";
        let b_root = b.mountpoint == "/";
        b_root
            .cmp(&a_root)
            .then_with(|| a.mountpoint.cmp(&b.mountpoint))
    });
    list
}

/// List mounted real filesystems with capacity and inode stats via `libc::statvfs`.
pub fn list_disk_mounts() -> Vec<DiskMount> {
    let Ok(raw) = fs::read_to_string("/proc/mounts") else {
        return Vec::new();
    };
    let entries = parse_real_mounts(&raw);
    let mut out = Vec::with_capacity(entries.len());

    for m in entries {
        let Ok(cpath) = CString::new(m.mountpoint.as_str()) else {
            continue;
        };
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut st) };
        if rc != 0 {
            continue;
        }
        let frsize = if st.f_frsize > 0 {
            st.f_frsize as u64
        } else {
            st.f_bsize as u64
        };
        let total_bytes = (st.f_blocks as u64).saturating_mul(frsize);
        if total_bytes == 0 {
            continue;
        }
        let free_bytes = (st.f_bfree as u64).saturating_mul(frsize);
        let avail_bytes = (st.f_bavail as u64).saturating_mul(frsize);
        let used_bytes = total_bytes.saturating_sub(free_bytes);
        let used_pct = (used_bytes as f64 / total_bytes as f64 * 100.0).clamp(0.0, 100.0);

        let inodes_used_pct = if st.f_files > 0 {
            let used_inodes = (st.f_files as u64).saturating_sub(st.f_ffree as u64);
            Some((used_inodes as f64 / st.f_files as f64 * 100.0).clamp(0.0, 100.0))
        } else {
            None
        };

        out.push(DiskMount {
            device: m.device,
            mountpoint: m.mountpoint,
            fstype: m.fstype,
            total_bytes,
            used_bytes,
            avail_bytes,
            used_pct,
            inodes_used_pct,
        });
    }

    out
}

/// If `name` is a partition name, returns the name of its parent whole-disk device.
fn partition_parent(name: &str) -> Option<&str> {
    // nvme0n1p1 -> nvme0n1, mmcblk0p1 -> mmcblk0, md0p1 -> md0
    if name.starts_with("nvme") || name.starts_with("mmcblk") || name.starts_with("md") {
        if let Some(idx) = name.rfind('p') {
            let suffix = &name[idx + 1..];
            let prefix = &name[..idx];
            if !suffix.is_empty()
                && suffix.bytes().all(|b| b.is_ascii_digit())
                && prefix
                    .bytes()
                    .last()
                    .is_some_and(|b| b.is_ascii_digit())
            {
                return Some(prefix);
            }
        }
        return None;
    }

    // sda1 -> sda, sda15 -> sda, vda1 -> vda, xvda1 -> xvda, hda1 -> hda
    for prefix in ["sd", "vd", "xvd", "hd"] {
        if let Some(rest) = name.strip_prefix(prefix) {
            let trimmed = rest.trim_end_matches(|c: char| c.is_ascii_digit());
            if trimmed.len() < rest.len()
                && !trimmed.is_empty()
                && trimmed.bytes().all(|b| b.is_ascii_alphabetic())
            {
                let base_len = prefix.len() + trimmed.len();
                return Some(&name[..base_len]);
            }
        }
    }

    None
}

fn is_ignored_block_device(name: &str) -> bool {
    name.starts_with("loop")
        || name.starts_with("ram")
        || name.starts_with("zram")
        || name.starts_with("sr")
        || name.starts_with("fd")
        || name.contains("boot")
        || name.contains("rpmb")
}

/// Parse `/proc/diskstats`, excluding virtual devices (`loop*`, `ram*`, `zram*`),
/// skipping partitions whenever their whole-disk parent exists, and skipping `dm-*`
/// duplicates when physical whole disks exist.
pub fn parse_diskstats(content: &str) -> Vec<DiskRawCounters> {
    let mut raw = Vec::new();

    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 14 {
            continue;
        }
        let name = parts[2];
        if is_ignored_block_device(name) {
            continue;
        }
        let Ok(read_ops) = parts[3].parse::<u64>() else {
            continue;
        };
        let Ok(sectors_read) = parts[5].parse::<u64>() else {
            continue;
        };
        let Ok(write_ops) = parts[7].parse::<u64>() else {
            continue;
        };
        let Ok(sectors_written) = parts[9].parse::<u64>() else {
            continue;
        };

        raw.push(DiskRawCounters {
            name: name.to_string(),
            read_ops,
            read_bytes: sectors_read.saturating_mul(SECTOR_BYTES),
            write_ops,
            write_bytes: sectors_written.saturating_mul(SECTOR_BYTES),
        });
    }

    let names: HashSet<String> = raw.iter().map(|d| d.name.clone()).collect();
    let has_non_dm = raw.iter().any(|d| !d.name.starts_with("dm-"));

    raw.into_iter()
        .filter(|d| {
            if d.name.starts_with("dm-") && has_non_dm {
                return false;
            }
            if let Some(parent) = partition_parent(&d.name) {
                if names.contains(parent) {
                    return false;
                }
            }
            true
        })
        .collect()
}

pub fn read_diskstats() -> Vec<DiskRawCounters> {
    fs::read_to_string("/proc/diskstats")
        .map(|s| parse_diskstats(&s))
        .unwrap_or_default()
}

/// Parse `/proc/net/dev` for all non-loopback network interfaces.
pub fn parse_net_dev(content: &str) -> Vec<NetRawCounters> {
    let mut out = Vec::new();

    for line in content.lines() {
        let Some((iface_raw, stats_raw)) = line.split_once(':') else {
            continue;
        };
        let name = iface_raw.trim();
        if name.is_empty() || name == "lo" {
            continue;
        }
        let cols: Vec<u64> = stats_raw
            .split_whitespace()
            .filter_map(|s| s.parse::<u64>().ok())
            .collect();
        if cols.len() < 16 {
            continue;
        }
        out.push(NetRawCounters {
            name: name.to_string(),
            rx_bytes: cols[0],
            rx_errors: cols[2],
            rx_drops: cols[3],
            tx_bytes: cols[8],
            tx_errors: cols[10],
            tx_drops: cols[11],
        });
    }

    out
}

pub fn read_net_dev() -> Vec<NetRawCounters> {
    fs::read_to_string("/proc/net/dev")
        .map(|s| parse_net_dev(&s))
        .unwrap_or_default()
}

/// Safe wrapper around `libc::getifaddrs` returning `interface_name -> IPv4 address`.
pub fn get_ipv4_addrs() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();

    let rc = unsafe { libc::getifaddrs(&mut ifap) };
    if rc != 0 || ifap.is_null() {
        return map;
    }

    let mut cur = ifap;
    while !cur.is_null() {
        unsafe {
            let ifa = &*cur;
            if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
                let family = (*ifa.ifa_addr).sa_family as i32;
                if family == libc::AF_INET {
                    if let Ok(name) = CStr::from_ptr(ifa.ifa_name).to_str() {
                        let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        map.entry(name.to_string()).or_insert_with(|| ip.to_string());
                    }
                }
            }
            cur = ifa.ifa_next;
        }
    }

    unsafe {
        libc::freeifaddrs(ifap);
    }
    map
}

/// Parse a `/proc/net/{tcp,tcp6,udp,udp6}` table into `Vec<RawSocketEntry>`.
pub fn parse_proc_net_sockets(content: &str, proto: &str, is_v6: bool) -> Vec<RawSocketEntry> {
    let mut out = Vec::new();

    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((local_addr, local_port)) = parse_hex_addr_port(cols[1], is_v6) else {
            continue;
        };
        let Some((remote_addr, remote_port)) = parse_hex_addr_port(cols[2], is_v6) else {
            continue;
        };
        let Ok(state) = u8::from_str_radix(cols[3], 16) else {
            continue;
        };
        let inode = cols[9].parse::<u64>().unwrap_or(0);

        out.push(RawSocketEntry {
            proto: proto.to_string(),
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            state,
            inode,
        });
    }

    out
}

fn parse_hex_addr_port(field: &str, is_v6: bool) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = field.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    if !is_v6 {
        if ip_hex.len() != 8 {
            return None;
        }
        let raw = u32::from_str_radix(ip_hex, 16).ok()?;
        let ip = Ipv4Addr::from(raw.to_ne_bytes());
        Some((ip.to_string(), port))
    } else {
        if ip_hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let word = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
            let ne = word.to_ne_bytes();
            bytes[i * 4..i * 4 + 4].copy_from_slice(&ne);
        }
        let ip = Ipv6Addr::from(bytes);
        if let Some(v4) = ip.to_ipv4_mapped() {
            Some((v4.to_string(), port))
        } else {
            Some((ip.to_string(), port))
        }
    }
}

/// Best-effort scan of `/proc/<pid>/fd` to map socket inodes to `(pid, comm)`.
/// Never fails on EACCES or vanished processes.
fn map_socket_inodes_to_pids() -> HashMap<u64, (u32, String)> {
    let mut map = HashMap::new();
    let Ok(proc_dir) = fs::read_dir("/proc") else {
        return map;
    };

    for entry in proc_dir.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };

        let fd_dir = entry.path().join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };

        let mut comm: Option<String> = None;
        for fd_entry in fds.flatten() {
            let Ok(target) = fs::read_link(fd_entry.path()) else {
                continue;
            };
            let Some(target_str) = target.to_str() else {
                continue;
            };
            if let Some(rest) = target_str.strip_prefix("socket:[") {
                if let Some(inode_str) = rest.strip_suffix(']') {
                    if let Ok(inode) = inode_str.parse::<u64>() {
                        let proc_name = comm.get_or_insert_with(|| {
                            fs::read_to_string(entry.path().join("comm"))
                                .map(|s| s.trim().to_string())
                                .unwrap_or_default()
                        });
                        map.entry(inode).or_insert_with(|| (pid, proc_name.clone()));
                    }
                }
            }
        }
    }

    map
}

/// List listening TCP/UDP sockets across IPv4 and IPv6 with best-effort PID/process attribution.
pub fn list_listening_sockets() -> Vec<ListeningSocket> {
    const TCP_LISTEN: u8 = 0x0A;
    const UDP_BOUND: u8 = 0x07;

    let tables = [
        ("/proc/net/tcp", "tcp", false, true),
        ("/proc/net/tcp6", "tcp6", true, true),
        ("/proc/net/udp", "udp", false, false),
        ("/proc/net/udp6", "udp6", true, false),
    ];

    let mut raw_entries = Vec::new();
    for (path, proto, is_v6, is_tcp) in tables {
        if let Ok(content) = fs::read_to_string(path) {
            for entry in parse_proc_net_sockets(&content, proto, is_v6) {
                let is_listening = if is_tcp {
                    entry.state == TCP_LISTEN
                } else {
                    entry.state == UDP_BOUND && entry.local_port > 0 && entry.remote_port == 0
                };
                if is_listening {
                    raw_entries.push(entry);
                }
            }
        }
    }

    let inode_map = map_socket_inodes_to_pids();
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(raw_entries.len());

    for e in raw_entries {
        let (pid, process) = match inode_map.get(&e.inode) {
            Some((p, name)) => (
                Some(*p),
                if name.is_empty() {
                    None
                } else {
                    Some(name.clone())
                },
            ),
            None => (None, None),
        };
        let key = (e.proto.clone(), e.local_addr.clone(), e.local_port, pid);
        if seen.insert(key) {
            out.push(ListeningSocket {
                proto: e.proto,
                local_addr: e.local_addr,
                port: e.local_port,
                pid,
                process,
            });
        }
    }

    out.sort_by(|a, b| {
        a.port
            .cmp(&b.port)
            .then_with(|| a.proto.cmp(&b.proto))
            .then_with(|| a.local_addr.cmp(&b.local_addr))
    });
    out
}

/// Summarize established TCP/TCP6 connections grouped by remote IP address.
pub fn list_established_conns() -> Vec<RemoteConnSummary> {
    const TCP_ESTABLISHED: u8 = 0x01;
    let mut counts: HashMap<String, usize> = HashMap::new();

    for (path, proto, is_v6) in [
        ("/proc/net/tcp", "tcp", false),
        ("/proc/net/tcp6", "tcp6", true),
    ] {
        if let Ok(content) = fs::read_to_string(path) {
            for entry in parse_proc_net_sockets(&content, proto, is_v6) {
                if entry.state == TCP_ESTABLISHED && entry.remote_port > 0 {
                    *counts.entry(entry.remote_addr).or_insert(0) += 1;
                }
            }
        }
    }

    let mut out: Vec<RemoteConnSummary> = counts
        .into_iter()
        .map(|(remote_ip, count)| RemoteConnSummary { remote_ip, count })
        .collect();
    out.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.remote_ip.cmp(&b.remote_ip)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_proc_stat_and_cpu_delta() {
        let s1 = "\
cpu  1000 100 500 8000 200 50 50 100 0 0
cpu0 500 50 250 4000 100 25 25 50 0 0
cpu1 500 50 250 4000 100 25 25 50 0 0
intr 123456
btime 1700000000
procs_running 3
procs_blocked 1
";
        let s2 = "\
cpu  1250 150 600 8400 250 75 75 150 0 0
cpu0 700 50 300 4100 100 50 50 50 0 0
cpu1 550 100 300 4300 150 25 25 100 0 0
btime 1700000000
procs_running 4
procs_blocked 2
";
        let snap1 = parse_proc_stat(s1).expect("snap1");
        let snap2 = parse_proc_stat(s2).expect("snap2");
        assert_eq!(snap1.per_core.len(), 2);
        assert_eq!(snap1.btime, 1700000000);
        assert_eq!(snap2.procs_running, 4);
        assert_eq!(snap2.procs_blocked, 2);

        // Deltas for total: user=250, nice=50, sys=100, idle=400, iowait=50, irq=25, softirq=25, steal=50
        // d_total = 950; busy = 950 - 450 = 500
        let cpu = compute_cpu_stats(&snap1, &snap2);
        assert!((cpu.total_pct - (500.0 / 950.0 * 100.0)).abs() < 0.01);
        assert!((cpu.user_pct - (300.0 / 950.0 * 100.0)).abs() < 0.01);
        assert!((cpu.system_pct - (100.0 / 950.0 * 100.0)).abs() < 0.01);
        assert!((cpu.iowait_pct - (50.0 / 950.0 * 100.0)).abs() < 0.01);
        assert!((cpu.steal_pct - (50.0 / 950.0 * 100.0)).abs() < 0.01);
        assert!((cpu.irq_pct - (50.0 / 950.0 * 100.0)).abs() < 0.01);
        assert_eq!(cpu.per_core_pct.len(), 2);
        // cpu0: d_user=200, d_sys=50, d_idle=100, d_irq=25, d_softirq=25 -> total=400, busy=300 -> 75%
        assert!((cpu.per_core_pct[0] - 75.0).abs() < 0.01);
    }

    #[test]
    fn test_parse_meminfo_zero_swap_and_with_swap() {
        let zero_swap = "\
MemTotal:       24548000 kB
MemFree:        10000000 kB
MemAvailable:   18411000 kB
Buffers:          500000 kB
Cached:          7000000 kB
SReclaimable:     900000 kB
SwapTotal:             0 kB
SwapFree:              0 kB
";
        let m = parse_meminfo(zero_swap);
        assert_eq!(m.total_bytes, 24548000 * 1024);
        assert_eq!(m.available_bytes, 18411000 * 1024);
        assert_eq!(m.used_bytes, (24548000 - 18411000) * 1024);
        assert!((m.used_pct - 25.0).abs() < 0.01);
        assert_eq!(m.swap_total_bytes, 0);
        assert_eq!(m.swap_used_bytes, 0);
        assert_eq!(m.swap_pct, 0.0);

        let with_swap = "\
MemTotal:        1000000 kB
MemAvailable:     500000 kB
SwapTotal:        400000 kB
SwapFree:         100000 kB
";
        let m2 = parse_meminfo(with_swap);
        assert!((m2.used_pct - 50.0).abs() < 0.01);
        assert!((m2.swap_pct - 75.0).abs() < 0.01);
    }

    #[test]
    fn test_parse_psi() {
        let cpu = "some avg10=1.25 avg60=2.50 avg300=0.56 total=1096731698\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
        let mem = "some avg10=0.40 avg60=0.20 avg300=0.10 total=1698\nfull avg10=0.12 avg60=0.05 avg300=0.01 total=512\n";
        let io = "some avg10=3.10 avg60=2.00 avg300=1.36 total=176323307\nfull avg10=1.50 avg60=0.74 avg300=1.35 total=167346427\n";

        let psi = parse_psi(Some(cpu), Some(mem), Some(io)).expect("psi");
        assert!((psi.cpu_some_avg10 - 1.25).abs() < 1e-6);
        assert!((psi.cpu_some_avg60 - 2.50).abs() < 1e-6);
        assert!((psi.mem_some_avg10 - 0.40).abs() < 1e-6);
        assert!((psi.mem_full_avg10 - 0.12).abs() < 1e-6);
        assert!((psi.io_some_avg10 - 3.10).abs() < 1e-6);
        assert!((psi.io_full_avg10 - 1.50).abs() < 1e-6);

        assert!(parse_psi(None, None, None).is_none());
    }

    #[test]
    fn test_parse_diskstats_partition_filtering() {
        let content = "\
   7       0 loop0 57 0 1010 60 0 0 0 0 0 55 60 0 0 0 0 0 0
   1       0 ram0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
   8       0 sda 100 0 2000 10 200 0 4000 20 0 10 30 0 0 0 0 0 0
   8       1 sda1 90 0 1800 9 190 0 3800 19 0 9 28 0 0 0 0 0 0
   8      15 sda15 10 0 200 1 10 0 200 1 0 1 2 0 0 0 0 0 0
 259       0 nvme0n1 50 0 1000 5 60 0 1200 6 0 5 11 0 0 0 0 0 0
 259       1 nvme0n1p1 50 0 1000 5 60 0 1200 6 0 5 11 0 0 0 0 0 0
 179       0 mmcblk0 10 0 100 1 20 0 200 2 0 1 3 0 0 0 0 0 0
 179       1 mmcblk0p1 10 0 100 1 20 0 200 2 0 1 3 0 0 0 0 0 0
 253       0 dm-0 90 0 1800 9 190 0 3800 19 0 9 28 0 0 0 0 0 0
";
        let devs = parse_diskstats(content);
        let names: Vec<&str> = devs.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, vec!["sda", "nvme0n1", "mmcblk0"]);
        assert_eq!(devs[0].read_bytes, 2000 * 512);
        assert_eq!(devs[0].write_bytes, 4000 * 512);
    }

    #[test]
    fn test_parse_net_dev() {
        let content = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 7010516274 1334568    0    0    0     0          0         0 7010516274 1334568    0    0    0     0       0          0
enp0s6: 1000000   2000    3    4    0     0          0         0 2000000   3000    5    6    0     0       0          0
tailscale0: 50000   100    0    1    0     0          0         0  60000   200    2    0    0     0       0          0
";
        let devs = parse_net_dev(content);
        assert_eq!(devs.len(), 2);
        assert_eq!(devs[0].name, "enp0s6");
        assert_eq!(devs[0].rx_bytes, 1_000_000);
        assert_eq!(devs[0].rx_errors, 3);
        assert_eq!(devs[0].rx_drops, 4);
        assert_eq!(devs[0].tx_bytes, 2_000_000);
        assert_eq!(devs[0].tx_errors, 5);
        assert_eq!(devs[0].tx_drops, 6);
        assert_eq!(devs[1].name, "tailscale0");
    }

    #[test]
    fn test_parse_proc_net_tcp_and_tcp6() {
        let tcp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000
   1: 7600000A:01BB 08080808:C350 01 00000000:00000000 00:00000000 00000000  1000        0 67890 1 0000000000000000
";
        let entries = parse_proc_net_sockets(tcp, "tcp", false);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].local_addr, "127.0.0.1");
        assert_eq!(entries[0].local_port, 22);
        assert_eq!(entries[0].state, 0x0A);
        assert_eq!(entries[0].inode, 12345);

        assert_eq!(entries[1].local_addr, "10.0.0.118");
        assert_eq!(entries[1].local_port, 443);
        assert_eq!(entries[1].remote_addr, "8.8.8.8");
        assert_eq!(entries[1].remote_port, 50000);
        assert_eq!(entries[1].state, 0x01);

        let tcp6 = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11922 1 0000000000000000
   1: 5C117AFD0000E0A100000000373E390F:B97F 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 103236 2 0000000000000000
";
        let e6 = parse_proc_net_sockets(tcp6, "tcp6", true);
        assert_eq!(e6.len(), 2);
        assert_eq!(e6[0].local_addr, "::");
        assert_eq!(e6[0].local_port, 22);
        assert_eq!(e6[1].local_addr, "fd7a:115c:a1e0::f39:3e37");
    }

    #[test]
    fn test_parse_cpu_model_arm64_and_x86() {
        let arm = "\
processor\t: 0
BogoMIPS\t: 50.00
CPU implementer\t: 0x41
CPU architecture: 8
CPU variant\t: 0x3
CPU part\t: 0xd0c
CPU revision\t: 1
";
        assert_eq!(parse_cpu_model(arm).as_deref(), Some("ARM Neoverse-N1"));

        let x86 = "processor\t: 0\nmodel name\t: AMD EPYC 7763 64-Core Processor\n";
        assert_eq!(
            parse_cpu_model(x86).as_deref(),
            Some("AMD EPYC 7763 64-Core Processor")
        );
    }

    #[test]
    fn test_parse_loadavg_uptime_filenr_oom() {
        let (load, running, total) = parse_loadavg("0.42 0.35 0.28 2/345 9999\n");
        assert!((load.one - 0.42).abs() < 1e-6);
        assert!((load.five - 0.35).abs() < 1e-6);
        assert!((load.fifteen - 0.28).abs() < 1e-6);
        assert_eq!(running, 2);
        assert_eq!(total, 345);

        assert!((parse_uptime("12345.67 98765.43\n") - 12345.67).abs() < 1e-6);
        assert_eq!(parse_file_nr("1280\t0\t9223372036854775807\n"), (Some(1280), Some(9223372036854775807)));
        assert_eq!(parse_oom_kills("nr_free_pages 100\noom_kill 3\n"), 3);
    }
}
