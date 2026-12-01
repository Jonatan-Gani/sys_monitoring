use serde::{Deserialize, Serialize};
use std::fmt;

/// Static host metadata & hardware capabilities detected once on startup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostInfo {
    pub hostname: String,
    pub os_pretty: String,
    pub kernel: String,
    pub arch: String,
    pub cpu_model: String,
    pub cpu_cores: usize,
    pub mem_total_bytes: u64,
    pub swap_total_bytes: u64,
    pub boot_time_unix: i64,
    pub boot_id: String,
    pub capabilities: Capabilities,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Capabilities {
    pub has_thermal: bool,
    pub has_psi: bool,
    pub has_swap: bool,
    pub has_systemd: bool,
    pub has_user_systemd: bool,
    pub has_journalctl: bool,
    pub has_apt: bool,
    pub has_tailscale: bool,
}

/// Complete high-resolution system telemetry snapshot (captured every 2-5s).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sample {
    pub ts: i64,
    pub uptime_secs: f64,
    pub cpu: CpuStats,
    pub mem: MemStats,
    pub psi: Option<PsiStats>,
    pub load: LoadAvg,
    pub disk_root_pct: f64,
    pub disk_root_used_bytes: u64,
    pub disk_root_total_bytes: u64,
    pub disk_io: DiskIoRate,
    pub net: NetRate,
    pub temperature_c: Option<f64>,
    pub power_w: Option<f64>,
    pub procs_total: u32,
    pub procs_running: u32,
    pub procs_blocked: u32,
    pub open_fds: Option<u64>,
    pub max_fds: Option<u64>,
    pub oom_kills_total: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CpuStats {
    pub total_pct: f64,
    pub user_pct: f64,
    pub system_pct: f64,
    pub iowait_pct: f64,
    pub steal_pct: f64,
    pub irq_pct: f64,
    pub per_core_pct: Vec<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MemStats {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
    pub used_pct: f64,
    pub cached_bytes: u64,
    pub buffers_bytes: u64,
    pub reclaimable_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub swap_pct: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PsiStats {
    pub cpu_some_avg10: f64,
    pub cpu_some_avg60: f64,
    pub mem_some_avg10: f64,
    pub mem_full_avg10: f64,
    pub io_some_avg10: f64,
    pub io_full_avg10: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LoadAvg {
    pub one: f64,
    pub five: f64,
    pub fifteen: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiskIoRate {
    pub read_bytes_per_sec: f64,
    pub write_bytes_per_sec: f64,
    pub read_iops: f64,
    pub write_iops: f64,
    pub total_read_bytes: u64,
    pub total_write_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetRate {
    pub rx_bytes_per_sec: f64,
    pub tx_bytes_per_sec: f64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_drops: u64,
    pub tx_drops: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskMount {
    pub device: String,
    pub mountpoint: String,
    pub fstype: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub avail_bytes: u64,
    pub used_pct: f64,
    pub inodes_used_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskDeviceIo {
    pub name: String,
    pub read_bytes_total: u64,
    pub write_bytes_total: u64,
    pub read_bytes_per_sec: f64,
    pub write_bytes_per_sec: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetInterfaceInfo {
    pub name: String,
    pub ipv4: Option<String>,
    pub rx_bytes_total: u64,
    pub tx_bytes_total: u64,
    pub rx_bytes_per_sec: f64,
    pub tx_bytes_per_sec: f64,
    pub errors: u64,
    pub drops: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub cmdline: String,
    pub user: String,
    pub state: char,
    pub cpu_pct: f64,
    pub mem_rss_bytes: u64,
    pub mem_pct: f64,
    pub read_bytes_per_sec: f64,
    pub write_bytes_per_sec: f64,
    pub threads: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessGroup {
    pub name: String,
    pub count: usize,
    pub cpu_pct: f64,
    pub mem_rss_bytes: u64,
    pub mem_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListeningSocket {
    pub proto: String,
    pub local_addr: String,
    pub port: u16,
    pub pid: Option<u32>,
    pub process: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteConnSummary {
    pub remote_ip: String,
    pub count: usize,
}

/// Persisted rollup row (1m raw, 5m, or 1h).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RollupRow {
    pub ts: i64,
    pub cpu_avg: f64,
    pub cpu_max: f64,
    pub cpu_iowait_avg: f64,
    pub cpu_steal_avg: f64,
    pub ram_avg: f64,
    pub ram_max: f64,
    pub mem_avail_mb: f64,
    pub swap_used_mb: f64,
    pub disk_pct: f64,
    pub disk_read_mbs: f64,
    pub disk_write_mbs: f64,
    pub net_rx_mbs: f64,
    pub net_tx_mbs: f64,
    pub net_rx_delta_mb: f64,
    pub net_tx_delta_mb: f64,
    pub load_1m: f64,
    pub load_5m: f64,
    pub load_15m: f64,
    pub psi_cpu_some: Option<f64>,
    pub psi_mem_some: Option<f64>,
    pub psi_io_some: Option<f64>,
    pub temperature_c: Option<f64>,
    pub power_w: Option<f64>,
    pub procs_total: u32,
    pub procs_running: u32,
    pub open_fds: Option<u64>,
}

/// Time-series point used by charts & summaries.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct SeriesPoint {
    pub ts: i64,
    pub value: f64,
    pub max_value: Option<f64>,
}

/// Supported chartable & watchable metric identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MetricKey {
    Cpu,
    Ram,
    Disk,
    Load,
    PsiCpu,
    PsiMem,
    PsiIo,
    DiskRead,
    DiskWrite,
    NetRx,
    NetTx,
    Temp,
    Swap,
    Procs,
    OpenFds,
}

impl MetricKey {
    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "cpu" | "cpu_load" => Some(Self::Cpu),
            "ram" | "mem" | "memory" | "ram_usage" => Some(Self::Ram),
            "disk" | "disk_usage" => Some(Self::Disk),
            "load" | "load1" | "load_avg" | "load_per_core" => Some(Self::Load),
            "psi_cpu" | "psicpu" | "psi_cpu_some" => Some(Self::PsiCpu),
            "psi_mem" | "psimem" | "psi_mem_some" => Some(Self::PsiMem),
            "psi_io" | "psiio" | "psi_io_some" => Some(Self::PsiIo),
            "read" | "disk_read" => Some(Self::DiskRead),
            "write" | "disk_write" => Some(Self::DiskWrite),
            "rx" | "recv" | "net_rx" | "down" => Some(Self::NetRx),
            "tx" | "sent" | "net_tx" | "up" => Some(Self::NetTx),
            "temp" | "temperature" => Some(Self::Temp),
            "swap" => Some(Self::Swap),
            "procs" | "processes" => Some(Self::Procs),
            "fds" | "open_fds" => Some(Self::OpenFds),
            _ => None,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Ram => "ram",
            Self::Disk => "disk",
            Self::Load => "load",
            Self::PsiCpu => "psi_cpu",
            Self::PsiMem => "psi_mem",
            Self::PsiIo => "psi_io",
            Self::DiskRead => "disk_read",
            Self::DiskWrite => "disk_write",
            Self::NetRx => "net_rx",
            Self::NetTx => "net_tx",
            Self::Temp => "temp",
            Self::Swap => "swap",
            Self::Procs => "procs",
            Self::OpenFds => "open_fds",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Cpu => "CPU Usage",
            Self::Ram => "RAM Usage",
            Self::Disk => "Root Disk Usage",
            Self::Load => "Load Average (1m)",
            Self::PsiCpu => "CPU Pressure (PSI)",
            Self::PsiMem => "Memory Pressure (PSI)",
            Self::PsiIo => "I/O Pressure (PSI)",
            Self::DiskRead => "Disk Read",
            Self::DiskWrite => "Disk Write",
            Self::NetRx => "Network Download",
            Self::NetTx => "Network Upload",
            Self::Temp => "CPU Temperature",
            Self::Swap => "Swap Used",
            Self::Procs => "Total Processes",
            Self::OpenFds => "Open File Descriptors",
        }
    }

    pub fn unit(&self) -> &'static str {
        match self {
            Self::Cpu | Self::Ram | Self::Disk | Self::PsiCpu | Self::PsiMem | Self::PsiIo => "%",
            Self::Load => "",
            Self::DiskRead | Self::DiskWrite | Self::NetRx | Self::NetTx => "MB/s",
            Self::Temp => "°C",
            Self::Swap => "MB",
            Self::Procs | Self::OpenFds => "",
        }
    }

    pub fn is_percentage(&self) -> bool {
        matches!(
            self,
            Self::Cpu | Self::Ram | Self::Disk | Self::PsiCpu | Self::PsiMem | Self::PsiIo
        )
    }

    pub fn extract_from_sample(&self, s: &Sample) -> Option<f64> {
        match self {
            Self::Cpu => Some(s.cpu.total_pct),
            Self::Ram => Some(s.mem.used_pct),
            Self::Disk => Some(s.disk_root_pct),
            Self::Load => Some(s.load.one),
            Self::PsiCpu => s.psi.as_ref().map(|p| p.cpu_some_avg10),
            Self::PsiMem => s.psi.as_ref().map(|p| p.mem_some_avg10),
            Self::PsiIo => s.psi.as_ref().map(|p| p.io_some_avg10),
            Self::DiskRead => Some(s.disk_io.read_bytes_per_sec / (1024.0 * 1024.0)),
            Self::DiskWrite => Some(s.disk_io.write_bytes_per_sec / (1024.0 * 1024.0)),
            Self::NetRx => Some(s.net.rx_bytes_per_sec / (1024.0 * 1024.0)),
            Self::NetTx => Some(s.net.tx_bytes_per_sec / (1024.0 * 1024.0)),
            Self::Temp => s.temperature_c,
            Self::Swap => Some(s.mem.swap_used_bytes as f64 / (1024.0 * 1024.0)),
            Self::Procs => Some(s.procs_total as f64),
            Self::OpenFds => s.open_fds.map(|v| v as f64),
        }
    }

    pub fn all_codes() -> &'static [&'static str] {
        &[
            "cpu", "ram", "disk", "load", "psi_cpu", "psi_mem", "psi_io", "disk_read",
            "disk_write", "net_rx", "net_tx", "temp", "swap", "procs", "open_fds",
        ]
    }
}

impl fmt::Display for MetricKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WatchOp {
    Gt,
    Gte,
    Lt,
    Lte,
}

impl WatchOp {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            ">" => Some(Self::Gt),
            ">=" => Some(Self::Gte),
            "<" => Some(Self::Lt),
            "<=" => Some(Self::Lte),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Gt => ">",
            Self::Gte => ">=",
            Self::Lt => "<",
            Self::Lte => "<=",
        }
    }

    pub fn matches(&self, value: f64, target: f64) -> bool {
        match self {
            Self::Gt => value > target,
            Self::Gte => value >= target,
            Self::Lt => value < target,
            Self::Lte => value <= target,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchRule {
    pub id: i64,
    pub chat_id: i64,
    pub metric: String,
    pub op: WatchOp,
    pub target: f64,
    pub created_ts: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertEvent {
    pub id: i64,
    pub ts: i64,
    pub metric: String,
    pub event: String, // "breach" | "continued" | "recovery" | "oom" | "reboot" | "service" | "probe" | "ssh" | "watch" | "predictive"
    pub value: Option<f64>,
    pub threshold: Option<f64>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertStateRecord {
    pub key: String,
    pub active: bool,
    pub breach_since_ts: Option<i64>,
    pub recovery_since_ts: Option<i64>,
    pub last_sent_ts: Option<i64>,
    pub muted_until_ts: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxItem {
    pub id: i64,
    pub chat_id: i64,
    pub text_html: String,
    pub reply_markup_json: Option<String>,
    pub created_ts: i64,
    pub attempts: i32,
    pub next_attempt_ts: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceScope {
    System,
    User,
}

impl ServiceScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::System => "system",
            Self::User => "user",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub name: String,
    pub scope: ServiceScope,
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub memory_bytes: Option<u64>,
    pub main_pid: Option<u32>,
    pub restarts: Option<u32>,
}

impl ServiceStatus {
    pub fn is_healthy(&self) -> bool {
        self.active_state == "active"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub name: String,
    pub kind: String,
    pub target: String,
    pub ok: bool,
    pub latency_ms: u64,
    pub detail: String,
    pub checked_ts: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WindowSummary {
    pub sample_count: u64,
    pub cpu_min: f64,
    pub cpu_avg: f64,
    pub cpu_max: f64,
    pub ram_min: f64,
    pub ram_avg: f64,
    pub ram_max: f64,
    pub disk_min: f64,
    pub disk_avg: f64,
    pub disk_max: f64,
    pub load_avg: f64,
    pub load_max: f64,
    pub psi_cpu_max: Option<f64>,
    pub psi_mem_max: Option<f64>,
    pub psi_io_max: Option<f64>,
    pub temp_avg: Option<f64>,
    pub temp_max: Option<f64>,
    pub net_rx_total_mb: f64,
    pub net_tx_total_mb: f64,
    pub disk_read_avg_mbs: f64,
    pub disk_write_avg_mbs: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DbStats {
    pub raw_rows: u64,
    pub rollup_5m_rows: u64,
    pub rollup_1h_rows: u64,
    pub alert_events: u64,
    pub outbox_pending: u64,
    pub active_watches: u64,
    pub first_ts: Option<i64>,
    pub last_ts: Option<i64>,
    pub size_bytes: u64,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskForecast {
    pub current_pct: f64,
    pub slope_pct_per_day: f64,
    pub days_until_full: Option<f64>,
}
