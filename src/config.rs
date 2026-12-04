use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub general: GeneralConfig,
    pub storage: StorageConfig,
    pub alerts: AlertsConfig,
    pub thresholds: ThresholdsConfig,
    pub watchers: WatchersConfig,
    pub telegram: TelegramConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            general: GeneralConfig::default(),
            storage: StorageConfig::default(),
            alerts: AlertsConfig::default(),
            thresholds: ThresholdsConfig::default(),
            watchers: WatchersConfig::default(),
            telegram: TelegramConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneralConfig {
    pub host_label: Option<String>,
    pub data_dir: String,
    pub sample_interval_secs: u64,
    pub ring_buffer_minutes: usize,
    pub power_model: PowerModelConfig,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            host_label: None,
            data_dir: "data".to_string(),
            sample_interval_secs: 5,
            ring_buffer_minutes: 15,
            power_model: PowerModelConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PowerModelConfig {
    pub enabled: bool,
    pub idle_watts: f64,
    pub load_watts: f64,
}

impl Default for PowerModelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            idle_watts: 4.5,
            load_watts: 7.5,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    pub raw_retention_days: u32,
    pub rollup_5m_retention_days: u32,
    pub rollup_1h_retention_days: u32,
    pub auto_migrate_v1: bool,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            raw_retention_days: 14,
            rollup_5m_retention_days: 90,
            rollup_1h_retention_days: 730,
            auto_migrate_v1: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertsConfig {
    pub enabled: bool,
    pub cooldown_minutes: u64,
    pub send_recovery: bool,
    pub sustain_secs: u64,
    pub hysteresis_margin: f64,
    pub ram_rapid_climb_pct: f64,
    pub ram_rapid_climb_window_mins: u64,
    pub ram_rapid_climb_min_pct: f64,
    pub disk_full_warn_days: f64,
    pub baseline_days: u32,
    pub stress_window_mins: u64,
    pub stress_sustain_secs: u64,
    pub stress_min_floor: f64,
    pub stress_fallback_threshold: f64,
    pub baseline_min_hours: u64,
    pub legacy_static_alerts: bool,
}

impl Default for AlertsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            cooldown_minutes: 30,
            send_recovery: true,
            sustain_secs: 60,
            hysteresis_margin: 7.0,
            ram_rapid_climb_pct: 18.0,
            ram_rapid_climb_window_mins: 10,
            ram_rapid_climb_min_pct: 65.0,
            disk_full_warn_days: 7.0,
            baseline_days: 7,
            stress_window_mins: 5,
            stress_sustain_secs: 120,
            stress_min_floor: 35.0,
            stress_fallback_threshold: 55.0,
            baseline_min_hours: 6,
            legacy_static_alerts: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ThresholdsConfig {
    pub cpu_load: f64,
    pub ram_usage: f64,
    pub disk_usage: f64,
    pub psi_cpu_some: f64,
    pub psi_mem_some: f64,
    pub psi_io_some: f64,
    pub temperature: f64,
    pub load_per_core: f64,
}

impl Default for ThresholdsConfig {
    fn default() -> Self {
        Self {
            cpu_load: 90.0,
            ram_usage: 85.0,
            disk_usage: 90.0,
            psi_cpu_some: 40.0,
            psi_mem_some: 20.0,
            psi_io_some: 35.0,
            temperature: 75.0,
            load_per_core: 2.0,
        }
    }
}

impl ThresholdsConfig {
    pub fn get_by_name(&self, name: &str) -> Option<f64> {
        match name.trim().to_ascii_lowercase().as_str() {
            "cpu" | "cpu_load" => Some(self.cpu_load),
            "ram" | "ram_usage" => Some(self.ram_usage),
            "disk" | "disk_usage" => Some(self.disk_usage),
            "psi_cpu" | "psi_cpu_some" => Some(self.psi_cpu_some),
            "psi_mem" | "psi_mem_some" => Some(self.psi_mem_some),
            "psi_io" | "psi_io_some" => Some(self.psi_io_some),
            "temp" | "temperature" => Some(self.temperature),
            "load" | "load_per_core" => Some(self.load_per_core),
            _ => None,
        }
    }

    pub fn set_by_name(&mut self, name: &str, value: f64) -> Option<(String, f64)> {
        if !value.is_finite() || value < 0.0 {
            return None;
        }
        let (canonical, slot) = match name.trim().to_ascii_lowercase().as_str() {
            "cpu" | "cpu_load" => ("cpu_load", &mut self.cpu_load),
            "ram" | "ram_usage" => ("ram_usage", &mut self.ram_usage),
            "disk" | "disk_usage" => ("disk_usage", &mut self.disk_usage),
            "psi_cpu" | "psi_cpu_some" => ("psi_cpu_some", &mut self.psi_cpu_some),
            "psi_mem" | "psi_mem_some" => ("psi_mem_some", &mut self.psi_mem_some),
            "psi_io" | "psi_io_some" => ("psi_io_some", &mut self.psi_io_some),
            "temp" | "temperature" => ("temperature", &mut self.temperature),
            "load" | "load_per_core" => ("load_per_core", &mut self.load_per_core),
            _ => return None,
        };
        let old = *slot;
        *slot = value;
        Some((canonical.to_string(), old))
    }

    pub fn list_names() -> &'static [&'static str] {
        &[
            "cpu_load",
            "ram_usage",
            "disk_usage",
            "psi_cpu_some",
            "psi_mem_some",
            "psi_io_some",
            "temperature",
            "load_per_core",
        ]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WatchersConfig {
    pub oom_and_reboot: bool,
    pub ssh_login_alerts: bool,
    pub poll_interval_secs: u64,
    pub system_services: Vec<String>,
    pub user_services: Vec<String>,
    pub required_processes: Vec<String>,
    pub probes: Vec<ProbeConfig>,
}

impl Default for WatchersConfig {
    fn default() -> Self {
        Self {
            oom_and_reboot: true,
            ssh_login_alerts: true,
            poll_interval_secs: 30,
            system_services: vec!["ssh.service".into(), "tailscaled.service".into()],
            user_services: vec!["t3code.service".into(), "kokoro-tts.service".into()],
            required_processes: vec![],
            probes: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeConfig {
    pub name: String,
    pub kind: String, // "tcp" | "http"
    pub target: String,
    #[serde(default = "default_probe_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_expected_status")]
    pub expected_status: u16,
}

fn default_probe_timeout_ms() -> u64 {
    2500
}

fn default_expected_status() -> u16 {
    200
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TelegramConfig {
    pub poll_timeout_secs: u64,
    pub top_processes: usize,
    pub dashboard_refresh_secs: u64,
    pub dashboard_duration_secs: u64,
    pub daily_digest_time: String,
}

impl Default for TelegramConfig {
    fn default() -> Self {
        Self {
            poll_timeout_secs: 30,
            top_processes: 8,
            dashboard_refresh_secs: 15,
            dashboard_duration_secs: 600,
            daily_digest_time: "08:30".to_string(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Secrets {
    pub bot_token: String,
    pub chat_id: i64,
    pub authorized_users: HashSet<i64>,
}

impl Secrets {
    pub fn load_from_env_and_file(env_path: &Path) -> Result<Self> {
        let mut map = std::collections::HashMap::<String, String>::new();

        if env_path.exists() {
            let content = fs::read_to_string(env_path)
                .with_context(|| format!("failed reading {}", env_path.display()))?;
            for raw in content.lines() {
                let line = raw.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some((k, v)) = line.split_once('=') {
                    let key = k.trim().to_string();
                    let val = v
                        .trim()
                        .trim_matches('"')
                        .trim_matches('\'')
                        .to_string();
                    map.insert(key, val);
                }
            }
        }

        // Process environment overrides .env file if set
        for key in ["BOT_TOKEN", "CHAT_ID", "AUTHORIZED_USERS"] {
            if let Ok(v) = std::env::var(key) {
                if !v.trim().is_empty() {
                    map.insert(key.to_string(), v);
                }
            }
        }

        let bot_token = map.get("BOT_TOKEN").cloned().unwrap_or_default();
        let chat_id = map
            .get("CHAT_ID")
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(0);

        let mut authorized_users = HashSet::new();
        if let Some(raw_auth) = map.get("AUTHORIZED_USERS") {
            for part in raw_auth.split(',') {
                if let Ok(id) = part.trim().parse::<i64>() {
                    authorized_users.insert(id);
                }
            }
        }
        if authorized_users.is_empty() && chat_id != 0 {
            authorized_users.insert(chat_id);
        }

        Ok(Self {
            bot_token,
            chat_id,
            authorized_users,
        })
    }

    pub fn is_configured(&self) -> bool {
        !self.bot_token.is_empty() && self.chat_id != 0
    }
}

/// Thread-safe, hot-reloadable configuration store.
#[derive(Clone)]
pub struct SharedConfig {
    path: PathBuf,
    inner: Arc<RwLock<(Config, Option<SystemTime>)>>,
}

impl SharedConfig {
    pub fn load(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let (cfg, mtime) = load_config_from_disk(&path)?;
        Ok(Self {
            path,
            inner: Arc::new(RwLock::new((cfg, mtime))),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn base_dir(&self) -> PathBuf {
        self.path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    }

    pub fn data_dir(&self) -> PathBuf {
        let cfg = self.get();
        let p = PathBuf::from(&cfg.general.data_dir);
        if p.is_absolute() {
            p
        } else {
            self.base_dir().join(p)
        }
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir().join("sysmon.db")
    }

    pub fn env_path(&self) -> PathBuf {
        self.base_dir().join(".env")
    }

    pub fn get(&self) -> Config {
        self.inner.read().expect("config lock poisoned").0.clone()
    }

    /// Reloads from disk if the file's mtime changed. Returns true if reloaded.
    pub fn reload_if_changed(&self) -> bool {
        let disk_mtime = fs::metadata(&self.path).and_then(|m| m.modified()).ok();
        let current_mtime = self.inner.read().expect("config lock poisoned").1;
        if disk_mtime.is_none() || disk_mtime == current_mtime {
            return false;
        }
        match load_config_from_disk(&self.path) {
            Ok((new_cfg, new_mtime)) => {
                let mut guard = self.inner.write().expect("config lock poisoned");
                *guard = (new_cfg, new_mtime);
                true
            }
            Err(e) => {
                tracing::warn!("failed hot-reloading {}: {e}", self.path.display());
                false
            }
        }
    }

    /// Atomically updates and persists config.toml (only for monitor's own config).
    pub fn update<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&mut Config) -> R,
    {
        let mut guard = self.inner.write().expect("config lock poisoned");
        let res = f(&mut guard.0);
        save_config_atomic(&self.path, &guard.0)?;
        guard.1 = fs::metadata(&self.path).and_then(|m| m.modified()).ok();
        Ok(res)
    }
}

pub fn load_config_from_disk(path: &Path) -> Result<(Config, Option<SystemTime>)> {
    if !path.exists() {
        return Ok((Config::default(), None));
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed reading config {}", path.display()))?;
    let cfg: Config = toml::from_str(&raw)
        .with_context(|| format!("failed parsing TOML config {}", path.display()))?;
    let mtime = fs::metadata(path).and_then(|m| m.modified()).ok();
    Ok((cfg, mtime))
}

pub fn save_config_atomic(path: &Path, cfg: &Config) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let body = toml::to_string_pretty(cfg).context("failed serializing config to TOML")?;
    let tmp = path.with_extension("toml.tmp");
    fs::write(&tmp, body)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Resolve config path: explicit CLI flag > $SYSMON_CONFIG > ./config.toml > ~/.config/sysmon/config.toml
pub fn resolve_config_path(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(env_p) = std::env::var("SYSMON_CONFIG") {
        if !env_p.trim().is_empty() {
            return PathBuf::from(env_p);
        }
    }
    let local = PathBuf::from("config.toml");
    if local.exists() {
        return local;
    }
    if let Ok(home) = std::env::var("HOME") {
        let xdg = PathBuf::from(home).join(".config/sysmon/config.toml");
        if xdg.exists() {
            return xdg;
        }
    }
    local
}
