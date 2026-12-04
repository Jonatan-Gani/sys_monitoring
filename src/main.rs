use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use sysmon::cli;
use sysmon::config::resolve_config_path;

#[derive(Debug, Parser)]
#[command(
    name = "sysmon",
    version = env!("CARGO_PKG_VERSION"),
    about = "Ultra-lightweight read-only Linux system monitor, alerting engine, PNG chart renderer, and Telegram bot."
)]
struct Cli {
    /// Path to config.toml (overrides $SYSMON_CONFIG, ./config.toml, ~/.config/sysmon/config.toml)
    #[arg(short, long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the unified async monitor, watchers, alert engine, and Telegram bot
    Daemon,

    /// Print a live telemetry snapshot in the terminal
    Status,

    /// Print calibrated sustained-stress breakdown, 7-day rolling baseline, and abnormal episodes
    Stress {
        /// Lookback window in hours for episode & percentile analysis
        #[arg(long, default_value_t = 24)]
        hours: u64,
    },

    /// Run comprehensive health checks (exits non-zero if any critical check fails)
    Doctor,

    /// Interactive first-time setup wizard (.env, config.toml, SQLite DB, test message)
    Init,

    /// Generate, install, enable, and start a hardened systemd unit for sysmon
    Install {
        /// Install as a hardened system-wide unit in /etc/systemd/system (uses sudo)
        #[arg(long)]
        system: bool,
    },

    /// Disable, stop, and remove the sysmon systemd unit
    Uninstall {
        /// Uninstall the system-wide unit from /etc/systemd/system (uses sudo)
        #[arg(long)]
        system: bool,
    },

    /// Render a single-metric dark-mode PNG chart to disk
    Chart {
        /// Metric name (e.g. cpu, ram, disk, load, psi_cpu, net_rx, net_tx, disk_read, disk_write, temp, swap)
        metric: String,

        /// Lookback window in hours
        #[arg(long, default_value_t = 24.0)]
        hours: f64,

        /// Destination PNG path
        #[arg(short, long, value_name = "PATH")]
        output: PathBuf,
    },

    /// Render the 4-panel dark-mode system overview PNG to disk
    Overview {
        /// Lookback window in hours
        #[arg(long, default_value_t = 24.0)]
        hours: f64,

        /// Destination PNG path
        #[arg(short, long, value_name = "PATH")]
        output: PathBuf,
    },

    /// Export a day's telemetry metrics as CSV to stdout
    Export {
        /// Local date in YYYY-MM-DD format
        #[arg(value_name = "YYYY-MM-DD")]
        date: String,
    },

    /// Create a consistent online SQLite backup
    Backup {
        /// Destination SQLite backup path
        #[arg(value_name = "DEST")]
        dest: PathBuf,
    },

    /// Inspect or maintain the SQLite telemetry database
    Db {
        #[command(subcommand)]
        action: DbCommands,
    },

    /// Inspect or update config.toml settings
    Config {
        #[command(subcommand)]
        action: ConfigCommands,
    },

    /// Print sysmon version, target architecture, and Linux kernel release
    Version,
}

#[derive(Debug, Subcommand)]
enum DbCommands {
    /// Show SQLite row counts, size, timestamp bounds, and retention settings
    Stats,
    /// Trigger 5m/1h rollups and retention pruning immediately
    Prune,
}

#[derive(Debug, Subcommand)]
enum ConfigCommands {
    /// Print the effective configuration as TOML
    Show,
    /// Print a single configuration key (e.g. thresholds.cpu_load)
    Get { key: String },
    /// Update a single configuration key in config.toml
    Set { key: String, value: String },
}

#[tokio::main]
async fn main() -> ExitCode {
    let parsed = Cli::parse();
    let config_path = resolve_config_path(parsed.config.as_deref());

    let result: anyhow::Result<bool> = match parsed.command {
        Commands::Daemon => cli::run_daemon(&config_path).await.map(|()| true),
        Commands::Status => cli::cmd_status(&config_path).await.map(|()| true),
        Commands::Stress { hours } => cli::cmd_stress(&config_path, hours).await.map(|()| true),
        Commands::Doctor => cli::cmd_doctor(&config_path).await,
        Commands::Init => cli::cmd_init(&config_path).await.map(|()| true),
        Commands::Install { system } => cli::cmd_install(&config_path, system).await.map(|()| true),
        Commands::Uninstall { system } => cli::cmd_uninstall(system).await.map(|()| true),
        Commands::Chart {
            metric,
            hours,
            output,
        } => cli::cmd_chart(&config_path, &metric, hours, &output)
            .await
            .map(|()| true),
        Commands::Overview { hours, output } => cli::cmd_overview(&config_path, hours, &output)
            .await
            .map(|()| true),
        Commands::Export { date } => cli::cmd_export(&config_path, &date).map(|()| true),
        Commands::Backup { dest } => cli::cmd_backup(&config_path, &dest).map(|()| true),
        Commands::Db { action } => match action {
            DbCommands::Stats => cli::cmd_db_stats(&config_path).map(|()| true),
            DbCommands::Prune => cli::cmd_db_prune(&config_path).map(|()| true),
        },
        Commands::Config { action } => match action {
            ConfigCommands::Show => cli::cmd_config_show(&config_path).map(|()| true),
            ConfigCommands::Get { key } => cli::cmd_config_get(&config_path, &key).map(|()| true),
            ConfigCommands::Set { key, value } => {
                cli::cmd_config_set(&config_path, &key, &value).map(|()| true)
            }
        },
        Commands::Version => {
            cli::cmd_version();
            Ok(true)
        }
    };

    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("Error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_parses_all_subcommands() {
        let c = Cli::try_parse_from(["sysmon", "--config", "/tmp/c.toml", "daemon"]).unwrap();
        assert_eq!(c.config, Some(PathBuf::from("/tmp/c.toml")));
        assert!(matches!(c.command, Commands::Daemon));

        let c = Cli::try_parse_from(["sysmon", "status"]).unwrap();
        assert!(matches!(c.command, Commands::Status));

        let c = Cli::try_parse_from(["sysmon", "doctor"]).unwrap();
        assert!(matches!(c.command, Commands::Doctor));

        let c = Cli::try_parse_from(["sysmon", "init"]).unwrap();
        assert!(matches!(c.command, Commands::Init));

        let c = Cli::try_parse_from(["sysmon", "install", "--system"]).unwrap();
        assert!(matches!(c.command, Commands::Install { system: true }));

        let c = Cli::try_parse_from(["sysmon", "uninstall"]).unwrap();
        assert!(matches!(c.command, Commands::Uninstall { system: false }));

        let c = Cli::try_parse_from([
            "sysmon",
            "chart",
            "cpu",
            "--hours",
            "6",
            "--output",
            "/tmp/cpu.png",
        ])
        .unwrap();
        match c.command {
            Commands::Chart {
                metric,
                hours,
                output,
            } => {
                assert_eq!(metric, "cpu");
                assert!((hours - 6.0).abs() < 1e-6);
                assert_eq!(output, PathBuf::from("/tmp/cpu.png"));
            }
            _ => panic!("expected chart"),
        }

        let c = Cli::try_parse_from([
            "sysmon",
            "overview",
            "--hours",
            "12",
            "-o",
            "/tmp/ov.png",
        ])
        .unwrap();
        assert!(matches!(c.command, Commands::Overview { .. }));

        let c = Cli::try_parse_from(["sysmon", "export", "2026-12-01"]).unwrap();
        assert!(matches!(c.command, Commands::Export { .. }));

        let c = Cli::try_parse_from(["sysmon", "backup", "/tmp/b.db"]).unwrap();
        assert!(matches!(c.command, Commands::Backup { .. }));

        let c = Cli::try_parse_from(["sysmon", "db", "stats"]).unwrap();
        assert!(matches!(
            c.command,
            Commands::Db {
                action: DbCommands::Stats
            }
        ));

        let c = Cli::try_parse_from(["sysmon", "db", "prune"]).unwrap();
        assert!(matches!(
            c.command,
            Commands::Db {
                action: DbCommands::Prune
            }
        ));

        let c = Cli::try_parse_from(["sysmon", "config", "show"]).unwrap();
        assert!(matches!(
            c.command,
            Commands::Config {
                action: ConfigCommands::Show
            }
        ));

        let c = Cli::try_parse_from(["sysmon", "config", "get", "thresholds.cpu_load"]).unwrap();
        assert!(matches!(
            c.command,
            Commands::Config {
                action: ConfigCommands::Get { .. }
            }
        ));

        let c = Cli::try_parse_from(["sysmon", "config", "set", "thresholds.cpu_load", "85"])
            .unwrap();
        assert!(matches!(
            c.command,
            Commands::Config {
                action: ConfigCommands::Set { .. }
            }
        ));

        let c = Cli::try_parse_from(["sysmon", "version"]).unwrap();
        assert!(matches!(c.command, Commands::Version));
    }
}
