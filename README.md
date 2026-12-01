# sysmon v2 (Rust)

Ultra-lightweight, **strictly read-only** Linux system monitor, smart alerting engine, native dark-mode PNG chart renderer, and concurrent Telegram bot — compiled into a single static-friendly Rust binary.

Rebuilt from the ground up on branch `rust-v2` to eliminate the overhead, blocking latency, state races, and Raspberry-Pi-only assumptions of the v1 Python scripts.

## Why v2 in Rust?

- **Single unified async daemon (~6–12 MB RSS, < 0.05% CPU)** — replaces 2 Python processes + 1,440 daily cron/timer forks with one Tokio binary.
- **Direct `/proc` & `/sys` telemetry every 5s** — warm in-memory ring buffer means `/status`, `/top`, `/disks`, and `/net` respond in milliseconds with true real-time rates (no `sleep()`, no stale averages, no `0.0 MB/s` disk I/O bug).
- **Linux-native operational depth**:
  - **PSI (Pressure Stall Information)** from `/proc/pressure/{cpu,memory,io}`
  - **OOM-kill & unexpected reboot detection** (`/proc/vmstat`, `boot_id`, read-only `journalctl -k`)
  - **System + `--user` systemd unit monitoring** (e.g., `ssh`, `tailscaled`, `t3code`, `kokoro-tts`)
  - **Async TCP/HTTP endpoint & tunnel health probes**
  - **Optional read-only SSH login alerts**
  - **Disk-full ETA forecasting** via linear regression
  - **Auto-capability detection** (automatically hides temperature/power on cloud VMs without hardware sensors, and enables them on Raspberry Pi / bare-metal hosts)
- **Native dark-mode PNG charts** — rendered in-process (~15 ms) via `tiny-skia` + `fontdue` (with pure-Rust bitmap fallback), including a 4-panel `/overview` graphic and single-metric charts with `NOW / AVG / P95 / MAX / MIN` headers and threshold lines.
- **Zero-flap, zero-loss alerts**:
  - Sustained duration (`sustain_secs`) + hysteresis (`hysteresis_margin`) + per-metric cooldown + `/mute`
  - Rapid RAM climb detection (especially useful on 0-swap servers)
  - Context-rich HTML Incident Cards attaching top offending process groups + inline quick-inspect/mute buttons
  - Persistent SQLite WAL outbox with exponential backoff retry (survives Telegram/network blips)
- **Tiered SQLite WAL storage** — 1-minute rollups (avg + max) → 5-minute → 1-hour rollups, plus one-shot import from legacy v1 `logs/sysmon.db`.

## Strict Read-Only Security Guarantee

By design, `sysmon` **cannot mutate anything on your server**:
- No `/restart`, no service start/stop/restart, no process kill, no package installs/upgrades, and no shell execution of user input.
- Telegram commands are strictly read-only inspection plus monitor-internal alert preferences (`/alerts`, `/mute`, `/threshold`, `/watch`) stored only inside `sysmon`'s own config/SQLite database.
- Unauthorized Telegram user IDs are silently dropped (with rate-limited server-side logging).
- Systemd units ship hardened (`NoNewPrivileges=yes`, `LockPersonality=yes`, `UMask=0077`, plus full `ProtectSystem=strict` / `ProtectHome=read-only` / `CapabilityBoundingSet=` on `--system` installs) with `Type=notify` + `WatchdogSec=60s` and `Restart=always`.

## Quick Start

```bash
git clone -b rust-v2 https://github.com/Jonatan-Gani/sys_monitoring.git
cd sys_monitoring
./install.sh
```

`install.sh` installs Rust (if needed), builds the optimized ARM64/x86_64 release binary, links `~/.local/bin/sysmon`, and runs `sysmon init` (which validates your Telegram bot token, auto-discovers active systemd services on this host, writes `config.toml` and chmod-600 `.env`, tests Telegram delivery, and installs the systemd service).

## CLI Commands

```text
sysmon init                          Interactive first-time setup wizard
sysmon daemon                        Run unified collector + watchers + alert engine + Telegram bot
sysmon status                        Print live snapshot locally in the terminal
sysmon doctor                        Run health checks (config, .env, Telegram, DB, linger, systemd, host caps)
sysmon install [--system]            Install hardened systemd unit (default: --user)
sysmon uninstall [--system]          Remove systemd unit
sysmon chart <metric> [hours] -o f   Render a dark-mode PNG chart locally
sysmon overview [hours] -o file.png  Render the 4-panel overview PNG locally
sysmon export <YYYY-MM-DD>           Export a day's metrics as CSV to stdout
sysmon backup <dest.db>              Create a consistent online SQLite backup
sysmon db stats                      Show SQLite row counts, size, and time span
sysmon version                       Show version and build info
```

## Telegram Bot Commands (Read-Only + Alert Tuning)

| Category | Commands |
|---|---|
| **Overview & Live** | `/start`, `/menu`, `/status`, `/detail`, `/overview [1h\|6h\|24h\|7d]`, `/dashboard [off]`, `/health` |
| **PNG Charts** | `/chart <metric> [15m\|1h\|6h\|24h\|7d\|30d]` (`cpu`, `ram`, `disk`, `load`, `psi_cpu`, `psi_mem`, `psi_io`, `disk_read`, `disk_write`, `net_rx`, `net_tx`, `temp`, `swap`, `procs`, `open_fds`) |
| **Live Inspection** | `/top [cpu\|mem\|group]`, `/disks`, `/diskio`, `/net`, `/listening`, `/conns`, `/uptime` |
| **Services & System** | `/services`, `/service <unit>`, `/failed`, `/probes`, `/journal <unit> [N]`, `/updates` |
| **History & Exports** | `/summary [hours]`, `/latest`, `/export YYYY-MM-DD`, `/getlog`, `/db`, `/alerts_log [N]` |
| **Alert Preferences** | `/alerts on\|off\|status`, `/mute <metric\|all> <mins>`, `/unmute <metric\|all>`, `/threshold <name> <value>`, `/watch <metric> <op> <value>`, `/watch list`, `/watch clear <id\|all>` |

## Configuration

See [`config.example.toml`](config.example.toml) for all options. `config.toml` is hot-reloaded automatically every few seconds — no daemon restart required when tweaking thresholds or watched services.
