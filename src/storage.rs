use anyhow::{anyhow, Context, Result};
use chrono::{Local, LocalResult, NaiveDate, NaiveDateTime, TimeZone, Utc};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Row};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::analytics::{self, RollingBaseline, WindowAnalytics};
use crate::config::{Config, StorageConfig};
use crate::models::{
    AlertEvent, AlertStateRecord, DbStats, DiskForecast, HostInfo, MetricKey, OutboxItem,
    RollupRow, SeriesPoint, WatchOp, WatchRule, WindowSummary,
};

const SCHEMA_VERSION: &str = "2";
const KV_MIGRATED_V1: &str = "migrated_v1_db";
const KV_ROLLUP_5M_CURSOR: &str = "rollup_5m_cursor";
const KV_ROLLUP_1H_CURSOR: &str = "rollup_1h_cursor";

const ROLLUP_COLUMNS_DDL: &str = "
    ts              INTEGER PRIMARY KEY,
    cpu_avg         REAL NOT NULL,
    cpu_max         REAL NOT NULL,
    cpu_iowait_avg  REAL NOT NULL,
    cpu_steal_avg   REAL NOT NULL,
    ram_avg         REAL NOT NULL,
    ram_max         REAL NOT NULL,
    mem_avail_mb    REAL NOT NULL,
    swap_used_mb    REAL NOT NULL,
    disk_pct        REAL NOT NULL,
    disk_read_mbs   REAL NOT NULL,
    disk_write_mbs  REAL NOT NULL,
    net_rx_mbs      REAL NOT NULL,
    net_tx_mbs      REAL NOT NULL,
    net_rx_delta_mb REAL NOT NULL,
    net_tx_delta_mb REAL NOT NULL,
    load_1m         REAL NOT NULL,
    load_5m         REAL NOT NULL,
    load_15m        REAL NOT NULL,
    psi_cpu_some    REAL,
    psi_mem_some    REAL,
    psi_io_some     REAL,
    temperature_c   REAL,
    power_w         REAL,
    procs_total     INTEGER NOT NULL,
    procs_running   INTEGER NOT NULL,
    open_fds        INTEGER
";

const ROLLUP_COLUMN_LIST: &str = "
    ts, cpu_avg, cpu_max, cpu_iowait_avg, cpu_steal_avg,
    ram_avg, ram_max, mem_avail_mb, swap_used_mb, disk_pct,
    disk_read_mbs, disk_write_mbs, net_rx_mbs, net_tx_mbs,
    net_rx_delta_mb, net_tx_delta_mb, load_1m, load_5m, load_15m,
    psi_cpu_some, psi_mem_some, psi_io_some, temperature_c, power_w,
    procs_total, procs_running, open_fds
";

/// Thread-safe, cheaply cloneable SQLite WAL storage layer.
#[derive(Clone)]
pub struct Storage {
    inner: Arc<StorageInner>,
}

struct StorageInner {
    db_path: PathBuf,
    is_memory: bool,
    write_conn: Mutex<Connection>,
}

impl Storage {
    /// Opens (or creates) the SQLite database in WAL mode and initializes schema.
    pub fn open(db_path: &Path) -> Result<Self> {
        let is_memory = db_path == Path::new(":memory:")
            || db_path.to_string_lossy().contains("mode=memory");

        if !is_memory {
            if let Some(parent) = db_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).with_context(|| {
                        format!("failed creating db directory {}", parent.display())
                    })?;
                }
            }
        }

        let conn = Connection::open(db_path)
            .with_context(|| format!("failed opening sqlite db {}", db_path.display()))?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA temp_store = MEMORY;
             PRAGMA foreign_keys = ON;",
        )
        .context("failed applying SQLite pragmas")?;

        init_schema(&conn)?;

        Ok(Self {
            inner: Arc::new(StorageInner {
                db_path: db_path.to_path_buf(),
                is_memory,
                write_conn: Mutex::new(conn),
            }),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.inner.db_path
    }

    fn lock_write(&self) -> Result<MutexGuard<'_, Connection>> {
        self.inner
            .write_conn
            .lock()
            .map_err(|_| anyhow!("storage write mutex poisoned"))
    }

    /// Executes a read-only closure using a short-lived read connection in WAL mode
    /// (so concurrent readers never block the writer or pin WAL checkpoints).
    fn with_reader<F, T>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&Connection) -> Result<T>,
    {
        if self.inner.is_memory {
            let conn = self.lock_write()?;
            return f(&conn);
        }

        let conn = Connection::open_with_flags(
            &self.inner.db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| {
            format!(
                "failed opening read-only sqlite connection to {}",
                self.inner.db_path.display()
            )
        })?;

        conn.execute_batch(
            "PRAGMA busy_timeout = 5000;
             PRAGMA temp_store = MEMORY;
             PRAGMA query_only = ON;",
        )
        .context("failed applying read-only SQLite pragmas")?;

        f(&conn)
    }

    /// Inserts or replaces a 1-minute rollup row.
    pub fn insert_1m_rollup(&self, row: &RollupRow) -> Result<()> {
        let conn = self.lock_write()?;
        insert_rollup_into(&conn, "metrics_1m", row)
    }

    /// Runs incremental 1m -> 5m -> 1h rollups and prunes expired rows across all tables.
    /// Returns the total number of pruned rows.
    pub fn run_rollups_and_prune(&self, cfg: &StorageConfig) -> Result<u64> {
        let mut conn = self.lock_write()?;
        let tx = conn.transaction().context("failed starting rollup/prune tx")?;

        // 1. 1m -> 5m rollup
        let cursor_5m = get_kv_tx(&tx, KV_ROLLUP_5M_CURSOR)?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(i64::MIN);

        rollup_table(&tx, "metrics_1m", "metrics_5m", 300, cursor_5m)?;

        let max_5m_bucket: Option<i64> = tx
            .query_row(
                "SELECT MAX((ts / 300) * 300) FROM metrics_1m WHERE ts >= ?1",
                params![cursor_5m],
                |r| r.get(0),
            )
            .context("failed computing 5m rollup cursor")?;

        if let Some(bucket_ts) = max_5m_bucket {
            set_kv_tx(&tx, KV_ROLLUP_5M_CURSOR, &bucket_ts.to_string())?;
        }

        // 2. 5m -> 1h rollup
        let cursor_1h = get_kv_tx(&tx, KV_ROLLUP_1H_CURSOR)?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(i64::MIN);

        rollup_table(&tx, "metrics_5m", "metrics_1h", 3600, cursor_1h)?;

        let max_1h_bucket: Option<i64> = tx
            .query_row(
                "SELECT MAX((ts / 3600) * 3600) FROM metrics_5m WHERE ts >= ?1",
                params![cursor_1h],
                |r| r.get(0),
            )
            .context("failed computing 1h rollup cursor")?;

        if let Some(bucket_ts) = max_1h_bucket {
            set_kv_tx(&tx, KV_ROLLUP_1H_CURSOR, &bucket_ts.to_string())?;
        }

        // 3. Retention pruning
        let now_ts = Utc::now().timestamp();
        let mut pruned: u64 = 0;

        if cfg.raw_retention_days > 0 {
            let cutoff = now_ts.saturating_sub(i64::from(cfg.raw_retention_days) * 86_400);
            pruned += tx
                .execute("DELETE FROM metrics_1m WHERE ts < ?1", params![cutoff])
                .context("failed pruning metrics_1m")? as u64;
        }

        if cfg.rollup_5m_retention_days > 0 {
            let cutoff = now_ts.saturating_sub(i64::from(cfg.rollup_5m_retention_days) * 86_400);
            pruned += tx
                .execute("DELETE FROM metrics_5m WHERE ts < ?1", params![cutoff])
                .context("failed pruning metrics_5m")? as u64;
        }

        if cfg.rollup_1h_retention_days > 0 {
            let cutoff = now_ts.saturating_sub(i64::from(cfg.rollup_1h_retention_days) * 86_400);
            pruned += tx
                .execute("DELETE FROM metrics_1h WHERE ts < ?1", params![cutoff])
                .context("failed pruning metrics_1h")? as u64;
        }

        let alert_cutoff = now_ts.saturating_sub(365 * 86_400);
        pruned += tx
            .execute(
                "DELETE FROM alert_events WHERE ts < ?1",
                params![alert_cutoff],
            )
            .context("failed pruning alert_events")? as u64;

        tx.commit().context("failed committing rollup/prune tx")?;
        Ok(pruned)
    }

    /// One-shot idempotent import from a legacy v1 SQLite `metrics` table into `metrics_1m`.
    /// Opens the legacy database read-only and copies rows via `INSERT OR IGNORE`.
    pub fn migrate_v1_if_present(&self, legacy_db: &Path) -> Result<u64> {
        if self.get_kv(KV_MIGRATED_V1)?.is_some() {
            return Ok(0);
        }

        if !legacy_db.exists() {
            return Ok(0);
        }

        // Guard against migrating from our own database file
        if !self.inner.is_memory {
            if let (Ok(a), Ok(b)) = (
                fs::canonicalize(legacy_db),
                fs::canonicalize(&self.inner.db_path),
            ) {
                if a == b {
                    return Ok(0);
                }
            }
        }

        let legacy = Connection::open_with_flags(
            legacy_db,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| {
            format!(
                "failed opening legacy v1 database {}",
                legacy_db.display()
            )
        })?;

        let has_metrics: Option<String> = legacy
            .query_row(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'metrics'",
                [],
                |r| r.get(0),
            )
            .optional()
            .context("failed inspecting legacy sqlite_master")?;

        if has_metrics.is_none() {
            self.set_kv(KV_MIGRATED_V1, "no_metrics_table")?;
            return Ok(0);
        }

        // Inspect available columns on legacy `metrics` table (handles both early v1 and extended v1 schemas)
        let mut cols = HashSet::<String>::new();
        {
            let mut stmt = legacy
                .prepare("PRAGMA table_info(metrics)")
                .context("failed inspecting legacy metrics columns")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
            for c in rows {
                cols.insert(c?.to_ascii_lowercase());
            }
        }

        if !cols.contains("ts") {
            self.set_kv(KV_MIGRATED_V1, "missing_ts_column")?;
            return Ok(0);
        }

        let col_or_null = |name: &str| -> &'static str {
            if cols.contains(name) {
                // Static allowlist mapping avoids any dynamic SQL injection
                match name {
                    "cpu_load" => "cpu_load",
                    "cpu_iowait" => "cpu_iowait",
                    "cpu_steal" => "cpu_steal",
                    "ram_usage" => "ram_usage",
                    "mem_available_mb" => "mem_available_mb",
                    "swap_used_mb" => "swap_used_mb",
                    "disk_usage" => "disk_usage",
                    "disk_read_mb_s" => "disk_read_mb_s",
                    "disk_write_mb_s" => "disk_write_mb_s",
                    "net_recv_delta_mb" => "net_recv_delta_mb",
                    "net_sent_delta_mb" => "net_sent_delta_mb",
                    "load_avg_1m" => "load_avg_1m",
                    "load_avg_5m" => "load_avg_5m",
                    "load_avg_15m" => "load_avg_15m",
                    "temperature" => "temperature",
                    "power_w" => "power_w",
                    "procs_total" => "procs_total",
                    "procs_running" => "procs_running",
                    "open_fds" => "open_fds",
                    _ => "NULL",
                }
            } else {
                "NULL"
            }
        };

        let select_sql = format!(
            "SELECT
                ts,
                COALESCE({}, 0.0),
                COALESCE({}, 0.0),
                COALESCE({}, 0.0),
                COALESCE({}, 0.0),
                COALESCE({}, 0.0),
                COALESCE({}, 0.0),
                COALESCE({}, 0.0),
                COALESCE({}, 0.0),
                COALESCE({}, 0.0),
                COALESCE({}, 0.0),
                COALESCE({}, 0.0),
                COALESCE({}, 0.0),
                COALESCE({}, 0.0),
                COALESCE({}, 0.0),
                {},
                {},
                COALESCE({}, 0),
                COALESCE({}, 0),
                {}
             FROM metrics
             WHERE ts IS NOT NULL
             ORDER BY ts ASC",
            col_or_null("cpu_load"),
            col_or_null("cpu_iowait"),
            col_or_null("cpu_steal"),
            col_or_null("ram_usage"),
            col_or_null("mem_available_mb"),
            col_or_null("swap_used_mb"),
            col_or_null("disk_usage"),
            col_or_null("disk_read_mb_s"),
            col_or_null("disk_write_mb_s"),
            col_or_null("net_recv_delta_mb"),
            col_or_null("net_sent_delta_mb"),
            col_or_null("load_avg_1m"),
            col_or_null("load_avg_5m"),
            col_or_null("load_avg_15m"),
            col_or_null("temperature"),
            col_or_null("power_w"),
            col_or_null("procs_total"),
            col_or_null("procs_running"),
            col_or_null("open_fds"),
        );

        let mut read_stmt = legacy
            .prepare(&select_sql)
            .context("failed preparing legacy v1 select")?;

        let mut conn = self.lock_write()?;
        let tx = conn.transaction().context("failed starting v1 migration tx")?;

        let insert_sql = format!(
            "INSERT OR IGNORE INTO metrics_1m ({ROLLUP_COLUMN_LIST}) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19,
                ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27
            )"
        );

        let mut inserted: u64 = 0;
        {
            let mut insert_stmt = tx
                .prepare(&insert_sql)
                .context("failed preparing metrics_1m insert")?;

            let mut rows = read_stmt.query([])?;
            while let Some(r) = rows.next()? {
                let ts: i64 = r.get(0)?;
                let cpu: f64 = sanitize_f64(r.get(1)?);
                let cpu_iowait: f64 = sanitize_f64(r.get(2)?);
                let cpu_steal: f64 = sanitize_f64(r.get(3)?);
                let ram: f64 = sanitize_f64(r.get(4)?);
                let mem_avail_mb: f64 = sanitize_f64(r.get(5)?);
                let swap_used_mb: f64 = sanitize_f64(r.get(6)?);
                let disk_pct: f64 = sanitize_f64(r.get(7)?);
                let disk_read_mbs: f64 = sanitize_f64(r.get(8)?);
                let disk_write_mbs: f64 = sanitize_f64(r.get(9)?);
                let net_rx_delta_mb: f64 = sanitize_f64(r.get(10)?).max(0.0);
                let net_tx_delta_mb: f64 = sanitize_f64(r.get(11)?).max(0.0);
                let net_rx_mbs = net_rx_delta_mb / 60.0;
                let net_tx_mbs = net_tx_delta_mb / 60.0;
                let load_1m: f64 = sanitize_f64(r.get(12)?);
                let load_5m: f64 = sanitize_f64(r.get(13)?);
                let load_15m: f64 = sanitize_f64(r.get(14)?);
                let temperature_c: Option<f64> = r.get::<_, Option<f64>>(15)?.filter(|v| v.is_finite());
                let power_w: Option<f64> = r.get::<_, Option<f64>>(16)?.filter(|v| v.is_finite());
                let procs_total: i64 = r.get::<_, i64>(17)?.max(0);
                let procs_running: i64 = r.get::<_, i64>(18)?.max(0);
                let open_fds: Option<i64> = r.get::<_, Option<i64>>(19)?.filter(|&v| v >= 0);

                let changed = insert_stmt.execute(params![
                    ts,
                    cpu,
                    cpu,
                    cpu_iowait,
                    cpu_steal,
                    ram,
                    ram,
                    mem_avail_mb,
                    swap_used_mb,
                    disk_pct,
                    disk_read_mbs,
                    disk_write_mbs,
                    net_rx_mbs,
                    net_tx_mbs,
                    net_rx_delta_mb,
                    net_tx_delta_mb,
                    load_1m,
                    load_5m,
                    load_15m,
                    Option::<f64>::None,
                    Option::<f64>::None,
                    Option::<f64>::None,
                    temperature_c,
                    power_w,
                    procs_total,
                    procs_running,
                    open_fds,
                ])?;
                inserted += changed as u64;
            }
        }

        // Reset rollup cursors if historical rows were imported so next rollup captures them
        if inserted > 0 {
            tx.execute(
                "DELETE FROM kv_state WHERE key IN (?1, ?2)",
                params![KV_ROLLUP_5M_CURSOR, KV_ROLLUP_1H_CURSOR],
            )?;
        }

        set_kv_tx(
            &tx,
            KV_MIGRATED_V1,
            &format!("rows={inserted};ts={}", Utc::now().timestamp()),
        )?;

        tx.commit().context("failed committing v1 migration tx")?;
        Ok(inserted)
    }

    /// Queries a time series for the given metric across `[since_ts, until_ts]`,
    /// automatically picking the best rollup granularity with fallback if empty.
    pub fn query_series(
        &self,
        metric: MetricKey,
        since_ts: i64,
        until_ts: i64,
    ) -> Result<Vec<SeriesPoint>> {
        let span = until_ts.saturating_sub(since_ts);
        let tables = table_candidates(span);
        let (val_col, max_col) = metric_columns(metric);

        self.with_reader(|conn| {
            for &table in tables {
                let sql = match max_col {
                    Some(mc) => format!(
                        "SELECT ts, CAST({val_col} AS REAL), CAST({mc} AS REAL)
                         FROM {table}
                         WHERE ts >= ?1 AND ts <= ?2 AND {val_col} IS NOT NULL
                         ORDER BY ts ASC"
                    ),
                    None => format!(
                        "SELECT ts, CAST({val_col} AS REAL), NULL
                         FROM {table}
                         WHERE ts >= ?1 AND ts <= ?2 AND {val_col} IS NOT NULL
                         ORDER BY ts ASC"
                    ),
                };

                let mut stmt = conn.prepare(&sql)?;
                let points: Vec<SeriesPoint> = stmt
                    .query_map(params![since_ts, until_ts], |r| {
                        Ok(SeriesPoint {
                            ts: r.get(0)?,
                            value: r.get(1)?,
                            max_value: r.get(2)?,
                        })
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?;

                if !points.is_empty() {
                    return Ok(points);
                }
            }
            Ok(Vec::new())
        })
    }

    /// Computes aggregate statistics over `[since_ts, until_ts]` (defaulting `until_ts` to now),
    /// auto-selecting the best rollup table with fallback.
    pub fn summarize_window(&self, since_ts: i64, until_ts: Option<i64>) -> Result<WindowSummary> {
        let end_ts = until_ts.unwrap_or_else(|| Utc::now().timestamp());
        let span = end_ts.saturating_sub(since_ts);
        let tables = table_candidates(span);

        self.with_reader(|conn| {
            for &table in tables {
                let sql = format!(
                    "SELECT
                        COUNT(*),
                        COALESCE(MIN(cpu_avg), 0.0),
                        COALESCE(AVG(cpu_avg), 0.0),
                        COALESCE(MAX(cpu_max), 0.0),
                        COALESCE(MIN(ram_avg), 0.0),
                        COALESCE(AVG(ram_avg), 0.0),
                        COALESCE(MAX(ram_max), 0.0),
                        COALESCE(MIN(disk_pct), 0.0),
                        COALESCE(AVG(disk_pct), 0.0),
                        COALESCE(MAX(disk_pct), 0.0),
                        COALESCE(AVG(load_1m), 0.0),
                        COALESCE(MAX(load_1m), 0.0),
                        MAX(psi_cpu_some),
                        MAX(psi_mem_some),
                        MAX(psi_io_some),
                        AVG(temperature_c),
                        MAX(temperature_c),
                        COALESCE(SUM(net_rx_delta_mb), 0.0),
                        COALESCE(SUM(net_tx_delta_mb), 0.0),
                        COALESCE(AVG(disk_read_mbs), 0.0),
                        COALESCE(AVG(disk_write_mbs), 0.0)
                     FROM {table}
                     WHERE ts >= ?1 AND ts <= ?2"
                );

                let summary = conn.query_row(&sql, params![since_ts, end_ts], |r| {
                    let count: i64 = r.get(0)?;
                    Ok(WindowSummary {
                        sample_count: count.max(0) as u64,
                        cpu_min: r.get(1)?,
                        cpu_avg: r.get(2)?,
                        cpu_max: r.get(3)?,
                        ram_min: r.get(4)?,
                        ram_avg: r.get(5)?,
                        ram_max: r.get(6)?,
                        disk_min: r.get(7)?,
                        disk_avg: r.get(8)?,
                        disk_max: r.get(9)?,
                        load_avg: r.get(10)?,
                        load_max: r.get(11)?,
                        psi_cpu_max: r.get(12)?,
                        psi_mem_max: r.get(13)?,
                        psi_io_max: r.get(14)?,
                        temp_avg: r.get(15)?,
                        temp_max: r.get(16)?,
                        net_rx_total_mb: r.get(17)?,
                        net_tx_total_mb: r.get(18)?,
                        disk_read_avg_mbs: r.get(19)?,
                        disk_write_avg_mbs: r.get(20)?,
                    })
                })?;

                if summary.sample_count > 0 {
                    return Ok(summary);
                }
            }
            Ok(WindowSummary::default())
        })
    }

    /// Queries full `RollupRow` records in `[since_ts, until_ts]`, auto-selecting granularity.
    pub fn query_rollups(&self, since_ts: i64, until_ts: i64) -> Result<Vec<RollupRow>> {
        let span = until_ts.saturating_sub(since_ts);
        let tables = table_candidates(span);
        self.query_rollups_from_tables(tables, since_ts, until_ts)
    }

    /// Queries full `RollupRow` records preferring 1m granularity (ideal for 7-day rolling baseline calibration).
    pub fn query_rollups_prefer_1m(&self, since_ts: i64, until_ts: i64) -> Result<Vec<RollupRow>> {
        self.query_rollups_from_tables(&["metrics_1m", "metrics_5m", "metrics_1h"], since_ts, until_ts)
    }

    fn query_rollups_from_tables(
        &self,
        tables: &[&str],
        since_ts: i64,
        until_ts: i64,
    ) -> Result<Vec<RollupRow>> {
        self.with_reader(|conn| {
            for &table in tables {
                let sql = format!(
                    "SELECT {ROLLUP_COLUMN_LIST}
                     FROM {table}
                     WHERE ts >= ?1 AND ts <= ?2
                     ORDER BY ts ASC"
                );
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt
                    .query_map(params![since_ts, until_ts], row_to_rollup)?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                if !rows.is_empty() {
                    return Ok(rows);
                }
            }
            Ok(Vec::new())
        })
    }

    /// Computes the rolling multi-day baseline (default 7d) from persisted rollups.
    pub fn compute_rolling_baseline(&self, host: &HostInfo, cfg: &Config) -> Result<RollingBaseline> {
        let now_ts = Utc::now().timestamp();
        let days = cfg.alerts.baseline_days.clamp(1, 90);
        let since_ts = now_ts.saturating_sub(i64::from(days) * 86_400);
        let rows = self.query_rollups_prefer_1m(since_ts, now_ts)?;
        let swap_total_mb = host.swap_total_bytes as f64 / (1024.0 * 1024.0);
        Ok(analytics::compute_rolling_baseline(
            &rows,
            host.cpu_cores,
            swap_total_mb,
            days,
            cfg.alerts.stress_window_mins.max(1),
            cfg.alerts.baseline_min_hours,
            now_ts,
        ))
    }

    /// Computes rich percentile, baseline-delta, and sustained-stress episode analytics for `[since_ts, until_ts]`.
    pub fn analyze_window(
        &self,
        since_ts: i64,
        until_ts: Option<i64>,
        host: &HostInfo,
        cfg: &Config,
    ) -> Result<WindowAnalytics> {
        let end_ts = until_ts.unwrap_or_else(|| Utc::now().timestamp());
        let window_hours = ((end_ts.saturating_sub(since_ts) + 1800) / 3600).max(1) as u64;
        let baseline = self.compute_rolling_baseline(host, cfg)?;
        let rows = self.query_rollups(since_ts, end_ts)?;
        let swap_total_mb = host.swap_total_bytes as f64 / (1024.0 * 1024.0);
        Ok(analytics::analyze_window(
            &rows,
            baseline,
            host.cpu_cores,
            swap_total_mb,
            window_hours,
            cfg.alerts.stress_window_mins.max(1),
            cfg.alerts.stress_min_floor,
            cfg.alerts.stress_fallback_threshold,
        ))
    }

    /// Returns distinct `YYYY-MM-DD` local dates across metric tables, newest first.
    pub fn available_dates(&self) -> Result<Vec<String>> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT d FROM (
                    SELECT date(ts, 'unixepoch', 'localtime') AS d FROM metrics_1m
                    UNION
                    SELECT date(ts, 'unixepoch', 'localtime') AS d FROM metrics_5m
                    UNION
                    SELECT date(ts, 'unixepoch', 'localtime') AS d FROM metrics_1h
                )
                WHERE d IS NOT NULL
                ORDER BY d DESC",
            )?;

            let dates = stmt
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(dates)
        })
    }

    /// Exports all `RollupRow` columns for a local date (`YYYY-MM-DD`) as CSV,
    /// reading from `metrics_1m` with fallback to `metrics_5m` then `metrics_1h`.
    pub fn export_csv_for_date(&self, date_iso: &str) -> Result<Option<String>> {
        let date = NaiveDate::parse_from_str(date_iso.trim(), "%Y-%m-%d")
            .with_context(|| format!("invalid date '{date_iso}', expected YYYY-MM-DD"))?;
        let start_naive = date
            .and_hms_opt(0, 0, 0)
            .ok_or_else(|| anyhow!("invalid start of day for {date}"))?;
        let next_date = date
            .succ_opt()
            .ok_or_else(|| anyhow!("date overflow for {date}"))?;
        let end_naive = next_date
            .and_hms_opt(0, 0, 0)
            .ok_or_else(|| anyhow!("invalid next day for {date}"))?;

        let start_ts = local_naive_to_ts(start_naive);
        let end_ts = local_naive_to_ts(end_naive);

        let rows = self.with_reader(|conn| {
            for &table in &["metrics_1m", "metrics_5m", "metrics_1h"] {
                let sql = format!(
                    "SELECT {ROLLUP_COLUMN_LIST}
                     FROM {table}
                     WHERE ts >= ?1 AND ts < ?2
                     ORDER BY ts ASC"
                );
                let mut stmt = conn.prepare(&sql)?;
                let collected = stmt
                    .query_map(params![start_ts, end_ts], row_to_rollup)?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                if !collected.is_empty() {
                    return Ok(collected);
                }
            }
            Ok(Vec::new())
        })?;

        if rows.is_empty() {
            return Ok(None);
        }

        let mut csv = String::with_capacity(rows.len() * 160 + 256);
        csv.push_str(
            "ts,timestamp_local,cpu_avg,cpu_max,cpu_iowait_avg,cpu_steal_avg,\
             ram_avg,ram_max,mem_avail_mb,swap_used_mb,disk_pct,\
             disk_read_mbs,disk_write_mbs,net_rx_mbs,net_tx_mbs,\
             net_rx_delta_mb,net_tx_delta_mb,load_1m,load_5m,load_15m,\
             psi_cpu_some,psi_mem_some,psi_io_some,temperature_c,power_w,\
             procs_total,procs_running,open_fds\n",
        );

        for r in &rows {
            let ts_local = Local
                .timestamp_opt(r.ts, 0)
                .single()
                .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
                .unwrap_or_default();

            let _ = writeln!(
                csv,
                "{},{},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{},{},{},{},{},{},{},{}",
                r.ts,
                ts_local,
                r.cpu_avg,
                r.cpu_max,
                r.cpu_iowait_avg,
                r.cpu_steal_avg,
                r.ram_avg,
                r.ram_max,
                r.mem_avail_mb,
                r.swap_used_mb,
                r.disk_pct,
                r.disk_read_mbs,
                r.disk_write_mbs,
                r.net_rx_mbs,
                r.net_tx_mbs,
                r.net_rx_delta_mb,
                r.net_tx_delta_mb,
                r.load_1m,
                r.load_5m,
                r.load_15m,
                fmt_opt_f64(r.psi_cpu_some),
                fmt_opt_f64(r.psi_mem_some),
                fmt_opt_f64(r.psi_io_some),
                fmt_opt_f64(r.temperature_c),
                fmt_opt_f64(r.power_w),
                r.procs_total,
                r.procs_running,
                fmt_opt_u64(r.open_fds),
            );
        }

        Ok(Some(csv))
    }

    /// Computes a linear regression forecast for root disk usage over the last `lookback_days`.
    /// Requires at least 12 data points spanning at least 6 hours.
    pub fn disk_forecast(&self, lookback_days: i64) -> Result<Option<DiskForecast>> {
        let now_ts = Utc::now().timestamp();
        let lookback = lookback_days.max(1);
        let since_ts = now_ts.saturating_sub(lookback.saturating_mul(86_400));
        let until_ts = now_ts.saturating_add(300);
        let tables = table_candidates(lookback.saturating_mul(86_400));

        let points = self.with_reader(|conn| {
            for &table in tables {
                let sql = format!(
                    "SELECT ts, disk_pct FROM {table}
                     WHERE ts >= ?1 AND ts <= ?2
                     ORDER BY ts ASC"
                );
                let mut stmt = conn.prepare(&sql)?;
                let pts = stmt
                    .query_map(params![since_ts, until_ts], |r| {
                        Ok((r.get::<_, i64>(0)?, r.get::<_, f64>(1)?))
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?;

                if pts.len() >= 12 {
                    let span = pts[pts.len() - 1].0.saturating_sub(pts[0].0);
                    if span >= 6 * 3600 {
                        return Ok(pts);
                    }
                }
            }
            Ok(Vec::new())
        })?;

        if points.len() < 12 {
            return Ok(None);
        }

        let t0 = points[0].0;
        let last_ts = points[points.len() - 1].0;
        if last_ts.saturating_sub(t0) < 6 * 3600 {
            return Ok(None);
        }

        let n = points.len() as f64;
        let mut sum_x = 0.0;
        let mut sum_y = 0.0;
        for &(ts, y) in &points {
            let x = (ts - t0) as f64 / 86_400.0;
            sum_x += x;
            sum_y += y;
        }
        let mean_x = sum_x / n;
        let mean_y = sum_y / n;

        let mut cov = 0.0;
        let mut var = 0.0;
        for &(ts, y) in &points {
            let dx = (ts - t0) as f64 / 86_400.0 - mean_x;
            let dy = y - mean_y;
            cov += dx * dy;
            var += dx * dx;
        }

        if var <= 1e-12 || !cov.is_finite() || !var.is_finite() {
            return Ok(None);
        }

        let slope_pct_per_day = cov / var;
        let current_pct = points[points.len() - 1].1;
        let days_until_full = if slope_pct_per_day > 0.05 {
            Some((100.0 - current_pct).max(0.0) / slope_pct_per_day)
        } else {
            None
        };

        Ok(Some(DiskForecast {
            current_pct,
            slope_pct_per_day,
            days_until_full,
        }))
    }

    /// Returns row counts, timestamp bounds, and file size statistics for the database.
    pub fn stats(&self) -> Result<DbStats> {
        let mut st = self.with_reader(|conn| {
            let raw_rows: i64 = conn.query_row("SELECT COUNT(*) FROM metrics_1m", [], |r| r.get(0))?;
            let rollup_5m_rows: i64 =
                conn.query_row("SELECT COUNT(*) FROM metrics_5m", [], |r| r.get(0))?;
            let rollup_1h_rows: i64 =
                conn.query_row("SELECT COUNT(*) FROM metrics_1h", [], |r| r.get(0))?;
            let alert_events: i64 =
                conn.query_row("SELECT COUNT(*) FROM alert_events", [], |r| r.get(0))?;
            let outbox_pending: i64 =
                conn.query_row("SELECT COUNT(*) FROM outbox", [], |r| r.get(0))?;
            let active_watches: i64 =
                conn.query_row("SELECT COUNT(*) FROM watches", [], |r| r.get(0))?;

            let (first_ts, last_ts): (Option<i64>, Option<i64>) = conn.query_row(
                "SELECT MIN(ts), MAX(ts) FROM (
                    SELECT MIN(ts) AS ts FROM metrics_1m
                    UNION ALL SELECT MAX(ts) FROM metrics_1m
                    UNION ALL SELECT MIN(ts) FROM metrics_5m
                    UNION ALL SELECT MAX(ts) FROM metrics_5m
                    UNION ALL SELECT MIN(ts) FROM metrics_1h
                    UNION ALL SELECT MAX(ts) FROM metrics_1h
                )",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;

            Ok(DbStats {
                raw_rows: raw_rows.max(0) as u64,
                rollup_5m_rows: rollup_5m_rows.max(0) as u64,
                rollup_1h_rows: rollup_1h_rows.max(0) as u64,
                alert_events: alert_events.max(0) as u64,
                outbox_pending: outbox_pending.max(0) as u64,
                active_watches: active_watches.max(0) as u64,
                first_ts,
                last_ts,
                size_bytes: 0,
                path: self.inner.db_path.to_string_lossy().into_owned(),
            })
        })?;

        if !self.inner.is_memory {
            let main_len = fs::metadata(&self.inner.db_path).map(|m| m.len()).unwrap_or(0);
            let mut wal_os = self.inner.db_path.as_os_str().to_os_string();
            wal_os.push("-wal");
            let wal_len = fs::metadata(PathBuf::from(wal_os)).map(|m| m.len()).unwrap_or(0);
            st.size_bytes = main_len.saturating_add(wal_len);
        }

        Ok(st)
    }

    /// Creates a consistent, compacted online backup at `dest` and returns its size in bytes.
    /// Uses SQLite's transactional `VACUUM INTO` into a temporary file + atomic rename.
    pub fn online_backup(&self, dest: &Path) -> Result<u64> {
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).with_context(|| {
                    format!("failed creating backup directory {}", parent.display())
                })?;
            }
        }

        let mut tmp_os = dest.as_os_str().to_os_string();
        tmp_os.push(".backup.tmp");
        let tmp_path = PathBuf::from(tmp_os);
        if tmp_path.exists() {
            let _ = fs::remove_file(&tmp_path);
        }

        let tmp_str = tmp_path
            .to_str()
            .ok_or_else(|| anyhow!("backup destination path is not valid UTF-8"))?;

        {
            let conn = self.lock_write()?;
            conn.execute("VACUUM INTO ?1", params![tmp_str])
                .with_context(|| format!("VACUUM INTO {} failed", tmp_path.display()))?;
        }

        fs::rename(&tmp_path, dest).with_context(|| {
            format!(
                "failed moving backup from {} to {}",
                tmp_path.display(),
                dest.display()
            )
        })?;

        let size = fs::metadata(dest)
            .with_context(|| format!("failed stating backup {}", dest.display()))?
            .len();
        Ok(size)
    }

    // -------------------------------------------------------------------------
    // Alert State & Events
    // -------------------------------------------------------------------------

    pub fn get_alert_state(&self, key: &str) -> Result<Option<AlertStateRecord>> {
        self.with_reader(|conn| {
            let rec = conn
                .query_row(
                    "SELECT key, active, breach_since_ts, recovery_since_ts, last_sent_ts, muted_until_ts
                     FROM alert_state
                     WHERE key = ?1",
                    params![key],
                    |r| {
                        let active_int: i64 = r.get(1)?;
                        Ok(AlertStateRecord {
                            key: r.get(0)?,
                            active: active_int != 0,
                            breach_since_ts: r.get(2)?,
                            recovery_since_ts: r.get(3)?,
                            last_sent_ts: r.get(4)?,
                            muted_until_ts: r.get(5)?,
                        })
                    },
                )
                .optional()?;
            Ok(rec)
        })
    }

    pub fn upsert_alert_state(&self, rec: &AlertStateRecord) -> Result<()> {
        let conn = self.lock_write()?;
        conn.execute(
            "INSERT INTO alert_state (key, active, breach_since_ts, recovery_since_ts, last_sent_ts, muted_until_ts)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(key) DO UPDATE SET
                active = excluded.active,
                breach_since_ts = excluded.breach_since_ts,
                recovery_since_ts = excluded.recovery_since_ts,
                last_sent_ts = excluded.last_sent_ts,
                muted_until_ts = excluded.muted_until_ts",
            params![
                rec.key,
                if rec.active { 1_i64 } else { 0_i64 },
                rec.breach_since_ts,
                rec.recovery_since_ts,
                rec.last_sent_ts,
                rec.muted_until_ts,
            ],
        )?;
        Ok(())
    }

    pub fn mute_alert(&self, key: &str, muted_until_ts: Option<i64>) -> Result<()> {
        let conn = self.lock_write()?;
        conn.execute(
            "INSERT INTO alert_state (key, active, muted_until_ts)
             VALUES (?1, 0, ?2)
             ON CONFLICT(key) DO UPDATE SET muted_until_ts = excluded.muted_until_ts",
            params![key, muted_until_ts],
        )?;
        Ok(())
    }

    pub fn insert_alert_event(
        &self,
        ts: i64,
        metric: &str,
        event: &str,
        value: Option<f64>,
        threshold: Option<f64>,
        detail: Option<&str>,
    ) -> Result<()> {
        let conn = self.lock_write()?;
        conn.execute(
            "INSERT INTO alert_events (ts, metric, event, value, threshold, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![ts, metric, event, value, threshold, detail],
        )?;
        Ok(())
    }

    pub fn recent_alert_events(&self, limit: usize) -> Result<Vec<AlertEvent>> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, ts, metric, event, value, threshold, detail
                 FROM alert_events
                 ORDER BY ts DESC, id DESC
                 LIMIT ?1",
            )?;
            let events = stmt
                .query_map(params![limit as i64], |r| {
                    Ok(AlertEvent {
                        id: r.get(0)?,
                        ts: r.get(1)?,
                        metric: r.get(2)?,
                        event: r.get(3)?,
                        value: r.get(4)?,
                        threshold: r.get(5)?,
                        detail: r.get(6)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(events)
        })
    }

    // -------------------------------------------------------------------------
    // Watches
    // -------------------------------------------------------------------------

    pub fn add_watch(
        &self,
        chat_id: i64,
        metric: &str,
        op: WatchOp,
        target: f64,
    ) -> Result<i64> {
        let conn = self.lock_write()?;
        let now_ts = Utc::now().timestamp();
        conn.execute(
            "INSERT INTO watches (chat_id, metric, op, target, created_ts)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![chat_id, metric, op.as_str(), target, now_ts],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_watches(&self, chat_id: Option<i64>) -> Result<Vec<WatchRule>> {
        self.with_reader(|conn| {
            let map_row = |r: &Row<'_>| -> rusqlite::Result<WatchRule> {
                let op_str: String = r.get(3)?;
                let op = WatchOp::parse(&op_str).ok_or_else(|| {
                    rusqlite::Error::FromSqlConversionFailure(
                        3,
                        rusqlite::types::Type::Text,
                        Box::new(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("invalid watch op '{op_str}'"),
                        )),
                    )
                })?;
                Ok(WatchRule {
                    id: r.get(0)?,
                    chat_id: r.get(1)?,
                    metric: r.get(2)?,
                    op,
                    target: r.get(4)?,
                    created_ts: r.get(5)?,
                })
            };

            let rules = match chat_id {
                Some(cid) => {
                    let mut stmt = conn.prepare(
                        "SELECT id, chat_id, metric, op, target, created_ts
                         FROM watches
                         WHERE chat_id = ?1
                         ORDER BY id ASC",
                    )?;
                    let rows = stmt
                        .query_map(params![cid], map_row)?
                        .collect::<std::result::Result<Vec<_>, _>>()?;
                    rows
                }
                None => {
                    let mut stmt = conn.prepare(
                        "SELECT id, chat_id, metric, op, target, created_ts
                         FROM watches
                         ORDER BY id ASC",
                    )?;
                    let rows = stmt
                        .query_map([], map_row)?
                        .collect::<std::result::Result<Vec<_>, _>>()?;
                    rows
                }
            };
            Ok(rules)
        })
    }

    pub fn delete_watch(&self, id: i64, chat_id: Option<i64>) -> Result<bool> {
        let conn = self.lock_write()?;
        let changed = match chat_id {
            Some(cid) => conn.execute(
                "DELETE FROM watches WHERE id = ?1 AND chat_id = ?2",
                params![id, cid],
            )?,
            None => conn.execute("DELETE FROM watches WHERE id = ?1", params![id])?,
        };
        Ok(changed > 0)
    }

    pub fn clear_watches(&self, chat_id: i64) -> Result<usize> {
        let conn = self.lock_write()?;
        let changed = conn.execute("DELETE FROM watches WHERE chat_id = ?1", params![chat_id])?;
        Ok(changed)
    }

    // -------------------------------------------------------------------------
    // Durable Outbox
    // -------------------------------------------------------------------------

    pub fn enqueue_outbox(
        &self,
        chat_id: i64,
        text_html: &str,
        reply_markup_json: Option<&str>,
    ) -> Result<i64> {
        let conn = self.lock_write()?;
        let now_ts = Utc::now().timestamp();
        conn.execute(
            "INSERT INTO outbox (chat_id, text_html, reply_markup_json, created_ts, attempts, next_attempt_ts)
             VALUES (?1, ?2, ?3, ?4, 0, ?4)",
            params![chat_id, text_html, reply_markup_json, now_ts],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn due_outbox(&self, now_ts: i64, limit: usize) -> Result<Vec<OutboxItem>> {
        self.with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, chat_id, text_html, reply_markup_json, created_ts, attempts, next_attempt_ts
                 FROM outbox
                 WHERE next_attempt_ts <= ?1
                 ORDER BY next_attempt_ts ASC, id ASC
                 LIMIT ?2",
            )?;
            let items = stmt
                .query_map(params![now_ts, limit as i64], |r| {
                    Ok(OutboxItem {
                        id: r.get(0)?,
                        chat_id: r.get(1)?,
                        text_html: r.get(2)?,
                        reply_markup_json: r.get(3)?,
                        created_ts: r.get(4)?,
                        attempts: r.get(5)?,
                        next_attempt_ts: r.get(6)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(items)
        })
    }

    pub fn mark_outbox_sent(&self, id: i64) -> Result<()> {
        let conn = self.lock_write()?;
        conn.execute("DELETE FROM outbox WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn mark_outbox_retry(&self, id: i64, next_attempt_ts: i64) -> Result<()> {
        let conn = self.lock_write()?;
        conn.execute(
            "UPDATE outbox
             SET attempts = attempts + 1, next_attempt_ts = ?2
             WHERE id = ?1",
            params![id, next_attempt_ts],
        )?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // KV State
    // -------------------------------------------------------------------------

    pub fn get_kv(&self, key: &str) -> Result<Option<String>> {
        self.with_reader(|conn| {
            let val = conn
                .query_row(
                    "SELECT value FROM kv_state WHERE key = ?1",
                    params![key],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(val)
        })
    }

    pub fn set_kv(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.lock_write()?;
        set_kv_tx(&conn, key, value)
    }
}

// =============================================================================
// Internal Helpers
// =============================================================================

fn init_schema(conn: &Connection) -> Result<()> {
    let ddl = format!(
        "CREATE TABLE IF NOT EXISTS metrics_1m ({ROLLUP_COLUMNS_DDL});
         CREATE TABLE IF NOT EXISTS metrics_5m ({ROLLUP_COLUMNS_DDL});
         CREATE TABLE IF NOT EXISTS metrics_1h ({ROLLUP_COLUMNS_DDL});

         CREATE TABLE IF NOT EXISTS alert_state (
             key               TEXT PRIMARY KEY,
             active            INTEGER NOT NULL DEFAULT 0,
             breach_since_ts   INTEGER,
             recovery_since_ts INTEGER,
             last_sent_ts      INTEGER,
             muted_until_ts    INTEGER
         );

         CREATE TABLE IF NOT EXISTS alert_events (
             id        INTEGER PRIMARY KEY AUTOINCREMENT,
             ts        INTEGER NOT NULL,
             metric    TEXT NOT NULL,
             event     TEXT NOT NULL,
             value     REAL,
             threshold REAL,
             detail    TEXT
         );
         CREATE INDEX IF NOT EXISTS idx_alert_events_ts ON alert_events(ts);

         CREATE TABLE IF NOT EXISTS watches (
             id         INTEGER PRIMARY KEY AUTOINCREMENT,
             chat_id    INTEGER NOT NULL,
             metric     TEXT NOT NULL,
             op         TEXT NOT NULL,
             target     REAL NOT NULL,
             created_ts INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_watches_chat_id ON watches(chat_id);

         CREATE TABLE IF NOT EXISTS outbox (
             id                INTEGER PRIMARY KEY AUTOINCREMENT,
             chat_id           INTEGER NOT NULL,
             text_html         TEXT NOT NULL,
             reply_markup_json TEXT,
             created_ts        INTEGER NOT NULL,
             attempts          INTEGER NOT NULL DEFAULT 0,
             next_attempt_ts   INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_outbox_next_attempt_ts ON outbox(next_attempt_ts);

         CREATE TABLE IF NOT EXISTS kv_state (
             key   TEXT PRIMARY KEY,
             value TEXT NOT NULL
         );

         CREATE TABLE IF NOT EXISTS schema_meta (
             key   TEXT PRIMARY KEY,
             value TEXT NOT NULL
         );"
    );

    conn.execute_batch(&ddl)
        .context("failed initializing SQLite schema")?;

    conn.execute(
        "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('schema_version', ?1)",
        params![SCHEMA_VERSION],
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO schema_meta (key, value) VALUES ('created_at', ?1)",
        params![Utc::now().to_rfc3339()],
    )?;
    Ok(())
}

fn insert_rollup_into(conn: &Connection, table: &str, row: &RollupRow) -> Result<()> {
    let sql = format!(
        "INSERT OR REPLACE INTO {table} ({ROLLUP_COLUMN_LIST}) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
            ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19,
            ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27
        )"
    );

    let open_fds = row.open_fds.map(|v| v.min(i64::MAX as u64) as i64);

    conn.execute(
        &sql,
        params![
            row.ts,
            row.cpu_avg,
            row.cpu_max,
            row.cpu_iowait_avg,
            row.cpu_steal_avg,
            row.ram_avg,
            row.ram_max,
            row.mem_avail_mb,
            row.swap_used_mb,
            row.disk_pct,
            row.disk_read_mbs,
            row.disk_write_mbs,
            row.net_rx_mbs,
            row.net_tx_mbs,
            row.net_rx_delta_mb,
            row.net_tx_delta_mb,
            row.load_1m,
            row.load_5m,
            row.load_15m,
            row.psi_cpu_some,
            row.psi_mem_some,
            row.psi_io_some,
            row.temperature_c,
            row.power_w,
            i64::from(row.procs_total),
            i64::from(row.procs_running),
            open_fds,
        ],
    )?;
    Ok(())
}

fn rollup_table(
    conn: &Connection,
    src: &str,
    dst: &str,
    bucket_secs: i64,
    since_ts: i64,
) -> Result<usize> {
    let sql = format!(
        "INSERT OR REPLACE INTO {dst} ({ROLLUP_COLUMN_LIST})
         SELECT
             (ts / {bucket_secs}) * {bucket_secs} AS bucket_ts,
             AVG(cpu_avg),
             MAX(cpu_max),
             AVG(cpu_iowait_avg),
             AVG(cpu_steal_avg),
             AVG(ram_avg),
             MAX(ram_max),
             AVG(mem_avail_mb),
             AVG(swap_used_mb),
             AVG(disk_pct),
             AVG(disk_read_mbs),
             AVG(disk_write_mbs),
             AVG(net_rx_mbs),
             AVG(net_tx_mbs),
             SUM(net_rx_delta_mb),
             SUM(net_tx_delta_mb),
             AVG(load_1m),
             AVG(load_5m),
             AVG(load_15m),
             AVG(psi_cpu_some),
             AVG(psi_mem_some),
             AVG(psi_io_some),
             AVG(temperature_c),
             AVG(power_w),
             CAST(ROUND(AVG(procs_total)) AS INTEGER),
             CAST(ROUND(AVG(procs_running)) AS INTEGER),
             CAST(ROUND(AVG(open_fds)) AS INTEGER)
         FROM {src}
         WHERE ts >= ?1
         GROUP BY bucket_ts"
    );

    let changed = conn
        .execute(&sql, params![since_ts])
        .with_context(|| format!("failed rolling up {src} -> {dst}"))?;
    Ok(changed)
}

fn get_kv_tx(conn: &Connection, key: &str) -> Result<Option<String>> {
    let val = conn
        .query_row(
            "SELECT value FROM kv_state WHERE key = ?1",
            params![key],
            |r| r.get(0),
        )
        .optional()?;
    Ok(val)
}

fn set_kv_tx(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO kv_state (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

fn table_candidates(span_secs: i64) -> &'static [&'static str] {
    if span_secs <= 86_400 * 2 {
        &["metrics_1m", "metrics_5m", "metrics_1h"]
    } else if span_secs <= 86_400 * 14 {
        &["metrics_5m", "metrics_1m", "metrics_1h"]
    } else {
        &["metrics_1h", "metrics_5m", "metrics_1m"]
    }
}

fn metric_columns(metric: MetricKey) -> (&'static str, Option<&'static str>) {
    match metric {
        MetricKey::Cpu => ("cpu_avg", Some("cpu_max")),
        MetricKey::Ram => ("ram_avg", Some("ram_max")),
        MetricKey::Disk => ("disk_pct", None),
        MetricKey::Load => ("load_1m", None),
        MetricKey::PsiCpu => ("psi_cpu_some", None),
        MetricKey::PsiMem => ("psi_mem_some", None),
        MetricKey::PsiIo => ("psi_io_some", None),
        MetricKey::DiskRead => ("disk_read_mbs", None),
        MetricKey::DiskWrite => ("disk_write_mbs", None),
        MetricKey::NetRx => ("net_rx_mbs", None),
        MetricKey::NetTx => ("net_tx_mbs", None),
        MetricKey::Temp => ("temperature_c", None),
        MetricKey::Swap => ("swap_used_mb", None),
        MetricKey::Procs => ("procs_total", None),
        MetricKey::OpenFds => ("open_fds", None),
    }
}

fn row_to_rollup(r: &Row<'_>) -> rusqlite::Result<RollupRow> {
    let procs_total: i64 = r.get(24)?;
    let procs_running: i64 = r.get(25)?;
    let open_fds: Option<i64> = r.get(26)?;
    Ok(RollupRow {
        ts: r.get(0)?,
        cpu_avg: r.get(1)?,
        cpu_max: r.get(2)?,
        cpu_iowait_avg: r.get(3)?,
        cpu_steal_avg: r.get(4)?,
        ram_avg: r.get(5)?,
        ram_max: r.get(6)?,
        mem_avail_mb: r.get(7)?,
        swap_used_mb: r.get(8)?,
        disk_pct: r.get(9)?,
        disk_read_mbs: r.get(10)?,
        disk_write_mbs: r.get(11)?,
        net_rx_mbs: r.get(12)?,
        net_tx_mbs: r.get(13)?,
        net_rx_delta_mb: r.get(14)?,
        net_tx_delta_mb: r.get(15)?,
        load_1m: r.get(16)?,
        load_5m: r.get(17)?,
        load_15m: r.get(18)?,
        psi_cpu_some: r.get(19)?,
        psi_mem_some: r.get(20)?,
        psi_io_some: r.get(21)?,
        temperature_c: r.get(22)?,
        power_w: r.get(23)?,
        procs_total: procs_total.clamp(0, u32::MAX as i64) as u32,
        procs_running: procs_running.clamp(0, u32::MAX as i64) as u32,
        open_fds: open_fds.and_then(|v| u64::try_from(v).ok()),
    })
}

fn local_naive_to_ts(naive: NaiveDateTime) -> i64 {
    match Local.from_local_datetime(&naive) {
        LocalResult::Single(dt) => dt.timestamp(),
        LocalResult::Ambiguous(earliest, _) => earliest.timestamp(),
        LocalResult::None => {
            // DST spring-forward gap fallback: step forward 1 hour or fall back to UTC
            let shifted = naive + chrono::Duration::hours(1);
            Local
                .from_local_datetime(&shifted)
                .earliest()
                .map(|dt| dt.timestamp())
                .unwrap_or_else(|| naive.and_utc().timestamp())
        }
    }
}

fn fmt_opt_f64(v: Option<f64>) -> String {
    match v {
        Some(x) if x.is_finite() => format!("{x:.3}"),
        _ => String::new(),
    }
}

fn fmt_opt_u64(v: Option<u64>) -> String {
    match v {
        Some(x) => x.to_string(),
        None => String::new(),
    }
}

fn sanitize_f64(v: f64) -> f64 {
    if v.is_finite() {
        v
    } else {
        0.0
    }
}

// =============================================================================
// Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn make_row(ts: i64, cpu: f64, ram: f64, disk: f64) -> RollupRow {
        RollupRow {
            ts,
            cpu_avg: cpu,
            cpu_max: cpu + 5.0,
            cpu_iowait_avg: 1.5,
            cpu_steal_avg: 0.2,
            ram_avg: ram,
            ram_max: ram + 2.0,
            mem_avail_mb: 4096.0,
            swap_used_mb: 128.0,
            disk_pct: disk,
            disk_read_mbs: 10.0,
            disk_write_mbs: 4.0,
            net_rx_mbs: 2.5,
            net_tx_mbs: 1.0,
            net_rx_delta_mb: 15.0,
            net_tx_delta_mb: 6.0,
            load_1m: 0.75,
            load_5m: 0.60,
            load_15m: 0.50,
            psi_cpu_some: Some(2.5),
            psi_mem_some: Some(0.5),
            psi_io_some: Some(1.0),
            temperature_c: Some(48.5),
            power_w: Some(6.2),
            procs_total: 120,
            procs_running: 2,
            open_fds: Some(1400),
        }
    }

    #[test]
    fn test_open_wal_pragmas_and_schema_meta() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("nested/sysmon.db");
        let st = Storage::open(&db).unwrap();
        assert_eq!(st.db_path(), db.as_path());

        let conn = st.lock_write().unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "wal");

        let ver: String = conn
            .query_row(
                "SELECT value FROM schema_meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ver, SCHEMA_VERSION);
    }

    #[test]
    fn test_rollups_1m_to_5m_to_1h_and_retention_pruning() {
        let dir = TempDir::new().unwrap();
        let st = Storage::open(&dir.path().join("sysmon.db")).unwrap();

        let now = Utc::now().timestamp();
        // Align to a clean hour boundary 2 hours ago
        let base_recent = ((now - 7200) / 3600) * 3600;
        // Insert 10 rows spanning two 5-minute buckets inside the same hour
        for i in 0..10 {
            let mut row = make_row(base_recent + i * 60, 20.0 + i as f64, 50.0, 40.0);
            row.cpu_max = 30.0 + i as f64 * 2.0;
            row.net_rx_delta_mb = 10.0;
            row.net_tx_delta_mb = 5.0;
            st.insert_1m_rollup(&row).unwrap();
        }

        // Also insert very old data (400 days ago) to test retention pruning
        let old_ts = ((now - 400 * 86_400) / 3600) * 3600;
        st.insert_1m_rollup(&make_row(old_ts, 10.0, 20.0, 30.0)).unwrap();
        st.insert_alert_event(old_ts, "cpu", "breach", Some(95.0), Some(90.0), Some("old"))
            .unwrap();
        st.insert_alert_event(now - 60, "cpu", "breach", Some(92.0), Some(90.0), Some("new"))
            .unwrap();

        let cfg = StorageConfig {
            raw_retention_days: 14,
            rollup_5m_retention_days: 90,
            rollup_1h_retention_days: 365,
            auto_migrate_v1: true,
        };

        let pruned = st.run_rollups_and_prune(&cfg).unwrap();
        // Pruned: 1 old metrics_1m + 1 old metrics_5m + 1 old metrics_1h + 1 old alert_event = 4
        assert_eq!(pruned, 4);

        let stats = st.stats().unwrap();
        assert_eq!(stats.raw_rows, 10);
        assert_eq!(stats.rollup_5m_rows, 2);
        assert_eq!(stats.rollup_1h_rows, 1);
        assert_eq!(stats.alert_events, 1);
        assert!(stats.size_bytes > 0);

        // Verify 5m bucket sums net deltas (5 rows * 10.0 = 50.0) and maxes cpu_max
        let conn = st.lock_write().unwrap();
        let (rx_sum_5m, cpu_max_5m): (f64, f64) = conn
            .query_row(
                "SELECT net_rx_delta_mb, cpu_max FROM metrics_5m WHERE ts = ?1",
                params![base_recent],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!((rx_sum_5m - 50.0).abs() < 1e-6);
        assert!((cpu_max_5m - 38.0).abs() < 1e-6); // i=4 -> 30 + 8 = 38

        // Verify 1h bucket sums net deltas across both 5m buckets (10 * 10.0 = 100.0)
        let (rx_sum_1h, cpu_max_1h): (f64, f64) = conn
            .query_row(
                "SELECT net_rx_delta_mb, cpu_max FROM metrics_1h WHERE ts = ?1",
                params![base_recent],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!((rx_sum_1h - 100.0).abs() < 1e-6);
        assert!((cpu_max_1h - 48.0).abs() < 1e-6); // i=9 -> 30 + 18 = 48
    }

    #[test]
    fn test_query_series_granularity_and_fallback() {
        let dir = TempDir::new().unwrap();
        let st = Storage::open(&dir.path().join("sysmon.db")).unwrap();

        let now = Utc::now().timestamp();
        let base = ((now - 3600) / 3600) * 3600;
        for i in 0..10 {
            let mut row = make_row(base + i * 60, 15.0 + i as f64, 45.0, 55.0);
            if i % 2 == 0 {
                row.temperature_c = None;
            }
            st.insert_1m_rollup(&row).unwrap();
        }

        // Before rollups exist, even a 30-day query falls back to metrics_1m
        let pts_fallback = st
            .query_series(MetricKey::Cpu, base - 30 * 86_400, now)
            .unwrap();
        assert_eq!(pts_fallback.len(), 10);
        assert!(pts_fallback[0].max_value.is_some());

        // Optional metric skips NULL rows gracefully
        let temp_pts = st.query_series(MetricKey::Temp, base, now).unwrap();
        assert_eq!(temp_pts.len(), 5);
        assert!(temp_pts[0].max_value.is_none());

        // Run rollups; now 7-day query picks metrics_5m (2 points) and 30-day picks metrics_1h (1 point)
        st.run_rollups_and_prune(&StorageConfig::default()).unwrap();

        let pts_1m = st.query_series(MetricKey::Cpu, base, base + 3600).unwrap();
        assert_eq!(pts_1m.len(), 10);

        let pts_5m = st
            .query_series(MetricKey::Cpu, base - 5 * 86_400, now)
            .unwrap();
        assert_eq!(pts_5m.len(), 2);

        let pts_1h = st
            .query_series(MetricKey::Cpu, base - 30 * 86_400, now)
            .unwrap();
        assert_eq!(pts_1h.len(), 1);

        // Verify all MetricKey variants execute cleanly
        for code in MetricKey::all_codes() {
            let key = MetricKey::from_str_loose(code).unwrap();
            let _ = st.query_series(key, base, now).unwrap();
        }
    }

    #[test]
    fn test_summarize_window() {
        let dir = TempDir::new().unwrap();
        let st = Storage::open(&dir.path().join("sysmon.db")).unwrap();

        let now = Utc::now().timestamp();
        let base = now - 600;
        let mut r1 = make_row(base, 10.0, 40.0, 50.0);
        r1.cpu_max = 25.0;
        r1.ram_max = 45.0;
        r1.temperature_c = Some(40.0);
        r1.net_rx_delta_mb = 12.0;
        r1.net_tx_delta_mb = 4.0;

        let mut r2 = make_row(base + 60, 30.0, 60.0, 52.0);
        r2.cpu_max = 80.0;
        r2.ram_max = 70.0;
        r2.temperature_c = Some(60.0);
        r2.net_rx_delta_mb = 18.0;
        r2.net_tx_delta_mb = 6.0;

        st.insert_1m_rollup(&r1).unwrap();
        st.insert_1m_rollup(&r2).unwrap();

        let summary = st.summarize_window(base - 10, Some(now)).unwrap();
        assert_eq!(summary.sample_count, 2);
        assert!((summary.cpu_min - 10.0).abs() < 1e-6);
        assert!((summary.cpu_avg - 20.0).abs() < 1e-6);
        assert!((summary.cpu_max - 80.0).abs() < 1e-6);
        assert!((summary.ram_min - 40.0).abs() < 1e-6);
        assert!((summary.ram_avg - 50.0).abs() < 1e-6);
        assert!((summary.ram_max - 70.0).abs() < 1e-6);
        assert!((summary.disk_min - 50.0).abs() < 1e-6);
        assert!((summary.disk_max - 52.0).abs() < 1e-6);
        assert!((summary.temp_avg.unwrap() - 50.0).abs() < 1e-6);
        assert!((summary.temp_max.unwrap() - 60.0).abs() < 1e-6);
        assert!((summary.net_rx_total_mb - 30.0).abs() < 1e-6);
        assert!((summary.net_tx_total_mb - 10.0).abs() < 1e-6);

        // Empty window returns defaults
        let empty = st.summarize_window(100, Some(200)).unwrap();
        assert_eq!(empty.sample_count, 0);
    }

    #[test]
    fn test_available_dates_and_csv_export() {
        let dir = TempDir::new().unwrap();
        let st = Storage::open(&dir.path().join("sysmon.db")).unwrap();

        let today = Local::now().date_naive();
        let yesterday = today.pred_opt().unwrap();

        let ts_today = local_naive_to_ts(today.and_hms_opt(12, 0, 0).unwrap());
        let ts_yesterday = local_naive_to_ts(yesterday.and_hms_opt(12, 0, 0).unwrap());

        st.insert_1m_rollup(&make_row(ts_today, 25.0, 50.0, 60.0))
            .unwrap();
        st.insert_1m_rollup(&make_row(ts_today + 60, 35.0, 52.0, 60.1))
            .unwrap();
        st.insert_1m_rollup(&make_row(ts_yesterday, 15.0, 48.0, 59.0))
            .unwrap();

        let dates = st.available_dates().unwrap();
        assert_eq!(
            dates,
            vec![
                today.format("%Y-%m-%d").to_string(),
                yesterday.format("%Y-%m-%d").to_string()
            ]
        );

        let csv = st
            .export_csv_for_date(&today.format("%Y-%m-%d").to_string())
            .unwrap()
            .expect("csv should be present");
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 3); // header + 2 rows
        assert!(lines[0].starts_with("ts,timestamp_local,cpu_avg,cpu_max"));
        assert!(lines[1].starts_with(&ts_today.to_string()));

        // Missing date returns None
        let empty = st.export_csv_for_date("1999-01-01").unwrap();
        assert!(empty.is_none());

        // Invalid date returns Err
        assert!(st.export_csv_for_date("not-a-date").is_err());
    }

    #[test]
    fn test_disk_forecast_linear_regression() {
        let dir = TempDir::new().unwrap();
        let st = Storage::open(&dir.path().join("sysmon.db")).unwrap();

        let now = Utc::now().timestamp();
        // Not enough points -> None
        for i in 0..5 {
            st.insert_1m_rollup(&make_row(now - (5 - i) * 3600, 10.0, 20.0, 50.0 + i as f64))
                .unwrap();
        }
        assert!(st.disk_forecast(7).unwrap().is_none());

        // Insert 24 hourly points growing at exactly +2.0% per day ending at 80.0%
        let dir2 = TempDir::new().unwrap();
        let st2 = Storage::open(&dir2.path().join("sysmon.db")).unwrap();
        let start = now - 24 * 3600;
        for h in 0..=24 {
            let ts = start + h * 3600;
            let disk = 78.0 + 2.0 * (h as f64 / 24.0);
            st2.insert_1m_rollup(&make_row(ts, 10.0, 20.0, disk)).unwrap();
        }
        let fc = st2.disk_forecast(7).unwrap().expect("forecast expected");
        assert!((fc.current_pct - 80.0).abs() < 1e-6);
        assert!((fc.slope_pct_per_day - 2.0).abs() < 1e-3);
        let days = fc.days_until_full.expect("days_until_full expected");
        assert!((days - 10.0).abs() < 1e-2);

        // Flat / shrinking disk -> days_until_full is None
        let dir3 = TempDir::new().unwrap();
        let st3 = Storage::open(&dir3.path().join("sysmon.db")).unwrap();
        for h in 0..=24 {
            let ts = start + h * 3600;
            st3.insert_1m_rollup(&make_row(ts, 10.0, 20.0, 50.0)).unwrap();
        }
        let fc_flat = st3.disk_forecast(7).unwrap().expect("forecast expected");
        assert!(fc_flat.slope_pct_per_day.abs() < 1e-6);
        assert!(fc_flat.days_until_full.is_none());
    }

    #[test]
    fn test_alert_state_mute_and_events() {
        let dir = TempDir::new().unwrap();
        let st = Storage::open(&dir.path().join("sysmon.db")).unwrap();

        assert!(st.get_alert_state("cpu").unwrap().is_none());

        let rec = AlertStateRecord {
            key: "cpu".to_string(),
            active: true,
            breach_since_ts: Some(1000),
            recovery_since_ts: None,
            last_sent_ts: Some(1060),
            muted_until_ts: None,
        };
        st.upsert_alert_state(&rec).unwrap();

        // Mute preserves active & breach_since_ts
        st.mute_alert("cpu", Some(5000)).unwrap();
        let got = st.get_alert_state("cpu").unwrap().unwrap();
        assert!(got.active);
        assert_eq!(got.breach_since_ts, Some(1000));
        assert_eq!(got.muted_until_ts, Some(5000));

        // Mute on non-existent key inserts muted inactive state
        st.mute_alert("ram", Some(9000)).unwrap();
        let ram = st.get_alert_state("ram").unwrap().unwrap();
        assert!(!ram.active);
        assert_eq!(ram.muted_until_ts, Some(9000));

        // Alert events ordered newest first
        st.insert_alert_event(100, "cpu", "breach", Some(95.0), Some(90.0), Some("hot"))
            .unwrap();
        st.insert_alert_event(200, "cpu", "recovery", Some(50.0), Some(90.0), None)
            .unwrap();
        let evs = st.recent_alert_events(10).unwrap();
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0].ts, 200);
        assert_eq!(evs[0].event, "recovery");
        assert_eq!(evs[1].detail.as_deref(), Some("hot"));
    }

    #[test]
    fn test_watches_crud() {
        let dir = TempDir::new().unwrap();
        let st = Storage::open(&dir.path().join("sysmon.db")).unwrap();

        let id1 = st.add_watch(111, "cpu", WatchOp::Gt, 80.0).unwrap();
        let id2 = st.add_watch(111, "ram", WatchOp::Gte, 90.0).unwrap();
        let _id3 = st.add_watch(222, "temp", WatchOp::Lt, 40.0).unwrap();

        assert_eq!(st.list_watches(None).unwrap().len(), 3);
        let w111 = st.list_watches(Some(111)).unwrap();
        assert_eq!(w111.len(), 2);
        assert_eq!(w111[0].op, WatchOp::Gt);
        assert_eq!(w111[1].op, WatchOp::Gte);

        // Wrong chat_id cannot delete watch
        assert!(!st.delete_watch(id1, Some(222)).unwrap());
        assert!(st.delete_watch(id1, Some(111)).unwrap());
        assert!(!st.delete_watch(id1, None).unwrap());

        assert_eq!(st.clear_watches(111).unwrap(), 1);
        assert_eq!(st.list_watches(Some(111)).unwrap().len(), 0);
        assert_eq!(st.list_watches(None).unwrap().len(), 1);
        assert!(id2 > id1);
    }

    #[test]
    fn test_outbox_and_kv_state() {
        let dir = TempDir::new().unwrap();
        let st = Storage::open(&dir.path().join("sysmon.db")).unwrap();

        let id = st
            .enqueue_outbox(42, "<b>Alert</b>", Some(r#"{"inline_keyboard":[]}"#))
            .unwrap();
        let now = Utc::now().timestamp();
        let due = st.due_outbox(now + 10, 10).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, id);
        assert_eq!(due[0].attempts, 0);
        assert_eq!(
            due[0].reply_markup_json.as_deref(),
            Some(r#"{"inline_keyboard":[]}"#)
        );

        // Retry pushes next_attempt_ts into future and increments attempts
        st.mark_outbox_retry(id, now + 600).unwrap();
        assert!(st.due_outbox(now + 10, 10).unwrap().is_empty());
        let due_later = st.due_outbox(now + 600, 10).unwrap();
        assert_eq!(due_later.len(), 1);
        assert_eq!(due_later[0].attempts, 1);

        st.mark_outbox_sent(id).unwrap();
        assert!(st.due_outbox(now + 9999, 10).unwrap().is_empty());

        // KV state
        assert!(st.get_kv("boot_id").unwrap().is_none());
        st.set_kv("boot_id", "abc-123").unwrap();
        assert_eq!(st.get_kv("boot_id").unwrap().as_deref(), Some("abc-123"));
        st.set_kv("boot_id", "def-456").unwrap();
        assert_eq!(st.get_kv("boot_id").unwrap().as_deref(), Some("def-456"));
    }

    #[test]
    fn test_online_backup() {
        let dir = TempDir::new().unwrap();
        let st = Storage::open(&dir.path().join("sysmon.db")).unwrap();
        let now = Utc::now().timestamp();
        st.insert_1m_rollup(&make_row(now, 42.0, 55.0, 66.0)).unwrap();
        st.set_kv("marker", "present").unwrap();

        let backup_path = dir.path().join("backups/sysmon-backup.db");
        let bytes = st.online_backup(&backup_path).unwrap();
        assert!(bytes > 0);
        assert!(backup_path.exists());

        // Open backup and verify contents
        let restored = Storage::open(&backup_path).unwrap();
        assert_eq!(restored.stats().unwrap().raw_rows, 1);
        assert_eq!(restored.get_kv("marker").unwrap().as_deref(), Some("present"));

        // Second backup overwriting existing file also succeeds
        let bytes2 = st.online_backup(&backup_path).unwrap();
        assert!(bytes2 > 0);
    }

    #[test]
    fn test_migrate_v1_if_present_idempotent() {
        let dir = TempDir::new().unwrap();
        let legacy_path = dir.path().join("legacy_v1.db");

        // Create a realistic v1 SQLite database
        {
            let lconn = Connection::open(&legacy_path).unwrap();
            lconn
                .execute_batch(
                    "CREATE TABLE metrics (
                        ts                INTEGER PRIMARY KEY,
                        cpu_load          REAL NOT NULL,
                        temperature       REAL,
                        ram_usage         REAL NOT NULL,
                        disk_usage        REAL NOT NULL,
                        net_sent_total_mb REAL,
                        net_recv_total_mb REAL,
                        net_sent_delta_mb REAL,
                        net_recv_delta_mb REAL,
                        load_avg_1m       REAL,
                        power_w           REAL NOT NULL,
                        interval_wh       REAL,
                        cpu_iowait        REAL,
                        load_avg_5m       REAL,
                        mem_available_mb  REAL,
                        procs_total       INTEGER,
                        open_fds          INTEGER
                    );
                    INSERT INTO metrics VALUES
                        (1700000000, 33.5, 49.0, 44.0, 51.0, 100.0, 200.0, 6.0, 12.0, 0.5, 6.5, 0.1, 1.2, 0.4, 3000.0, 95, 1100),
                        (1700000060, 40.0, NULL, 45.0, 51.1, 106.0, 212.0, 3.0, 6.0, 0.7, 7.0, 0.1, NULL, NULL, NULL, NULL, NULL);",
                )
                .unwrap();
        }

        let st = Storage::open(&dir.path().join("v2.db")).unwrap();
        // Pre-insert one overlapping timestamp to verify INSERT OR IGNORE preserves existing rows
        st.insert_1m_rollup(&make_row(1700000000, 99.0, 88.0, 77.0))
            .unwrap();

        let imported = st.migrate_v1_if_present(&legacy_path).unwrap();
        assert_eq!(imported, 1); // Only 1700000060 inserted; 1700000000 ignored

        let pts = st
            .query_series(MetricKey::Cpu, 1699999900, 1700000200)
            .unwrap();
        assert_eq!(pts.len(), 2);
        assert!((pts[0].value - 99.0).abs() < 1e-6);
        assert!((pts[1].value - 40.0).abs() < 1e-6);

        // Second call is a no-op (idempotent via kv_state)
        let imported_again = st.migrate_v1_if_present(&legacy_path).unwrap();
        assert_eq!(imported_again, 0);
        assert!(st.get_kv(KV_MIGRATED_V1).unwrap().is_some());
    }
}
