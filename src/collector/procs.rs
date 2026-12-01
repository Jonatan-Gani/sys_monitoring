use crate::models::{ProcessGroup, ProcessInfo};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

#[derive(Debug, Clone, Copy, Default)]
struct PrevProcCounters {
    cpu_ticks: u64,
    read_bytes: u64,
    write_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedProcStat {
    pub pid: u32,
    pub comm: String,
    pub state: char,
    pub utime: u64,
    pub stime: u64,
    pub threads: u32,
    pub starttime: u64,
    pub rss_pages: u64,
}

/// Stateful process sampler that computes accurate per-process CPU% and I/O rates
/// across ticks with zero `sleep()` calls.
pub struct ProcessTracker {
    clk_tck: f64,
    page_size: u64,
    uid_map: HashMap<u32, String>,
    prev: HashMap<(u32, u64), PrevProcCounters>,
}

impl Default for ProcessTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessTracker {
    pub fn new() -> Self {
        let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        let clk_tck = if clk_tck > 0 { clk_tck as f64 } else { 100.0 };

        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page_size = if page_size > 0 { page_size as u64 } else { 4096 };

        let uid_map = fs::read_to_string("/etc/passwd")
            .map(|s| parse_passwd(&s))
            .unwrap_or_default();

        Self {
            clk_tck,
            page_size,
            uid_map,
            prev: HashMap::new(),
        }
    }

    /// Resolve a numeric UID to a username using the cached `/etc/passwd` table.
    pub fn username_for_uid(&self, uid: u32) -> String {
        self.uid_map
            .get(&uid)
            .cloned()
            .unwrap_or_else(|| uid.to_string())
    }

    /// Scan `/proc` and return current `ProcessInfo` list with CPU% and I/O bytes/sec
    /// calculated relative to the previous sample. Automatically prunes exited processes.
    pub fn sample_processes(&mut self, total_mem_bytes: u64, elapsed_secs: f64) -> Vec<ProcessInfo> {
        let Ok(entries) = fs::read_dir("/proc") else {
            return Vec::new();
        };

        let mut next_prev: HashMap<(u32, u64), PrevProcCounters> =
            HashMap::with_capacity(self.prev.len().max(64));
        let mut procs = Vec::with_capacity(self.prev.len().max(64));

        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(pid_str) = fname.to_str() else {
                continue;
            };
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };

            let proc_dir = entry.path();
            let Ok(stat_raw) = fs::read_to_string(proc_dir.join("stat")) else {
                continue;
            };
            let Some(stat) = parse_proc_stat_line(&stat_raw) else {
                continue;
            };

            let uid = fs::metadata(&proc_dir).map(|m| m.uid()).unwrap_or(0);
            let user = self.username_for_uid(uid);

            let cmdline = read_proc_cmdline(&proc_dir, &stat.comm);
            let (read_bytes, write_bytes) = fs::read_to_string(proc_dir.join("io"))
                .ok()
                .map(|s| parse_proc_io(&s))
                .unwrap_or((0, 0));

            let cpu_ticks = stat.utime.saturating_add(stat.stime);
            let key = (pid, stat.starttime);

            let (cpu_pct, read_bps, write_bps) = if elapsed_secs > 0.0 {
                if let Some(prev) = self.prev.get(&key) {
                    let delta_ticks = cpu_ticks.saturating_sub(prev.cpu_ticks);
                    let cpu_secs = delta_ticks as f64 / self.clk_tck;
                    let pct = (cpu_secs / elapsed_secs) * 100.0;
                    let cpu_pct = if pct.is_finite() && pct >= 0.0 {
                        pct
                    } else {
                        0.0
                    };
                    let r_bps =
                        read_bytes.saturating_sub(prev.read_bytes) as f64 / elapsed_secs;
                    let w_bps =
                        write_bytes.saturating_sub(prev.write_bytes) as f64 / elapsed_secs;
                    (cpu_pct, r_bps, w_bps)
                } else {
                    (0.0, 0.0, 0.0)
                }
            } else {
                (0.0, 0.0, 0.0)
            };

            next_prev.insert(
                key,
                PrevProcCounters {
                    cpu_ticks,
                    read_bytes,
                    write_bytes,
                },
            );

            let mem_rss_bytes = stat.rss_pages.saturating_mul(self.page_size);
            let mem_pct = if total_mem_bytes > 0 {
                (mem_rss_bytes as f64 / total_mem_bytes as f64 * 100.0).clamp(0.0, 100.0)
            } else {
                0.0
            };

            procs.push(ProcessInfo {
                pid,
                name: stat.comm,
                cmdline,
                user,
                state: stat.state,
                cpu_pct,
                mem_rss_bytes,
                mem_pct,
                read_bytes_per_sec: read_bps,
                write_bytes_per_sec: write_bps,
                threads: stat.threads,
            });
        }

        self.prev = next_prev;
        procs
    }
}

/// Group processes by executable name (`comm`), summing CPU%, RSS bytes, RAM%, and counting instances.
pub fn group_processes(procs: &[ProcessInfo]) -> Vec<ProcessGroup> {
    let mut map: HashMap<&str, ProcessGroup> = HashMap::new();

    for p in procs {
        let entry = map
            .entry(p.name.as_str())
            .or_insert_with(|| ProcessGroup {
                name: p.name.clone(),
                count: 0,
                cpu_pct: 0.0,
                mem_rss_bytes: 0,
                mem_pct: 0.0,
            });
        entry.count += 1;
        entry.cpu_pct += p.cpu_pct;
        entry.mem_rss_bytes = entry.mem_rss_bytes.saturating_add(p.mem_rss_bytes);
        entry.mem_pct += p.mem_pct;
    }

    map.into_values().collect()
}

/// Parse `/proc/<pid>/stat` safely even when `comm` contains spaces or parentheses.
pub(crate) fn parse_proc_stat_line(content: &str) -> Option<ParsedProcStat> {
    let open = content.find('(')?;
    let close = content.rfind(')')?;
    if close <= open {
        return None;
    }

    let pid = content[..open].trim().parse::<u32>().ok()?;
    let comm = content[open + 1..close].to_string();
    let rest = content.get(close + 1..)?;
    let fields: Vec<&str> = rest.split_whitespace().collect();

    // After "(comm)", fields[0] is field 3 (state) in proc(5):
    // 0=state, 11=utime, 12=stime, 17=num_threads, 19=starttime, 21=rss
    if fields.len() < 22 {
        return None;
    }

    let state = fields[0].chars().next().unwrap_or('?');
    let utime = fields[11].parse::<u64>().ok()?;
    let stime = fields[12].parse::<u64>().ok()?;
    let threads = fields[17].parse::<u32>().unwrap_or(1);
    let starttime = fields[19].parse::<u64>().ok()?;
    let rss_pages = fields[21].parse::<i64>().unwrap_or(0).max(0) as u64;

    Some(ParsedProcStat {
        pid,
        comm,
        state,
        utime,
        stime,
        threads,
        starttime,
        rss_pages,
    })
}

/// Parse `/proc/<pid>/io` extracting `(read_bytes, write_bytes)`.
pub(crate) fn parse_proc_io(content: &str) -> (u64, u64) {
    let mut read_bytes = 0u64;
    let mut write_bytes = 0u64;

    for line in content.lines() {
        if let Some((k, v)) = line.split_once(':') {
            match k.trim() {
                "read_bytes" => {
                    if let Ok(n) = v.trim().parse::<u64>() {
                        read_bytes = n;
                    }
                }
                "write_bytes" => {
                    if let Ok(n) = v.trim().parse::<u64>() {
                        write_bytes = n;
                    }
                }
                _ => {}
            }
        }
    }

    (read_bytes, write_bytes)
}

/// Parse `/etc/passwd` mapping `uid -> username`.
pub(crate) fn parse_passwd(content: &str) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split(':');
        let (Some(user), Some(_pw), Some(uid_str)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if let Ok(uid) = uid_str.parse::<u32>() {
            map.entry(uid).or_insert_with(|| user.to_string());
        }
    }
    map
}

fn read_proc_cmdline(proc_dir: &Path, comm: &str) -> String {
    let Ok(bytes) = fs::read(proc_dir.join("cmdline")) else {
        return format!("[{comm}]");
    };
    if bytes.is_empty() {
        return format!("[{comm}]");
    }
    let mut out = String::with_capacity(bytes.len().min(256));
    for &b in bytes.iter().take(512) {
        if b == 0 {
            if !out.ends_with(' ') && !out.is_empty() {
                out.push(' ');
            }
        } else if b.is_ascii_graphic() || b == b' ' {
            out.push(b as char);
        }
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        format!("[{comm}]")
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_proc_stat_line_with_spaces_and_parens() {
        // Real Linux /proc/<pid>/stat line with tricky comm containing spaces and parens
        let line = "4242 (my (weird) app) S 1 4242 4242 0 -1 4194304 100 0 0 0 150 50 0 0 20 0 4 0 987654 12345678 1024 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0";
        let p = parse_proc_stat_line(line).expect("parsed");
        assert_eq!(p.pid, 4242);
        assert_eq!(p.comm, "my (weird) app");
        assert_eq!(p.state, 'S');
        assert_eq!(p.utime, 150);
        assert_eq!(p.stime, 50);
        assert_eq!(p.threads, 4);
        assert_eq!(p.starttime, 987654);
        assert_eq!(p.rss_pages, 1024);
    }

    #[test]
    fn test_parse_proc_io() {
        let io = "\
rchar: 999999
wchar: 888888
syscr: 100
syscw: 50
read_bytes: 409600
write_bytes: 819200
cancelled_write_bytes: 0
";
        assert_eq!(parse_proc_io(io), (409600, 819200));
    }

    #[test]
    fn test_parse_passwd() {
        let passwd = "\
root:x:0:0:root:/root:/bin/bash
ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash
# comment
malformed_line
";
        let map = parse_passwd(passwd);
        assert_eq!(map.get(&0).map(String::as_str), Some("root"));
        assert_eq!(map.get(&1000).map(String::as_str), Some("ubuntu"));
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn test_group_processes() {
        let procs = vec![
            ProcessInfo {
                pid: 10,
                name: "node".into(),
                cmdline: "node server.js".into(),
                user: "ubuntu".into(),
                state: 'S',
                cpu_pct: 12.5,
                mem_rss_bytes: 100_000_000,
                mem_pct: 1.0,
                read_bytes_per_sec: 0.0,
                write_bytes_per_sec: 0.0,
                threads: 4,
            },
            ProcessInfo {
                pid: 11,
                name: "node".into(),
                cmdline: "node worker.js".into(),
                user: "ubuntu".into(),
                state: 'R',
                cpu_pct: 25.0,
                mem_rss_bytes: 200_000_000,
                mem_pct: 2.0,
                read_bytes_per_sec: 0.0,
                write_bytes_per_sec: 0.0,
                threads: 2,
            },
            ProcessInfo {
                pid: 20,
                name: "sshd".into(),
                cmdline: "sshd: ubuntu".into(),
                user: "root".into(),
                state: 'S',
                cpu_pct: 0.5,
                mem_rss_bytes: 10_000_000,
                mem_pct: 0.1,
                read_bytes_per_sec: 0.0,
                write_bytes_per_sec: 0.0,
                threads: 1,
            },
        ];

        let mut groups = group_processes(&procs);
        groups.sort_by(|a, b| b.mem_rss_bytes.cmp(&a.mem_rss_bytes));
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].name, "node");
        assert_eq!(groups[0].count, 2);
        assert!((groups[0].cpu_pct - 37.5).abs() < 1e-6);
        assert_eq!(groups[0].mem_rss_bytes, 300_000_000);
        assert!((groups[0].mem_pct - 3.0).abs() < 1e-6);

        assert_eq!(groups[1].name, "sshd");
        assert_eq!(groups[1].count, 1);
    }
}
