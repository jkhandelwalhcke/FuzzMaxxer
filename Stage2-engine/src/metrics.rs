use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Default, Clone, Serialize)]
pub struct OracleCounts {
    pub stack: u64,
    pub alloc: u64,
    pub loop_dos: u64,
    pub oom: u64,
    pub info_leak: u64,
    pub signal: u64,
}

#[derive(Debug, Serialize)]
struct Heartbeat<'a> {
    ts: u64,
    engine: &'static str,
    target: &'a str,
    exec_s: f64,
    edges: u64,
    pub total_execs: u64,
    pub corpus_count: usize,
    rss_mb: u64,
    peak_rss_mb: u64,
    oracles: &'a OracleCounts,
    bandit: &'a BTreeMap<String, f64>,
}

pub struct MetricsWriter {
    path: PathBuf,
    target_id: String,
    started_at: Instant,
    last_emit: Instant,
    interval: Duration,
}

impl MetricsWriter {
    pub fn new(path: impl AsRef<Path>, target_id: String) -> Self {
        let now = Instant::now();
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        Self {
            path,
            target_id,
            started_at: now,
            last_emit: now,
            interval: Duration::from_secs(1),
        }
    }

    pub fn maybe_emit(
        &mut self,
        exec_s: f64,
        edges: u64,
        total_execs: u64,
        corpus_count: usize,
        oracles: &OracleCounts,
        bandit_weights: &BTreeMap<String, f64>,
    ) {
        if self.last_emit.elapsed() < self.interval {
            return;
        }
        self.emit_now(
            exec_s,
            edges,
            total_execs,
            corpus_count,
            oracles,
            bandit_weights,
        );
    }

    pub fn emit_now(
        &mut self,
        exec_s: f64,
        edges: u64,
        total_execs: u64,
        corpus_count: usize,
        oracles: &OracleCounts,
        bandit_weights: &BTreeMap<String, f64>,
    ) {
        self.last_emit = Instant::now();
        let safe_exec_s = if exec_s.is_finite() {
            (exec_s * 10.0).round() / 10.0
        } else {
            0.0
        };
        let hb = Heartbeat {
            ts: self.started_at.elapsed().as_secs(),
            engine: "firmfuzz",
            target: &self.target_id,
            exec_s: safe_exec_s,
            edges,
            total_execs,
            corpus_count,
            rss_mb: current_rss_mb(),
            peak_rss_mb: peak_rss_mb(),
            oracles,
            bandit: bandit_weights,
        };
        let Ok(line) = serde_json::to_string(&hb) else {
            return;
        };
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        match OpenOptions::new().create(true).append(true).open(&self.path) {
            Ok(mut f) => {
                if let Err(err) = writeln!(f, "{line}").and_then(|_| f.flush()) {
                    eprintln!("[metrics] failed writing {}: {err}", self.path.display());
                }
            }
            Err(err) => {
                eprintln!("[metrics] failed opening {}: {err}", self.path.display());
            }
        }
    }
}

pub fn current_rss_mb() -> u64 {
    let Ok(statm) = fs::read_to_string("/proc/self/statm") else {
        return 0;
    };
    let rss_pages: u64 = statm
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
    (rss_pages.saturating_mul(page_size)) / (1024 * 1024)
}

pub fn peak_rss_mb() -> u64 {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return current_rss_mb();
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kb: u64 = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if kb > 0 {
                return kb / 1024;
            }
        }
    }
    current_rss_mb()
}

#[derive(Debug, Clone, Serialize)]
pub struct FirstFinding {
    pub elapsed_secs: f64,
    pub execs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BenchmarkSummary {
    pub schema_version: &'static str,
    pub engine: &'static str,
    pub target: String,
    pub setup_secs: f64,
    pub campaign_secs: f64,
    pub total_execs: u64,
    pub exec_s: f64,
    pub edges: u64,
    pub peak_rss_mb: u64,
    pub first_finding: Option<FirstFinding>,
    pub oracles: OracleCounts,
}

impl BenchmarkSummary {
    pub fn write_to(&self, out_root: &Path) -> Result<(), String> {
        let path = out_root.join("benchmark_summary.json");
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("serialize benchmark_summary: {e}"))?;
        fs::write(&path, json).map_err(|e| format!("write {}: {e}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_interval_is_1s_and_emits_additive_fields() {
        let path = std::env::temp_dir().join(format!(
            "firmfuzz_metrics_test_{}.ndjson",
            std::process::id()
        ));
        let _ = fs::remove_file(&path);

        let mut mw = MetricsWriter::new(&path, "httpd_test".to_string());
        assert_eq!(mw.interval, Duration::from_secs(1));

        let oracles = OracleCounts {
            stack: 1,
            alloc: 2,
            ..OracleCounts::default()
        };
        let mut bandit = BTreeMap::new();
        bandit.insert("havoc".to_string(), 0.6);
        bandit.insert("dict".to_string(), 0.2);

        mw.emit_now(123.456, 42, 999, 17, &oracles, &bandit);
        mw.maybe_emit(200.0, 50, 1100, 18, &oracles, &bandit);

        let content = fs::read_to_string(&path).expect("metrics file should exist");
        let _ = fs::remove_file(&path);

        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 1);
        let parsed: serde_json::Value =
            serde_json::from_str(lines[0]).expect("heartbeat line must be valid JSON");

        assert_eq!(parsed["engine"], "firmfuzz");
        assert_eq!(parsed["target"], "httpd_test");
        assert_eq!(parsed["exec_s"], 123.5);
        assert_eq!(parsed["edges"], 42);
        assert_eq!(parsed["total_execs"], 999);
        assert_eq!(parsed["corpus_count"], 17);
        assert!(parsed["ts"].is_u64());
        assert!(parsed["rss_mb"].is_u64());
        assert!(parsed["peak_rss_mb"].is_u64());
        assert_eq!(parsed["oracles"]["stack"], 1);
        assert_eq!(parsed["oracles"]["alloc"], 2);
        assert_eq!(parsed["bandit"]["havoc"], 0.6);
    }
}
