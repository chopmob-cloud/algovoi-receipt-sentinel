// AlgoVoi receipt-sentinel cross-validation — Rust implementation
// Usage: cargo run -- ../../vectors

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::Path;

use serde::Deserialize;
use serde_json::Value;

// ── Data types ─────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct Rule {
    alert_code: String,
    error_codes: Vec<String>,
    threshold: usize,
    window_seconds: i64,
}

#[derive(Deserialize)]
struct Event {
    source: String,
    error_code: Option<String>,
    timestamp: i64,
}

#[derive(Deserialize)]
struct ExpectedAlert {
    code: String,
    source: String,
}

#[derive(Deserialize)]
struct Vector {
    #[serde(default)]
    id: String,
    rules: Vec<Rule>,
    events: Vec<Event>,
    expected_alerts: Vec<ExpectedAlert>,
}

#[derive(Debug)]
struct Alert {
    code: String,
    source: String,
    count: usize,
}

// ── Sentinel logic ─────────────────────────────────────────────────────────────

fn replay_vector(v: &Vector) -> Vec<Alert> {
    // windows: (source, rule_index) -> Vec<timestamp>
    let mut windows: HashMap<(String, usize), Vec<i64>> = HashMap::new();
    let mut alerts: Vec<Alert> = Vec::new();

    // Build error_code sets per rule
    let error_code_sets: Vec<std::collections::HashSet<&str>> = v
        .rules
        .iter()
        .map(|r| r.error_codes.iter().map(|s| s.as_str()).collect())
        .collect();

    for event in &v.events {
        let ts = event.timestamp;

        // Success — clear all windows for this source
        if event.error_code.is_none() {
            windows.retain(|(src, _), _| src != &event.source);
            continue;
        }

        let ec = event.error_code.as_deref().unwrap();

        for (idx, rule) in v.rules.iter().enumerate() {
            if !error_code_sets[idx].contains(ec) {
                continue;
            }

            let key = (event.source.clone(), idx);
            let win = windows.entry(key.clone()).or_default();

            // Append
            win.push(ts);

            // Evict strictly older than window
            let cutoff = ts - rule.window_seconds;
            let start = win.partition_point(|&t| t <= cutoff);
            *win = win[start..].to_vec();

            // Check threshold
            if win.len() >= rule.threshold {
                let count = win.len();
                alerts.push(Alert {
                    code: rule.alert_code.clone(),
                    source: event.source.clone(),
                    count,
                });
                windows.remove(&key);
            }
        }
    }

    alerts
}

// ── Runner ─────────────────────────────────────────────────────────────────────

fn run_vectors(dir: &Path) -> (usize, usize) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().map(|x| x == "json").unwrap_or(false))
        .collect();
    entries.sort_by_key(|e| e.path());

    let mut pass = 0;
    let mut total = 0;

    for entry in entries {
        let path = entry.path();
        let data = fs::read_to_string(&path).unwrap();

        // Parse with serde_json Value first to handle optional fields
        let raw: Value = serde_json::from_str(&data).unwrap();
        let v: Vector = serde_json::from_value(raw).unwrap();

        let emitted = replay_vector(&v);
        let name = path.file_name().unwrap().to_string_lossy();

        // Check every expected alert is in emitted
        let matched = v.expected_alerts.iter().all(|want| {
            emitted
                .iter()
                .any(|got| got.code == want.code && got.source == want.source)
        });

        total += 1;
        if matched {
            pass += 1;
            println!("  PASS  {}", name);
        } else {
            let want_str = format_expected(&v.expected_alerts);
            let got_str = format_emitted(&emitted);
            println!("  FAIL  {}  (want={} got={})", name, want_str, got_str);
        }
    }

    (pass, total)
}

fn format_expected(alerts: &[ExpectedAlert]) -> String {
    if alerts.is_empty() {
        return "[]".into();
    }
    let parts: Vec<_> = alerts
        .iter()
        .map(|a| format!("{}@{}", a.code, a.source))
        .collect();
    format!("[{}]", parts.join(","))
}

fn format_emitted(alerts: &[Alert]) -> String {
    if alerts.is_empty() {
        return "[]".into();
    }
    let parts: Vec<_> = alerts
        .iter()
        .map(|a| format!("{}@{}", a.code, a.source))
        .collect();
    format!("[{}]", parts.join(","))
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let vectors_root = args.get(1).map(|s| s.as_str()).unwrap_or("../../vectors");

    println!("AlgoVoi receipt-sentinel — Rust cross-validation");
    println!();

    let (pass, total) = run_vectors(Path::new(vectors_root));

    println!("\nResult: {}/{}", pass, total);
    if pass != total {
        std::process::exit(1);
    }
}
