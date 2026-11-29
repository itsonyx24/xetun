use chrono::Utc;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::{broadcast, RwLock};
use tokio_tungstenite::connect_async;

pub const MAX_REQUEST_LOGS: usize = 1000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestLogEntry {
    pub id: String,
    pub timestamp: String,
    pub process_name: String,
    pub process_path: String,
    pub host: String,
    pub dst_ip: String,
    pub dst_port: String,
    pub network: String,
    pub rule: String,
    pub outbound: String,
    pub upload: u64,
    pub download: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppEntry {
    pub process_name: String,
    pub display_name: String,
    pub running: bool,
}

pub struct RingLogStore {
    entries: RwLock<VecDeque<RequestLogEntry>>,
    seen_ids: RwLock<VecDeque<String>>,
    seen_set: RwLock<HashSet<String>>,
    pub tx: broadcast::Sender<RequestLogEntry>,
}

impl RingLogStore {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(256);
        Self {
            entries: RwLock::new(VecDeque::with_capacity(MAX_REQUEST_LOGS)),
            seen_ids: RwLock::new(VecDeque::with_capacity(4096)),
            seen_set: RwLock::new(HashSet::with_capacity(4096)),
            tx,
        }
    }

    pub async fn push_connection(&self, entry: RequestLogEntry) {
        {
            let mut set = self.seen_set.write().await;
            if set.contains(&entry.id) {
                // Update existing entry traffic stats if still in ring buffer
                let mut entries = self.entries.write().await;
                if let Some(existing) = entries.iter_mut().find(|e| e.id == entry.id) {
                    existing.upload = entry.upload;
                    existing.download = entry.download;
                }
                return;
            }
            set.insert(entry.id.clone());
            let mut ids = self.seen_ids.write().await;
            ids.push_back(entry.id.clone());
            if ids.len() > 4000 {
                if let Some(old) = ids.pop_front() {
                    set.remove(&old);
                }
            }
        }

        {
            let mut entries = self.entries.write().await;
            if entries.len() >= MAX_REQUEST_LOGS {
                entries.pop_back();
            }
            entries.push_front(entry.clone());
        }

        let _ = self.tx.send(entry);
    }

    pub async fn snapshot(&self) -> Vec<RequestLogEntry> {
        self.entries.read().await.iter().cloned().collect()
    }

    pub async fn clear(&self) {
        self.entries.write().await.clear();
        self.seen_ids.write().await.clear();
        self.seen_set.write().await.clear();
    }
}

pub fn spawn_clash_collector(store: Arc<RingLogStore>, clash_port_rx: Arc<RwLock<Option<u16>>>) {
    tokio::spawn(async move {
        loop {
            let port_opt = *clash_port_rx.read().await;
            let Some(port) = port_opt else {
                tokio::time::sleep(std::time::Duration::from_millis(600)).await;
                continue;
            };

            let ws_url = format!("ws://127.0.0.1:{port}/connections");
            match connect_async(&ws_url).await {
                Ok((mut ws_stream, _)) => {
                    while let Some(msg_res) = ws_stream.next().await {
                        // Stop collecting if daemon switched to Direct (None)
                        if clash_port_rx.read().await.is_none() {
                            break;
                        }
                        let Ok(msg) = msg_res else {
                            break;
                        };
                        if let Ok(txt) = msg.into_text() {
                            if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                                if let Some(conns) = val["connections"].as_array() {
                                    for c in conns {
                                        if let Some(entry) = parse_clash_connection(c) {
                                            store.push_connection(entry).await;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_millis(700)).await;
                }
            }
        }
    });
}

fn strip_process_user_suffix(raw: &str) -> &str {
    // sing-box formats processPath in Clash API as "/usr/bin/curl (hash)"
    if let Some(idx) = raw.rfind(" (") {
        if raw.ends_with(')') {
            return &raw[..idx];
        }
    }
    raw
}

fn parse_clash_connection(c: &Value) -> Option<RequestLogEntry> {
    let id = c["id"].as_str()?.to_string();
    let meta = &c["metadata"];

    let raw_proc_path = meta["processPath"].as_str().unwrap_or("");
    let process_path = strip_process_user_suffix(raw_proc_path).to_string();
    let process_name = if !process_path.is_empty() {
        Path::new(&process_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string()
    } else {
        strip_process_user_suffix(meta["process"].as_str().unwrap_or("")).to_string()
    };

    let host = meta["host"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| meta["sniffHost"].as_str().filter(|s| !s.is_empty()))
        .unwrap_or("")
        .to_string();

    let dst_ip = meta["destinationIP"].as_str().unwrap_or("").to_string();
    let dst_port = meta["destinationPort"].as_str().unwrap_or("").to_string();
    let network = meta["network"].as_str().unwrap_or("tcp").to_string();

    let rule = c["rule"].as_str().unwrap_or("").to_string();
    let rule_payload = c["rulePayload"].as_str().unwrap_or("");
    let full_rule = if rule_payload.is_empty() {
        rule
    } else {
        format!("{rule}: {rule_payload}")
    };

    let outbound = c["chains"]
        .as_array()
        .and_then(|arr| arr.first())
        .and_then(|v| v.as_str())
        .unwrap_or("direct")
        .to_string();

    Some(RequestLogEntry {
        id,
        timestamp: Utc::now().format("%H:%M:%S").to_string(),
        process_name,
        process_path,
        host,
        dst_ip,
        dst_port,
        network,
        rule: full_rule,
        outbound,
        upload: c["upload"].as_u64().unwrap_or(0),
        download: c["download"].as_u64().unwrap_or(0),
    })
}

/// Discover running Linux processes + installed desktop apps for easy per-app rule selection.
pub fn discover_linux_apps() -> Vec<AppEntry> {
    let mut map: BTreeMap<String, AppEntry> = BTreeMap::new();

    // 1. Scan /proc for currently running processes
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if !s.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let comm_path = entry.path().join("comm");
            if let Ok(comm) = fs::read_to_string(comm_path) {
                let proc_name = comm.trim().to_string();
                if proc_name.is_empty()
                    || proc_name.starts_with("kworker")
                    || proc_name.starts_with("irq/")
                {
                    continue;
                }
                map.entry(proc_name.clone()).or_insert_with(|| AppEntry {
                    process_name: proc_name.clone(),
                    display_name: proc_name,
                    running: true,
                });
            }
        }
    }

    // 2. Scan .desktop files for installed GUI apps
    let mut dirs_to_scan = vec![Path::new("/usr/share/applications").to_path_buf()];
    if let Some(data_dir) = dirs::data_dir() {
        dirs_to_scan.push(data_dir.join("applications"));
    }

    for dir in dirs_to_scan {
        if let Ok(files) = fs::read_dir(dir) {
            for f in files.flatten() {
                let path = f.path();
                if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                    continue;
                }
                if let Ok(content) = fs::read_to_string(&path) {
                    let mut app_name = None;
                    let mut exec_bin = None;
                    let mut no_display = false;
                    for line in content.lines() {
                        if line.starts_with("NoDisplay=true") {
                            no_display = true;
                        } else if app_name.is_none() && line.starts_with("Name=") {
                            app_name = Some(line.trim_start_matches("Name=").trim().to_string());
                        } else if exec_bin.is_none() && line.starts_with("Exec=") {
                            let raw_exec = line.trim_start_matches("Exec=").trim();
                            let first_tok = raw_exec.split_whitespace().next().unwrap_or("");
                            if let Some(bin) = Path::new(first_tok).file_name().and_then(|x| x.to_str())
                            {
                                let clean = bin.trim_matches('"');
                                if !clean.is_empty() && clean != "env" {
                                    exec_bin = Some(clean.to_string());
                                }
                            }
                        }
                    }
                    if !no_display {
                        if let (Some(disp), Some(bin)) = (app_name, exec_bin) {
                            map.entry(bin.clone())
                                .and_modify(|e| e.display_name = disp.clone())
                                .or_insert(AppEntry {
                                    process_name: bin,
                                    display_name: disp,
                                    running: false,
                                });
                        }
                    }
                }
            }
        }
    }

    let mut list: Vec<AppEntry> = map.into_values().collect();
    list.sort_by(|a, b| b.running.cmp(&a.running).then(a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase())));
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ring_buffer_caps_at_1000_entries() {
        let store = RingLogStore::new();
        for i in 0..1250 {
            store
                .push_connection(RequestLogEntry {
                    id: format!("conn_{i}"),
                    timestamp: "12:00:00".into(),
                    process_name: "firefox".into(),
                    process_path: "/usr/bin/firefox".into(),
                    host: "example.com".into(),
                    dst_ip: "93.184.216.34".into(),
                    dst_port: "443".into(),
                    network: "tcp".into(),
                    rule: "final".into(),
                    outbound: "direct".into(),
                    upload: 0,
                    download: 0,
                })
                .await;
        }
        let snap = store.snapshot().await;
        assert_eq!(snap.len(), MAX_REQUEST_LOGS);
        assert_eq!(snap.first().unwrap().id, "conn_1249");
        assert_eq!(snap.last().unwrap().id, "conn_250");
    }
}
