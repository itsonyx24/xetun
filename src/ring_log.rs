use chrono::Utc;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LiveTrafficTelemetry {
    pub active_connections: usize,
    pub total_upload: u64,
    pub total_download: u64,
    pub up_bytes_per_sec: u64,
    pub down_bytes_per_sec: u64,
    #[serde(default)]
    pub active_outbounds: Vec<String>,
    #[serde(default)]
    pub outbound_traffic: HashMap<String, [u64; 2]>,
    #[serde(default)]
    pub outbound_speed: HashMap<String, [u64; 2]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppEntry {
    pub process_name: String,
    pub display_name: String,
    pub running: bool,
}

struct SpeedTracker {
    prev_total_up: u64,
    prev_total_down: u64,
    last_tick: Option<Instant>,
}

pub struct RingLogStore {
    entries: RwLock<VecDeque<RequestLogEntry>>,
    seen_ids: RwLock<VecDeque<String>>,
    seen_set: RwLock<HashSet<String>>,
    telemetry: RwLock<LiveTrafficTelemetry>,
    speed_tracker: RwLock<SpeedTracker>,
    pub tx: broadcast::Sender<RequestLogEntry>,
    pub telemetry_tx: broadcast::Sender<LiveTrafficTelemetry>,
}

impl RingLogStore {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(256);
        let (telemetry_tx, _) = broadcast::channel(64);
        Self {
            entries: RwLock::new(VecDeque::with_capacity(MAX_REQUEST_LOGS)),
            seen_ids: RwLock::new(VecDeque::with_capacity(4096)),
            seen_set: RwLock::new(HashSet::with_capacity(4096)),
            telemetry: RwLock::new(LiveTrafficTelemetry::default()),
            speed_tracker: RwLock::new(SpeedTracker {
                prev_total_up: 0,
                prev_total_down: 0,
                last_tick: None,
            }),
            tx,
            telemetry_tx,
        }
    }

    pub async fn update_frame_telemetry(
        &self,
        active_connections: usize,
        upload_total: u64,
        download_total: u64,
        active_outbounds: Vec<String>,
        outbound_deltas: HashMap<String, (u64, u64)>,
    ) {
        let now = Instant::now();
        let (up_bps, down_bps, dt_secs) = {
            let mut st = self.speed_tracker.write().await;
            let res = if let Some(prev_t) = st.last_tick {
                let dt = now.duration_since(prev_t).as_secs_f64();
                if dt >= 0.2 && upload_total >= st.prev_total_up && download_total >= st.prev_total_down {
                    (
                        ((upload_total - st.prev_total_up) as f64 / dt) as u64,
                        ((download_total - st.prev_total_down) as f64 / dt) as u64,
                        dt,
                    )
                } else {
                    (0, 0, dt)
                }
            } else {
                (0, 0, 0.0)
            };
            st.prev_total_up = upload_total;
            st.prev_total_down = download_total;
            st.last_tick = Some(now);
            res
        };

        let snap = {
            let mut tel = self.telemetry.write().await;
            tel.active_connections = active_connections;
            tel.total_upload = upload_total;
            tel.total_download = download_total;
            tel.up_bytes_per_sec = up_bps;
            tel.down_bytes_per_sec = down_bps;
            tel.active_outbounds = active_outbounds;
            tel.outbound_speed.clear();
            for (tag, (du, dd)) in outbound_deltas {
                let slot = tel.outbound_traffic.entry(tag.clone()).or_insert([0, 0]);
                slot[0] = slot[0].saturating_add(du);
                slot[1] = slot[1].saturating_add(dd);
                if dt_secs >= 0.2 && (du > 0 || dd > 0) {
                    tel.outbound_speed.insert(
                        tag,
                        [(du as f64 / dt_secs) as u64, (dd as f64 / dt_secs) as u64],
                    );
                }
            }
            tel.clone()
        };
        let _ = self.telemetry_tx.send(snap);
    }

    pub async fn reset_outbound_traffic(&self, tags: &[String]) {
        let snap = {
            let mut tel = self.telemetry.write().await;
            for tag in tags {
                tel.outbound_traffic.remove(tag);
                tel.outbound_speed.remove(tag);
            }
            tel.clone()
        };
        let _ = self.telemetry_tx.send(snap);
    }

    pub async fn reset_speed(&self) {
        let mut notify = None;
        {
            let mut tel = self.telemetry.write().await;
            let had_activity = tel.active_connections > 0
                || tel.up_bytes_per_sec > 0
                || tel.down_bytes_per_sec > 0
                || !tel.active_outbounds.is_empty()
                || !tel.outbound_speed.is_empty();
            tel.active_connections = 0;
            tel.up_bytes_per_sec = 0;
            tel.down_bytes_per_sec = 0;
            tel.active_outbounds.clear();
            tel.outbound_speed.clear();
            if had_activity {
                notify = Some(tel.clone());
            }
        }
        let mut st = self.speed_tracker.write().await;
        st.last_tick = None;
        if let Some(snap) = notify {
            let _ = self.telemetry_tx.send(snap);
        }
    }

    pub async fn telemetry_snapshot(&self) -> LiveTrafficTelemetry {
        self.telemetry.read().await.clone()
    }

    pub async fn push_connection(&self, entry: RequestLogEntry) {
        {
            let mut set = self.seen_set.write().await;
            if set.contains(&entry.id) {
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
                store.reset_speed().await;
                tokio::time::sleep(std::time::Duration::from_millis(600)).await;
                continue;
            };

            let ws_url = format!("ws://127.0.0.1:{port}/connections");
            match connect_async(&ws_url).await {
                Ok((mut ws_stream, _)) => {
                    let mut prev_conn_bytes: HashMap<String, (u64, u64)> = HashMap::new();
                    let mut last_active_at: HashMap<String, (Instant, u64)> = HashMap::new();
                    let mut initialized = false;

                    while let Some(msg_res) = ws_stream.next().await {
                        if clash_port_rx.read().await.is_none() {
                            store.reset_speed().await;
                            break;
                        }
                        let Ok(msg) = msg_res else {
                            break;
                        };
                        if let Ok(txt) = msg.into_text() {
                            if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                                let up_tot = val["uploadTotal"].as_u64().unwrap_or(0);
                                let dn_tot = val["downloadTotal"].as_u64().unwrap_or(0);
                                let conns_opt = val["connections"].as_array();
                                let now = Instant::now();

                                let mut real_conn_cnt = 0usize;
                                let mut active_outbounds: Vec<String> = Vec::new();
                                let mut outbound_up_dn: HashMap<String, (u64, u64)> = HashMap::new();

                                if let Some(conns) = conns_opt {
                                    let mut next_conn_bytes: HashMap<String, (u64, u64)> =
                                        HashMap::with_capacity(conns.len());
                                    let mut outbound_deltas: HashMap<String, u64> = HashMap::new();

                                    let mut open_proxy_outbounds: HashSet<String> = HashSet::new();

                                    for c in conns {
                                        let Some(cid) = c["id"].as_str() else {
                                            continue;
                                        };
                                        let up = c["upload"].as_u64().unwrap_or(0);
                                        let dn = c["download"].as_u64().unwrap_or(0);
                                        next_conn_bytes.insert(cid.to_string(), (up, dn));

                                        let is_internal_lb_hop = c["rulePayload"]
                                            .as_str()
                                            .map(|s| s.contains("lb-in-") || s.contains("probe-in"))
                                            .unwrap_or(false)
                                            || c["metadata"]["type"]
                                                .as_str()
                                                .map(|s| s.contains("lb-in-") || s.contains("probe-in"))
                                                .unwrap_or(false);
                                        if !is_internal_lb_hop {
                                            real_conn_cnt += 1;
                                        }

                                        let is_probe = c["rulePayload"]
                                            .as_str()
                                            .map(|s| s.contains("probe-in"))
                                            .unwrap_or(false)
                                            || c["metadata"]["type"]
                                                .as_str()
                                                .map(|s| s.contains("probe-in"))
                                                .unwrap_or(false);
                                        if is_probe {
                                            continue;
                                        }

                                        let is_new_conn = !prev_conn_bytes.contains_key(cid);
                                        let (d_up, d_dn) = if initialized {
                                            if let Some(&(pup, pdn)) = prev_conn_bytes.get(cid) {
                                                (up.saturating_sub(pup), dn.saturating_sub(pdn))
                                            } else {
                                                (up, dn)
                                            }
                                        } else {
                                            (0, 0)
                                        };
                                        let delta = d_up + d_dn;

                                        if let Some(chains) = c["chains"].as_array() {
                                            let mut seen_tags: HashSet<String> = HashSet::new();
                                            for out_val in chains {
                                                if let Some(raw_tag) = out_val.as_str() {
                                                    if raw_tag == "direct"
                                                        || raw_tag == "reject"
                                                        || raw_tag == "dns-out"
                                                    {
                                                        continue;
                                                    }
                                                    // Normalize urltest helper tag `lb_xxx-urltest` -> `lb_xxx`
                                                    let norm_tag = raw_tag
                                                        .strip_suffix("-urltest")
                                                        .unwrap_or(raw_tag)
                                                        .to_string();
                                                    if !seen_tags.insert(norm_tag.clone()) {
                                                        continue;
                                                    }
                                                    // Track ANY open proxied connection so Auto-Switch
                                                    // icon color stays solidly lit while apps are connected!
                                                    open_proxy_outbounds.insert(norm_tag.clone());

                                                    if delta > 0 || (initialized && is_new_conn) {
                                                        *outbound_deltas
                                                            .entry(norm_tag.clone())
                                                            .or_insert(0) += delta.max(1);
                                                        if delta > 0 {
                                                            let pair = outbound_up_dn
                                                                .entry(norm_tag)
                                                                .or_insert((0, 0));
                                                            pair.0 += d_up;
                                                            pair.1 += d_dn;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }

                                    prev_conn_bytes = next_conn_bytes;
                                    initialized = true;

                                    for tag in open_proxy_outbounds {
                                        let w = outbound_deltas.get(&tag).copied().unwrap_or(1);
                                        last_active_at.insert(tag, (now, w));
                                    }
                                    for (tag, weight) in outbound_deltas {
                                        last_active_at.insert(tag, (now, weight));
                                    }
                                    // Smooth 5s hold after transfer/close so Split-Cube right-half stays
                                    // solidly lit while browsing and cleanly returns to Grey once idle!
                                    let hold = std::time::Duration::from_millis(5000);
                                    last_active_at.retain(|_, (ts, _)| now.duration_since(*ts) <= hold);

                                    if !last_active_at.is_empty() {
                                        let has_leaf_proxy = last_active_at
                                            .keys()
                                            .any(|k| !k.starts_with("lb_"));
                                        let mut pairs: Vec<(String, u64)> = last_active_at
                                            .iter()
                                            .filter(|(k, _)| !has_leaf_proxy || !k.starts_with("lb_"))
                                            .map(|(k, (_, w))| (k.clone(), *w))
                                            .collect();
                                        pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                                        active_outbounds =
                                            pairs.into_iter().map(|(k, _)| k).collect();
                                    }
                                } else {
                                    prev_conn_bytes.clear();
                                    let hold = std::time::Duration::from_millis(3500);
                                    last_active_at.retain(|_, (ts, _)| now.duration_since(*ts) <= hold);
                                    if !last_active_at.is_empty() {
                                        let mut pairs: Vec<(String, u64)> = last_active_at
                                            .iter()
                                            .map(|(k, (_, w))| (k.clone(), *w))
                                            .collect();
                                        pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                                        active_outbounds =
                                            pairs.into_iter().map(|(k, _)| k).collect();
                                    }
                                    initialized = true;
                                }

                                store
                                    .update_frame_telemetry(
                                        real_conn_cnt,
                                        up_tot,
                                        dn_tot,
                                        active_outbounds,
                                        outbound_up_dn,
                                    )
                                    .await;

                                if let Some(conns) = conns_opt {
                                    for c in conns {
                                        let is_internal_lb_hop = c["rulePayload"]
                                            .as_str()
                                            .map(|s| s.contains("lb-in-") || s.contains("probe-in"))
                                            .unwrap_or(false)
                                            || c["metadata"]["type"]
                                                .as_str()
                                                .map(|s| s.contains("lb-in-") || s.contains("probe-in"))
                                                .unwrap_or(false);
                                        if !is_internal_lb_hop {
                                            if let Some(entry) = parse_clash_connection(c) {
                                                store.push_connection(entry).await;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Err(_) => {
                    store.reset_speed().await;
                    tokio::time::sleep(std::time::Duration::from_millis(700)).await;
                }
            }
        }
    });
}

fn strip_process_user_suffix(raw: &str) -> &str {
    let mut s = raw.trim();
    // Strip trailing ` (<user>)` and optional ` (deleted)` from Linux /proc/<pid>/exe paths
    for _ in 0..2 {
        if let Some(idx) = s.rfind(" (") {
            if s.ends_with(')') {
                s = &s[..idx];
                continue;
            }
        }
        break;
    }
    s
}

fn extract_bracket_first(s: &str, key: &str) -> Option<String> {
    let pos = s.find(key)?;
    let after = &s[pos + key.len()..];
    let end = after.find(']')?;
    let inside = after[..end].trim();
    inside.split_whitespace().next().map(|w| w.to_string())
}

fn format_readable_rule(rule: &str, payload: &str) -> String {
    let raw = if payload.is_empty() {
        rule.to_string()
    } else {
        format!("{rule}: {payload}")
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "final" {
        return "Fallback".to_string();
    }
    if trimmed.contains("inbound=mixed-in") || trimmed.contains("inbound=[mixed-in]") {
        return "Mixed Port".to_string();
    }
    if trimmed.contains("inbound=port-in-") || trimmed.contains("inbound=[port-in-") {
        return "Dedicated Port".to_string();
    }
    if trimmed.contains("process_name=[sing-box xetun") {
        return "Core Bypass".to_string();
    }
    if trimmed.contains("ip_is_private") || trimmed.contains("192.168.0.0/16") || trimmed.contains("127.0.0.0/8") {
        return "LAN / Local Bypass".to_string();
    }
    if let Some(app) = extract_bracket_first(trimmed, "process_name=[") {
        return format!("App: {app}");
    }
    if let Some(app) = trimmed.strip_prefix("process_name=").and_then(|s| s.split_whitespace().next()) {
        return format!("App: {}", app.trim_matches(|c| c == '[' || c == ']'));
    }
    if let Some(dom) = extract_bracket_first(trimmed, "domain_suffix=[")
        .or_else(|| extract_bracket_first(trimmed, "domain=["))
        .or_else(|| extract_bracket_first(trimmed, "domain_keyword=["))
        .or_else(|| extract_bracket_first(trimmed, "domain_regex=["))
    {
        return format!("Domain: {dom}");
    }
    if let Some(ip) = extract_bracket_first(trimmed, "ip_cidr=[") {
        return format!("IP: {ip}");
    }
    if let Some(port) = extract_bracket_first(trimmed, "port=[")
        .or_else(|| extract_bracket_first(trimmed, "port_range=["))
    {
        return format!("Port: {port}");
    }
    if let Some(left) = trimmed.split("=>").next() {
        let clean = left.trim();
        if !clean.is_empty() && clean.len() <= 48 {
            return clean.to_string();
        }
    }
    trimmed.chars().take(48).collect()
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

    let rule = c["rule"].as_str().unwrap_or("");
    let rule_payload = c["rulePayload"].as_str().unwrap_or("");
    let full_rule = format_readable_rule(rule, rule_payload);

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

fn canonicalize_app_id(raw_bin: &str) -> Option<(String, Option<&'static str>)> {
    let lower = raw_bin.trim().to_ascii_lowercase();
    if lower.is_empty()
        || lower.starts_with("kworker")
        || lower.starts_with("irq/")
        || lower == "chrome_crashpad"
        || lower == "chrome-sandbox"
        || lower == "crashhelper"
    {
        return None;
    }

    match lower.as_str() {
        "chrome"
        | "google-chrome"
        | "google-chrome-stable"
        | "google-chrome-beta"
        | "google-chrome-unstable" => Some(("chrome".to_string(), Some("Google Chrome (All Variants)"))),
        "firefox"
        | "firefox-bin"
        | "firefox-esr"
        | "firefox-developer-edition"
        | "firefox-nightly" => Some(("firefox".to_string(), Some("Mozilla Firefox (All Variants)"))),
        "brave" | "brave-browser" | "brave-browser-stable" => {
            Some(("brave".to_string(), Some("Brave Browser (All Variants)")))
        }
        "msedge"
        | "microsoft-edge"
        | "microsoft-edge-stable"
        | "microsoft-edge-beta"
        | "microsoft-edge-dev" => Some(("msedge".to_string(), Some("Microsoft Edge (All Variants)"))),
        "chromium" | "chromium-browser" => {
            Some(("chromium".to_string(), Some("Chromium Browser")))
        }
        "telegram" | "telegram-desktop" => {
            Some(("telegram-desktop".to_string(), Some("Telegram Desktop")))
        }
        _ => Some((raw_bin.trim().to_string(), None)),
    }
}

pub fn discover_linux_apps() -> Vec<AppEntry> {
    #[cfg(target_os = "windows")]
    {
        return discover_windows_apps();
    }

    #[cfg(not(target_os = "windows"))]
    {
    let mut map: BTreeMap<String, AppEntry> = BTreeMap::new();

    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if !s.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let comm_path = entry.path().join("comm");
            if let Ok(comm) = fs::read_to_string(comm_path) {
                if let Some((canon_id, canon_disp)) = canonicalize_app_id(&comm) {
                    map.entry(canon_id.clone())
                        .and_modify(|e| {
                            e.running = true;
                            if let Some(d) = canon_disp {
                                e.display_name = d.to_string();
                            }
                        })
                        .or_insert_with(|| AppEntry {
                            process_name: canon_id.clone(),
                            display_name: canon_disp.unwrap_or(canon_id.as_str()).to_string(),
                            running: true,
                        });
                }
            }
        }
    }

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
                            if let Some((canon_id, canon_disp)) = canonicalize_app_id(&bin) {
                                let final_disp = canon_disp
                                    .map(|s| s.to_string())
                                    .unwrap_or(disp);
                                map.entry(canon_id.clone())
                                    .and_modify(|e| e.display_name = final_disp.clone())
                                    .or_insert(AppEntry {
                                        process_name: canon_id,
                                        display_name: final_disp,
                                        running: false,
                                    });
                            }
                        }
                    }
                }
            }
        }
    }

    let mut list: Vec<AppEntry> = map.into_values().collect();
    list.sort_by(|a, b| {
        b.running
            .cmp(&a.running)
            .then(a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()))
    });
    list
    }
}

#[cfg(target_os = "windows")]
fn discover_windows_apps() -> Vec<AppEntry> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut map: BTreeMap<String, AppEntry> = BTreeMap::new();

    // Pre-populate well-known Windows desktop apps so users can pick them even when closed
    for (exe, disp) in [
        ("chrome.exe", "Google Chrome"),
        ("msedge.exe", "Microsoft Edge"),
        ("firefox.exe", "Mozilla Firefox"),
        ("brave.exe", "Brave Browser"),
        ("opera.exe", "Opera Browser"),
        ("vivaldi.exe", "Vivaldi Browser"),
        ("Telegram.exe", "Telegram Desktop"),
        ("Discord.exe", "Discord"),
        ("Code.exe", "Visual Studio Code"),
        ("Antigravity.exe", "Antigravity"),
        ("Spotify.exe", "Spotify"),
        ("steam.exe", "Steam"),
        ("curl.exe", "cURL"),
        ("git.exe", "Git"),
    ] {
        map.insert(
            exe.to_ascii_lowercase(),
            AppEntry {
                process_name: exe.to_string(),
                display_name: disp.to_string(),
                running: false,
            },
        );
    }

    // Scan live running processes on Windows via `tasklist /FO CSV /NH`
    if let Ok(out) = std::process::Command::new("tasklist")
        .args(["/FO", "CSV", "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let first_col = line.split(',').next().unwrap_or("").trim().trim_matches('"');
                if first_col.is_empty() || !first_col.to_ascii_lowercase().ends_with(".exe") {
                    continue;
                }
                let lower = first_col.to_ascii_lowercase();
                // Skip core Windows system daemons
                if matches!(
                    lower.as_str(),
                    "svchost.exe"
                        | "system"
                        | "smss.exe"
                        | "csrss.exe"
                        | "wininit.exe"
                        | "services.exe"
                        | "lsass.exe"
                        | "dwm.exe"
                        | "conhost.exe"
                        | "tasklist.exe"
                        | "explorer.exe"
                        | "xetun.exe"
                        | "sing-box.exe"
                        | "masterdns-client.exe"
                ) {
                    continue;
                }
                let clean_disp = first_col
                    .strip_suffix(".exe")
                    .or_else(|| first_col.strip_suffix(".EXE"))
                    .unwrap_or(first_col)
                    .to_string();
                map.entry(lower)
                    .and_modify(|e| e.running = true)
                    .or_insert(AppEntry {
                        process_name: first_col.to_string(),
                        display_name: clean_disp,
                        running: true,
                    });
            }
        }
    }

    let mut list: Vec<AppEntry> = map.into_values().collect();
    list.sort_by(|a, b| {
        b.running
            .cmp(&a.running)
            .then(a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()))
    });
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
