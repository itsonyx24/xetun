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
const ACTIVE_OUTBOUND_HOLD_MS: u64 = 3000;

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
    active_pulse: std::sync::Mutex<HashMap<String, (Instant, u64)>>,
    pub tx: broadcast::Sender<RequestLogEntry>,
    pub telemetry_tx: broadcast::Sender<LiveTrafficTelemetry>,
}

impl RingLogStore {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(1024);
        let (telemetry_tx, _) = broadcast::channel(512);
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
            active_pulse: std::sync::Mutex::new(HashMap::new()),
            tx,
            telemetry_tx,
        }
    }

    fn compute_active_list(map: &mut HashMap<String, (Instant, u64)>, now: Instant) -> Vec<String> {
        let hold = std::time::Duration::from_millis(ACTIVE_OUTBOUND_HOLD_MS);
        map.retain(|_, (ts, _)| now.duration_since(*ts) <= hold);
        if map.is_empty() {
            return Vec::new();
        }
        let has_leaf_proxy = map.keys().any(|k| !k.starts_with("lb_"));
        let mut pairs: Vec<(String, Instant, u64)> = map
            .iter()
            .filter(|(k, _)| !has_leaf_proxy || !k.starts_with("lb_"))
            .map(|(k, (ts, w))| (k.clone(), *ts, *w))
            .collect();
        // Order by most-recent activity first (then transfer weight), so the latest 5 unique colors are always used
        pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2)).then_with(|| a.0.cmp(&b.0)));
        pairs.into_iter().map(|(k, _, _)| k).collect()
    }

    /// Instantly pulse an outbound tag directly from real-time `sing-box` logs
    /// (catches fast <1s requests that close between Clash WebSocket snapshots!).
    pub fn record_log_outbound_pulse(&self, tag: String) {
        let now = Instant::now();
        let next_active = {
            let mut map = self.active_pulse.lock().unwrap();
            let prev_w = map.get(&tag).map(|(_, w)| *w).unwrap_or(0);
            map.insert(tag, (now, prev_w.max(1)));
            Self::compute_active_list(&mut map, now)
        };
        if let Ok(mut tel) = self.telemetry.try_write() {
            if tel.active_outbounds != next_active {
                tel.active_outbounds = next_active;
                let _ = self.telemetry_tx.send(tel.clone());
            }
        }
    }

    pub fn merge_and_prune_active_outbounds(
        &self,
        deltas: HashMap<String, u64>,
        now: Instant,
    ) -> Vec<String> {
        let mut map = self.active_pulse.lock().unwrap();
        for (tag, weight) in deltas {
            map.insert(tag, (now, weight));
        }
        Self::compute_active_list(&mut map, now)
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
        self.active_pulse.lock().unwrap().clear();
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
                    let mut initialized = false;

                    while let Some(msg_res) = ws_stream.next().await {
                        if *clash_port_rx.read().await != Some(port) {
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
                                let mut outbound_up_dn: HashMap<String, (u64, u64)> = HashMap::new();
                                let mut outbound_deltas: HashMap<String, u64> = HashMap::new();

                                if let Some(conns) = conns_opt {
                                    let mut next_conn_bytes: HashMap<String, (u64, u64)> =
                                        HashMap::with_capacity(conns.len());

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

                                        if delta > 0 || (initialized && is_new_conn) {
                                            if let Some(chains) = c["chains"].as_array() {
                                                let mut seen_tags: HashSet<String> = HashSet::new();
                                                for out_val in chains {
                                                    if let Some(raw_tag) = out_val.as_str() {
                                                        if raw_tag == "direct"
                                                            || raw_tag == "reject"
                                                            || raw_tag == "dns-out"
                                                            || raw_tag == "dns-auto-urltest"
                                                        {
                                                            continue;
                                                        }
                                                        let norm_tag = raw_tag
                                                            .strip_suffix("-urltest")
                                                            .unwrap_or(raw_tag)
                                                            .to_string();
                                                        if !seen_tags.insert(norm_tag.clone()) {
                                                            continue;
                                                        }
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
                                } else {
                                    prev_conn_bytes.clear();
                                    initialized = true;
                                }

                                // Strictly 3.0s hold after real data transfer or new outbound connection!
                                let active_outbounds =
                                    store.merge_and_prune_active_outbounds(outbound_deltas, now);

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
    let raw_process_name = if !process_path.is_empty() {
        Path::new(&process_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string()
    } else {
        strip_process_user_suffix(meta["process"].as_str().unwrap_or("")).to_string()
    };
    let process_name = match resolve_canonical_app(
        &raw_process_name,
        if process_path.is_empty() {
            None
        } else {
            Some(process_path.as_str())
        },
    ) {
        Some((canon_id, Some(_))) => canon_id,
        _ => raw_process_name,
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

/// Strip `.AppImage` / `.appimage`, AppImageLauncher hex hashes (`_<16..64 hex>`),
/// architecture tags (`-linux-x86_64`, `-amd64`, `-arm64`), and trailing version numbers (`-2.4.1`)
/// so AppImage desktop entries collapse into clean, stable canonical app names.
pub fn normalize_appimage_stem(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    let lower_check = trimmed.to_ascii_lowercase();
    if !lower_check.ends_with(".appimage") {
        return None;
    }
    let mut s = &trimmed[..trimmed.len() - ".appimage".len()];

    loop {
        let mut changed = false;

        // 1. Strip trailing `_<16..64 hex chars>` added by AppImageLauncher / appimagekit
        if let Some(pos) = s.rfind('_') {
            let tail = &s[pos + 1..];
            if (16..=64).contains(&tail.len()) && tail.chars().all(|c| c.is_ascii_hexdigit()) && pos > 0 {
                s = &s[..pos];
                continue;
            }
        }

        // 2. Strip trailing arch / OS / packaging suffixes
        let sl = s.to_ascii_lowercase();
        for suf in [
            "-x86_64",
            "_x86_64",
            "-x86-64",
            "-amd64",
            "_amd64",
            "-aarch64",
            "_aarch64",
            "-arm64",
            "_arm64",
            "-x64",
            "_x64",
            "-linux",
            "_linux",
            "-gnu",
            "-musl",
            "-appimage",
            "_appimage",
        ] {
            if sl.ends_with(suf) && s.len() > suf.len() {
                s = &s[..s.len() - suf.len()];
                changed = true;
                break;
            }
        }
        if changed {
            continue;
        }

        // 3. Strip trailing version token like `-0.1.1` or `_v2.4.1`
        if let Some(pos) = s.rfind(['-', '_']) {
            let tail = &s[pos + 1..];
            let ver = tail.strip_prefix('v').or_else(|| tail.strip_prefix('V')).unwrap_or(tail);
            if pos > 0
                && !ver.is_empty()
                && ver.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
                && ver
                    .chars()
                    .all(|c| c.is_ascii_digit() || matches!(c, '.' | '-' | 'a'..='z' | 'A'..='Z'))
                && ver.chars().any(|c| c == '.' || ver.chars().all(|d| d.is_ascii_digit()))
            {
                s = &s[..pos];
                changed = true;
            }
        }

        if !changed {
            break;
        }
    }

    let cleaned = s.trim_matches(['-', '_', ' ']).to_ascii_lowercase();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn is_ignored_background_or_helper_process(lower_name: &str) -> bool {
    if lower_name.is_empty() {
        return true;
    }
    for prefix in [
        "kworker",
        "ksoftirqd",
        "kthreadd",
        "khugepaged",
        "kswapd",
        "kauditd",
        "migration/",
        "rcu_",
        "watchdog/",
        "cpuhp/",
        "irq/",
        "scsi_",
        "jbd2/",
        "ext4-",
        "systemd",
        "dbus-broker",
        "xdg-desktop-portal",
        "xdg-document-portal",
        "xdg-permission-",
        "at-spi",
        "pipewire",
        "plasmashell",
        "startplasma",
        "kwin_",
        "kded",
        "kglobalaccel",
        "kactivitymanage",
        "org_kde_",
        "gsd-",
        "gvfs",
        "memfd:runtime",
        "xetun-linux",
        "xetun-windows",
    ] {
        if lower_name.starts_with(prefix) {
            return true;
        }
    }

    matches!(
        lower_name,
        "xetun"
            | "xetun.exe"
            | "sing-box"
            | "sing-box.exe"
            | "masterdns-client"
            | "masterdns-client.exe"
            | "binfmt-bypass"
            | "appimagelauncherd"
            | "appimagelauncher"
            | "appimagelaunche"
            | "flatpak-session-helper"
            | "flatpak-session"
            | "bwrap"
            | "chrome_crashpad"
            | "chrome_crashpad_handler"
            | "chrome_crashpad_handler.exe"
            | "crashpad_handler"
            | "crashpad_handler.exe"
            | "chrome-sandbox"
            | "crashhelper"
            | "crashhelper.exe"
            | "nacl_helper"
            | "fsnotifier"
            | "fsnotifier64"
            | "fsnotifier.exe"
            | "jetbrainsd"
            | "jetbrainsd.exe"
            | "dbus-daemon"
            | "dconf-service"
            | "wireplumber"
            | "pulseaudio"
            | "p11-kit-server"
            | "keyboxd"
            | "gpg-agent"
            | "ssh-agent"
            | "xorg"
            | "xwayland"
            | "gmenudbusmenuproxy"
            | "gmenudbusmenupr"
            | "xembedsniproxy"
            | "xsettingsd"
            | "knighttimed"
            | "gnome-shell"
            | "mutter"
            | "polkitd"
            | "rtkit-daemon"
            | "upowerd"
            | "udisksd"
            | "accounts-daemon"
            | "avahi-daemon"
            | "bluetoothd"
            | "colord"
            | "cupsd"
            | "networkmanager"
            | "wpa_supplicant"
            | "modemmanager"
    )
}

fn infer_suite_from_exe_path(exe_path: &str) -> Option<(&'static str, &'static str)> {
    let lp = exe_path.to_ascii_lowercase();

    // OpenCode (Desktop AppImage `/tmp/.mount_openco*`, `~/.config/ai.opencode.desktop/cli/...`, `~/.cache/opencode/...`)
    if lp.contains("ai.opencode")
        || lp.contains("/.mount_openco")
        || lp.contains("/opencode/bin/opencode-")
        || lp.contains("\\opencode\\")
    {
        return Some(("opencode", "OpenCode"));
    }
    // Antigravity (`~/.Antigravity-x64/resources/bin/language_server`, `Antigravity/antigravity-app`)
    if lp.contains("/.antigravity")
        || lp.contains("/antigravity/")
        || lp.contains("/antigravity-x64/")
        || lp.contains("\\antigravity\\")
        || lp.contains("/.mount_antigr")
    {
        return Some(("antigravity", "Antigravity"));
    }
    // Cursor AI IDE
    if lp.contains("/.cursor/")
        || lp.contains("/cursor/")
        || lp.contains("\\cursor\\")
        || lp.contains("/.mount_cursor")
    {
        return Some(("cursor", "Cursor"));
    }
    // Windsurf AI IDE
    if lp.contains("/.windsurf")
        || lp.contains("/windsurf/")
        || lp.contains("\\windsurf\\")
        || lp.contains("/.mount_windsu")
    {
        return Some(("windsurf", "Windsurf"));
    }
    // Visual Studio Code & VSCodium
    if lp.contains("/microsoft vs code")
        || lp.contains("\\microsoft vs code")
        || lp.contains("/usr/share/code/")
        || lp.contains("/usr/share/code-insiders/")
        || lp.contains("/usr/share/code-oss/")
        || lp.contains("/visual-studio-code")
        || lp.contains("/.vscode/")
        || lp.contains("/.vscode-insiders/")
        || lp.contains("\\.vscode\\")
    {
        return Some(("code", "Visual Studio Code"));
    }
    if lp.contains("/vscodium/")
        || lp.contains("\\vscodium\\")
        || lp.contains("/usr/share/codium/")
    {
        return Some(("codium", "VSCodium"));
    }
    // Claude Desktop
    if lp.contains("/claude-desktop/")
        || lp.contains("/.claude-desktop/")
        || lp.contains("\\anthropicclaude\\")
        || lp.contains("/.mount_claude")
    {
        return Some(("claude", "Claude"));
    }
    // JetBrains IDEs & Android Studio (bundled `jbr/bin/java` & helpers!)
    for (needle, id, label) in [
        ("phpstorm", "phpstorm", "JetBrains PhpStorm"),
        ("pycharm", "pycharm", "JetBrains PyCharm"),
        ("webstorm", "webstorm", "JetBrains WebStorm"),
        ("goland", "goland", "JetBrains GoLand"),
        ("clion", "clion", "JetBrains CLion"),
        ("rustrover", "rustrover", "JetBrains RustRover"),
        ("datagrip", "datagrip", "JetBrains DataGrip"),
        ("rider", "rider", "JetBrains Rider"),
        ("intellij", "idea", "IntelliJ IDEA"),
        ("idea-iu", "idea", "IntelliJ IDEA"),
        ("idea-ic", "idea", "IntelliJ IDEA"),
        ("android-studio", "android-studio", "Android Studio"),
        ("android studio", "android-studio", "Android Studio"),
    ] {
        if lp.contains(needle) {
            return Some((id, label));
        }
    }
    // DBeaver (bundled `jre/bin/java` inside `.dbeaver` / `DBeaver`)
    if lp.contains("/.dbeaver/")
        || lp.contains("/dbeaver/")
        || lp.contains("\\dbeaver\\")
    {
        return Some(("dbeaver", "DBeaver"));
    }
    // Telegram helpers (`TelegramHelpers/TelegramWidgetHelper`)
    if lp.contains("/telegram/")
        || lp.contains("/telegramhelpers/")
        || lp.contains("\\telegram desktop\\")
    {
        return Some(("telegram-desktop", "Telegram Desktop"));
    }
    // Discord / Vesktop
    if lp.contains("/discord/")
        || lp.contains("/discordptb/")
        || lp.contains("/discordcanary/")
        || lp.contains("\\discord\\")
        || lp.contains("/vesktop/")
        || lp.contains("\\vesktop\\")
    {
        return Some(("discord", "Discord"));
    }
    // Obsidian AppImage / install dir
    if lp.contains("/obsidian/")
        || lp.contains("\\obsidian\\")
        || lp.contains("/.mount_obsidi")
    {
        return Some(("obsidian", "Obsidian"));
    }

    None
}

pub fn resolve_canonical_app(
    raw_bin: &str,
    exe_path: Option<&str>,
) -> Option<(String, Option<&'static str>)> {
    let trimmed = raw_bin
        .trim()
        .trim_end_matches(" (deleted)")
        .trim_matches('"')
        .trim_matches('\'');

    let base_token = normalize_appimage_stem(trimmed).unwrap_or_else(|| trimmed.to_string());
    let lower = base_token.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);

    // First check path-scoped multi-process suites (e.g. bundled `jbr/bin/java`, `language_server`,
    // `TelegramWidgetHelper`, or AppImage `/tmp/.mount_openco*/ai.opencode`) before generic checks,
    // while still ignoring crashpad/fsnotifier noise.
    if is_ignored_background_or_helper_process(&lower)
        || is_ignored_background_or_helper_process(stem)
    {
        return None;
    }

    if let Some(ep) = exe_path {
        let ep_clean = ep.trim_end_matches(" (deleted)");
        if let Some((suite_id, suite_disp)) = infer_suite_from_exe_path(ep_clean) {
            return Some((suite_id.to_string(), Some(suite_disp)));
        }
    }

    match stem {
        // Browsers
        "chrome"
        | "google-chrome"
        | "google-chrome-stable"
        | "google-chrome-beta"
        | "google-chrome-unstable" => {
            Some(("chrome".to_string(), Some("Google Chrome (All Variants)")))
        }
        "firefox"
        | "firefox-bin"
        | "firefox-esr"
        | "firefox-developer-edition"
        | "firefox-nightly" => Some((
            "firefox".to_string(),
            Some("Mozilla Firefox (All Variants)"),
        )),
        "brave" | "brave-browser" | "brave-browser-stable" | "brave-browser-beta" => {
            Some(("brave".to_string(), Some("Brave Browser (All Variants)")))
        }
        "msedge"
        | "microsoft-edge"
        | "microsoft-edge-stable"
        | "microsoft-edge-beta"
        | "microsoft-edge-dev" => Some((
            "msedge".to_string(),
            Some("Microsoft Edge (All Variants)"),
        )),
        "chromium" | "chromium-browser" => {
            Some(("chromium".to_string(), Some("Chromium Browser")))
        }
        "opera" | "opera-beta" | "opera-developer" => {
            Some(("opera".to_string(), Some("Opera Browser")))
        }
        "vivaldi" | "vivaldi-bin" | "vivaldi-stable" | "vivaldi-snapshot" => {
            Some(("vivaldi".to_string(), Some("Vivaldi Browser")))
        }

        // AI Coding Agents, Editors & IDEs
        "opencode"
        | "opencode-cli"
        | "opencode-pty"
        | "opencode-desktop"
        | "ai.opencode"
        | "ai.opencode.desktop" => Some(("opencode".to_string(), Some("OpenCode"))),
        "antigravity" | "antigravity-app" | "agy" => {
            Some(("antigravity".to_string(), Some("Antigravity")))
        }
        "cursor" | "cursor-tunnel" => Some(("cursor".to_string(), Some("Cursor"))),
        "windsurf" => Some(("windsurf".to_string(), Some("Windsurf"))),
        "code" | "code-oss" | "code-insiders" | "code-tunnel" | "code - insiders" => {
            Some(("code".to_string(), Some("Visual Studio Code")))
        }
        "codium" | "vscodium" => Some(("codium".to_string(), Some("VSCodium"))),
        "zed" | "zed-editor" => Some(("zed".to_string(), Some("Zed"))),
        "claude" | "claude-desktop" | "claude-native" => {
            Some(("claude".to_string(), Some("Claude")))
        }
        "phpstorm" | "phpstorm64" | "phpstorm.sh" => {
            Some(("phpstorm".to_string(), Some("JetBrains PhpStorm")))
        }
        "pycharm" | "pycharm64" | "pycharm.sh" => {
            Some(("pycharm".to_string(), Some("JetBrains PyCharm")))
        }
        "idea" | "idea64" | "idea.sh" | "intellij-idea-ultimate" | "intellij-idea-community" => {
            Some(("idea".to_string(), Some("IntelliJ IDEA")))
        }
        "webstorm" | "webstorm64" | "webstorm.sh" => {
            Some(("webstorm".to_string(), Some("JetBrains WebStorm")))
        }
        "goland" | "goland64" | "goland.sh" => {
            Some(("goland".to_string(), Some("JetBrains GoLand")))
        }
        "clion" | "clion64" | "clion.sh" => Some(("clion".to_string(), Some("JetBrains CLion"))),
        "rustrover" | "rustrover64" | "rustrover.sh" => {
            Some(("rustrover".to_string(), Some("JetBrains RustRover")))
        }
        "rider" | "rider64" | "rider.sh" => Some(("rider".to_string(), Some("JetBrains Rider"))),
        "datagrip" | "datagrip64" | "datagrip.sh" => {
            Some(("datagrip".to_string(), Some("JetBrains DataGrip")))
        }
        "android-studio" | "studio64" | "studio.sh" => {
            Some(("android-studio".to_string(), Some("Android Studio")))
        }
        "dbeaver" | "dbeaver-ce" | "dbeaver-ue" | "dbeaver-ee" => {
            Some(("dbeaver".to_string(), Some("DBeaver")))
        }

        // Messengers, Collaboration, Media & Gaming
        "telegram"
        | "telegram-desktop"
        | "org.telegram.desktop"
        | "telegramwidgethelper"
        | "telegramwidgeth"
        | "telegramupdater" => Some(("telegram-desktop".to_string(), Some("Telegram Desktop"))),
        "discord"
        | "discord-ptb"
        | "discord-canary"
        | "discordptb"
        | "discordcanary"
        | "com.discordapp.discord"
        | "vesktop" => Some(("discord".to_string(), Some("Discord"))),
        "slack" | "com.slack.slack" => Some(("slack".to_string(), Some("Slack"))),
        "steam" | "steamwebhelper" | "steamservice" | "com.valvesoftware.steam" => {
            Some(("steam".to_string(), Some("Steam")))
        }
        "spotify" | "com.spotify.client" => Some(("spotify".to_string(), Some("Spotify"))),
        "obsidian" | "md.obsidian.obsidian" => Some(("obsidian".to_string(), Some("Obsidian"))),
        "zoom" | "zoomlauncher" | "zoomwebviewhost" | "cpthost" | "us.zoom.zoom" => {
            Some(("zoom".to_string(), Some("Zoom")))
        }

        _ => Some((base_token, None)),
    }
}

fn tokenize_desktop_exec(raw_exec: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quote: Option<char> = None;
    let mut chars = raw_exec.chars().peekable();

    while let Some(c) = chars.next() {
        if let Some(q) = in_quote {
            if c == '\\' {
                if let Some(next_c) = chars.next() {
                    cur.push(next_c);
                }
            } else if c == q {
                in_quote = None;
            } else {
                cur.push(c);
            }
        } else if c == '"' || c == '\'' {
            in_quote = Some(c);
        } else if c.is_whitespace() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

pub fn extract_exec_target_from_desktop_line(raw_exec: &str) -> Option<(String, Option<String>)> {
    let tokens = tokenize_desktop_exec(raw_exec.trim());
    let mut idx = 0;

    while idx < tokens.len() {
        let tok = tokens[idx].as_str();
        let base = Path::new(tok)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(tok);

        // Skip `env` and leading `VAR=VAL` environment assignments
        if base == "env" || (!tok.starts_with('/') && tok.contains('=')) {
            idx += 1;
            continue;
        }

        // Handle `flatpak run [--flags ...] org.example.App`
        if base == "flatpak" {
            let mut j = idx + 1;
            let mut saw_run = false;
            while j < tokens.len() {
                let t = tokens[j].as_str();
                if !saw_run {
                    if t == "run" {
                        saw_run = true;
                    }
                    j += 1;
                    continue;
                }
                if t.starts_with('-') || t.starts_with('%') {
                    // `--command=foo` may exist, skip flags
                    j += 1;
                    continue;
                }
                return Some((t.to_string(), None));
            }
            return None;
        }

        if tok.starts_with('%') {
            return None;
        }

        if !base.is_empty() {
            let full_path = if tok.contains('/') || tok.contains('\\') {
                Some(tok.to_string())
            } else {
                None
            };
            return Some((base.to_string(), full_path));
        }
        idx += 1;
    }

    None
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
            let pid_dir = entry.path();
            let exe_full = fs::read_link(pid_dir.join("exe"))
                .ok()
                .map(|p| {
                    p.to_string_lossy()
                        .trim_end_matches(" (deleted)")
                        .to_string()
                })
                .filter(|p| !p.is_empty());

            let exe_bin = exe_full.as_deref().and_then(|p| {
                Path::new(p)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.to_string())
            });

            let comm_str = fs::read_to_string(pid_dir.join("comm")).ok();
            let raw_bin = exe_bin
                .as_deref()
                .or_else(|| comm_str.as_deref().map(|c| c.trim()));

            if let Some(bin_name) = raw_bin {
                if let Some((canon_id, canon_disp)) =
                    resolve_canonical_app(bin_name, exe_full.as_deref())
                {
                    let key = canon_id.to_ascii_lowercase();
                    map.entry(key)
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

    let mut dirs_to_scan = vec![
        Path::new("/usr/share/applications").to_path_buf(),
        Path::new("/var/lib/flatpak/exports/share/applications").to_path_buf(),
    ];
    if let Some(data_dir) = dirs::data_dir() {
        dirs_to_scan.push(data_dir.join("applications"));
        dirs_to_scan.push(data_dir.join("flatpak/exports/share/applications"));
    }

    for dir in dirs_to_scan {
        if let Ok(files) = fs::read_dir(dir) {
            for f in files.flatten() {
                let path = f.path();
                if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                    continue;
                }
                if let Ok(content) = fs::read_to_string(&path) {
                    let mut in_main_entry = false;
                    let mut app_name = None;
                    let mut exec_target: Option<(String, Option<String>)> = None;
                    let mut no_display = false;
                    for raw_line in content.lines() {
                        let line = raw_line.trim();
                        if line.starts_with('[') && line.ends_with(']') {
                            in_main_entry = line == "[Desktop Entry]";
                            continue;
                        }
                        if !in_main_entry {
                            continue;
                        }
                        if line == "NoDisplay=true" || line == "Hidden=true" {
                            no_display = true;
                        } else if app_name.is_none() && line.starts_with("Name=") {
                            app_name = Some(line.trim_start_matches("Name=").trim().to_string());
                        } else if exec_target.is_none() && line.starts_with("Exec=") {
                            let raw_exec = line.trim_start_matches("Exec=").trim();
                            exec_target = extract_exec_target_from_desktop_line(raw_exec);
                        }
                    }
                    if !no_display {
                        if let (Some(disp), Some((bin, full_path))) = (app_name, exec_target) {
                            if let Some((canon_id, canon_disp)) =
                                resolve_canonical_app(&bin, full_path.as_deref())
                            {
                                let final_disp = canon_disp
                                    .map(|s| s.to_string())
                                    .unwrap_or(disp);
                                let key = canon_id.to_ascii_lowercase();
                                map.entry(key)
                                    .and_modify(|e| {
                                        if canon_disp.is_some() || e.display_name == e.process_name {
                                            e.display_name = final_disp.clone();
                                        }
                                    })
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

    // Pre-populate well-known Windows desktop apps using canonical IDs so multi-process suites unify cleanly
    for (canon, disp) in [
        ("chrome", "Google Chrome (All Variants)"),
        ("msedge", "Microsoft Edge (All Variants)"),
        ("firefox", "Mozilla Firefox (All Variants)"),
        ("brave", "Brave Browser (All Variants)"),
        ("opera", "Opera Browser"),
        ("vivaldi", "Vivaldi Browser"),
        ("telegram-desktop", "Telegram Desktop"),
        ("discord", "Discord"),
        ("code", "Visual Studio Code"),
        ("cursor", "Cursor"),
        ("windsurf", "Windsurf"),
        ("antigravity", "Antigravity"),
        ("opencode", "OpenCode"),
        ("claude", "Claude"),
        ("spotify", "Spotify"),
        ("steam", "Steam"),
        ("obsidian", "Obsidian"),
        ("slack", "Slack"),
        ("zoom", "Zoom"),
        ("curl.exe", "cURL"),
        ("git.exe", "Git"),
    ] {
        map.insert(
            canon.to_ascii_lowercase(),
            AppEntry {
                process_name: canon.to_string(),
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
                        | "sihost.exe"
                        | "fontdrvhost.exe"
                        | "ctfmon.exe"
                        | "dllhost.exe"
                        | "runtimebroker.exe"
                        | "searchhost.exe"
                        | "startmenuexperiencehost.exe"
                        | "shellexperiencehost.exe"
                        | "textinputhost.exe"
                        | "widgetservice.exe"
                        | "widgets.exe"
                ) {
                    continue;
                }
                if let Some((canon_id, canon_disp)) = resolve_canonical_app(first_col, None) {
                    let key = canon_id.to_ascii_lowercase();
                    let clean_disp = canon_disp.map(|s| s.to_string()).unwrap_or_else(|| {
                        first_col
                            .strip_suffix(".exe")
                            .or_else(|| first_col.strip_suffix(".EXE"))
                            .unwrap_or(first_col)
                            .to_string()
                    });
                    map.entry(key)
                        .and_modify(|e| {
                            e.running = true;
                            if canon_disp.is_some() {
                                e.display_name = clean_disp.clone();
                            }
                        })
                        .or_insert(AppEntry {
                            process_name: if canon_disp.is_some() {
                                canon_id
                            } else {
                                first_col.to_string()
                            },
                            display_name: clean_disp,
                            running: true,
                        });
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

    #[test]
    fn canonical_app_unifies_opencode_antigravity_jetbrains_appimages_and_filters_noise() {
        // 1. OpenCode components (CLI, PTY, Electron UI, AppImage with MD5 hash) all unify to "opencode"
        assert_eq!(
            resolve_canonical_app(
                "opencode-desktop-linux-x86_64_89f5d16ce73fca0ea55e132ee05e606f.AppImage",
                Some("/home/user/Applications/opencode-desktop-linux-x86_64_89f5d16ce73fca0ea55e132ee05e606f.AppImage")
            ),
            Some(("opencode".into(), Some("OpenCode")))
        );
        assert_eq!(
            resolve_canonical_app(
                "opencode-cli",
                Some("/home/user/.config/ai.opencode.desktop/cli/2.4.1-x64/opencode-cli")
            ),
            Some(("opencode".into(), Some("OpenCode")))
        );
        assert_eq!(
            resolve_canonical_app("ai.opencode", Some("/tmp/.mount_opencoO5Hbmv/ai.opencode")),
            Some(("opencode".into(), Some("OpenCode")))
        );
        assert_eq!(
            resolve_canonical_app(
                "opencode-pty",
                Some("/home/user/.cache/opencode/bin/opencode-pty/0.6.0/opencode-pty")
            ),
            Some(("opencode".into(), Some("OpenCode")))
        );

        // 2. Antigravity & bundled language_server unify to "antigravity"
        assert_eq!(
            resolve_canonical_app("antigravity-app", Some("/home/user/.Antigravity-x64/antigravity-app")),
            Some(("antigravity".into(), Some("Antigravity")))
        );
        assert_eq!(
            resolve_canonical_app(
                "language_server",
                Some("/home/user/.Antigravity-x64/resources/bin/language_server")
            ),
            Some(("antigravity".into(), Some("Antigravity")))
        );

        // 3. Bundled JBR/JRE java inside PhpStorm / DBeaver maps to the IDE, while system java stays "java"
        assert_eq!(
            resolve_canonical_app("java", Some("/home/user/.PhpStorm-262.10968/jbr/bin/java")),
            Some(("phpstorm".into(), Some("JetBrains PhpStorm")))
        );
        assert_eq!(
            resolve_canonical_app("java", Some("/home/user/.dbeaver/jre/bin/java")),
            Some(("dbeaver".into(), Some("DBeaver")))
        );
        assert_eq!(
            resolve_canonical_app("java", Some("/usr/bin/java")),
            Some(("java".into(), None))
        );

        // 4. Generic AppImage stem normalization strips hashes, arch, and version
        assert_eq!(
            normalize_appimage_stem(
                "artcraft-launcher-0.1.1-linux-x86_64_66e8bd2ea827156e6553ea881a18c9d5_011a254d01e8e00f6c84e7d8a84ed9f1.appimage"
            ),
            Some("artcraft-launcher".into())
        );

        // 5. Desktop Exec line parsing handles `env VAR=1`, quoted paths, and `flatpak run`
        assert_eq!(
            extract_exec_target_from_desktop_line("env NO_AT_BRIDGE=1 /home/user/.dbeaver/dbeaver %U"),
            Some(("dbeaver".into(), Some("/home/user/.dbeaver/dbeaver".into())))
        );
        assert_eq!(
            extract_exec_target_from_desktop_line("/usr/bin/flatpak run --branch=stable org.telegram.desktop -- %u"),
            Some(("org.telegram.desktop".into(), None))
        );

        // 6. Noise / internal helpers are ignored
        assert_eq!(resolve_canonical_app("memfd:runtime", Some("/memfd:runtime")), None);
        assert_eq!(resolve_canonical_app("binfmt-bypass", None), None);
        assert_eq!(resolve_canonical_app("chrome_crashpad_handler.exe", None), None);
        assert_eq!(resolve_canonical_app("xetun-linux-x86_64", None), None);
    }
}
