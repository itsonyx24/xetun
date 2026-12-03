use flate2::read::GzDecoder;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use tokio::sync::broadcast;

use crate::config::{
    ensure_runtime_engine_dir, runtime_engine_dir, singbox_runtime_config_path, OperatingMode,
    Protocol, ProxyProfile, RuleMatchType, XetunConfig,
};
use crate::load_balancer::SmartLoadBalancerManager;
use crate::ring_log::RingLogStore;
use crate::whitedns::WhiteDnsManager;

#[cfg(not(target_os = "windows"))]
const EMBEDDED_SINGBOX_GZ: &[u8] = include_bytes!("../bundled/sing-box.gz");
#[cfg(target_os = "windows")]
const EMBEDDED_SINGBOX_GZ: &[u8] = include_bytes!("../bundled/sing-box-windows.exe.gz");
#[cfg(target_os = "windows")]
const EMBEDDED_WINTUN_GZ: &[u8] = include_bytes!("../bundled/wintun.dll.gz");
const SINGBOX_BUNDLED_VERSION: &str = "1.14.4";

#[derive(Debug, Default, Clone)]
pub struct SingBoxRuntimePorts {
    pub whitedns_ports: HashMap<String, u16>,
    pub lb_listen_ports: HashMap<String, u16>,
    pub lb_member_ports: HashMap<String, u16>,
    pub probe_http_port: Option<u16>,
    pub clash_api_port: u16,
    pub probe_only: bool,
}

pub fn singbox_binary_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        runtime_engine_dir().join("sing-box.exe")
    }
    #[cfg(not(target_os = "windows"))]
    {
        runtime_engine_dir().join("sing-box")
    }
}

fn embedded_singbox_expected_len() -> Result<usize, String> {
    static EXPECTED_LEN: OnceLock<usize> = OnceLock::new();
    if let Some(&len) = EXPECTED_LEN.get() {
        return Ok(len);
    }
    // Read trailing 4 bytes of gzip ISIZE or decompress once on mismatch
    let mut decoder = GzDecoder::new(EMBEDDED_SINGBOX_GZ);
    let mut count = 0usize;
    let mut buf = [0u8; 65536];
    loop {
        let n = decoder
            .read(&mut buf)
            .map_err(|e| format!("Failed verifying embedded sing-box: {e}"))?;
        if n == 0 {
            break;
        }
        count += n;
    }
    let _ = EXPECTED_LEN.set(count);
    Ok(count)
}

pub fn ensure_singbox_binary() -> Result<PathBuf, String> {
    let bin_dir = ensure_runtime_engine_dir()?;
    let bin_path = singbox_binary_path();
    let ver_path = bin_dir.join("sing-box.version");

    #[cfg(target_os = "windows")]
    {
        let wintun_path = bin_dir.join("wintun.dll");
        if !wintun_path.is_file() {
            let mut dec = GzDecoder::new(EMBEDDED_WINTUN_GZ);
            let mut dll_bytes = Vec::with_capacity(512 * 1024);
            if dec.read_to_end(&mut dll_bytes).is_ok() && !dll_bytes.is_empty() {
                let tmp_dll = bin_dir.join(format!("wintun.dll.tmp.{}", uuid::Uuid::new_v4()));
                if fs::write(&tmp_dll, &dll_bytes).is_ok() {
                    let _ = fs::rename(&tmp_dll, &wintun_path);
                }
            }
        }
    }

    // Verify exact byte size + bundled sing-box version WITHOUT calling chmod on an already-valid
    // binary (calling chmod on Linux strips `cap_net_admin` extended attributes!).
    if let (Ok(meta), Ok(ver)) = (fs::metadata(&bin_path), fs::read_to_string(&ver_path)) {
        if meta.is_file() && ver.trim() == SINGBOX_BUNDLED_VERSION {
            let expected_len = embedded_singbox_expected_len()?;
            if meta.len() as usize == expected_len {
                return Ok(bin_path);
            }
        }
    }

    let tmp_path = bin_dir.join(format!("sing-box.tmp.{}", uuid::Uuid::new_v4()));

    let mut decoder = GzDecoder::new(EMBEDDED_SINGBOX_GZ);
    let mut out_bytes = Vec::with_capacity(80 * 1024 * 1024);
    decoder
        .read_to_end(&mut out_bytes)
        .map_err(|e| format!("Failed decompressing embedded sing-box: {e}"))?;

    fs::write(&tmp_path, &out_bytes)
        .map_err(|e| format!("Failed writing sing-box binary: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Lock binary as 0o500 (r-x------: read-only & owner-only) BEFORE rename & setcap
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o500))
            .map_err(|e| format!("Failed setting locked permission on sing-box: {e}"))?;
    }
    #[cfg(windows)]
    {
        // Terminate any stale sing-box.exe left behind from an earlier crash/restart before replacing binary
        use std::os::windows::process::CommandExt;
        let _ = Command::new("taskkill")
            .args(["/IM", "sing-box.exe", "/F"])
            .creation_flags(0x0800_0000)
            .output();
        std::thread::sleep(std::time::Duration::from_millis(80));
        let _ = fs::remove_file(&bin_path);
    }
    fs::rename(&tmp_path, &bin_path)
        .map_err(|e| format!("Failed finalizing sing-box binary: {e}"))?;
    let _ = fs::write(&ver_path, SINGBOX_BUNDLED_VERSION);

    Ok(bin_path)
}

fn parse_alpn_vec(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn build_tls_block(p: &ProxyProfile, force_enabled: bool, allow_utls: bool) -> Option<Value> {
    if !force_enabled && (p.security == "none" || p.security.is_empty()) {
        return None;
    }

    let mut tls = json!({
        "enabled": true,
        "insecure": p.allow_insecure
    });

    let server_name = if !p.sni.trim().is_empty() {
        p.sni.trim()
    } else {
        p.server.trim()
    };
    if !server_name.is_empty() {
        tls["server_name"] = json!(server_name);
    }

    let alpn = parse_alpn_vec(&p.alpn);
    if !alpn.is_empty() {
        tls["alpn"] = json!(alpn);
    }

    if allow_utls && !p.fingerprint.trim().is_empty() {
        tls["utls"] = json!({
            "enabled": true,
            "fingerprint": p.fingerprint.trim()
        });
    }

    if p.security == "reality" {
        tls["reality"] = json!({
            "enabled": true,
            "public_key": p.reality_public_key.trim(),
            "short_id": p.reality_short_id.trim()
        });
    }

    Some(tls)
}

fn build_transport_block(p: &ProxyProfile) -> Option<Value> {
    match p.transport.as_str() {
        "ws" => {
            let mut ws = json!({
                "type": "ws",
                "path": if p.ws_path.is_empty() { "/" } else { &p.ws_path }
            });
            if !p.ws_host.trim().is_empty() {
                ws["headers"] = json!({ "Host": p.ws_host.trim() });
            }
            Some(ws)
        }
        "grpc" => Some(json!({
            "type": "grpc",
            "service_name": if !p.grpc_service_name.trim().is_empty() {
                p.grpc_service_name.trim()
            } else {
                p.ws_path.trim().trim_start_matches('/')
            }
        })),
        "httpupgrade" => {
            let mut hu = json!({
                "type": "httpupgrade",
                "path": if p.ws_path.is_empty() { "/" } else { &p.ws_path }
            });
            if !p.ws_host.trim().is_empty() {
                hu["host"] = json!(p.ws_host.trim());
            }
            Some(hu)
        }
        "http" => {
            let mut h2 = json!({
                "type": "http",
                "path": if p.ws_path.is_empty() { "/" } else { &p.ws_path }
            });
            if !p.ws_host.trim().is_empty() {
                let hosts: Vec<String> = p
                    .ws_host
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !hosts.is_empty() {
                    h2["host"] = json!(hosts);
                }
            }
            Some(h2)
        }
        _ => None,
    }
}

pub fn profile_to_wireguard_endpoint(p: &ProxyProfile) -> Value {
    let mut addresses: Vec<String> = p
        .wg_local_address
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|a| {
            if a.contains('/') {
                a
            } else if a.contains(':') {
                format!("{a}/128")
            } else {
                format!("{a}/32")
            }
        })
        .collect();
    if addresses.is_empty() {
        addresses.push("172.16.0.2/32".to_string());
    }

    let mut peer = json!({
        "address": p.server.trim(),
        "port": if p.port == 0 { 51820 } else { p.port },
        "public_key": p.wg_public_key.trim(),
        "allowed_ips": ["0.0.0.0/0", "::/0"]
    });

    if !p.wg_pre_shared_key.trim().is_empty() {
        peer["pre_shared_key"] = json!(p.wg_pre_shared_key.trim());
    }

    let res_bytes: Vec<u8> = p
        .wg_reserved
        .split(',')
        .filter_map(|x| x.trim().parse::<u8>().ok())
        .collect();
    if res_bytes.len() == 3 {
        peer["reserved"] = json!(res_bytes);
    }

    json!({
        "type": "wireguard",
        "tag": p.id,
        "address": addresses,
        "private_key": p.private_key.trim(),
        "mtu": if p.mtu < 1200 { 1280 } else { p.mtu },
        "peers": [peer]
    })
}

pub fn profile_to_outbound(p: &ProxyProfile, wdns_ports: &HashMap<String, u16>) -> Option<Value> {
    match p.protocol {
        Protocol::Wireguard => None, // Handled via endpoints[]
        Protocol::WhiteDns => {
            let local_port = wdns_ports.get(&p.id).copied().unwrap_or(18990);
            Some(json!({
                "type": "socks",
                "tag": p.id,
                "server": "127.0.0.1",
                "server_port": local_port,
                "version": "5"
            }))
        }
        Protocol::Vless => {
            let mut out = json!({
                "type": "vless",
                "tag": p.id,
                "server": p.server.trim(),
                "server_port": p.port,
                "uuid": p.uuid.trim()
            });
            if !p.flow.trim().is_empty() {
                out["flow"] = json!(p.flow.trim());
            }
            if let Some(tls) = build_tls_block(p, false, true) {
                out["tls"] = tls;
            }
            if let Some(tr) = build_transport_block(p) {
                out["transport"] = tr;
            }
            Some(out)
        }
        Protocol::Vmess => {
            let mut out = json!({
                "type": "vmess",
                "tag": p.id,
                "server": p.server.trim(),
                "server_port": p.port,
                "uuid": p.uuid.trim(),
                "security": if p.vmess_cipher.is_empty() { "auto" } else { &p.vmess_cipher },
                "alter_id": p.alter_id
            });
            if let Some(tls) = build_tls_block(p, false, true) {
                out["tls"] = tls;
            }
            if let Some(tr) = build_transport_block(p) {
                out["transport"] = tr;
            }
            Some(out)
        }
        Protocol::Trojan => {
            let mut out = json!({
                "type": "trojan",
                "tag": p.id,
                "server": p.server.trim(),
                "server_port": p.port,
                "password": p.password
            });
            if let Some(tls) = build_tls_block(p, false, true) {
                out["tls"] = tls;
            }
            if let Some(tr) = build_transport_block(p) {
                out["transport"] = tr;
            }
            Some(out)
        }
        Protocol::Shadowsocks => Some(json!({
            "type": "shadowsocks",
            "tag": p.id,
            "server": p.server.trim(),
            "server_port": p.port,
            "method": if p.ss_method.trim().is_empty() { "aes-256-gcm" } else { p.ss_method.trim() },
            "password": p.password
        })),
        Protocol::Hysteria2 => {
            let mut out = json!({
                "type": "hysteria2",
                "tag": p.id,
                "server": p.server.trim(),
                "server_port": p.port,
                "password": p.password
            });
            if !p.obfs.trim().is_empty() && p.obfs.trim() != "none" {
                out["obfs"] = json!({
                    "type": "salamander",
                    "password": p.obfs_password
                });
            }
            if p.up_mbps > 0 {
                out["up_mbps"] = json!(p.up_mbps);
            }
            if p.down_mbps > 0 {
                out["down_mbps"] = json!(p.down_mbps);
            }
            if let Some(mut tls) = build_tls_block(p, true, false) {
                if tls.get("alpn").is_none() {
                    tls["alpn"] = json!(["h3"]);
                }
                out["tls"] = tls;
            }
            Some(out)
        }
        Protocol::Hysteria => {
            let mut out = json!({
                "type": "hysteria",
                "tag": p.id,
                "server": p.server.trim(),
                "server_port": p.port,
                "auth_str": p.password,
                "up_mbps": if p.up_mbps == 0 { 50 } else { p.up_mbps },
                "down_mbps": if p.down_mbps == 0 { 100 } else { p.down_mbps }
            });
            if !p.obfs.trim().is_empty() {
                out["obfs"] = json!(p.obfs.trim());
            }
            if let Some(mut tls) = build_tls_block(p, true, false) {
                if tls.get("alpn").is_none() {
                    tls["alpn"] = json!(["h3"]);
                }
                out["tls"] = tls;
            }
            Some(out)
        }
        Protocol::Tuic => {
            let mut out = json!({
                "type": "tuic",
                "tag": p.id,
                "server": p.server.trim(),
                "server_port": p.port,
                "uuid": p.uuid.trim(),
                "password": p.password,
                "congestion_control": if p.congestion_control.is_empty() { "bbr" } else { &p.congestion_control },
                "udp_relay_mode": if p.udp_relay_mode.is_empty() { "native" } else { &p.udp_relay_mode },
                "zero_rtt_handshake": p.zero_rtt
            });
            if let Some(mut tls) = build_tls_block(p, true, false) {
                if tls.get("alpn").is_none() {
                    tls["alpn"] = json!(["h3"]);
                }
                out["tls"] = tls;
            }
            Some(out)
        }
        Protocol::Anytls => {
            let mut out = json!({
                "type": "anytls",
                "tag": p.id,
                "server": p.server.trim(),
                "server_port": p.port,
                "password": p.password
            });
            if let Some(tls) = build_tls_block(p, true, true) {
                out["tls"] = tls;
            }
            Some(out)
        }
        Protocol::Ssh => {
            let mut out = json!({
                "type": "ssh",
                "tag": p.id,
                "server": p.server.trim(),
                "server_port": p.port,
                "user": if p.username.is_empty() { "root" } else { &p.username }
            });
            if !p.password.is_empty() {
                out["password"] = json!(p.password);
            }
            if !p.private_key.trim().is_empty() {
                out["private_key"] = json!(p.private_key);
            }
            Some(out)
        }
        Protocol::Socks5 | Protocol::Socks4 => {
            let mut out = json!({
                "type": "socks",
                "tag": p.id,
                "server": p.server.trim(),
                "server_port": p.port,
                "version": if p.protocol == Protocol::Socks4 { "4" } else { "5" }
            });
            if !p.username.is_empty() {
                out["username"] = json!(p.username);
                out["password"] = json!(p.password);
            }
            Some(out)
        }
        Protocol::Http | Protocol::Https => {
            let mut out = json!({
                "type": "http",
                "tag": p.id,
                "server": p.server.trim(),
                "server_port": p.port
            });
            if !p.username.is_empty() {
                out["username"] = json!(p.username);
                out["password"] = json!(p.password);
            }
            if p.protocol == Protocol::Https {
                out["tls"] = json!({
                    "enabled": true,
                    "server_name": if p.sni.is_empty() { &p.server } else { &p.sni },
                    "insecure": p.allow_insecure
                });
            }
            Some(out)
        }
    }
}

#[allow(dead_code)]
pub fn has_enabled_dedicated_ports(cfg: &XetunConfig) -> bool {
    cfg.profiles
        .iter()
        .any(|p| p.local_port_enabled && p.local_port.is_some())
}

/// If the user has any proxy profile pointing to localhost/127.0.0.1:<port> (e.g. a local frpc/ssh tunnel),
/// locally inspect the process owning that exact loopback port so TUN mode never causes an infinite loop.
fn detect_loopback_upstream_processes(cfg: &XetunConfig) -> Vec<String> {
    let mut local_ports: HashSet<u16> = HashSet::new();
    for p in &cfg.profiles {
        let host = p.server.trim().to_ascii_lowercase();
        if (host == "127.0.0.1" || host == "localhost" || host == "::1") && p.port > 0 {
            local_ports.insert(p.port);
        }
    }
    if local_ports.is_empty() {
        return Vec::new();
    }

    let mut found: Vec<String> = Vec::new();
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("ss").args(["-tlnp"]).output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    let matches_port = local_ports
                        .iter()
                        .any(|port| line.contains(&format!(":{port} ")) || line.contains(&format!(":{port}\t")));
                    if !matches_port {
                        continue;
                    }
                    // Extract process name(s) from `users:(("frpc",pid=2355,fd=13))`
                    let mut rest = line;
                    while let Some(pos) = rest.find("((\"") {
                        rest = &rest[pos + 3..];
                        if let Some(end) = rest.find('"') {
                            let name = rest[..end].trim();
                            if !name.is_empty() && !found.iter().any(|x| x == name) {
                                found.push(name.to_string());
                            }
                            rest = &rest[end + 1..];
                        } else {
                            break;
                        }
                    }
                }
            }
        }
    }
    found
}

fn target_supports_udp_reliable(cfg: &XetunConfig, target_id: &str) -> bool {
    if let Some(lb) = cfg
        .load_balancers
        .iter()
        .find(|lb| lb.enabled && lb.id == target_id)
    {
        return lb.strategy == "urltest"
            && lb
                .proxy_ids
                .iter()
                .all(|id| profile_supports_udp_reliable(cfg, id));
    }
    profile_supports_udp_reliable(cfg, target_id)
}

fn profile_supports_udp_reliable(cfg: &XetunConfig, profile_id: &str) -> bool {
    cfg.profiles
        .iter()
        .find(|p| p.id == profile_id)
        .map(|p| {
            // Only native UDP-first transports reliably carry QUIC (UDP 443) without blackholing.
            // Shadowsocks / VLESS / VMess / Trojan servers frequently disable UDP relay;
            // rejecting UDP 443 lets Chromium, Electron, Antigravity & gRPC fall back instantly to TCP HTTP/2.
            matches!(
                p.protocol,
                Protocol::Wireguard | Protocol::Hysteria2 | Protocol::Hysteria | Protocol::Tuic
            )
        })
        .unwrap_or(false)
}

fn dns_transport_for_target(_cfg: &XetunConfig, _target_id: &str) -> &'static str {
    // Always use TCP DNS over proxy outbounds: 100% of proxy protocols (including Shadowsocks/VLESS
    // servers with disabled UDP relay and Load Balancers) carry TCP DNS reliably without timeouts.
    "tcp"
}

fn escape_regex_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Normalize a user-supplied domain pattern (stripping `http://`, `https://`, paths, and ports)
/// while preserving leading/trailing `*` wildcards, then compile to a sing-box rule condition.
/// Works identically for both HTTP and HTTPS traffic.
pub fn build_domain_match_rule(raw_pat: &str) -> Option<Value> {
    let mut s = raw_pat.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    // Strip optional scheme (http://, https://, ws://, wss://) even if preceded by `*`
    let had_leading_star_before_scheme = s.starts_with("*http://") || s.starts_with("*https://");
    if had_leading_star_before_scheme {
        s = s.trim_start_matches('*').to_string();
    }
    for scheme in ["https://", "http://", "wss://", "ws://"] {
        if let Some(rest) = s.strip_prefix(scheme) {
            s = rest.to_string();
            break;
        }
    }
    if had_leading_star_before_scheme && !s.starts_with('*') {
        s.insert(0, '*');
    }

    let mut trailing_star = s.ends_with('*');
    // Strip any URL path/query/fragment after `/` while remembering if there was a `*` anywhere in the path
    if let Some(slash_idx) = s.find('/') {
        if s[slash_idx..].contains('*') {
            trailing_star = true;
        }
        s.truncate(slash_idx);
    }
    // Strip optional `:port` (e.g. `example.com:8443` or `example.com:443*`)
    if let Some(colon_idx) = s.rfind(':') {
        let port_part = s[colon_idx + 1..].trim_end_matches('*');
        if !port_part.is_empty() && port_part.chars().all(|c| c.is_ascii_digit()) {
            if s[colon_idx..].contains('*') {
                trailing_star = true;
            }
            s.truncate(colon_idx);
        }
    }
    s = s.trim().to_string();
    if s.is_empty() {
        return None;
    }

    let leading_star = s.starts_with('*');
    let leading_dot_star = s.starts_with("*.");
    let core = s.trim_matches('*').trim_matches('.');
    if core.is_empty() {
        return None;
    }

    // Internal wildcard (e.g. `foo*bar.com`) -> regex
    if core.contains('*') {
        let mut rx = String::new();
        if !leading_star {
            rx.push_str("(^|\\.)");
        }
        for (i, part) in core.split('*').enumerate() {
            if i > 0 {
                rx.push_str(".*");
            }
            rx.push_str(&escape_regex_literal(part));
        }
        if trailing_star {
            rx.push_str(".*");
        }
        rx.push('$');
        return Some(json!({ "domain_regex": [rx] }));
    }

    match (leading_star, trailing_star) {
        // `*keyword*` -> matches anywhere in domain
        (true, true) => Some(json!({ "domain_keyword": [core] })),
        // `*.example.com` -> exact + all subdomains; `*example.com` -> suffix/regex
        (true, false) => {
            if leading_dot_star {
                Some(json!({ "domain_suffix": [core] }))
            } else {
                Some(json!({ "domain_regex": [format!("^.*{}$", escape_regex_literal(core))] }))
            }
        }
        // `example.com*` (auto-default) -> matches `example.com`, `*.example.com`, AND `example.com.*`
        // `google.*` or `google*` -> matches `google.*` / keyword
        (false, true) => {
            if s.trim_end_matches('*').ends_with('.') || !core.contains('.') {
                // e.g. `google.*` or `youtube*`
                Some(json!({
                    "domain_regex": [format!("(^|\\.){}(\\..*|$)", escape_regex_literal(core))]
                }))
            } else {
                Some(json!({
                    "type": "logical",
                    "mode": "or",
                    "rules": [
                        { "domain_suffix": [core] },
                        { "domain_regex": [format!("(^|\\.){}\\..*$", escape_regex_literal(core))] }
                    ]
                }))
            }
        }
        // `example.com` (explicit exact domain without `*`) -> exact domain match
        (false, false) => Some(json!({ "domain": [core] })),
    }
}

fn build_process_match_rule(pat: &str) -> Value {
    let trimmed = pat.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "google-chrome-stable"
        | "google-chrome"
        | "google-chrome-beta"
        | "google-chrome-unstable"
        | "chrome"
        | "chrome.exe" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": [
                        "chrome",
                        "chrome.exe",
                        "google-chrome",
                        "google-chrome-stable",
                        "google-chrome-beta",
                        "google-chrome-unstable"
                    ]
                },
                {
                    "process_path_regex": [
                        "^/opt/google/chrome(-beta|-unstable)?/chrome(\\s+\\(deleted\\))?$",
                        "^/app/extra/chrome(\\s+\\(deleted\\))?$",
                        "(^|/)google-chrome(-stable|-beta|-unstable)?(\\s+\\(deleted\\))?$"
                    ]
                }
            ]
        }),
        "firefox"
        | "firefox.exe"
        | "firefox-esr"
        | "firefox-bin"
        | "firefox-developer-edition"
        | "firefox-nightly" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": [
                        "firefox",
                        "firefox.exe",
                        "firefox-bin",
                        "firefox-esr",
                        "firefox-developer-edition",
                        "firefox-nightly"
                    ]
                },
                {
                    "process_path_regex": [
                        "^/usr/lib/firefox(-esr|-developer-edition|-nightly)?/firefox(-bin)?(\\s+\\(deleted\\))?$",
                        "^/app/lib/firefox/firefox(-bin)?(\\s+\\(deleted\\))?$",
                        "(^|/)firefox(-bin|-esr|-developer-edition|-nightly)?(\\s+\\(deleted\\))?$"
                    ]
                }
            ]
        }),
        "antigravity" | "antigravity.exe" | "agy" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": ["antigravity", "antigravity.exe", "Antigravity"]
                },
                {
                    "process_path_regex": [
                        "(?i)/\\.?antigravity[^/]*/"
                    ]
                }
            ]
        }),
        "brave-browser" | "brave-browser-stable" | "brave" | "brave.exe" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": ["brave", "brave.exe", "brave-browser", "brave-browser-stable"]
                },
                {
                    "process_path_regex": [
                        "^/opt/brave\\.com/brave(-beta|-nightly)?/brave(\\s+\\(deleted\\))?$",
                        "(^|/)brave(-browser|-browser-stable)?(\\s+\\(deleted\\))?$"
                    ]
                }
            ]
        }),
        "microsoft-edge-stable"
        | "microsoft-edge-beta"
        | "microsoft-edge-dev"
        | "microsoft-edge"
        | "msedge"
        | "msedge.exe" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": [
                        "msedge",
                        "msedge.exe",
                        "microsoft-edge",
                        "microsoft-edge-stable",
                        "microsoft-edge-beta",
                        "microsoft-edge-dev"
                    ]
                },
                {
                    "process_path_regex": [
                        "^/opt/microsoft/msedge(-beta|-dev)?/msedge(\\s+\\(deleted\\))?$"
                    ]
                }
            ]
        }),
        "chromium" | "chromium-browser" | "chromium.exe" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": ["chromium", "chromium-browser", "chromium.exe"]
                },
                {
                    "process_path_regex": [
                        "^/usr/lib/chromium(-browser)?/chromium(-browser)?(\\s+\\(deleted\\))?$",
                        "^/snap/chromium/.*"
                    ]
                }
            ]
        }),
        "telegram" | "telegram-desktop" | "telegram.exe" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": ["Telegram", "telegram-desktop", "Telegram.exe"]
                },
                {
                    "process_path_regex": [
                        "(?i)(^|/)telegram(-desktop)?(\\s+\\(deleted\\))?$"
                    ]
                }
            ]
        }),
        _ => {
            let escaped = escape_regex_literal(trimmed);
            json!({
                "type": "logical",
                "mode": "or",
                "rules": [
                    { "process_name": [trimmed] },
                    { "process_path_regex": [format!(r"(^|/){escaped}(\s+\(deleted\))?$")] }
                ]
            })
        }
    }
}

fn combine_rule_condition(base_rule: &Value, extra_cond: Value) -> Value {
    if base_rule.get("type").and_then(|v| v.as_str()) == Some("logical") {
        json!({
            "type": "logical",
            "mode": "and",
            "rules": [base_rule.clone(), extra_cond]
        })
    } else {
        let mut merged = base_rule.clone();
        if let (Some(dst), Some(src)) = (merged.as_object_mut(), extra_cond.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
        merged
    }
}

pub fn generate_singbox_config(cfg: &XetunConfig) -> Result<Value, String> {
    generate_singbox_config_with_runtime(cfg, &SingBoxRuntimePorts::default())
}

pub fn generate_singbox_config_with_runtime(
    cfg: &XetunConfig,
    rt: &SingBoxRuntimePorts,
) -> Result<Value, String> {
    let mut outbounds = vec![json!({ "type": "direct", "tag": "direct" })];
    let mut endpoints: Vec<Value> = Vec::new();

    for p in &cfg.profiles {
        if p.protocol == Protocol::Wireguard {
            endpoints.push(profile_to_wireguard_endpoint(p));
        } else if let Some(out) = profile_to_outbound(p, &rt.whitedns_ports) {
            outbounds.push(out);
        }
    }

    let active_lbs = cfg.referenced_load_balancers();
    let test_url = cfg.active_test_target().url;

    for lb in &active_lbs {
        if lb.strategy != "urltest" {
            if let Some(&lb_port) = rt.lb_listen_ports.get(&lb.id) {
                outbounds.push(json!({
                    "type": "socks",
                    "tag": lb.id,
                    "server": "127.0.0.1",
                    "server_port": lb_port,
                    "version": "5"
                }));
                outbounds.push(json!({
                    "type": "urltest",
                    "tag": format!("{}-urltest", lb.id),
                    "outbounds": lb.proxy_ids,
                    "url": test_url,
                    "interval": "2m"
                }));
            } else {
                outbounds.push(json!({
                    "type": "urltest",
                    "tag": lb.id,
                    "outbounds": lb.proxy_ids,
                    "url": test_url,
                    "interval": "2m"
                }));
            }
        } else {
            outbounds.push(json!({
                "type": "urltest",
                "tag": lb.id,
                "outbounds": lb.proxy_ids,
                "url": test_url,
                "interval": "2m"
            }));
        }
    }

    let mut inbounds: Vec<Value> = Vec::new();
    let mut lb_internal_rules: Vec<Value> = Vec::new();

    for (pid, &mport) in &rt.lb_member_ports {
        let tag = format!("lb-in-{pid}");
        inbounds.push(json!({
            "type": "socks",
            "tag": tag,
            "listen": "127.0.0.1",
            "listen_port": mport
        }));
        lb_internal_rules.push(json!({
            "inbound": [tag],
            "outbound": pid
        }));
    }

    if !rt.probe_only {
        if cfg.mode != OperatingMode::Direct {
            inbounds.push(json!({
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": cfg.mixed_port
            }));
        }

        let uses_tun = cfg.mode == OperatingMode::Fixed
            || (cfg.mode == OperatingMode::AutoSwitch && cfg.auto_switch_tun);

        if uses_tun {
            // Use `mixed` (native OS TCP + gVisor UDP) on Linux for rock-solid HTTP/2 & gRPC
            // streams (e.g. Antigravity, Electron, browsers), and `gvisor` on Windows to avoid
            // Windows Firewall / WFP silent drops.
            let tun_stack = if cfg!(target_os = "windows") {
                "gvisor"
            } else {
                "mixed"
            };
            let tun_in = json!({
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "xetun0",
                "address": ["172.19.0.1/30"],
                "mtu": 1500,
                "auto_route": true,
                "strict_route": true,
                "endpoint_independent_nat": true,
                "stack": tun_stack
            });
            inbounds.insert(0, tun_in);
        }
    }

    let mut probe_route_rules: Vec<Value> = Vec::new();
    if let Some(pport) = rt.probe_http_port {
        if !cfg.profiles.is_empty() {
            let users: Vec<Value> = cfg
                .profiles
                .iter()
                .map(|p| json!({ "username": p.id, "password": "xetun-probe" }))
                .collect();
            inbounds.push(json!({
                "type": "mixed",
                "tag": "probe-in",
                "listen": "127.0.0.1",
                "listen_port": pport,
                "users": users
            }));
            for p in &cfg.profiles {
                probe_route_rules.push(json!({
                    "inbound": ["probe-in"],
                    "auth_user": [p.id],
                    "outbound": p.id
                }));
            }
        }
    }

    let mut dedicated_route_rules: Vec<Value> = Vec::new();
    if !rt.probe_only && cfg.mode != OperatingMode::Direct {
        for p in &cfg.profiles {
            if p.local_port_enabled {
                if let Some(port) = p.local_port {
                    let tag = format!("port-in-{}", p.id);
                    inbounds.push(json!({
                        "type": "mixed",
                        "tag": tag,
                        "listen": "127.0.0.1",
                        "listen_port": port
                    }));
                    dedicated_route_rules.push(json!({
                        "inbound": [tag],
                        "outbound": p.id
                    }));
                }
            }
        }
        for lb in &active_lbs {
            if lb.local_port_enabled {
                if let Some(port) = lb.local_port {
                    let tag = format!("port-in-{}", lb.id);
                    inbounds.push(json!({
                        "type": "mixed",
                        "tag": tag,
                        "listen": "127.0.0.1",
                        "listen_port": port
                    }));
                    dedicated_route_rules.push(json!({
                        "inbound": [tag],
                        "outbound": lb.id
                    }));
                }
            }
        }
    }

    let valid_target = |t: &str| -> bool {
        active_lbs.iter().any(|lb| lb.id == t) || cfg.profiles.iter().any(|p| p.id == t)
    };

    let is_socks_lb = |t: &str| -> bool {
        active_lbs
            .iter()
            .any(|lb| lb.id == t && lb.strategy != "urltest" && rt.lb_listen_ports.contains_key(t))
    };

    let first_rule_target = cfg
        .rules
        .iter()
        .filter(|r| r.enabled)
        .map(|r| r.target.as_str())
        .find(|t| valid_target(t))
        .map(|s| s.to_string());

    // DNS setup — prefer active working proxy target for dns-remote
    let remote_detour = if cfg.mode == OperatingMode::Fixed && valid_target(&cfg.active_proxy_id) {
        Some(cfg.active_proxy_id.clone())
    } else if valid_target(&cfg.auto_fallback_target) {
        Some(cfg.auto_fallback_target.clone())
    } else if let Some(rt_target) = first_rule_target {
        Some(rt_target)
    } else if let Some(first_lb) = active_lbs.first() {
        Some(first_lb.id.clone())
    } else if valid_target(&cfg.active_proxy_id) {
        Some(cfg.active_proxy_id.clone())
    } else {
        cfg.profiles.first().map(|p| p.id.clone())
    };

    let mut dns_servers = vec![json!({
        "tag": "dns-direct",
        "type": "local"
    })];
    let mut dns_server_tags: HashSet<String> = HashSet::new();

    if let Some(detour) = remote_detour {
        let dns_type = dns_transport_for_target(cfg, &detour);
        dns_server_tags.insert(detour.clone());
        dns_servers.push(json!({
            "tag": "dns-remote",
            "type": dns_type,
            "server": cfg.remote_dns.trim(),
            "detour": detour
        }));
    }

    let has_remote_dns = dns_servers.len() > 1;
    let dns_final = if !rt.probe_only
        && has_remote_dns
        && (cfg.mode == OperatingMode::Fixed
            || (cfg.mode == OperatingMode::AutoSwitch && valid_target(&cfg.auto_fallback_target)))
    {
        "dns-remote"
    } else {
        "dns-direct"
    };

    let mut dns_rules: Vec<Value> = vec![json!({
        "domain": ["localhost"],
        "domain_suffix": [".local", ".localhost", ".lan", ".internal"],
        "server": "dns-direct"
    })];
    let mut route_rule_sets: Vec<Value> = Vec::new();
    let mut route_rules = vec![json!({ "action": "sniff" })];
    // Internal Load-Balancer and Probe sockets jump straight to their assigned proxy outbound
    route_rules.extend(lb_internal_rules);
    route_rules.extend(probe_route_rules);

    // Core Anti-Loop Bypass: ONLY Xetun's own core binaries (+ dynamically detected listener
    // if the user configured a loopback 127.0.0.1 proxy profile like proxy555).
    // Zero hardcoded third-party VPN client names!
    let mut anti_loop_procs: Vec<String> = {
        #[cfg(target_os = "windows")]
        {
            vec![
                "sing-box.exe".to_string(),
                "xetun.exe".to_string(),
                "masterdns-client.exe".to_string(),
            ]
        }
        #[cfg(not(target_os = "windows"))]
        {
            vec![
                "sing-box".to_string(),
                "xetun".to_string(),
                "masterdns-client".to_string(),
            ]
        }
    };
    for proc_name in detect_loopback_upstream_processes(cfg) {
        if !anti_loop_procs.iter().any(|p| p == &proc_name) {
            anti_loop_procs.push(proc_name);
        }
    }
    route_rules.push(json!({
        "process_name": anti_loop_procs,
        "outbound": "direct"
    }));

    // Hijack all port-53 / DNS queries (including router LAN DNS like 192.168.x.1:53)
    route_rules.push(json!({ "port": [53], "action": "hijack-dns" }));
    route_rules.push(json!({ "protocol": "dns", "action": "hijack-dns" }));
    // Reject non-DNS traffic looping back into our own TUN gateway subnet (prevents Windows TUN loops)
    route_rules.push(json!({ "ip_cidr": ["172.19.0.0/30"], "action": "reject" }));
    route_rules.push(json!({ "ip_cidr": ["127.0.0.0/8", "::1/128"], "outbound": "direct" }));

    if has_remote_dns {
        route_rules.push(json!({
            "ip_cidr": ["10.10.34.0/24", "2001:4188:2:600::/48"],
            "action": "resolve",
            "server": "dns-remote",
            "strategy": "ipv4_only"
        }));
    }

    if cfg.bypass_lan {
        route_rules.push(json!({
            "ip_cidr": ["192.168.0.0/16", "172.16.0.0/12", "169.254.0.0/16", "100.64.0.0/10"],
            "outbound": "direct"
        }));
    }

    route_rules.extend(dedicated_route_rules);

    // Bypass Country rules (STRICTLY HIGHER PRIORITY than Auto-Switch rules & Tunnel outbound!)
    if !rt.probe_only && cfg.mode != OperatingMode::Direct && !cfg.bypass_countries.is_empty() {
        let mut bypass_rs_tags: Vec<String> = Vec::new();
        let mut bypass_geosite_tags: Vec<String> = Vec::new();
        let mut bypass_cctlds: Vec<String> = Vec::new();
        let mut seen_cc: HashSet<String> = HashSet::new();

        for raw_cc in &cfg.bypass_countries {
            let cc = raw_cc.trim().to_ascii_lowercase();
            if cc.is_empty() || !seen_cc.insert(cc.clone()) {
                continue;
            }
            if let Some((gi_path, gs_opt, cctld)) =
                crate::geo_rules::installed_rule_files_for_country(&cc)
            {
                let gi_tag = format!("bypass-geoip-{cc}");
                route_rule_sets.push(json!({
                    "tag": gi_tag,
                    "type": "local",
                    "format": "binary",
                    "path": gi_path.to_string_lossy()
                }));
                bypass_rs_tags.push(gi_tag);

                if let Some(gs_path) = gs_opt {
                    let gs_tag = format!("bypass-geosite-{cc}");
                    route_rule_sets.push(json!({
                        "tag": gs_tag,
                        "type": "local",
                        "format": "binary",
                        "path": gs_path.to_string_lossy()
                    }));
                    bypass_rs_tags.push(gs_tag.clone());
                    bypass_geosite_tags.push(gs_tag);
                }

                let tld_clean = cctld.trim_start_matches('.').to_string();
                if !tld_clean.is_empty() && !bypass_cctlds.contains(&tld_clean) {
                    bypass_cctlds.push(tld_clean);
                }
            }
        }

        if !bypass_geosite_tags.is_empty() {
            dns_rules.push(json!({
                "rule_set": bypass_geosite_tags,
                "server": "dns-direct"
            }));
        }
        if !bypass_cctlds.is_empty() {
            dns_rules.push(json!({
                "domain_suffix": bypass_cctlds,
                "server": "dns-direct"
            }));
            route_rules.push(json!({
                "domain_suffix": bypass_cctlds,
                "outbound": "direct"
            }));
        }
        if !bypass_rs_tags.is_empty() {
            route_rules.push(json!({
                "rule_set": bypass_rs_tags,
                "outbound": "direct"
            }));
        }
    }

    let mut final_outbound = "direct".to_string();

    if !rt.probe_only {
        match cfg.mode {
            OperatingMode::Fixed => {
                if valid_target(&cfg.active_proxy_id) {
                    if !target_supports_udp_reliable(cfg, &cfg.active_proxy_id) {
                        route_rules.push(json!({
                            "network": "udp",
                            "port": [443],
                            "action": "reject"
                        }));
                    }
                    if is_socks_lb(&cfg.active_proxy_id) {
                        route_rules.push(json!({
                            "network": "udp",
                            "outbound": format!("{}-urltest", cfg.active_proxy_id)
                        }));
                    }
                    final_outbound = cfg.active_proxy_id.clone();
                }
            }
            OperatingMode::AutoSwitch => {
                for r in &cfg.rules {
                    if !r.enabled {
                        continue;
                    }
                    let pat = r.pattern.trim();
                    if pat.is_empty() {
                        continue;
                    }
                    // Skip rules referencing a temporarily disabled LB group without erasing the rule
                    if r.target != "direct" && r.target != "reject" && !valid_target(&r.target) {
                        continue;
                    }

                    let mut rule_obj = match r.match_type {
                        RuleMatchType::ProcessName => build_process_match_rule(pat),
                        RuleMatchType::ProcessPath => json!({ "process_path": [pat] }),
                        RuleMatchType::DomainSuffix => match build_domain_match_rule(pat) {
                            Some(v) => v,
                            None => continue,
                        },
                        RuleMatchType::DomainExact => {
                            let cleaned = pat
                                .trim()
                                .trim_start_matches("https://")
                                .trim_start_matches("http://")
                                .split('/')
                                .next()
                                .unwrap_or("")
                                .trim();
                            if cleaned.is_empty() {
                                continue;
                            }
                            json!({ "domain": [cleaned] })
                        }
                        RuleMatchType::DomainKeyword => json!({ "domain_keyword": [pat] }),
                        RuleMatchType::DomainRegex => json!({ "domain_regex": [pat] }),
                        RuleMatchType::IpCidr => {
                            let cidr = if pat.contains('/') {
                                pat.to_string()
                            } else if pat.contains(':') {
                                format!("{pat}/128")
                            } else {
                                format!("{pat}/32")
                            };
                            json!({ "ip_cidr": [cidr] })
                        }
                        RuleMatchType::Port => {
                            if let Ok(port_num) = pat.parse::<u16>() {
                                json!({ "port": [port_num] })
                            } else if pat.contains('-') {
                                let converted = pat.replace('-', ":");
                                json!({ "port_range": [converted] })
                            } else {
                                continue;
                            }
                        }
                    };

                    if r.target == "direct" && dns_final != "dns-direct" {
                        match r.match_type {
                            RuleMatchType::ProcessName
                            | RuleMatchType::ProcessPath
                            | RuleMatchType::DomainSuffix
                            | RuleMatchType::DomainExact
                            | RuleMatchType::DomainKeyword
                            | RuleMatchType::DomainRegex => {
                                let mut dns_rule = rule_obj.clone();
                                dns_rule["server"] = json!("dns-direct");
                                dns_rules.push(dns_rule);
                            }
                            _ => {}
                        }
                    } else if r.target != "direct" && r.target != "reject" && valid_target(&r.target) {
                        if !dns_server_tags.contains(&r.target) {
                            dns_server_tags.insert(r.target.clone());
                            dns_servers.push(json!({
                                "tag": format!("dns-{}", r.target),
                                "type": dns_transport_for_target(cfg, &r.target),
                                "server": cfg.remote_dns.trim(),
                                "detour": r.target
                            }));
                        }
                        let target_dns_tag = if dns_servers
                            .iter()
                            .any(|s| s["tag"] == format!("dns-{}", r.target))
                        {
                            format!("dns-{}", r.target)
                        } else if has_remote_dns {
                            "dns-remote".to_string()
                        } else {
                            "dns-direct".to_string()
                        };
                        if target_dns_tag != "dns-direct" {
                            match r.match_type {
                                RuleMatchType::ProcessName
                                | RuleMatchType::ProcessPath
                                | RuleMatchType::DomainSuffix
                                | RuleMatchType::DomainExact
                                | RuleMatchType::DomainKeyword
                                | RuleMatchType::DomainRegex => {
                                    let mut dns_rule = rule_obj.clone();
                                    dns_rule["server"] = json!(target_dns_tag);
                                    dns_rules.push(dns_rule);
                                }
                                _ => {}
                            }
                        }
                    }

                    if r.target == "reject" {
                        rule_obj["action"] = json!("reject");
                    } else {
                        if r.target != "direct"
                            && r.match_type != RuleMatchType::Port
                            && !target_supports_udp_reliable(cfg, &r.target)
                        {
                            let mut quic_reject = combine_rule_condition(
                                &rule_obj,
                                json!({ "network": "udp", "port": [443] }),
                            );
                            quic_reject["action"] = json!("reject");
                            route_rules.push(quic_reject);
                        }
                        if is_socks_lb(&r.target) {
                            let mut udp_lb =
                                combine_rule_condition(&rule_obj, json!({ "network": "udp" }));
                            udp_lb["outbound"] = json!(format!("{}-urltest", r.target));
                            route_rules.push(udp_lb);
                        }
                        rule_obj["outbound"] = json!(r.target);
                    }
                    route_rules.push(rule_obj);
                }

                // Keep Proxy mode (Mixed port) active alongside Auto-Switch TUN:
                // Any app explicitly pointed at Mixed port (127.0.0.1:mixed_port) routes through
                // the active proxy/LB even when unmatched system TUN traffic defaults to Direct!
                if cfg.auto_switch_tun {
                    let mixed_target = if valid_target(&cfg.active_proxy_id) {
                        Some(cfg.active_proxy_id.clone())
                    } else if let Some(first_lb) = active_lbs.first() {
                        Some(first_lb.id.clone())
                    } else {
                        cfg.profiles.first().map(|p| p.id.clone())
                    };
                    if let Some(t) = mixed_target {
                        if is_socks_lb(&t) {
                            route_rules.push(json!({
                                "inbound": ["mixed-in"],
                                "network": "udp",
                                "outbound": format!("{t}-urltest")
                            }));
                        }
                        route_rules.push(json!({
                            "inbound": ["mixed-in"],
                            "outbound": t
                        }));
                    }
                }

                if cfg.auto_fallback_target == "reject" {
                    route_rules.push(json!({ "action": "reject" }));
                } else if valid_target(&cfg.auto_fallback_target)
                    || cfg.auto_fallback_target == "direct"
                {
                    final_outbound = cfg.auto_fallback_target.clone();
                }
            }
            OperatingMode::ProxyOnly => {
                // Mixed port routes to chosen active proxy/LB (or first available profile),
                // while each dedicated local port routes strictly to its own profile via dedicated_route_rules.
                let mixed_target = if valid_target(&cfg.active_proxy_id) {
                    Some(cfg.active_proxy_id.clone())
                } else if let Some(first_lb) = active_lbs.first() {
                    Some(first_lb.id.clone())
                } else {
                    cfg.profiles.first().map(|p| p.id.clone())
                };
                if let Some(t) = mixed_target {
                    if !target_supports_udp_reliable(cfg, &t) {
                        route_rules.push(json!({
                            "network": "udp",
                            "port": [443],
                            "action": "reject"
                        }));
                    }
                    if is_socks_lb(&t) {
                        route_rules.push(json!({
                            "network": "udp",
                            "outbound": format!("{t}-urltest")
                        }));
                    }
                    final_outbound = t;
                }
            }
            OperatingMode::Direct => {}
        }
    }

    if cfg.bypass_lan {
        route_rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));
    }

    let mut dns_block = json!({
        "servers": dns_servers,
        "final": dns_final,
        "strategy": "ipv4_only"
    });
    if !dns_rules.is_empty() {
        dns_block["rules"] = json!(dns_rules);
    }

    let clash_port = if rt.clash_api_port > 0 {
        rt.clash_api_port
    } else {
        cfg.clash_api_port
    };

    let mut route_obj = json!({
        "auto_detect_interface": true,
        "find_process": true,
        "default_domain_resolver": "dns-direct",
        "rules": route_rules,
        "final": final_outbound
    });
    if !route_rule_sets.is_empty() {
        route_obj["rule_set"] = json!(route_rule_sets);
    }

    let mut root = json!({
        "log": {
            "level": "info",
            "timestamp": false
        },
        "dns": dns_block,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route_obj,
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{}", clash_port)
            }
        }
    });

    if !endpoints.is_empty() {
        root["endpoints"] = json!(endpoints);
    }

    Ok(root)
}

fn allocate_ephemeral_port() -> Result<u16, String> {
    let l = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Failed allocating loopback port: {e}"))?;
    let p = l
        .local_addr()
        .map_err(|e| format!("Failed reading loopback port: {e}"))?
        .port();
    Ok(p)
}

/// Automatically reserve a conflict-free loopback port for the internal Clash telemetry API.
/// Prefers `preferred` (or `cfg.clash_api_port` / 19098) if free and not colliding with
/// `mixed_port`, dedicated proxy/LB ports, or internal runtime ports; otherwise picks a free
/// OS-assigned loopback port automatically.
pub fn allocate_clash_api_port(
    cfg: &XetunConfig,
    preferred: Option<u16>,
    extra_reserved: &[u16],
) -> Result<u16, String> {
    let mut reserved = HashSet::new();
    reserved.insert(cfg.mixed_port);
    for p in &cfg.profiles {
        if p.local_port_enabled {
            if let Some(lp) = p.local_port {
                reserved.insert(lp);
            }
        }
    }
    for lb in &cfg.load_balancers {
        if lb.local_port_enabled {
            if let Some(lp) = lb.local_port {
                reserved.insert(lp);
            }
        }
    }
    for &p in extra_reserved {
        reserved.insert(p);
    }

    let mut candidates = Vec::new();
    if let Some(pref) = preferred {
        if pref >= 1024 {
            candidates.push(pref);
        }
    }
    if cfg.clash_api_port >= 1024 && !candidates.contains(&cfg.clash_api_port) {
        candidates.push(cfg.clash_api_port);
    }
    if !candidates.contains(&19098) {
        candidates.push(19098);
    }

    for cand in candidates {
        if reserved.contains(&cand) {
            continue;
        }
        if TcpListener::bind(("127.0.0.1", cand)).is_ok() {
            return Ok(cand);
        }
    }

    for _ in 0..32 {
        let p = allocate_ephemeral_port()?;
        if p >= 1024 && !reserved.contains(&p) {
            return Ok(p);
        }
    }

    Err("Failed to allocate a free local Clash telemetry API port".to_string())
}

pub struct SingBoxProcess {
    child: Option<Child>,
    pub probe_only_active: bool,
    pub probe_http_port: Option<u16>,
    pub active_clash_port: Option<u16>,
    pub last_error: Option<String>,
    pub core_logs: Arc<StdMutex<VecDeque<String>>>,
    log_tx: Option<broadcast::Sender<Value>>,
    activity_store: Option<Arc<RingLogStore>>,
    whitedns: WhiteDnsManager,
    load_balancer: SmartLoadBalancerManager,
}

impl SingBoxProcess {
    pub fn new(log_tx: Option<broadcast::Sender<Value>>) -> Self {
        Self {
            child: None,
            probe_only_active: false,
            probe_http_port: None,
            active_clash_port: None,
            last_error: None,
            core_logs: Arc::new(StdMutex::new(VecDeque::with_capacity(250))),
            log_tx,
            activity_store: None,
            whitedns: WhiteDnsManager::new(),
            load_balancer: SmartLoadBalancerManager::new(),
        }
    }

    pub fn with_activity_store(mut self, store: Arc<RingLogStore>) -> Self {
        self.activity_store = Some(store);
        self
    }

    pub fn core_logs_snapshot(&self) -> Vec<String> {
        self.core_logs.lock().unwrap().iter().cloned().collect()
    }

    pub fn clear_core_logs(&self) {
        self.core_logs.lock().unwrap().clear();
    }

    pub fn is_running(&mut self) -> bool {
        if let Some(child) = &mut self.child {
            match child.try_wait() {
                Ok(None) => true,
                Ok(Some(status)) => {
                    self.last_error = Some(format!("sing-box exited ({status})"));
                    self.child = None;
                    self.probe_only_active = false;
                    false
                }
                Err(e) => {
                    self.last_error = Some(format!("sing-box status check failed: {e}"));
                    self.child = None;
                    self.probe_only_active = false;
                    false
                }
            }
        } else {
            false
        }
    }

    pub fn stop(&mut self) {
        self.load_balancer.stop_all();
        self.whitedns.stop_all();
        self.probe_only_active = false;
        self.probe_http_port = None;
        self.active_clash_port = None;
        if let Some(mut child) = self.child.take() {
            #[cfg(unix)]
            {
                let pid = child.id() as i32;
                let _ = nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(pid),
                    nix::sys::signal::Signal::SIGTERM,
                );
                for _ in 0..20 {
                    if let Ok(Some(_)) = child.try_wait() {
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub fn apply_config(&mut self, cfg: &XetunConfig) -> Result<(), String> {
        self.stop();
        self.last_error = None;

        // Direct ("Off") mode stops sing-box completely (no TUN, no mixed port, no dedicated ports)
        if cfg.mode == OperatingMode::Direct {
            return Ok(());
        }

        self.start_engine(cfg, false)
    }

    /// Ensure sing-box probe & Clash API are available even when in Direct mode.
    pub fn ensure_probe_running(&mut self, cfg: &XetunConfig) -> Result<(u16, Option<u16>), String> {
        if self.is_running() {
            return Ok((
                self.active_clash_port.unwrap_or(cfg.clash_api_port),
                self.probe_http_port,
            ));
        }
        self.start_engine(cfg, true)?;
        Ok((
            self.active_clash_port.unwrap_or(cfg.clash_api_port),
            self.probe_http_port,
        ))
    }

    fn start_engine(&mut self, cfg: &XetunConfig, probe_only: bool) -> Result<(), String> {
        let wdns_ports =
            self.whitedns
                .start_profiles(&cfg.profiles, &self.core_logs, &self.log_tx)?;

        let mut lb_member_ports: HashMap<String, u16> = HashMap::new();
        let mut lb_listen_ports: HashMap<String, u16> = HashMap::new();

        for lb in cfg.referenced_load_balancers() {
            if lb.strategy != "urltest" {
                let mut group_members = Vec::new();
                for pid in &lb.proxy_ids {
                    let mport = if let Some(&existing_p) = lb_member_ports.get(pid) {
                        existing_p
                    } else {
                        let alloc = allocate_ephemeral_port()?;
                        lb_member_ports.insert(pid.clone(), alloc);
                        alloc
                    };
                    group_members.push((pid.clone(), mport));
                }
                let lport = self.load_balancer.start_group(group_members, &lb.strategy)?;
                lb_listen_ports.insert(lb.id.clone(), lport);
            }
        }

        let probe_port = if cfg.profiles.is_empty() {
            None
        } else {
            allocate_ephemeral_port().ok()
        };
        self.probe_http_port = probe_port;

        let mut extra_reserved: Vec<u16> = Vec::new();
        extra_reserved.extend(wdns_ports.values().copied());
        extra_reserved.extend(lb_listen_ports.values().copied());
        extra_reserved.extend(lb_member_ports.values().copied());
        if let Some(pp) = probe_port {
            extra_reserved.push(pp);
        }
        let clash_port = allocate_clash_api_port(cfg, Some(cfg.clash_api_port), &extra_reserved)?;
        self.active_clash_port = Some(clash_port);

        let rt = SingBoxRuntimePorts {
            whitedns_ports: wdns_ports,
            lb_listen_ports,
            lb_member_ports,
            probe_http_port: probe_port,
            clash_api_port: clash_port,
            probe_only,
        };

        let sb_json = generate_singbox_config_with_runtime(cfg, &rt)?;
        let path = singbox_runtime_config_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("Failed creating config dir: {e}"))?;
        }
        let raw = serde_json::to_string_pretty(&sb_json)
            .map_err(|e| format!("Failed serializing sing-box config: {e}"))?;
        fs::write(&path, raw).map_err(|e| format!("Failed writing sing-box config: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }

        let sb_bin = ensure_singbox_binary()?;
        let eng_dir = runtime_engine_dir();

        let mut check_cmd = Command::new(&sb_bin);
        check_cmd.current_dir(&eng_dir).args(["check", "-c"]).arg(&path);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            check_cmd.creation_flags(0x0800_0000);
        }
        let check = check_cmd
            .output()
            .map_err(|e| format!("Failed to invoke sing-box: {e}"))?;

        if !check.status.success() {
            let err_msg = String::from_utf8_lossy(&check.stderr).trim().to_string();
            self.stop();
            self.last_error = Some(err_msg.clone());
            return Err(format!("sing-box config validation failed: {err_msg}"));
        }

        let mut run_cmd = Command::new(&sb_bin);
        run_cmd
            .current_dir(&eng_dir)
            .args(["run", "-c"])
            .arg(&path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            run_cmd.creation_flags(0x0800_0000);
        }
        let mut child = run_cmd
            .spawn()
            .map_err(|e| {
                self.stop();
                format!("Failed to start sing-box: {e}")
            })?;

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        self.child = Some(child);
        self.probe_only_active = probe_only;

        let probe_cids: Arc<StdMutex<VecDeque<String>>> =
            Arc::new(StdMutex::new(VecDeque::with_capacity(256)));

        let logs_ref1 = Arc::clone(&self.core_logs);
        let tx_ref1 = self.log_tx.clone();
        let act_ref1 = self.activity_store.clone();
        let pcid_ref1 = Arc::clone(&probe_cids);
        if let Some(out_pipe) = stdout {
            std::thread::spawn(move || {
                let reader = BufReader::new(out_pipe);
                for line in reader.lines().map_while(Result::ok) {
                    detect_and_pulse_outbound(&line, &pcid_ref1, &act_ref1);
                    push_core_log(&logs_ref1, &tx_ref1, line);
                }
            });
        }

        let logs_ref2 = Arc::clone(&self.core_logs);
        let tx_ref2 = self.log_tx.clone();
        let act_ref2 = self.activity_store.clone();
        let pcid_ref2 = Arc::clone(&probe_cids);
        if let Some(err_pipe) = stderr {
            std::thread::spawn(move || {
                let reader = BufReader::new(err_pipe);
                for line in reader.lines().map_while(Result::ok) {
                    detect_and_pulse_outbound(&line, &pcid_ref2, &act_ref2);
                    push_core_log(&logs_ref2, &tx_ref2, line);
                }
            });
        }

        // Catch immediate sing-box startup crashes (e.g. Wintun/port bind error on Windows)
        std::thread::sleep(std::time::Duration::from_millis(160));
        if !self.is_running() {
            std::thread::sleep(std::time::Duration::from_millis(80));
            let detail = self
                .core_logs
                .lock()
                .ok()
                .and_then(|q| {
                    q.iter()
                        .rev()
                        .find(|l| {
                            let lc = l.to_ascii_lowercase();
                            lc.contains("fatal") || lc.contains("error") || lc.contains("failed")
                        })
                        .cloned()
                        .or_else(|| q.back().cloned())
                })
                .unwrap_or_else(|| {
                    self.last_error
                        .clone()
                        .unwrap_or_else(|| "sing-box exited immediately".to_string())
                });
            let clean_detail = strip_ansi_codes(&detail).trim().to_string();
            self.stop();
            self.last_error = Some(clean_detail.clone());
            return Err(clean_detail);
        }

        std::thread::sleep(std::time::Duration::from_millis(240));
        if let Some(c) = &mut self.child {
            if let Ok(Some(status)) = c.try_wait() {
                let last_line = self
                    .core_logs
                    .lock()
                    .unwrap()
                    .back()
                    .cloned()
                    .unwrap_or_else(|| format!("sing-box stopped immediately ({status})"));
                self.stop();
                self.last_error = Some(last_line.clone());
                return Err(last_line);
            }
        }

        Ok(())
    }
}

fn strip_ansi_codes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if let Some('[') = chars.next() {
                for esc in chars.by_ref() {
                    if esc.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn extract_singbox_conn_id(line: &str) -> Option<String> {
    // Strip ANSI escape codes first (`\x1b[38;5;114m3419239266\x1b[0m` -> `3419239266`)
    let clean = strip_ansi_codes(line);
    let after_level = clean.find("] [")?;
    let rest = &clean[after_level + 3..];
    let cid = rest.split_whitespace().next()?;
    if cid.chars().all(|c| c.is_ascii_digit()) && !cid.is_empty() {
        Some(cid.to_string())
    } else {
        None
    }
}

fn detect_and_pulse_outbound(
    line: &str,
    probe_cids: &Arc<StdMutex<VecDeque<String>>>,
    activity_store: &Option<Arc<RingLogStore>>,
) {
    let Some(store) = activity_store else {
        return;
    };

    let clean = strip_ansi_codes(line);

    if clean.contains("inbound/mixed[probe-in]") {
        if let Some(cid) = extract_singbox_conn_id(&clean) {
            let mut q = probe_cids.lock().unwrap();
            if q.len() >= 256 {
                q.pop_front();
            }
            q.push_back(cid);
        }
        return;
    }

    // Matches `outbound/<type>[<tag>]: outbound ...` and `endpoint/wireguard[<tag>]: outbound ...`
    let marker = clean
        .find("outbound/")
        .map(|p| p + 9)
        .or_else(|| clean.find("endpoint/").map(|p| p + 9));
    if let Some(start_pos) = marker {
        let rest = &clean[start_pos..];
        let Some(lb) = rest.find('[') else { return };
        let after_lb = &rest[lb + 1..];
        let Some(rb) = after_lb.find("]: ") else { return };
        let raw_tag = &after_lb[..rb];
        let msg = &after_lb[rb + 3..];
        if !msg.starts_with("outbound ") {
            return;
        }
        if raw_tag == "direct" || raw_tag == "reject" || raw_tag == "dns-out" || raw_tag.is_empty()
        {
            return;
        }
        if let Some(cid) = extract_singbox_conn_id(&clean) {
            let is_probe = probe_cids.lock().unwrap().iter().any(|x| x == &cid);
            if is_probe {
                return;
            }
        }
        let norm_tag = raw_tag.strip_suffix("-urltest").unwrap_or(raw_tag);
        store.record_log_outbound_pulse(norm_tag.to_string());
    }
}

fn push_core_log(
    buf: &Arc<StdMutex<VecDeque<String>>>,
    tx: &Option<broadcast::Sender<Value>>,
    line: String,
) {
    {
        let mut guard = buf.lock().unwrap();
        if guard.len() >= 250 {
            guard.pop_front();
        }
        guard.push_back(line.clone());
    }
    if let Some(sender) = tx {
        let _ = sender.send(json!({ "type": "core_log", "line": line }));
    }
}

impl Drop for SingBoxProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RoutingRule;

    #[test]
    fn generated_singbox_config_passes_singbox_check_all_protocols_and_lb() {
        let mut cfg = XetunConfig::default();
        cfg.mode = OperatingMode::AutoSwitch;
        cfg.auto_switch_tun = true;

        let mut p_vless = ProxyProfile::default();
        p_vless.id = "p_vless".into();
        p_vless.protocol = Protocol::Vless;
        p_vless.server = "1.2.3.4".into();
        p_vless.port = 443;
        p_vless.uuid = "11111111-1111-1111-1111-111111111111".into();
        p_vless.security = "reality".into();
        p_vless.reality_public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into();
        p_vless.reality_short_id = "1234".into();

        let mut p_hy2 = ProxyProfile::default();
        p_hy2.id = "p_hy2".into();
        p_hy2.protocol = Protocol::Hysteria2;
        p_hy2.server = "1.2.3.6".into();
        p_hy2.port = 443;
        p_hy2.password = "hy2pass".into();
        p_hy2.obfs = "salamander".into();
        p_hy2.obfs_password = "obfsp".into();

        let mut p_tuic = ProxyProfile::default();
        p_tuic.id = "p_tuic".into();
        p_tuic.protocol = Protocol::Tuic;
        p_tuic.server = "1.2.3.7".into();
        p_tuic.port = 443;
        p_tuic.uuid = "11111111-1111-1111-1111-111111111111".into();
        p_tuic.password = "tuicpw".into();

        let mut p_wg = ProxyProfile::default();
        p_wg.id = "p_wg".into();
        p_wg.protocol = Protocol::Wireguard;
        p_wg.server = "162.159.192.1".into();
        p_wg.port = 2408;
        p_wg.private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into();
        p_wg.wg_public_key = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".into();
        p_wg.wg_local_address = "172.16.0.2/32".into();

        let mut p_wdns = ProxyProfile::default();
        p_wdns.id = "p_wdns".into();
        p_wdns.protocol = Protocol::WhiteDns;
        p_wdns.server = "t.example.com".into();
        p_wdns.wdns_domains = "t.example.com".into();
        p_wdns.password = "secret".into();

        cfg.profiles = vec![p_vless, p_hy2, p_tuic, p_wg, p_wdns];
        cfg.load_balancers = vec![crate::config::LoadBalanceGroup {
            id: "lb_fast".into(),
            name: "Fast LB".into(),
            color: "#8b5cf6".into(),
            enabled: true,
            strategy: "round_robin".into(),
            proxy_ids: vec!["p_vless".into(), "p_hy2".into(), "p_wdns".into()],
            ..Default::default()
        }];

        cfg.rules = vec![
            RoutingRule {
                id: "r1".into(),
                enabled: true,
                match_type: RuleMatchType::ProcessName,
                pattern: "firefox".into(),
                target: "lb_fast".into(),
                note: "".into(),
            },
            RoutingRule {
                id: "r2".into(),
                enabled: true,
                match_type: RuleMatchType::DomainSuffix,
                pattern: "*.github.com".into(),
                target: "p_wg".into(),
                note: "".into(),
            },
        ];

        let rt = SingBoxRuntimePorts {
            whitedns_ports: HashMap::from([("p_wdns".into(), 28900)]),
            lb_listen_ports: HashMap::from([("lb_fast".into(), 28901)]),
            lb_member_ports: HashMap::from([
                ("p_vless".into(), 28902),
                ("p_hy2".into(), 28903),
                ("p_wdns".into(), 28904),
            ]),
            probe_http_port: Some(28905),
            clash_api_port: 19098,
            probe_only: false,
        };

        let sb_bin = ensure_singbox_binary().unwrap();
        let val = generate_singbox_config_with_runtime(&cfg, &rt).unwrap();
        let tmp = std::env::temp_dir().join("xetun_singbox_check_test_v2.json");
        fs::write(&tmp, serde_json::to_string_pretty(&val).unwrap()).unwrap();
        let out = Command::new(&sb_bin)
            .args(["check", "-c"])
            .arg(&tmp)
            .output()
            .expect("sing-box binary must run");
        let _ = fs::remove_file(&tmp);
        assert!(
            out.status.success(),
            "sing-box check failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn dedicated_port_generates_valid_proxy_only_singbox_config() {
        let mut cfg = XetunConfig::default();
        cfg.mode = OperatingMode::ProxyOnly;

        let mut p = ProxyProfile::default();
        p.id = "p_ded".into();
        p.local_port_enabled = true;
        p.local_port = Some(2080);
        cfg.profiles = vec![p];

        assert!(has_enabled_dedicated_ports(&cfg));
        let val = generate_singbox_config(&cfg).unwrap();
        let inbounds = val["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 2);
        assert!(inbounds.iter().any(|i| i["tag"] == "mixed-in"));
        assert!(inbounds.iter().any(|i| i["tag"] == "port-in-p_ded" && i["listen_port"] == 2080));
        assert!(!inbounds.iter().any(|i| i["tag"] == "tun-in"));
    }

    #[test]
    fn autoswitch_all_combinations_pass_singbox_check_without_third_party_names() {
        let sb_bin = ensure_singbox_binary().unwrap();
        for (tun_on, fallback) in [
            (true, "direct"),
            (true, "p_ss"),
            (true, "lb_auto_default"),
            (true, "reject"),
            (false, "direct"),
        ] {
            let mut cfg = XetunConfig::default();
            cfg.mode = OperatingMode::AutoSwitch;
            cfg.auto_switch_tun = tun_on;
            cfg.auto_fallback_target = fallback.to_string();
            cfg.active_proxy_id = "p_ss".into();

            let mut p1 = ProxyProfile::default();
            p1.id = "p_ss".into();
            p1.protocol = Protocol::Shadowsocks;
            p1.server = "198.51.100.10".into();
            p1.port = 8388;
            p1.password = "secret".into();
            p1.ss_method = "aes-256-gcm".into();

            let mut p2 = ProxyProfile::default();
            p2.id = "p_s5".into();
            p2.protocol = Protocol::Socks5;
            p2.server = "198.51.100.11".into();
            p2.port = 1080;

            let mut p3 = ProxyProfile::default();
            p3.id = "p_vl".into();
            p3.protocol = Protocol::Vless;
            p3.server = "198.51.100.12".into();
            p3.port = 443;
            p3.uuid = "11111111-2222-3333-4444-555555555555".into();
            p3.security = "tls".into();
            p3.sni = "example.com".into();

            cfg.profiles = vec![p1, p2, p3];
            crate::config::normalize_config(&mut cfg);

            cfg.rules = vec![
                RoutingRule {
                    id: "r_ff".into(),
                    enabled: true,
                    match_type: RuleMatchType::ProcessName,
                    pattern: "firefox".into(),
                    target: "p_ss".into(),
                    note: "".into(),
                },
                RoutingRule {
                    id: "r_agy".into(),
                    enabled: true,
                    match_type: RuleMatchType::ProcessName,
                    pattern: "antigravity".into(),
                    target: "lb_auto_default".into(),
                    note: "".into(),
                },
                RoutingRule {
                    id: "r_dom".into(),
                    enabled: true,
                    match_type: RuleMatchType::DomainSuffix,
                    pattern: "*.ir".into(),
                    target: "direct".into(),
                    note: "".into(),
                },
                RoutingRule {
                    id: "r_blk".into(),
                    enabled: true,
                    match_type: RuleMatchType::IpCidr,
                    pattern: "203.0.113.0/24".into(),
                    target: "reject".into(),
                    note: "".into(),
                },
            ];

            let val = generate_singbox_config(&cfg).unwrap();
            let raw = serde_json::to_string_pretty(&val).unwrap();
            assert!(!raw.contains("Throne"), "Must not contain hardcoded Throne!");
            assert!(!raw.contains("nekobox"), "Must not contain hardcoded nekobox!");

            let tmp = std::env::temp_dir().join(format!(
                "xetun_as_check_{}_{}.json",
                tun_on, fallback
            ));
            fs::write(&tmp, &raw).unwrap();
            let out = Command::new(&sb_bin)
                .args(["check", "-c"])
                .arg(&tmp)
                .output()
                .expect("sing-box binary must run");
            let _ = fs::remove_file(&tmp);
            assert!(
                out.status.success(),
                "Auto-Switch check failed (tun={}, fallback={}): {}",
                tun_on,
                fallback,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    #[test]
    fn allocate_clash_api_port_falls_back_when_busy_or_colliding() {
        let blocker = TcpListener::bind("127.0.0.1:0").expect("bind blocker");
        let busy_port = blocker.local_addr().unwrap().port();

        let mut cfg = XetunConfig::default();
        cfg.clash_api_port = busy_port;
        cfg.mixed_port = 10808;

        // When preferred & cfg.clash_api_port are busy, and default 19098 is excluded,
        // allocate_clash_api_port must automatically pick a different free port.
        let picked = allocate_clash_api_port(&cfg, Some(busy_port), &[19098]).unwrap();
        assert_ne!(picked, busy_port);
        assert_ne!(picked, 19098);
        assert_ne!(picked, cfg.mixed_port);
        assert!(picked >= 1024);
        assert!(TcpListener::bind(("127.0.0.1", picked)).is_ok());

        // When cfg.mixed_port equals cfg.clash_api_port, it must also relocate automatically.
        let mut cfg2 = XetunConfig::default();
        cfg2.mixed_port = 19098;
        cfg2.clash_api_port = 19098;
        let picked2 = allocate_clash_api_port(&cfg2, Some(19098), &[]).unwrap();
        assert_ne!(picked2, 19098);
        assert!(picked2 >= 1024);

        drop(blocker);
    }

    #[test]
    fn wildcard_domain_rules_handle_schemes_and_stars() {
        // http:// and https:// are stripped cleanly
        let r1 = build_domain_match_rule("https://youtube.com*").unwrap();
        assert_eq!(r1["type"], "logical");
        assert_eq!(r1["rules"][0]["domain_suffix"][0], "youtube.com");

        let r2 = build_domain_match_rule("http://example.com/foo/bar").unwrap();
        assert_eq!(r2["domain"][0], "example.com");

        let r3 = build_domain_match_rule("*.github.com").unwrap();
        assert_eq!(r3["domain_suffix"][0], "github.com");

        let r4 = build_domain_match_rule("*openai*").unwrap();
        assert_eq!(r4["domain_keyword"][0], "openai");

        let r5 = build_domain_match_rule("google.*").unwrap();
        assert!(r5["domain_regex"][0].as_str().unwrap().contains("google"));
    }
}
