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
const SINGBOX_BUNDLED_VERSION: &str = "1.14.11";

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

fn sanitize_utls_fingerprint(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "chrome" | "chrome_auto" | "chrome_psk" => Some("chrome"),
        "firefox" => Some("firefox"),
        "edge" => Some("edge"),
        "safari" => Some("safari"),
        "360" => Some("360"),
        "qq" => Some("qq"),
        "ios" => Some("ios"),
        "android" => Some("android"),
        "random" => Some("random"),
        "randomized" => Some("randomized"),
        _ => None,
    }
}

fn sanitize_reality_short_id(raw: &str) -> String {
    let hex_only: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(16)
        .collect();
    hex_only.to_ascii_lowercase()
}

fn first_clean_host(raw: &str) -> &str {
    raw.split(',')
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
}

fn build_tls_block(p: &ProxyProfile, force_enabled: bool, allow_utls: bool) -> Option<Value> {
    let sec = p.security.trim().to_ascii_lowercase();
    if !force_enabled && (sec == "none" || sec.is_empty()) {
        return None;
    }

    let mut tls = json!({
        "enabled": true,
        "insecure": p.allow_insecure
    });

    // Prefer explicit SNI -> transport Host header (crucial for CDN/Cloudflare configs) -> server host
    let server_name = if !p.sni.trim().is_empty() {
        first_clean_host(&p.sni)
    } else if !p.ws_host.trim().is_empty() {
        first_clean_host(&p.ws_host)
    } else {
        first_clean_host(&p.server)
    };
    if !server_name.is_empty() {
        tls["server_name"] = json!(server_name);
    }

    let alpn = parse_alpn_vec(&p.alpn);
    if !alpn.is_empty() {
        tls["alpn"] = json!(alpn);
    }

    let is_reality = sec == "reality";
    if is_reality {
        // Reality in sing-box strictly requires uTLS enabled
        let fp = sanitize_utls_fingerprint(&p.fingerprint).unwrap_or("chrome");
        tls["utls"] = json!({
            "enabled": true,
            "fingerprint": fp
        });
        tls["reality"] = json!({
            "enabled": true,
            "public_key": p.reality_public_key.trim(),
            "short_id": sanitize_reality_short_id(&p.reality_short_id)
        });
    } else if allow_utls {
        if let Some(fp) = sanitize_utls_fingerprint(&p.fingerprint) {
            tls["utls"] = json!({
                "enabled": true,
                "fingerprint": fp
            });
        }
    }

    Some(tls)
}

fn ensure_leading_slash(path: &str) -> String {
    let t = path.trim();
    if t.is_empty() {
        "/".to_string()
    } else if t.starts_with('/') {
        t.to_string()
    } else {
        format!("/{t}")
    }
}

fn effective_transport_host(p: &ProxyProfile) -> &str {
    if !p.ws_host.trim().is_empty() {
        p.ws_host.trim()
    } else if !p.sni.trim().is_empty() {
        p.sni.trim()
    } else {
        ""
    }
}

fn parse_hy2_server_ports(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let t = part.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((a, b)) = t.split_once(['-', ':']) {
            if let (Ok(p1), Ok(p2)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                if p1 > 0 && p2 > 0 {
                    let (lo, hi) = if p1 <= p2 { (p1, p2) } else { (p2, p1) };
                    out.push(format!("{lo}:{hi}"));
                }
            }
        } else if let Ok(single) = t.parse::<u16>() {
            if single > 0 {
                out.push(format!("{single}:{single}"));
            }
        }
    }
    out
}

fn build_transport_block(p: &ProxyProfile) -> Option<Value> {
    match p.transport.trim().to_ascii_lowercase().as_str() {
        "ws" | "websocket" => {
            let (clean_path, ed_from_path) =
                crate::uri_parser::split_ws_path_early_data(&p.ws_path);
            let early_data = if p.ws_early_data > 0 {
                p.ws_early_data
            } else {
                ed_from_path
            };
            let mut ws = json!({
                "type": "ws",
                "path": clean_path
            });
            let host = first_clean_host(effective_transport_host(p));
            if !host.is_empty() {
                ws["headers"] = json!({ "Host": host });
            }
            if early_data > 0 {
                ws["max_early_data"] = json!(early_data);
                ws["early_data_header_name"] = json!("Sec-WebSocket-Protocol");
            }
            Some(ws)
        }
        "grpc" | "gun" => Some(json!({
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
                "path": ensure_leading_slash(&p.ws_path)
            });
            let host = first_clean_host(effective_transport_host(p));
            if !host.is_empty() {
                hu["host"] = json!(host);
            }
            Some(hu)
        }
        "http" | "h2" => {
            let mut h2 = json!({
                "type": "http",
                "path": ensure_leading_slash(&p.ws_path)
            });
            let raw_hosts = effective_transport_host(p);
            if !raw_hosts.is_empty() {
                let hosts: Vec<String> = raw_hosts
                    .split(',')
                    .map(|s| s.trim().trim_matches(|c| c == '[' || c == ']').to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !hosts.is_empty() {
                    h2["host"] = json!(hosts);
                }
            }
            Some(h2)
        }
        "quic" => Some(json!({ "type": "quic" })),
        _ => None,
    }
}

pub fn profile_to_wireguard_endpoint(p: &ProxyProfile) -> Option<Value> {
    if p.server.trim().is_empty()
        || p.private_key.trim().is_empty()
        || p.wg_public_key.trim().is_empty()
    {
        return None;
    }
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

    Some(json!({
        "type": "wireguard",
        "tag": p.id,
        "address": addresses,
        "private_key": p.private_key.trim(),
        "mtu": if p.mtu < 1200 { 1280 } else { p.mtu },
        "peers": [peer]
    }))
}

pub fn profile_to_outbound(p: &ProxyProfile, wdns_ports: &HashMap<String, u16>) -> Option<Value> {
    if p.protocol != Protocol::WhiteDns
        && p.protocol != Protocol::Wireguard
        && (p.server.trim().is_empty() || p.port == 0)
    {
        return None;
    }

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
            if p.uuid.trim().is_empty() {
                return None;
            }
            if p.security.trim().eq_ignore_ascii_case("reality")
                && p.reality_public_key.trim().is_empty()
            {
                return None;
            }
            let mut out = json!({
                "type": "vless",
                "tag": p.id,
                "server": p.server.trim(),
                "server_port": p.port,
                "uuid": p.uuid.trim(),
                "packet_encoding": "xudp"
            });
            let norm_flow = crate::uri_parser::normalize_vless_flow(&p.flow);
            let is_tcp = p.transport.trim().is_empty()
                || p.transport.trim().eq_ignore_ascii_case("tcp");
            let has_tls = matches!(
                p.security.trim().to_ascii_lowercase().as_str(),
                "tls" | "reality"
            );
            if norm_flow == "xtls-rprx-vision" && is_tcp && has_tls {
                out["flow"] = json!("xtls-rprx-vision");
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
            if p.uuid.trim().is_empty() {
                return None;
            }
            let mut out = json!({
                "type": "vmess",
                "tag": p.id,
                "server": p.server.trim(),
                "server_port": p.port,
                "uuid": p.uuid.trim(),
                "security": crate::uri_parser::normalize_vmess_cipher(&p.vmess_cipher),
                "alter_id": p.alter_id,
                "packet_encoding": "xudp"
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
            if p.security.trim().eq_ignore_ascii_case("reality")
                && p.reality_public_key.trim().is_empty()
            {
                return None;
            }
            let mut out = json!({
                "type": "trojan",
                "tag": p.id,
                "server": p.server.trim(),
                "server_port": p.port,
                "password": p.password
            });
            // Trojan defaults to TLS unless explicitly set to "none"
            let force_tls = !p.security.trim().eq_ignore_ascii_case("none");
            if let Some(tls) = build_tls_block(p, force_tls, true) {
                out["tls"] = tls;
            }
            if let Some(tr) = build_transport_block(p) {
                out["transport"] = tr;
            }
            Some(out)
        }
        Protocol::Shadowsocks => {
            let method = crate::uri_parser::normalize_ss_method_checked(&p.ss_method).ok()?;
            let mut out = json!({
                "type": "shadowsocks",
                "tag": p.id,
                "server": p.server.trim(),
                "server_port": p.port,
                "method": method,
                "password": p.password
            });
            let plug = p.ss_plugin.trim().to_ascii_lowercase();
            if matches!(plug.as_str(), "obfs-local" | "v2ray-plugin") {
                out["plugin"] = json!(plug);
                if !p.ss_plugin_opts.trim().is_empty() {
                    out["plugin_opts"] = json!(p.ss_plugin_opts.trim());
                }
            }
            Some(out)
        }
        Protocol::Hysteria2 => {
            let mut out = json!({
                "type": "hysteria2",
                "tag": p.id,
                "server": p.server.trim(),
                "server_port": p.port,
                "password": p.password
            });
            let hop_ports = parse_hy2_server_ports(&p.hy2_ports);
            if !hop_ports.is_empty() {
                out["server_ports"] = json!(hop_ports);
            }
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
    let raw_trimmed = pat.trim();
    let appimage_norm = crate::ring_log::normalize_appimage_stem(raw_trimmed);
    let trimmed = appimage_norm.as_deref().unwrap_or(raw_trimmed);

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
                        "Chrome.exe",
                        "google-chrome",
                        "google-chrome-stable",
                        "google-chrome-beta",
                        "google-chrome-unstable"
                    ]
                },
                {
                    "process_path_regex": [
                        r"(?i)^/opt/google/chrome(-beta|-unstable)?/chrome(\s+\(deleted\))?$",
                        r"(?i)^/app/extra/chrome(\s+\(deleted\))?$",
                        r"(?i)(^|[\\/])(google-)?chrome(-stable|-beta|-unstable)?(\.exe)?(\s+\(deleted\))?$"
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
                        "Firefox.exe",
                        "firefox-bin",
                        "firefox-esr",
                        "firefox-developer-edition",
                        "firefox-nightly"
                    ]
                },
                {
                    "process_path_regex": [
                        r"(?i)^/usr/lib/firefox(-esr|-developer-edition|-nightly)?/firefox(-bin)?(\s+\(deleted\))?$",
                        r"(?i)^/app/lib/firefox/firefox(-bin)?(\s+\(deleted\))?$",
                        r"(?i)(^|[\\/])firefox(-bin|-esr|-developer-edition|-nightly)?(\.exe)?(\s+\(deleted\))?$"
                    ]
                }
            ]
        }),
        "brave-browser" | "brave-browser-stable" | "brave-browser-beta" | "brave" | "brave.exe" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": ["brave", "brave.exe", "Brave.exe", "brave-browser", "brave-browser-stable", "brave-browser-beta"]
                },
                {
                    "process_path_regex": [
                        r"(?i)^/opt/brave\.com/brave(-beta|-nightly)?/brave(\s+\(deleted\))?$",
                        r"(?i)(^|[\\/])brave(-browser|-browser-stable|-browser-beta)?(\.exe)?(\s+\(deleted\))?$"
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
                        r"(?i)^/opt/microsoft/msedge(-beta|-dev)?/msedge(\s+\(deleted\))?$",
                        r"(?i)(^|[\\/])(msedge|microsoft-edge(-stable|-beta|-dev)?)(\.exe)?(\s+\(deleted\))?$"
                    ]
                }
            ]
        }),
        "chromium" | "chromium-browser" | "chromium.exe" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": ["chromium", "chromium-browser", "chromium.exe", "Chromium.exe"]
                },
                {
                    "process_path_regex": [
                        r"(?i)^/usr/lib/chromium(-browser)?/chromium(-browser)?(\s+\(deleted\))?$",
                        r"^/snap/chromium/.*",
                        r"(?i)(^|[\\/])chromium(-browser)?(\.exe)?(\s+\(deleted\))?$"
                    ]
                }
            ]
        }),
        "opera" | "opera-beta" | "opera-developer" | "opera.exe" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": ["opera", "opera-beta", "opera-developer", "opera.exe", "Opera.exe"]
                },
                {
                    "process_path_regex": [
                        r"(?i)(^|[\\/])opera(-beta|-developer)?(\.exe)?(\s+\(deleted\))?$"
                    ]
                }
            ]
        }),
        "vivaldi" | "vivaldi-bin" | "vivaldi-stable" | "vivaldi-snapshot" | "vivaldi.exe" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": ["vivaldi", "vivaldi-bin", "vivaldi-stable", "vivaldi-snapshot", "vivaldi.exe", "Vivaldi.exe"]
                },
                {
                    "process_path_regex": [
                        r"(?i)^/opt/vivaldi(-snapshot)?/vivaldi(-bin)?(\s+\(deleted\))?$",
                        r"(?i)(^|[\\/])vivaldi(-bin|-stable|-snapshot)?(\.exe)?(\s+\(deleted\))?$"
                    ]
                }
            ]
        }),
        "opencode"
        | "opencode-cli"
        | "opencode-pty"
        | "opencode-desktop"
        | "ai.opencode"
        | "ai.opencode.desktop"
        | "opencode.exe"
        | "opencode-cli.exe"
        | "ai.opencode.exe" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": [
                        "opencode",
                        "opencode-cli",
                        "opencode-pty",
                        "opencode-desktop",
                        "ai.opencode",
                        "opencode.exe",
                        "OpenCode.exe",
                        "opencode-cli.exe",
                        "opencode-pty.exe",
                        "ai.opencode.exe"
                    ]
                },
                {
                    "process_path_regex": [
                        r"(?i)[\\/](ai\.opencode(\.desktop)?|\.opencode)[\\/]",
                        r"(?i)[\\/]\.cache[\\/]opencode[\\/]",
                        r"(?i)^/tmp/\.mount_openco[^/]*/",
                        r"(?i)(^|[\\/])(ai\.opencode|opencode(-cli|-pty|-desktop)?)(\.exe)?(\s+\(deleted\))?$"
                    ]
                }
            ]
        }),
        "antigravity" | "antigravity-app" | "antigravity.exe" | "agy" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": [
                        "antigravity",
                        "antigravity-app",
                        "antigravity.exe",
                        "Antigravity",
                        "Antigravity.exe"
                    ]
                },
                {
                    "process_path_regex": [
                        r"(?i)[\\/]\.?antigravity[^\\/]*[\\/]",
                        r"(?i)^/tmp/\.mount_antigr[^/]*/",
                        r"(?i)(^|[\\/])antigravity(-app)?(\.exe)?(\s+\(deleted\))?$"
                    ]
                }
            ]
        }),
        "cursor" | "cursor-tunnel" | "cursor.exe" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": ["cursor", "Cursor", "cursor.exe", "Cursor.exe", "cursor-tunnel", "cursor-tunnel.exe"]
                },
                {
                    "process_path_regex": [
                        r"(?i)[\\/]\.?cursor[^\\/]*[\\/]",
                        r"(?i)^/tmp/\.mount_cursor[^/]*/",
                        r"(?i)(^|[\\/])cursor(-tunnel)?(\.exe)?(\s+\(deleted\))?$"
                    ]
                }
            ]
        }),
        "windsurf" | "windsurf.exe" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": ["windsurf", "Windsurf", "windsurf.exe", "Windsurf.exe"]
                },
                {
                    "process_path_regex": [
                        r"(?i)[\\/]\.?windsurf[^\\/]*[\\/]",
                        r"(?i)^/tmp/\.mount_windsu[^/]*/",
                        r"(?i)(^|[\\/])windsurf(\.exe)?(\s+\(deleted\))?$"
                    ]
                }
            ]
        }),
        "code" | "code.exe" | "code-oss" | "code-insiders" | "code-tunnel" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": [
                        "code",
                        "Code",
                        "code.exe",
                        "Code.exe",
                        "code-oss",
                        "code-insiders",
                        "Code - Insiders.exe",
                        "code-tunnel",
                        "code-tunnel.exe"
                    ]
                },
                {
                    "process_path_regex": [
                        r"(?i)^/usr/share/code(-insiders|-oss)?/",
                        r"(?i)^/opt/visual-studio-code(-insiders)?/",
                        r"(?i)[\\/]Microsoft VS Code( Insiders)?[\\/]",
                        r"(?i)[\\/]\.vscode(-insiders|-server|-oss)?[\\/]",
                        r"(?i)(^|[\\/])(code|code-oss|code-insiders|code-tunnel)(\.exe)?(\s+\(deleted\))?$"
                    ]
                }
            ]
        }),
        "codium" | "vscodium" | "codium.exe" | "vscodium.exe" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": ["codium", "vscodium", "codium.exe", "VSCodium.exe"]
                },
                {
                    "process_path_regex": [
                        r"(?i)^/usr/share/codium/",
                        r"(?i)[\\/]VSCodium[\\/]",
                        r"(?i)[\\/]\.vscode-oss[\\/]",
                        r"(?i)(^|[\\/])(codium|vscodium)(\.exe)?(\s+\(deleted\))?$"
                    ]
                }
            ]
        }),
        "zed" | "zed-editor" | "zed.exe" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": ["zed", "zed-editor", "zed.exe", "Zed.exe"]
                },
                {
                    "process_path_regex": [
                        r"(?i)^/usr/lib/zed/",
                        r"(?i)[\\/]\.config[\\/]zed[\\/]",
                        r"(?i)(^|[\\/])zed(-editor)?(\.exe)?(\s+\(deleted\))?$"
                    ]
                }
            ]
        }),
        "claude" | "claude-desktop" | "claude-native" | "claude.exe" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": ["claude", "claude-desktop", "claude-native", "claude.exe", "Claude.exe"]
                },
                {
                    "process_path_regex": [
                        r"(?i)[\\/](AnthropicClaude|\.claude(-desktop)?|claude-desktop)[\\/]",
                        r"(?i)^/tmp/\.mount_claude[^/]*/",
                        r"(?i)(^|[\\/])claude(-desktop|-native)?(\.exe)?(\s+\(deleted\))?$"
                    ]
                }
            ]
        }),
        "phpstorm" | "phpstorm64" | "phpstorm64.exe" | "phpstorm.sh" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                { "process_name": ["phpstorm", "phpstorm64.exe", "phpstorm.exe"] },
                { "process_path_regex": [r"(?i)[\\/]\.?phpstorm[^\\/]*[\\/]", r"(?i)(^|[\\/])phpstorm(64)?(\.sh|\.exe)?(\s+\(deleted\))?$"] }
            ]
        }),
        "pycharm" | "pycharm64" | "pycharm64.exe" | "pycharm.sh" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                { "process_name": ["pycharm", "pycharm64.exe", "pycharm.exe"] },
                { "process_path_regex": [r"(?i)[\\/]\.?pycharm[^\\/]*[\\/]", r"(?i)(^|[\\/])pycharm(64)?(\.sh|\.exe)?(\s+\(deleted\))?$"] }
            ]
        }),
        "idea" | "idea64" | "idea64.exe" | "idea.sh" | "intellij-idea-ultimate" | "intellij-idea-community" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                { "process_name": ["idea", "idea64.exe", "idea.exe"] },
                {
                    "process_path_regex": [
                        r"(?i)[\\/]\.?(intellij[-_ ]?idea|idea-IU|idea-IC)[^\\/]*[\\/]",
                        r"(?i)(^|[\\/])idea(64)?(\.sh|\.exe)?(\s+\(deleted\))?$"
                    ]
                }
            ]
        }),
        "webstorm" | "webstorm64" | "webstorm64.exe" | "webstorm.sh" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                { "process_name": ["webstorm", "webstorm64.exe", "webstorm.exe"] },
                { "process_path_regex": [r"(?i)[\\/]\.?webstorm[^\\/]*[\\/]", r"(?i)(^|[\\/])webstorm(64)?(\.sh|\.exe)?(\s+\(deleted\))?$"] }
            ]
        }),
        "goland" | "goland64" | "goland64.exe" | "goland.sh" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                { "process_name": ["goland", "goland64.exe", "goland.exe"] },
                { "process_path_regex": [r"(?i)[\\/]\.?goland[^\\/]*[\\/]", r"(?i)(^|[\\/])goland(64)?(\.sh|\.exe)?(\s+\(deleted\))?$"] }
            ]
        }),
        "clion" | "clion64" | "clion64.exe" | "clion.sh" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                { "process_name": ["clion", "clion64.exe", "clion.exe"] },
                { "process_path_regex": [r"(?i)[\\/]\.?clion[^\\/]*[\\/]", r"(?i)(^|[\\/])clion(64)?(\.sh|\.exe)?(\s+\(deleted\))?$"] }
            ]
        }),
        "rustrover" | "rustrover64" | "rustrover64.exe" | "rustrover.sh" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                { "process_name": ["rustrover", "rustrover64.exe", "rustrover.exe"] },
                { "process_path_regex": [r"(?i)[\\/]\.?rustrover[^\\/]*[\\/]", r"(?i)(^|[\\/])rustrover(64)?(\.sh|\.exe)?(\s+\(deleted\))?$"] }
            ]
        }),
        "rider" | "rider64" | "rider64.exe" | "rider.sh" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                { "process_name": ["rider", "rider64.exe", "rider.exe"] },
                { "process_path_regex": [r"(?i)[\\/]\.?rider[^\\/]*[\\/]", r"(?i)(^|[\\/])rider(64)?(\.sh|\.exe)?(\s+\(deleted\))?$"] }
            ]
        }),
        "datagrip" | "datagrip64" | "datagrip64.exe" | "datagrip.sh" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                { "process_name": ["datagrip", "datagrip64.exe", "datagrip.exe"] },
                { "process_path_regex": [r"(?i)[\\/]\.?datagrip[^\\/]*[\\/]", r"(?i)(^|[\\/])datagrip(64)?(\.sh|\.exe)?(\s+\(deleted\))?$"] }
            ]
        }),
        "android-studio" | "studio64" | "studio64.exe" | "studio.sh" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                { "process_name": ["android-studio", "studio", "studio64.exe", "studio.exe"] },
                {
                    "process_path_regex": [
                        r"(?i)[\\/]\.?android[-_ ]?studio[^\\/]*[\\/]",
                        r"(?i)(^|[\\/])(android-studio|studio64)(\.sh|\.exe)?(\s+\(deleted\))?$"
                    ]
                }
            ]
        }),
        "dbeaver" | "dbeaver-ce" | "dbeaver-ue" | "dbeaver-ee" | "dbeaver.exe" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                { "process_name": ["dbeaver", "dbeaver-ce", "dbeaver-ue", "dbeaver-ee", "dbeaver.exe"] },
                {
                    "process_path_regex": [
                        r"(?i)[\\/]\.?dbeaver[^\\/]*[\\/]",
                        r"(?i)(^|[\\/])dbeaver(-ce|-ue|-ee)?(\.exe)?(\s+\(deleted\))?$"
                    ]
                }
            ]
        }),
        "telegram" | "telegram-desktop" | "telegram.exe" | "org.telegram.desktop" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": [
                        "Telegram",
                        "telegram",
                        "telegram-desktop",
                        "Telegram.exe",
                        "telegram.exe",
                        "TelegramWidgetHelper",
                        "TelegramUpdater.exe"
                    ]
                },
                {
                    "process_path_regex": [
                        r"(?i)[\\/]telegram( desktop|helpers|-desktop)?[\\/]",
                        r"(?i)(^|[\\/])telegram(-desktop|widgethelper|updater)?(\.exe)?(\s+\(deleted\))?$"
                    ]
                }
            ]
        }),
        "discord"
        | "discord.exe"
        | "discord-ptb"
        | "discord-canary"
        | "discordptb.exe"
        | "discordcanary.exe"
        | "vesktop"
        | "vesktop.exe" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": [
                        "discord",
                        "Discord",
                        "Discord.exe",
                        "discord.exe",
                        "discord-ptb",
                        "discord-canary",
                        "DiscordPTB.exe",
                        "DiscordCanary.exe",
                        "vesktop",
                        "vesktop.exe"
                    ]
                },
                {
                    "process_path_regex": [
                        r"(?i)[\\/](discord(ptb|canary|-ptb|-canary)?|vesktop)[\\/]",
                        r"(?i)(^|[\\/])(discord(-ptb|-canary|ptb|canary)?|vesktop)(\.exe)?(\s+\(deleted\))?$"
                    ]
                }
            ]
        }),
        "slack" | "slack.exe" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                { "process_name": ["slack", "Slack", "slack.exe", "Slack.exe"] },
                { "process_path_regex": [r"(?i)[\\/]slack[\\/]", r"(?i)(^|[\\/])slack(\.exe)?(\s+\(deleted\))?$"] }
            ]
        }),
        "steam" | "steam.exe" | "steamwebhelper" | "steamwebhelper.exe" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": [
                        "steam",
                        "steam.exe",
                        "Steam.exe",
                        "steamwebhelper",
                        "steamwebhelper.exe",
                        "steamservice",
                        "steamservice.exe"
                    ]
                },
                {
                    "process_path_regex": [
                        r"(?i)(^|[\\/])(steam|steamwebhelper|steamservice)(\.exe)?(\s+\(deleted\))?$"
                    ]
                }
            ]
        }),
        "spotify" | "spotify.exe" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                { "process_name": ["spotify", "Spotify", "spotify.exe", "Spotify.exe"] },
                { "process_path_regex": [r"(?i)[\\/]spotify[\\/]", r"(?i)(^|[\\/])spotify(\.exe)?(\s+\(deleted\))?$"] }
            ]
        }),
        "obsidian" | "obsidian.exe" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                { "process_name": ["obsidian", "Obsidian", "obsidian.exe", "Obsidian.exe"] },
                {
                    "process_path_regex": [
                        r"(?i)[\\/]obsidian[\\/]",
                        r"(?i)^/tmp/\.mount_obsidi[^/]*/",
                        r"(?i)(^|[\\/])obsidian(\.exe)?(\s+\(deleted\))?$"
                    ]
                }
            ]
        }),
        "zoom" | "zoom.exe" | "zoomlauncher" => json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                {
                    "process_name": [
                        "zoom",
                        "ZoomLauncher",
                        "Zoom.exe",
                        "zoom.exe",
                        "ZoomWebviewHost.exe",
                        "CptHost.exe"
                    ]
                },
                {
                    "process_path_regex": [
                        r"(?i)[\\/]zoom(us)?[\\/]",
                        r"(?i)(^|[\\/])(zoom|zoomlauncher|zoomwebviewhost|cpthost)(\.exe)?(\s+\(deleted\))?$"
                    ]
                }
            ]
        }),
        _ => {
            let stem = trimmed
                .strip_suffix(".exe")
                .or_else(|| trimmed.strip_suffix(".EXE"))
                .unwrap_or(trimmed);
            let escaped_stem = escape_regex_literal(stem);
            let mut names = vec![trimmed.to_string()];
            if stem != trimmed {
                names.push(stem.to_string());
            } else {
                names.push(format!("{stem}.exe"));
            }
            let mut path_regexes = vec![format!(
                r"(?i)(^|[\\/]){escaped_stem}(\.exe)?(\s+\(deleted\))?$"
            )];
            // Generic Linux AppImage FUSE mount support: AppImage mounts at `/tmp/.mount_<First6Chars><Random>/`
            let mount_prefix: String = stem.chars().take(6).collect();
            if mount_prefix.len() >= 5
                && mount_prefix
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                let esc_mount = escape_regex_literal(&mount_prefix);
                path_regexes.push(format!(r"(?i)^/tmp/\.mount_{esc_mount}[^/]*/"));
            }
            json!({
                "type": "logical",
                "mode": "or",
                "rules": [
                    { "process_name": names },
                    { "process_path_regex": path_regexes }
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

fn is_usable_upstream_dns_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_loopback() || ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
        return false;
    }
    // Exclude Xetun TUN subnet (172.19.0.0/30) and censorship sinkhole (10.10.34.0/24)
    if o[0] == 172 && o[1] == 19 && o[2] == 0 && o[3] <= 3 {
        return false;
    }
    if o[0] == 10 && o[1] == 10 && o[2] == 34 {
        return false;
    }
    true
}

/// Detect the active physical upstream IPv4 DNS server on Linux and Windows so `dns-direct`
/// can dial UDP directly through `sing-box`'s interface-bound `direct` dialer without ever
/// looping back into `tun-in` via `systemd-resolved` (`127.0.0.53`) or Windows `Dnscache` (`svchost.exe`).
fn detect_system_ipv4_dns() -> Option<String> {
    #[cfg(not(target_os = "windows"))]
    {
        for path in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
            if let Ok(raw) = fs::read_to_string(path) {
                for line in raw.lines() {
                    let trimmed = line.split('#').next().unwrap_or("").trim();
                    if let Some(rest) = trimmed.strip_prefix("nameserver") {
                        if let Ok(ip) = rest.trim().parse::<std::net::Ipv4Addr>() {
                            if is_usable_upstream_dns_ipv4(ip) {
                                return Some(ip.to_string());
                            }
                        }
                    }
                }
            }
        }
        None
    }

    #[cfg(target_os = "windows")]
    {
        #[link(name = "dnsapi")]
        extern "system" {
            fn DnsQueryConfig(
                config: i32,
                flag: u32,
                adapter_name: *const u16,
                reserved: *mut std::ffi::c_void,
                buffer: *mut u32,
                buffer_len: *mut u32,
            ) -> i32;
        }
        const DNS_CONFIG_DNS_SERVER_LIST: i32 = 6;
        let mut buf = [0u32; 34];
        let mut byte_len = (buf.len() * std::mem::size_of::<u32>()) as u32;
        let rc = unsafe {
            DnsQueryConfig(
                DNS_CONFIG_DNS_SERVER_LIST,
                0,
                std::ptr::null(),
                std::ptr::null_mut(),
                buf.as_mut_ptr(),
                &mut byte_len,
            )
        };
        if rc == 0 {
            let count = (buf[0] as usize).min(buf.len() - 1);
            for &raw_addr in &buf[1..=count] {
                let ip = std::net::Ipv4Addr::from(raw_addr.to_ne_bytes());
                if is_usable_upstream_dns_ipv4(ip) {
                    return Some(ip.to_string());
                }
            }
        }
        None
    }
}

fn is_profile_usable_in_singbox(p: &ProxyProfile, wdns_ports: &HashMap<String, u16>) -> bool {
    if p.protocol == Protocol::Wireguard {
        profile_to_wireguard_endpoint(p).is_some()
    } else {
        profile_to_outbound(p, wdns_ports).is_some()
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
    let mut emitted_profile_ids: HashSet<String> = HashSet::new();

    for p in &cfg.profiles {
        if p.protocol == Protocol::Wireguard {
            if let Some(ep) = profile_to_wireguard_endpoint(p) {
                endpoints.push(ep);
                emitted_profile_ids.insert(p.id.clone());
            }
        } else if let Some(out) = profile_to_outbound(p, &rt.whitedns_ports) {
            outbounds.push(out);
            emitted_profile_ids.insert(p.id.clone());
        }
    }

    let raw_active_lbs = cfg.referenced_load_balancers();
    let test_url = cfg.active_test_target().url;
    let mut emitted_lb_ids: HashSet<String> = HashSet::new();

    for lb in &raw_active_lbs {
        let valid_members: Vec<String> = lb
            .proxy_ids
            .iter()
            .filter(|id| emitted_profile_ids.contains(*id))
            .cloned()
            .collect();
        if valid_members.is_empty() {
            continue;
        }
        emitted_lb_ids.insert(lb.id.clone());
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
                    "outbounds": valid_members,
                    "url": test_url,
                    "interval": "2m"
                }));
            } else {
                outbounds.push(json!({
                    "type": "urltest",
                    "tag": lb.id,
                    "outbounds": valid_members,
                    "url": test_url,
                    "interval": "2m"
                }));
            }
        } else {
            outbounds.push(json!({
                "type": "urltest",
                "tag": lb.id,
                "outbounds": valid_members,
                "url": test_url,
                "interval": "2m"
            }));
        }
    }

    let mut inbounds: Vec<Value> = Vec::new();
    let mut lb_internal_rules: Vec<Value> = Vec::new();

    for (pid, &mport) in &rt.lb_member_ports {
        if !emitted_profile_ids.contains(pid) {
            continue;
        }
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

    let uses_tun = !rt.probe_only
        && (cfg.mode == OperatingMode::Fixed
            || (cfg.mode == OperatingMode::AutoSwitch && cfg.auto_switch_tun));

    if !rt.probe_only {
        if cfg.mode != OperatingMode::Direct {
            inbounds.push(json!({
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": cfg.mixed_port
            }));
        }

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
        let usable_profiles: Vec<&ProxyProfile> = cfg
            .profiles
            .iter()
            .filter(|p| emitted_profile_ids.contains(&p.id))
            .collect();
        if !usable_profiles.is_empty() {
            let users: Vec<Value> = usable_profiles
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
            for p in usable_profiles {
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
            if p.local_port_enabled && emitted_profile_ids.contains(&p.id) {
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
        for lb in &raw_active_lbs {
            if lb.local_port_enabled && emitted_lb_ids.contains(&lb.id) {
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
        emitted_lb_ids.contains(t) || emitted_profile_ids.contains(t)
    };

    let is_socks_lb = |t: &str| -> bool {
        emitted_lb_ids.contains(t)
            && raw_active_lbs
                .iter()
                .any(|lb| lb.id == t && lb.strategy != "urltest" && rt.lb_listen_ports.contains_key(t))
    };

    let mut rule_targets_ordered: Vec<String> = Vec::new();
    for r in cfg.effective_ordered_rules() {
        if r.enabled && valid_target(&r.target) && !rule_targets_ordered.contains(&r.target) {
            rule_targets_ordered.push(r.target.clone());
        }
    }

    // DNS setup:
    // 1. `dns-direct` uses direct UDP to the active upstream IPv4 DNS server (bound directly to
    //    the physical NIC via `auto_detect_interface`), eliminating TUN `hijack-dns` infinite loops
    //    on Linux (`strict_route` / `systemd-resolved`) and Windows (`Dnscache` / `svchost.exe`).
    let dns_direct_entry = if let Some(dns_ip) = detect_system_ipv4_dns() {
        json!({
            "tag": "dns-direct",
            "type": "udp",
            "server": dns_ip
        })
    } else if uses_tun {
        json!({
            "tag": "dns-direct",
            "type": "udp",
            "server": "8.8.8.8"
        })
    } else {
        json!({
            "tag": "dns-direct",
            "type": "local"
        })
    };

    let mut dns_servers = vec![dns_direct_entry];
    let mut created_dns_tags: HashSet<String> = HashSet::new();

    // 2. `dns-remote`: in Auto-Switch with multiple rule proxies, automatically build a failover
    //    `dns-auto-urltest` outbound so `dns-remote` stays alive even if one proxy goes offline.
    let remote_detour = if cfg.mode == OperatingMode::Fixed && valid_target(&cfg.active_proxy_id) {
        Some(cfg.active_proxy_id.clone())
    } else if valid_target(&cfg.auto_fallback_target) {
        Some(cfg.auto_fallback_target.clone())
    } else if cfg.mode == OperatingMode::AutoSwitch && rule_targets_ordered.len() > 1 {
        let mut leaf_outbounds: Vec<String> = Vec::new();
        for t in &rule_targets_ordered {
            if emitted_profile_ids.contains(t) && !leaf_outbounds.contains(t) {
                leaf_outbounds.push(t.clone());
            } else if let Some(lb) = raw_active_lbs.iter().find(|x| &x.id == t) {
                for pid in &lb.proxy_ids {
                    if emitted_profile_ids.contains(pid) && !leaf_outbounds.contains(pid) {
                        leaf_outbounds.push(pid.clone());
                    }
                }
            }
        }
        if leaf_outbounds.len() > 1 {
            outbounds.push(json!({
                "type": "urltest",
                "tag": "dns-auto-urltest",
                "outbounds": leaf_outbounds,
                "url": test_url,
                "interval": "2m"
            }));
            Some("dns-auto-urltest".to_string())
        } else {
            rule_targets_ordered.first().cloned()
        }
    } else if let Some(rt_target) = rule_targets_ordered.first() {
        Some(rt_target.clone())
    } else if let Some(first_lb) = raw_active_lbs.iter().find(|lb| emitted_lb_ids.contains(&lb.id)) {
        Some(first_lb.id.clone())
    } else if valid_target(&cfg.active_proxy_id) {
        Some(cfg.active_proxy_id.clone())
    } else {
        cfg.profiles
            .iter()
            .find(|p| emitted_profile_ids.contains(&p.id))
            .map(|p| p.id.clone())
    };

    if let Some(detour) = remote_detour {
        let dns_type = dns_transport_for_target(cfg, &detour);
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
            || cfg.mode == OperatingMode::ProxyOnly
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
    let mut route_rules = vec![json!({ "action": "sniff", "timeout": "150ms" })];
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
                for r in cfg.effective_ordered_rules() {
                    if !r.enabled {
                        continue;
                    }
                    let pat = r.pattern.trim();
                    if pat.is_empty() {
                        continue;
                    }
                    // Skip rules referencing a temporarily disabled LB group or invalid node without erasing the rule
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

                    if r.target == "direct" {
                        // Always emit explicit dns-direct rule so top-level direct domain rules are
                        // never shadowed by lower-priority app/domain proxy DNS rules below them.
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
                    } else if r.target != "reject" && valid_target(&r.target) {
                        let target_dns_tag = format!("dns-{}", r.target);
                        if created_dns_tags.insert(target_dns_tag.clone()) {
                            dns_servers.push(json!({
                                "tag": target_dns_tag,
                                "type": dns_transport_for_target(cfg, &r.target),
                                "server": cfg.remote_dns.trim(),
                                "detour": r.target
                            }));
                        }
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

                // IMPORTANT: In Auto-Switch mode (both TUN and System Proxy), unmatched traffic on BOTH
                // `tun-in` and `mixed-in` MUST honor `auto_fallback_target` (`direct` by default)!
                // Never override `mixed-in` to `active_proxy_id` here.
                if cfg.auto_fallback_target == "reject" {
                    route_rules.push(json!({ "action": "reject" }));
                } else if valid_target(&cfg.auto_fallback_target) {
                    if !target_supports_udp_reliable(cfg, &cfg.auto_fallback_target) {
                        route_rules.push(json!({
                            "network": "udp",
                            "port": [443],
                            "action": "reject"
                        }));
                    }
                    if is_socks_lb(&cfg.auto_fallback_target) {
                        route_rules.push(json!({
                            "network": "udp",
                            "outbound": format!("{}-urltest", cfg.auto_fallback_target)
                        }));
                    }
                    final_outbound = cfg.auto_fallback_target.clone();
                } else {
                    final_outbound = "direct".to_string();
                }
            }
            OperatingMode::ProxyOnly => {
                // Mixed port routes to chosen active proxy/LB (or first available profile),
                // while each dedicated local port routes strictly to its own profile via dedicated_route_rules.
                let mixed_target = if valid_target(&cfg.active_proxy_id) {
                    Some(cfg.active_proxy_id.clone())
                } else if let Some(first_lb) =
                    raw_active_lbs.iter().find(|lb| emitted_lb_ids.contains(&lb.id))
                {
                    Some(first_lb.id.clone())
                } else {
                    cfg.profiles
                        .iter()
                        .find(|p| emitted_profile_ids.contains(&p.id))
                        .map(|p| p.id.clone())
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
        "default_domain_resolver": {
            "server": "dns-direct",
            "strategy": "ipv4_only"
        },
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

        let usable_set: HashSet<String> = cfg
            .profiles
            .iter()
            .filter(|p| is_profile_usable_in_singbox(p, &wdns_ports))
            .map(|p| p.id.clone())
            .collect();

        let mut lb_member_ports: HashMap<String, u16> = HashMap::new();
        let mut lb_listen_ports: HashMap<String, u16> = HashMap::new();

        for lb in cfg.referenced_load_balancers() {
            if lb.strategy != "urltest" {
                let mut group_members = Vec::new();
                for pid in &lb.proxy_ids {
                    if !usable_set.contains(pid) {
                        continue;
                    }
                    let mport = if let Some(&existing_p) = lb_member_ports.get(pid) {
                        existing_p
                    } else {
                        let alloc = allocate_ephemeral_port()?;
                        lb_member_ports.insert(pid.clone(), alloc);
                        alloc
                    };
                    group_members.push((pid.clone(), mport));
                }
                if !group_members.is_empty() {
                    let lport = self.load_balancer.start_group(group_members, &lb.strategy)?;
                    lb_listen_ports.insert(lb.id.clone(), lport);
                }
            }
        }

        let probe_port = if usable_set.is_empty() {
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

        // Deterministically wait until sing-box finishes binding its local listeners (or exits on error)
        let mut required_ports: Vec<u16> = vec![clash_port];
        if let Some(pp) = probe_port {
            required_ports.push(pp);
        }
        if !probe_only && cfg.mode != OperatingMode::Direct {
            required_ports.push(cfg.mixed_port);
        }

        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(3000);
        let mut all_bound = false;
        while std::time::Instant::now() < deadline {
            if !self.is_running() {
                break;
            }
            let ready = required_ports.iter().all(|&p| {
                std::net::TcpStream::connect_timeout(
                    &std::net::SocketAddr::from(([127, 0, 0, 1], p)),
                    std::time::Duration::from_millis(20),
                )
                .is_ok()
            });
            if ready {
                all_bound = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }

        if all_bound {
            // Brief settle check to catch immediate post-bind TUN/Wintun error
            std::thread::sleep(std::time::Duration::from_millis(40));
        }

        if !self.is_running() {
            std::thread::sleep(std::time::Duration::from_millis(60));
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
        if raw_tag == "direct"
            || raw_tag == "reject"
            || raw_tag == "dns-out"
            || raw_tag == "dns-auto-urltest"
            || raw_tag.is_empty()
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

    #[test]
    fn autoswitch_direct_fallback_never_hijacks_mixed_in_and_isolates_invalid_nodes() {
        let sb_bin = ensure_singbox_binary().unwrap();
        for tun_on in [true, false] {
            let mut cfg = XetunConfig::default();
            cfg.mode = OperatingMode::AutoSwitch;
            cfg.auto_switch_tun = tun_on;
            cfg.auto_fallback_target = "direct".to_string();
            cfg.active_proxy_id = "p_dead_first".to_string();

            // Simulate a broken/empty node at index 0 + two working CDN/Reality nodes
            let mut p_bad = ProxyProfile::default();
            p_bad.id = "p_bad".into();
            p_bad.protocol = Protocol::Shadowsocks;
            p_bad.server = "198.51.100.99".into();
            p_bad.port = 8388;
            p_bad.ss_method = "rc4-md5".into(); // unsupported legacy cipher must be isolated, not crash sing-box

            let mut p_cdn = ProxyProfile::default();
            p_cdn.id = "p_cdn".into();
            p_cdn.protocol = Protocol::Vless;
            p_cdn.server = "104.16.1.1".into();
            p_cdn.port = 443;
            p_cdn.uuid = "11111111-1111-1111-1111-111111111111".into();
            p_cdn.security = "tls".into();
            p_cdn.transport = "ws".into();
            p_cdn.ws_host = "worker.example.dev".into();
            p_cdn.ws_path = "/?ed=2048".into(); // legacy saved ?ed=2048 path

            let mut p_tr = ProxyProfile::default();
            p_tr.id = "p_tr".into();
            p_tr.protocol = Protocol::Trojan;
            p_tr.server = "198.51.100.25".into();
            p_tr.port = 443;
            p_tr.password = "trojanpw".into();
            p_tr.security = "".into(); // empty security on Trojan must self-heal to TLS

            cfg.profiles = vec![p_bad, p_cdn, p_tr];
            cfg.rules = vec![
                RoutingRule {
                    id: "r_dir_top".into(),
                    enabled: true,
                    match_type: RuleMatchType::DomainSuffix,
                    pattern: "shaparak.ir*".into(),
                    target: "direct".into(),
                    note: "".into(),
                },
                RoutingRule {
                    id: "r_yt".into(),
                    enabled: true,
                    match_type: RuleMatchType::DomainSuffix,
                    pattern: "youtube.com*".into(),
                    target: "p_cdn".into(),
                    note: "".into(),
                },
                RoutingRule {
                    id: "r_win_app".into(),
                    enabled: true,
                    match_type: RuleMatchType::ProcessName,
                    pattern: "Discord.exe".into(),
                    target: "p_tr".into(),
                    note: "".into(),
                },
            ];

            let val = generate_singbox_config(&cfg).unwrap();
            assert_eq!(val["route"]["final"], "direct");
            assert_eq!(val["route"]["default_domain_resolver"]["server"], "dns-direct");
            assert_eq!(val["route"]["default_domain_resolver"]["strategy"], "ipv4_only");

            // Verify mixed-in is NEVER overridden away from direct fallback in Auto-Switch!
            let rules = val["route"]["rules"].as_array().unwrap();
            let has_mixed_hijack = rules.iter().any(|r| {
                r.get("inbound")
                    .and_then(|i| i.as_array())
                    .map(|arr| arr.iter().any(|v| v.as_str() == Some("mixed-in")))
                    .unwrap_or(false)
            });
            assert!(
                !has_mixed_hijack,
                "Auto-Switch must never hijack unmatched mixed-in traffic away from direct fallback!"
            );

            // Verify CDN WS outbound auto-extracted early data and fell back TLS SNI to ws_host
            let cdn_out = val["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|o| o["tag"] == "p_cdn")
                .unwrap();
            assert_eq!(cdn_out["tls"]["server_name"], "worker.example.dev");
            assert_eq!(cdn_out["transport"]["path"], "/");
            assert_eq!(cdn_out["transport"]["max_early_data"], 2048);
            assert_eq!(
                cdn_out["transport"]["early_data_header_name"],
                "Sec-WebSocket-Protocol"
            );

            // Verify Trojan with empty security self-healed to TLS enabled
            let tr_out = val["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|o| o["tag"] == "p_tr")
                .unwrap();
            assert_eq!(tr_out["tls"]["enabled"], true);

            // Validate against sing-box 1.14.8 check
            let tmp = std::env::temp_dir().join(format!("xetun_direct_fb_test_{tun_on}.json"));
            fs::write(&tmp, serde_json::to_string_pretty(&val).unwrap()).unwrap();
            let out = Command::new(&sb_bin)
                .args(["check", "-c"])
                .arg(&tmp)
                .output()
                .expect("sing-box check must run");
            let _ = fs::remove_file(&tmp);
            assert!(
                out.status.success(),
                "sing-box 1.14.11 check failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    #[test]
    fn all_unified_multiprocess_app_rules_pass_singbox_check() {
        let sb_bin = ensure_singbox_binary().unwrap();
        let mut cfg = XetunConfig::default();
        cfg.mode = OperatingMode::AutoSwitch;
        cfg.auto_switch_tun = true;

        let mut p = ProxyProfile::default();
        p.id = "p_main".into();
        p.protocol = Protocol::Socks5;
        p.server = "198.51.100.10".into();
        p.port = 1080;
        cfg.profiles = vec![p];

        let app_patterns = [
            "opencode",
            "antigravity",
            "cursor",
            "windsurf",
            "code",
            "codium",
            "zed",
            "claude",
            "phpstorm",
            "pycharm",
            "idea",
            "webstorm",
            "goland",
            "clion",
            "rustrover",
            "rider",
            "datagrip",
            "android-studio",
            "dbeaver",
            "chrome",
            "firefox",
            "brave",
            "msedge",
            "chromium",
            "opera",
            "vivaldi",
            "telegram-desktop",
            "discord",
            "slack",
            "steam",
            "spotify",
            "obsidian",
            "zoom",
            "artcraft-launcher",
            "opencode-desktop-linux-x86_64_89f5d16ce73fca0ea55e132ee05e606f.AppImage",
        ];

        cfg.rules = app_patterns
            .iter()
            .enumerate()
            .map(|(idx, pat)| RoutingRule {
                id: format!("r_app_{idx}"),
                enabled: true,
                match_type: RuleMatchType::ProcessName,
                pattern: (*pat).to_string(),
                target: "p_main".into(),
                note: String::new(),
            })
            .collect();

        let val = generate_singbox_config(&cfg).unwrap();
        let raw = serde_json::to_string_pretty(&val).unwrap();
        assert!(raw.contains("opencode-cli"));
        assert!(raw.contains("ai.opencode"));
        assert!(raw.contains("steamwebhelper"));
        assert!(raw.contains(".mount_artcra"));

        let tmp = std::env::temp_dir().join("xetun_all_app_suites_check.json");
        fs::write(&tmp, &raw).unwrap();
        let out = Command::new(&sb_bin)
            .args(["check", "-c"])
            .arg(&tmp)
            .output()
            .expect("sing-box check must run");
        let _ = fs::remove_file(&tmp);
        assert!(
            out.status.success(),
            "sing-box 1.14.11 check failed on multi-process app rules: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
