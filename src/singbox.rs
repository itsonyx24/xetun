use flate2::read::GzDecoder;
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::sync::broadcast;

use crate::config::{
    config_dir, singbox_runtime_config_path, OperatingMode, Protocol, ProxyProfile,
    RuleMatchType, XetunConfig,
};

const EMBEDDED_SINGBOX_GZ: &[u8] = include_bytes!("../bundled/sing-box.gz");
const SINGBOX_BUNDLED_VERSION: &str = "1.14.4";

pub fn singbox_binary_path() -> PathBuf {
    config_dir().join("bin").join("sing-box")
}

/// Ensure the embedded static sing-box binary is extracted and executable.
pub fn ensure_singbox_binary() -> Result<PathBuf, String> {
    let bin_path = singbox_binary_path();
    let bin_dir = bin_path.parent().unwrap();
    let ver_path = bin_dir.join("sing-box.version");

    if bin_path.is_file() {
        if let Ok(ver) = fs::read_to_string(&ver_path) {
            if ver.trim() == SINGBOX_BUNDLED_VERSION {
                return Ok(bin_path);
            }
        }
    }

    fs::create_dir_all(bin_dir).map_err(|e| format!("Failed creating bin dir: {e}"))?;
    let tmp_path = bin_dir.join("sing-box.tmp");

    let mut decoder = GzDecoder::new(EMBEDDED_SINGBOX_GZ);
    let mut out_bytes = Vec::with_capacity(80 * 1024 * 1024);
    decoder
        .read_to_end(&mut out_bytes)
        .map_err(|e| format!("Failed decompressing embedded sing-box: {e}"))?;

    fs::write(&tmp_path, &out_bytes)
        .map_err(|e| format!("Failed writing sing-box binary: {e}"))?;
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("Failed setting executable permission on sing-box: {e}"))?;
    fs::rename(&tmp_path, &bin_path)
        .map_err(|e| format!("Failed finalizing sing-box binary: {e}"))?;
    let _ = fs::write(&ver_path, SINGBOX_BUNDLED_VERSION);

    Ok(bin_path)
}

fn build_tls_block(p: &ProxyProfile) -> Option<Value> {
    if p.security == "none" || p.security.is_empty() {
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

    if !p.fingerprint.trim().is_empty() {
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
            "service_name": p.grpc_service_name.trim()
        })),
        _ => None,
    }
}

pub fn profile_to_outbound(p: &ProxyProfile) -> Value {
    match p.protocol {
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
            if let Some(tls) = build_tls_block(p) {
                out["tls"] = tls;
            }
            if let Some(tr) = build_transport_block(p) {
                out["transport"] = tr;
            }
            out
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
            if let Some(tls) = build_tls_block(p) {
                out["tls"] = tls;
            }
            if let Some(tr) = build_transport_block(p) {
                out["transport"] = tr;
            }
            out
        }
        Protocol::Trojan => {
            let mut out = json!({
                "type": "trojan",
                "tag": p.id,
                "server": p.server.trim(),
                "server_port": p.port,
                "password": p.password
            });
            if let Some(tls) = build_tls_block(p) {
                out["tls"] = tls;
            }
            if let Some(tr) = build_transport_block(p) {
                out["transport"] = tr;
            }
            out
        }
        Protocol::Shadowsocks => {
            json!({
                "type": "shadowsocks",
                "tag": p.id,
                "server": p.server.trim(),
                "server_port": p.port,
                "method": if p.ss_method.trim().is_empty() { "aes-256-gcm" } else { p.ss_method.trim() },
                "password": p.password
            })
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
            out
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
            out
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
            out
        }
    }
}

pub fn has_enabled_dedicated_ports(cfg: &XetunConfig) -> bool {
    cfg.profiles
        .iter()
        .any(|p| p.local_port_enabled && p.local_port.is_some())
}

fn profile_supports_udp_reliable(cfg: &XetunConfig, profile_id: &str) -> bool {
    cfg.profiles
        .iter()
        .find(|p| p.id == profile_id)
        .map(|p| {
            !matches!(
                p.protocol,
                Protocol::Socks4
                    | Protocol::Socks5
                    | Protocol::Http
                    | Protocol::Https
                    | Protocol::Ssh
            )
        })
        .unwrap_or(true)
}

fn dns_transport_for_profile(cfg: &XetunConfig, profile_id: &str) -> &'static str {
    if profile_supports_udp_reliable(cfg, profile_id) {
        "udp"
    } else {
        "tcp"
    }
}

fn expand_process_names(pat: &str) -> Vec<String> {
    match pat.to_ascii_lowercase().as_str() {
        "google-chrome-stable" | "google-chrome" | "chrome" => vec![
            "chrome".to_string(),
            "google-chrome".to_string(),
            "google-chrome-stable".to_string(),
        ],
        "firefox" | "firefox-esr" | "firefox-bin" => vec![
            "firefox".to_string(),
            "firefox-esr".to_string(),
            "firefox-bin".to_string(),
        ],
        "brave-browser" | "brave" => {
            vec!["brave".to_string(), "brave-browser".to_string()]
        }
        "microsoft-edge-stable" | "microsoft-edge" | "msedge" => vec![
            "msedge".to_string(),
            "microsoft-edge".to_string(),
            "microsoft-edge-stable".to_string(),
        ],
        "chromium" | "chromium-browser" => {
            vec!["chromium".to_string(), "chromium-browser".to_string()]
        }
        _ => vec![pat.to_string()],
    }
}

pub fn generate_singbox_config(cfg: &XetunConfig) -> Result<Value, String> {
    let mut outbounds = vec![json!({ "type": "direct", "tag": "direct" })];
    for p in &cfg.profiles {
        outbounds.push(profile_to_outbound(p));
    }

    let mut inbounds: Vec<Value> = Vec::new();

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
        let mut tun_in = json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "xetun0",
            "address": ["172.19.0.1/30"],
            "auto_route": true,
            "strict_route": false,
            "stack": "gvisor"
        });
        if cfg.bypass_lan {
            tun_in["route_exclude_address"] = json!([
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "fc00::/7"
            ]);
        }
        inbounds.insert(0, tun_in);
    }

    // Dedicated per-proxy local ports (independent of Auto-Switch rules or Fixed/Direct mode)
    let mut dedicated_route_rules: Vec<Value> = Vec::new();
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

    // DNS setup
    let remote_detour = if cfg.mode == OperatingMode::Fixed && !cfg.active_proxy_id.is_empty() {
        Some(cfg.active_proxy_id.clone())
    } else if !cfg.auto_fallback_target.is_empty()
        && cfg.auto_fallback_target != "direct"
        && cfg.auto_fallback_target != "reject"
    {
        Some(cfg.auto_fallback_target.clone())
    } else {
        cfg.profiles.first().map(|p| p.id.clone())
    };

    let mut dns_servers = vec![json!({
        "tag": "dns-direct",
        "type": "local"
    })];
    let mut dns_server_tags: HashSet<String> = HashSet::new();

    if let Some(detour) = remote_detour {
        let dns_type = dns_transport_for_profile(cfg, &detour);
        dns_server_tags.insert(detour.clone());
        dns_servers.push(json!({
            "tag": "dns-remote",
            "type": dns_type,
            "server": cfg.remote_dns.trim(),
            "detour": detour
        }));
    }

    let dns_final = if cfg.mode == OperatingMode::Fixed && dns_servers.len() > 1 {
        "dns-remote"
    } else {
        "dns-direct"
    };

    // Route & DNS rules
    let mut dns_rules: Vec<Value> = Vec::new();
    let mut route_rules = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
        json!({
            "process_name": [
                "sing-box", "xetun", "xray", "v2ray", "mihomo", "clash",
                "hysteria", "tuic", "frpc", "frps", "Throne", "ThroneCore",
                "nekobox", "nekoray", "ssh", "sshd", "openvpn", "tailscaled"
            ],
            "outbound": "direct"
        }),
        json!({ "ip_cidr": ["127.0.0.0/8", "::1/128"], "outbound": "direct" }),
        json!({
            "ip_cidr": ["10.10.34.0/24", "2001:4188:2:600::/48"],
            "action": "resolve",
            "strategy": "ipv4_only"
        }),
    ];
    route_rules.extend(dedicated_route_rules);

    let mut final_outbound = "direct".to_string();

    match cfg.mode {
        OperatingMode::Fixed => {
            if !cfg.active_proxy_id.is_empty()
                && cfg.profiles.iter().any(|p| p.id == cfg.active_proxy_id)
            {
                if !profile_supports_udp_reliable(cfg, &cfg.active_proxy_id) {
                    route_rules.push(json!({
                        "network": "udp",
                        "port": [443],
                        "action": "reject"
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

                let mut rule_obj = match r.match_type {
                    RuleMatchType::ProcessName => json!({ "process_name": expand_process_names(pat) }),
                    RuleMatchType::ProcessPath => json!({ "process_path": [pat] }),
                    RuleMatchType::DomainSuffix => {
                        let cleaned = pat.trim_start_matches("*.").trim_start_matches('.');
                        json!({ "domain_suffix": [cleaned] })
                    }
                    RuleMatchType::DomainExact => json!({ "domain": [pat] }),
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

                // Ensure DNS for proxied apps/domains resolves via that rule's target proxy
                if r.target != "direct" && r.target != "reject" {
                    if !dns_server_tags.contains(&r.target)
                        && cfg.profiles.iter().any(|p| p.id == r.target)
                    {
                        dns_server_tags.insert(r.target.clone());
                        dns_servers.push(json!({
                            "tag": format!("dns-{}", r.target),
                            "type": dns_transport_for_profile(cfg, &r.target),
                            "server": cfg.remote_dns.trim(),
                            "detour": r.target
                        }));
                    }
                    let target_dns_tag = if dns_servers.iter().any(|s| s["tag"] == format!("dns-{}", r.target)) {
                        format!("dns-{}", r.target)
                    } else if dns_servers.len() > 1 {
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
                        && !profile_supports_udp_reliable(cfg, &r.target)
                    {
                        let mut quic_reject = rule_obj.clone();
                        quic_reject["network"] = json!("udp");
                        quic_reject["port"] = json!([443]);
                        quic_reject["action"] = json!("reject");
                        route_rules.push(quic_reject);
                    }
                    rule_obj["outbound"] = json!(r.target);
                }
                route_rules.push(rule_obj);
            }

            if cfg.auto_fallback_target == "reject" {
                route_rules.push(json!({ "action": "reject" }));
            } else if !cfg.auto_fallback_target.is_empty() {
                final_outbound = cfg.auto_fallback_target.clone();
            }
        }
        OperatingMode::Direct => {}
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

    Ok(json!({
        "log": {
            "level": "info",
            "timestamp": false
        },
        "dns": dns_block,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": true,
            "find_process": true,
            "default_domain_resolver": "dns-direct",
            "rules": route_rules,
            "final": final_outbound
        },
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{}", cfg.clash_api_port)
            }
        }
    }))
}

pub struct SingBoxProcess {
    child: Option<Child>,
    pub last_error: Option<String>,
    pub core_logs: Arc<StdMutex<VecDeque<String>>>,
    log_tx: Option<broadcast::Sender<Value>>,
}

impl SingBoxProcess {
    pub fn new(log_tx: Option<broadcast::Sender<Value>>) -> Self {
        Self {
            child: None,
            last_error: None,
            core_logs: Arc::new(StdMutex::new(VecDeque::with_capacity(250))),
            log_tx,
        }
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
                    false
                }
                Err(e) => {
                    self.last_error = Some(format!("sing-box status check failed: {e}"));
                    self.child = None;
                    false
                }
            }
        } else {
            false
        }
    }

    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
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
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub fn apply_config(&mut self, cfg: &XetunConfig) -> Result<(), String> {
        self.stop();
        self.last_error = None;

        if cfg.mode == OperatingMode::Direct && !has_enabled_dedicated_ports(cfg) {
            return Ok(());
        }

        let sb_json = generate_singbox_config(cfg)?;
        let path = singbox_runtime_config_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("Failed creating config dir: {e}"))?;
        }
        let raw = serde_json::to_string_pretty(&sb_json)
            .map_err(|e| format!("Failed serializing sing-box config: {e}"))?;
        fs::write(&path, raw).map_err(|e| format!("Failed writing sing-box config: {e}"))?;

        let sb_bin = ensure_singbox_binary()?;

        let check = Command::new(&sb_bin)
            .args(["check", "-c"])
            .arg(&path)
            .output()
            .map_err(|e| format!("Failed to invoke sing-box: {e}"))?;

        if !check.status.success() {
            let err_msg = String::from_utf8_lossy(&check.stderr).trim().to_string();
            self.last_error = Some(err_msg.clone());
            return Err(format!("sing-box config validation failed: {err_msg}"));
        }

        let mut child = Command::new(&sb_bin)
            .args(["run", "-c"])
            .arg(&path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to start sing-box: {e}"))?;

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        self.child = Some(child);

        // Drain stdout & stderr continuously into ring buffer (prevents pipe buffer deadlock!)
        let logs_ref1 = Arc::clone(&self.core_logs);
        let tx_ref1 = self.log_tx.clone();
        if let Some(out_pipe) = stdout {
            std::thread::spawn(move || {
                let reader = BufReader::new(out_pipe);
                for line in reader.lines().map_while(Result::ok) {
                    push_core_log(&logs_ref1, &tx_ref1, line);
                }
            });
        }

        let logs_ref2 = Arc::clone(&self.core_logs);
        let tx_ref2 = self.log_tx.clone();
        if let Some(err_pipe) = stderr {
            std::thread::spawn(move || {
                let reader = BufReader::new(err_pipe);
                for line in reader.lines().map_while(Result::ok) {
                    push_core_log(&logs_ref2, &tx_ref2, line);
                }
            });
        }

        // Briefly wait to catch immediate startup failures (e.g., TUN permission denied)
        std::thread::sleep(std::time::Duration::from_millis(250));
        if let Some(c) = &mut self.child {
            if let Ok(Some(status)) = c.try_wait() {
                let last_line = self
                    .core_logs
                    .lock()
                    .unwrap()
                    .back()
                    .cloned()
                    .unwrap_or_else(|| format!("sing-box stopped immediately ({status})"));
                self.child = None;
                self.last_error = Some(last_line.clone());
                return Err(last_line);
            }
        }

        Ok(())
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
    fn generated_singbox_config_passes_singbox_check() {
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

        let mut p_ssh = ProxyProfile::default();
        p_ssh.id = "p_ssh".into();
        p_ssh.protocol = Protocol::Ssh;
        p_ssh.server = "1.2.3.5".into();
        p_ssh.port = 22;
        p_ssh.username = "ubuntu".into();
        p_ssh.password = "pw".into();

        cfg.profiles = vec![p_vless, p_ssh];
        cfg.rules = vec![
            RoutingRule {
                id: "r1".into(),
                enabled: true,
                match_type: RuleMatchType::ProcessName,
                pattern: "firefox".into(),
                target: "p_vless".into(),
                note: "".into(),
            },
            RoutingRule {
                id: "r2".into(),
                enabled: true,
                match_type: RuleMatchType::DomainSuffix,
                pattern: "*.github.com".into(),
                target: "p_ssh".into(),
                note: "".into(),
            },
            RoutingRule {
                id: "r3".into(),
                enabled: true,
                match_type: RuleMatchType::IpCidr,
                pattern: "1.1.1.1".into(),
                target: "reject".into(),
                note: "".into(),
            },
        ];

        let sb_bin = ensure_singbox_binary().unwrap();
        let val = generate_singbox_config(&cfg).unwrap();
        let tmp = std::env::temp_dir().join("xetun_singbox_check_test.json");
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
    fn dedicated_port_generates_valid_direct_mode_singbox_config() {
        let mut cfg = XetunConfig::default();
        cfg.mode = OperatingMode::Direct;

        let mut p = ProxyProfile::default();
        p.id = "p_ded".into();
        p.local_port_enabled = true;
        p.local_port = Some(2080);
        cfg.profiles = vec![p];

        assert!(has_enabled_dedicated_ports(&cfg));
        let val = generate_singbox_config(&cfg).unwrap();
        let inbounds = val["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 1);
        assert_eq!(inbounds[0]["tag"], "port-in-p_ded");
        assert_eq!(inbounds[0]["listen_port"], 2080);
    }
}
