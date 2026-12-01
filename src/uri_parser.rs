use base64::{engine::general_purpose, Engine as _};
use serde_json::{json, Value};
use std::collections::HashMap;
use url::Url;

use crate::config::{
    next_available_color, Protocol, ProxyProfile, RoutingRule, RuleMatchType, XetunConfig,
};

fn decode_b64_flexible(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    let normalized = trimmed.replace('-', "+").replace('_', "/");
    let clean: String = normalized.chars().filter(|c| !c.is_whitespace()).collect();
    let padded = match clean.len() % 4 {
        2 => format!("{clean}=="),
        3 => format!("{clean}="),
        _ => clean,
    };
    let bytes = general_purpose::STANDARD
        .decode(padded.as_bytes())
        .map_err(|e| format!("Base64 decode failed: {e}"))?;
    String::from_utf8(bytes).map_err(|e| format!("Invalid UTF-8 in base64 payload: {e}"))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn query_map(url: &Url) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(raw_q) = url.query() {
        for pair in raw_q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = match pair.split_once('=') {
                Some((k, v)) => (percent_decode(k), percent_decode(v)),
                None => (percent_decode(pair), String::new()),
            };
            map.insert(k.to_lowercase(), v);
        }
    }
    map
}

fn parse_bool_param(q: &HashMap<String, String>, keys: &[&str]) -> bool {
    for k in keys {
        if let Some(v) = q.get(*k) {
            let l = v.trim().to_lowercase();
            if l == "1" || l == "true" || l == "yes" {
                return true;
            }
        }
    }
    false
}

fn normalize_transport_name(raw: &str) -> String {
    match raw.trim().to_lowercase().as_str() {
        "ws" | "websocket" => "ws".to_string(),
        "grpc" | "gun" => "grpc".to_string(),
        "httpupgrade" | "xhttp" | "splithttp" => "httpupgrade".to_string(),
        "h2" | "http" => "http".to_string(),
        _ => "tcp".to_string(),
    }
}

pub fn parse_proxy_uri(
    raw_uri: &str,
    existing_profiles: &[ProxyProfile],
) -> Result<ProxyProfile, String> {
    let trimmed = raw_uri.trim();
    if trimmed.is_empty() {
        return Err("Empty URI".to_string());
    }

    let lower = trimmed.to_lowercase();
    let mut profile = if lower.starts_with("vmess://") {
        parse_vmess_uri(trimmed)?
    } else if lower.starts_with("vless://") {
        parse_vless_uri(trimmed)?
    } else if lower.starts_with("trojan://") {
        parse_trojan_uri(trimmed)?
    } else if lower.starts_with("ss://") {
        parse_shadowsocks_uri(trimmed)?
    } else if lower.starts_with("hy2://") || lower.starts_with("hysteria2://") {
        parse_hysteria2_uri(trimmed)?
    } else if lower.starts_with("hysteria://") || lower.starts_with("hy://") {
        parse_hysteria_v1_uri(trimmed)?
    } else if lower.starts_with("tuic://") {
        parse_tuic_uri(trimmed)?
    } else if lower.starts_with("anytls://") {
        parse_anytls_uri(trimmed)?
    } else if lower.starts_with("wireguard://") || lower.starts_with("wg://") {
        parse_wireguard_uri(trimmed)?
    } else if lower.starts_with("whitedns://")
        || lower.starts_with("masterdns://")
        || lower.starts_with("stormdns://")
        || lower.starts_with("cottendns://")
        || lower.starts_with("soar://")
        || lower.starts_with("dnstt://")
    {
        parse_whitedns_uri(trimmed)?
    } else if lower.starts_with("tg://socks?")
        || lower.starts_with("https://t.me/socks?")
        || lower.starts_with("http://t.me/socks?")
    {
        parse_telegram_socks_uri(trimmed)?
    } else if lower.starts_with("ssh://") {
        parse_ssh_uri(trimmed)?
    } else if lower.starts_with("socks5://")
        || lower.starts_with("socks5h://")
        || lower.starts_with("socks://")
        || lower.starts_with("socks4://")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
    {
        parse_standard_proxy_uri(trimmed)?
    } else {
        return Err(
            "Unsupported URI scheme. Supported: vless, vmess, trojan, ss, hy2/hysteria2, hysteria, tuic, anytls, wireguard/wg, whitedns/masterdns/stormdns/cottendns/soar, ssh, socks5/4, http/https, tg://socks".to_string(),
        );
    };

    profile.color = next_available_color(existing_profiles, None);
    Ok(profile)
}

/// Parse multi-line text containing URIs, Base64 URI lists, WireGuard `[Interface]` configs, or sing-box JSON.
pub fn parse_bulk_text_configs(
    raw_text: &str,
    existing_profiles: &[ProxyProfile],
) -> (Vec<ProxyProfile>, Vec<String>) {
    let trimmed = raw_text.trim();
    if trimmed.is_empty() {
        return (Vec::new(), vec!["Input is empty".to_string()]);
    }

    let mut pool = existing_profiles.to_vec();
    let mut added = Vec::new();
    let mut errors = Vec::new();

    // Case A: WireGuard raw .conf file ([Interface] ... [Peer])
    if trimmed.contains("[Interface]") && trimmed.contains("[Peer]") {
        match parse_wireguard_conf(trimmed, &pool) {
            Ok(prof) => added.push(prof),
            Err(e) => errors.push(e),
        }
        return (added, errors);
    }

    // Case B: JSON (sing-box outbounds or single outbound or WhiteDNS profile JSON)
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
            let parsed_json = parse_singbox_or_whitedns_json(&v, &pool);
            if !parsed_json.is_empty() {
                return (parsed_json, errors);
            }
        }
    }

    // Case C: Base64-encoded block of URIs
    let expanded = if !trimmed.contains("://") {
        decode_b64_flexible(trimmed).unwrap_or_else(|_| trimmed.to_string())
    } else {
        trimmed.to_string()
    };

    for line in expanded.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with("//") {
            continue;
        }
        match parse_proxy_uri(l, &pool) {
            Ok(prof) => {
                pool.push(prof.clone());
                added.push(prof);
            }
            Err(e) => errors.push(format!("{l}: {e}")),
        }
    }

    (added, errors)
}

fn parse_vless_uri(raw: &str) -> Result<ProxyProfile, String> {
    let url = Url::parse(raw).map_err(|e| format!("Invalid VLESS URI: {e}"))?;
    let host = url
        .host_str()
        .ok_or_else(|| "Missing server host in VLESS URI".to_string())?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = url.port().unwrap_or(443);
    let uuid = percent_decode(url.username());
    if uuid.is_empty() {
        return Err("Missing UUID in VLESS URI".to_string());
    }

    let q = query_map(&url);
    let security = q
        .get("security")
        .cloned()
        .unwrap_or_else(|| "none".to_string());
    let raw_tr = q
        .get("type")
        .or_else(|| q.get("net"))
        .map(|s| s.as_str())
        .unwrap_or("tcp");
    let transport = normalize_transport_name(raw_tr);
    let name = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("VLESS {host}:{port}"));

    Ok(ProxyProfile {
        name,
        protocol: Protocol::Vless,
        server: host,
        port,
        uuid,
        flow: q.get("flow").cloned().unwrap_or_default(),
        security,
        sni: q
            .get("sni")
            .or_else(|| q.get("peer"))
            .cloned()
            .unwrap_or_default(),
        fingerprint: q
            .get("fp")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "chrome".to_string()),
        alpn: q.get("alpn").cloned().unwrap_or_default(),
        reality_public_key: q.get("pbk").cloned().unwrap_or_default(),
        reality_short_id: q.get("sid").cloned().unwrap_or_default(),
        transport,
        ws_path: q
            .get("path")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/".to_string()),
        ws_host: q
            .get("host")
            .or_else(|| q.get("authority"))
            .cloned()
            .unwrap_or_default(),
        grpc_service_name: q
            .get("servicename")
            .or_else(|| q.get("service_name"))
            .cloned()
            .unwrap_or_default(),
        allow_insecure: parse_bool_param(&q, &["allowinsecure", "insecure"]),
        ..ProxyProfile::default()
    })
}

fn parse_vmess_uri(raw: &str) -> Result<ProxyProfile, String> {
    let payload = &raw["vmess://".len()..];
    // Support URL-style vmess://uuid@host:port?...#name as well as standard Base64 JSON
    if payload.contains('@') && !payload.starts_with("ey") {
        let as_vless = format!("vless://{payload}");
        let mut prof = parse_vless_uri(&as_vless)?;
        prof.protocol = Protocol::Vmess;
        if prof.name.starts_with("VLESS ") {
            prof.name = prof.name.replacen("VLESS ", "VMess ", 1);
        }
        return Ok(prof);
    }

    let decoded = decode_b64_flexible(payload)?;
    let v: Value =
        serde_json::from_str(&decoded).map_err(|e| format!("Invalid VMess JSON payload: {e}"))?;

    let server = v["add"]
        .as_str()
        .ok_or_else(|| "Missing 'add' host in VMess JSON".to_string())?
        .to_string();
    let port = v["port"]
        .as_u64()
        .or_else(|| v["port"].as_str().and_then(|s| s.parse::<u64>().ok()))
        .unwrap_or(443) as u16;
    let uuid = v["id"]
        .as_str()
        .ok_or_else(|| "Missing 'id' UUID in VMess JSON".to_string())?
        .to_string();
    let aid = v["aid"]
        .as_u64()
        .or_else(|| v["aid"].as_str().and_then(|s| s.parse::<u64>().ok()))
        .unwrap_or(0) as u16;
    let name = v["ps"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("VMess {server}:{port}"));

    let tls_val = v["tls"].as_str().unwrap_or("");
    let security = if tls_val.eq_ignore_ascii_case("tls") {
        "tls".to_string()
    } else {
        "none".to_string()
    };

    let raw_net = v["net"].as_str().unwrap_or("tcp");
    let transport = normalize_transport_name(raw_net);
    let path_str = v["path"].as_str().unwrap_or("/");

    Ok(ProxyProfile {
        name,
        protocol: Protocol::Vmess,
        server,
        port,
        uuid,
        alter_id: aid,
        vmess_cipher: v["scy"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("auto")
            .to_string(),
        security,
        sni: v["sni"].as_str().unwrap_or("").to_string(),
        alpn: v["alpn"].as_str().unwrap_or("").to_string(),
        fingerprint: v["fp"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("chrome")
            .to_string(),
        transport: transport.clone(),
        ws_path: if path_str.is_empty() {
            "/".to_string()
        } else {
            path_str.to_string()
        },
        ws_host: v["host"].as_str().unwrap_or("").to_string(),
        grpc_service_name: if transport == "grpc" {
            path_str.trim_start_matches('/').to_string()
        } else {
            String::new()
        },
        ..ProxyProfile::default()
    })
}

fn parse_trojan_uri(raw: &str) -> Result<ProxyProfile, String> {
    let url = Url::parse(raw).map_err(|e| format!("Invalid Trojan URI: {e}"))?;
    let host = url
        .host_str()
        .ok_or_else(|| "Missing server host in Trojan URI".to_string())?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = url.port().unwrap_or(443);
    let password = percent_decode(url.username());
    if password.is_empty() {
        return Err("Missing password in Trojan URI".to_string());
    }

    let q = query_map(&url);
    let name = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Trojan {host}:{port}"));
    let transport = normalize_transport_name(q.get("type").map(|s| s.as_str()).unwrap_or("tcp"));

    Ok(ProxyProfile {
        name,
        protocol: Protocol::Trojan,
        server: host,
        port,
        password,
        security: q
            .get("security")
            .cloned()
            .unwrap_or_else(|| "tls".to_string()),
        sni: q
            .get("sni")
            .or_else(|| q.get("peer"))
            .cloned()
            .unwrap_or_default(),
        alpn: q.get("alpn").cloned().unwrap_or_default(),
        reality_public_key: q.get("pbk").cloned().unwrap_or_default(),
        reality_short_id: q.get("sid").cloned().unwrap_or_default(),
        fingerprint: q
            .get("fp")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "chrome".to_string()),
        transport,
        ws_path: q
            .get("path")
            .cloned()
            .unwrap_or_else(|| "/".to_string()),
        ws_host: q.get("host").cloned().unwrap_or_default(),
        grpc_service_name: q.get("servicename").cloned().unwrap_or_default(),
        allow_insecure: parse_bool_param(&q, &["allowinsecure", "insecure"]),
        ..ProxyProfile::default()
    })
}

fn parse_shadowsocks_uri(raw: &str) -> Result<ProxyProfile, String> {
    let without_scheme = &raw[5..]; // strip ss://
    let (main_part, fragment_opt) = match without_scheme.split_once('#') {
        Some((a, b)) => (a, Some(percent_decode(b))),
        None => (without_scheme, None),
    };

    let (core_part, _query_part) = match main_part.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (main_part, None),
    };

    let (method, password, server, port) =
        if let Some((userinfo, hostport)) = core_part.rsplit_once('@') {
            let decoded_user = percent_decode(userinfo);
            let decoded_creds = if decoded_user.contains(':') {
                decoded_user
            } else {
                decode_b64_flexible(&decoded_user)?
            };
            let (m, pw) = decoded_creds
                .split_once(':')
                .ok_or_else(|| "Invalid Shadowsocks credentials".to_string())?;
            let parsed_dummy = Url::parse(&format!("http://{}", hostport.trim_end_matches('/')))
                .map_err(|e| format!("Invalid Shadowsocks host:port: {e}"))?;
            let host = parsed_dummy
                .host_str()
                .ok_or_else(|| "Missing host in Shadowsocks URI".to_string())?
                .trim_matches(|c| c == '[' || c == ']')
                .to_string();
            let port = parsed_dummy.port().unwrap_or(8388);
            (m.to_string(), pw.to_string(), host, port)
        } else {
            let decoded = decode_b64_flexible(core_part)?;
            let (creds, hostport) = decoded
                .rsplit_once('@')
                .ok_or_else(|| "Invalid legacy Shadowsocks URI".to_string())?;
            let (m, pw) = creds
                .split_once(':')
                .ok_or_else(|| "Invalid legacy Shadowsocks credentials".to_string())?;
            let parsed_dummy = Url::parse(&format!("http://{}", hostport.trim_end_matches('/')))
                .map_err(|e| format!("Invalid Shadowsocks host:port: {e}"))?;
            let host = parsed_dummy
                .host_str()
                .ok_or_else(|| "Missing host in Shadowsocks URI".to_string())?
                .trim_matches(|c| c == '[' || c == ']')
                .to_string();
            let port = parsed_dummy.port().unwrap_or(8388);
            (m.to_string(), pw.to_string(), host, port)
        };

    let name = fragment_opt
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("SS {server}:{port}"));

    Ok(ProxyProfile {
        name,
        protocol: Protocol::Shadowsocks,
        server,
        port,
        ss_method: method,
        password,
        ..ProxyProfile::default()
    })
}

fn parse_hysteria2_uri(raw: &str) -> Result<ProxyProfile, String> {
    let normalized = if raw.to_lowercase().starts_with("hy2://") {
        format!("hysteria2://{}", &raw[6..])
    } else {
        raw.to_string()
    };
    let url = Url::parse(&normalized).map_err(|e| format!("Invalid Hysteria2 URI: {e}"))?;
    let host = url
        .host_str()
        .ok_or_else(|| "Missing server host in Hysteria2 URI".to_string())?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = url.port().unwrap_or(443);

    let user = percent_decode(url.username());
    let pass_part = url.password().map(percent_decode);
    let password = match pass_part {
        Some(p) if !p.is_empty() => format!("{user}:{p}"),
        _ => user,
    };

    let q = query_map(&url);
    let name = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("HY2 {host}:{port}"));

    Ok(ProxyProfile {
        name,
        protocol: Protocol::Hysteria2,
        server: host,
        port,
        password: if password.is_empty() {
            q.get("auth").or_else(|| q.get("password")).cloned().unwrap_or_default()
        } else {
            password
        },
        security: "tls".to_string(),
        sni: q
            .get("sni")
            .or_else(|| q.get("peer"))
            .cloned()
            .unwrap_or_default(),
        alpn: q
            .get("alpn")
            .cloned()
            .unwrap_or_else(|| "h3".to_string()),
        obfs: q.get("obfs").cloned().unwrap_or_default(),
        obfs_password: q
            .get("obfs-password")
            .or_else(|| q.get("obfs_password"))
            .cloned()
            .unwrap_or_default(),
        up_mbps: q
            .get("upmbps")
            .or_else(|| q.get("up"))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
        down_mbps: q
            .get("downmbps")
            .or_else(|| q.get("down"))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
        allow_insecure: parse_bool_param(&q, &["insecure", "allowinsecure"]),
        ..ProxyProfile::default()
    })
}

fn parse_hysteria_v1_uri(raw: &str) -> Result<ProxyProfile, String> {
    let normalized = if raw.to_lowercase().starts_with("hy://") {
        format!("hysteria://{}", &raw[5..])
    } else {
        raw.to_string()
    };
    let url = Url::parse(&normalized).map_err(|e| format!("Invalid Hysteria URI: {e}"))?;
    let host = url
        .host_str()
        .ok_or_else(|| "Missing server host in Hysteria URI".to_string())?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = url.port().unwrap_or(443);
    let q = query_map(&url);
    let name = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Hysteria {host}:{port}"));

    let auth = q
        .get("auth")
        .cloned()
        .unwrap_or_else(|| percent_decode(url.username()));

    Ok(ProxyProfile {
        name,
        protocol: Protocol::Hysteria,
        server: host,
        port,
        password: auth,
        security: "tls".to_string(),
        sni: q
            .get("peer")
            .or_else(|| q.get("sni"))
            .cloned()
            .unwrap_or_default(),
        alpn: q
            .get("alpn")
            .cloned()
            .unwrap_or_else(|| "h3".to_string()),
        obfs: q
            .get("obfsparam")
            .or_else(|| q.get("obfs"))
            .cloned()
            .unwrap_or_default(),
        up_mbps: q
            .get("upmbps")
            .and_then(|s| s.parse().ok())
            .unwrap_or(50),
        down_mbps: q
            .get("downmbps")
            .and_then(|s| s.parse().ok())
            .unwrap_or(100),
        allow_insecure: parse_bool_param(&q, &["insecure", "allowinsecure"]),
        ..ProxyProfile::default()
    })
}

fn parse_tuic_uri(raw: &str) -> Result<ProxyProfile, String> {
    let url = Url::parse(raw).map_err(|e| format!("Invalid TUIC URI: {e}"))?;
    let host = url
        .host_str()
        .ok_or_else(|| "Missing server host in TUIC URI".to_string())?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = url.port().unwrap_or(443);
    let uuid = percent_decode(url.username());
    let password = url.password().map(percent_decode).unwrap_or_default();
    let q = query_map(&url);
    let name = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("TUIC {host}:{port}"));

    Ok(ProxyProfile {
        name,
        protocol: Protocol::Tuic,
        server: host,
        port,
        uuid,
        password: if password.is_empty() {
            q.get("password").cloned().unwrap_or_default()
        } else {
            password
        },
        security: "tls".to_string(),
        sni: q.get("sni").cloned().unwrap_or_default(),
        alpn: q
            .get("alpn")
            .cloned()
            .unwrap_or_else(|| "h3".to_string()),
        congestion_control: q
            .get("congestion_control")
            .cloned()
            .unwrap_or_else(|| "bbr".to_string()),
        udp_relay_mode: q
            .get("udp_relay_mode")
            .cloned()
            .unwrap_or_else(|| "native".to_string()),
        zero_rtt: parse_bool_param(&q, &["zero_rtt", "reduce_rtt"]),
        allow_insecure: parse_bool_param(&q, &["allow_insecure", "allowinsecure", "insecure"]),
        ..ProxyProfile::default()
    })
}

fn parse_anytls_uri(raw: &str) -> Result<ProxyProfile, String> {
    let url = Url::parse(raw).map_err(|e| format!("Invalid AnyTLS URI: {e}"))?;
    let host = url
        .host_str()
        .ok_or_else(|| "Missing server host in AnyTLS URI".to_string())?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = url.port().unwrap_or(443);
    let password = percent_decode(url.username());
    let q = query_map(&url);
    let name = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("AnyTLS {host}:{port}"));

    Ok(ProxyProfile {
        name,
        protocol: Protocol::Anytls,
        server: host,
        port,
        password: if password.is_empty() {
            q.get("password").cloned().unwrap_or_default()
        } else {
            password
        },
        security: "tls".to_string(),
        sni: q
            .get("sni")
            .or_else(|| q.get("peer"))
            .cloned()
            .unwrap_or_default(),
        alpn: q.get("alpn").cloned().unwrap_or_default(),
        fingerprint: q
            .get("fp")
            .cloned()
            .unwrap_or_else(|| "chrome".to_string()),
        allow_insecure: parse_bool_param(&q, &["insecure", "allowinsecure"]),
        ..ProxyProfile::default()
    })
}

fn parse_wireguard_uri(raw: &str) -> Result<ProxyProfile, String> {
    let normalized = if raw.to_lowercase().starts_with("wg://") {
        format!("wireguard://{}", &raw[5..])
    } else {
        raw.to_string()
    };
    let url = Url::parse(&normalized).map_err(|e| format!("Invalid WireGuard URI: {e}"))?;
    let host = url
        .host_str()
        .ok_or_else(|| "Missing endpoint host in WireGuard URI".to_string())?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = url.port().unwrap_or(51820);
    let priv_key = percent_decode(url.username());
    let q = query_map(&url);
    let name = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("WG {host}:{port}"));

    Ok(ProxyProfile {
        name,
        protocol: Protocol::Wireguard,
        server: host,
        port,
        private_key: if priv_key.is_empty() {
            q.get("privatekey")
                .or_else(|| q.get("private_key"))
                .cloned()
                .unwrap_or_default()
        } else {
            priv_key
        },
        wg_public_key: q
            .get("publickey")
            .or_else(|| q.get("public_key"))
            .or_else(|| q.get("pbk"))
            .cloned()
            .unwrap_or_default(),
        wg_pre_shared_key: q
            .get("presharedkey")
            .or_else(|| q.get("pre_shared_key"))
            .or_else(|| q.get("psk"))
            .cloned()
            .unwrap_or_default(),
        wg_local_address: q
            .get("address")
            .or_else(|| q.get("ip"))
            .cloned()
            .unwrap_or_else(|| "172.16.0.2/32".to_string()),
        wg_reserved: q.get("reserved").cloned().unwrap_or_default(),
        mtu: q
            .get("mtu")
            .and_then(|s| s.parse().ok())
            .unwrap_or(1280),
        ..ProxyProfile::default()
    })
}

fn parse_wireguard_conf(raw: &str, existing: &[ProxyProfile]) -> Result<ProxyProfile, String> {
    let mut priv_key = String::new();
    let mut address = String::new();
    let mut mtu = 1280u16;
    let mut pub_key = String::new();
    let mut psk = String::new();
    let mut endpoint = String::new();
    let mut reserved = String::new();

    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() || trimmed.starts_with('[') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().to_lowercase();
            let val = v.trim();
            match key.as_str() {
                "privatekey" => priv_key = val.to_string(),
                "address" => address = val.to_string(),
                "mtu" => mtu = val.parse().unwrap_or(1280),
                "publickey" => pub_key = val.to_string(),
                "presharedkey" => psk = val.to_string(),
                "endpoint" => endpoint = val.to_string(),
                "reserved" => reserved = val.trim_matches(|c| c == '[' || c == ']').to_string(),
                _ => {}
            }
        }
    }

    if priv_key.is_empty() || pub_key.is_empty() || endpoint.is_empty() {
        return Err(
            "WireGuard .conf is missing PrivateKey, PublicKey, or Endpoint".to_string(),
        );
    }

    let parsed_ep = Url::parse(&format!("http://{endpoint}"))
        .map_err(|e| format!("Invalid WireGuard Endpoint '{endpoint}': {e}"))?;
    let host = parsed_ep
        .host_str()
        .ok_or_else(|| "Missing WireGuard Endpoint host".to_string())?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = parsed_ep.port().unwrap_or(51820);

    Ok(ProxyProfile {
        name: format!("WireGuard {host}:{port}"),
        protocol: Protocol::Wireguard,
        color: next_available_color(existing, None),
        server: host,
        port,
        private_key: priv_key,
        wg_public_key: pub_key,
        wg_pre_shared_key: psk,
        wg_local_address: if address.is_empty() {
            "172.16.0.2/32".to_string()
        } else {
            address
        },
        wg_reserved: reserved,
        mtu,
        ..ProxyProfile::default()
    })
}

fn parse_whitedns_uri(raw: &str) -> Result<ProxyProfile, String> {
    let (scheme_raw, after_scheme) = raw
        .split_once("://")
        .ok_or_else(|| "Invalid WhiteDNS URI".to_string())?;
    let engine = match scheme_raw.to_lowercase().as_str() {
        "stormdns" => "stormdns",
        "cottendns" => "cottendns",
        "soar" => "soar",
        "dnstt" => "dnstt",
        _ => "masterdns",
    };

    let (body_part, frag_opt) = match after_scheme.split_once('#') {
        Some((b, f)) => (b, Some(percent_decode(f))),
        None => (after_scheme, None),
    };

    // 1. Base64 / Base64URL JSON profile payload (e.g. soar://<b64json> or whitedns://<b64json>)
    if !body_part.contains('?') && !body_part.contains('@') && !body_part.contains('.') {
        if let Ok(decoded_json) = decode_b64_flexible(body_part) {
            if let Ok(v) = serde_json::from_str::<Value>(&decoded_json) {
                let mut domains = Vec::new();
                if let Some(arr) = v["domains"].as_array() {
                    for d in arr {
                        if let Some(s) = d.as_str() {
                            if !s.trim().is_empty() {
                                domains.push(s.trim().to_string());
                            }
                        }
                    }
                }
                if domains.is_empty() {
                    if let Some(d) = v["domain"].as_str() {
                        if !d.trim().is_empty() {
                            domains.push(d.trim().to_string());
                        }
                    }
                }
                if domains.is_empty() {
                    return Err("WhiteDNS JSON payload missing domain".to_string());
                }
                let key = v["encryptionKey"]
                    .as_str()
                    .or_else(|| v["public_key"].as_str())
                    .or_else(|| v["key"].as_str())
                    .or_else(|| v["pk"].as_str())
                    .unwrap_or("")
                    .to_string();
                let method = v["encryptionMethod"]
                    .as_u64()
                    .or_else(|| v["method"].as_u64())
                    .unwrap_or(1) as u8;
                let resolvers = if let Some(arr) = v["resolvers"].as_array() {
                    arr.iter()
                        .filter_map(|x| x.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                } else {
                    v["resolvers"].as_str().unwrap_or("").to_string()
                };
                let name = frag_opt
                    .filter(|s| !s.is_empty())
                    .or_else(|| v["name"].as_str().map(|s| s.to_string()))
                    .unwrap_or_else(|| format!("WhiteDNS {}", domains[0]));

                return Ok(ProxyProfile {
                    name,
                    protocol: Protocol::WhiteDns,
                    server: domains[0].clone(),
                    port: 53,
                    wdns_domains: domains.join(", "),
                    password: key,
                    wdns_encryption_method: method,
                    wdns_resolvers: resolvers,
                    wdns_engine: engine.to_string(),
                    ..ProxyProfile::default()
                });
            }
        }
    }

    // 2. Standard URL format: whitedns://key@ns.example.com?domains=...&method=1&resolvers=...#Name
    let http_like = format!("http://{after_scheme}");
    let url = Url::parse(&http_like).map_err(|e| format!("Invalid WhiteDNS URL: {e}"))?;
    let host = url
        .host_str()
        .unwrap_or("")
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let q = query_map(&url);
    let user_key = percent_decode(url.username());
    let key = if !user_key.is_empty() {
        user_key
    } else {
        q.get("key")
            .or_else(|| q.get("k"))
            .or_else(|| q.get("pk"))
            .or_else(|| q.get("pubkey"))
            .or_else(|| q.get("encryption_key"))
            .cloned()
            .unwrap_or_default()
    };

    let domains_str = q
        .get("domains")
        .or_else(|| q.get("domain"))
        .cloned()
        .unwrap_or_else(|| host.clone());

    let primary_domain = domains_str
        .split(',')
        .next()
        .unwrap_or(&host)
        .trim()
        .to_string();

    if primary_domain.is_empty() {
        return Err("Missing tunnel NS domain in WhiteDNS URI".to_string());
    }

    let method = q
        .get("method")
        .or_else(|| q.get("enc"))
        .or_else(|| q.get("encryption_method"))
        .and_then(|s| s.parse::<u8>().ok())
        .unwrap_or(1);

    let resolvers = q
        .get("resolvers")
        .or_else(|| q.get("resolver"))
        .cloned()
        .unwrap_or_default();

    let name = frag_opt
        .filter(|s| !s.is_empty())
        .or_else(|| q.get("name").cloned())
        .unwrap_or_else(|| format!("WhiteDNS {primary_domain}"));

    Ok(ProxyProfile {
        name,
        protocol: Protocol::WhiteDns,
        server: primary_domain,
        port: url.port().unwrap_or(53),
        wdns_domains: domains_str,
        password: key,
        wdns_encryption_method: method.min(5),
        wdns_resolvers: resolvers,
        wdns_engine: q
            .get("engine")
            .cloned()
            .unwrap_or_else(|| engine.to_string()),
        ..ProxyProfile::default()
    })
}

fn parse_telegram_socks_uri(raw: &str) -> Result<ProxyProfile, String> {
    let normalized = if raw.to_lowercase().starts_with("tg://") {
        format!("http://{}", &raw[5..])
    } else {
        raw.to_string()
    };
    let url = Url::parse(&normalized).map_err(|e| format!("Invalid Telegram SOCKS link: {e}"))?;
    let q = query_map(&url);
    let server = q
        .get("server")
        .cloned()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing 'server' in Telegram SOCKS link".to_string())?;
    let port = q
        .get("port")
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(1080);
    let username = q.get("user").cloned().unwrap_or_default();
    let password = q.get("pass").cloned().unwrap_or_default();
    let name = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("TG SOCKS5 {server}:{port}"));

    Ok(ProxyProfile {
        name,
        protocol: Protocol::Socks5,
        server,
        port,
        username,
        password,
        ..ProxyProfile::default()
    })
}

fn parse_ssh_uri(raw: &str) -> Result<ProxyProfile, String> {
    let url = Url::parse(raw).map_err(|e| format!("Invalid SSH URI: {e}"))?;
    let host = url
        .host_str()
        .ok_or_else(|| "Missing server host in SSH URI".to_string())?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = url.port().unwrap_or(22);
    let username = percent_decode(url.username());
    let password = url.password().map(percent_decode).unwrap_or_default();
    let name = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("SSH {host}:{port}"));

    Ok(ProxyProfile {
        name,
        protocol: Protocol::Ssh,
        server: host,
        port,
        username: if username.is_empty() {
            "root".to_string()
        } else {
            username
        },
        password,
        ..ProxyProfile::default()
    })
}

fn parse_standard_proxy_uri(raw: &str) -> Result<ProxyProfile, String> {
    let url = Url::parse(raw).map_err(|e| format!("Invalid proxy URI: {e}"))?;
    let host = url
        .host_str()
        .ok_or_else(|| "Missing host in proxy URI".to_string())?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();

    let (protocol, default_port) = match url.scheme() {
        "socks" | "socks5" | "socks5h" => (Protocol::Socks5, 1080),
        "socks4" => (Protocol::Socks4, 1080),
        "https" => (Protocol::Https, 443),
        _ => (Protocol::Http, 8080),
    };

    let port = url.port().unwrap_or(default_port);
    let username = percent_decode(url.username());
    let password = url.password().map(percent_decode).unwrap_or_default();
    let name = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{} {host}:{port}", protocol.label()));

    Ok(ProxyProfile {
        name,
        protocol,
        server: host,
        port,
        username,
        password,
        ..ProxyProfile::default()
    })
}

fn parse_singbox_or_whitedns_json(v: &Value, existing: &[ProxyProfile]) -> Vec<ProxyProfile> {
    let mut pool = existing.to_vec();
    let mut out = Vec::new();

    let items: Vec<&Value> = if let Some(arr) = v["outbounds"].as_array() {
        arr.iter().collect()
    } else if let Some(arr) = v.as_array() {
        arr.iter().collect()
    } else if v.get("type").is_some() {
        vec![v]
    } else {
        Vec::new()
    };

    for item in items {
        let otype = item["type"].as_str().unwrap_or("");
        if matches!(otype, "direct" | "block" | "dns" | "selector" | "urltest" | "") {
            continue;
        }
        let server = item["server"].as_str().unwrap_or("").to_string();
        if server.is_empty() {
            continue;
        }
        let port = item["server_port"].as_u64().unwrap_or(443) as u16;
        let tag = item["tag"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("{otype} {server}:{port}"));

        let mut p = ProxyProfile {
            name: tag,
            server,
            port,
            color: next_available_color(&pool, None),
            ..ProxyProfile::default()
        };

        match otype {
            "vless" => {
                p.protocol = Protocol::Vless;
                p.uuid = item["uuid"].as_str().unwrap_or("").to_string();
                p.flow = item["flow"].as_str().unwrap_or("").to_string();
            }
            "vmess" => {
                p.protocol = Protocol::Vmess;
                p.uuid = item["uuid"].as_str().unwrap_or("").to_string();
                p.vmess_cipher = item["security"].as_str().unwrap_or("auto").to_string();
            }
            "trojan" => {
                p.protocol = Protocol::Trojan;
                p.password = item["password"].as_str().unwrap_or("").to_string();
            }
            "shadowsocks" => {
                p.protocol = Protocol::Shadowsocks;
                p.ss_method = item["method"].as_str().unwrap_or("aes-256-gcm").to_string();
                p.password = item["password"].as_str().unwrap_or("").to_string();
            }
            "hysteria2" => {
                p.protocol = Protocol::Hysteria2;
                p.password = item["password"].as_str().unwrap_or("").to_string();
                p.obfs = item["obfs"]["type"].as_str().unwrap_or("").to_string();
                p.obfs_password = item["obfs"]["password"].as_str().unwrap_or("").to_string();
            }
            "hysteria" => {
                p.protocol = Protocol::Hysteria;
                p.password = item["auth_str"].as_str().unwrap_or("").to_string();
                p.obfs = item["obfs"].as_str().unwrap_or("").to_string();
            }
            "tuic" => {
                p.protocol = Protocol::Tuic;
                p.uuid = item["uuid"].as_str().unwrap_or("").to_string();
                p.password = item["password"].as_str().unwrap_or("").to_string();
            }
            "anytls" => {
                p.protocol = Protocol::Anytls;
                p.password = item["password"].as_str().unwrap_or("").to_string();
            }
            "socks" => {
                p.protocol = if item["version"].as_str() == Some("4") {
                    Protocol::Socks4
                } else {
                    Protocol::Socks5
                };
                p.username = item["username"].as_str().unwrap_or("").to_string();
                p.password = item["password"].as_str().unwrap_or("").to_string();
            }
            "http" => {
                p.protocol = if item["tls"]["enabled"].as_bool() == Some(true) {
                    Protocol::Https
                } else {
                    Protocol::Http
                };
                p.username = item["username"].as_str().unwrap_or("").to_string();
                p.password = item["password"].as_str().unwrap_or("").to_string();
            }
            "ssh" => {
                p.protocol = Protocol::Ssh;
                p.username = item["user"].as_str().unwrap_or("root").to_string();
                p.password = item["password"].as_str().unwrap_or("").to_string();
            }
            _ => continue,
        }

        if item["tls"]["enabled"].as_bool() == Some(true) {
            p.security = if item["tls"]["reality"]["enabled"].as_bool() == Some(true) {
                p.reality_public_key = item["tls"]["reality"]["public_key"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                p.reality_short_id = item["tls"]["reality"]["short_id"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                "reality".to_string()
            } else {
                "tls".to_string()
            };
            p.sni = item["tls"]["server_name"].as_str().unwrap_or("").to_string();
            p.allow_insecure = item["tls"]["insecure"].as_bool().unwrap_or(false);
        }

        if let Some(tr_type) = item["transport"]["type"].as_str() {
            p.transport = normalize_transport_name(tr_type);
            p.ws_path = item["transport"]["path"].as_str().unwrap_or("/").to_string();
            p.grpc_service_name = item["transport"]["service_name"]
                .as_str()
                .unwrap_or("")
                .to_string();
        }

        pool.push(p.clone());
        out.push(p);
    }

    out
}

/// Export any Xetun ProxyProfile back into a standard shareable URI string.
pub fn export_profile_uri(p: &ProxyProfile) -> String {
    let name_frag = percent_encode_component(&p.name);
    let host_fmt = if p.server.contains(':') && !p.server.starts_with('[') {
        format!("[{}]", p.server)
    } else {
        p.server.clone()
    };

    match p.protocol {
        Protocol::Vless => {
            let mut params = vec![
                format!("type={}", percent_encode_component(&p.transport)),
                format!("security={}", percent_encode_component(&p.security)),
            ];
            if !p.sni.is_empty() {
                params.push(format!("sni={}", percent_encode_component(&p.sni)));
            }
            if !p.fingerprint.is_empty() {
                params.push(format!("fp={}", percent_encode_component(&p.fingerprint)));
            }
            if !p.flow.is_empty() {
                params.push(format!("flow={}", percent_encode_component(&p.flow)));
            }
            if !p.alpn.is_empty() {
                params.push(format!("alpn={}", percent_encode_component(&p.alpn)));
            }
            if p.security == "reality" {
                params.push(format!(
                    "pbk={}",
                    percent_encode_component(&p.reality_public_key)
                ));
                if !p.reality_short_id.is_empty() {
                    params.push(format!(
                        "sid={}",
                        percent_encode_component(&p.reality_short_id)
                    ));
                }
            }
            if matches!(p.transport.as_str(), "ws" | "httpupgrade" | "http") {
                params.push(format!("path={}", percent_encode_component(&p.ws_path)));
                if !p.ws_host.is_empty() {
                    params.push(format!("host={}", percent_encode_component(&p.ws_host)));
                }
            } else if p.transport == "grpc" && !p.grpc_service_name.is_empty() {
                params.push(format!(
                    "serviceName={}",
                    percent_encode_component(&p.grpc_service_name)
                ));
            }
            if p.allow_insecure {
                params.push("allowInsecure=1".to_string());
            }
            format!(
                "vless://{}@{host_fmt}:{}?{}#{name_frag}",
                percent_encode_component(&p.uuid),
                p.port,
                params.join("&")
            )
        }
        Protocol::Vmess => {
            let obj = json!({
                "v": "2",
                "ps": p.name,
                "add": p.server,
                "port": p.port.to_string(),
                "id": p.uuid,
                "aid": p.alter_id.to_string(),
                "scy": if p.vmess_cipher.is_empty() { "auto" } else { &p.vmess_cipher },
                "net": p.transport,
                "type": "none",
                "host": p.ws_host,
                "path": if p.transport == "grpc" { &p.grpc_service_name } else { &p.ws_path },
                "tls": if p.security == "tls" { "tls" } else { "" },
                "sni": p.sni,
                "alpn": p.alpn,
                "fp": p.fingerprint
            });
            format!(
                "vmess://{}",
                general_purpose::STANDARD.encode(obj.to_string().as_bytes())
            )
        }
        Protocol::Trojan => {
            let mut params = vec![
                format!("type={}", percent_encode_component(&p.transport)),
                format!("security={}", percent_encode_component(&p.security)),
            ];
            if !p.sni.is_empty() {
                params.push(format!("sni={}", percent_encode_component(&p.sni)));
            }
            if !p.ws_path.is_empty() && p.transport != "tcp" {
                params.push(format!("path={}", percent_encode_component(&p.ws_path)));
            }
            if p.allow_insecure {
                params.push("allowInsecure=1".to_string());
            }
            format!(
                "trojan://{}@{host_fmt}:{}?{}#{name_frag}",
                percent_encode_component(&p.password),
                p.port,
                params.join("&")
            )
        }
        Protocol::Shadowsocks => {
            let creds = general_purpose::URL_SAFE_NO_PAD
                .encode(format!("{}:{}", p.ss_method, p.password).as_bytes());
            format!("ss://{creds}@{host_fmt}:{}#{name_frag}", p.port)
        }
        Protocol::Hysteria2 => {
            let mut params = Vec::new();
            if !p.sni.is_empty() {
                params.push(format!("sni={}", percent_encode_component(&p.sni)));
            }
            if !p.obfs.is_empty() {
                params.push(format!("obfs={}", percent_encode_component(&p.obfs)));
                params.push(format!(
                    "obfs-password={}",
                    percent_encode_component(&p.obfs_password)
                ));
            }
            if p.allow_insecure {
                params.push("insecure=1".to_string());
            }
            format!(
                "hy2://{}@{host_fmt}:{}?{}#{name_frag}",
                percent_encode_component(&p.password),
                p.port,
                params.join("&")
            )
        }
        Protocol::Hysteria => {
            format!(
                "hysteria://{host_fmt}:{}?auth={}&peer={}&upmbps={}&downmbps={}{}#{name_frag}",
                p.port,
                percent_encode_component(&p.password),
                percent_encode_component(&p.sni),
                p.up_mbps.max(10),
                p.down_mbps.max(50),
                if p.allow_insecure { "&insecure=1" } else { "" }
            )
        }
        Protocol::Tuic => {
            format!(
                "tuic://{}:{}@{host_fmt}:{}?congestion_control={}&udp_relay_mode={}&sni={}{}#{name_frag}",
                percent_encode_component(&p.uuid),
                percent_encode_component(&p.password),
                p.port,
                percent_encode_component(&p.congestion_control),
                percent_encode_component(&p.udp_relay_mode),
                percent_encode_component(&p.sni),
                if p.allow_insecure { "&allow_insecure=1" } else { "" }
            )
        }
        Protocol::Anytls => {
            format!(
                "anytls://{}@{host_fmt}:{}?sni={}&fp={}{}#{name_frag}",
                percent_encode_component(&p.password),
                p.port,
                percent_encode_component(&p.sni),
                percent_encode_component(&p.fingerprint),
                if p.allow_insecure { "&insecure=1" } else { "" }
            )
        }
        Protocol::Wireguard => {
            format!(
                "wireguard://{}@{host_fmt}:{}?publickey={}&address={}&mtu={}#{name_frag}",
                percent_encode_component(&p.private_key),
                p.port,
                percent_encode_component(&p.wg_public_key),
                percent_encode_component(&p.wg_local_address),
                p.mtu.max(1200)
            )
        }
        Protocol::WhiteDns => {
            let domains = if p.wdns_domains.trim().is_empty() {
                &p.server
            } else {
                &p.wdns_domains
            };
            let scheme = match p.wdns_engine.as_str() {
                "stormdns" => "stormdns",
                "cottendns" => "cottendns",
                "soar" => "soar",
                _ => "whitedns",
            };
            format!(
                "{scheme}://{}@{host_fmt}:{}?domains={}&method={}&resolvers={}#{name_frag}",
                percent_encode_component(&p.password),
                p.port.max(53),
                percent_encode_component(domains),
                p.wdns_encryption_method,
                percent_encode_component(&p.wdns_resolvers)
            )
        }
        Protocol::Ssh => {
            if p.password.is_empty() {
                format!(
                    "ssh://{}@{host_fmt}:{}#{name_frag}",
                    percent_encode_component(&p.username),
                    p.port
                )
            } else {
                format!(
                    "ssh://{}:{}@{host_fmt}:{}#{name_frag}",
                    percent_encode_component(&p.username),
                    percent_encode_component(&p.password),
                    p.port
                )
            }
        }
        Protocol::Socks5 | Protocol::Socks4 | Protocol::Http | Protocol::Https => {
            let scheme = match p.protocol {
                Protocol::Socks5 => "socks5",
                Protocol::Socks4 => "socks4",
                Protocol::Https => "https",
                _ => "http",
            };
            if p.username.is_empty() {
                format!("{scheme}://{host_fmt}:{}#{name_frag}", p.port)
            } else {
                format!(
                    "{scheme}://{}:{}@{host_fmt}:{}#{name_frag}",
                    percent_encode_component(&p.username),
                    percent_encode_component(&p.password),
                    p.port
                )
            }
        }
    }
}

/// Import either a Xetun JSON backup, CrimsonProxy extension JSON, SwitchyOmega .bak, or sing-box JSON.
pub fn parse_import_json(
    raw_json: &str,
    existing: &XetunConfig,
) -> Result<(Vec<ProxyProfile>, Vec<RoutingRule>, String), String> {
    let v: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("Invalid JSON file: {e}"))?;

    // 1. Native Xetun JSON
    if v.get("profiles").is_some() && v.get("rules").is_some() && v.get("mode").is_some() {
        let imported: XetunConfig =
            serde_json::from_value(v).map_err(|e| format!("Invalid Xetun config: {e}"))?;
        return Ok((imported.profiles, imported.rules, "Xetun".to_string()));
    }

    // 2. sing-box JSON (outbounds)
    if v.get("outbounds").is_some() {
        let profs = parse_singbox_or_whitedns_json(&v, &existing.profiles);
        if !profs.is_empty() {
            return Ok((profs, Vec::new(), "sing-box JSON".to_string()));
        }
    }

    // 3. CrimsonProxy Firefox Extension JSON
    if v.get("app").and_then(|x| x.as_str()) == Some("CrimsonProxy") {
        let data = &v["data"];
        let mut profiles = Vec::new();
        let mut id_map = HashMap::new();
        id_map.insert("direct".to_string(), "direct".to_string());
        id_map.insert("reject".to_string(), "reject".to_string());

        if let Some(arr) = data["profiles"].as_array() {
            let mut pool = existing.profiles.clone();
            for p in arr {
                let mut prof = ProxyProfile::default();
                prof.name = p["name"].as_str().unwrap_or("Imported Proxy").to_string();
                prof.server = p["host"].as_str().unwrap_or("127.0.0.1").to_string();
                prof.port = p["port"].as_u64().unwrap_or(1080) as u16;
                prof.username = p["username"].as_str().unwrap_or("").to_string();
                prof.password = p["password"].as_str().unwrap_or("").to_string();
                prof.protocol = match p["scheme"].as_str().unwrap_or("socks5") {
                    "socks4" => Protocol::Socks4,
                    "http" => Protocol::Http,
                    "https" => Protocol::Https,
                    _ => Protocol::Socks5,
                };
                prof.color = next_available_color(&pool, None);
                pool.push(prof.clone());
                if let Some(old_id) = p["id"].as_str() {
                    id_map.insert(old_id.to_string(), prof.id.clone());
                }
                profiles.push(prof);
            }
        }

        let mut rules = Vec::new();
        if let Some(arr) = data["rules"].as_array() {
            for r in arr {
                let pat = r["pattern"].as_str().unwrap_or("").trim();
                if pat.is_empty() {
                    continue;
                }
                let (match_type, cleaned_pattern) =
                    match r["type"].as_str().unwrap_or("domain_wildcard") {
                        "host_exact" => (RuleMatchType::DomainExact, pat.to_string()),
                        "regex" => (RuleMatchType::DomainRegex, pat.to_string()),
                        "cidr" => (RuleMatchType::IpCidr, pat.to_string()),
                        _ => (
                            RuleMatchType::DomainSuffix,
                            pat.trim_start_matches("*.").to_string(),
                        ),
                    };
                let target = r["profileId"]
                    .as_str()
                    .and_then(|id| id_map.get(id))
                    .cloned()
                    .unwrap_or_else(|| "direct".to_string());

                rules.push(RoutingRule {
                    enabled: r["enabled"].as_bool().unwrap_or(true),
                    match_type,
                    pattern: cleaned_pattern,
                    target,
                    note: r["note"].as_str().unwrap_or("From CrimsonProxy").to_string(),
                    ..RoutingRule::default()
                });
            }
        }

        return Ok((profiles, rules, "CrimsonProxy Extension".to_string()));
    }

    // 4. SwitchyOmega .bak
    if let Some(obj) = v.as_object() {
        let has_switchy = obj.keys().any(|k| k.starts_with('+'));
        if has_switchy {
            let mut profiles = Vec::new();
            let mut name_map = HashMap::new();
            name_map.insert("direct".to_string(), "direct".to_string());
            let mut pool = existing.profiles.clone();

            for (k, item) in obj {
                if !k.starts_with('+') {
                    continue;
                }
                if item["profileType"].as_str() == Some("FixedProfile") {
                    let pname = k.trim_start_matches('+').to_string();
                    let proxy_def = if item["fallbackProxy"].is_object() {
                        &item["fallbackProxy"]
                    } else {
                        &item["proxyForHttp"]
                    };
                    if let Some(host) = proxy_def["host"].as_str() {
                        let mut prof = ProxyProfile::default();
                        prof.name = pname.clone();
                        prof.server = host.to_string();
                        prof.port = proxy_def["port"].as_u64().unwrap_or(1080) as u16;
                        prof.protocol = match proxy_def["scheme"].as_str().unwrap_or("socks5") {
                            "http" => Protocol::Http,
                            "https" => Protocol::Https,
                            "socks4" => Protocol::Socks4,
                            _ => Protocol::Socks5,
                        };
                        prof.color = next_available_color(&pool, None);
                        pool.push(prof.clone());
                        name_map.insert(pname, prof.id.clone());
                        profiles.push(prof);
                    }
                }
            }

            let mut rules = Vec::new();
            for (k, item) in obj {
                if !k.starts_with('+') {
                    continue;
                }
                if item["profileType"].as_str() == Some("SwitchProfile") {
                    if let Some(arr) = item["rules"].as_array() {
                        for r in arr {
                            let ctype = r["condition"]["conditionType"].as_str().unwrap_or("");
                            let pat = r["condition"]["pattern"].as_str().unwrap_or("").trim();
                            if pat.is_empty() {
                                continue;
                            }
                            let (mtype, cleaned) = match ctype {
                                "HostWildcardCondition" => (
                                    RuleMatchType::DomainSuffix,
                                    pat.trim_start_matches("*.").to_string(),
                                ),
                                "HostRegexCondition" | "UrlRegexCondition" => {
                                    (RuleMatchType::DomainRegex, pat.to_string())
                                }
                                _ => continue,
                            };
                            let target = r["profileName"]
                                .as_str()
                                .and_then(|n| name_map.get(n))
                                .cloned()
                                .unwrap_or_else(|| "direct".to_string());
                            rules.push(RoutingRule {
                                enabled: true,
                                match_type: mtype,
                                pattern: cleaned,
                                target,
                                note: "From SwitchyOmega".to_string(),
                                ..RoutingRule::default()
                            });
                        }
                    }
                }
            }
            return Ok((profiles, rules, "SwitchyOmega".to_string()));
        }
    }

    Err("Unrecognized import format".to_string())
}

#[derive(Debug, Default, Clone)]
pub struct SubscriptionUserInfo {
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<i64>,
}

pub fn parse_subscription_userinfo(header_val: &str) -> SubscriptionUserInfo {
    let mut info = SubscriptionUserInfo::default();
    for part in header_val.split(';') {
        let mut kv = part.trim().splitn(2, '=');
        let key = kv.next().unwrap_or("").trim().to_lowercase();
        let val = kv.next().unwrap_or("").trim();
        match key.as_str() {
            "upload" => info.upload = val.parse::<u64>().ok(),
            "download" => info.download = val.parse::<u64>().ok(),
            "total" => info.total = val.parse::<u64>().ok(),
            "expire" => info.expire = val.parse::<i64>().ok().filter(|&x| x > 0),
            _ => {}
        }
    }
    info
}

pub fn parse_subscription_body(
    raw_body: &str,
    existing_other_profiles: &[ProxyProfile],
    sub_id: &str,
) -> Result<Vec<ProxyProfile>, String> {
    let trimmed = raw_body.trim();
    if trimmed.is_empty() {
        return Err("Subscription returned an empty body".to_string());
    }

    let (mut result, _) = parse_bulk_text_configs(trimmed, existing_other_profiles);
    for prof in &mut result {
        prof.subscription_id = Some(sub_id.to_string());
    }

    if result.is_empty() {
        return Err("No supported proxy configs found in subscription".to_string());
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_subscription_headers_and_base64_body() {
        let info = parse_subscription_userinfo(
            "upload=1024; download=2048; total=10737418240; expire=1800000000",
        );
        assert_eq!(info.upload, Some(1024));
        assert_eq!(info.download, Some(2048));
        assert_eq!(info.total, Some(10737418240));
        assert_eq!(info.expire, Some(1800000000));

        let raw =
            "trojan://pass123@example.com:443?sni=example.com#SubNode1\nsocks5://127.0.0.1:1080#SubNode2\n";
        let b64 = general_purpose::STANDARD.encode(raw.as_bytes());
        let parsed = parse_subscription_body(&b64, &[], "sub_1").unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].subscription_id.as_deref(), Some("sub_1"));
        assert_ne!(parsed[0].color, parsed[1].color);
    }

    #[test]
    fn parses_vless_reality_and_hy2_tuic_whitedns_wg() {
        let uri = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?encryption=none&security=reality&sni=www.google.com&fp=chrome&pbk=PUBKEY123&sid=abcd&type=tcp&flow=xtls-rprx-vision#Germany-Reality";
        let prof = parse_proxy_uri(uri, &[]).unwrap();
        assert_eq!(prof.protocol, Protocol::Vless);
        assert_eq!(prof.name, "Germany-Reality");
        assert_eq!(prof.security, "reality");

        let hy2 = parse_proxy_uri(
            "hy2://mypass@9.9.9.9:8443?sni=bing.com&obfs=salamander&obfs-password=obfspw&insecure=1#FastHY2",
            &[],
        )
        .unwrap();
        assert_eq!(hy2.protocol, Protocol::Hysteria2);
        assert_eq!(hy2.password, "mypass");
        assert_eq!(hy2.obfs, "salamander");
        assert_eq!(hy2.obfs_password, "obfspw");
        assert!(hy2.allow_insecure);

        let tuic = parse_proxy_uri(
            "tuic://11111111-1111-1111-1111-111111111111:sec@8.8.4.4:443?congestion_control=bbr&alpn=h3#TUICNode",
            &[],
        )
        .unwrap();
        assert_eq!(tuic.protocol, Protocol::Tuic);
        assert_eq!(tuic.password, "sec");

        let wdns = parse_proxy_uri(
            "whitedns://secretkey123@t.example.com?domains=t1.example.com,t2.example.com&method=2&resolvers=8.8.8.8,1.1.1.1#IranWhiteDNS",
            &[],
        )
        .unwrap();
        assert_eq!(wdns.protocol, Protocol::WhiteDns);
        assert_eq!(wdns.password, "secretkey123");
        assert_eq!(wdns.wdns_encryption_method, 2);
        assert_eq!(wdns.name, "IranWhiteDNS");

        let exported = export_profile_uri(&wdns);
        let reparsed = parse_proxy_uri(&exported, &[]).unwrap();
        assert_eq!(reparsed.protocol, Protocol::WhiteDns);
        assert_eq!(reparsed.password, "secretkey123");
    }

    #[test]
    fn parses_ssh_socks5_and_wireguard_conf() {
        let ssh = parse_proxy_uri("ssh://ubuntu:secret@10.0.0.5:2222#MySSH", &[]).unwrap();
        assert_eq!(ssh.protocol, Protocol::Ssh);
        assert_eq!(ssh.username, "ubuntu");
        assert_eq!(ssh.password, "secret");
        assert_eq!(ssh.port, 2222);

        let wg_conf = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 172.16.0.2/32\nMTU = 1280\n\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nEndpoint = 162.159.192.1:2408\n";
        let (profs, errs) = parse_bulk_text_configs(wg_conf, &[]);
        assert!(errs.is_empty());
        assert_eq!(profs.len(), 1);
        assert_eq!(profs[0].protocol, Protocol::Wireguard);
        assert_eq!(profs[0].port, 2408);
    }
}
