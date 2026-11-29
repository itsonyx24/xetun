use base64::{engine::general_purpose, Engine as _};
use serde_json::Value;
use std::collections::HashMap;
use url::Url;

use crate::config::{
    next_available_color, Protocol, ProxyProfile, RuleMatchType, RoutingRule, XetunConfig,
};

fn decode_b64_flexible(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    let normalized = trimmed.replace('-', "+").replace('_', "/");
    let padded = match normalized.len() % 4 {
        2 => format!("{normalized}=="),
        3 => format!("{normalized}="),
        _ => normalized,
    };
    let bytes = general_purpose::STANDARD
        .decode(padded.as_bytes())
        .map_err(|e| format!("Base64 decode failed: {e}"))?;
    String::from_utf8(bytes).map_err(|e| format!("Invalid UTF-8 in base64 payload: {e}"))
}

fn query_map(url: &Url) -> HashMap<String, String> {
    url.query_pairs()
        .map(|(k, v)| (k.to_lowercase(), v.to_string()))
        .collect()
}

pub fn parse_proxy_uri(
    raw_uri: &str,
    existing_profiles: &[ProxyProfile],
) -> Result<ProxyProfile, String> {
    let trimmed = raw_uri.trim();
    if trimmed.is_empty() {
        return Err("Empty URI".to_string());
    }

    let mut profile = if trimmed.starts_with("vmess://") {
        parse_vmess_uri(trimmed)?
    } else if trimmed.starts_with("vless://") {
        parse_vless_uri(trimmed)?
    } else if trimmed.starts_with("trojan://") {
        parse_trojan_uri(trimmed)?
    } else if trimmed.starts_with("ss://") {
        parse_shadowsocks_uri(trimmed)?
    } else if trimmed.starts_with("ssh://") {
        parse_ssh_uri(trimmed)?
    } else if trimmed.starts_with("socks5://")
        || trimmed.starts_with("socks://")
        || trimmed.starts_with("socks4://")
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
    {
        parse_standard_proxy_uri(trimmed)?
    } else {
        return Err("Unsupported URI scheme. Supported: vless://, vmess://, trojan://, ss://, ssh://, socks5://, socks4://, http://, https://".to_string());
    };

    profile.color = next_available_color(existing_profiles, None);
    Ok(profile)
}

fn parse_vless_uri(raw: &str) -> Result<ProxyProfile, String> {
    let url = Url::parse(raw).map_err(|e| format!("Invalid VLESS URI: {e}"))?;
    let host = url
        .host_str()
        .ok_or_else(|| "Missing server host in VLESS URI".to_string())?
        .to_string();
    let port = url.port().unwrap_or(443);
    let uuid = url.username().to_string();
    if uuid.is_empty() {
        return Err("Missing UUID in VLESS URI".to_string());
    }

    let q = query_map(&url);
    let security = q
        .get("security")
        .cloned()
        .unwrap_or_else(|| "none".to_string());
    let transport = q
        .get("type")
        .cloned()
        .unwrap_or_else(|| "tcp".to_string());
    let name = url
        .fragment()
        .map(|f| urlencoding_decode(f))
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
        sni: q.get("sni").cloned().unwrap_or_default(),
        fingerprint: q
            .get("fp")
            .cloned()
            .unwrap_or_else(|| "chrome".to_string()),
        reality_public_key: q.get("pbk").cloned().unwrap_or_default(),
        reality_short_id: q.get("sid").cloned().unwrap_or_default(),
        transport,
        ws_path: q
            .get("path")
            .cloned()
            .unwrap_or_else(|| "/".to_string()),
        ws_host: q.get("host").cloned().unwrap_or_default(),
        grpc_service_name: q.get("servicename").cloned().unwrap_or_default(),
        allow_insecure: q.get("allowinsecure").map(|v| v == "1" || v == "true").unwrap_or(false),
        ..ProxyProfile::default()
    })
}

fn parse_vmess_uri(raw: &str) -> Result<ProxyProfile, String> {
    let payload = raw.trim_start_matches("vmess://");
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

    Ok(ProxyProfile {
        name,
        protocol: Protocol::Vmess,
        server,
        port,
        uuid,
        alter_id: aid,
        vmess_cipher: v["scy"].as_str().unwrap_or("auto").to_string(),
        security,
        sni: v["sni"].as_str().unwrap_or("").to_string(),
        fingerprint: v["fp"].as_str().filter(|s| !s.is_empty()).unwrap_or("chrome").to_string(),
        transport: v["net"].as_str().filter(|s| !s.is_empty()).unwrap_or("tcp").to_string(),
        ws_path: v["path"].as_str().filter(|s| !s.is_empty()).unwrap_or("/").to_string(),
        ws_host: v["host"].as_str().unwrap_or("").to_string(),
        ..ProxyProfile::default()
    })
}

fn parse_trojan_uri(raw: &str) -> Result<ProxyProfile, String> {
    let url = Url::parse(raw).map_err(|e| format!("Invalid Trojan URI: {e}"))?;
    let host = url
        .host_str()
        .ok_or_else(|| "Missing server host in Trojan URI".to_string())?
        .to_string();
    let port = url.port().unwrap_or(443);
    let password = urlencoding_decode(url.username());
    if password.is_empty() {
        return Err("Missing password in Trojan URI".to_string());
    }

    let q = query_map(&url);
    let name = url
        .fragment()
        .map(|f| urlencoding_decode(f))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Trojan {host}:{port}"));

    Ok(ProxyProfile {
        name,
        protocol: Protocol::Trojan,
        server: host,
        port,
        password,
        security: q.get("security").cloned().unwrap_or_else(|| "tls".to_string()),
        sni: q.get("sni").cloned().unwrap_or_default(),
        fingerprint: q
            .get("fp")
            .cloned()
            .unwrap_or_else(|| "chrome".to_string()),
        transport: q.get("type").cloned().unwrap_or_else(|| "tcp".to_string()),
        ws_path: q.get("path").cloned().unwrap_or_else(|| "/".to_string()),
        ws_host: q.get("host").cloned().unwrap_or_default(),
        grpc_service_name: q.get("servicename").cloned().unwrap_or_default(),
        allow_insecure: q.get("allowinsecure").map(|v| v == "1" || v == "true").unwrap_or(false),
        ..ProxyProfile::default()
    })
}

fn parse_shadowsocks_uri(raw: &str) -> Result<ProxyProfile, String> {
    let without_scheme = raw.trim_start_matches("ss://");
    let (main_part, fragment_opt) = match without_scheme.split_once('#') {
        Some((a, b)) => (a, Some(urlencoding_decode(b))),
        None => (without_scheme, None),
    };

    // Strip optional query string (?plugin=...)
    let (core_part, _query_part) = match main_part.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (main_part, None),
    };

    let (method, password, server, port) = if let Some((userinfo, hostport)) = core_part.split_once('@') {
        // SIP002: ss://base64(method:password)@host:port or plain method:password@host:port
        let decoded_creds = if userinfo.contains(':') {
            userinfo.to_string()
        } else {
            decode_b64_flexible(userinfo)?
        };
        let (m, pw) = decoded_creds
            .split_once(':')
            .ok_or_else(|| "Invalid Shadowsocks credentials".to_string())?;
        let parsed_dummy = Url::parse(&format!("http://{hostport}"))
            .map_err(|e| format!("Invalid Shadowsocks host:port: {e}"))?;
        let host = parsed_dummy
            .host_str()
            .ok_or_else(|| "Missing host in Shadowsocks URI".to_string())?
            .to_string();
        let port = parsed_dummy.port().unwrap_or(8388);
        (m.to_string(), pw.to_string(), host, port)
    } else {
        // Legacy: ss://base64(method:password@host:port)
        let decoded = decode_b64_flexible(core_part)?;
        let (creds, hostport) = decoded
            .rsplit_once('@')
            .ok_or_else(|| "Invalid legacy Shadowsocks URI".to_string())?;
        let (m, pw) = creds
            .split_once(':')
            .ok_or_else(|| "Invalid legacy Shadowsocks credentials".to_string())?;
        let parsed_dummy = Url::parse(&format!("http://{hostport}"))
            .map_err(|e| format!("Invalid Shadowsocks host:port: {e}"))?;
        let host = parsed_dummy
            .host_str()
            .ok_or_else(|| "Missing host in Shadowsocks URI".to_string())?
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

fn parse_ssh_uri(raw: &str) -> Result<ProxyProfile, String> {
    let url = Url::parse(raw).map_err(|e| format!("Invalid SSH URI: {e}"))?;
    let host = url
        .host_str()
        .ok_or_else(|| "Missing server host in SSH URI".to_string())?
        .to_string();
    let port = url.port().unwrap_or(22);
    let username = urlencoding_decode(url.username());
    let password = url.password().map(urlencoding_decode).unwrap_or_default();
    let name = url
        .fragment()
        .map(|f| urlencoding_decode(f))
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
        .to_string();

    let (protocol, default_port) = match url.scheme() {
        "socks" | "socks5" => (Protocol::Socks5, 1080),
        "socks4" => (Protocol::Socks4, 1080),
        "https" => (Protocol::Https, 443),
        _ => (Protocol::Http, 8080),
    };

    let port = url.port().unwrap_or(default_port);
    let username = urlencoding_decode(url.username());
    let password = url.password().map(urlencoding_decode).unwrap_or_default();
    let name = url
        .fragment()
        .map(|f| urlencoding_decode(f))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{:?} {host}:{port}", protocol));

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

fn urlencoding_decode(input: &str) -> String {
    url::form_urlencoded::parse(input.as_bytes())
        .map(|(k, v)| {
            if v.is_empty() {
                k.into_owned()
            } else {
                format!("{k}={v}")
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Import either a Xetun JSON backup, CrimsonProxy extension JSON, or SwitchyOmega .bak.
pub fn parse_import_json(raw_json: &str, existing: &XetunConfig) -> Result<(Vec<ProxyProfile>, Vec<RoutingRule>, String), String> {
    let v: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("Invalid JSON file: {e}"))?;

    // 1. Native Xetun JSON
    if v.get("profiles").is_some() && v.get("rules").is_some() && v.get("mode").is_some() {
        let imported: XetunConfig =
            serde_json::from_value(v).map_err(|e| format!("Invalid Xetun config: {e}"))?;
        return Ok((imported.profiles, imported.rules, "Xetun".to_string()));
    }

    // 2. CrimsonProxy Firefox Extension JSON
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
                let (match_type, cleaned_pattern) = match r["type"].as_str().unwrap_or("domain_wildcard") {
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

    // 3. SwitchyOmega .bak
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

/// Parse standard `subscription-userinfo: upload=...; download=...; total=...; expire=...` header.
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

/// Parse a subscription body (either plain newline URIs or Base64-encoded URI list).
pub fn parse_subscription_body(
    raw_body: &str,
    existing_other_profiles: &[ProxyProfile],
    sub_id: &str,
) -> Result<Vec<ProxyProfile>, String> {
    let trimmed = raw_body.trim();
    if trimmed.is_empty() {
        return Err("Subscription returned an empty body".to_string());
    }

    let text = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        decode_b64_flexible(trimmed)?
    };

    let mut pool = existing_other_profiles.to_vec();
    let mut result = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with("//") {
            continue;
        }
        if let Ok(mut prof) = parse_proxy_uri(l, &pool) {
            prof.subscription_id = Some(sub_id.to_string());
            pool.push(prof.clone());
            result.push(prof);
        }
    }

    if result.is_empty() {
        return Err("No supported proxy URIs found in subscription".to_string());
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_subscription_headers_and_base64_body() {
        let info = parse_subscription_userinfo("upload=1024; download=2048; total=10737418240; expire=1800000000");
        assert_eq!(info.upload, Some(1024));
        assert_eq!(info.download, Some(2048));
        assert_eq!(info.total, Some(10737418240));
        assert_eq!(info.expire, Some(1800000000));

        let raw = "trojan://pass123@example.com:443?sni=example.com#SubNode1\nsocks5://127.0.0.1:1080#SubNode2\n";
        let b64 = general_purpose::STANDARD.encode(raw.as_bytes());
        let parsed = parse_subscription_body(&b64, &[], "sub_1").unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].subscription_id.as_deref(), Some("sub_1"));
        assert_ne!(parsed[0].color, parsed[1].color);
    }

    #[test]
    fn parses_vless_reality_uri() {
        let uri = "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?encryption=none&security=reality&sni=www.google.com&fp=chrome&pbk=PUBKEY123&sid=abcd&type=tcp&flow=xtls-rprx-vision#Germany-Reality";
        let prof = parse_proxy_uri(uri, &[]).unwrap();
        assert_eq!(prof.protocol, Protocol::Vless);
        assert_eq!(prof.name, "Germany-Reality");
        assert_eq!(prof.server, "1.2.3.4");
        assert_eq!(prof.port, 443);
        assert_eq!(prof.security, "reality");
        assert_eq!(prof.reality_public_key, "PUBKEY123");
        assert_eq!(prof.flow, "xtls-rprx-vision");
    }

    #[test]
    fn parses_ssh_and_socks5_uris() {
        let ssh = parse_proxy_uri("ssh://ubuntu:secret@10.0.0.5:2222#MySSH", &[]).unwrap();
        assert_eq!(ssh.protocol, Protocol::Ssh);
        assert_eq!(ssh.username, "ubuntu");
        assert_eq!(ssh.password, "secret");
        assert_eq!(ssh.port, 2222);

        let socks = parse_proxy_uri("socks5://user:pass@127.0.0.1:1080#Local", &[]).unwrap();
        assert_eq!(socks.protocol, Protocol::Socks5);
        assert_eq!(socks.name, "Local");

        let ss_creds = general_purpose::STANDARD.encode("aes-256-gcm:mysecret");
        let ss = parse_proxy_uri(&format!("ss://{ss_creds}@81.12.33.24:8080#USA"), &[]).unwrap();
        assert_eq!(ss.protocol, Protocol::Shadowsocks);
        assert_eq!(ss.ss_method, "aes-256-gcm");
        assert_eq!(ss.password, "mysecret");
        assert_eq!(ss.server, "81.12.33.24");
        assert_eq!(ss.port, 8080);
        assert_eq!(ss.name, "USA");
    }
}
