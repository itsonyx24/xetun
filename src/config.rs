use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use uuid::Uuid;

pub const AUTO_SWITCH_COLOR: &str = "#dc2626";
pub const DIRECT_OUTER_COLOR: &str = "#3f3f46";
pub const DIRECT_INNER_COLOR: &str = "#52525b";
pub const ACTIVE_INNER_COLOR: &str = "#10b981";
pub const ERROR_INNER_COLOR: &str = "#f59e0b";

pub const PROXY_COLOR_PALETTE: &[&str] = &[
    "#2563eb", // Cobalt Blue
    "#0891b2", // Cyan
    "#7c3aed", // Violet
    "#ea580c", // Ember Orange
    "#d97706", // Amber Gold
    "#059669", // Emerald
    "#db2777", // Magenta
    "#4f46e5", // Indigo
    "#65a30d", // Lime
    "#0d9488", // Teal
    "#c026d3", // Fuchsia
    "#0284c7", // Sky Blue
    "#e11d48", // Rose
    "#9333ea", // Purple
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OperatingMode {
    Direct,
    AutoSwitch,
    Fixed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Ssh,
    Socks5,
    Socks4,
    Http,
    Https,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RuleMatchType {
    ProcessName,
    ProcessPath,
    DomainSuffix,
    DomainExact,
    DomainKeyword,
    DomainRegex,
    IpCidr,
    Port,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyProfile {
    pub id: String,
    pub name: String,
    pub protocol: Protocol,
    pub color: String,
    pub server: String,
    pub port: u16,
    pub subscription_id: Option<String>,
    pub local_port_enabled: bool,
    pub local_port: Option<u16>,
    // Auth / credentials
    pub uuid: String,
    pub password: String,
    pub username: String,
    pub private_key: String,
    // VLESS / TLS / Reality / Transport
    pub flow: String,
    pub security: String, // none | tls | reality
    pub sni: String,
    pub fingerprint: String,
    pub reality_public_key: String,
    pub reality_short_id: String,
    pub transport: String, // tcp | ws | grpc
    pub ws_path: String,
    pub ws_host: String,
    pub grpc_service_name: String,
    pub alter_id: u16,
    pub vmess_cipher: String,
    pub ss_method: String,
    pub allow_insecure: bool,
    pub notes: String,
}

impl Default for ProxyProfile {
    fn default() -> Self {
        Self {
            id: format!("px_{}", &Uuid::new_v4().to_string()[..8]),
            name: "New Proxy".to_string(),
            protocol: Protocol::Socks5,
            color: PROXY_COLOR_PALETTE[0].to_string(),
            server: "127.0.0.1".to_string(),
            port: 1080,
            subscription_id: None,
            local_port_enabled: false,
            local_port: None,
            uuid: String::new(),
            password: String::new(),
            username: String::new(),
            private_key: String::new(),
            flow: String::new(),
            security: "none".to_string(),
            sni: String::new(),
            fingerprint: "chrome".to_string(),
            reality_public_key: String::new(),
            reality_short_id: String::new(),
            transport: "tcp".to_string(),
            ws_path: "/".to_string(),
            ws_host: String::new(),
            grpc_service_name: String::new(),
            alter_id: 0,
            vmess_cipher: "auto".to_string(),
            ss_method: "aes-256-gcm".to_string(),
            allow_insecure: false,
            notes: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingRule {
    pub id: String,
    pub enabled: bool,
    pub match_type: RuleMatchType,
    pub pattern: String,
    pub target: String, // proxy id, "direct", or "reject"
    pub note: String,
}

impl Default for RoutingRule {
    fn default() -> Self {
        Self {
            id: format!("rl_{}", &Uuid::new_v4().to_string()[..8]),
            enabled: true,
            match_type: RuleMatchType::DomainSuffix,
            pattern: String::new(),
            target: "direct".to_string(),
            note: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub auto_update_hours: u32, // 0 = disabled
    pub last_updated: i64,      // unix seconds
    pub upload_bytes: Option<u64>,
    pub download_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub expire_timestamp: Option<i64>,
    pub last_error: Option<String>,
}

impl Default for Subscription {
    fn default() -> Self {
        Self {
            id: format!("sub_{}", &Uuid::new_v4().to_string()[..8]),
            name: "Subscription".to_string(),
            url: String::new(),
            auto_update_hours: 12,
            last_updated: 0,
            upload_bytes: None,
            download_bytes: None,
            total_bytes: None,
            expire_timestamp: None,
            last_error: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct XetunConfig {
    pub schema_version: u32,
    pub theme: String, // "dark" | "light"
    pub mode: OperatingMode,
    pub auto_switch_tun: bool,
    pub active_proxy_id: String,
    pub auto_fallback_target: String, // proxy id or "direct"
    pub mixed_port: u16,
    pub clash_api_port: u16,
    pub bypass_lan: bool,
    pub remote_dns: String,
    pub profiles: Vec<ProxyProfile>,
    pub rules: Vec<RoutingRule>,
    pub subscriptions: Vec<Subscription>,
}

impl Default for XetunConfig {
    fn default() -> Self {
        Self {
            schema_version: 1,
            theme: "dark".to_string(),
            mode: OperatingMode::Direct,
            auto_switch_tun: false,
            active_proxy_id: String::new(),
            auto_fallback_target: "direct".to_string(),
            mixed_port: 10808,
            clash_api_port: 19098,
            bypass_lan: true,
            remote_dns: "1.1.1.1".to_string(),
            profiles: Vec::new(),
            rules: Vec::new(),
            subscriptions: Vec::new(),
        }
    }
}

pub fn config_dir() -> PathBuf {
    let base = dirs::config_dir().unwrap_or_else(|| PathBuf::from("/tmp"));
    base.join("xetun")
}

pub fn config_file_path() -> PathBuf {
    config_dir().join("config.json")
}

pub fn daemon_info_path() -> PathBuf {
    config_dir().join("daemon.json")
}

pub fn singbox_runtime_config_path() -> PathBuf {
    config_dir().join("singbox-runtime.json")
}

pub fn load_config() -> XetunConfig {
    let path = config_file_path();
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(mut cfg) = serde_json::from_str::<XetunConfig>(&raw) {
            normalize_config(&mut cfg);
            return cfg;
        }
    }
    let cfg = XetunConfig::default();
    let _ = save_config(&cfg);
    cfg
}

pub fn save_config(cfg: &XetunConfig) -> Result<(), String> {
    let dir = config_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Failed to create config dir: {e}"))?;
    let json =
        serde_json::to_string_pretty(cfg).map_err(|e| format!("Failed to serialize config: {e}"))?;
    fs::write(config_file_path(), json).map_err(|e| format!("Failed to write config: {e}"))?;
    Ok(())
}

pub fn is_reserved_color(hex: &str) -> bool {
    let lower = hex.trim().to_lowercase();
    lower == AUTO_SWITCH_COLOR
        || lower == DIRECT_OUTER_COLOR
        || lower == DIRECT_INNER_COLOR
        || lower == ACTIVE_INNER_COLOR
        || lower == ERROR_INNER_COLOR
}

pub fn is_valid_hex_color(hex: &str) -> bool {
    let s = hex.trim();
    s.len() == 7 && s.starts_with('#') && s[1..].chars().all(|c| c.is_ascii_hexdigit())
}

pub fn next_available_color(profiles: &[ProxyProfile], exclude_id: Option<&str>) -> String {
    let used: HashSet<String> = profiles
        .iter()
        .filter(|p| Some(p.id.as_str()) != exclude_id)
        .map(|p| p.color.to_lowercase())
        .collect();

    for candidate in PROXY_COLOR_PALETTE {
        let lower = candidate.to_lowercase();
        if !is_reserved_color(&lower) && !used.contains(&lower) {
            return candidate.to_string();
        }
    }

    // Deterministic unique fallback hue sweep
    for i in 0..360u32 {
        let hue = (i * 47) % 360;
        let hex = hsl_to_hex(hue as f32, 0.72, 0.52);
        let lower = hex.to_lowercase();
        if !is_reserved_color(&lower) && !used.contains(&lower) {
            return hex;
        }
    }

    "#3b82f6".to_string()
}

pub fn validate_unique_profile_color(
    profiles: &[ProxyProfile],
    color: &str,
    self_id: Option<&str>,
) -> Result<String, String> {
    let norm = color.trim().to_lowercase();
    if !is_valid_hex_color(&norm) {
        return Err("Color must be a valid 6-digit hex code like #2563eb".to_string());
    }
    if is_reserved_color(&norm) {
        return Err(format!(
            "Color {norm} is reserved for system states (Auto-Switch / Direct / Status)"
        ));
    }
    if let Some(dup) = profiles
        .iter()
        .find(|p| Some(p.id.as_str()) != self_id && p.color.to_lowercase() == norm)
    {
        return Err(format!(
            "Color {norm} is already used by proxy \"{}\". Every proxy must have a unique color.",
            dup.name
        ));
    }
    Ok(norm)
}

pub fn validate_dedicated_port(
    cfg: &XetunConfig,
    port: u16,
    self_profile_id: &str,
    check_os_bind: bool,
) -> Result<(), String> {
    if port < 1024 {
        return Err(format!(
            "Port {port} is reserved (privileged < 1024). Choose a port between 1024 and 65535."
        ));
    }
    if port == cfg.mixed_port {
        return Err(format!(
            "Port {port} is reserved for Xetun's main Mixed Port."
        ));
    }
    if port == cfg.clash_api_port {
        return Err(format!(
            "Port {port} is reserved for Xetun's Clash Telemetry API."
        ));
    }
    if let Some(other) = cfg
        .profiles
        .iter()
        .find(|p| p.id != self_profile_id && p.local_port_enabled && p.local_port == Some(port))
    {
        return Err(format!(
            "Port {port} is already assigned to proxy \"{}\".",
            other.name
        ));
    }
    if check_os_bind {
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_err() {
            return Err(format!(
                "Port {port} is already in use by another process on this system."
            ));
        }
    }
    Ok(())
}

pub fn normalize_config(cfg: &mut XetunConfig) {
    if cfg.theme != "light" {
        cfg.theme = "dark".to_string();
    }
    if cfg.mixed_port == 0 {
        cfg.mixed_port = 10808;
    }
    if cfg.clash_api_port == 0 {
        cfg.clash_api_port = 19098;
    }
    if cfg.remote_dns.trim().is_empty() {
        cfg.remote_dns = "1.1.1.1".to_string();
    }

    // Guarantee all loaded profiles have valid, unique, non-reserved colors
    let mut seen_colors: HashSet<String> = HashSet::new();
    let existing_copy = cfg.profiles.clone();
    for p in &mut cfg.profiles {
        let lower = p.color.trim().to_lowercase();
        if !is_valid_hex_color(&lower) || is_reserved_color(&lower) || seen_colors.contains(&lower) {
            let mut next = next_available_color(&existing_copy, Some(&p.id));
            while seen_colors.contains(&next.to_lowercase()) || is_reserved_color(&next) {
                next = hsl_to_hex(((seen_colors.len() * 53 + 190) % 360) as f32, 0.72, 0.52);
            }
            p.color = next;
        } else {
            p.color = lower;
        }
        seen_colors.insert(p.color.clone());
    }

    let valid_ids: HashSet<String> = cfg.profiles.iter().map(|p| p.id.clone()).collect();
    if !valid_ids.contains(&cfg.active_proxy_id) {
        cfg.active_proxy_id = cfg
            .profiles
            .first()
            .map(|p| p.id.clone())
            .unwrap_or_default();
        if cfg.mode == OperatingMode::Fixed && cfg.active_proxy_id.is_empty() {
            cfg.mode = OperatingMode::Direct;
        }
    }

    if cfg.auto_fallback_target != "direct"
        && cfg.auto_fallback_target != "reject"
        && !valid_ids.contains(&cfg.auto_fallback_target)
    {
        cfg.auto_fallback_target = "direct".to_string();
    }

    for r in &mut cfg.rules {
        if r.target != "direct" && r.target != "reject" && !valid_ids.contains(&r.target) {
            r.target = "direct".to_string();
        }
    }
}

fn hsl_to_hex(h: f32, s: f32, l: f32) -> String {
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
    let x = c * (1.0 - ((h / 60.0) % 2.0 - 1.0).abs());
    let m = l - c / 2.0;
    let (r1, g1, b1) = if h < 60.0 {
        (c, x, 0.0)
    } else if h < 120.0 {
        (x, c, 0.0)
    } else if h < 180.0 {
        (0.0, c, x)
    } else if h < 240.0 {
        (0.0, x, c)
    } else if h < 300.0 {
        (x, 0.0, c)
    } else {
        (c, 0.0, x)
    };
    let r = ((r1 + m) * 255.0).round() as u8;
    let g = ((g1 + m) * 255.0).round() as u8;
    let b = ((b1 + m) * 255.0).round() as u8;
    format!("#{r:02x}{g:02x}{b:02x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_color_validation_blocks_duplicates_and_reserved() {
        let mut p1 = ProxyProfile::default();
        p1.id = "p1".into();
        p1.name = "Germany".into();
        p1.color = "#2563eb".into();

        let profiles = vec![p1];

        assert!(validate_unique_profile_color(&profiles, AUTO_SWITCH_COLOR, None).is_err());
        assert!(validate_unique_profile_color(&profiles, DIRECT_OUTER_COLOR, None).is_err());
        assert!(validate_unique_profile_color(&profiles, "#2563eb", None).is_err());
        assert!(validate_unique_profile_color(&profiles, "#2563eb", Some("p1")).is_ok());
        assert!(validate_unique_profile_color(&profiles, "#0891b2", None).is_ok());
    }
}
