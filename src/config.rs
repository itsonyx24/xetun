use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use uuid::Uuid;

pub const AUTO_SWITCH_COLOR: &str = "#dc2626";
pub const LOAD_BALANCE_COLOR: &str = "#8b5cf6";
pub const DIRECT_OUTER_COLOR: &str = "#3f3f46";
pub const DIRECT_INNER_COLOR: &str = "#52525b";
pub const ACTIVE_INNER_COLOR: &str = "#10b981";
pub const ERROR_INNER_COLOR: &str = "#f59e0b";

pub const LOAD_BALANCE_TARGET: &str = "load_balance";

pub const PROXY_COLOR_PALETTE: &[&str] = &[
    "#2563eb", // Cobalt Blue
    "#0891b2", // Cyan
    "#059669", // Emerald
    "#ea580c", // Ember Orange
    "#d97706", // Amber Gold
    "#db2777", // Magenta
    "#4f46e5", // Indigo
    "#65a30d", // Lime
    "#0d9488", // Teal
    "#c026d3", // Fuchsia
    "#0284c7", // Sky Blue
    "#e11d48", // Rose
    "#9333ea", // Purple
    "#ca8a04", // Gold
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
    Hysteria2,
    Hysteria,
    Tuic,
    Anytls,
    Wireguard,
    WhiteDns,
    Ssh,
    Socks5,
    Socks4,
    Http,
    Https,
}

impl Protocol {
    pub fn label(&self) -> &'static str {
        match self {
            Protocol::Vless => "VLESS",
            Protocol::Vmess => "VMess",
            Protocol::Trojan => "Trojan",
            Protocol::Shadowsocks => "Shadowsocks",
            Protocol::Hysteria2 => "Hysteria2",
            Protocol::Hysteria => "Hysteria",
            Protocol::Tuic => "TUIC",
            Protocol::Anytls => "AnyTLS",
            Protocol::Wireguard => "WireGuard",
            Protocol::WhiteDns => "WhiteDNS",
            Protocol::Ssh => "SSH",
            Protocol::Socks5 => "SOCKS5",
            Protocol::Socks4 => "SOCKS4",
            Protocol::Http => "HTTP",
            Protocol::Https => "HTTPS",
        }
    }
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
    pub alpn: String, // e.g. "h3" or "h2,http/1.1"
    pub reality_public_key: String,
    pub reality_short_id: String,
    pub transport: String, // tcp | ws | grpc | http | httpupgrade
    pub ws_path: String,
    pub ws_host: String,
    pub grpc_service_name: String,
    pub alter_id: u16,
    pub vmess_cipher: String,
    pub ss_method: String,
    pub allow_insecure: bool,
    // Hysteria / Hysteria2 / TUIC
    pub obfs: String,
    pub obfs_password: String,
    pub up_mbps: u32,
    pub down_mbps: u32,
    pub congestion_control: String, // bbr | cubic | new_reno
    pub udp_relay_mode: String,     // native | quic
    pub zero_rtt: bool,
    // WireGuard
    pub wg_public_key: String,
    pub wg_pre_shared_key: String,
    pub wg_local_address: String, // e.g. "10.0.0.2/32"
    pub wg_reserved: String,      // e.g. "12,34,56"
    pub mtu: u16,
    // WhiteDNS (MasterDNS / StormDNS / CottenDNS / Soar)
    pub wdns_domains: String,
    pub wdns_encryption_method: u8, // 0=None,1=XOR,2=ChaCha20,3=AES128,4=AES192,5=AES256
    pub wdns_resolvers: String,
    pub wdns_engine: String, // masterdns | stormdns | cottendns | soar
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
            alpn: String::new(),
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
            obfs: String::new(),
            obfs_password: String::new(),
            up_mbps: 0,
            down_mbps: 0,
            congestion_control: "bbr".to_string(),
            udp_relay_mode: "native".to_string(),
            zero_rtt: false,
            wg_public_key: String::new(),
            wg_pre_shared_key: String::new(),
            wg_local_address: "10.0.0.2/32".to_string(),
            wg_reserved: String::new(),
            mtu: 1280,
            wdns_domains: String::new(),
            wdns_encryption_method: 1,
            wdns_resolvers: String::new(),
            wdns_engine: "masterdns".to_string(),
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
    pub target: String, // proxy id, "load_balance", "direct", or "reject"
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
pub struct TestTarget {
    pub id: String,
    pub name: String,
    pub url: String,
    pub category: String, // "normal" | "media" | "sensitive" | "custom"
    pub timeout_ms: u64,
}

impl Default for TestTarget {
    fn default() -> Self {
        Self {
            id: format!("tt_{}", &Uuid::new_v4().to_string()[..8]),
            name: "Custom Target".to_string(),
            url: "https://www.gstatic.com/generate_204".to_string(),
            category: "normal".to_string(),
            timeout_ms: 5000,
        }
    }
}

pub fn default_test_targets() -> Vec<TestTarget> {
    vec![
        TestTarget {
            id: "tt_sens_gemini".to_string(),
            name: "Gemini · gemini.google.com".to_string(),
            url: "https://gemini.google.com".to_string(),
            category: "sensitive".to_string(),
            timeout_ms: 7000,
        },
        TestTarget {
            id: "tt_normal_google".to_string(),
            name: "Normal · Google 204".to_string(),
            url: "https://www.gstatic.com/generate_204".to_string(),
            category: "normal".to_string(),
            timeout_ms: 5000,
        },
        TestTarget {
            id: "tt_normal_cf".to_string(),
            name: "Normal · Cloudflare Edge".to_string(),
            url: "https://cp.cloudflare.com/generate_204".to_string(),
            category: "normal".to_string(),
            timeout_ms: 5000,
        },
        TestTarget {
            id: "tt_media_youtube".to_string(),
            name: "Media · YouTube".to_string(),
            url: "https://www.youtube.com/generate_204".to_string(),
            category: "media".to_string(),
            timeout_ms: 6000,
        },
        TestTarget {
            id: "tt_sens_openai".to_string(),
            name: "Sensitive · ChatGPT / OpenAI".to_string(),
            url: "https://chatgpt.com/cdn-cgi/trace".to_string(),
            category: "sensitive".to_string(),
            timeout_ms: 7000,
        },
        TestTarget {
            id: "tt_sens_github".to_string(),
            name: "Sensitive · GitHub API".to_string(),
            url: "https://api.github.com".to_string(),
            category: "sensitive".to_string(),
            timeout_ms: 6000,
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct XetunConfig {
    pub schema_version: u32,
    pub theme: String,      // legacy / resolved fallback: "dark" | "light"
    pub theme_mode: String, // "system" | "dark" | "light"
    pub ui_skin: String,    // "manjaro" | "win11" | "macos"
    pub mode: OperatingMode,
    pub auto_switch_tun: bool,
    pub active_proxy_id: String,
    pub auto_fallback_target: String, // proxy id, "load_balance", "direct", or "reject"
    // Load Balancing
    pub load_balance_enabled: bool,
    pub load_balance_ids: Vec<String>,
    pub load_balance_strategy: String, // "round_robin" | "least_connections" | "urltest"
    // Multi-purpose Test Targets
    pub test_targets: Vec<TestTarget>,
    pub active_test_target_id: String,
    // Engine Ports & DNS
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
        let targets = default_test_targets();
        let active_tt = targets[0].id.clone();
        Self {
            schema_version: 2,
            theme: "dark".to_string(),
            theme_mode: "system".to_string(),
            ui_skin: "manjaro".to_string(),
            mode: OperatingMode::Direct,
            auto_switch_tun: false,
            active_proxy_id: String::new(),
            auto_fallback_target: "direct".to_string(),
            load_balance_enabled: false,
            load_balance_ids: Vec::new(),
            load_balance_strategy: "round_robin".to_string(),
            test_targets: targets,
            active_test_target_id: active_tt,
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

impl XetunConfig {
    pub fn has_active_load_balance(&self) -> bool {
        self.load_balance_enabled && !self.load_balance_ids.is_empty()
    }

    pub fn active_test_target(&self) -> TestTarget {
        self.test_targets
            .iter()
            .find(|t| t.id == self.active_test_target_id)
            .cloned()
            .or_else(|| self.test_targets.first().cloned())
            .unwrap_or_else(|| default_test_targets().into_iter().next().unwrap())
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

/// Detect whether the host OS currently prefers Dark mode (KDE Plasma, GNOME, GTK).
pub fn detect_os_prefers_dark() -> bool {
    // 1. Check KDE Plasma ~/.config/kdeglobals (Manjaro KDE / Plasma 5 & 6)
    if let Some(cfg_root) = dirs::config_dir() {
        let kdeglobals = cfg_root.join("kdeglobals");
        if let Ok(raw) = fs::read_to_string(&kdeglobals) {
            for line in raw.lines() {
                let t = line.trim();
                if let Some(scheme) = t.strip_prefix("ColorScheme=") {
                    let lower = scheme.to_lowercase();
                    if lower.contains("dark") || lower.contains("black") || lower.contains("breathdark") {
                        return true;
                    }
                    if lower.contains("light") {
                        return false;
                    }
                }
            }
            // Fallback: check [Colors:Window] BackgroundNormal=R,G,B luminance
            let mut in_window_colors = false;
            for line in raw.lines() {
                let t = line.trim();
                if t.starts_with('[') {
                    in_window_colors = t.eq_ignore_ascii_case("[Colors:Window]");
                } else if in_window_colors {
                    if let Some(rgb) = t.strip_prefix("BackgroundNormal=") {
                        let nums: Vec<u16> = rgb
                            .split(',')
                            .filter_map(|x| x.trim().parse::<u16>().ok())
                            .collect();
                        if nums.len() == 3 {
                            let lum = (nums[0] * 299 + nums[1] * 587 + nums[2] * 114) / 1000;
                            return lum < 128;
                        }
                    }
                }
            }
        }
    }

    // 2. Check GNOME / freedesktop gsettings if present
    if let Ok(out) = Command::new("gsettings")
        .args(["get", "org.gnome.desktop.interface", "color-scheme"])
        .output()
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).to_lowercase();
            if s.contains("prefer-dark") {
                return true;
            }
            if s.contains("prefer-light") || s.contains("default") {
                return false;
            }
        }
    }

    // 3. Check GTK_THEME environment variable
    if let Ok(gtk) = std::env::var("GTK_THEME") {
        let lower = gtk.to_lowercase();
        if lower.contains("dark") {
            return true;
        }
        if lower.contains("light") {
            return false;
        }
    }

    true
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
        || lower == LOAD_BALANCE_COLOR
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
            "Color {norm} is reserved for system states (Auto-Switch / Load-Balance / Direct / Status)"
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
    let prev_schema = cfg.schema_version;
    if cfg.schema_version < 3 {
        if cfg.theme_mode.is_empty() {
            cfg.theme_mode = "system".to_string();
        }
        cfg.schema_version = 3;
    }

    if !matches!(cfg.ui_skin.as_str(), "manjaro" | "win11" | "macos") {
        cfg.ui_skin = "manjaro".to_string();
    }
    if !matches!(cfg.theme_mode.as_str(), "system" | "dark" | "light") {
        cfg.theme_mode = "system".to_string();
    }
    if cfg.theme != "light" {
        cfg.theme = "dark".to_string();
    }

    if !matches!(
        cfg.load_balance_strategy.as_str(),
        "round_robin" | "least_connections" | "urltest"
    ) {
        cfg.load_balance_strategy = "round_robin".to_string();
    }

    if cfg.test_targets.is_empty() {
        cfg.test_targets = default_test_targets();
    } else if !cfg
        .test_targets
        .iter()
        .any(|t| t.url.contains("gemini.google.com"))
    {
        cfg.test_targets.insert(
            0,
            TestTarget {
                id: "tt_sens_gemini".to_string(),
                name: "Gemini · gemini.google.com".to_string(),
                url: "https://gemini.google.com".to_string(),
                category: "sensitive".to_string(),
                timeout_ms: 7000,
            },
        );
    }

    for t in &mut cfg.test_targets {
        if t.id.trim().is_empty() {
            t.id = format!("tt_{}", &Uuid::new_v4().to_string()[..8]);
        }
        if t.timeout_ms < 1000 || t.timeout_ms > 30000 {
            t.timeout_ms = 5000;
        }
    }

    if prev_schema < 3 && cfg.active_test_target_id == "tt_normal_google" {
        if let Some(gem) = cfg
            .test_targets
            .iter()
            .find(|t| t.url.contains("gemini.google.com"))
        {
            cfg.active_test_target_id = gem.id.clone();
        }
    }

    if !cfg
        .test_targets
        .iter()
        .any(|t| t.id == cfg.active_test_target_id)
    {
        cfg.active_test_target_id = cfg.test_targets[0].id.clone();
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

    for p in &mut cfg.profiles {
        if p.protocol == Protocol::WhiteDns {
            if p.wdns_domains.trim().is_empty() && !p.server.trim().is_empty() {
                p.wdns_domains = p.server.trim().to_string();
            } else if p.server.trim().is_empty() && !p.wdns_domains.trim().is_empty() {
                p.server = p
                    .wdns_domains
                    .split(',')
                    .next()
                    .unwrap_or("whitedns")
                    .trim()
                    .to_string();
            }
            if p.port == 0 {
                p.port = 53;
            }
        }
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

    // Deduplicate and prune load_balance_ids
    let mut seen_lb = HashSet::new();
    cfg.load_balance_ids
        .retain(|id| valid_ids.contains(id) && seen_lb.insert(id.clone()));

    let lb_referenced = cfg.active_proxy_id == LOAD_BALANCE_TARGET
        || cfg.auto_fallback_target == LOAD_BALANCE_TARGET
        || cfg
            .rules
            .iter()
            .any(|r| r.enabled && r.target == LOAD_BALANCE_TARGET);

    if lb_referenced && !cfg.profiles.is_empty() {
        cfg.load_balance_enabled = true;
        if cfg.load_balance_ids.is_empty() {
            cfg.load_balance_ids = cfg.profiles.iter().take(3).map(|p| p.id.clone()).collect();
        }
    }

    if cfg.load_balance_ids.is_empty() {
        cfg.load_balance_enabled = false;
    }

    let lb_valid = cfg.has_active_load_balance();

    let active_is_valid = valid_ids.contains(&cfg.active_proxy_id)
        || (lb_valid && cfg.active_proxy_id == LOAD_BALANCE_TARGET);

    if !active_is_valid {
        cfg.active_proxy_id = if lb_valid {
            LOAD_BALANCE_TARGET.to_string()
        } else {
            cfg.profiles
                .first()
                .map(|p| p.id.clone())
                .unwrap_or_default()
        };
        if cfg.mode == OperatingMode::Fixed && cfg.active_proxy_id.is_empty() {
            cfg.mode = OperatingMode::Direct;
        }
    }

    let is_valid_target = |t: &str| {
        t == "direct"
            || t == "reject"
            || valid_ids.contains(t)
            || (lb_valid && t == LOAD_BALANCE_TARGET)
    };

    if !is_valid_target(&cfg.auto_fallback_target) {
        cfg.auto_fallback_target = "direct".to_string();
    }

    for r in &mut cfg.rules {
        if !is_valid_target(&r.target) {
            r.target = if let Some(first_lb) = cfg.load_balance_ids.first() {
                first_lb.clone()
            } else {
                "direct".to_string()
            };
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
        assert!(validate_unique_profile_color(&profiles, LOAD_BALANCE_COLOR, None).is_err());
        assert!(validate_unique_profile_color(&profiles, DIRECT_OUTER_COLOR, None).is_err());
        assert!(validate_unique_profile_color(&profiles, "#2563eb", None).is_err());
        assert!(validate_unique_profile_color(&profiles, "#2563eb", Some("p1")).is_ok());
        assert!(validate_unique_profile_color(&profiles, "#0891b2", None).is_ok());
    }
}
