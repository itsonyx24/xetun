use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use uuid::Uuid;

pub const AUTO_SWITCH_COLOR: &str = "#dc2626";
pub const DIRECT_OUTER_COLOR: &str = "#3f3f46";
pub const DIRECT_INNER_COLOR: &str = "#52525b";
pub const ACTIVE_INNER_COLOR: &str = "#10b981";
pub const ERROR_INNER_COLOR: &str = "#f59e0b";

// 3D Split-Cube Brand Logo Colors (Left Half / Right Half)
pub const CUBE_GREY_LEFT: &str = "#525860";
pub const CUBE_GREY_RIGHT: &str = "#8e959e";
pub const CUBE_RED_LEFT: &str = "#b8121f";
pub const CUBE_RED_RIGHT: &str = "#ff1e2e";
pub const CUBE_GREEN_LEFT: &str = "#069946";
pub const CUBE_GREEN_RIGHT: &str = "#0ee868";

pub const PROXY_COLOR_PALETTE: &[&str] = &[
    "#2563eb", // Cobalt Blue
    "#0891b2", // Cyan
    "#059669", // Emerald
    "#8b5cf6", // Electric Violet
    "#ea580c", // Ember Orange
    "#d97706", // Amber Gold
    "#db2777", // Magenta
    "#4f46e5", // Indigo
    "#65a30d", // Lime
    "#0d9488", // Teal
    "#c026d3", // Fuchsia
    "#0284c7", // Sky Blue
    "#e11d48", // Rose
    "#ca8a04", // Gold
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OperatingMode {
    Direct,
    ProxyOnly,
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

impl RuleMatchType {
    pub fn is_app_rule(&self) -> bool {
        matches!(self, RuleMatchType::ProcessName | RuleMatchType::ProcessPath)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum RulePriorityMode {
    #[default]
    DomainsFirst,
    Manual,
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
    pub group_id: Option<String>,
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
    pub alpn: String,
    pub reality_public_key: String,
    pub reality_short_id: String,
    pub transport: String, // tcp | ws | grpc | http | httpupgrade | quic
    pub ws_path: String,
    pub ws_host: String,
    pub ws_early_data: u32,
    pub grpc_service_name: String,
    pub alter_id: u16,
    pub vmess_cipher: String,
    pub ss_method: String,
    pub ss_plugin: String,
    pub ss_plugin_opts: String,
    pub allow_insecure: bool,
    // Hysteria / Hysteria2 / TUIC
    pub obfs: String,
    pub obfs_password: String,
    pub hy2_ports: String,
    pub up_mbps: u32,
    pub down_mbps: u32,
    pub congestion_control: String,
    pub udp_relay_mode: String,
    pub zero_rtt: bool,
    // WireGuard
    pub wg_public_key: String,
    pub wg_pre_shared_key: String,
    pub wg_local_address: String,
    pub wg_reserved: String,
    pub mtu: u16,
    // WhiteDNS
    pub wdns_domains: String,
    pub wdns_encryption_method: u8,
    pub wdns_resolvers: String,
    pub wdns_engine: String,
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
            group_id: None,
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
            ws_early_data: 0,
            grpc_service_name: String::new(),
            alter_id: 0,
            vmess_cipher: "auto".to_string(),
            ss_method: "aes-256-gcm".to_string(),
            ss_plugin: String::new(),
            ss_plugin_opts: String::new(),
            allow_insecure: false,
            obfs: String::new(),
            obfs_password: String::new(),
            hy2_ports: String::new(),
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

impl ProxyProfile {
    pub fn effective_group_id(&self) -> &str {
        if let Some(sub) = self.subscription_id.as_deref().filter(|s| !s.trim().is_empty()) {
            sub
        } else if let Some(grp) = self.group_id.as_deref().filter(|s| !s.trim().is_empty()) {
            grp
        } else {
            "default"
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomGroup {
    pub id: String,
    pub name: String,
}

impl Default for CustomGroup {
    fn default() -> Self {
        Self {
            id: format!("grp_{}", &Uuid::new_v4().to_string()[..8]),
            name: "New Group".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LoadBalanceGroup {
    pub id: String,
    pub name: String,
    pub name_customized: bool,
    pub group_id: String, // "default", "sub_...", "grp_...", or "cross"
    pub auto_generated: bool,
    pub color: String,
    pub enabled: bool,
    pub strategy: String, // "round_robin" | "least_connections" | "urltest"
    pub proxy_ids: Vec<String>,
    pub local_port_enabled: bool,
    pub local_port: Option<u16>,
}

impl Default for LoadBalanceGroup {
    fn default() -> Self {
        Self {
            id: format!("lb_{}", &Uuid::new_v4().to_string()[..8]),
            name: String::new(),
            name_customized: false,
            group_id: String::new(),
            auto_generated: false,
            color: "#8b5cf6".to_string(),
            enabled: true,
            strategy: "round_robin".to_string(),
            proxy_ids: Vec::new(),
            local_port_enabled: false,
            local_port: None,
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
    pub target: String, // proxy id, lb_<id>, "direct", or "reject"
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
    pub auto_update_hours: u32,
    pub last_updated: i64,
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
            auto_update_hours: 0,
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
pub struct CustomTheme {
    pub id: String,
    pub name: String,
    pub bg_app: String,
    pub bg_surface: String,
    pub bg_elevated: String,
    pub text_main: String,
    pub border_subtle: String,
    pub accent: String,
}

impl Default for CustomTheme {
    fn default() -> Self {
        Self {
            id: format!("ctm_{}", &Uuid::new_v4().to_string()[..8]),
            name: "Custom Theme".to_string(),
            bg_app: "#1b2023".to_string(),
            bg_surface: "#232a2e".to_string(),
            bg_elevated: "#2c353a".to_string(),
            text_main: "#edf2f4".to_string(),
            border_subtle: "#425057".to_string(),
            accent: "#18b88f".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TestTarget {
    pub id: String,
    pub name: String,
    pub url: String,
    pub category: String,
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
            id: "tt_normal_cf".to_string(),
            name: "Cloudflare".to_string(),
            url: "https://cp.cloudflare.com/generate_204".to_string(),
            category: String::new(),
            timeout_ms: 5000,
        },
        TestTarget {
            id: "tt_normal_google".to_string(),
            name: "Google".to_string(),
            url: "https://www.gstatic.com/generate_204".to_string(),
            category: String::new(),
            timeout_ms: 5000,
        },
        TestTarget {
            id: "tt_sens_gemini".to_string(),
            name: "Google Gemini".to_string(),
            url: "https://gemini.google.com/app".to_string(),
            category: String::new(),
            timeout_ms: 8000,
        },
        TestTarget {
            id: "tt_sens_github".to_string(),
            name: "GitHub".to_string(),
            url: "https://api.github.com".to_string(),
            category: String::new(),
            timeout_ms: 6000,
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct XetunConfig {
    pub schema_version: u32,
    pub theme: String,
    pub theme_mode: String, // "system" | "dark" | "light"
    pub ui_skin: String,    // "emerald" | "ocean" | "cobalt" | "amethyst" | "crimson" | "ctm_..."
    pub custom_themes: Vec<CustomTheme>,
    pub mode: OperatingMode,
    pub auto_switch_tun: bool,
    pub active_proxy_id: String,
    pub auto_fallback_target: String,
    #[serde(default)]
    pub rule_priority_mode: RulePriorityMode,
    // Named Load Balancer Groups
    pub load_balancers: Vec<LoadBalanceGroup>,
    // Legacy single-LB fields (auto-migrated if present)
    #[serde(default, skip_serializing)]
    pub load_balance_enabled: bool,
    #[serde(default, skip_serializing)]
    pub load_balance_ids: Vec<String>,
    #[serde(default, skip_serializing)]
    pub load_balance_strategy: String,
    // Multi-purpose Test Targets
    pub test_targets: Vec<TestTarget>,
    pub active_test_target_id: String,
    // Engine Ports & DNS
    pub mixed_port: u16,
    pub clash_api_port: u16,
    pub bypass_lan: bool,
    pub bypass_countries: Vec<String>,
    pub bypass_countries_auto_update: bool,
    pub remote_dns: String,
    pub default_group_name: String,
    pub custom_groups: Vec<CustomGroup>,
    pub profiles: Vec<ProxyProfile>,
    pub rules: Vec<RoutingRule>,
    pub subscriptions: Vec<Subscription>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub missing_target_names: HashMap<String, String>,
}

impl Default for XetunConfig {
    fn default() -> Self {
        let targets = default_test_targets();
        let active_tt = targets[0].id.clone();
        Self {
            schema_version: 7,
            theme: "dark".to_string(),
            theme_mode: "system".to_string(),
            ui_skin: "emerald".to_string(),
            custom_themes: Vec::new(),
            mode: OperatingMode::Direct,
            auto_switch_tun: false,
            active_proxy_id: String::new(),
            auto_fallback_target: "direct".to_string(),
            rule_priority_mode: RulePriorityMode::DomainsFirst,
            load_balancers: Vec::new(),
            load_balance_enabled: false,
            load_balance_ids: Vec::new(),
            load_balance_strategy: String::new(),
            test_targets: targets,
            active_test_target_id: active_tt,
            mixed_port: 10808,
            clash_api_port: 19098,
            bypass_lan: true,
            bypass_countries: Vec::new(),
            bypass_countries_auto_update: true,
            remote_dns: "1.1.1.1".to_string(),
            default_group_name: "Default".to_string(),
            custom_groups: Vec::new(),
            profiles: Vec::new(),
            rules: Vec::new(),
            subscriptions: Vec::new(),
            missing_target_names: HashMap::new(),
        }
    }
}

impl XetunConfig {
    pub fn group_name(&self, gid: &str) -> String {
        if gid == "default" || gid.is_empty() {
            if self.default_group_name.trim().is_empty() {
                "Default".to_string()
            } else {
                self.default_group_name.clone()
            }
        } else if gid == "cross" {
            "Cross-Group".to_string()
        } else if let Some(s) = self.subscriptions.iter().find(|s| s.id == gid) {
            s.name.clone()
        } else if let Some(g) = self.custom_groups.iter().find(|g| g.id == gid) {
            g.name.clone()
        } else {
            "Default".to_string()
        }
    }

    /// All enabled non-empty Load Balancers (shown in UI & System Tray menus).
    pub fn active_load_balancers(&self) -> Vec<&LoadBalanceGroup> {
        self.load_balancers
            .iter()
            .filter(|lb| lb.enabled && !lb.proxy_ids.is_empty())
            .collect()
    }

    /// Strictly the Load Balancers actually referenced by the active runtime mode/rules
    /// or serving an enabled Dedicated Local Port.
    /// Guarantees Tunnel Mode on a single proxy starts ZERO unreferenced Load Balancers!
    pub fn referenced_load_balancers(&self) -> Vec<&LoadBalanceGroup> {
        match self.mode {
            OperatingMode::Direct => Vec::new(),
            OperatingMode::Fixed | OperatingMode::ProxyOnly => self
                .load_balancers
                .iter()
                .filter(|lb| {
                    lb.enabled
                        && !lb.proxy_ids.is_empty()
                        && (lb.id == self.active_proxy_id
                            || (lb.local_port_enabled && lb.local_port.is_some()))
                })
                .collect(),
            OperatingMode::AutoSwitch => self
                .load_balancers
                .iter()
                .filter(|lb| {
                    lb.enabled
                        && !lb.proxy_ids.is_empty()
                        && (self.auto_fallback_target == lb.id
                            || (self.auto_switch_tun && self.active_proxy_id == lb.id)
                            || (lb.local_port_enabled && lb.local_port.is_some())
                            || self.rules.iter().any(|r| r.enabled && r.target == lb.id))
                })
                .collect(),
        }
    }

    pub fn active_test_target(&self) -> TestTarget {
        self.test_targets
            .iter()
            .find(|t| t.id == self.active_test_target_id)
            .cloned()
            .or_else(|| self.test_targets.first().cloned())
            .unwrap_or_else(|| default_test_targets().into_iter().next().unwrap())
    }

    /// Returns Auto-Switch routing rules in their effective evaluation order:
    /// - `RulePriorityMode::DomainsFirst`: all Domain, IP, and Port rules together in tier 1
    ///   (preserving their relative manual order), followed by all App rules in tier 2
    ///   (preserving their relative manual order).
    /// - `RulePriorityMode::Manual`: exact `self.rules` top-to-bottom manual order.
    pub fn effective_ordered_rules(&self) -> Vec<&RoutingRule> {
        match self.rule_priority_mode {
            RulePriorityMode::Manual => self.rules.iter().collect(),
            RulePriorityMode::DomainsFirst => {
                let mut ordered: Vec<&RoutingRule> = self
                    .rules
                    .iter()
                    .filter(|r| !r.match_type.is_app_rule())
                    .collect();
                ordered.extend(self.rules.iter().filter(|r| r.match_type.is_app_rule()));
                ordered
            }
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

/// Hidden, owner-locked (`0o700`) internal engine directory inside `config_dir()`.
/// Keeps `~/.config/xetun/` completely clean (only `config.json` visible) and locks runtime binaries.
pub fn runtime_engine_dir() -> PathBuf {
    config_dir().join(".engine")
}

pub fn ensure_runtime_engine_dir() -> Result<PathBuf, String> {
    let dir = runtime_engine_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Failed creating runtime engine dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

pub fn cleanup_legacy_visible_runtime_files() {
    let base = config_dir();
    if let Ok(eng) = ensure_runtime_engine_dir() {
        // Migrate existing authorized sing-box inode via rename so cap_net_admin is preserved!
        let old_sb = base.join("bin").join("sing-box");
        let new_sb = eng.join("sing-box");
        if old_sb.is_file() && !new_sb.exists() {
            let _ = fs::rename(&old_sb, &new_sb);
            let old_ver = base.join("bin").join("sing-box.version");
            if old_ver.is_file() {
                let _ = fs::rename(&old_ver, eng.join("sing-box.version"));
            }
        }
    }
    let _ = fs::remove_dir_all(base.join("bin"));
    let _ = fs::remove_dir_all(base.join("whitedns-runtime"));
    let _ = fs::remove_file(base.join("singbox-runtime.json"));
    let _ = fs::remove_file(base.join("daemon.json"));
    let _ = fs::remove_file(base.join("xetun-daemon.lock"));
    let _ = fs::remove_file(base.join("xetun-ui.lock"));
}

pub fn daemon_info_path() -> PathBuf {
    runtime_engine_dir().join("daemon.json")
}

pub fn daemon_lock_path() -> PathBuf {
    runtime_engine_dir().join("xetun-daemon.lock")
}

pub fn ui_lock_path() -> PathBuf {
    runtime_engine_dir().join("xetun-ui.lock")
}

/// Try to acquire an OS kernel exclusive non-blocking file lock (`flock` on Unix).
/// Returns `Some(File)` if this process now holds the lock (released automatically on drop/exit),
/// or `None` if another Xetun instance is already holding it.
pub fn try_acquire_instance_lock(path: &std::path::Path) -> Option<fs::File> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        extern "C" {
            fn flock(fd: i32, operation: i32) -> i32;
        }
        const LOCK_EX: i32 = 2;
        const LOCK_NB: i32 = 4;

        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)
            .ok()?;
        let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
        if rc == 0 {
            Some(file)
        } else {
            None
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .share_mode(0)
            .open(path)
            .ok()
    }
}

pub fn singbox_runtime_config_path() -> PathBuf {
    runtime_engine_dir().join("singbox-runtime.json")
}

pub fn detect_os_prefers_dark() -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(out) = Command::new("reg")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                "/v",
                "AppsUseLightTheme",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let s = String::from_utf8_lossy(&out.stdout);
            if s.contains("0x0") {
                return true;
            }
            if s.contains("0x1") {
                return false;
            }
        }
        return true;
    }

    #[cfg(not(target_os = "windows"))]
    {
    if let Some(cfg_root) = dirs::config_dir() {
        let kdeglobals = cfg_root.join("kdeglobals");
        if let Ok(raw) = fs::read_to_string(&kdeglobals) {
            for line in raw.lines() {
                let t = line.trim();
                if let Some(scheme) = t.strip_prefix("ColorScheme=") {
                    let lower = scheme.to_lowercase();
                    if lower.contains("dark")
                        || lower.contains("black")
                        || lower.contains("breathdark")
                    {
                        return true;
                    }
                    if lower.contains("light") {
                        return false;
                    }
                }
            }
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    let json =
        serde_json::to_string_pretty(cfg).map_err(|e| format!("Failed to serialize config: {e}"))?;
    let dest = config_file_path();
    let tmp = dir.join(".config.json.tmp");
    fs::write(&tmp, json).map_err(|e| format!("Failed to write config: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &dest).map_err(|e| format!("Failed to finalize config: {e}"))?;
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
    next_available_color_with_lbs(profiles, &[], exclude_id)
}

pub fn next_available_color_with_lbs(
    profiles: &[ProxyProfile],
    lbs: &[LoadBalanceGroup],
    exclude_id: Option<&str>,
) -> String {
    let mut used: HashSet<String> = profiles
        .iter()
        .filter(|p| Some(p.id.as_str()) != exclude_id)
        .map(|p| p.color.to_lowercase())
        .collect();
    for lb in lbs {
        if Some(lb.id.as_str()) != exclude_id {
            used.insert(lb.color.to_lowercase());
        }
    }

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

#[cfg(test)]
pub fn validate_unique_profile_color(
    profiles: &[ProxyProfile],
    color: &str,
    self_id: Option<&str>,
) -> Result<String, String> {
    validate_unique_entity_color(profiles, &[], color, self_id)
}

pub fn validate_unique_entity_color(
    profiles: &[ProxyProfile],
    lbs: &[LoadBalanceGroup],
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
            "Color {norm} is already used by proxy \"{}\".",
            dup.name
        ));
    }
    if let Some(dup_lb) = lbs
        .iter()
        .find(|lb| Some(lb.id.as_str()) != self_id && lb.color.to_lowercase() == norm)
    {
        return Err(format!(
            "Color {norm} is already used by Load Balancer \"{}\".",
            dup_lb.name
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
    if let Some(other_lb) = cfg
        .load_balancers
        .iter()
        .find(|lb| lb.id != self_profile_id && lb.local_port_enabled && lb.local_port == Some(port))
    {
        return Err(format!(
            "Port {port} is already assigned to Load Balancer \"{}\".",
            other_lb.name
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

pub fn generate_smart_lb_name(cfg: &XetunConfig, proxy_ids: &[String]) -> String {
    let mut gids: Vec<String> = Vec::new();
    for pid in proxy_ids {
        if let Some(p) = cfg.profiles.iter().find(|x| &x.id == pid) {
            let g = p.effective_group_id().to_string();
            if !gids.contains(&g) {
                gids.push(g);
            }
        }
    }
    let gnames: Vec<String> = gids.iter().map(|g| cfg.group_name(g)).collect();
    if gnames.len() == 1 {
        let same_grp_cnt = cfg
            .load_balancers
            .iter()
            .filter(|lb| !lb.auto_generated && lb.group_id == gids[0])
            .count()
            + 1;
        format!("LB · {} #{} ({})", gnames[0], same_grp_cnt, proxy_ids.len())
    } else if gnames.len() == 2 {
        format!("LB · {} + {} ({})", gnames[0], gnames[1], proxy_ids.len())
    } else if gnames.len() > 2 {
        format!("LB · {} + {}+ ({})", gnames[0], gnames[1], proxy_ids.len())
    } else {
        format!("Load Balancer ({})", proxy_ids.len())
    }
}

pub fn infer_lb_group_id(cfg: &XetunConfig, proxy_ids: &[String]) -> String {
    let mut first_g: Option<String> = None;
    for pid in proxy_ids {
        if let Some(p) = cfg.profiles.iter().find(|x| &x.id == pid) {
            let g = p.effective_group_id().to_string();
            match &first_g {
                None => first_g = Some(g),
                Some(prev) if prev != &g => return "cross".to_string(),
                _ => {}
            }
        }
    }
    first_g.unwrap_or_else(|| "default".to_string())
}

pub fn normalize_config(cfg: &mut XetunConfig) {
    let prev_schema = cfg.schema_version;

    if cfg.default_group_name.trim().is_empty() {
        cfg.default_group_name = "Default".to_string();
    } else {
        cfg.default_group_name = cfg.default_group_name.trim().to_string();
    }

    for g in &mut cfg.custom_groups {
        if g.id.trim().is_empty() || !g.id.starts_with("grp_") {
            g.id = format!("grp_{}", &Uuid::new_v4().to_string()[..8]);
        }
        if g.name.trim().is_empty() {
            g.name = "Group".to_string();
        } else {
            g.name = g.name.trim().to_string();
        }
    }

    let valid_custom_gids: HashSet<String> =
        cfg.custom_groups.iter().map(|g| g.id.clone()).collect();
    let valid_sub_ids: HashSet<String> =
        cfg.subscriptions.iter().map(|s| s.id.clone()).collect();

    for p in &mut cfg.profiles {
        if let Some(sub) = &p.subscription_id {
            if !valid_sub_ids.contains(sub) {
                p.subscription_id = None;
            } else {
                p.group_id = None;
            }
        }
        if let Some(gid) = &p.group_id {
            if !valid_custom_gids.contains(gid) {
                p.group_id = None;
            }
        }
    }

    // Migrate legacy single LB pool into a named LoadBalanceGroup if present
    if cfg.load_balancers.is_empty() && !cfg.load_balance_ids.is_empty() {
        let migrated_id = format!("lb_{}", &Uuid::new_v4().to_string()[..8]);
        let strat = if cfg.load_balance_strategy.is_empty() {
            "round_robin".to_string()
        } else {
            cfg.load_balance_strategy.clone()
        };
        cfg.load_balancers.push(LoadBalanceGroup {
            id: migrated_id.clone(),
            name: "Main Load Balancer".to_string(),
            color: "#8b5cf6".to_string(),
            enabled: cfg.load_balance_enabled,
            strategy: strat,
            proxy_ids: cfg.load_balance_ids.drain(..).collect(),
            ..Default::default()
        });
        if cfg.active_proxy_id == "load_balance" {
            cfg.active_proxy_id = migrated_id.clone();
        }
        if cfg.auto_fallback_target == "load_balance" {
            cfg.auto_fallback_target = migrated_id.clone();
        }
        for r in &mut cfg.rules {
            if r.target == "load_balance" {
                r.target = migrated_id.clone();
            }
        }
    }

    if cfg.schema_version < 4 {
        if cfg.theme_mode.is_empty() {
            cfg.theme_mode = "system".to_string();
        }
        cfg.schema_version = 4;
    }

    // Migrate legacy OS-named theme IDs to clean color-palette names
    match cfg.ui_skin.as_str() {
        "manjaro" => cfg.ui_skin = "emerald".to_string(),
        "win11" => cfg.ui_skin = "ocean".to_string(),
        "macos" => cfg.ui_skin = "cobalt".to_string(),
        _ => {}
    }

    for ct in &mut cfg.custom_themes {
        if ct.id.trim().is_empty() || !ct.id.starts_with("ctm_") {
            ct.id = format!("ctm_{}", &Uuid::new_v4().to_string()[..8]);
        }
        if ct.name.trim().is_empty() {
            ct.name = "Custom Theme".to_string();
        } else {
            ct.name = ct.name.trim().to_string();
        }
    }

    let valid_custom_theme_ids: HashSet<String> =
        cfg.custom_themes.iter().map(|t| t.id.clone()).collect();
    if !matches!(
        cfg.ui_skin.as_str(),
        "emerald" | "ocean" | "cobalt" | "amethyst" | "crimson"
    ) && !valid_custom_theme_ids.contains(&cfg.ui_skin)
    {
        cfg.ui_skin = "emerald".to_string();
    }
    if !matches!(cfg.theme_mode.as_str(), "system" | "dark" | "light") {
        cfg.theme_mode = "system".to_string();
    }
    if cfg.theme != "light" {
        cfg.theme = "dark".to_string();
    }

    if cfg.test_targets.is_empty() {
        cfg.test_targets = default_test_targets();
    } else {
        if prev_schema < 6 {
            cfg.test_targets
                .retain(|t| t.id != "tt_media_youtube" && t.id != "tt_sens_openai");
        }
        // Guarantee all 4 core default targets exist (Cloudflare, Google, Google Gemini, GitHub)
        for def in default_test_targets().into_iter().rev() {
            let exists = cfg
                .test_targets
                .iter()
                .any(|t| t.id == def.id || t.url.trim().eq_ignore_ascii_case(def.url.trim()));
            if !exists {
                if def.id == "tt_normal_cf" {
                    cfg.test_targets.insert(0, def);
                } else {
                    cfg.test_targets.push(def);
                }
            }
        }
        if prev_schema < 7 {
            if let Some(pos) = cfg
                .test_targets
                .iter()
                .position(|t| t.id == "tt_normal_cf" || t.url.contains("cp.cloudflare.com"))
            {
                if pos > 0 {
                    let cf = cfg.test_targets.remove(pos);
                    cfg.test_targets.insert(0, cf);
                }
            }
        }
    }

    for t in &mut cfg.test_targets {
        if t.id.trim().is_empty() {
            t.id = format!("tt_{}", &Uuid::new_v4().to_string()[..8]);
        }
        for prefix in [
            "Sensitive · ",
            "Normal · ",
            "Media · ",
            "Sensitive - ",
            "Normal - ",
            "Media - ",
        ] {
            if let Some(rest) = t.name.strip_prefix(prefix) {
                t.name = rest.trim().to_string();
            }
        }
        match t.name.as_str() {
            "Gemini · gemini.google.com" => t.name = "Google Gemini".to_string(),
            "Google 204" => t.name = "Google".to_string(),
            "Cloudflare Edge" => t.name = "Cloudflare".to_string(),
            "GitHub API" => t.name = "GitHub".to_string(),
            _ => {}
        }
        if t.url.trim() == "https://gemini.google.com" {
            t.url = "https://gemini.google.com/app".to_string();
        }
        if t.timeout_ms < 1000 || t.timeout_ms > 30000 {
            t.timeout_ms = 6000;
        }
    }

    if prev_schema < 7 {
        if let Some(cf) = cfg
            .test_targets
            .iter()
            .find(|t| t.id == "tt_normal_cf" || t.url.contains("cp.cloudflare.com"))
        {
            cfg.active_test_target_id = cf.id.clone();
        }
        cfg.schema_version = 7;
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

    // Guarantee all profiles & Load Balancers have valid, unique, non-reserved colors
    let mut seen_colors: HashSet<String> = HashSet::new();
    let existing_profs = cfg.profiles.clone();
    let existing_lbs = cfg.load_balancers.clone();

    for p in &mut cfg.profiles {
        let lower = p.color.trim().to_lowercase();
        if !is_valid_hex_color(&lower) || is_reserved_color(&lower) || seen_colors.contains(&lower)
        {
            let mut next = next_available_color_with_lbs(&existing_profs, &existing_lbs, Some(&p.id));
            while seen_colors.contains(&next.to_lowercase()) || is_reserved_color(&next) {
                next = hsl_to_hex(((seen_colors.len() * 53 + 190) % 360) as f32, 0.72, 0.52);
            }
            p.color = next;
        } else {
            p.color = lower;
        }
        seen_colors.insert(p.color.clone());
    }

    let valid_prof_ids: HashSet<String> = cfg.profiles.iter().map(|p| p.id.clone()).collect();

    // Clean member lists on existing Load Balancers first
    for lb in &mut cfg.load_balancers {
        let mut seen_m = HashSet::new();
        lb.proxy_ids
            .retain(|id| valid_prof_ids.contains(id) && seen_m.insert(id.clone()));
    }

    // Automatically maintain 1st-row Auto Load Balancer for every group with > 2 configs!
    let mut ordered_groups: Vec<(String, String)> =
        vec![("default".to_string(), cfg.default_group_name.clone())];
    for g in &cfg.custom_groups {
        ordered_groups.push((g.id.clone(), g.name.clone()));
    }
    for s in &cfg.subscriptions {
        ordered_groups.push((s.id.clone(), s.name.clone()));
    }

    let mut valid_auto_ids: HashSet<String> = HashSet::new();
    for (gid, gname) in &ordered_groups {
        let member_ids: Vec<String> = cfg
            .profiles
            .iter()
            .filter(|p| p.effective_group_id() == gid.as_str())
            .map(|p| p.id.clone())
            .collect();

        if member_ids.len() > 2 {
            let auto_id = format!("lb_auto_{gid}");
            valid_auto_ids.insert(auto_id.clone());

            if let Some(existing) = cfg.load_balancers.iter_mut().find(|lb| lb.id == auto_id) {
                existing.auto_generated = true;
                existing.group_id = gid.clone();
                existing.enabled = true;
                existing.proxy_ids = member_ids;
                if !existing.name_customized || existing.name.trim().is_empty() {
                    existing.name = format!("All · {gname} ({})", existing.proxy_ids.len());
                }
            } else {
                cfg.load_balancers.insert(
                    0,
                    LoadBalanceGroup {
                        id: auto_id,
                        name: format!("All · {gname} ({})", member_ids.len()),
                        name_customized: false,
                        group_id: gid.clone(),
                        auto_generated: true,
                        color: String::new(),
                        enabled: true,
                        strategy: "round_robin".to_string(),
                        proxy_ids: member_ids,
                        local_port_enabled: false,
                        local_port: None,
                    },
                );
            }
        }
    }

    // Snapshot display names of currently-referenced Auto-Switch targets before pruning auto-LBs
    snapshot_referenced_target_names(cfg);

    // Remove auto-generated LBs whose group now has <= 2 configs or was deleted
    cfg.load_balancers
        .retain(|lb| !lb.auto_generated || valid_auto_ids.contains(&lb.id));

    let valid_group_set: HashSet<String> = ordered_groups.into_iter().map(|(id, _)| id).collect();

    // Normalize IDs, names, group_ids, strategies, and unique colors on all Load Balancers
    let snapshot_for_names = cfg.clone();
    for lb in &mut cfg.load_balancers {
        if lb.id.trim().is_empty() || !lb.id.starts_with("lb_") {
            lb.id = format!("lb_{}", &Uuid::new_v4().to_string()[..8]);
        }
        if !lb.auto_generated {
            let inferred = infer_lb_group_id(&snapshot_for_names, &lb.proxy_ids);
            if lb.group_id.trim().is_empty()
                || (lb.group_id != "cross" && !valid_group_set.contains(&lb.group_id))
            {
                lb.group_id = inferred;
            }
        }
        if lb.name.trim().is_empty() {
            lb.name = generate_smart_lb_name(&snapshot_for_names, &lb.proxy_ids);
        }
        if !matches!(
            lb.strategy.as_str(),
            "round_robin" | "least_connections" | "urltest"
        ) {
            lb.strategy = "round_robin".to_string();
        }
        if lb.proxy_ids.is_empty() {
            lb.enabled = false;
        }

        let lower = lb.color.trim().to_lowercase();
        if !is_valid_hex_color(&lower) || is_reserved_color(&lower) || seen_colors.contains(&lower)
        {
            let mut next =
                next_available_color_with_lbs(&existing_profs, &existing_lbs, Some(&lb.id));
            while seen_colors.contains(&next.to_lowercase()) || is_reserved_color(&next) {
                next = hsl_to_hex(((seen_colors.len() * 67 + 250) % 360) as f32, 0.74, 0.54);
            }
            lb.color = next;
        } else {
            lb.color = lower;
        }
        seen_colors.insert(lb.color.clone());
    }

    let all_lb_ids: HashSet<String> = cfg.load_balancers.iter().map(|lb| lb.id.clone()).collect();
    let enabled_lb_ids: HashSet<String> = cfg
        .load_balancers
        .iter()
        .filter(|lb| lb.enabled && !lb.proxy_ids.is_empty())
        .map(|lb| lb.id.clone())
        .collect();

    let active_is_valid = valid_prof_ids.contains(&cfg.active_proxy_id)
        || enabled_lb_ids.contains(&cfg.active_proxy_id);

    if !active_is_valid {
        let was_disabled_lb = all_lb_ids.contains(&cfg.active_proxy_id);
        cfg.active_proxy_id = cfg
            .profiles
            .first()
            .map(|p| p.id.clone())
            .or_else(|| enabled_lb_ids.iter().next().cloned())
            .unwrap_or_default();
        if cfg.mode == OperatingMode::Fixed && (cfg.active_proxy_id.is_empty() || was_disabled_lb) {
            cfg.mode = OperatingMode::Direct;
        }
    }

    if cfg.auto_fallback_target.trim().is_empty() {
        cfg.auto_fallback_target = "direct".to_string();
    }

    for r in &mut cfg.rules {
        if r.target.trim().is_empty() {
            r.target = "direct".to_string();
        }
    }

    // Keep `missing_target_names` strictly limited to targets currently referenced in Auto-Switch
    // that no longer exist in `profiles` or `load_balancers`.
    let mut referenced_ids: HashSet<&str> = HashSet::new();
    if cfg.auto_fallback_target != "direct" && cfg.auto_fallback_target != "reject" {
        referenced_ids.insert(cfg.auto_fallback_target.as_str());
    }
    for r in &cfg.rules {
        if r.target != "direct" && r.target != "reject" {
            referenced_ids.insert(r.target.as_str());
        }
    }
    cfg.missing_target_names.retain(|tid, _| {
        referenced_ids.contains(tid.as_str())
            && !valid_prof_ids.contains(tid)
            && !all_lb_ids.contains(tid)
    });
}

/// Record last-known human-readable names for all targets currently referenced by Auto-Switch
/// rules or Fallback so if a subscription refresh or deletion removes a config, the UI can display
/// its exact name in `Active Configs in Rules` with a warning badge and 1-click Replace.
pub fn snapshot_referenced_target_names(cfg: &mut XetunConfig) {
    let mut referenced: HashSet<String> = HashSet::new();
    if cfg.auto_fallback_target != "direct"
        && cfg.auto_fallback_target != "reject"
        && !cfg.auto_fallback_target.trim().is_empty()
    {
        referenced.insert(cfg.auto_fallback_target.clone());
    }
    for r in &cfg.rules {
        if r.target != "direct" && r.target != "reject" && !r.target.trim().is_empty() {
            referenced.insert(r.target.clone());
        }
    }
    for tid in referenced {
        if let Some(p) = cfg.profiles.iter().find(|p| p.id == tid) {
            cfg.missing_target_names
                .insert(tid, format!("{} ({})", p.name, p.protocol.label()));
        } else if let Some(lb) = cfg.load_balancers.iter().find(|lb| lb.id == tid) {
            cfg.missing_target_names
                .insert(tid, format!("⚡ {}", lb.name));
        }
    }
}

fn is_dynamic_telemetry_segment(seg: &str) -> bool {
    let lower = seg.trim().to_lowercase();
    if lower.is_empty() {
        return false;
    }
    let has_digit = lower.chars().any(|c| c.is_ascii_digit());
    if !has_digit {
        return false;
    }
    const TELEMETRY_UNITS: &[&str] = &[
        "gb", "mb", "tb", "kb", "ms", "day", "days", "left", "rem", "expire", "exp", "traffic",
        "ping", "%", "گیگ", "مگ", "روز", "حجم", "مانده", "انقضا",
    ];
    TELEMETRY_UNITS.iter().any(|u| lower.contains(u))
}

fn strip_dynamic_telemetry_annotations(raw: &str) -> String {
    // 1. Remove parenthesized/bracketed dynamic counters like `(45ms)`, `[12.4 GB]`, `{14 days left}`
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let open = chars[i];
        let close_opt = match open {
            '(' => Some(')'),
            '[' => Some(']'),
            '{' => Some('}'),
            _ => None,
        };
        if let Some(close) = close_opt {
            if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == close) {
                let end = i + 1 + rel_end;
                let inside: String = chars[i + 1..end].iter().collect();
                if is_dynamic_telemetry_segment(&inside) {
                    i = end + 1;
                    continue;
                }
            }
        }
        out.push(open);
        i += 1;
    }

    // 2. Strip trailing `| ...`, ` - ...`, ` — ...`, ` • ...` segments containing dynamic traffic/expiry info
    for sep in ["|", " - ", " — ", " – ", " • ", " / "] {
        if out.contains(sep) {
            let parts: Vec<&str> = out.split(sep).collect();
            let mut kept: Vec<&str> = Vec::with_capacity(parts.len());
            for (idx, part) in parts.into_iter().enumerate() {
                if idx > 0 && is_dynamic_telemetry_segment(part) {
                    continue;
                }
                kept.push(part);
            }
            if !kept.is_empty() {
                out = kept.join(" ");
            }
        }
    }

    // 3. Strip inline numeric telemetry measurements like `25.4GB`, `120 ms`, `14 Days`, `85%`, `20 گیگ`
    let c2: Vec<char> = out.chars().collect();
    let mut cleaned = String::with_capacity(out.len());
    let mut idx = 0;
    while idx < c2.len() {
        if c2[idx].is_ascii_digit() {
            let mut j = idx;
            while j < c2.len() && c2[j].is_ascii_digit() {
                j += 1;
            }
            if j + 1 < c2.len() && c2[j] == '.' && c2[j + 1].is_ascii_digit() {
                j += 1;
                while j < c2.len() && c2[j].is_ascii_digit() {
                    j += 1;
                }
            }
            let mut k = j;
            while k < c2.len() && (c2[k] == ' ' || c2[k] == '\t' || c2[k] == '\u{200c}') {
                k += 1;
            }
            if k < c2.len() && c2[k] == '%' {
                cleaned.push(' ');
                idx = k + 1;
                continue;
            }
            if k < c2.len() && c2[k].is_alphabetic() {
                let mut m = k;
                while m < c2.len() && c2[m].is_alphabetic() {
                    m += 1;
                }
                let unit: String = c2[k..m].iter().collect::<String>().to_lowercase();
                if matches!(
                    unit.as_str(),
                    "gb" | "mb" | "tb" | "kb" | "gib" | "mib" | "ms" | "day" | "days" | "گیگ" | "مگ" | "روز"
                ) {
                    cleaned.push(' ');
                    idx = m;
                    continue;
                }
            }
        }
        cleaned.push(c2[idx]);
        idx += 1;
    }

    cleaned
}

#[derive(Debug, Clone)]
struct ParsedNodeTitle {
    exact_norm: String,
    canonical: String,
    flags: Vec<String>,
    words: Vec<String>,
    numbers: Vec<u32>,
}

fn is_regional_indicator(c: char) -> bool {
    ('\u{1F1E6}'..='\u{1F1FF}').contains(&c)
}

fn parse_node_title(raw: &str) -> ParsedNodeTitle {
    let exact_norm = raw
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();

    let stripped = strip_dynamic_telemetry_annotations(raw);
    let chars: Vec<char> = stripped.chars().collect();
    let mut flags: Vec<String> = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut numbers: Vec<u32> = Vec::new();
    let mut canonical_tokens: Vec<String> = Vec::new();

    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if is_regional_indicator(c) {
            if i + 1 < chars.len() && is_regional_indicator(chars[i + 1]) {
                let flag = format!("{}{}", c, chars[i + 1]);
                if !flags.contains(&flag) {
                    flags.push(flag.clone());
                }
                canonical_tokens.push(flag);
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            let num_str: String = chars[start..i].iter().collect();
            if let Ok(num) = num_str.parse::<u32>() {
                numbers.push(num);
                canonical_tokens.push(num.to_string());
            }
            continue;
        }
        if c.is_alphabetic() {
            let start = i;
            while i < chars.len() && chars[i].is_alphabetic() {
                i += 1;
            }
            let w: String = chars[start..i].iter().collect::<String>().to_lowercase();
            words.push(w.clone());
            canonical_tokens.push(w);
            continue;
        }
        i += 1;
    }

    ParsedNodeTitle {
        exact_norm,
        canonical: canonical_tokens.join(" "),
        flags,
        words,
        numbers,
    }
}

fn char_levenshtein_similarity(a: &str, b: &str) -> f64 {
    let ca: Vec<char> = a.chars().collect();
    let cb: Vec<char> = b.chars().collect();
    let max_len = ca.len().max(cb.len());
    if max_len == 0 {
        return 1.0;
    }
    let mut prev: Vec<usize> = (0..=cb.len()).collect();
    let mut curr = vec![0usize; cb.len() + 1];
    for (i, &ach) in ca.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bch) in cb.iter().enumerate() {
            let cost = usize::from(ach != bch);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    let dist = prev[cb.len()];
    1.0 - (dist as f64 / max_len as f64)
}

fn node_title_similarity(a: &ParsedNodeTitle, b: &ParsedNodeTitle) -> f64 {
    // Guard 1: Distinguishing node numbers (e.g. "Germany 1" vs "Germany 2") must NEVER cross-match!
    if (!a.numbers.is_empty() || !b.numbers.is_empty()) && a.numbers != b.numbers {
        return 0.0;
    }
    // Guard 2: If both specify country flags (e.g. "🇩🇪 VIP" vs "🇳🇱 VIP"), flags must overlap!
    if !a.flags.is_empty()
        && !b.flags.is_empty()
        && !a.flags.iter().any(|f| b.flags.contains(f))
    {
        return 0.0;
    }
    // Require at least one shared meaningful word (>=2 chars) or shared country flag
    let shared_word = a
        .words
        .iter()
        .any(|w| w.chars().count() >= 2 && b.words.contains(w));
    let shared_flag = a.flags.iter().any(|f| b.flags.contains(f));
    if !shared_word && !shared_flag {
        return 0.0;
    }

    let mut set_a: HashSet<&str> = HashSet::new();
    for w in &a.words {
        set_a.insert(w.as_str());
    }
    for f in &a.flags {
        set_a.insert(f.as_str());
    }
    let mut set_b: HashSet<&str> = HashSet::new();
    for w in &b.words {
        set_b.insert(w.as_str());
    }
    for f in &b.flags {
        set_b.insert(f.as_str());
    }

    let inter = set_a.intersection(&set_b).count();
    let union = set_a.union(&set_b).count();
    let jaccard = if union > 0 {
        inter as f64 / union as f64
    } else {
        0.0
    };
    let overlap_min = if set_a.len().min(set_b.len()) > 0 {
        inter as f64 / (set_a.len().min(set_b.len()) as f64)
    } else {
        0.0
    };
    let lev = char_levenshtein_similarity(&a.canonical, &b.canonical);

    jaccard.max(lev).max(overlap_min * 0.85)
}

/// Reconcile newly fetched subscription configs against previous configs of the same subscription,
/// preserving `id`, `color`, and `local_port` whenever an exact or similar-named config is returned
/// so Auto-Switch rules, Fallback, and Load Balancers keep working seamlessly after subscription updates.
pub fn reconcile_subscription_nodes(
    old_sub_nodes: &[ProxyProfile],
    new_nodes: &mut [ProxyProfile],
) {
    if old_sub_nodes.is_empty() || new_nodes.is_empty() {
        return;
    }

    let old_titles: Vec<ParsedNodeTitle> =
        old_sub_nodes.iter().map(|p| parse_node_title(&p.name)).collect();
    let new_titles: Vec<ParsedNodeTitle> =
        new_nodes.iter().map(|p| parse_node_title(&p.name)).collect();

    let mut used_old: HashSet<usize> = HashSet::new();
    let mut matched_new: HashSet<usize> = HashSet::new();

    fn assign_match(
        old_idx: usize,
        new_idx: usize,
        old_sub_nodes: &[ProxyProfile],
        nodes: &mut [ProxyProfile],
        used_old: &mut HashSet<usize>,
        matched_new: &mut HashSet<usize>,
    ) {
        used_old.insert(old_idx);
        matched_new.insert(new_idx);
        let prev = &old_sub_nodes[old_idx];
        let next = &mut nodes[new_idx];
        next.id = prev.id.clone();
        next.color = prev.color.clone();
        next.local_port_enabled = prev.local_port_enabled;
        next.local_port = prev.local_port;
    }

    // Pass 1: Exact name + server + port
    for ni in 0..new_nodes.len() {
        if let Some(oi) = (0..old_sub_nodes.len()).find(|&oi| {
            !used_old.contains(&oi)
                && old_sub_nodes[oi].name.trim() == new_nodes[ni].name.trim()
                && old_sub_nodes[oi].server == new_nodes[ni].server
                && old_sub_nodes[oi].port == new_nodes[ni].port
        }) {
            assign_match(oi, ni, old_sub_nodes, new_nodes, &mut used_old, &mut matched_new);
        }
    }

    // Pass 2: Exact case-insensitive / whitespace-normalized name (handles server IP/port rotation)
    for ni in 0..new_nodes.len() {
        if matched_new.contains(&ni) || new_titles[ni].exact_norm.is_empty() {
            continue;
        }
        if let Some(oi) = (0..old_sub_nodes.len()).find(|&oi| {
            !used_old.contains(&oi) && old_titles[oi].exact_norm == new_titles[ni].exact_norm
        }) {
            assign_match(oi, ni, old_sub_nodes, new_nodes, &mut used_old, &mut matched_new);
        }
    }

    // Pass 3: Canonical title match (handles dynamic `| 12.4 GB`, `(48ms)`, `[14 Days]`, `#01` vs `#1`)
    for ni in 0..new_nodes.len() {
        if matched_new.contains(&ni) || new_titles[ni].canonical.is_empty() {
            continue;
        }
        if let Some(oi) = (0..old_sub_nodes.len()).find(|&oi| {
            !used_old.contains(&oi) && old_titles[oi].canonical == new_titles[ni].canonical
        }) {
            assign_match(oi, ni, old_sub_nodes, new_nodes, &mut used_old, &mut matched_new);
        }
    }

    // Pass 4: Highest-scoring fuzzy similar name (>= 0.72) with strict node-number & flag guards
    let mut candidates: Vec<(f64, usize, usize)> = Vec::new();
    for ni in 0..new_nodes.len() {
        if matched_new.contains(&ni) {
            continue;
        }
        for oi in 0..old_sub_nodes.len() {
            if used_old.contains(&oi) {
                continue;
            }
            let mut score = node_title_similarity(&old_titles[oi], &new_titles[ni]);
            if score >= 0.72 {
                if old_sub_nodes[oi].protocol == new_nodes[ni].protocol {
                    score += 0.03;
                }
                candidates.push((score, oi, ni));
            }
        }
    }
    candidates.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    for (_score, oi, ni) in candidates {
        if !used_old.contains(&oi) && !matched_new.contains(&ni) {
            assign_match(oi, ni, old_sub_nodes, new_nodes, &mut used_old, &mut matched_new);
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

    #[test]
    fn auto_group_lb_created_when_more_than_two_and_tunnel_stays_strict() {
        let mut cfg = XetunConfig::default();
        let mut p1 = ProxyProfile::default();
        p1.id = "px_1".into();
        let mut p2 = ProxyProfile::default();
        p2.id = "px_2".into();

        // With 2 configs in Default group, no auto LB should be created
        cfg.profiles = vec![p1.clone(), p2.clone()];
        normalize_config(&mut cfg);
        assert!(cfg.load_balancers.is_empty());

        // With 3 configs (> 2), auto LB is created automatically for Default
        let mut p3 = ProxyProfile::default();
        p3.id = "px_3".into();
        cfg.profiles.push(p3);
        normalize_config(&mut cfg);
        assert_eq!(cfg.load_balancers.len(), 1);
        assert_eq!(cfg.load_balancers[0].id, "lb_auto_default");
        assert!(cfg.load_balancers[0].auto_generated);
        assert_eq!(cfg.load_balancers[0].proxy_ids.len(), 3);

        // Renaming Default group updates auto LB name automatically
        cfg.default_group_name = "Main".into();
        normalize_config(&mut cfg);
        assert!(cfg.load_balancers[0].name.contains("Main"));

        // In Fixed (Tunnel) mode on a single proxy px_1, referenced_load_balancers MUST be empty!
        cfg.mode = OperatingMode::Fixed;
        cfg.active_proxy_id = "px_1".into();
        assert!(cfg.referenced_load_balancers().is_empty());

        // Only when Fixed (Tunnel) mode explicitly selects lb_auto_default does it activate!
        cfg.active_proxy_id = "lb_auto_default".into();
        assert_eq!(cfg.referenced_load_balancers().len(), 1);
    }

    #[test]
    fn single_instance_flock_blocks_second_handle_and_defaults_cloudflare() {
        let cfg = XetunConfig::default();
        assert_eq!(cfg.active_test_target_id, "tt_normal_cf");
        assert_eq!(cfg.ui_skin, "emerald");
        assert_eq!(Subscription::default().auto_update_hours, 0);

        let lock_path = std::env::temp_dir().join(format!(
            "xetun_lock_test_{}.lock",
            Uuid::new_v4()
        ));
        let first = try_acquire_instance_lock(&lock_path);
        assert!(first.is_some());
        let second = try_acquire_instance_lock(&lock_path);
        assert!(second.is_none());
        drop(first);
        let third = try_acquire_instance_lock(&lock_path);
        assert!(third.is_some());
        drop(third);
        let _ = fs::remove_file(&lock_path);
    }

    #[test]
    fn subscription_reconcile_preserves_similar_names_and_tracks_missing_targets() {
        let sub_id = "sub_main".to_string();

        let mut old_de1 = ProxyProfile::default();
        old_de1.id = "px_de1".into();
        old_de1.name = "🇩🇪 Germany #01 | 25.4 GB".into();
        old_de1.server = "de1-old.example.com".into();
        old_de1.port = 443;
        old_de1.color = "#2563eb".into();
        old_de1.subscription_id = Some(sub_id.clone());

        let mut old_vip = ProxyProfile::default();
        old_vip.id = "px_vip".into();
        old_vip.name = "Netherlands VIP 19.8GB".into();
        old_vip.server = "nl-old.example.com".into();
        old_vip.port = 2053;
        old_vip.color = "#d97706".into();
        old_vip.subscription_id = Some(sub_id.clone());

        let mut old_fr = ProxyProfile::default();
        old_fr.id = "px_fr".into();
        old_fr.name = "🇫🇷 France Dedicated".into();
        old_fr.protocol = Protocol::Vless;
        old_fr.server = "fr.example.com".into();
        old_fr.port = 443;
        old_fr.color = "#9333ea".into();
        old_fr.subscription_id = Some(sub_id.clone());

        let mut cfg = XetunConfig::default();
        cfg.mode = OperatingMode::AutoSwitch;
        cfg.subscriptions.push(Subscription {
            id: sub_id.clone(),
            name: "Main Sub".into(),
            url: "https://example.com/sub".into(),
            ..Default::default()
        });
        cfg.profiles = vec![old_de1.clone(), old_vip.clone(), old_fr.clone()];
        cfg.rules = vec![
            RoutingRule {
                id: "r1".into(),
                enabled: true,
                match_type: RuleMatchType::DomainSuffix,
                pattern: "youtube.com".into(),
                target: "px_de1".into(),
                note: String::new(),
            },
            RoutingRule {
                id: "r2".into(),
                enabled: true,
                match_type: RuleMatchType::DomainSuffix,
                pattern: "github.com".into(),
                target: "px_vip".into(),
                note: String::new(),
            },
            RoutingRule {
                id: "r3".into(),
                enabled: true,
                match_type: RuleMatchType::DomainSuffix,
                pattern: "telegram.org".into(),
                target: "px_fr".into(),
                note: String::new(),
            },
        ];
        normalize_config(&mut cfg);

        // Simulate subscription update:
        // - Germany #01 returned as "🇩🇪 Germany #1 ⚡ 24.1GB (48ms)" on rotated host/port -> MUST keep px_de1
        // - Germany #02 ALSO returned -> MUST NOT steal px_fr or px_de1
        // - Netherlands VIP returned as "🇳🇱 Netherlands VIP ⚡ 18.2 GB" -> MUST keep px_vip
        // - France Dedicated was NOT returned -> MUST remain in r3.target + recorded in missing_target_names
        let mut new_de1 = ProxyProfile::default();
        new_de1.id = "new_random_1".into();
        new_de1.name = "🇩🇪 Germany #1 ⚡ 24.1GB (48ms)".into();
        new_de1.server = "de1-new.example.com".into();
        new_de1.port = 8443;
        new_de1.subscription_id = Some(sub_id.clone());

        let mut new_de2 = ProxyProfile::default();
        new_de2.id = "new_random_2".into();
        new_de2.name = "🇩🇪 Germany #2 ⚡ 24.1GB".into();
        new_de2.server = "de2-new.example.com".into();
        new_de2.port = 8443;
        new_de2.subscription_id = Some(sub_id.clone());

        let mut new_vip = ProxyProfile::default();
        new_vip.id = "new_random_3".into();
        new_vip.name = "🇳🇱 Netherlands VIP ⚡ 18.2 GB".into();
        new_vip.server = "nl-new.example.com".into();
        new_vip.port = 2083;
        new_vip.subscription_id = Some(sub_id.clone());

        let mut refreshed_nodes = vec![new_de2, new_de1, new_vip];

        snapshot_referenced_target_names(&mut cfg);
        let old_sub_nodes: Vec<ProxyProfile> = cfg
            .profiles
            .iter()
            .filter(|p| p.subscription_id.as_deref() == Some(sub_id.as_str()))
            .cloned()
            .collect();
        reconcile_subscription_nodes(&old_sub_nodes, &mut refreshed_nodes);
        cfg.profiles
            .retain(|p| p.subscription_id.as_deref() != Some(sub_id.as_str()));
        cfg.profiles.extend(refreshed_nodes);
        normalize_config(&mut cfg);

        // 1. Similar-named configs preserved their exact IDs & colors so r1 & r2 stay healthy!
        assert!(cfg.profiles.iter().any(|p| p.id == "px_de1" && p.server == "de1-new.example.com"));
        assert!(cfg.profiles.iter().any(|p| p.id == "px_vip" && p.server == "nl-new.example.com"));
        assert!(cfg.profiles.iter().any(|p| p.id == "new_random_2"));
        assert!(!cfg.profiles.iter().any(|p| p.id == "px_fr"));

        // 2. r3 still points to "px_fr" (not silently reset to "direct") and missing_target_names has only px_fr!
        assert_eq!(cfg.rules[0].target, "px_de1");
        assert_eq!(cfg.rules[1].target, "px_vip");
        assert_eq!(cfg.rules[2].target, "px_fr");
        assert_eq!(cfg.missing_target_names.len(), 1);
        assert_eq!(
            cfg.missing_target_names.get("px_fr").map(|s| s.as_str()),
            Some("🇫🇷 France Dedicated (VLESS)")
        );

        // 3. Sing-box config generation remains 100% valid even while a missing target exists in rules!
        let sb_json = crate::singbox::generate_singbox_config(&cfg).expect("valid sing-box config");
        assert!(sb_json.get("route").is_some());
        assert!(!sb_json.to_string().contains("px_fr"));

        // 4. Once the user replaces px_fr with new_random_2 in Auto-Switch, missing_target_names clears automatically!
        cfg.rules[2].target = "new_random_2".into();
        normalize_config(&mut cfg);
        assert!(cfg.missing_target_names.is_empty());
    }

    #[test]
    fn rule_priority_mode_domains_first_vs_manual_orders_singbox_rules_and_dns() {
        let mut p1 = ProxyProfile::default();
        p1.id = "px_1".into();
        p1.name = "Proxy 1".into();
        p1.server = "198.51.100.1".into();
        p1.port = 1080;

        let mut p2 = ProxyProfile::default();
        p2.id = "px_2".into();
        p2.name = "Proxy 2".into();
        p2.server = "198.51.100.2".into();
        p2.port = 1080;

        let mut cfg = XetunConfig::default();
        cfg.mode = OperatingMode::AutoSwitch;
        cfg.auto_switch_tun = true;
        cfg.profiles = vec![p1, p2];
        cfg.rules = vec![
            RoutingRule {
                id: "r_app_ff".into(),
                enabled: true,
                match_type: RuleMatchType::ProcessName,
                pattern: "firefox".into(),
                target: "px_1".into(),
                note: String::new(),
            },
            RoutingRule {
                id: "r_ip".into(),
                enabled: true,
                match_type: RuleMatchType::IpCidr,
                pattern: "93.184.216.34".into(),
                target: "px_2".into(),
                note: String::new(),
            },
            RoutingRule {
                id: "r_app_tg".into(),
                enabled: true,
                match_type: RuleMatchType::ProcessName,
                pattern: "telegram".into(),
                target: "px_1".into(),
                note: String::new(),
            },
            RoutingRule {
                id: "r_dom".into(),
                enabled: true,
                match_type: RuleMatchType::DomainSuffix,
                pattern: "openai.com*".into(),
                target: "px_2".into(),
                note: String::new(),
            },
        ];
        normalize_config(&mut cfg);

        // 1. Default mode is DomainsFirst: IP & Domain stay in their manual relative order above all Apps!
        assert_eq!(cfg.rule_priority_mode, RulePriorityMode::DomainsFirst);
        let eff_ids: Vec<&str> = cfg
            .effective_ordered_rules()
            .into_iter()
            .map(|r| r.id.as_str())
            .collect();
        assert_eq!(eff_ids, vec!["r_ip", "r_dom", "r_app_ff", "r_app_tg"]);

        let sb_dom_first = crate::singbox::generate_singbox_config(&cfg)
            .expect("sing-box config in domains_first mode")
            .to_string();
        let pos_dom_route = sb_dom_first.find("openai.com").expect("openai.com in config");
        let pos_ff_route = sb_dom_first.find("firefox").expect("firefox in config");
        assert!(
            pos_dom_route < pos_ff_route,
            "In DomainsFirst mode, domain/IP rules must precede app rules in DNS and Route"
        );

        // 2. Switching to Manual mode preserves the exact stored array order (firefox first)!
        cfg.rule_priority_mode = RulePriorityMode::Manual;
        let manual_ids: Vec<&str> = cfg
            .effective_ordered_rules()
            .into_iter()
            .map(|r| r.id.as_str())
            .collect();
        assert_eq!(manual_ids, vec!["r_app_ff", "r_ip", "r_app_tg", "r_dom"]);
    }
}
