use serde::Serialize;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, UNIX_EPOCH};

use crate::config::{ensure_runtime_engine_dir, runtime_engine_dir, XetunConfig};

#[derive(Debug, Clone, Copy)]
pub struct CountryDef {
    pub code: &'static str,
    pub name: &'static str,
    pub flag: &'static str,
    /// Optional curated geosite `.srs` filename inside `chocolate4u/Iran-sing-box-rules@rule-set`
    pub geosite_file: Option<&'static str>,
    /// Primary ccTLD suffix (always bypassed alongside GeoIP/GeoSite when country is enabled)
    pub cctld: &'static str,
}

pub const BYPASS_COUNTRY_CATALOG: &[CountryDef] = &[
    CountryDef { code: "ir", name: "Iran", flag: "🇮🇷", geosite_file: Some("geosite-ir.srs"), cctld: ".ir" },
    CountryDef { code: "cn", name: "China", flag: "🇨🇳", geosite_file: Some("geosite-cn.srs"), cctld: ".cn" },
    CountryDef { code: "ru", name: "Russia", flag: "🇷🇺", geosite_file: Some("geosite-tld-ru.srs"), cctld: ".ru" },
    CountryDef { code: "tr", name: "Turkey", flag: "🇹🇷", geosite_file: None, cctld: ".tr" },
    CountryDef { code: "ae", name: "United Arab Emirates", flag: "🇦🇪", geosite_file: None, cctld: ".ae" },
    CountryDef { code: "af", name: "Afghanistan", flag: "🇦🇫", geosite_file: None, cctld: ".af" },
    CountryDef { code: "ua", name: "Ukraine", flag: "🇺🇦", geosite_file: None, cctld: ".ua" },
    CountryDef { code: "de", name: "Germany", flag: "🇩🇪", geosite_file: None, cctld: ".de" },
    CountryDef { code: "us", name: "United States", flag: "🇺🇸", geosite_file: None, cctld: ".us" },
    CountryDef { code: "gb", name: "United Kingdom", flag: "🇬🇧", geosite_file: None, cctld: ".uk" },
    CountryDef { code: "fr", name: "France", flag: "🇫🇷", geosite_file: None, cctld: ".fr" },
    CountryDef { code: "nl", name: "Netherlands", flag: "🇳🇱", geosite_file: None, cctld: ".nl" },
    CountryDef { code: "ca", name: "Canada", flag: "🇨🇦", geosite_file: None, cctld: ".ca" },
    CountryDef { code: "jp", name: "Japan", flag: "🇯🇵", geosite_file: None, cctld: ".jp" },
    CountryDef { code: "kr", name: "South Korea", flag: "🇰🇷", geosite_file: None, cctld: ".kr" },
    CountryDef { code: "br", name: "Brazil", flag: "🇧🇷", geosite_file: None, cctld: ".br" },
    CountryDef { code: "in", name: "India", flag: "🇮🇳", geosite_file: None, cctld: ".in" },
    CountryDef { code: "id", name: "Indonesia", flag: "🇮🇩", geosite_file: None, cctld: ".id" },
    CountryDef { code: "sa", name: "Saudi Arabia", flag: "🇸🇦", geosite_file: None, cctld: ".sa" },
    CountryDef { code: "iq", name: "Iraq", flag: "🇮🇶", geosite_file: None, cctld: ".iq" },
    CountryDef { code: "am", name: "Armenia", flag: "🇦🇲", geosite_file: None, cctld: ".am" },
    CountryDef { code: "az", name: "Azerbaijan", flag: "🇦🇿", geosite_file: None, cctld: ".az" },
    CountryDef { code: "ge", name: "Georgia", flag: "🇬🇪", geosite_file: None, cctld: ".ge" },
    CountryDef { code: "pk", name: "Pakistan", flag: "🇵🇰", geosite_file: None, cctld: ".pk" },
    CountryDef { code: "au", name: "Australia", flag: "🇦🇺", geosite_file: None, cctld: ".au" },
    CountryDef { code: "it", name: "Italy", flag: "🇮🇹", geosite_file: None, cctld: ".it" },
    CountryDef { code: "es", name: "Spain", flag: "🇪🇸", geosite_file: None, cctld: ".es" },
    CountryDef { code: "se", name: "Sweden", flag: "🇸🇪", geosite_file: None, cctld: ".se" },
    CountryDef { code: "ch", name: "Switzerland", flag: "🇨🇭", geosite_file: None, cctld: ".ch" },
    CountryDef { code: "pl", name: "Poland", flag: "🇵🇱", geosite_file: None, cctld: ".pl" },
];

pub fn find_country_def(code: &str) -> Option<&'static CountryDef> {
    let lower = code.trim().to_ascii_lowercase();
    BYPASS_COUNTRY_CATALOG.iter().find(|c| c.code == lower)
}

pub fn country_rules_dir() -> PathBuf {
    runtime_engine_dir().join("rules")
}

pub fn ensure_country_rules_dir() -> Result<PathBuf, String> {
    let _ = ensure_runtime_engine_dir()?;
    let dir = country_rules_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Failed creating rules dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

pub fn geoip_file_path(code: &str) -> PathBuf {
    country_rules_dir().join(format!("geoip-{}.srs", code.to_ascii_lowercase()))
}

pub fn geosite_file_path(code: &str) -> PathBuf {
    country_rules_dir().join(format!("geosite-{}.srs", code.to_ascii_lowercase()))
}

fn is_valid_srs_file(path: &PathBuf) -> bool {
    if let Ok(bytes) = fs::read(path) {
        bytes.len() >= 8 && &bytes[0..3] == b"SRS"
    } else {
        false
    }
}

pub fn is_country_downloaded(code: &str) -> bool {
    let Some(def) = find_country_def(code) else {
        return false;
    };
    if !is_valid_srs_file(&geoip_file_path(def.code)) {
        return false;
    }
    if def.geosite_file.is_some() && !is_valid_srs_file(&geosite_file_path(def.code)) {
        return false;
    }
    true
}

pub fn installed_rule_files_for_country(
    code: &str,
) -> Option<(PathBuf, Option<PathBuf>, &'static str)> {
    let def = find_country_def(code)?;
    let gi = geoip_file_path(def.code);
    if !is_valid_srs_file(&gi) {
        return None;
    }
    let gs = if def.geosite_file.is_some() {
        let p = geosite_file_path(def.code);
        if is_valid_srs_file(&p) {
            Some(p)
        } else {
            None
        }
    } else {
        None
    };
    Some((gi, gs, def.cctld))
}

#[derive(Debug, Clone, Serialize)]
pub struct CountryRuleStatus {
    pub code: String,
    pub name: String,
    pub flag: String,
    pub has_geosite: bool,
    pub downloaded: bool,
    pub enabled: bool,
    pub size_bytes: u64,
    pub updated_at: Option<i64>,
}

pub fn list_countries_status(cfg: &XetunConfig) -> Vec<CountryRuleStatus> {
    BYPASS_COUNTRY_CATALOG
        .iter()
        .map(|def| {
            let gi_path = geoip_file_path(def.code);
            let gs_path = geosite_file_path(def.code);
            let downloaded = is_country_downloaded(def.code);
            let mut size_bytes = 0u64;
            let mut updated_at: Option<i64> = None;

            if downloaded {
                if let Ok(meta) = fs::metadata(&gi_path) {
                    size_bytes += meta.len();
                    if let Ok(mod_t) = meta.modified() {
                        if let Ok(dur) = mod_t.duration_since(UNIX_EPOCH) {
                            updated_at = Some(dur.as_secs() as i64);
                        }
                    }
                }
                if def.geosite_file.is_some() {
                    if let Ok(meta) = fs::metadata(&gs_path) {
                        size_bytes += meta.len();
                        if let Ok(mod_t) = meta.modified() {
                            if let Ok(dur) = mod_t.duration_since(UNIX_EPOCH) {
                                let ts = dur.as_secs() as i64;
                                updated_at = Some(updated_at.map_or(ts, |prev| prev.max(ts)));
                            }
                        }
                    }
                }
            }

            let enabled = downloaded
                && cfg
                    .bypass_countries
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(def.code));

            CountryRuleStatus {
                code: def.code.to_string(),
                name: def.name.to_string(),
                flag: def.flag.to_string(),
                has_geosite: def.geosite_file.is_some(),
                downloaded,
                enabled,
                size_bytes,
                updated_at,
            }
        })
        .collect()
}

async fn fetch_srs_bytes(remote_file: &str, proxy_port: Option<u16>) -> Result<Vec<u8>, String> {
    // Primary source: chocolate4u/Iran-sing-box-rules (rule-set branch) via jsDelivr CDN + raw GitHub fallback
    let urls = [
        format!(
            "https://cdn.jsdelivr.net/gh/chocolate4u/Iran-sing-box-rules@rule-set/{remote_file}"
        ),
        format!(
            "https://raw.githubusercontent.com/chocolate4u/Iran-sing-box-rules/rule-set/{remote_file}"
        ),
    ];

    let ua = format!("Xetun/{}", env!("CARGO_PKG_VERSION"));
    let mut clients: Vec<reqwest::Client> = Vec::new();
    if let Ok(direct_client) = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .user_agent(&ua)
        .build()
    {
        clients.push(direct_client);
    }
    if let Some(port) = proxy_port {
        if let Ok(proxy) = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")) {
            if let Ok(proxy_client) = reqwest::Client::builder()
                .no_proxy()
                .proxy(proxy)
                .timeout(Duration::from_secs(25))
                .user_agent(&ua)
                .build()
            {
                clients.push(proxy_client);
            }
        }
    }

    let mut last_err = "Network error".to_string();
    for client in &clients {
        for url in &urls {
            match client.get(url).send().await {
                Ok(resp) => {
                    if !resp.status().is_success() {
                        last_err = format!("HTTP {} from {}", resp.status(), url);
                        continue;
                    }
                    match resp.bytes().await {
                        Ok(bytes) => {
                            if bytes.len() >= 8 && &bytes[0..3] == b"SRS" {
                                return Ok(bytes.to_vec());
                            }
                            last_err = format!("Invalid SRS header from {url}");
                        }
                        Err(e) => {
                            last_err = format!("Read error from {url}: {e}");
                        }
                    }
                }
                Err(e) => {
                    last_err = format!("Fetch error from {url}: {e}");
                }
            }
        }
    }

    Err(format!(
        "Failed to download {remote_file} from chocolate4u/Iran-sing-box-rules: {last_err}"
    ))
}

fn atomic_write_if_changed(dst: &PathBuf, data: &[u8]) -> Result<bool, String> {
    if let Ok(existing) = fs::read(dst) {
        if existing == data {
            return Ok(false);
        }
    }
    let tmp = dst.with_extension(format!("srs.tmp.{}", uuid::Uuid::new_v4()));
    fs::write(&tmp, data).map_err(|e| format!("Failed writing {}: {e}", dst.display()))?;
    #[cfg(windows)]
    {
        let _ = fs::remove_file(dst);
    }
    fs::rename(&tmp, dst).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("Failed finalizing {}: {e}", dst.display())
    })?;
    Ok(true)
}

/// Download or refresh a country's `.srs` rule-set(s) from `chocolate4u/Iran-sing-box-rules`.
/// Returns `Ok(true)` if any file on disk changed, `Ok(false)` if already up-to-date.
pub async fn download_country_rules(code: &str, proxy_port: Option<u16>) -> Result<bool, String> {
    let def = find_country_def(code)
        .ok_or_else(|| format!("Unsupported country code: {code}"))?;
    let _ = ensure_country_rules_dir()?;

    let gi_remote = format!("geoip-{}.srs", def.code);
    let gi_bytes = fetch_srs_bytes(&gi_remote, proxy_port).await?;

    let mut changed = atomic_write_if_changed(&geoip_file_path(def.code), &gi_bytes)?;

    if let Some(gs_remote) = def.geosite_file {
        let gs_bytes = fetch_srs_bytes(gs_remote, proxy_port).await?;
        if atomic_write_if_changed(&geosite_file_path(def.code), &gs_bytes)? {
            changed = true;
        }
    }

    Ok(changed)
}

pub fn delete_country_rules(code: &str) -> Result<(), String> {
    let def = find_country_def(code)
        .ok_or_else(|| format!("Unsupported country code: {code}"))?;
    let _ = fs::remove_file(geoip_file_path(def.code));
    let _ = fs::remove_file(geosite_file_path(def.code));
    Ok(())
}

/// Return all country codes currently downloaded on disk.
pub fn downloaded_country_codes() -> Vec<String> {
    BYPASS_COUNTRY_CATALOG
        .iter()
        .filter(|def| is_country_downloaded(def.code))
        .map(|def| def.code.to_string())
        .collect()
}
