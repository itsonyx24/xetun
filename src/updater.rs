use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const GITHUB_REPO: &str = "itsonyx24/xetun";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckInfo {
    pub ok: bool,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub release_url: String,
    pub release_notes: String,
    pub asset_name: Option<String>,
    pub asset_url: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateInstallResult {
    pub ok: bool,
    pub installed_version: String,
    pub binary_path: String,
    pub restart_scheduled: bool,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct StagedUpdate {
    pub version: String,
    pub staged_path: PathBuf,
    pub target_path: PathBuf,
}

pub fn parse_semver(raw: &str) -> (u32, u32, u32) {
    let trimmed = raw.trim().trim_start_matches('v').trim_start_matches('V');
    let core = trimmed.split(['-', '+']).next().unwrap_or(trimmed);
    let mut parts = core.split('.');
    let major = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let patch = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (major, minor, patch)
}

pub fn is_version_newer(candidate: &str, current: &str) -> bool {
    parse_semver(candidate) > parse_semver(current)
}

fn pick_platform_asset(assets: &[Value]) -> Option<(String, String)> {
    let mut fallback: Option<(String, String)> = None;
    for a in assets {
        let name = a["name"].as_str().unwrap_or("");
        let url = a["browser_download_url"].as_str().unwrap_or("");
        if name.is_empty() || url.is_empty() {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".sha256")
            || lower.ends_with(".sig")
            || lower.ends_with(".txt")
            || lower.ends_with(".json")
            || lower.ends_with(".deb")
            || lower.ends_with(".rpm")
            || lower.ends_with(".appimage")
            || lower.contains("setup")
            || lower.contains("installer")
        {
            continue;
        }

        #[cfg(target_os = "linux")]
        {
            if lower.contains("linux") && lower.ends_with(".gz") {
                return Some((name.to_string(), url.to_string()));
            }
            if lower.contains("linux")
                || lower == "xetun"
                || lower == "xetun.gz"
                || lower == "xetun-x86_64"
            {
                fallback = Some((name.to_string(), url.to_string()));
            } else if !lower.ends_with(".exe") && fallback.is_none() {
                fallback = Some((name.to_string(), url.to_string()));
            }
        }

        #[cfg(target_os = "windows")]
        {
            if lower.ends_with(".exe.gz") {
                return Some((name.to_string(), url.to_string()));
            }
            if lower.ends_with(".exe") && fallback.is_none() {
                fallback = Some((name.to_string(), url.to_string()));
            }
        }
    }
    fallback
}

async fn github_get_with_fallback(
    url: &str,
    local_proxy_port: Option<u16>,
    timeout_secs: u64,
) -> Result<reqwest::Response, String> {
    if let Some(pport) = local_proxy_port {
        if let Ok(px) = reqwest::Proxy::all(format!("http://127.0.0.1:{pport}")) {
            if let Ok(client) = reqwest::Client::builder()
                .proxy(px)
                .user_agent(format!("Xetun/{APP_VERSION}"))
                .timeout(Duration::from_secs(timeout_secs))
                .build()
            {
                if let Ok(resp) = client.get(url).send().await {
                    return Ok(resp);
                }
            }
        }
    }

    let direct_client = reqwest::Client::builder()
        .no_proxy()
        .user_agent(format!("Xetun/{APP_VERSION}"))
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    direct_client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("Failed reaching GitHub Releases: {e}"))
}

pub async fn check_github_update(local_proxy_port: Option<u16>) -> Result<UpdateCheckInfo, String> {
    let api_url = format!("https://api.github.com/repos/{GITHUB_REPO}/releases/latest");
    let resp = github_get_with_fallback(&api_url, local_proxy_port, 12).await?;

    if resp.status().as_u16() == 404 {
        return Ok(UpdateCheckInfo {
            ok: true,
            current_version: APP_VERSION.to_string(),
            latest_version: None,
            update_available: false,
            release_url: format!("https://github.com/{GITHUB_REPO}/releases"),
            release_notes: String::new(),
            asset_name: None,
            asset_url: None,
            message: format!(
                "No releases published on GitHub yet (currently running v{APP_VERSION})."
            ),
        });
    }

    if !resp.status().is_success() {
        return Err(format!("GitHub API returned HTTP {}", resp.status()));
    }

    let val: Value = resp
        .json()
        .await
        .map_err(|e| format!("Invalid GitHub release JSON: {e}"))?;

    let tag = val["tag_name"].as_str().unwrap_or("").trim().to_string();
    let html_url = val["html_url"]
        .as_str()
        .unwrap_or(&format!("https://github.com/{GITHUB_REPO}/releases"))
        .to_string();
    let notes = val["body"].as_str().unwrap_or("").to_string();
    let assets = val["assets"].as_array().cloned().unwrap_or_default();
    let picked = pick_platform_asset(&assets);

    let newer = !tag.is_empty() && is_version_newer(&tag, APP_VERSION);
    let clean_tag = tag.trim_start_matches('v').trim_start_matches('V').to_string();

    let message = if newer {
        if picked.is_some() {
            format!("New version v{clean_tag} is available!")
        } else {
            format!("New version v{clean_tag} found on GitHub (no prebuilt binary attached yet).")
        }
    } else {
        format!("You are on the latest version (v{APP_VERSION}).")
    };

    Ok(UpdateCheckInfo {
        ok: true,
        current_version: APP_VERSION.to_string(),
        latest_version: if clean_tag.is_empty() {
            None
        } else {
            Some(clean_tag)
        },
        update_available: newer,
        release_url: html_url,
        release_notes: notes,
        asset_name: picked.as_ref().map(|(n, _)| n.clone()),
        asset_url: picked.map(|(_, u)| u),
        message,
    })
}

/// Stream-download the latest GitHub Release asset with live progress callbacks,
/// verify its binary header, and stage it to disk WITHOUT closing the running app yet.
pub async fn download_and_stage_update<F>(
    local_proxy_port: Option<u16>,
    mut on_progress: F,
) -> Result<StagedUpdate, String>
where
    F: FnMut(u64, Option<u64>, u8, &str, &str),
{
    let info = check_github_update(local_proxy_port).await?;
    if !info.update_available {
        return Err(format!("Already up to date (v{}).", info.current_version));
    }

    let Some(asset_url) = info.asset_url else {
        return Err(format!(
            "Release v{} has no binary asset attached. Open {} to view.",
            info.latest_version.unwrap_or_default(),
            info.release_url
        ));
    };
    let asset_name = info.asset_name.unwrap_or_default();
    let target_ver = info.latest_version.unwrap_or_else(|| "latest".to_string());

    on_progress(0, None, 0, &target_ver, "downloading");

    let mut resp = github_get_with_fallback(&asset_url, local_proxy_port, 180).await?;
    if !resp.status().is_success() {
        return Err(format!("Asset download failed: HTTP {}", resp.status()));
    }

    let total_bytes = resp.content_length();
    let mut raw_bytes: Vec<u8> = Vec::with_capacity(total_bytes.unwrap_or(4_000_000) as usize);
    let mut downloaded: u64 = 0;
    let mut last_emit = std::time::Instant::now();

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Failed reading update stream: {e}"))?
    {
        raw_bytes.extend_from_slice(&chunk);
        downloaded = raw_bytes.len() as u64;
        if last_emit.elapsed() >= Duration::from_millis(120) {
            let pct = total_bytes
                .filter(|&t| t > 0)
                .map(|t| ((downloaded.saturating_mul(100)) / t).min(99) as u8)
                .unwrap_or(50);
            on_progress(downloaded, total_bytes, pct, &target_ver, "downloading");
            last_emit = std::time::Instant::now();
        }
    }

    on_progress(downloaded, total_bytes.or(Some(downloaded)), 99, &target_ver, "verifying");

    let bin_bytes: Vec<u8> = if asset_name.to_ascii_lowercase().ends_with(".gz") {
        let mut dec = GzDecoder::new(&raw_bytes[..]);
        let mut out = Vec::new();
        dec.read_to_end(&mut out)
            .map_err(|e| format!("Failed decompressing .gz asset: {e}"))?;
        out
    } else {
        raw_bytes
    };

    if bin_bytes.len() < 512_000 {
        return Err("Downloaded asset is unexpectedly small; aborting update for safety.".into());
    }

    #[cfg(target_os = "linux")]
    if !bin_bytes.starts_with(b"\x7fELF") {
        return Err("Downloaded asset is not a valid Linux ELF binary.".into());
    }

    #[cfg(target_os = "windows")]
    if !bin_bytes.starts_with(b"MZ") {
        return Err("Downloaded asset is not a valid Windows executable.".into());
    }

    let cur_exe = std::env::current_exe()
        .and_then(|p| fs::canonicalize(&p).or(Ok(p)))
        .map_err(|e| format!("Cannot resolve current executable path: {e}"))?;

    let (staged_path, target_path): (PathBuf, PathBuf) = {
        let parent = cur_exe
            .parent()
            .ok_or_else(|| "Invalid executable parent directory".to_string())?;
        let candidate_staged = parent.join(".xetun.update.staged");
        if fs::write(&candidate_staged, &bin_bytes).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&candidate_staged, fs::Permissions::from_mode(0o755));
            }
            (candidate_staged, cur_exe.clone())
        } else {
            let local_bin = if cfg!(windows) {
                dirs::data_local_dir()
                    .or_else(dirs::home_dir)
                    .unwrap_or_else(std::env::temp_dir)
                    .join("Xetun")
            } else {
                dirs::home_dir()
                    .unwrap_or_else(std::env::temp_dir)
                    .join(".local")
                    .join("bin")
            };
            fs::create_dir_all(&local_bin)
                .map_err(|e| format!("Cannot write to executable dir or local user dir: {e}"))?;
            let bin_name = if cfg!(windows) { "xetun.exe" } else { "xetun" };
            let dest = local_bin.join(bin_name);
            let staged = local_bin.join(".xetun.update.staged");
            fs::write(&staged, &bin_bytes)
                .map_err(|e| format!("Failed staging updated binary: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&staged, fs::Permissions::from_mode(0o755));
            }
            (staged, dest)
        }
    };

    on_progress(downloaded, total_bytes.or(Some(downloaded)), 100, &target_ver, "ready");

    Ok(StagedUpdate {
        version: target_ver,
        staged_path,
        target_path,
    })
}

/// Atomically replace the executable using a previously verified `StagedUpdate`.
pub fn apply_staged_update(staged: &StagedUpdate) -> Result<UpdateInstallResult, String> {
    if !staged.staged_path.exists() {
        return Err("Staged update file is no longer available. Please download again.".into());
    }
    #[cfg(windows)]
    {
        let old_bak = staged.target_path.with_extension("old.exe");
        let _ = fs::remove_file(&old_bak);
        let _ = fs::rename(&staged.target_path, &old_bak);
    }
    fs::rename(&staged.staged_path, &staged.target_path)
        .map_err(|e| format!("Failed replacing executable: {e}"))?;

    Ok(UpdateInstallResult {
        ok: true,
        installed_version: staged.version.clone(),
        binary_path: staged.target_path.to_string_lossy().to_string(),
        restart_scheduled: true,
        message: format!("Updated to v{}! Restarting Xetun...", staged.version),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_works_accurately() {
        assert!(is_version_newer("v2.2.0", "2.1.0"));
        assert!(is_version_newer("2.1.1", "v2.1.0"));
        assert!(!is_version_newer("v2.1.0", "2.1.0"));
        assert!(!is_version_newer("v1.9.9", "2.1.0"));
    }
}
