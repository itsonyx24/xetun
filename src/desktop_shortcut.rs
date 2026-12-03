use flate2::write::ZlibEncoder;
use flate2::Compression;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;

use crate::config::{CUBE_GREEN_LEFT, CUBE_GREEN_RIGHT};
use crate::tray_icon::render_split_cube_rgba_sized;

#[cfg(not(target_os = "windows"))]
const XETUN_ICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128">
  <defs>
    <linearGradient id="leftTop" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#10b956"/>
      <stop offset="100%" stop-color="#068a40"/>
    </linearGradient>
    <linearGradient id="leftFront" x1="0%" y1="0%" x2="0%" y2="100%">
      <stop offset="0%" stop-color="#057a37"/>
      <stop offset="100%" stop-color="#035c28"/>
    </linearGradient>
    <linearGradient id="rightTop" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#38ff8c"/>
      <stop offset="100%" stop-color="#0ee868"/>
    </linearGradient>
    <linearGradient id="rightFront" x1="0%" y1="0%" x2="0%" y2="100%">
      <stop offset="0%" stop-color="#0cd45e"/>
      <stop offset="100%" stop-color="#07a448"/>
    </linearGradient>
  </defs>
  <rect x="6" y="6" width="116" height="116" rx="28" fill="#12161b"/>
  <!-- Left Split-Cube Half -->
  <path d="M 60 18 L 22 40 Q 18 42.3 18 47 L 18 47 L 60 66 Z" fill="url(#leftTop)"/>
  <path d="M 18 47 L 60 66 L 60 110 L 22 88 Q 18 85.7 18 81 Z" fill="url(#leftFront)"/>
  <!-- Right Split-Cube Half -->
  <path d="M 68 18 L 106 40 Q 110 42.3 110 47 L 68 66 Z" fill="url(#rightTop)"/>
  <path d="M 110 47 L 110 81 Q 110 85.7 106 88 L 68 110 L 68 66 Z" fill="url(#rightFront)"/>
</svg>
"##;

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn push_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(payload);
    let mut crc_buf = Vec::with_capacity(4 + payload.len());
    crc_buf.extend_from_slice(chunk_type);
    crc_buf.extend_from_slice(payload);
    out.extend_from_slice(&crc32(&crc_buf).to_be_bytes());
}

/// Pure-Rust RGBA -> PNG encoder (zero extra dependencies, uses existing `flate2`).
pub fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let mut png = Vec::with_capacity((width * height * 2) as usize);
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(6); // RGBA
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    push_png_chunk(&mut png, b"IHDR", &ihdr);

    let row_bytes = (width * 4) as usize;
    let mut raw = Vec::with_capacity((row_bytes + 1) * height as usize);
    for y in 0..height as usize {
        raw.push(0); // filter type 0 (None)
        let start = y * row_bytes;
        raw.extend_from_slice(&rgba[start..start + row_bytes]);
    }

    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    let _ = encoder.write_all(&raw);
    let compressed = encoder.finish().unwrap_or_default();
    push_png_chunk(&mut png, b"IDAT", &compressed);
    push_png_chunk(&mut png, b"IEND", &[]);
    png
}

/// Encode a single 256x256 PNG-backed Windows `.ico` file (supported natively by Windows Vista/10/11).
#[allow(dead_code)]
pub fn encode_png_ico(png_256: &[u8]) -> Vec<u8> {
    let mut ico = Vec::with_capacity(22 + png_256.len());
    // ICONDIR header (6 bytes)
    ico.extend_from_slice(&0u16.to_le_bytes()); // reserved
    ico.extend_from_slice(&1u16.to_le_bytes()); // type = 1 (ICO)
    ico.extend_from_slice(&1u16.to_le_bytes()); // count = 1
    // ICONDIRENTRY (16 bytes)
    ico.push(0); // width = 256 (0 means 256)
    ico.push(0); // height = 256
    ico.push(0); // color count
    ico.push(0); // reserved
    ico.extend_from_slice(&1u16.to_le_bytes()); // planes
    ico.extend_from_slice(&32u16.to_le_bytes()); // bpp
    ico.extend_from_slice(&(png_256.len() as u32).to_le_bytes());
    ico.extend_from_slice(&22u32.to_le_bytes()); // offset
    ico.extend_from_slice(png_256);
    ico
}

fn render_xetun_png(size: u32) -> Vec<u8> {
    let (w, h, rgba) = render_split_cube_rgba_sized(
        size,
        CUBE_GREEN_LEFT,
        &[CUBE_GREEN_RIGHT.to_string()],
    );
    encode_rgba_png(w, h, &rgba)
}

/// Export Xetun's 256x256 Split-Cube icon as `.png` or `.ico` (used by CI `.deb` / Windows Installer).
pub fn write_icon_file(path: &std::path::Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("Failed creating icon parent dir: {e}"))?;
        }
    }
    let png = render_xetun_png(256);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "ico" {
        let ico = encode_png_ico(&png);
        fs::write(path, ico).map_err(|e| format!("Failed writing ICO: {e}"))
    } else {
        fs::write(path, png).map_err(|e| format!("Failed writing PNG: {e}"))
    }
}

#[cfg(target_os = "windows")]
pub fn windows_ico_path() -> PathBuf {
    crate::config::runtime_engine_dir().join("xetun.ico")
}

/// Silently ensures Xetun's icon assets (and Linux `.desktop` app-menu registration) exist
/// so the OS taskbar / dock / Wayland compositor ALWAYS renders Xetun's Split-Cube logo,
/// even when launched directly as a portable binary without clicking "Add to Desktop".
pub fn ensure_app_icon_assets() {
    #[cfg(target_os = "windows")]
    {
        if crate::config::ensure_runtime_engine_dir().is_ok() {
            let ico_path = windows_ico_path();
            if !ico_path.is_file() {
                let png = render_xetun_png(256);
                let ico = encode_png_ico(&png);
                let _ = fs::write(&ico_path, ico);
            }
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        let data_dir = dirs::data_dir().unwrap_or_else(|| crate::config::config_dir());
        let hicolor = data_dir.join("icons/hicolor");

        let svg_dir = hicolor.join("scalable/apps");
        if fs::create_dir_all(&svg_dir).is_ok() {
            let svg_path = svg_dir.join("xetun.svg");
            if !svg_path.is_file() {
                let _ = fs::write(&svg_path, XETUN_ICON_SVG);
            }
        }

        let mut primary_png_path = hicolor.join("256x256/apps/xetun.png");
        let mut wrote_any_png = false;
        for sz in [256u32, 128, 64, 48] {
            let dir = hicolor.join(format!("{sz}x{sz}/apps"));
            if fs::create_dir_all(&dir).is_ok() {
                let p = dir.join("xetun.png");
                if !p.is_file() {
                    let png = render_xetun_png(sz);
                    if fs::write(&p, &png).is_ok() {
                        wrote_any_png = true;
                        if sz == 256 {
                            let pix_dir = data_dir.join("pixmaps");
                            if fs::create_dir_all(&pix_dir).is_ok() {
                                let _ = fs::write(pix_dir.join("xetun.png"), &png);
                            }
                        }
                    }
                }
                if sz == 256 {
                    primary_png_path = p;
                }
            }
        }

        if wrote_any_png {
            let _ = Command::new("gtk-update-icon-cache")
                .args(["-f", "-t"])
                .arg(&hicolor)
                .output();
        }

        // Ensure `~/.local/share/applications/xetun.desktop` exists so Wayland/GNOME/KDE/Mint
        // can immediately map `StartupWMClass=xetun` -> Xetun's logo in the taskbar!
        if let Ok(exe) = std::env::current_exe() {
            let apps_dir = data_dir.join("applications");
            let menu_file = apps_dir.join("xetun.desktop");
            if !menu_file.is_file() && fs::create_dir_all(&apps_dir).is_ok() {
                let exe_str = exe.to_string_lossy();
                let icon_ref = if primary_png_path.is_file() {
                    primary_png_path.to_string_lossy().to_string()
                } else {
                    "xetun".to_string()
                };
                let entry = build_linux_desktop_entry(&exe_str, &icon_ref);
                if fs::write(&menu_file, entry).is_ok() {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&menu_file, fs::Permissions::from_mode(0o755));
                    let _ = Command::new("update-desktop-database").arg(&apps_dir).output();
                }
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn build_linux_desktop_entry(exe_str: &str, icon_ref: &str) -> String {
    format!(
        "[Desktop Entry]\n\
         Version=1.0\n\
         Type=Application\n\
         Name=Xetun\n\
         GenericName=Proxy & VPN Router\n\
         Comment=Universal Proxy, Multi-Stream Load Balancer, Auto-Switch & WhiteDNS Router\n\
         Exec=\"{exe_str}\"\n\
         Icon={icon_ref}\n\
         Terminal=false\n\
         Categories=Network;Security;Utility;\n\
         StartupNotify=true\n\
         StartupWMClass=xetun\n"
    )
}

pub fn desktop_shortcut_path() -> Option<PathBuf> {
    let desktop = dirs::desktop_dir().or_else(|| dirs::home_dir().map(|h| h.join("Desktop")))?;
    #[cfg(target_os = "windows")]
    {
        Some(desktop.join("Xetun.lnk"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        Some(desktop.join("Xetun.desktop"))
    }
}

pub fn desktop_shortcut_exists() -> bool {
    desktop_shortcut_path()
        .map(|p| p.exists())
        .unwrap_or(false)
}

pub fn create_desktop_shortcut() -> Result<String, String> {
    ensure_app_icon_assets();

    let exe = std::env::current_exe()
        .map_err(|e| format!("Failed resolving current executable path: {e}"))?;
    let exe_str = exe.to_string_lossy().to_string();

    #[cfg(target_os = "windows")]
    {
        let shortcut_path = desktop_shortcut_path()
            .ok_or_else(|| "Could not locate Windows Desktop directory".to_string())?;
        if let Some(parent) = shortcut_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let ico_path = windows_ico_path();
        let lnk_escaped = shortcut_path.to_string_lossy().replace('\'', "''");
        let exe_escaped = exe_str.replace('\'', "''");
        let ico_escaped = ico_path.to_string_lossy().replace('\'', "''");
        let workdir = exe
            .parent()
            .map(|p| p.to_string_lossy().replace('\'', "''"))
            .unwrap_or_default();

        let ps_script = format!(
            "$ws = New-Object -ComObject WScript.Shell; \
             $s = $ws.CreateShortcut('{lnk_escaped}'); \
             $s.TargetPath = '{exe_escaped}'; \
             $s.WorkingDirectory = '{workdir}'; \
             $s.IconLocation = '{ico_escaped},0'; \
             $s.Description = 'Xetun Proxy, Load Balancer & WhiteDNS Router'; \
             $s.Save(); \
             $sm = Join-Path $env:APPDATA 'Microsoft\\Windows\\Start Menu\\Programs\\Xetun.lnk'; \
             $s2 = $ws.CreateShortcut($sm); \
             $s2.TargetPath = '{exe_escaped}'; \
             $s2.WorkingDirectory = '{workdir}'; \
             $s2.IconLocation = '{ico_escaped},0'; \
             $s2.Description = 'Xetun Proxy, Load Balancer & WhiteDNS Router'; \
             $s2.Save()"
        );

        use std::os::windows::process::CommandExt;
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
            .creation_flags(0x0800_0000)
            .output()
            .map_err(|e| format!("Failed invoking PowerShell to create shortcut: {e}"))?;

        if !out.status.success() {
            return Err(format!(
                "PowerShell shortcut creation failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }

        Ok(shortcut_path.to_string_lossy().to_string())
    }

    #[cfg(not(target_os = "windows"))]
    {
        use std::os::unix::fs::PermissionsExt;

        let data_dir = dirs::data_dir().unwrap_or_else(|| crate::config::config_dir());
        let hicolor = data_dir.join("icons/hicolor");

        let svg_dir = hicolor.join("scalable/apps");
        let _ = fs::create_dir_all(&svg_dir);
        let _ = fs::write(svg_dir.join("xetun.svg"), XETUN_ICON_SVG);

        let mut png_256_path = hicolor.join("256x256/apps/xetun.png");
        for sz in [256u32, 128, 64, 48] {
            let dir = hicolor.join(format!("{sz}x{sz}/apps"));
            if fs::create_dir_all(&dir).is_ok() {
                let p = dir.join("xetun.png");
                let png = render_xetun_png(sz);
                let _ = fs::write(&p, &png);
                if sz == 256 {
                    png_256_path = p;
                    let pix_dir = data_dir.join("pixmaps");
                    if fs::create_dir_all(&pix_dir).is_ok() {
                        let _ = fs::write(pix_dir.join("xetun.png"), &png);
                    }
                }
            }
        }
        let _ = Command::new("gtk-update-icon-cache")
            .args(["-f", "-t"])
            .arg(&hicolor)
            .output();

        // Absolute PNG path guarantees immediate display across GNOME, KDE, Mint/Cinnamon, XFCE
        // without waiting on desktop icon theme cache invalidation.
        let icon_ref = png_256_path.to_string_lossy().to_string();
        let desktop_entry = build_linux_desktop_entry(&exe_str, &icon_ref);

        // 1. Desktop shortcut
        let desktop_file = desktop_shortcut_path()
            .ok_or_else(|| "Could not determine Desktop folder".to_string())?;
        if let Some(parent) = desktop_file.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating Desktop directory: {e}"))?;
        }
        fs::write(&desktop_file, &desktop_entry)
            .map_err(|e| format!("Failed writing Desktop shortcut: {e}"))?;
        let _ = fs::set_permissions(&desktop_file, fs::Permissions::from_mode(0o755));

        // Mark trusted on GNOME/GTK desktops if `gio` is available
        let _ = Command::new("gio")
            .args([
                "set",
                &desktop_file.to_string_lossy(),
                "metadata::trusted",
                "true",
            ])
            .output();

        // 2. Application menu entry (~/.local/share/applications/xetun.desktop)
        let apps_dir = data_dir.join("applications");
        if fs::create_dir_all(&apps_dir).is_ok() {
            let menu_file = apps_dir.join("xetun.desktop");
            let _ = fs::write(&menu_file, &desktop_entry);
            let _ = fs::set_permissions(&menu_file, fs::Permissions::from_mode(0o755));
            let _ = Command::new("update-desktop-database").arg(&apps_dir).output();
        }

        Ok(desktop_file.to_string_lossy().to_string())
    }
}
