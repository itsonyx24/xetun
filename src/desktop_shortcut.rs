use std::fs;
use std::path::PathBuf;
use std::process::Command;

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
        let lnk_escaped = shortcut_path.to_string_lossy().replace('\'', "''");
        let exe_escaped = exe_str.replace('\'', "''");
        let workdir = exe
            .parent()
            .map(|p| p.to_string_lossy().replace('\'', "''"))
            .unwrap_or_default();

        let ps_script = format!(
            "$s = (New-Object -ComObject WScript.Shell).CreateShortcut('{lnk_escaped}'); \
             $s.TargetPath = '{exe_escaped}'; \
             $s.WorkingDirectory = '{workdir}'; \
             $s.Description = 'Xetun Proxy, Load Balancer & WhiteDNS Router'; \
             $s.Save()"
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

        let icon_dir = dirs::data_dir()
            .unwrap_or_else(|| crate::config::config_dir())
            .join("icons/hicolor/scalable/apps");
        let _ = fs::create_dir_all(&icon_dir);
        let icon_path = icon_dir.join("xetun.svg");
        fs::write(&icon_path, XETUN_ICON_SVG)
            .map_err(|e| format!("Failed writing Xetun SVG icon: {e}"))?;

        let desktop_entry = format!(
            "[Desktop Entry]\n\
             Version=1.0\n\
             Type=Application\n\
             Name=Xetun\n\
             GenericName=Proxy & VPN Router\n\
             Comment=Universal Proxy, Multi-Stream Load Balancer, Auto-Switch & WhiteDNS Router\n\
             Exec=\"{exe_str}\"\n\
             Icon={}\n\
             Terminal=false\n\
             Categories=Network;Security;Utility;\n\
             StartupNotify=true\n\
             StartupWMClass=xetun\n",
            icon_path.to_string_lossy()
        );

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
        if let Some(data_dir) = dirs::data_dir() {
            let apps_dir = data_dir.join("applications");
            if fs::create_dir_all(&apps_dir).is_ok() {
                let menu_file = apps_dir.join("xetun.desktop");
                let _ = fs::write(&menu_file, &desktop_entry);
                let _ = fs::set_permissions(&menu_file, fs::Permissions::from_mode(0o755));
                let _ = Command::new("update-desktop-database").arg(&apps_dir).output();
            }
        }

        Ok(desktop_file.to_string_lossy().to_string())
    }
}
