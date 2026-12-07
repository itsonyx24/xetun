use std::process::Command;

#[cfg(target_os = "linux")]
fn has_binary(name: &str) -> bool {
    Command::new("which")
        .arg(name)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Configure or clear OS desktop system proxy settings (Linux KDE/GNOME + Windows 10/11 WinINET).
pub fn apply_system_proxy(enable: bool, port: u16) {
    #[cfg(target_os = "windows")]
    {
        apply_system_proxy_windows(enable, port);
        return;
    }

    #[cfg(target_os = "linux")]
    {
        apply_system_proxy_linux(enable, port);
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (enable, port);
    }
}

#[cfg(target_os = "windows")]
fn apply_system_proxy_windows(enable: bool, port: u16) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    if enable {
        let server = format!("127.0.0.1:{port}");
        let bypass = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";
        let _ = Command::new("reg")
            .args(["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let _ = Command::new("reg")
            .args(["add", key, "/v", "ProxyServer", "/t", "REG_SZ", "/d", &server, "/f"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let _ = Command::new("reg")
            .args(["add", key, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", bypass, "/f"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    } else {
        let _ = Command::new("reg")
            .args(["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }

    // Notify Windows WinINET / browsers (Edge, Chrome, etc.) immediately of proxy change
    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(
            h_internet: *mut std::ffi::c_void,
            dw_option: u32,
            lp_buffer: *mut std::ffi::c_void,
            dw_buffer_length: u32,
        ) -> i32;
    }
    const INTERNET_OPTION_REFRESH: u32 = 37;
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    unsafe {
        let _ = InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null_mut(),
            0,
        );
        let _ = InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null_mut(),
            0,
        );
    }
}

#[cfg(target_os = "linux")]
fn apply_system_proxy_linux(enable: bool, port: u16) {
    let host = "127.0.0.1";
    let port_str = port.to_string();

    // KDE Plasma 6 / 5 (`kwriteconfig6` or `kwriteconfig5`)
    // Note: KDE's native kioslaverc format uses `<scheme>://<host> <port>` (space-separated port),
    // which is parsed by both KIO/Qt apps and Chromium/Electron's KDE proxy resolver.
    for kw in ["kwriteconfig6", "kwriteconfig5"] {
        if has_binary(kw) {
            if enable {
                let proxy_val = format!("http://{host} {port_str}");
                let socks_val = format!("socks://{host} {port_str}");
                let _ = Command::new(kw)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "1"])
                    .output();
                let _ = Command::new(kw)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ReversedException", "false"])
                    .output();
                let _ = Command::new(kw)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpProxy", &proxy_val])
                    .output();
                let _ = Command::new(kw)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpsProxy", &proxy_val])
                    .output();
                let _ = Command::new(kw)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ftpProxy", &proxy_val])
                    .output();
                let _ = Command::new(kw)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "socksProxy", &socks_val])
                    .output();
                let _ = Command::new(kw)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "NoProxyFor", "localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,.local"])
                    .output();
            } else {
                let _ = Command::new(kw)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "0"])
                    .output();
            }
            // Broadcast D-Bus signal so running Plasma 5 & Plasma 6 apps/browsers reload immediately
            if has_binary("dbus-send") {
                let _ = Command::new("dbus-send")
                    .args([
                        "--type=signal",
                        "/KIO/Scheduler",
                        "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                        "string:",
                    ])
                    .output();
            }
            break;
        }
    }

    // GNOME / GTK / GIO (`gsettings` — also read by Firefox & Chromium on many desktops)
    if has_binary("gsettings") {
        if enable {
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", "manual"])
                .output();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "use-same-proxy", "false"])
                .output();
            let _ = Command::new("gsettings")
                .args([
                    "set",
                    "org.gnome.system.proxy",
                    "ignore-hosts",
                    "['localhost', '127.0.0.0/8', '::1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']",
                ])
                .output();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.http", "enabled", "true"])
                .output();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.http", "host", host])
                .output();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.http", "port", &port_str])
                .output();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.https", "host", host])
                .output();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.https", "port", &port_str])
                .output();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.socks", "host", host])
                .output();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.socks", "port", &port_str])
                .output();
        } else {
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.http", "enabled", "false"])
                .output();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", "none"])
                .output();
        }
    }
}
