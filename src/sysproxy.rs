use std::process::Command;

fn has_binary(name: &str) -> bool {
    Command::new("which")
        .arg(name)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Configure or clear KDE Plasma / GNOME desktop system proxy settings.
pub fn apply_system_proxy(enable: bool, port: u16) {
    let host = "127.0.0.1";
    let port_str = port.to_string();

    // KDE Plasma 6 / 5 (`kwriteconfig6` or `kwriteconfig5`)
    for kw in ["kwriteconfig6", "kwriteconfig5"] {
        if has_binary(kw) {
            if enable {
                let proxy_url = format!("http://{host}:{port_str}");
                let socks_url = format!("socks://{host}:{port_str}");
                let _ = Command::new(kw)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "1"])
                    .output();
                let _ = Command::new(kw)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpProxy", &proxy_url])
                    .output();
                let _ = Command::new(kw)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpsProxy", &proxy_url])
                    .output();
                let _ = Command::new(kw)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "socksProxy", &socks_url])
                    .output();
                let _ = Command::new(kw)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "NoProxyFor", "localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"])
                    .output();
            } else {
                let _ = Command::new(kw)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "0"])
                    .output();
            }
            // Notify running KIO / KDE apps of proxy reload
            for qdbus in ["qdbus6", "qdbus", "dbus-send"] {
                if has_binary(qdbus) {
                    if qdbus == "dbus-send" {
                        let _ = Command::new("dbus-send")
                            .args(["--type=signal", "/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:"])
                            .output();
                    } else {
                        let _ = Command::new(qdbus)
                            .args(["org.kde.klauncher5", "/KIO/Scheduler", "reparseSlaveConfiguration", ""])
                            .output();
                    }
                    break;
                }
            }
            break;
        }
    }

    // GNOME fallback (`gsettings`)
    if has_binary("gsettings") {
        if enable {
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", "manual"])
                .output();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "use-same-proxy", "false"])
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
