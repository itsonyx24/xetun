#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod config;
mod desktop_shortcut;
mod geo_rules;
mod load_balancer;
mod ring_log;
mod server;
mod singbox;
mod sysproxy;
mod tray_icon;
mod updater;
mod uri_parser;
mod webview_ui;
mod whitedns;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, Mutex, RwLock};

use config::{
    cleanup_legacy_visible_runtime_files, daemon_info_path, daemon_lock_path, load_config,
    normalize_config, save_config, try_acquire_instance_lock, ui_lock_path, OperatingMode,
};
use ring_log::{spawn_clash_collector, LiveTrafficTelemetry, RingLogStore};
use server::{build_router, ensure_tun_authorized, refresh_subscription_by_id, AppState};
use singbox::{allocate_clash_api_port, ensure_singbox_binary, SingBoxProcess};
use sysproxy::apply_system_proxy;
use tray_icon::{TrayAction, TrayController, TraySnapshot};
use whitedns::ensure_masterdns_binary;

#[derive(Debug, Serialize, Deserialize)]
struct DaemonInfo {
    pid: u32,
    port: u16,
    token: String,
}

fn read_daemon_info() -> Option<DaemonInfo> {
    let raw = fs::read_to_string(daemon_info_path()).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Ask an already-running single-instance daemon to open or focus its UI window.
fn notify_existing_daemon_show_ui(info: &DaemonInfo) {
    let addr = SocketAddr::from(([127, 0, 0, 1], info.port));
    if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(800)) {
        let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));
        let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
        let req = format!(
            "POST /api/ui/show HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUser-Agent: {}\r\nX-Xetun-Token: {}\r\nContent-Length: 2\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{{}}",
            info.port,
            webview_ui::XETUN_WEBVIEW_UA,
            info.token
        );
        let _ = stream.write_all(req.as_bytes());
        let mut buf = [0u8; 256];
        let _ = stream.read(&mut buf);
    }
}

/// Strictly ensures at most ONE native UI window exists:
/// if the UI window lock (`xetun-ui.lock`) is already held, raises that window instead of spawning a second one.
pub fn open_or_focus_ui_process(
    port: u16,
    token: &str,
    ui_pid_slot: &Arc<Mutex<Option<u32>>>,
) {
    // Probe whether `xetun-ui.lock` is currently held by an open `--ui` window:
    match try_acquire_instance_lock(&ui_lock_path()) {
        None => {
            // UI window is already open — raise/focus it and NEVER spawn a duplicate!
            webview_ui::focus_existing_xetun_window();
            return;
        }
        Some(probe_lock) => {
            // Release immediately so the newly spawned `--ui` process can acquire it.
            drop(probe_lock);
        }
    }

    let mut guard = ui_pid_slot.blocking_lock();
    if let Some(existing_pid) = *guard {
        #[cfg(unix)]
        if std::path::Path::new(&format!("/proc/{existing_pid}")).exists() {
            webview_ui::focus_existing_xetun_window();
            return;
        }
        #[cfg(not(unix))]
        let _ = existing_pid;
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Ok(mut child) = Command::new(exe)
            .args(["--ui", &port.to_string(), token])
            .spawn()
        {
            *guard = Some(child.id());
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.get(1).map(|s| s.as_str()) == Some("--write-icon") {
        if let Some(out_path) = args.get(2) {
            if let Err(e) = desktop_shortcut::write_icon_file(std::path::Path::new(out_path)) {
                eprintln!("Xetun icon export error: {e}");
                std::process::exit(1);
            }
            return;
        }
    }

    if args.get(1).map(|s| s.as_str()) == Some("--ui") {
        let port: u16 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(17895);
        let token = args.get(3).map(|s| s.as_str()).unwrap_or("");
        if let Err(e) = webview_ui::run_webview_window(port, token) {
            eprintln!("Xetun UI error: {e}");
            std::process::exit(1);
        }
        return;
    }

    let start_minimized = args.iter().any(|a| a == "--minimized" || a == "--background");
    let elevated_relaunch = args.iter().any(|a| a == "--elevated-relaunch");

    // Kernel-enforced single-instance daemon lock (`flock` on Unix, exclusive share_mode on Windows).
    // If relaunching elevated via UAC, wait briefly for the previous non-admin instance to exit.
    let mut daemon_lock_opt = try_acquire_instance_lock(&daemon_lock_path());
    if daemon_lock_opt.is_none() && elevated_relaunch {
        for _ in 0..35 {
            std::thread::sleep(Duration::from_millis(150));
            daemon_lock_opt = try_acquire_instance_lock(&daemon_lock_path());
            if daemon_lock_opt.is_some() {
                break;
            }
        }
    }
    let Some(_daemon_lock) = daemon_lock_opt else {
        if !start_minimized {
            if let Some(existing) = read_daemon_info() {
                notify_existing_daemon_show_ui(&existing);
            } else {
                webview_ui::focus_existing_xetun_window();
            }
        }
        return;
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed creating Tokio runtime");

    rt.block_on(async move {
        cleanup_legacy_visible_runtime_files();
        desktop_shortcut::ensure_app_icon_assets();
        let _ = ensure_singbox_binary();
        let _ = ensure_masterdns_binary();
        let mut cfg = load_config();
        // On non-admin Windows startup, avoid throwing an immediate core TUN error banner:
        // gracefully fall back to ProxyOnly / System Proxy until user clicks Tunnel -> Restart as Admin.
        #[cfg(target_os = "windows")]
        if !server::check_tun_capability() {
            if cfg.mode == OperatingMode::Fixed {
                cfg.mode = OperatingMode::ProxyOnly;
            } else if cfg.mode == OperatingMode::AutoSwitch && cfg.auto_switch_tun {
                cfg.auto_switch_tun = false;
            }
        }
        if let Ok(port) = allocate_clash_api_port(&cfg, Some(cfg.clash_api_port), &[]) {
            cfg.clash_api_port = port;
        }
        let _ = save_config(&cfg);
        let token = uuid::Uuid::new_v4().to_string();
        let clash_port = Arc::new(RwLock::new(None));
        let logs = Arc::new(RingLogStore::new());
        let latencies = Arc::new(RwLock::new(HashMap::new()));
        let (state_tx, _) = broadcast::channel(512);
        let (tray_tx, mut tray_rx) = mpsc::unbounded_channel::<TrayAction>();

        spawn_clash_collector(Arc::clone(&logs), Arc::clone(&clash_port));

        // Bind strictly to an ephemeral random loopback port (no public/fixed Web UI port!)
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("Failed binding private local IPC server");
        let bound_port = listener.local_addr().unwrap().port();

        let initial_snap =
            TraySnapshot::from_runtime(&cfg, None, LiveTrafficTelemetry::default(), &HashMap::new());
        let tray_ctrl = TrayController::spawn(initial_snap, tray_tx).ok();

        let state = AppState {
            token: token.clone(),
            web_port: bound_port,
            config: Arc::new(RwLock::new(cfg)),
            singbox: Arc::new(Mutex::new(
                SingBoxProcess::new(Some(state_tx.clone())).with_activity_store(Arc::clone(&logs)),
            )),
            clash_port,
            logs,
            latencies,
            tray: Arc::new(Mutex::new(tray_ctrl)),
            state_tx,
            ui_pid: Arc::new(Mutex::new(None)),
            staged_update: Arc::new(Mutex::new(None)),
        };

        if let Some(parent) = daemon_info_path().parent() {
            let _ = fs::create_dir_all(parent);
        }
        let info = DaemonInfo {
            pid: std::process::id(),
            port: bound_port,
            token: token.clone(),
        };
        let _ = fs::write(
            daemon_info_path(),
            serde_json::to_string(&info).unwrap_or_default(),
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(daemon_info_path(), fs::Permissions::from_mode(0o600));
        }

        let init_res = state.apply_runtime().await;

        let router = build_router(state.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        if init_res.is_err() {
            let boot_state = state.clone();
            tokio::spawn(async move {
                let uses_tun = {
                    let c = boot_state.config.read().await;
                    c.mode == OperatingMode::Fixed
                        || (c.mode == OperatingMode::AutoSwitch && c.auto_switch_tun)
                };
                if uses_tun && ensure_tun_authorized().await.is_ok() {
                    let _ = boot_state.apply_runtime().await;
                }
            });
        }

        // Event-driven live telemetry & active-config ring color updater (resilient to burst lag!)
        let tray_state = state.clone();
        let mut tel_rx = state.logs.telemetry_tx.subscribe();
        tokio::spawn(async move {
            loop {
                match tel_rx.recv().await {
                    Ok(tel) => {
                        tray_state.refresh_tray().await;
                        if tray_state.state_tx.receiver_count() > 0 {
                            let _ = tray_state.state_tx.send(serde_json::json!({
                                "type": "telemetry",
                                "telemetry": tel
                            }));
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        // Never exit on traffic burst lag — grab latest snapshot and keep running!
                        let tel = tray_state.logs.telemetry_snapshot().await;
                        tray_state.refresh_tray().await;
                        if tray_state.state_tx.receiver_count() > 0 {
                            let _ = tray_state.state_tx.send(serde_json::json!({
                                "type": "telemetry",
                                "telemetry": tel
                            }));
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        // Silent background auto-updater for downloaded Bypass Country rule-sets on startup
        let geo_state = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(6)).await;
            let (auto_up, enabled_set, proxy_port) = {
                let cfg = geo_state.config.read().await;
                let sb_running = geo_state.singbox.lock().await.is_running();
                let pp = if sb_running && cfg.mode != OperatingMode::Direct {
                    Some(cfg.mixed_port)
                } else {
                    None
                };
                (
                    cfg.bypass_countries_auto_update,
                    cfg.bypass_countries.clone(),
                    pp,
                )
            };
            if !auto_up {
                return;
            }
            let downloaded = geo_rules::downloaded_country_codes();
            if downloaded.is_empty() {
                return;
            }
            let mut active_changed = false;
            for cc in downloaded {
                if let Ok(changed) = geo_rules::download_country_rules(&cc, proxy_port).await {
                    if changed && enabled_set.iter().any(|e| e.eq_ignore_ascii_case(&cc)) {
                        active_changed = true;
                    }
                }
            }
            if active_changed {
                let _ = geo_state.apply_runtime().await;
            }
        });

        // Background auto-updater for subscriptions (only runs for subscriptions where auto_update_hours > 0)
        let sub_state = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(300)).await;
                let due_ids: Vec<String> = {
                    let now = chrono::Utc::now().timestamp();
                    let cfg = sub_state.config.read().await;
                    cfg.subscriptions
                        .iter()
                        .filter(|s| s.auto_update_hours > 0)
                        .filter(|s| now - s.last_updated >= (s.auto_update_hours as i64) * 3600)
                        .map(|s| s.id.clone())
                        .collect()
                };
                for sid in due_ids {
                    let _ = refresh_subscription_by_id(&sub_state, &sid).await;
                }
            }
        });

        if !start_minimized {
            let ui_pid_slot = Arc::clone(&state.ui_pid);
            let tok = token.clone();
            tokio::task::spawn_blocking(move || {
                open_or_focus_ui_process(bound_port, &tok, &ui_pid_slot);
            });
        }

        #[cfg(unix)]
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("SIGTERM listener");

        #[cfg(unix)]
        let wait_term = async {
            sigterm.recv().await;
        };
        #[cfg(not(unix))]
        let wait_term = std::future::pending::<()>();
        tokio::pin!(wait_term);

        loop {
            tokio::select! {
                Some(action) = tray_rx.recv() => {
                    match action {
                        TrayAction::SetModeDirect => {
                            {
                                let mut c = state.config.write().await;
                                c.mode = OperatingMode::Direct;
                                let _ = save_config(&c);
                            }
                            let _ = state.apply_runtime().await;
                        }
                        TrayAction::SetModeProxyOnly => {
                            {
                                let mut c = state.config.write().await;
                                c.mode = OperatingMode::ProxyOnly;
                                let _ = save_config(&c);
                            }
                            let _ = state.apply_runtime().await;
                        }
                        TrayAction::SetModeAutoSwitch => {
                            let needs_tun = state.config.read().await.auto_switch_tun;
                            if needs_tun && ensure_tun_authorized().await.is_err() {
                                continue;
                            }
                            {
                                let mut c = state.config.write().await;
                                c.mode = OperatingMode::AutoSwitch;
                                let _ = save_config(&c);
                            }
                            let _ = state.apply_runtime().await;
                        }
                        TrayAction::SetModeTunnel => {
                            if ensure_tun_authorized().await.is_err() {
                                continue;
                            }
                            let switched = {
                                let mut c = state.config.write().await;
                                let has_valid_active = c.profiles.iter().any(|p| p.id == c.active_proxy_id)
                                    || c.active_load_balancers().iter().any(|lb| lb.id == c.active_proxy_id);
                                if !has_valid_active {
                                    if let Some(first_lb) = c.active_load_balancers().first() {
                                        c.active_proxy_id = first_lb.id.clone();
                                    } else if let Some(first_p) = c.profiles.first() {
                                        c.active_proxy_id = first_p.id.clone();
                                    }
                                }
                                if c.active_proxy_id.is_empty() {
                                    false
                                } else {
                                    c.mode = OperatingMode::Fixed;
                                    normalize_config(&mut c);
                                    let _ = save_config(&c);
                                    true
                                }
                            };
                            if switched {
                                let _ = state.apply_runtime().await;
                            }
                        }
                        TrayAction::OpenUi => {
                            let ui_pid_slot = Arc::clone(&state.ui_pid);
                            let tok = token.clone();
                            tokio::task::spawn_blocking(move || {
                                open_or_focus_ui_process(bound_port, &tok, &ui_pid_slot);
                            });
                        }
                        TrayAction::Quit => break,
                    }
                }
                _ = tokio::signal::ctrl_c() => break,
                _ = &mut wait_term => break,
            }
        }

        // Full clean shutdown: stop sing-box, clear system proxy, close UI window, clean daemon.json
        {
            let mut sb = state.singbox.lock().await;
            sb.stop();
        }
        if let Some(ui_pid) = *state.ui_pid.lock().await {
            #[cfg(unix)]
            {
                let _ = nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(ui_pid as i32),
                    nix::sys::signal::Signal::SIGTERM,
                );
            }
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                let _ = Command::new("taskkill")
                    .args(["/PID", &ui_pid.to_string(), "/F"])
                    .creation_flags(0x0800_0000)
                    .output();
            }
        }
        apply_system_proxy(false, 10808);
        let _ = fs::remove_file(daemon_info_path());
    });
}
