mod config;
mod desktop_shortcut;
mod load_balancer;
mod ring_log;
mod server;
mod singbox;
mod sysproxy;
mod tray_icon;
mod uri_parser;
mod webview_ui;
mod whitedns;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::process::Command;
use std::sync::Arc;
use tokio::sync::{broadcast, mpsc, Mutex, RwLock};

use config::{daemon_info_path, load_config, normalize_config, save_config, OperatingMode};
use ring_log::{spawn_clash_collector, LiveTrafficTelemetry, RingLogStore};
use server::{build_router, ensure_tun_authorized, refresh_subscription_by_id, AppState};
use singbox::{ensure_singbox_binary, has_enabled_dedicated_ports, SingBoxProcess};
use sysproxy::apply_system_proxy;
use tray_icon::{TrayAction, TrayController, TraySnapshot};
use whitedns::ensure_masterdns_binary;

#[derive(Debug, Serialize, Deserialize)]
struct DaemonInfo {
    pid: u32,
    port: u16,
    token: String,
}

fn read_running_daemon() -> Option<DaemonInfo> {
    let raw = fs::read_to_string(daemon_info_path()).ok()?;
    let info: DaemonInfo = serde_json::from_str(&raw).ok()?;
    #[cfg(unix)]
    {
        if std::path::Path::new(&format!("/proc/{}", info.pid)).exists() {
            return Some(info);
        }
        None
    }
    #[cfg(not(unix))]
    {
        Some(info)
    }
}

fn spawn_ui_process(port: u16, token: &str, ui_pid_slot: &Arc<Mutex<Option<u32>>>) {
    let mut guard = ui_pid_slot.blocking_lock();
    if let Some(existing_pid) = *guard {
        #[cfg(unix)]
        if std::path::Path::new(&format!("/proc/{existing_pid}")).exists() {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(existing_pid as i32),
                nix::sys::signal::Signal::SIGTERM,
            );
        }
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

    if let Some(existing) = read_running_daemon() {
        if !start_minimized {
            if let Ok(exe) = std::env::current_exe() {
                let _ = Command::new(exe)
                    .args(["--ui", &existing.port.to_string(), &existing.token])
                    .spawn();
            }
        }
        return;
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed creating Tokio runtime");

    rt.block_on(async move {
        let _ = ensure_singbox_binary();
        let _ = ensure_masterdns_binary();
        let cfg = load_config();
        let token = uuid::Uuid::new_v4().to_string();
        let clash_port = Arc::new(RwLock::new(None));
        let logs = Arc::new(RingLogStore::new());
        let latencies = Arc::new(RwLock::new(HashMap::new()));
        let (state_tx, _) = broadcast::channel(256);
        let (tray_tx, mut tray_rx) = mpsc::unbounded_channel::<TrayAction>();

        spawn_clash_collector(Arc::clone(&logs), Arc::clone(&clash_port));

        let initial_snap =
            TraySnapshot::from_runtime(&cfg, None, LiveTrafficTelemetry::default(), &HashMap::new());
        let tray_ctrl = TrayController::spawn(initial_snap, tray_tx).ok();

        let state = AppState {
            token: token.clone(),
            config: Arc::new(RwLock::new(cfg)),
            singbox: Arc::new(Mutex::new(SingBoxProcess::new(Some(state_tx.clone())))),
            clash_port,
            logs,
            latencies,
            tray: Arc::new(Mutex::new(tray_ctrl)),
            state_tx,
            ui_pid: Arc::new(Mutex::new(None)),
        };

        let listener = match tokio::net::TcpListener::bind("127.0.0.1:17895").await {
            Ok(l) => l,
            Err(_) => tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("Failed binding local control server"),
        };
        let bound_port = listener.local_addr().unwrap().port();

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

        let _ = state.apply_runtime().await;

        let router = build_router(state.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        // Background live telemetry updater for System Tray Hover Tooltip & WebSocket speed push
        let tray_state = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                let is_active = {
                    let cfg = tray_state.config.read().await;
                    cfg.mode != OperatingMode::Direct || has_enabled_dedicated_ports(&cfg)
                };
                if is_active {
                    tray_state.refresh_tray().await;
                    let tel = tray_state.logs.telemetry_snapshot().await;
                    let _ = tray_state.state_tx.send(serde_json::json!({
                        "type": "telemetry",
                        "telemetry": tel
                    }));
                }
            }
        });

        // Background auto-updater for subscriptions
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
                spawn_ui_process(bound_port, &tok, &ui_pid_slot);
            });
        }

        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("SIGTERM listener");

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
                        TrayAction::SetModeFixed(pid) => {
                            if ensure_tun_authorized().await.is_err() {
                                continue;
                            }
                            {
                                let mut c = state.config.write().await;
                                c.mode = OperatingMode::Fixed;
                                c.active_proxy_id = pid;
                                normalize_config(&mut c);
                                let _ = save_config(&c);
                            }
                            let _ = state.apply_runtime().await;
                        }
                        TrayAction::ToggleLoadBalance(enable) => {
                            {
                                let mut c = state.config.write().await;
                                c.load_balance_enabled = enable;
                                normalize_config(&mut c);
                                let _ = save_config(&c);
                            }
                            let _ = state.apply_runtime().await;
                        }
                        TrayAction::OpenUi => {
                            let ui_pid_slot = Arc::clone(&state.ui_pid);
                            let tok = token.clone();
                            tokio::task::spawn_blocking(move || {
                                spawn_ui_process(bound_port, &tok, &ui_pid_slot);
                            });
                        }
                        TrayAction::Quit => break,
                    }
                }
                _ = tokio::signal::ctrl_c() => break,
                _ = sigterm.recv() => break,
            }
        }

        {
            let mut sb = state.singbox.lock().await;
            sb.stop();
        }
        apply_system_proxy(false, 10808);
        let _ = fs::remove_file(daemon_info_path());
    });
}
