use std::process::Command;
use tao::{
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoop},
    platform::unix::WindowExtUnix,
    window::WindowBuilder,
};
use wry::{WebViewBuilder, WebViewBuilderExtUnix};

use crate::config::{try_acquire_instance_lock, ui_lock_path};

pub const XETUN_WINDOW_TITLE: &str = "Xetun — Proxy & Traffic Router";
pub const XETUN_WEBVIEW_UA: &str = "XetunDesktopWebView/2.1";

/// Best-effort raise/focus of an already-open Xetun window on Linux X11/Wayland/KDE.
pub fn focus_existing_xetun_window() {
    #[cfg(target_os = "linux")]
    {
        if Command::new("wmctrl")
            .args(["-a", XETUN_WINDOW_TITLE])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
        {
            return;
        }
        let _ = Command::new("xdotool")
            .args(["search", "--name", "Xetun — Proxy", "windowactivate"])
            .output();
    }
}

/// Launch a single-instance lightweight native WebKitGTK window pointing to Xetun's private loopback IPC.
/// Strictly protected by an OS kernel `flock` (`xetun-ui.lock`) so duplicate UI windows can NEVER open,
/// and authenticated with our private desktop User-Agent + per-session token so browsers cannot access it.
pub fn run_webview_window(port: u16, token: &str) -> Result<(), String> {
    let Some(ui_lock_file) = try_acquire_instance_lock(&ui_lock_path()) else {
        focus_existing_xetun_window();
        return Ok(());
    };

    let event_loop = EventLoop::new();
    let window = WindowBuilder::new()
        .with_title(XETUN_WINDOW_TITLE)
        .with_inner_size(tao::dpi::LogicalSize::new(1120.0, 740.0))
        .with_min_inner_size(tao::dpi::LogicalSize::new(820.0, 560.0))
        .build(&event_loop)
        .map_err(|e| format!("Failed creating window: {e}"))?;

    let url = format!("http://127.0.0.1:{port}/?token={token}");

    let vbox = window
        .default_vbox()
        .ok_or_else(|| "Missing default GTK container on window".to_string())?;

    let _webview = WebViewBuilder::new()
        .with_user_agent(XETUN_WEBVIEW_UA)
        .with_url(&url)
        .build_gtk(vbox)
        .map_err(|e| format!("Failed building WebView: {e}"))?;

    event_loop.run(move |event, _, control_flow| {
        let _hold_ui_lock = &ui_lock_file;
        *control_flow = ControlFlow::Wait;
        if let Event::WindowEvent {
            event: WindowEvent::CloseRequested,
            ..
        } = event
        {
            *control_flow = ControlFlow::Exit;
        }
    });
}
