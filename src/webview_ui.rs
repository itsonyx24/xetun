use std::process::Command;
#[cfg(target_os = "linux")]
use tao::platform::unix::WindowExtUnix;
use tao::{
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoop},
    window::{Icon as WindowIcon, WindowBuilder},
};
#[cfg(target_os = "linux")]
use wry::WebViewBuilderExtUnix;
use wry::WebViewBuilder;

use crate::config::{try_acquire_instance_lock, ui_lock_path, CUBE_GREEN_LEFT, CUBE_GREEN_RIGHT};
use crate::tray_icon::render_split_cube_rgba_sized;

pub const XETUN_WINDOW_TITLE: &str = concat!("Xetun - ", env!("CARGO_PKG_VERSION"));
pub const XETUN_WEBVIEW_UA: &str = "XetunDesktopWebView/2.2";

/// Best-effort raise/focus of an already-open Xetun window on Linux or Windows.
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
            .args(["search", "--name", "Xetun -", "windowactivate"])
            .output();
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "$ws = New-Object -ComObject WScript.Shell; $ws.AppActivate('Xetun') | Out-Null",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
}

/// Launch a single-instance lightweight native WebView window (WebKitGTK on Linux, WebView2 on Windows 10/11).
/// Strictly protected by an OS kernel lock (`xetun-ui.lock`) so duplicate UI windows can NEVER open,
/// and authenticated with our private desktop User-Agent + per-session token so browsers cannot access it.
pub fn run_webview_window(port: u16, token: &str) -> Result<(), String> {
    let Some(ui_lock_file) = try_acquire_instance_lock(&ui_lock_path()) else {
        focus_existing_xetun_window();
        return Ok(());
    };

    // Ensure Wayland/X11 compositors (GNOME, KDE, Mint/Cinnamon, XFCE) always map this window
    // to `xetun.desktop` (`StartupWMClass=xetun`) and show the Split-Cube logo in the taskbar!
    #[cfg(target_os = "linux")]
    {
        extern "C" {
            fn g_set_prgname(prgname: *const std::ffi::c_char);
            fn g_set_application_name(app_name: *const std::ffi::c_char);
            fn gdk_set_program_class(program_class: *const std::ffi::c_char);
        }
        unsafe {
            g_set_prgname(b"xetun\0".as_ptr().cast());
            g_set_application_name(b"Xetun\0".as_ptr().cast());
            gdk_set_program_class(b"xetun\0".as_ptr().cast());
        }
    }

    let event_loop = EventLoop::new();
    let mut builder = WindowBuilder::new()
        .with_title(XETUN_WINDOW_TITLE)
        .with_inner_size(tao::dpi::LogicalSize::new(1120.0, 740.0))
        .with_min_inner_size(tao::dpi::LogicalSize::new(820.0, 560.0));

    let (iw, ih, rgba) =
        render_split_cube_rgba_sized(128, CUBE_GREEN_LEFT, &[CUBE_GREEN_RIGHT.to_string()]);
    if let Ok(win_icon) = WindowIcon::from_rgba(rgba, iw, ih) {
        builder = builder.with_window_icon(Some(win_icon));
    }

    let window = builder
        .build(&event_loop)
        .map_err(|e| format!("Failed creating window: {e}"))?;

    let url = format!("http://127.0.0.1:{port}/?token={token}");

    #[cfg(target_os = "linux")]
    let _webview = {
        let vbox = window
            .default_vbox()
            .ok_or_else(|| "Missing default GTK container on window".to_string())?;
        WebViewBuilder::new()
            .with_user_agent(XETUN_WEBVIEW_UA)
            .with_url(&url)
            .build_gtk(vbox)
            .map_err(|e| format!("Failed building WebView: {e}"))?
    };

    #[cfg(not(target_os = "linux"))]
    let _webview = WebViewBuilder::new()
        .with_user_agent(XETUN_WEBVIEW_UA)
        .with_url(&url)
        .build(&window)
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
