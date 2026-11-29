use tao::{
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoop},
    platform::unix::WindowExtUnix,
    window::WindowBuilder,
};
use wry::{WebViewBuilder, WebViewBuilderExtUnix};

/// Launch a lightweight native WebKitGTK window pointing to the local Xetun daemon.
/// Uses `default_vbox()` + `build_gtk()` so it works natively on both Wayland and X11.
/// When the user closes this window, this child process exits completely,
/// returning 100% of WebKit RAM to the OS while the daemon + tray stay active.
pub fn run_webview_window(port: u16, token: &str) -> Result<(), String> {
    let event_loop = EventLoop::new();
    let window = WindowBuilder::new()
        .with_title("Xetun — Proxy & Traffic Router")
        .with_inner_size(tao::dpi::LogicalSize::new(1120.0, 740.0))
        .with_min_inner_size(tao::dpi::LogicalSize::new(820.0, 560.0))
        .build(&event_loop)
        .map_err(|e| format!("Failed creating window: {e}"))?;

    let url = format!("http://127.0.0.1:{port}/?token={token}");

    let vbox = window
        .default_vbox()
        .ok_or_else(|| "Missing default GTK container on window".to_string())?;

    let _webview = WebViewBuilder::new()
        .with_url(&url)
        .build_gtk(vbox)
        .map_err(|e| format!("Failed building WebView: {e}"))?;

    event_loop.run(move |event, _, control_flow| {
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
