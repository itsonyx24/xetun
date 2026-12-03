#[cfg(target_os = "linux")]
use ksni::{menu::*, Icon, Tray, TrayService};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

use crate::config::{
    OperatingMode, XetunConfig, CUBE_GREEN_LEFT, CUBE_GREEN_RIGHT, CUBE_GREY_LEFT,
    CUBE_GREY_RIGHT, CUBE_RED_LEFT, CUBE_RED_RIGHT,
};
use crate::ring_log::LiveTrafficTelemetry;

#[derive(Debug, Clone)]
pub enum TrayAction {
    SetModeDirect,
    SetModeProxyOnly,
    SetModeAutoSwitch,
    SetModeTunnel,
    OpenUi,
    Quit,
}

#[derive(Debug, Clone)]
pub struct TraySnapshot {
    pub mode: OperatingMode,
    pub auto_switch_tun: bool,
    pub active_proxy_id: String,
    pub active_proxy_name: String,
    pub active_proxy_proto: String,
    pub active_ping_ms: Option<u64>,
    pub active_flow_names: Vec<String>,
    pub enabled_rules_count: usize,
    pub dedicated_ports_count: usize,
    pub total_configs_count: usize,
    pub total_lbs_count: usize,
    pub tunnel_target_label: String,
    pub can_enable_tunnel: bool,
    pub mixed_port: u16,
    pub telemetry: LiveTrafficTelemetry,
    pub left_color: String,
    pub right_colors: Vec<String>,
    pub last_error: Option<String>,
}

fn format_bytes(b: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut val = b as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{b} B")
    } else if val >= 10.0 {
        format!("{val:.1} {}", UNITS[idx])
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

impl TraySnapshot {
    pub fn from_runtime(
        cfg: &XetunConfig,
        last_error: Option<String>,
        telemetry: LiveTrafficTelemetry,
        latencies: &HashMap<String, u64>,
    ) -> Self {
        let active_proxy = cfg.profiles.iter().find(|p| p.id == cfg.active_proxy_id);

        let active_lbs = cfg.active_load_balancers();
        let active_lb_group = active_lbs
            .iter()
            .copied()
            .find(|lb| lb.id == cfg.active_proxy_id);

        let mut active_flow_names: Vec<String> = Vec::new();

        let (left_color, right_colors, active_proxy_name, active_proxy_proto, active_ping_ms) =
            match cfg.mode {
                // Completely OFF -> Full Grey Split-Cube
                OperatingMode::Direct => (
                    CUBE_GREY_LEFT.to_string(),
                    vec![CUBE_GREY_RIGHT.to_string()],
                    "Off".to_string(),
                    String::new(),
                    None,
                ),
                // Proxy Ports Only (Mixed + Dedicated Local Ports) -> Full Green Split-Cube
                OperatingMode::ProxyOnly => {
                    let target_name = if let Some(lb) = active_lb_group {
                        format!("⚡ {}", lb.name)
                    } else if let Some(p) = active_proxy {
                        p.name.clone()
                    } else {
                        "Ports Active".to_string()
                    };
                    (
                        CUBE_GREEN_LEFT.to_string(),
                        vec![CUBE_GREEN_RIGHT.to_string()],
                        target_name,
                        "Proxy Ports".to_string(),
                        None,
                    )
                }
                // Auto-Switch -> Left Fixed by TUN state (Deep Red if TUN ON, Deep Green if TUN OFF);
                // Right Dynamic from actively used proxy color(s) (or Standby Grey if idle).
                OperatingMode::AutoSwitch => {
                    let mut dynamic_colors: Vec<String> = Vec::new();
                    for tag in &telemetry.active_outbounds {
                        if let Some(p) = cfg.profiles.iter().find(|p| &p.id == tag) {
                            if dynamic_colors.len() < 5
                                && !dynamic_colors
                                    .iter()
                                    .any(|c| c.eq_ignore_ascii_case(&p.color))
                            {
                                dynamic_colors.push(p.color.clone());
                            }
                            if !active_flow_names.contains(&p.name) {
                                active_flow_names.push(p.name.clone());
                            }
                        } else if let Some(lb) = cfg
                            .load_balancers
                            .iter()
                            .find(|lb| &lb.id == tag || format!("{}-urltest", lb.id) == *tag)
                        {
                            if dynamic_colors.len() < 5
                                && !dynamic_colors
                                    .iter()
                                    .any(|c| c.eq_ignore_ascii_case(&lb.color))
                            {
                                dynamic_colors.push(lb.color.clone());
                            }
                            let label = format!("⚡ {}", lb.name);
                            if !active_flow_names.contains(&label) {
                                active_flow_names.push(label);
                            }
                        }
                    }

                    let left = if cfg.auto_switch_tun {
                        CUBE_RED_LEFT.to_string()
                    } else {
                        CUBE_GREEN_LEFT.to_string()
                    };

                    let right = if dynamic_colors.is_empty() {
                        vec![CUBE_GREY_RIGHT.to_string()]
                    } else {
                        dynamic_colors
                    };

                    (left, right, "Auto-Switch".to_string(), String::new(), None)
                }
                // Full System Tunnel (TUN) -> Full Red Split-Cube
                OperatingMode::Fixed => {
                    if let Some(lb) = active_lb_group {
                        let best_ping = lb
                            .proxy_ids
                            .iter()
                            .filter_map(|id| latencies.get(id).copied())
                            .min();
                        (
                            CUBE_RED_LEFT.to_string(),
                            vec![CUBE_RED_RIGHT.to_string()],
                            format!("⚡ {} ({})", lb.name, lb.proxy_ids.len()),
                            lb.strategy.replace('_', "-"),
                            best_ping,
                        )
                    } else if let Some(p) = active_proxy {
                        (
                            CUBE_RED_LEFT.to_string(),
                            vec![CUBE_RED_RIGHT.to_string()],
                            p.name.clone(),
                            p.protocol.label().to_string(),
                            latencies.get(&p.id).copied(),
                        )
                    } else {
                        (
                            CUBE_RED_LEFT.to_string(),
                            vec![CUBE_RED_RIGHT.to_string()],
                            "No Proxy".to_string(),
                            String::new(),
                            None,
                        )
                    }
                }
            };

        let tunnel_target_label = if let Some(lb) = active_lb_group {
            format!("⚡ {}", lb.name)
        } else if let Some(p) = active_proxy {
            p.name.clone()
        } else if let Some(first_lb) = active_lbs.first() {
            format!("⚡ {}", first_lb.name)
        } else if let Some(first_p) = cfg.profiles.first() {
            first_p.name.clone()
        } else {
            "No Config".to_string()
        };
        let can_enable_tunnel = !active_lbs.is_empty() || !cfg.profiles.is_empty();

        let enabled_rules_count = cfg.rules.iter().filter(|r| r.enabled).count();
        let dedicated_ports_count = cfg
            .profiles
            .iter()
            .filter(|p| p.local_port_enabled && p.local_port.is_some())
            .count()
            + cfg
                .load_balancers
                .iter()
                .filter(|lb| lb.local_port_enabled && lb.local_port.is_some())
                .count();

        Self {
            mode: cfg.mode.clone(),
            auto_switch_tun: cfg.auto_switch_tun,
            active_proxy_id: cfg.active_proxy_id.clone(),
            active_proxy_name,
            active_proxy_proto,
            active_ping_ms,
            active_flow_names,
            enabled_rules_count,
            dedicated_ports_count,
            total_configs_count: cfg.profiles.len(),
            total_lbs_count: active_lbs.len(),
            tunnel_target_label,
            can_enable_tunnel,
            mixed_port: cfg.mixed_port,
            telemetry,
            left_color,
            right_colors,
            last_error,
        }
    }
}

fn parse_hex_rgb(hex: &str) -> (f32, f32, f32) {
    let clean = hex.trim().trim_start_matches('#');
    if clean.len() == 6 {
        let r = u8::from_str_radix(&clean[0..2], 16).unwrap_or(140) as f32;
        let g = u8::from_str_radix(&clean[2..4], 16).unwrap_or(148) as f32;
        let b = u8::from_str_radix(&clean[4..6], 16).unwrap_or(158) as f32;
        (r, g, b)
    } else {
        (140.0, 148.0, 158.0)
    }
}

/// Exact SDF for a pointy-top regular hexagon with apothem `r_apothem`.
#[inline]
fn sd_pointy_hex(px: f32, py: f32, r_apothem: f32) -> f32 {
    // Swap (x, y) to rotate IQ's flat-top hexagon SDF into a pointy-top isometric cube silhouette.
    let mut qx = py.abs();
    let mut qy = px.abs();
    let kx = -0.866_025_4f32;
    let ky = 0.5f32;
    let kz = 0.577_350_27f32;
    let dot = (kx * qx + ky * qy).min(0.0);
    qx -= 2.0 * dot * kx;
    qy -= 2.0 * dot * ky;
    let edge = kz * r_apothem;
    let dx = qx - qx.clamp(-edge, edge);
    let dy = qy - r_apothem;
    dx.hypot(dy) * dy.signum()
}

#[inline]
fn shade_rgb(base: (f32, f32, f32), mult: f32, lift: f32) -> (f32, f32, f32) {
    let r = (base.0 * mult + (255.0 - base.0) * lift).clamp(0.0, 255.0);
    let g = (base.1 * mult + (255.0 - base.1) * lift).clamp(0.0, 255.0);
    let b = (base.2 * mult + (255.0 - base.2) * lift).clamp(0.0, 255.0);
    (r, g, b)
}

#[inline]
fn sample_right_half_rgb(rgb_list: &[(f32, f32, f32)], ny: f32) -> (f32, f32, f32) {
    if rgb_list.len() <= 1 {
        return rgb_list.first().copied().unwrap_or((142.0, 149.0, 158.0));
    }
    let frac = ((ny + 0.88) / 1.76).clamp(0.0, 0.999_999);
    let n = rgb_list.len();
    let scaled = frac * (n as f32);
    let idx = (scaled as usize).min(n - 1);
    let local_t = scaled - (idx as f32);
    if idx > 0 && local_t < 0.08 {
        let prev = rgb_list[idx - 1];
        let curr = rgb_list[idx];
        let w = (local_t / 0.08).clamp(0.0, 1.0);
        (
            prev.0 + (curr.0 - prev.0) * w,
            prev.1 + (curr.1 - prev.1) * w,
            prev.2 + (curr.2 - prev.2) * w,
        )
    } else {
        rgb_list[idx]
    }
}

/// Renders the iconic 3D Isometric Split-Cube hexagon (64x64 ARGB, 2x2 supersampled anti-aliasing).
/// - Left Half (`x <= -gap`): fixed mode shade (Grey / Deep Green / Deep Red) with 3D top-left & front-left facets.
/// - Right Half (`x >= +gap`): single or multi-color active proxy shade with 3D top-right & front-right facets.
pub fn render_split_cube_argb_sized(
    size: i32,
    left_hex: &str,
    right_colors: &[String],
) -> (i32, i32, Vec<u8>) {
    let mut data = vec![0u8; (size * size * 4) as usize];
    let left_rgb = parse_hex_rgb(left_hex);
    let mut right_rgbs: Vec<(f32, f32, f32)> =
        right_colors.iter().map(|h| parse_hex_rgb(h)).collect();
    if right_rgbs.is_empty() {
        right_rgbs.push(parse_hex_rgb(CUBE_GREY_RIGHT));
    }

    let center = (size as f32 - 1.0) / 2.0;
    let inv_rad = 1.0 / (size as f32 / 2.0);
    let gap_half = 0.075f32;
    let hex_inner_r = 0.72f32;
    let corner_r = 0.095f32;
    let aa_px = 0.032f32;
    let offsets = [-0.25f32, 0.25f32];

    for y in 0..size {
        for x in 0..size {
            let mut acc_a = 0.0f32;
            let mut acc_r = 0.0f32;
            let mut acc_g = 0.0f32;
            let mut acc_b = 0.0f32;

            for &oy in &offsets {
                for &ox in &offsets {
                    let nx = ((x as f32 + ox) - center) * inv_rad;
                    let ny = ((y as f32 + oy) - center) * inv_rad;

                    let d_hex = sd_pointy_hex(nx, ny, hex_inner_r) - corner_r;
                    let d_gap = gap_half - nx.abs(); // negative outside the center vertical gap
                    let d = d_hex.max(d_gap);

                    let cov = ((aa_px - d) / (2.0 * aa_px)).clamp(0.0, 1.0);
                    if cov > 0.0 {
                        let (sr, sg, sb) = if nx < 0.0 {
                            // Left Half 3D facets: top-left roof vs front-left wall
                            let is_top_left = ny < 0.577_350_27 * nx;
                            if is_top_left {
                                let grad = ((0.9 - ny.abs()) * 0.14).clamp(0.0, 0.14);
                                shade_rgb(left_rgb, 1.08, grad * 0.65)
                            } else {
                                let depth = ((ny + 0.45) / 1.35).clamp(0.0, 1.0);
                                shade_rgb(left_rgb, 0.90 - depth * 0.20, 0.0)
                            }
                        } else {
                            // Right Half 3D facets: bright top-right roof vs vibrant front-right wall
                            let base_r = sample_right_half_rgb(&right_rgbs, ny);
                            let is_top_right = ny < -0.577_350_27 * nx;
                            if is_top_right {
                                let grad = ((0.85 - ny.abs()) * 0.15).clamp(0.0, 0.15);
                                shade_rgb(base_r, 1.05, 0.14 + grad * 0.5)
                            } else {
                                let depth = ((ny + 0.45) / 1.35).clamp(0.0, 1.0);
                                shade_rgb(base_r, 1.00 - depth * 0.14, 0.0)
                            }
                        };

                        acc_a += cov;
                        acc_r += sr * cov;
                        acc_g += sg * cov;
                        acc_b += sb * cov;
                    }
                }
            }

            let idx = ((y * size + x) * 4) as usize;
            if acc_a > 0.001 {
                let alpha = ((acc_a / 4.0) * 255.0).clamp(0.0, 255.0) as u8;
                data[idx] = alpha;
                data[idx + 1] = (acc_r / acc_a).clamp(0.0, 255.0) as u8;
                data[idx + 2] = (acc_g / acc_a).clamp(0.0, 255.0) as u8;
                data[idx + 3] = (acc_b / acc_a).clamp(0.0, 255.0) as u8;
            }
        }
    }

    (size, size, data)
}

pub fn render_split_cube_argb(left_hex: &str, right_colors: &[String]) -> (i32, i32, Vec<u8>) {
    render_split_cube_argb_sized(64, left_hex, right_colors)
}

pub fn render_split_cube_rgba_sized(
    size: u32,
    left_hex: &str,
    right_colors: &[String],
) -> (u32, u32, Vec<u8>) {
    let (w, h, argb) = render_split_cube_argb_sized(size as i32, left_hex, right_colors);
    let mut rgba = vec![0u8; argb.len()];
    for (i, px) in argb.chunks_exact(4).enumerate() {
        let base = i * 4;
        rgba[base] = px[1];
        rgba[base + 1] = px[2];
        rgba[base + 2] = px[3];
        rgba[base + 3] = px[0];
    }
    (w as u32, h as u32, rgba)
}

/// Renders the 3D Isometric Split-Cube hexagon as RGBA (used for Window Icons and Windows Tray Icon).
#[allow(dead_code)]
pub fn render_split_cube_rgba(left_hex: &str, right_colors: &[String]) -> (u32, u32, Vec<u8>) {
    render_split_cube_rgba_sized(64, left_hex, right_colors)
}

#[cfg(target_os = "linux")]
pub fn render_split_cube_icon(left_hex: &str, right_colors: &[String]) -> Icon {
    let (width, height, data) = render_split_cube_argb(left_hex, right_colors);
    Icon {
        width,
        height,
        data,
    }
}

fn build_tooltip_parts(snap: &TraySnapshot) -> (String, String) {
    let title = match snap.mode {
        OperatingMode::Direct => "Xetun · Off".to_string(),
        OperatingMode::ProxyOnly => "Xetun · Proxy Ports".to_string(),
        OperatingMode::AutoSwitch => {
            if snap.auto_switch_tun {
                "Xetun · Auto-Switch (TUN)".to_string()
            } else {
                "Xetun · Auto-Switch (Proxy)".to_string()
            }
        }
        OperatingMode::Fixed => format!("Xetun · Tunnel ({})", snap.active_proxy_name),
    };

    let mut lines: Vec<String> = Vec::new();

    match snap.mode {
        OperatingMode::Direct => {
            lines.push("Status: Completely Off".to_string());
        }
        OperatingMode::ProxyOnly => {
            lines.push(format!(
                "Mixed: 127.0.0.1:{} · Dedicated Ports: {}",
                snap.mixed_port, snap.dedicated_ports_count
            ));
            lines.push(format!("Mixed Target: {}", snap.active_proxy_name));
        }
        OperatingMode::AutoSwitch => {
            let lb_info = if snap.total_lbs_count > 0 {
                format!(" · {} LB Group(s)", snap.total_lbs_count)
            } else {
                String::new()
            };
            lines.push(format!("Rules: {} active{lb_info}", snap.enabled_rules_count));
            if !snap.active_flow_names.is_empty() {
                lines.push(format!("Live Flow: {}", snap.active_flow_names.join(" + ")));
            }
        }
        OperatingMode::Fixed => {
            let ping_str = snap
                .active_ping_ms
                .map(|ms| format!(" · {ms} ms"))
                .unwrap_or_default();
            let proto_str = if !snap.active_proxy_proto.is_empty() {
                format!(" ({})", snap.active_proxy_proto)
            } else {
                String::new()
            };
            lines.push(format!("Node: {}{proto_str}{ping_str}", snap.active_proxy_name));
        }
    }

    if snap.mode != OperatingMode::Direct {
        lines.push(format!(
            "Speed: ↓ {}/s  ·  ↑ {}/s",
            format_bytes(snap.telemetry.down_bytes_per_sec),
            format_bytes(snap.telemetry.up_bytes_per_sec)
        ));
        lines.push(format!(
            "Session: ↓ {}  ·  ↑ {}",
            format_bytes(snap.telemetry.total_download),
            format_bytes(snap.telemetry.total_upload)
        ));
        lines.push(format!(
            "Active: {} conns  ·  Mixed 127.0.0.1:{}",
            snap.telemetry.active_connections, snap.mixed_port
        ));
    }

    if let Some(err) = &snap.last_error {
        lines.push(format!("⚠ {err}"));
    }

    (title, lines.join("\n"))
}

#[cfg(target_os = "linux")]
struct XetunTray {
    snapshot: Arc<Mutex<TraySnapshot>>,
    tx: mpsc::UnboundedSender<TrayAction>,
}

#[cfg(target_os = "linux")]
impl Tray for XetunTray {
    fn id(&self) -> String {
        "xetun-proxy".to_string()
    }

    fn title(&self) -> String {
        "Xetun".to_string()
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        let snap = self.snapshot.lock().unwrap();
        vec![render_split_cube_icon(&snap.left_color, &snap.right_colors)]
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        let snap = self.snapshot.lock().unwrap();
        let (title, description) = build_tooltip_parts(&snap);
        ksni::ToolTip {
            title,
            description,
            icon_name: String::new(),
            icon_pixmap: Vec::new(),
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.tx.send(TrayAction::OpenUi);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let snap = self.snapshot.lock().unwrap().clone();
        let mut items: Vec<MenuItem<Self>> = Vec::new();

        // 1. Clean Summary Report (Read-Only)
        let status_label = match snap.mode {
            OperatingMode::Direct => "● Status: Off".to_string(),
            OperatingMode::ProxyOnly => format!(
                "● Status: Proxy Ports (127.0.0.1:{})",
                snap.mixed_port
            ),
            OperatingMode::AutoSwitch => {
                if snap.auto_switch_tun {
                    format!(
                        "● Status: Auto-Switch (TUN · {} rules)",
                        snap.enabled_rules_count
                    )
                } else {
                    format!(
                        "● Status: Auto-Switch (Proxy · {} rules)",
                        snap.enabled_rules_count
                    )
                }
            }
            OperatingMode::Fixed => format!("● Status: Tunnel → {}", snap.active_proxy_name),
        };

        items.push(
            StandardItem {
                label: status_label,
                enabled: false,
                ..Default::default()
            }
            .into(),
        );

        items.push(
            StandardItem {
                label: format!(
                    "↓ {}/s  ·  ↑ {}/s  ({} active)",
                    format_bytes(snap.telemetry.down_bytes_per_sec),
                    format_bytes(snap.telemetry.up_bytes_per_sec),
                    snap.telemetry.active_connections
                ),
                enabled: false,
                ..Default::default()
            }
            .into(),
        );

        items.push(
            StandardItem {
                label: format!(
                    "Session: ↓ {}  ↑ {}  |  {} configs",
                    format_bytes(snap.telemetry.total_download),
                    format_bytes(snap.telemetry.total_upload),
                    snap.total_configs_count
                ),
                enabled: false,
                ..Default::default()
            }
            .into(),
        );

        if let Some(err) = snap.last_error {
            items.push(
                StandardItem {
                    label: format!("⚠ {err}"),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        }

        items.push(MenuItem::Separator);

        // 2. Clean 4-Mode Switcher (No cluttered config list!)
        items.push(
            CheckmarkItem {
                label: "Off".to_string(),
                checked: snap.mode == OperatingMode::Direct,
                activate: Box::new(|this: &mut Self| {
                    let _ = this.tx.send(TrayAction::SetModeDirect);
                }),
                ..Default::default()
            }
            .into(),
        );

        items.push(
            CheckmarkItem {
                label: "Proxy Ports (Mixed + Dedicated)".to_string(),
                checked: snap.mode == OperatingMode::ProxyOnly,
                activate: Box::new(|this: &mut Self| {
                    let _ = this.tx.send(TrayAction::SetModeProxyOnly);
                }),
                ..Default::default()
            }
            .into(),
        );

        items.push(
            CheckmarkItem {
                label: if snap.auto_switch_tun {
                    "Auto-Switch (TUN)".to_string()
                } else {
                    "Auto-Switch".to_string()
                },
                checked: snap.mode == OperatingMode::AutoSwitch,
                activate: Box::new(|this: &mut Self| {
                    let _ = this.tx.send(TrayAction::SetModeAutoSwitch);
                }),
                ..Default::default()
            }
            .into(),
        );

        items.push(
            CheckmarkItem {
                label: format!("Tunnel ({})", snap.tunnel_target_label),
                checked: snap.mode == OperatingMode::Fixed,
                enabled: snap.can_enable_tunnel,
                activate: Box::new(|this: &mut Self| {
                    let _ = this.tx.send(TrayAction::SetModeTunnel);
                }),
                ..Default::default()
            }
            .into(),
        );

        items.push(MenuItem::Separator);

        // 3. Open App UI & Full Quit
        items.push(
            StandardItem {
                label: "Open Xetun".to_string(),
                activate: Box::new(|this: &mut Self| {
                    let _ = this.tx.send(TrayAction::OpenUi);
                }),
                ..Default::default()
            }
            .into(),
        );

        items.push(
            StandardItem {
                label: "Quit Xetun".to_string(),
                activate: Box::new(|this: &mut Self| {
                    let _ = this.tx.send(TrayAction::Quit);
                }),
                ..Default::default()
            }
            .into(),
        );

        items
    }
}

struct DbusPushGuard {
    left_color: String,
    right_colors: Vec<String>,
    mode: OperatingMode,
    active_proxy_id: String,
    last_error: Option<String>,
    menu_sig: (usize, usize),
    last_push: Instant,
    prev_had_speed: bool,
}

#[cfg(target_os = "linux")]
pub struct TrayController {
    snapshot: Arc<Mutex<TraySnapshot>>,
    guard: Mutex<DbusPushGuard>,
    handle: ksni::Handle<XetunTray>,
}

#[cfg(target_os = "linux")]
impl TrayController {
    pub fn spawn(
        initial: TraySnapshot,
        tx: mpsc::UnboundedSender<TrayAction>,
    ) -> Result<Self, String> {
        let guard = Mutex::new(DbusPushGuard {
            left_color: initial.left_color.clone(),
            right_colors: initial.right_colors.clone(),
            mode: initial.mode.clone(),
            active_proxy_id: initial.active_proxy_id.clone(),
            last_error: initial.last_error.clone(),
            menu_sig: (initial.total_lbs_count, initial.total_configs_count),
            last_push: Instant::now(),
            prev_had_speed: false,
        });
        let snapshot = Arc::new(Mutex::new(initial));
        let tray = XetunTray {
            snapshot: Arc::clone(&snapshot),
            tx,
        };
        let service = TrayService::new(tray);
        let handle = service.handle();
        service.spawn();
        Ok(Self {
            snapshot,
            guard,
            handle,
        })
    }

    pub fn update(&self, next: TraySnapshot) {
        let should_push = {
            let mut g = self.guard.lock().unwrap();
            let menu_sig = (next.total_lbs_count, next.total_configs_count);
            let visual_or_state_changed = g.left_color != next.left_color
                || g.right_colors != next.right_colors
                || g.mode != next.mode
                || g.active_proxy_id != next.active_proxy_id
                || g.last_error != next.last_error
                || g.menu_sig != menu_sig;

            let has_speed =
                next.telemetry.up_bytes_per_sec > 0 || next.telemetry.down_bytes_per_sec > 0;
            let tooltip_due =
                (has_speed || g.prev_had_speed) && g.last_push.elapsed() >= Duration::from_secs(3);

            if visual_or_state_changed || tooltip_due {
                g.left_color = next.left_color.clone();
                g.right_colors = next.right_colors.clone();
                g.mode = next.mode.clone();
                g.active_proxy_id = next.active_proxy_id.clone();
                g.last_error = next.last_error.clone();
                g.menu_sig = menu_sig;
                g.last_push = Instant::now();
                g.prev_had_speed = has_speed;
                true
            } else {
                false
            }
        };

        {
            let mut snap = self.snapshot.lock().unwrap();
            *snap = next;
        }

        if should_push {
            self.handle.update(|_| {});
        }
    }
}

#[cfg(target_os = "windows")]
enum WinTrayEvent {
    Update(TraySnapshot),
    Icon(tray_icon::TrayIconEvent),
    Menu(tray_icon::menu::MenuEvent),
}

#[cfg(target_os = "windows")]
pub struct TrayController {
    guard: Mutex<DbusPushGuard>,
    proxy: tao::event_loop::EventLoopProxy<WinTrayEvent>,
}

#[cfg(target_os = "windows")]
impl TrayController {
    pub fn spawn(
        initial: TraySnapshot,
        tx: mpsc::UnboundedSender<TrayAction>,
    ) -> Result<Self, String> {
        use tao::event::{Event, StartCause};
        use tao::event_loop::{ControlFlow, EventLoopBuilder};
        use tao::platform::windows::EventLoopBuilderExtWindows;
        use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
        use tray_icon::{Icon as WinIcon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

        let guard = Mutex::new(DbusPushGuard {
            left_color: initial.left_color.clone(),
            right_colors: initial.right_colors.clone(),
            mode: initial.mode.clone(),
            active_proxy_id: initial.active_proxy_id.clone(),
            last_error: initial.last_error.clone(),
            menu_sig: (initial.total_lbs_count, initial.total_configs_count),
            last_push: Instant::now(),
            prev_had_speed: false,
        });

        let (proxy_tx, proxy_rx) = std::sync::mpsc::sync_channel(1);

        std::thread::spawn(move || {
            let event_loop = EventLoopBuilder::<WinTrayEvent>::with_user_event()
                .with_any_thread(true)
                .build();
            let proxy = event_loop.create_proxy();

            let icon_proxy = proxy.clone();
            TrayIconEvent::set_event_handler(Some(move |ev| {
                let _ = icon_proxy.send_event(WinTrayEvent::Icon(ev));
            }));
            let menu_proxy = proxy.clone();
            MenuEvent::set_event_handler(Some(move |ev| {
                let _ = menu_proxy.send_event(WinTrayEvent::Menu(ev));
            }));

            let item_status = MenuItem::with_id("status", "Xetun", false, None);
            let item_off = CheckMenuItem::with_id("mode_off", "Off", true, initial.mode == OperatingMode::Direct, None);
            let item_proxy = CheckMenuItem::with_id(
                "mode_proxy",
                format!("Proxy Ports (:{} · {} custom)", initial.mixed_port, initial.dedicated_ports_count),
                true,
                initial.mode == OperatingMode::ProxyOnly,
                None,
            );
            let item_auto = CheckMenuItem::with_id(
                "mode_auto",
                if initial.auto_switch_tun { "Auto-Switch (TUN)" } else { "Auto-Switch" },
                true,
                initial.mode == OperatingMode::AutoSwitch,
                None,
            );
            let item_tunnel = CheckMenuItem::with_id(
                "mode_tunnel",
                format!("Tunnel ({})", initial.tunnel_target_label),
                initial.can_enable_tunnel,
                initial.mode == OperatingMode::Fixed,
                None,
            );
            let item_open = MenuItem::with_id("open_ui", "Open Xetun", true, None);
            let item_quit = MenuItem::with_id("quit", "Quit Xetun", true, None);

            let menu = Menu::new();
            let _ = menu.append(&item_status);
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&item_off);
            let _ = menu.append(&item_proxy);
            let _ = menu.append(&item_auto);
            let _ = menu.append(&item_tunnel);
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&item_open);
            let _ = menu.append(&item_quit);

            let (w, h, rgba) = render_split_cube_rgba(&initial.left_color, &initial.right_colors);
            let init_icon = WinIcon::from_rgba(rgba, w, h).ok();
            let (title, desc) = build_tooltip_parts(&initial);
            let tip = format!("{title}\n{desc}");
            let tip_trunc: String = tip.chars().take(125).collect();
            item_status.set_text(&title);

            let mut tb = TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_tooltip(&tip_trunc)
                .with_menu_on_left_click(false);
            if let Some(ic) = init_icon {
                tb = tb.with_icon(ic);
            }
            let tray_res = tb.build();
            let _ = proxy_tx.send(tray_res.as_ref().map(|_| proxy.clone()).map_err(|e| format!("{e}")));
            let Ok(tray) = tray_res else {
                return;
            };

            event_loop.run(move |event, _, control_flow| {
                *control_flow = ControlFlow::Wait;
                match event {
                    Event::NewEvents(StartCause::Init) => {}
                    Event::UserEvent(WinTrayEvent::Update(snap)) => {
                        let (w, h, rgba) = render_split_cube_rgba(&snap.left_color, &snap.right_colors);
                        if let Ok(ic) = WinIcon::from_rgba(rgba, w, h) {
                            let _ = tray.set_icon(Some(ic));
                        }
                        let (title, desc) = build_tooltip_parts(&snap);
                        let tip = format!("{title}\n{desc}");
                        let tip_trunc: String = tip.chars().take(125).collect();
                        let _ = tray.set_tooltip(Some(tip_trunc));
                        item_status.set_text(&title);
                        item_off.set_checked(snap.mode == OperatingMode::Direct);
                        item_proxy.set_checked(snap.mode == OperatingMode::ProxyOnly);
                        item_proxy.set_text(format!(
                            "Proxy Ports (:{} · {} custom)",
                            snap.mixed_port, snap.dedicated_ports_count
                        ));
                        item_auto.set_checked(snap.mode == OperatingMode::AutoSwitch);
                        item_auto.set_text(if snap.auto_switch_tun {
                            "Auto-Switch (TUN)"
                        } else {
                            "Auto-Switch"
                        });
                        item_tunnel.set_checked(snap.mode == OperatingMode::Fixed);
                        item_tunnel.set_enabled(snap.can_enable_tunnel);
                        item_tunnel.set_text(format!("Tunnel ({})", snap.tunnel_target_label));
                    }
                    Event::UserEvent(WinTrayEvent::Icon(TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    })) => {
                        let _ = tx.send(TrayAction::OpenUi);
                    }
                    Event::UserEvent(WinTrayEvent::Menu(ev)) => match ev.id.0.as_str() {
                        "mode_off" => {
                            let _ = tx.send(TrayAction::SetModeDirect);
                        }
                        "mode_proxy" => {
                            let _ = tx.send(TrayAction::SetModeProxyOnly);
                        }
                        "mode_auto" => {
                            let _ = tx.send(TrayAction::SetModeAutoSwitch);
                        }
                        "mode_tunnel" => {
                            let _ = tx.send(TrayAction::SetModeTunnel);
                        }
                        "open_ui" => {
                            let _ = tx.send(TrayAction::OpenUi);
                        }
                        "quit" => {
                            let _ = tx.send(TrayAction::Quit);
                            *control_flow = ControlFlow::Exit;
                        }
                        _ => {}
                    },
                    _ => {}
                }
            });
        });

        let proxy = proxy_rx
            .recv()
            .map_err(|e| format!("Tray thread failed: {e}"))??;
        Ok(Self { guard, proxy })
    }

    pub fn update(&self, next: TraySnapshot) {
        let should_push = {
            let mut g = self.guard.lock().unwrap();
            let menu_sig = (next.total_lbs_count, next.total_configs_count);
            let visual_or_state_changed = g.left_color != next.left_color
                || g.right_colors != next.right_colors
                || g.mode != next.mode
                || g.active_proxy_id != next.active_proxy_id
                || g.last_error != next.last_error
                || g.menu_sig != menu_sig;
            let has_speed =
                next.telemetry.up_bytes_per_sec > 0 || next.telemetry.down_bytes_per_sec > 0;
            let tooltip_due =
                (has_speed || g.prev_had_speed) && g.last_push.elapsed() >= Duration::from_secs(3);

            if visual_or_state_changed || tooltip_due {
                g.left_color = next.left_color.clone();
                g.right_colors = next.right_colors.clone();
                g.mode = next.mode.clone();
                g.active_proxy_id = next.active_proxy_id.clone();
                g.last_error = next.last_error.clone();
                g.menu_sig = menu_sig;
                g.last_push = Instant::now();
                g.prev_had_speed = has_speed;
                true
            } else {
                false
            }
        };

        if should_push {
            let _ = self.proxy.send_event(WinTrayEvent::Update(next));
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub struct TrayController;

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
impl TrayController {
    pub fn spawn(
        _initial: TraySnapshot,
        _tx: mpsc::UnboundedSender<TrayAction>,
    ) -> Result<Self, String> {
        Ok(Self)
    }
    pub fn update(&self, _next: TraySnapshot) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_split_cube_with_center_gap_and_dynamic_right_colors() {
        let (width, height, data) = render_split_cube_argb(
            CUBE_RED_LEFT,
            &["#2563eb".to_string(), "#0ee868".to_string()],
        );
        assert_eq!(width, 64);
        assert_eq!(height, 64);
        assert_eq!(data.len(), 64 * 64 * 4);

        // Center vertical split gap at x=32, y=32 must be completely transparent
        let idx_gap = ((32 * 64 + 32) * 4) as usize;
        assert_eq!(data[idx_gap], 0);

        // Left half pixel (x=18, y=36) must be opaque reddish (R > B)
        let idx_left = ((36 * 64 + 18) * 4) as usize;
        assert_eq!(data[idx_left], 255);
        assert!(data[idx_left + 1] > data[idx_left + 3]);

        // Upper-right half pixel (x=44, y=22) must be opaque blueish (#2563eb -> B > G)
        let idx_right_top = ((22 * 64 + 44) * 4) as usize;
        assert_eq!(data[idx_right_top], 255);
        assert!(data[idx_right_top + 3] > data[idx_right_top + 1]);

        // Lower-right half pixel (x=44, y=44) must be opaque greenish (#0ee868 -> G > R)
        let idx_right_bot = ((44 * 64 + 44) * 4) as usize;
        assert_eq!(data[idx_right_bot], 255);
        assert!(data[idx_right_bot + 2] > data[idx_right_bot + 1]);
    }
}
