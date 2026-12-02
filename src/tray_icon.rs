use ksni::{menu::*, Icon, Tray, TrayService};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

use crate::config::{
    OperatingMode, XetunConfig, ACTIVE_INNER_COLOR, AUTO_SWITCH_COLOR, DIRECT_INNER_COLOR,
    DIRECT_OUTER_COLOR, ERROR_INNER_COLOR,
};
use crate::ring_log::LiveTrafficTelemetry;

#[derive(Debug, Clone)]
pub enum TrayAction {
    SetModeDirect,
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
    pub outer_colors: Vec<String>,
    pub inner_color: String,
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
        let active_proxy = cfg
            .profiles
            .iter()
            .find(|p| p.id == cfg.active_proxy_id);

        let active_lbs = cfg.active_load_balancers();
        let active_lb_group = active_lbs
            .iter()
            .copied()
            .find(|lb| lb.id == cfg.active_proxy_id);

        let mut active_flow_names: Vec<String> = Vec::new();

        let (outer_colors, inner_color, active_proxy_name, active_proxy_proto, active_ping_ms) =
            match cfg.mode {
                OperatingMode::Direct => (
                    vec![DIRECT_OUTER_COLOR.to_string()],
                    DIRECT_INNER_COLOR.to_string(),
                    "Direct".to_string(),
                    String::new(),
                    None,
                ),
                OperatingMode::AutoSwitch => {
                    let mut dynamic_colors: Vec<String> = Vec::new();
                    for tag in &telemetry.active_outbounds {
                        if let Some(p) = cfg.profiles.iter().find(|p| &p.id == tag) {
                            if !dynamic_colors.contains(&p.color) {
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
                            if !dynamic_colors.contains(&lb.color) {
                                dynamic_colors.push(lb.color.clone());
                            }
                            let label = format!("⚡ {}", lb.name);
                            if !active_flow_names.contains(&label) {
                                active_flow_names.push(label);
                            }
                        }
                    }

                    let ring_colors = if dynamic_colors.is_empty() {
                        vec![AUTO_SWITCH_COLOR.to_string()]
                    } else {
                        dynamic_colors
                    };

                    (
                        ring_colors,
                        if last_error.is_some() {
                            ERROR_INNER_COLOR.to_string()
                        } else {
                            ACTIVE_INNER_COLOR.to_string()
                        },
                        "Auto-Switch".to_string(),
                        String::new(),
                        None,
                    )
                }
                OperatingMode::Fixed => {
                    if let Some(lb) = active_lb_group {
                        let best_ping = lb
                            .proxy_ids
                            .iter()
                            .filter_map(|id| latencies.get(id).copied())
                            .min();
                        (
                            vec![lb.color.clone()],
                            if last_error.is_some() {
                                ERROR_INNER_COLOR.to_string()
                            } else {
                                ACTIVE_INNER_COLOR.to_string()
                            },
                            format!("⚡ {} ({})", lb.name, lb.proxy_ids.len()),
                            lb.strategy.replace('_', "-"),
                            best_ping,
                        )
                    } else if let Some(p) = active_proxy {
                        (
                            vec![p.color.clone()],
                            if last_error.is_some() {
                                ERROR_INNER_COLOR.to_string()
                            } else {
                                ACTIVE_INNER_COLOR.to_string()
                            },
                            p.name.clone(),
                            p.protocol.label().to_string(),
                            latencies.get(&p.id).copied(),
                        )
                    } else {
                        (
                            vec![DIRECT_OUTER_COLOR.to_string()],
                            ERROR_INNER_COLOR.to_string(),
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
            outer_colors,
            inner_color,
            last_error,
        }
    }
}

fn parse_hex_rgb(hex: &str) -> (u8, u8, u8) {
    let clean = hex.trim().trim_start_matches('#');
    if clean.len() == 6 {
        let r = u8::from_str_radix(&clean[0..2], 16).unwrap_or(220);
        let g = u8::from_str_radix(&clean[2..4], 16).unwrap_or(38);
        let b = u8::from_str_radix(&clean[4..6], 16).unwrap_or(38);
        (r, g, b)
    } else {
        (220, 38, 38)
    }
}

#[inline]
fn sample_outer_ring_rgb(rgb_list: &[(u8, u8, u8)], dx: f32, dy: f32) -> (u8, u8, u8) {
    if rgb_list.len() <= 1 {
        return rgb_list.first().copied().unwrap_or((220, 38, 38));
    }
    let mut angle = dy.atan2(dx) + std::f32::consts::FRAC_PI_2;
    if angle < 0.0 {
        angle += std::f32::consts::TAU;
    }
    let frac = (angle / std::f32::consts::TAU).clamp(0.0, 0.999_999);
    let n = rgb_list.len();
    let scaled = frac * (n as f32);
    let idx = (scaled as usize).min(n - 1);
    let local_t = scaled - (idx as f32);

    // Crisp anti-aliased transition at segment seam
    let blend_zone = (0.025 * n as f32).clamp(0.04, 0.16);
    if local_t < blend_zone {
        let prev = rgb_list[(idx + n - 1) % n];
        let curr = rgb_list[idx];
        let w = (local_t / blend_zone).clamp(0.0, 1.0);
        (
            (prev.0 as f32 + (curr.0 as f32 - prev.0 as f32) * w) as u8,
            (prev.1 as f32 + (curr.1 as f32 - prev.1 as f32) * w) as u8,
            (prev.2 as f32 + (curr.2 as f32 - prev.2 as f32) * w) as u8,
        )
    } else {
        rgb_list[idx]
    }
}

pub fn render_dual_color_icon(outer_colors: &[String], inner_hex: &str) -> Icon {
    let size = 64i32;
    let mut data = vec![0u8; (size * size * 4) as usize];
    let mut rgb_list: Vec<(u8, u8, u8)> = outer_colors.iter().map(|h| parse_hex_rgb(h)).collect();
    if rgb_list.is_empty() {
        rgb_list.push((220, 38, 38));
    }
    let (ir, ig, ib) = parse_hex_rgb(inner_hex);

    let center = (size as f32 - 1.0) / 2.0;
    let radius = size as f32 / 2.0;

    for y in 0..size {
        for x in 0..size {
            let dx = (x as f32 - center) / radius;
            let dy = (y as f32 - center) / radius;
            let dist = (dx * dx + dy * dy).sqrt();

            // Sleek, cohesive concentric badge:
            // - Lush outer status/flow ring: 0.56 .. 0.94
            // - Ultra-thin frosted separator hairline (NO thick black gap!): 0.515 .. 0.56
            // - Large luminous inner core: 0.0 .. 0.515
            let (a, r, g, b) = if dist > 0.95 {
                (0, 0, 0, 0)
            } else if dist > 0.89 {
                let (or, og, ob) = sample_outer_ring_rgb(&rgb_list, dx, dy);
                let alpha = ((0.95 - dist) / 0.06 * 255.0).clamp(0.0, 255.0) as u8;
                (alpha, or, og, ob)
            } else if dist >= 0.56 {
                let (or, og, ob) = sample_outer_ring_rgb(&rgb_list, dx, dy);
                (255, or, og, ob)
            } else if dist >= 0.515 {
                let (or, og, ob) = sample_outer_ring_rgb(&rgb_list, dx, dy);
                // Crisp subtle translucent frosted divider blending outer & inner smoothly
                let mid = 0.5375;
                let edge_w = ((dist - mid).abs() / 0.0225).clamp(0.0, 1.0);
                let (tr, tg, tb) = if dist >= mid {
                    (or, og, ob)
                } else {
                    (ir, ig, ib)
                };
                // Soft silver-slate hairline (not pitch black)
                let (sr, sg, sb) = (210.0f32, 220.0f32, 230.0f32);
                let mix = 0.35 + 0.65 * edge_w;
                (
                    255,
                    (sr * (1.0 - mix) + tr as f32 * mix) as u8,
                    (sg * (1.0 - mix) + tg as f32 * mix) as u8,
                    (sb * (1.0 - mix) + tb as f32 * mix) as u8,
                )
            } else {
                // Subtle top-left specular sheen on inner jewel core
                let spec_dx = dx + 0.16;
                let spec_dy = dy + 0.16;
                let spec = (1.0 - (spec_dx * spec_dx + spec_dy * spec_dy).sqrt() / 0.55)
                    .clamp(0.0, 1.0)
                    * 0.18;
                let cr = (ir as f32 + (255.0 - ir as f32) * spec).clamp(0.0, 255.0) as u8;
                let cg = (ig as f32 + (255.0 - ig as f32) * spec).clamp(0.0, 255.0) as u8;
                let cb = (ib as f32 + (255.0 - ib as f32) * spec).clamp(0.0, 255.0) as u8;
                (255, cr, cg, cb)
            };

            let idx = ((y * size + x) * 4) as usize;
            data[idx] = a;
            data[idx + 1] = r;
            data[idx + 2] = g;
            data[idx + 3] = b;
        }
    }

    Icon {
        width: size,
        height: size,
        data,
    }
}

struct XetunTray {
    snapshot: Arc<Mutex<TraySnapshot>>,
    tx: mpsc::UnboundedSender<TrayAction>,
}

impl Tray for XetunTray {
    fn id(&self) -> String {
        "xetun-proxy".to_string()
    }

    fn title(&self) -> String {
        "Xetun".to_string()
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        let snap = self.snapshot.lock().unwrap();
        vec![render_dual_color_icon(&snap.outer_colors, &snap.inner_color)]
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        let snap = self.snapshot.lock().unwrap();
        let title = match snap.mode {
            OperatingMode::Direct => "Xetun · Direct (Idle)".to_string(),
            OperatingMode::AutoSwitch => {
                if snap.auto_switch_tun {
                    "Xetun · Auto-Switch (TUN)".to_string()
                } else {
                    "Xetun · Auto-Switch (System Proxy)".to_string()
                }
            }
            OperatingMode::Fixed => format!("Xetun · {}", snap.active_proxy_name),
        };

        let mut lines: Vec<String> = Vec::new();

        match snap.mode {
            OperatingMode::Direct => {
                if snap.dedicated_ports_count > 0 {
                    lines.push(format!(
                        "Mode: Direct · {} Dedicated Local Port(s) Active",
                        snap.dedicated_ports_count
                    ));
                } else {
                    lines.push("Mode: Direct (All traffic bypasses Xetun)".to_string());
                }
            }
            OperatingMode::AutoSwitch => {
                let lb_info = if snap.total_lbs_count > 0 {
                    format!(" · {} LB Group(s)", snap.total_lbs_count)
                } else {
                    String::new()
                };
                lines.push(format!(
                    "Rules: {} active{lb_info}",
                    snap.enabled_rules_count
                ));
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
                lines.push(format!(
                    "Node: {}{proto_str}{ping_str}",
                    snap.active_proxy_name
                ));
            }
        }

        if snap.mode != OperatingMode::Direct || snap.dedicated_ports_count > 0 {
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

        ksni::ToolTip {
            title,
            description: lines.join("\n"),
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
            OperatingMode::Direct => "● Status: Direct (Off)".to_string(),
            OperatingMode::AutoSwitch => {
                if snap.auto_switch_tun {
                    format!("● Status: Auto-Switch (TUN · {} rules)", snap.enabled_rules_count)
                } else {
                    format!("● Status: Auto-Switch (Proxy · {} rules)", snap.enabled_rules_count)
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

        // 2. Clean Mode Switcher (No cluttered config list!)
        items.push(
            CheckmarkItem {
                label: "Direct (Off)".to_string(),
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
    outer_colors: Vec<String>,
    inner_color: String,
    mode: OperatingMode,
    active_proxy_id: String,
    last_error: Option<String>,
    menu_sig: (usize, usize),
    last_push: Instant,
    prev_had_speed: bool,
}

pub struct TrayController {
    snapshot: Arc<Mutex<TraySnapshot>>,
    guard: Mutex<DbusPushGuard>,
    handle: ksni::Handle<XetunTray>,
}

impl TrayController {
    pub fn spawn(
        initial: TraySnapshot,
        tx: mpsc::UnboundedSender<TrayAction>,
    ) -> Result<Self, String> {
        let guard = Mutex::new(DbusPushGuard {
            outer_colors: initial.outer_colors.clone(),
            inner_color: initial.inner_color.clone(),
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
            let visual_or_state_changed = g.outer_colors != next.outer_colors
                || g.inner_color != next.inner_color
                || g.mode != next.mode
                || g.active_proxy_id != next.active_proxy_id
                || g.last_error != next.last_error
                || g.menu_sig != menu_sig;

            let has_speed =
                next.telemetry.up_bytes_per_sec > 0 || next.telemetry.down_bytes_per_sec > 0;
            let tooltip_due =
                (has_speed || g.prev_had_speed) && g.last_push.elapsed() >= Duration::from_secs(3);

            if visual_or_state_changed || tooltip_due {
                g.outer_colors = next.outer_colors.clone();
                g.inner_color = next.inner_color.clone();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_single_and_multi_color_segmented_outer_ring() {
        let single = render_dual_color_icon(&["#2563eb".to_string()], "#10b981");
        assert_eq!(single.width, 64);
        assert_eq!(single.height, 64);

        let multi = render_dual_color_icon(
            &[
                "#2563eb".to_string(),
                "#ea580c".to_string(),
                "#059669".to_string(),
            ],
            "#10b981",
        );
        assert_eq!(multi.data.len(), 64 * 64 * 4);
        // Right-side outer ring pixel (x=56, y=32 -> angle ~90deg -> segment 0 = #2563eb -> r=37, g=99, b=235)
        let idx_right = ((32 * 64 + 56) * 4) as usize;
        assert_eq!(multi.data[idx_right], 255);
        assert_eq!(multi.data[idx_right + 1], 37);
        assert_eq!(multi.data[idx_right + 3], 235);

        // Left-side outer ring pixel (x=8, y=32 -> angle ~270deg -> segment 2 = #059669 -> r=5, g=150, b=105)
        let idx_left = ((32 * 64 + 8) * 4) as usize;
        assert_eq!(multi.data[idx_left], 255);
        assert_eq!(multi.data[idx_left + 1], 5);
        assert_eq!(multi.data[idx_left + 2], 150);
    }
}
