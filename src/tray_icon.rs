use ksni::{menu::*, Icon, Tray, TrayService};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

use crate::config::{
    OperatingMode, XetunConfig, ACTIVE_INNER_COLOR, AUTO_SWITCH_COLOR, DIRECT_INNER_COLOR,
    DIRECT_OUTER_COLOR, ERROR_INNER_COLOR, LOAD_BALANCE_COLOR, LOAD_BALANCE_TARGET,
};
use crate::ring_log::LiveTrafficTelemetry;

#[derive(Debug, Clone)]
pub enum TrayAction {
    SetModeDirect,
    SetModeAutoSwitch,
    SetModeFixed(String),
    ToggleLoadBalance(bool),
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
    pub load_balance_enabled: bool,
    pub load_balance_count: usize,
    pub load_balance_strategy: String,
    pub enabled_rules_count: usize,
    pub dedicated_ports_count: usize,
    pub mixed_port: u16,
    pub telemetry: LiveTrafficTelemetry,
    pub outer_color: String,
    pub inner_color: String,
    pub last_error: Option<String>,
    pub proxies: Vec<(String, String, String, Option<u64>)>, // (id, name, protocol, ping)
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

        let lb_active = cfg.has_active_load_balance();

        let (outer_color, inner_color, active_proxy_name, active_proxy_proto, active_ping_ms) =
            match cfg.mode {
                OperatingMode::Direct => (
                    DIRECT_OUTER_COLOR.to_string(),
                    DIRECT_INNER_COLOR.to_string(),
                    "Direct".to_string(),
                    String::new(),
                    None,
                ),
                OperatingMode::AutoSwitch => (
                    AUTO_SWITCH_COLOR.to_string(),
                    if last_error.is_some() {
                        ERROR_INNER_COLOR.to_string()
                    } else {
                        ACTIVE_INNER_COLOR.to_string()
                    },
                    "Auto-Switch".to_string(),
                    String::new(),
                    None,
                ),
                OperatingMode::Fixed => {
                    if lb_active && cfg.active_proxy_id == LOAD_BALANCE_TARGET {
                        let best_ping = cfg
                            .load_balance_ids
                            .iter()
                            .filter_map(|id| latencies.get(id).copied())
                            .min();
                        (
                            LOAD_BALANCE_COLOR.to_string(),
                            if last_error.is_some() {
                                ERROR_INNER_COLOR.to_string()
                            } else {
                                ACTIVE_INNER_COLOR.to_string()
                            },
                            format!("⚡ Load Balance ({})", cfg.load_balance_ids.len()),
                            "LB Pool".to_string(),
                            best_ping,
                        )
                    } else if let Some(p) = active_proxy {
                        (
                            p.color.clone(),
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
                            DIRECT_OUTER_COLOR.to_string(),
                            ERROR_INNER_COLOR.to_string(),
                            "No Proxy".to_string(),
                            String::new(),
                            None,
                        )
                    }
                }
            };

        let proxies = cfg
            .profiles
            .iter()
            .map(|p| {
                (
                    p.id.clone(),
                    p.name.clone(),
                    p.protocol.label().to_string(),
                    latencies.get(&p.id).copied(),
                )
            })
            .collect();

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
            load_balance_enabled: lb_active,
            load_balance_count: cfg.load_balance_ids.len(),
            load_balance_strategy: cfg.load_balance_strategy.clone(),
            enabled_rules_count,
            dedicated_ports_count,
            mixed_port: cfg.mixed_port,
            telemetry,
            outer_color,
            inner_color,
            last_error,
            proxies,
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

pub fn render_dual_color_icon(outer_hex: &str, inner_hex: &str) -> Icon {
    let size = 64i32;
    let mut data = vec![0u8; (size * size * 4) as usize];
    let (or, og, ob) = parse_hex_rgb(outer_hex);
    let (ir, ig, ib) = parse_hex_rgb(inner_hex);

    let center = (size as f32 - 1.0) / 2.0;
    let radius = size as f32 / 2.0;

    for y in 0..size {
        for x in 0..size {
            let dx = (x as f32 - center) / radius;
            let dy = (y as f32 - center) / radius;
            let dist = (dx * dx + dy * dy).sqrt();

            let (a, r, g, b) = if dist > 0.94 {
                (0, 0, 0, 0)
            } else if dist > 0.88 {
                let alpha = ((0.94 - dist) / 0.06 * 255.0).clamp(0.0, 255.0) as u8;
                (alpha, or, og, ob)
            } else if dist >= 0.56 {
                (255, or, og, ob)
            } else if dist > 0.50 {
                (255, 11, 11, 15)
            } else if dist > 0.37 {
                (255, 16, 16, 22)
            } else if dist > 0.32 {
                let t = ((0.37 - dist) / 0.05).clamp(0.0, 1.0);
                let mr = (16.0 + (ir as f32 - 16.0) * t) as u8;
                let mg = (16.0 + (ig as f32 - 16.0) * t) as u8;
                let mb = (22.0 + (ib as f32 - 22.0) * t) as u8;
                (255, mr, mg, mb)
            } else {
                (255, ir, ig, ib)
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
        vec![render_dual_color_icon(&snap.outer_color, &snap.inner_color)]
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
                let lb_info = if snap.load_balance_enabled {
                    format!(" · LB: ON ({} nodes)", snap.load_balance_count)
                } else {
                    String::new()
                };
                lines.push(format!(
                    "Rules: {} active{lb_info}",
                    snap.enabled_rules_count
                ));
            }
            OperatingMode::Fixed => {
                let ping_str = snap
                    .active_ping_ms
                    .map(|ms| format!(" · {ms} ms"))
                    .unwrap_or_default();
                let strat_str = if snap.active_proxy_id == LOAD_BALANCE_TARGET {
                    format!(" ({})", snap.load_balance_strategy.replace('_', "-"))
                } else if !snap.active_proxy_proto.is_empty() {
                    format!(" ({})", snap.active_proxy_proto)
                } else {
                    String::new()
                };
                lines.push(format!(
                    "Node: {}{strat_str}{ping_str}",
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

        let status_label = match snap.mode {
            OperatingMode::Direct => "Status: Direct (Off)".to_string(),
            OperatingMode::AutoSwitch => {
                if snap.auto_switch_tun {
                    format!("Status: Auto-Switch (TUN · {} rules)", snap.enabled_rules_count)
                } else {
                    format!("Status: Auto-Switch (SysProxy · {} rules)", snap.enabled_rules_count)
                }
            }
            OperatingMode::Fixed => format!("Status: Tunnel → {}", snap.active_proxy_name),
        };

        items.push(
            StandardItem {
                label: status_label,
                enabled: false,
                ..Default::default()
            }
            .into(),
        );

        if snap.mode != OperatingMode::Direct || snap.dedicated_ports_count > 0 {
            items.push(
                StandardItem {
                    label: format!(
                        "↓ {}/s  ↑ {}/s  ({} conns)",
                        format_bytes(snap.telemetry.down_bytes_per_sec),
                        format_bytes(snap.telemetry.up_bytes_per_sec),
                        snap.telemetry.active_connections
                    ),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        }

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

        items.push(
            CheckmarkItem {
                label: "Direct (No Proxy)".to_string(),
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
                label: "Auto-Switch (Rules)".to_string(),
                checked: snap.mode == OperatingMode::AutoSwitch,
                activate: Box::new(|this: &mut Self| {
                    let _ = this.tx.send(TrayAction::SetModeAutoSwitch);
                }),
                ..Default::default()
            }
            .into(),
        );

        if snap.load_balance_count > 0 {
            let lb_on = snap.load_balance_enabled;
            items.push(
                CheckmarkItem {
                    label: format!(
                        "Enable Load Balance ({} selected)",
                        snap.load_balance_count
                    ),
                    checked: lb_on,
                    activate: Box::new(move |this: &mut Self| {
                        let _ = this.tx.send(TrayAction::ToggleLoadBalance(!lb_on));
                    }),
                    ..Default::default()
                }
                .into(),
            );

            if snap.load_balance_enabled {
                items.push(
                    CheckmarkItem {
                        label: format!(
                            "⚡ Tunnel: Load Balance Pool ({})",
                            snap.load_balance_count
                        ),
                        checked: snap.mode == OperatingMode::Fixed
                            && snap.active_proxy_id == LOAD_BALANCE_TARGET,
                        activate: Box::new(|this: &mut Self| {
                            let _ = this
                                .tx
                                .send(TrayAction::SetModeFixed(LOAD_BALANCE_TARGET.to_string()));
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }
        }

        if !snap.proxies.is_empty() {
            items.push(MenuItem::Separator);
            for (pid, pname, proto, ping_opt) in snap.proxies {
                let checked = snap.mode == OperatingMode::Fixed && snap.active_proxy_id == pid;
                let id_clone = pid.clone();
                let ping_tag = ping_opt
                    .map(|ms| format!(" ({ms}ms)"))
                    .unwrap_or_default();
                items.push(
                    CheckmarkItem {
                        label: format!("Tunnel: [{proto}] {pname}{ping_tag}"),
                        checked,
                        activate: Box::new(move |this: &mut Self| {
                            let _ = this.tx.send(TrayAction::SetModeFixed(id_clone.clone()));
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }
        }

        items.push(MenuItem::Separator);

        items.push(
            StandardItem {
                label: "Open Xetun Dashboard".to_string(),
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

pub struct TrayController {
    snapshot: Arc<Mutex<TraySnapshot>>,
    handle: ksni::Handle<XetunTray>,
}

impl TrayController {
    pub fn spawn(
        initial: TraySnapshot,
        tx: mpsc::UnboundedSender<TrayAction>,
    ) -> Result<Self, String> {
        let snapshot = Arc::new(Mutex::new(initial));
        let tray = XetunTray {
            snapshot: Arc::clone(&snapshot),
            tx,
        };
        let service = TrayService::new(tray);
        let handle = service.handle();
        service.spawn();
        Ok(Self { snapshot, handle })
    }

    pub fn update(&self, next: TraySnapshot) {
        {
            let mut guard = self.snapshot.lock().unwrap();
            *guard = next;
        }
        self.handle.update(|_| {});
    }
}
