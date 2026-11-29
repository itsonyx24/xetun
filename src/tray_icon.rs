use ksni::{menu::*, Icon, Tray, TrayService};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

use crate::config::{
    ACTIVE_INNER_COLOR, AUTO_SWITCH_COLOR, DIRECT_INNER_COLOR, DIRECT_OUTER_COLOR,
    ERROR_INNER_COLOR, OperatingMode, XetunConfig,
};

#[derive(Debug, Clone)]
pub enum TrayAction {
    SetModeDirect,
    SetModeAutoSwitch,
    SetModeFixed(String),
    OpenUi,
    Quit,
}

#[derive(Debug, Clone)]
pub struct TraySnapshot {
    pub mode: OperatingMode,
    pub auto_switch_tun: bool,
    pub active_proxy_id: String,
    pub active_proxy_name: String,
    pub outer_color: String,
    pub inner_color: String,
    pub last_error: Option<String>,
    pub proxies: Vec<(String, String, String)>, // (id, name, protocol)
}

impl TraySnapshot {
    pub fn from_config(cfg: &XetunConfig, last_error: Option<String>) -> Self {
        let active_proxy = cfg
            .profiles
            .iter()
            .find(|p| p.id == cfg.active_proxy_id);

        let (outer_color, inner_color, active_proxy_name) = match cfg.mode {
            OperatingMode::Direct => (
                DIRECT_OUTER_COLOR.to_string(),
                DIRECT_INNER_COLOR.to_string(),
                "Direct".to_string(),
            ),
            OperatingMode::AutoSwitch => (
                AUTO_SWITCH_COLOR.to_string(),
                if last_error.is_some() {
                    ERROR_INNER_COLOR.to_string()
                } else {
                    ACTIVE_INNER_COLOR.to_string()
                },
                "Auto-Switch".to_string(),
            ),
            OperatingMode::Fixed => {
                if let Some(p) = active_proxy {
                    (
                        p.color.clone(),
                        if last_error.is_some() {
                            ERROR_INNER_COLOR.to_string()
                        } else {
                            ACTIVE_INNER_COLOR.to_string()
                        },
                        p.name.clone(),
                    )
                } else {
                    (
                        DIRECT_OUTER_COLOR.to_string(),
                        ERROR_INNER_COLOR.to_string(),
                        "No Proxy".to_string(),
                    )
                }
            }
        };

        let proxies = cfg
            .profiles
            .iter()
            .map(|p| (p.id.clone(), p.name.clone(), format!("{:?}", p.protocol).to_uppercase()))
            .collect();

        Self {
            mode: cfg.mode.clone(),
            auto_switch_tun: cfg.auto_switch_tun,
            active_proxy_id: cfg.active_proxy_id.clone(),
            active_proxy_name,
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

/// Render a crisp 64x64 dual-color ARGB32 icon for KDE StatusNotifierItem:
/// - Outer Ring: Proxy's unique color (or fixed Crimson for Auto-Switch, Dark Gray for Direct)
/// - Inner Core: Bright Emerald when Active, Muted Gray when Direct, Amber on Error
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
                // Smooth anti-aliased edge of outer ring
                let alpha = ((0.94 - dist) / 0.06 * 255.0).clamp(0.0, 255.0) as u8;
                (alpha, or, og, ob)
            } else if dist >= 0.56 {
                // Outer Ring (mode / unique proxy color)
                (255, or, og, ob)
            } else if dist > 0.50 {
                // Dark carbon separator ring
                (255, 11, 11, 15)
            } else if dist > 0.37 {
                // Dark carbon inner well
                (255, 16, 16, 22)
            } else if dist > 0.32 {
                let t = ((0.37 - dist) / 0.05).clamp(0.0, 1.0);
                let mr = (16.0 + (ir as f32 - 16.0) * t) as u8;
                let mg = (16.0 + (ig as f32 - 16.0) * t) as u8;
                let mb = (22.0 + (ib as f32 - 22.0) * t) as u8;
                (255, mr, mg, mb)
            } else {
                // Inner Core (Direct vs Active vs Error)
                (255, ir, ig, ib)
            };

            let idx = ((y * size + x) * 4) as usize;
            // ksni expects ARGB32 big-endian bytes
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
        let desc = match snap.mode {
            OperatingMode::Direct => "Mode: Direct (Off)".to_string(),
            OperatingMode::AutoSwitch => {
                if snap.auto_switch_tun {
                    "Mode: Auto-Switch (TUN - All Apps)".to_string()
                } else {
                    "Mode: Auto-Switch (System Proxy)".to_string()
                }
            }
            OperatingMode::Fixed => format!("Mode: Tunnel → {}", snap.active_proxy_name),
        };
        let full = if let Some(err) = &snap.last_error {
            format!("{desc}\nError: {err}")
        } else {
            desc
        };
        ksni::ToolTip {
            title: "Xetun Proxy Router".to_string(),
            description: full,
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
                    "Status: Auto-Switch (TUN)".to_string()
                } else {
                    "Status: Auto-Switch (System Proxy)".to_string()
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

        if !snap.proxies.is_empty() {
            items.push(MenuItem::Separator);
            for (pid, pname, proto) in snap.proxies {
                let checked = snap.mode == OperatingMode::Fixed && snap.active_proxy_id == pid;
                let id_clone = pid.clone();
                items.push(
                    CheckmarkItem {
                        label: format!("Tunnel: [{proto}] {pname}"),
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
                label: "Open Xetun Settings".to_string(),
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
