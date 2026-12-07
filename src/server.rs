use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, Query, State,
    },
    http::{header, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use futures_util::StreamExt;
use rust_embed::RustEmbed;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::process::Command;
use std::sync::Arc;
use tokio::sync::{broadcast, Mutex, RwLock};

use crate::config::{
    daemon_info_path, detect_os_prefers_dark, generate_smart_lb_name, infer_lb_group_id,
    next_available_color_with_lbs, normalize_config, reconcile_subscription_nodes, save_config,
    snapshot_referenced_target_names, validate_dedicated_port, validate_unique_entity_color,
    CustomGroup, CustomTheme, LoadBalanceGroup, OperatingMode, ProxyProfile, RoutingRule,
    Subscription, TestTarget, XetunConfig,
};
use crate::desktop_shortcut::{create_desktop_shortcut, desktop_shortcut_exists};
use crate::ring_log::{discover_linux_apps, RingLogStore};
use crate::singbox::{
    ensure_singbox_binary, generate_singbox_config, singbox_binary_path, SingBoxProcess,
};
use crate::sysproxy::apply_system_proxy;
use crate::tray_icon::{TrayController, TraySnapshot};
use crate::updater::{
    apply_staged_update, check_github_update, download_and_stage_update, StagedUpdate, APP_VERSION,
};
use crate::uri_parser::{
    export_profile_uri, parse_bulk_text_configs, parse_import_json, parse_subscription_body,
    parse_subscription_userinfo,
};
use crate::whitedns::{import_from_whitedns_desktop, whitedns_desktop_state_path};

#[derive(RustEmbed)]
#[folder = "assets/"]
struct Assets;

#[derive(Clone)]
pub struct AppState {
    pub token: String,
    pub web_port: u16,
    pub config: Arc<RwLock<XetunConfig>>,
    pub singbox: Arc<Mutex<SingBoxProcess>>,
    pub clash_port: Arc<RwLock<Option<u16>>>,
    pub logs: Arc<RingLogStore>,
    pub latencies: Arc<RwLock<HashMap<String, u64>>>,
    pub tray: Arc<Mutex<Option<TrayController>>>,
    pub state_tx: broadcast::Sender<Value>,
    pub ui_pid: Arc<Mutex<Option<u32>>>,
    pub staged_update: Arc<Mutex<Option<StagedUpdate>>>,
}

impl AppState {
    pub async fn refresh_tray(&self) {
        let cfg = self.config.read().await.clone();
        // Never block tray updates while sing-box is mid-restart (`apply_config` holds the mutex)
        let last_err = self
            .singbox
            .try_lock()
            .ok()
            .and_then(|sb| sb.last_error.clone());
        let tel = self.logs.telemetry_snapshot().await;
        let lats = self.latencies.read().await.clone();
        if let Some(tray) = self.tray.lock().await.as_ref() {
            tray.update(TraySnapshot::from_runtime(&cfg, last_err, tel, &lats));
        }
    }

    pub async fn apply_runtime(&self) -> Result<(), String> {
        let cfg = self.config.read().await.clone();
        let uses_tun = cfg.mode == OperatingMode::Fixed
            || (cfg.mode == OperatingMode::AutoSwitch && cfg.auto_switch_tun);
        let sb_needed = cfg.mode != OperatingMode::Direct;

        let (apply_res, active_clash_port) = if uses_tun && !check_tun_capability() {
            (
                Err("TUN permission is not authorized yet. Authorize once to use Tunnel / TUN mode."
                    .to_string()),
                None,
            )
        } else {
            let mut sb = self.singbox.lock().await;
            let res = sb.apply_config(&cfg);
            (res, sb.active_clash_port)
        };

        let last_err = match &apply_res {
            Ok(_) => None,
            Err(e) => Some(e.clone()),
        };

        let mut final_cfg = cfg;
        if !sb_needed || apply_res.is_err() {
            *self.clash_port.write().await = None;
            apply_system_proxy(false, final_cfg.mixed_port);
        } else {
            let resolved_clash = active_clash_port.unwrap_or(final_cfg.clash_api_port);
            *self.clash_port.write().await = Some(resolved_clash);
            if resolved_clash != final_cfg.clash_api_port {
                final_cfg.clash_api_port = resolved_clash;
                let mut w = self.config.write().await;
                w.clash_api_port = resolved_clash;
                let _ = save_config(&w);
            }
            if final_cfg.mode == OperatingMode::AutoSwitch && !final_cfg.auto_switch_tun {
                apply_system_proxy(true, final_cfg.mixed_port);
            } else {
                apply_system_proxy(false, final_cfg.mixed_port);
            }
        }

        let tel = self.logs.telemetry_snapshot().await;
        let lats = self.latencies.read().await.clone();
        if let Some(tray) = self.tray.lock().await.as_ref() {
            tray.update(TraySnapshot::from_runtime(
                &final_cfg,
                last_err.clone(),
                tel,
                &lats,
            ));
        }

        let _ = self.state_tx.send(json!({
            "type": "state_changed",
            "config": final_cfg,
            "last_error": last_err
        }));

        apply_res
    }
}

pub async fn ensure_tun_authorized() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        if check_tun_capability() {
            return Ok(());
        }
        return Err(
            "TUN mode on Windows requires Administrator privileges. Right-click Xetun → Run as administrator, or uncheck 'Auto-Switch TUN' to use System Proxy mode without admin rights."
                .to_string(),
        );
    }

    #[cfg(not(target_os = "windows"))]
    {
        if check_tun_capability() {
            return Ok(());
        }
        let sb_bin = ensure_singbox_binary()?;
        let out = tokio::task::spawn_blocking(move || {
            Command::new("pkexec")
                .args(["setcap", "cap_net_admin,cap_net_bind_service=+ep"])
                .arg(&sb_bin)
                .output()
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("Failed running pkexec: {e}"))?;

        if out.status.success() {
            Ok(())
        } else {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(if err.is_empty() {
                "TUN authorization canceled".to_string()
            } else {
                err
            })
        }
    }
}

pub fn check_tun_capability() -> bool {
    #[cfg(unix)]
    {
        if nix::unistd::Uid::effective().is_root() {
            return true;
        }
        let bin = singbox_binary_path();
        if let Ok(out) = Command::new("getcap").arg(&bin).output() {
            let s = String::from_utf8_lossy(&out.stdout);
            return s.contains("cap_net_admin");
        }
        false
    }
    #[cfg(target_os = "windows")]
    {
        // Use native Win32 OpenProcessToken + GetTokenInformation(TokenElevation) instead of `net session`
        // (`net session` fails even as Administrator on Windows Home / when LanmanServer is stopped).
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> isize;
            fn CloseHandle(h: isize) -> i32;
        }
        #[link(name = "advapi32")]
        extern "system" {
            fn OpenProcessToken(process_handle: isize, desired_access: u32, token_handle: *mut isize) -> i32;
            fn GetTokenInformation(
                token_handle: isize,
                token_info_class: u32,
                token_info: *mut std::ffi::c_void,
                token_info_len: u32,
                return_len: *mut u32,
            ) -> i32;
        }
        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_ELEVATION_CLASS: u32 = 20;
        unsafe {
            let mut token: isize = 0;
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation: u32 = 0;
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TOKEN_ELEVATION_CLASS,
                (&mut elevation as *mut u32).cast(),
                std::mem::size_of::<u32>() as u32,
                &mut ret_len,
            );
            let _ = CloseHandle(token);
            ok != 0 && elevation != 0
        }
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        true
    }
}

async fn auth_middleware(
    State(state): State<AppState>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let header_tok = req
        .headers()
        .get("x-xetun-token")
        .and_then(|v| v.to_str().ok());
    let query_tok = req
        .uri()
        .query()
        .and_then(|q| q.split('&').find_map(|pair| pair.strip_prefix("token=")));
    let valid_token =
        header_tok == Some(state.token.as_str()) || query_tok == Some(state.token.as_str());

    // WebSocket upgrade in WebKitGTK/libsoup may omit custom WebView User-Agent;
    // the random per-session 128-bit token alone authenticates `/ws/events`.
    if path.starts_with("/ws/") {
        if valid_token {
            return next.run(req).await;
        }
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }

    // Strictly block external web browsers: ONLY Xetun's native WebView window may connect!
    let ua = req
        .headers()
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !ua.contains(crate::webview_ui::XETUN_WEBVIEW_UA) {
        return (
            StatusCode::FORBIDDEN,
            "Xetun UI is only accessible inside the native Xetun desktop application.",
        )
            .into_response();
    }

    if path.starts_with("/assets/") {
        return next.run(req).await;
    }

    if valid_token {
        next.run(req).await
    } else {
        (StatusCode::UNAUTHORIZED, "Unauthorized").into_response()
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/assets/*path", get(serve_asset))
        .route("/api/ping", get(api_ping))
        .route("/api/state", get(api_get_state))
        .route("/api/mode", post(api_set_mode))
        .route("/api/groups", post(api_upsert_group))
        .route("/api/groups/:id", delete(api_delete_group))
        .route("/api/load-balancers", post(api_upsert_load_balancer))
        .route("/api/load-balancers/:id", delete(api_delete_load_balancer))
        .route("/api/load-balancers/:id/port", post(api_set_lb_port))
        .route("/api/traffic/reset", post(api_reset_traffic))
        .route("/api/test-targets", post(api_save_test_targets))
        .route("/api/profiles", post(api_upsert_profile))
        .route("/api/profiles/import-uri", post(api_import_uri))
        .route("/api/profiles/import-whitedns", post(api_import_whitedns))
        .route("/api/profiles/:id/uri", get(api_get_profile_uri))
        .route("/api/profiles/:id", delete(api_delete_profile))
        .route("/api/profiles/:id/port", post(api_set_profile_port))
        .route("/api/profiles/:id/test", post(api_test_profile))
        .route("/api/subscriptions", post(api_upsert_subscription))
        .route("/api/subscriptions/:id/refresh", post(api_refresh_subscription))
        .route("/api/subscriptions/:id", delete(api_delete_subscription))
        .route("/api/rules", post(api_save_rules))
        .route("/api/rules/quick", post(api_add_quick_rule))
        .route("/api/settings", post(api_save_settings))
        .route("/api/bypass/countries", get(api_get_bypass_countries))
        .route("/api/bypass/countries/:code/download", post(api_download_bypass_country))
        .route("/api/bypass/countries/:code/toggle", post(api_toggle_bypass_country))
        .route("/api/bypass/countries/:code", delete(api_delete_bypass_country))
        .route("/api/bypass/settings", post(api_save_bypass_settings))
        .route("/api/tun/authorize", post(api_authorize_tun))
        .route("/api/windows/elevate", post(api_windows_elevate))
        .route("/api/theme", post(api_set_appearance))
        .route("/api/appearance", post(api_set_appearance))
        .route("/api/themes", post(api_save_custom_theme))
        .route("/api/themes/:id", delete(api_delete_custom_theme))
        .route("/api/ui/show", post(api_show_ui))
        .route("/api/desktop-shortcut", post(api_create_desktop_shortcut))
        .route("/api/update/check", get(api_check_update))
        .route("/api/update/download", post(api_download_update))
        .route("/api/update/apply", post(api_apply_staged_update))
        .route("/api/update/install", post(api_download_update))
        .route("/api/clipboard", get(api_get_clipboard))
        .route("/api/apps", get(api_get_apps))
        .route("/api/logs", get(api_get_logs).delete(api_clear_logs))
        .route("/api/core-logs", get(api_get_core_logs).delete(api_clear_core_logs))
        .route("/api/export", get(api_export))
        .route("/api/export/save", post(api_export_save))
        .route("/api/import", post(api_import))
        .route("/ws/events", get(ws_events))
        .layer(middleware::from_fn_with_state(state.clone(), auth_middleware))
        .with_state(state)
}

async fn serve_index() -> Response {
    match Assets::get("index.html") {
        Some(file) => (
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            file.data,
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "Missing index.html").into_response(),
    }
}

async fn serve_asset(Path(path): Path<String>) -> Response {
    match Assets::get(&path) {
        Some(file) => {
            let mime = mime_guess::from_path(&path).first_or_octet_stream();
            ([(header::CONTENT_TYPE, mime.as_ref())], file.data).into_response()
        }
        None => (StatusCode::NOT_FOUND, "Asset not found").into_response(),
    }
}

async fn api_ping() -> impl IntoResponse {
    Json(json!({ "ok": true, "pid": std::process::id() }))
}

async fn api_get_state(State(state): State<AppState>) -> impl IntoResponse {
    let cfg = state.config.read().await.clone();
    let (running, last_error) = {
        let mut sb = state.singbox.lock().await;
        (sb.is_running() && !sb.probe_only_active, sb.last_error.clone())
    };
    let logs_count = state.logs.snapshot().await.len();
    let telemetry = state.logs.telemetry_snapshot().await;
    let latencies = state.latencies.read().await.clone();
    Json(json!({
        "app_version": APP_VERSION,
        "config": cfg,
        "running": running,
        "last_error": last_error,
        "is_windows": cfg!(target_os = "windows"),
        "tun_capable": check_tun_capability(),
        "bypass_countries_active": cfg.bypass_countries.iter().filter(|c| crate::geo_rules::is_country_downloaded(c)).count(),
        "singbox_path": singbox_binary_path().to_string_lossy(),
        "logs_count": logs_count,
        "telemetry": telemetry,
        "latencies": latencies,
        "system_prefers_dark": detect_os_prefers_dark(),
        "desktop_shortcut_exists": desktop_shortcut_exists(),
        "whitedns_desktop_available": whitedns_desktop_state_path().is_some()
    }))
}

#[derive(Deserialize)]
struct ModeReq {
    mode: Option<OperatingMode>,
    active_proxy_id: Option<String>,
    auto_switch_tun: Option<bool>,
}

async fn api_set_mode(
    State(state): State<AppState>,
    Json(body): Json<ModeReq>,
) -> impl IntoResponse {
    let target_mode = {
        let cfg = state.config.read().await;
        body.mode.clone().unwrap_or_else(|| cfg.mode.clone())
    };
    let target_tun = {
        let cfg = state.config.read().await;
        body.auto_switch_tun.unwrap_or(cfg.auto_switch_tun)
    };
    let needs_tun = target_mode == OperatingMode::Fixed
        || (target_mode == OperatingMode::AutoSwitch && target_tun);

    if needs_tun && !check_tun_capability() {
        #[cfg(target_os = "windows")]
        {
            let cfg = state.config.read().await.clone();
            return (
                StatusCode::OK,
                Json(json!({
                    "ok": false,
                    "needs_windows_admin": true,
                    "error": "Tunnel (TUN) mode on Windows requires Administrator privileges.",
                    "config": cfg
                })),
            )
                .into_response();
        }
        #[cfg(not(target_os = "windows"))]
        if let Err(e) = ensure_tun_authorized().await {
            let cfg = state.config.read().await.clone();
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": e, "config": cfg })),
            )
                .into_response();
        }
    }

    {
        let mut cfg = state.config.write().await;
        if let Some(m) = body.mode {
            cfg.mode = m;
        }
        if let Some(pid) = body.active_proxy_id {
            cfg.active_proxy_id = pid;
        }
        if let Some(t) = body.auto_switch_tun {
            cfg.auto_switch_tun = t;
        }
        normalize_config(&mut cfg);
        if let Err(e) = save_config(&cfg) {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response();
        }
    }

    match state.apply_runtime().await {
        Ok(_) => {
            let cfg = state.config.read().await.clone();
            Json(json!({ "ok": true, "config": cfg })).into_response()
        }
        Err(e) => {
            let cfg = state.config.read().await.clone();
            Json(json!({ "ok": false, "error": e, "config": cfg })).into_response()
        }
    }
}

#[derive(Deserialize)]
struct UpsertGroupReq {
    id: Option<String>,
    name: String,
}

async fn api_upsert_group(
    State(state): State<AppState>,
    Json(body): Json<UpsertGroupReq>,
) -> impl IntoResponse {
    let clean_name = body.name.trim().to_string();
    if clean_name.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Group name cannot be empty." })),
        )
            .into_response();
    }

    let group_id = {
        let mut cfg = state.config.write().await;
        let req_id = body.id.as_deref().map(str::trim).unwrap_or("");

        let gid = if req_id == "default" {
            cfg.default_group_name = clean_name;
            "default".to_string()
        } else if let Some(sub) = cfg.subscriptions.iter_mut().find(|s| s.id == req_id) {
            sub.name = clean_name;
            req_id.to_string()
        } else if let Some(grp) = cfg.custom_groups.iter_mut().find(|g| g.id == req_id) {
            grp.name = clean_name;
            req_id.to_string()
        } else {
            let new_grp = CustomGroup {
                id: format!("grp_{}", &uuid::Uuid::new_v4().to_string()[..8]),
                name: clean_name,
            };
            let id_str = new_grp.id.clone();
            cfg.custom_groups.push(new_grp);
            id_str
        };

        normalize_config(&mut cfg);
        let _ = save_config(&cfg);
        gid
    };

    state.refresh_tray().await;
    let cfg = state.config.read().await.clone();
    let _ = state.state_tx.send(json!({
        "type": "state_changed",
        "config": cfg,
        "last_error": null
    }));
    Json(json!({ "ok": true, "group_id": group_id, "config": cfg })).into_response()
}

async fn api_delete_group(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if id == "default" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "The Default group cannot be deleted (you can rename it)." })),
        )
            .into_response();
    }

    {
        let mut cfg = state.config.write().await;
        snapshot_referenced_target_names(&mut cfg);
        cfg.subscriptions.retain(|s| s.id != id);
        cfg.custom_groups.retain(|g| g.id != id);
        cfg.profiles.retain(|p| {
            p.subscription_id.as_deref() != Some(id.as_str())
                && p.group_id.as_deref() != Some(id.as_str())
        });
        cfg.load_balancers.retain(|lb| lb.group_id != id);
        normalize_config(&mut cfg);
        let _ = save_config(&cfg);
    }

    let _ = state.apply_runtime().await;
    let cfg = state.config.read().await.clone();
    Json(json!({ "ok": true, "config": cfg })).into_response()
}

#[derive(Deserialize)]
struct UpsertLoadBalancerReq {
    id: Option<String>,
    name: Option<String>,
    name_customized: Option<bool>,
    group_id: Option<String>,
    color: Option<String>,
    enabled: Option<bool>,
    strategy: Option<String>,
    proxy_ids: Vec<String>,
    activate_tunnel: Option<bool>,
}

async fn api_upsert_load_balancer(
    State(state): State<AppState>,
    Json(body): Json<UpsertLoadBalancerReq>,
) -> impl IntoResponse {
    if body.proxy_ids.len() < 2 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Select at least 2 configs to create a Load Balancer." })),
        )
            .into_response();
    }

    let want_tunnel = body.activate_tunnel.unwrap_or(false);
    if want_tunnel && !check_tun_capability() {
        if let Err(e) = ensure_tun_authorized().await {
            return (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": e }))).into_response();
        }
    }

    let saved_id = {
        let mut cfg = state.config.write().await;
        let existing_id = body
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && cfg.load_balancers.iter().any(|x| x.id == *s))
            .map(|s| s.to_string());

        let raw_color = body.color.unwrap_or_default();
        let chosen_color = if raw_color.trim().is_empty() {
            if let Some(ref eid) = existing_id {
                cfg.load_balancers
                    .iter()
                    .find(|x| &x.id == eid)
                    .map(|x| x.color.clone())
                    .unwrap_or_else(|| {
                        next_available_color_with_lbs(&cfg.profiles, &cfg.load_balancers, Some(eid))
                    })
            } else {
                next_available_color_with_lbs(&cfg.profiles, &cfg.load_balancers, None)
            }
        } else {
            match validate_unique_entity_color(
                &cfg.profiles,
                &cfg.load_balancers,
                &raw_color,
                existing_id.as_deref(),
            ) {
                Ok(c) => c,
                Err(err_msg) => {
                    return (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": err_msg })))
                        .into_response();
                }
            }
        };

        let raw_name = body.name.unwrap_or_default().trim().to_string();
        let auto_named = generate_smart_lb_name(&cfg, &body.proxy_ids);
        let inferred_group = infer_lb_group_id(&cfg, &body.proxy_ids);

        let lb_id = if let Some(eid) = existing_id {
            let slot = cfg.load_balancers.iter_mut().find(|x| x.id == eid).unwrap();
            if !raw_name.is_empty() {
                if slot.name != raw_name {
                    slot.name_customized = body.name_customized.unwrap_or(true);
                }
                slot.name = raw_name;
            }
            slot.color = chosen_color;
            slot.enabled = if want_tunnel {
                true
            } else {
                body.enabled.unwrap_or(slot.enabled)
            };
            if let Some(st) = body.strategy {
                slot.strategy = st;
            }
            if !slot.auto_generated {
                slot.proxy_ids = body.proxy_ids;
                slot.group_id = body
                    .group_id
                    .filter(|g| !g.trim().is_empty())
                    .unwrap_or(inferred_group);
            }
            slot.id.clone()
        } else {
            let mut raw_id = body.id.unwrap_or_default().trim().to_string();
            if raw_id.is_empty() || !raw_id.starts_with("lb_") {
                raw_id = format!("lb_{}", &uuid::Uuid::new_v4().to_string()[..8]);
            }
            let final_name = if raw_name.is_empty() {
                auto_named
            } else {
                raw_name.clone()
            };
            let lb = LoadBalanceGroup {
                id: raw_id.clone(),
                name: final_name,
                name_customized: !raw_name.is_empty() && body.name_customized.unwrap_or(false),
                group_id: body
                    .group_id
                    .filter(|g| !g.trim().is_empty())
                    .unwrap_or(inferred_group),
                auto_generated: false,
                color: chosen_color,
                enabled: if want_tunnel {
                    true
                } else {
                    body.enabled.unwrap_or(true)
                },
                strategy: body.strategy.unwrap_or_else(|| "round_robin".to_string()),
                proxy_ids: body.proxy_ids,
                local_port_enabled: false,
                local_port: None,
            };
            cfg.load_balancers.push(lb);
            raw_id
        };

        if want_tunnel {
            cfg.mode = OperatingMode::Fixed;
            cfg.active_proxy_id = lb_id.clone();
        }

        normalize_config(&mut cfg);
        if let Err(e) = save_config(&cfg) {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "ok": false, "error": e })))
                .into_response();
        }
        lb_id
    };

    let res = state.apply_runtime().await;
    let cfg = state.config.read().await.clone();
    let saved_lb = cfg.load_balancers.iter().find(|x| x.id == saved_id).cloned();
    Json(json!({
        "ok": res.is_ok(),
        "error": res.err(),
        "load_balancer": saved_lb,
        "config": cfg
    }))
    .into_response()
}

async fn api_delete_load_balancer(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    {
        let mut cfg = state.config.write().await;
        if cfg
            .load_balancers
            .iter()
            .any(|lb| lb.id == id && lb.auto_generated)
        {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": "Auto group Load Balancer stays active automatically while the group has > 2 configs." })),
            )
                .into_response();
        }
        snapshot_referenced_target_names(&mut cfg);
        cfg.load_balancers.retain(|lb| lb.id != id);
        normalize_config(&mut cfg);
        let _ = save_config(&cfg);
    }
    let res = state.apply_runtime().await;
    let cfg = state.config.read().await.clone();
    Json(json!({
        "ok": res.is_ok(),
        "error": res.err(),
        "config": cfg
    }))
    .into_response()
}

#[derive(Deserialize)]
struct SaveTestTargetsReq {
    test_targets: Option<Vec<TestTarget>>,
    active_test_target_id: Option<String>,
}

async fn api_save_test_targets(
    State(state): State<AppState>,
    Json(body): Json<SaveTestTargetsReq>,
) -> impl IntoResponse {
    {
        let mut cfg = state.config.write().await;
        if let Some(targets) = body.test_targets {
            cfg.test_targets = targets;
        }
        if let Some(active_id) = body.active_test_target_id {
            cfg.active_test_target_id = active_id;
        }
        normalize_config(&mut cfg);
        let _ = save_config(&cfg);
    }
    let cfg = state.config.read().await.clone();
    Json(json!({ "ok": true, "config": cfg }))
}

async fn api_upsert_profile(
    State(state): State<AppState>,
    Json(mut profile): Json<ProxyProfile>,
) -> impl IntoResponse {
    {
        let mut cfg = state.config.write().await;
        let is_edit = cfg.profiles.iter().any(|p| p.id == profile.id);
        let self_id = if is_edit {
            Some(profile.id.as_str())
        } else {
            None
        };

        if profile.color.trim().is_empty() {
            profile.color = next_available_color_with_lbs(&cfg.profiles, &cfg.load_balancers, self_id);
        }

        match validate_unique_entity_color(&cfg.profiles, &cfg.load_balancers, &profile.color, self_id) {
            Ok(valid_hex) => profile.color = valid_hex,
            Err(err_msg) => {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": err_msg }))).into_response();
            }
        }

        if is_edit {
            if let Some(slot) = cfg.profiles.iter_mut().find(|p| p.id == profile.id) {
                profile.subscription_id = slot.subscription_id.clone();
                if profile.local_port.is_none() {
                    profile.local_port = slot.local_port;
                    profile.local_port_enabled = slot.local_port_enabled;
                }
                // Preserve protocol fields not exposed directly in the UI edit modal
                if profile.alter_id == 0 && slot.alter_id > 0 {
                    profile.alter_id = slot.alter_id;
                }
                if (profile.vmess_cipher.is_empty() || profile.vmess_cipher == "auto")
                    && !slot.vmess_cipher.is_empty()
                    && slot.vmess_cipher != "auto"
                {
                    profile.vmess_cipher = slot.vmess_cipher.clone();
                }
                if !profile.zero_rtt && slot.zero_rtt {
                    profile.zero_rtt = slot.zero_rtt;
                }
                if profile.ss_plugin.is_empty() && !slot.ss_plugin.is_empty() {
                    profile.ss_plugin = slot.ss_plugin.clone();
                    profile.ss_plugin_opts = slot.ss_plugin_opts.clone();
                }
                if profile.hy2_ports.is_empty() && !slot.hy2_ports.is_empty() {
                    profile.hy2_ports = slot.hy2_ports.clone();
                }
                if profile.notes.is_empty() && !slot.notes.is_empty() {
                    profile.notes = slot.notes.clone();
                }
                if profile.transport == "ws" {
                    let (clean_p, ed) =
                        crate::uri_parser::split_ws_path_early_data(&profile.ws_path);
                    profile.ws_path = clean_p;
                    if ed > 0 {
                        profile.ws_early_data = ed;
                    }
                }
                *slot = profile.clone();
            }
        } else {
            if profile.id.trim().is_empty() {
                profile.id = format!("px_{}", &uuid::Uuid::new_v4().to_string()[..8]);
            }
            if profile.transport == "ws" {
                let (clean_p, ed) = crate::uri_parser::split_ws_path_early_data(&profile.ws_path);
                profile.ws_path = clean_p;
                if ed > 0 {
                    profile.ws_early_data = ed;
                }
            }
            cfg.profiles.push(profile.clone());
        }

        normalize_config(&mut cfg);
        if let Err(e) = save_config(&cfg) {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response();
        }
    }

    let _ = state.apply_runtime().await;
    let cfg = state.config.read().await.clone();
    Json(json!({ "ok": true, "profile": profile, "config": cfg })).into_response()
}

#[derive(Deserialize)]
struct UriImportReq {
    uris: String,
    group_id: Option<String>,
}

async fn api_import_uri(
    State(state): State<AppState>,
    Json(body): Json<UriImportReq>,
) -> impl IntoResponse {
    let (added, errors) = {
        let mut cfg = state.config.write().await;
        let (mut parsed, errs) = parse_bulk_text_configs(&body.uris, &cfg.profiles);
        if let Some(gid) = body.group_id.as_deref().map(str::trim) {
            if gid.starts_with("grp_") && cfg.custom_groups.iter().any(|g| g.id == gid) {
                for p in &mut parsed {
                    p.group_id = Some(gid.to_string());
                }
            }
        }
        if !parsed.is_empty() {
            cfg.profiles.extend(parsed.clone());
            normalize_config(&mut cfg);
            let _ = save_config(&cfg);
        }
        (parsed, errs)
    };

    if !added.is_empty() {
        let _ = state.apply_runtime().await;
    }
    let cfg = state.config.read().await.clone();
    Json(json!({
        "ok": !added.is_empty(),
        "added_count": added.len(),
        "errors": errors,
        "config": cfg
    }))
}

async fn api_import_whitedns(State(state): State<AppState>) -> impl IntoResponse {
    let imported_res = {
        let cfg = state.config.read().await;
        import_from_whitedns_desktop(&cfg.profiles)
    };

    let imported = match imported_res {
        Ok(list) => list,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": e }))).into_response(),
    };

    let cnt = imported.len();
    {
        let mut cfg = state.config.write().await;
        cfg.profiles.extend(imported);
        normalize_config(&mut cfg);
        let _ = save_config(&cfg);
    }
    let _ = state.apply_runtime().await;
    let cfg = state.config.read().await.clone();
    Json(json!({ "ok": true, "added_count": cnt, "config": cfg })).into_response()
}

async fn api_get_profile_uri(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let cfg = state.config.read().await;
    if let Some(p) = cfg.profiles.iter().find(|x| x.id == id) {
        Json(json!({ "ok": true, "uri": export_profile_uri(p) })).into_response()
    } else {
        (StatusCode::NOT_FOUND, Json(json!({ "error": "Profile not found" }))).into_response()
    }
}

#[derive(Deserialize)]
struct SetPortReq {
    enabled: bool,
    port: Option<u16>,
}

async fn api_set_profile_port(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<SetPortReq>,
) -> impl IntoResponse {
    {
        let mut cfg = state.config.write().await;
        let idx_opt = cfg.profiles.iter().position(|p| p.id == id);
        let Some(idx) = idx_opt else {
            return (StatusCode::NOT_FOUND, Json(json!({ "error": "Proxy not found" }))).into_response();
        };

        let prev_enabled = cfg.profiles[idx].local_port_enabled;
        let prev_port = cfg.profiles[idx].local_port;
        let target_port = body.port.or(prev_port);

        if body.enabled {
            let Some(port) = target_port else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "Enter a port number (1024-65535)" })),
                )
                    .into_response();
            };
            let already_bound_by_us = (prev_enabled && prev_port == Some(port))
                || *state.clash_port.read().await == Some(port);
            if let Err(e) = validate_dedicated_port(&cfg, port, &id, !already_bound_by_us) {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
            }
            cfg.profiles[idx].local_port_enabled = true;
            cfg.profiles[idx].local_port = Some(port);
            if cfg.mode == OperatingMode::Direct {
                cfg.mode = OperatingMode::ProxyOnly;
            }
        } else {
            cfg.profiles[idx].local_port_enabled = false;
            if let Some(port) = body.port {
                cfg.profiles[idx].local_port = Some(port);
            }
        }

        normalize_config(&mut cfg);
        let _ = save_config(&cfg);
    }

    let apply_res = state.apply_runtime().await;
    let cfg = state.config.read().await.clone();
    Json(json!({
        "ok": apply_res.is_ok(),
        "error": apply_res.err(),
        "config": cfg
    }))
    .into_response()
}

async fn api_set_lb_port(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<SetPortReq>,
) -> impl IntoResponse {
    {
        let mut cfg = state.config.write().await;
        let idx_opt = cfg.load_balancers.iter().position(|lb| lb.id == id);
        let Some(idx) = idx_opt else {
            return (StatusCode::NOT_FOUND, Json(json!({ "error": "Load Balancer not found" }))).into_response();
        };

        let prev_enabled = cfg.load_balancers[idx].local_port_enabled;
        let prev_port = cfg.load_balancers[idx].local_port;
        let target_port = body.port.or(prev_port);

        if body.enabled {
            let Some(port) = target_port else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "Enter a port number (1024-65535)" })),
                )
                    .into_response();
            };
            let already_bound_by_us = (prev_enabled && prev_port == Some(port))
                || *state.clash_port.read().await == Some(port);
            if let Err(e) = validate_dedicated_port(&cfg, port, &id, !already_bound_by_us) {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
            }
            cfg.load_balancers[idx].local_port_enabled = true;
            cfg.load_balancers[idx].local_port = Some(port);
            if cfg.mode == OperatingMode::Direct {
                cfg.mode = OperatingMode::ProxyOnly;
            }
        } else {
            cfg.load_balancers[idx].local_port_enabled = false;
            if let Some(port) = body.port {
                cfg.load_balancers[idx].local_port = Some(port);
            }
        }

        normalize_config(&mut cfg);
        let _ = save_config(&cfg);
    }

    let apply_res = state.apply_runtime().await;
    let cfg = state.config.read().await.clone();
    Json(json!({
        "ok": apply_res.is_ok(),
        "error": apply_res.err(),
        "config": cfg
    }))
    .into_response()
}

#[derive(Deserialize)]
struct ResetTrafficReq {
    target_id: Option<String>,
    target_ids: Option<Vec<String>>,
}

async fn api_reset_traffic(
    State(state): State<AppState>,
    Json(body): Json<ResetTrafficReq>,
) -> impl IntoResponse {
    let mut tags: Vec<String> = Vec::new();
    if let Some(id) = body.target_id.filter(|s| !s.trim().is_empty()) {
        tags.push(id);
    }
    if let Some(ids) = body.target_ids {
        for id in ids {
            if !id.trim().is_empty() && !tags.contains(&id) {
                tags.push(id);
            }
        }
    }
    if !tags.is_empty() {
        // Also reset `-urltest` suffix if resetting a Load Balancer
        let extra: Vec<String> = tags.iter().map(|t| format!("{t}-urltest")).collect();
        tags.extend(extra);
        state.logs.reset_outbound_traffic(&tags).await;
    }
    Json(json!({ "ok": true }))
}

pub async fn refresh_subscription_by_id(state: &AppState, sub_id: &str) -> Result<usize, String> {
    let sub_opt = {
        let cfg = state.config.read().await;
        cfg.subscriptions.iter().find(|s| s.id == sub_id).cloned()
    };
    let Some(sub) = sub_opt else {
        return Err("Subscription not found".to_string());
    };

    let ua = format!("Xetun/{APP_VERSION} (sing-box)");
    let direct_client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(14))
        .user_agent(&ua)
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    let mut fetch_result = direct_client.get(sub.url.trim()).send().await;
    let should_retry_via_proxy = match &fetch_result {
        Err(_) => true,
        Ok(r) => !r.status().is_success(),
    };
    if should_retry_via_proxy {
        if let Some(pport) = current_local_proxy_port(state).await {
            if let Ok(px) = reqwest::Proxy::all(format!("http://127.0.0.1:{pport}")) {
                if let Ok(px_client) = reqwest::Client::builder()
                    .no_proxy()
                    .timeout(std::time::Duration::from_secs(16))
                    .user_agent(&ua)
                    .proxy(px)
                    .build()
                {
                    if let Ok(px_resp) = px_client.get(sub.url.trim()).send().await {
                        if px_resp.status().is_success() || fetch_result.is_err() {
                            fetch_result = Ok(px_resp);
                        }
                    }
                }
            }
        }
    }

    let resp = match fetch_result {
        Ok(r) => r,
        Err(e) => {
            let err_msg = format!("Fetch failed: {e}");
            let mut cfg = state.config.write().await;
            if let Some(s) = cfg.subscriptions.iter_mut().find(|x| x.id == sub_id) {
                s.last_error = Some(err_msg.clone());
            }
            let _ = save_config(&cfg);
            return Err(err_msg);
        }
    };

    if !resp.status().is_success() {
        let err_msg = format!("HTTP {}", resp.status());
        let mut cfg = state.config.write().await;
        if let Some(s) = cfg.subscriptions.iter_mut().find(|x| x.id == sub_id) {
            s.last_error = Some(err_msg.clone());
        }
        let _ = save_config(&cfg);
        return Err(err_msg);
    }

    let userinfo_hdr = resp
        .headers()
        .iter()
        .find(|(k, _)| k.as_str().eq_ignore_ascii_case("subscription-userinfo"))
        .and_then(|(_, v)| v.to_str().ok())
        .map(parse_subscription_userinfo);

    let body_text = resp
        .text()
        .await
        .map_err(|e| format!("Failed reading subscription body: {e}"))?;

    let other_profiles: Vec<ProxyProfile> = {
        let cfg = state.config.read().await;
        cfg.profiles
            .iter()
            .filter(|p| p.subscription_id.as_deref() != Some(sub_id))
            .cloned()
            .collect()
    };

    let mut new_nodes = parse_subscription_body(&body_text, &other_profiles, sub_id)?;

    let removed_old_ids: Vec<String> = {
        let mut cfg = state.config.write().await;
        snapshot_referenced_target_names(&mut cfg);
        let old_sub_nodes: Vec<ProxyProfile> = cfg
            .profiles
            .iter()
            .filter(|p| p.subscription_id.as_deref() == Some(sub_id))
            .cloned()
            .collect();

        reconcile_subscription_nodes(&old_sub_nodes, &mut new_nodes);

        let surviving_ids: std::collections::HashSet<&str> =
            new_nodes.iter().map(|n| n.id.as_str()).collect();
        let stale_ids: Vec<String> = old_sub_nodes
            .iter()
            .filter(|o| !surviving_ids.contains(o.id.as_str()))
            .map(|o| o.id.clone())
            .collect();

        let mut merged = other_profiles;
        merged.extend(new_nodes.clone());
        cfg.profiles = merged;

        if let Some(s) = cfg.subscriptions.iter_mut().find(|x| x.id == sub_id) {
            s.last_updated = chrono::Utc::now().timestamp();
            s.last_error = None;
            if let Some(ui) = userinfo_hdr {
                s.upload_bytes = ui.upload;
                s.download_bytes = ui.download;
                s.total_bytes = ui.total;
                s.expire_timestamp = ui.expire;
            }
        }
        normalize_config(&mut cfg);
        let _ = save_config(&cfg);
        stale_ids
    };

    if !removed_old_ids.is_empty() {
        let mut lats = state.latencies.write().await;
        for sid in removed_old_ids {
            lats.remove(&sid);
        }
    }

    let _ = state.apply_runtime().await;
    Ok(new_nodes.len())
}

#[derive(Deserialize)]
struct UpsertSubReq {
    id: Option<String>,
    name: String,
    url: String,
    auto_update_hours: u32,
    #[serde(default)]
    skip_refresh: bool,
}

async fn api_upsert_subscription(
    State(state): State<AppState>,
    Json(body): Json<UpsertSubReq>,
) -> impl IntoResponse {
    if !body.url.trim().starts_with("http://") && !body.url.trim().starts_with("https://") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Subscription URL must start with http:// or https://" })),
        )
            .into_response();
    }

    let is_new = body.id.as_ref().filter(|s| !s.trim().is_empty()).is_none();
    let mut url_changed = is_new;
    let sub_id = {
        let mut cfg = state.config.write().await;
        if let Some(existing_id) = body.id.as_ref().filter(|s| !s.trim().is_empty()) {
            if let Some(s) = cfg.subscriptions.iter_mut().find(|x| &x.id == existing_id) {
                let new_url = body.url.trim().to_string();
                url_changed = s.url != new_url;
                s.name = if body.name.trim().is_empty() {
                    s.name.clone()
                } else {
                    body.name.trim().to_string()
                };
                s.url = new_url;
                s.auto_update_hours = body.auto_update_hours;
            }
            normalize_config(&mut cfg);
            let _ = save_config(&cfg);
            existing_id.clone()
        } else {
            let sub = Subscription {
                name: if body.name.trim().is_empty() {
                    "Subscription".to_string()
                } else {
                    body.name.trim().to_string()
                },
                url: body.url.trim().to_string(),
                auto_update_hours: body.auto_update_hours,
                ..Subscription::default()
            };
            let sid = sub.id.clone();
            cfg.subscriptions.push(sub);
            sid
        }
    };

    if !is_new && body.skip_refresh && !url_changed {
        let cfg = state.config.read().await.clone();
        return Json(json!({ "ok": true, "sub_id": sub_id, "nodes_count": 0, "config": cfg })).into_response();
    }

    let res = refresh_subscription_by_id(&state, &sub_id).await;
    if res.is_err() && is_new {
        let mut cfg = state.config.write().await;
        cfg.subscriptions.retain(|s| s.id != sub_id);
        normalize_config(&mut cfg);
        let _ = save_config(&cfg);
    }
    let cfg = state.config.read().await.clone();
    match res {
        Ok(count) => Json(json!({ "ok": true, "sub_id": sub_id, "nodes_count": count, "config": cfg })).into_response(),
        Err(e) => Json(json!({ "ok": false, "error": e, "config": cfg })).into_response(),
    }
}

async fn api_refresh_subscription(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let res = refresh_subscription_by_id(&state, &id).await;
    let cfg = state.config.read().await.clone();
    match res {
        Ok(count) => Json(json!({ "ok": true, "nodes_count": count, "config": cfg })).into_response(),
        Err(e) => Json(json!({ "ok": false, "error": e, "config": cfg })).into_response(),
    }
}

async fn api_delete_subscription(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    {
        let mut cfg = state.config.write().await;
        snapshot_referenced_target_names(&mut cfg);
        cfg.subscriptions.retain(|s| s.id != id);
        cfg.profiles.retain(|p| p.subscription_id.as_deref() != Some(&id));
        normalize_config(&mut cfg);
        let _ = save_config(&cfg);
    }
    let _ = state.apply_runtime().await;
    let cfg = state.config.read().await.clone();
    Json(json!({ "ok": true, "config": cfg }))
}

async fn api_delete_profile(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    {
        let mut cfg = state.config.write().await;
        snapshot_referenced_target_names(&mut cfg);
        cfg.profiles.retain(|p| p.id != id);
        normalize_config(&mut cfg);
        let _ = save_config(&cfg);
    }
    state.latencies.write().await.remove(&id);
    let _ = state.apply_runtime().await;
    let cfg = state.config.read().await.clone();
    Json(json!({ "ok": true, "config": cfg }))
}

#[derive(Deserialize, Default)]
struct TestProfileReq {
    target_id: Option<String>,
    url: Option<String>,
}

async fn read_probe_body_text(resp: reqwest::Response) -> Result<String, String> {
    let is_gzip = resp
        .headers()
        .get(reqwest::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().contains("gzip"))
        .unwrap_or(false);

    let raw = resp.bytes().await.map_err(|e| {
        if e.is_timeout() {
            "Timeout".to_string()
        } else {
            "Read error".to_string()
        }
    })?;

    if is_gzip && raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
        use std::io::Read;
        let mut dec = flate2::read::GzDecoder::new(&raw[..]);
        let mut out = String::new();
        if dec.read_to_string(&mut out).is_ok() {
            return Ok(out);
        }
    }
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

async fn api_test_profile(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body_opt: Option<Json<TestProfileReq>>,
) -> impl IntoResponse {
    let req_body = body_opt.map(|Json(b)| b).unwrap_or_default();

    let (cfg_snap, profile_opt) = {
        let cfg = state.config.read().await;
        let prof = cfg.profiles.iter().find(|p| p.id == id).cloned();
        (cfg.clone(), prof)
    };

    let Some(_profile) = profile_opt else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Profile not found" })),
        )
            .into_response();
    };

    let chosen_target = req_body
        .target_id
        .as_ref()
        .and_then(|tid| cfg_snap.test_targets.iter().find(|t| &t.id == tid).cloned())
        .unwrap_or_else(|| cfg_snap.active_test_target());

    let raw_test_url = req_body
        .url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| chosen_target.url.clone());
    let is_gemini = raw_test_url.to_ascii_lowercase().contains("gemini.google.com");
    let is_chatgpt = {
        let l = raw_test_url.to_ascii_lowercase();
        l.contains("chatgpt.com") || l.contains("openai.com")
    };
    let effective_url = if is_gemini && raw_test_url.trim().trim_end_matches('/') == "https://gemini.google.com" {
        "https://gemini.google.com/app".to_string()
    } else {
        raw_test_url.clone()
    };
    let timeout_ms = chosen_target.timeout_ms.clamp(2000, 20000);

    // Ensure sing-box probe listener & Clash API are running
    let probe_ports_res = {
        let mut sb = state.singbox.lock().await;
        sb.ensure_probe_running(&cfg_snap)
    };

    match probe_ports_res {
        Ok((_cp, Some(pport))) => {
            if let Ok(px) = reqwest::Proxy::all(format!("http://127.0.0.1:{pport}")) {
                let px_authed = px.basic_auth(&id, "xetun-probe");
                let total_timeout_ms = if is_gemini || is_chatgpt {
                    timeout_ms.max(10000)
                } else {
                    timeout_ms.max(6000)
                };
                if let Ok(client) = reqwest::Client::builder()
                    .no_proxy()
                    .proxy(px_authed)
                    .pool_max_idle_per_host(0)
                    .user_agent("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
                    .connect_timeout(std::time::Duration::from_millis(timeout_ms))
                    .timeout(std::time::Duration::from_millis(total_timeout_ms))
                    .build()
                {
                    let start = std::time::Instant::now();
                    let mut req_builder = client
                        .get(&effective_url)
                        .header("Accept-Language", "en-US,en;q=0.9");
                    if is_gemini || is_chatgpt {
                        // Request gzip so Gemini's ~940 KB HTML shrinks to ~145 KB (fast & reliable)
                        req_builder = req_builder.header("Accept-Encoding", "gzip");
                    }
                    if is_gemini {
                        // Bypass EU GDPR cookie consent interstitial so European proxies load the real Gemini app
                        req_builder = req_builder.header(
                            "Cookie",
                            "SOCS=CAISNQgDEitib3FfaWRlbnRpdHlmcm9udGVuZHVpc2VydmVyXzIwMjMwODI5LjA3X3AxGgJlbiACGgYIgJnPpwY",
                        );
                    }
                    match req_builder.send().await {
                        Ok(resp) => {
                            // Measure true HTTP response TTFB latency before reading body
                            let delay = start.elapsed().as_millis().max(1) as u64;
                            let status = resp.status();
                            let final_url = resp.url().as_str().to_ascii_lowercase();

                            if status.as_u16() == 403 || status.as_u16() == 451 {
                                state.latencies.write().await.remove(&id);
                                return Json(json!({
                                    "ok": false,
                                    "blocked": true,
                                    "error": format!("HTTP {} — Blocked / Region Not Supported", status.as_u16()),
                                    "target_name": chosen_target.name
                                }))
                                .into_response();
                            }
                            if status.as_u16() == 429 || final_url.contains("/sorry/") {
                                state.latencies.write().await.remove(&id);
                                return Json(json!({
                                    "ok": false,
                                    "blocked": true,
                                    "error": "Rate Limited / CAPTCHA Challenge",
                                    "target_name": chosen_target.name
                                }))
                                .into_response();
                            }
                            if status.as_u16() == 502 || status.as_u16() == 504 {
                                state.latencies.write().await.remove(&id);
                                return Json(json!({
                                    "ok": false,
                                    "error": "Unreachable / Proxy Handshake Failed",
                                    "target_name": chosen_target.name
                                }))
                                .into_response();
                            }
                            if !status.is_success() {
                                state.latencies.write().await.remove(&id);
                                return Json(json!({
                                    "ok": false,
                                    "error": format!("HTTP {}", status.as_u16()),
                                    "target_name": chosen_target.name
                                }))
                                .into_response();
                            }

                            if is_gemini {
                                if final_url.contains("/faq")
                                    || final_url.contains("unsupported")
                                    || final_url.contains("support.google.com")
                                    || final_url.contains("answer/13575153")
                                {
                                    state.latencies.write().await.remove(&id);
                                    return Json(json!({
                                        "ok": false,
                                        "blocked": true,
                                        "error": "Gemini is not available in this proxy's country",
                                        "target_name": chosen_target.name
                                    }))
                                    .into_response();
                                }

                                let body = match read_probe_body_text(resp).await {
                                    Ok(b) => b,
                                    Err(err_msg) => {
                                        state.latencies.write().await.remove(&id);
                                        return Json(json!({
                                            "ok": false,
                                            "error": err_msg,
                                            "target_name": chosen_target.name
                                        }))
                                        .into_response();
                                    }
                                };
                                let lower = body.to_ascii_lowercase();
                                if lower.contains("isn't currently supported")
                                    || lower.contains("is not currently supported")
                                    || lower.contains("not available in your country")
                                    || lower.contains("not supported in your country")
                                    || lower.contains("not available in your location")
                                    || lower.contains("not available in your region")
                                    || lower.contains("region is not supported")
                                    || lower.contains("af-error-container")
                                {
                                    state.latencies.write().await.remove(&id);
                                    return Json(json!({
                                        "ok": false,
                                        "blocked": true,
                                        "error": "Gemini is not available in this proxy's country",
                                        "target_name": chosen_target.name
                                    }))
                                    .into_response();
                                }

                                if !body.contains("BardChatUi") && !body.contains("Google Gemini") {
                                    state.latencies.write().await.remove(&id);
                                    return Json(json!({
                                        "ok": false,
                                        "blocked": true,
                                        "error": "Unexpected page (Gemini app did not load)",
                                        "target_name": chosen_target.name
                                    }))
                                    .into_response();
                                }
                            } else if is_chatgpt {
                                let body = match read_probe_body_text(resp).await {
                                    Ok(b) => b,
                                    Err(err_msg) => {
                                        state.latencies.write().await.remove(&id);
                                        return Json(json!({
                                            "ok": false,
                                            "error": err_msg,
                                            "target_name": chosen_target.name
                                        }))
                                        .into_response();
                                    }
                                };
                                let lower = body.to_ascii_lowercase();
                                if lower.contains("unable to load site")
                                    || lower.contains("unsupported country")
                                    || lower.contains("cf-error")
                                {
                                    state.latencies.write().await.remove(&id);
                                    return Json(json!({
                                        "ok": false,
                                        "blocked": true,
                                        "error": "Blocked by OpenAI / Region Restriction",
                                        "target_name": chosen_target.name
                                    }))
                                    .into_response();
                                }
                            }

                            state.latencies.write().await.insert(id.clone(), delay);
                            state.refresh_tray().await;
                            return Json(json!({
                                "ok": true,
                                "delay_ms": delay,
                                "target_name": chosen_target.name,
                                "target_url": effective_url
                            }))
                            .into_response();
                        }
                        Err(e) => {
                            state.latencies.write().await.remove(&id);
                            let msg = if e.is_timeout() {
                                "Timeout".to_string()
                            } else {
                                "Unreachable".to_string()
                            };
                            return Json(json!({
                                "ok": false,
                                "error": msg,
                                "target_name": chosen_target.name
                            }))
                            .into_response();
                        }
                    }
                }
            }
            state.latencies.write().await.remove(&id);
            Json(json!({
                "ok": false,
                "error": "Failed initializing probe HTTP client",
                "target_name": chosen_target.name
            }))
            .into_response()
        }
        Ok((_, None)) => {
            state.latencies.write().await.remove(&id);
            Json(json!({
                "ok": false,
                "error": "Invalid or incomplete config parameters",
                "target_name": chosen_target.name
            }))
            .into_response()
        }
        Err(err_msg) => {
            state.latencies.write().await.remove(&id);
            Json(json!({
                "ok": false,
                "error": err_msg,
                "target_name": chosen_target.name
            }))
            .into_response()
        }
    }
}

#[derive(Deserialize)]
struct SaveRulesReq {
    rules: Vec<RoutingRule>,
    auto_fallback_target: Option<String>,
    rule_priority_mode: Option<crate::config::RulePriorityMode>,
}

async fn api_save_rules(
    State(state): State<AppState>,
    Json(body): Json<SaveRulesReq>,
) -> impl IntoResponse {
    {
        let mut cfg = state.config.write().await;
        cfg.rules = body.rules;
        if let Some(fb) = body.auto_fallback_target {
            cfg.auto_fallback_target = fb;
        }
        if let Some(pm) = body.rule_priority_mode {
            cfg.rule_priority_mode = pm;
        }
        normalize_config(&mut cfg);
        if let Err(e) = save_config(&cfg) {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))).into_response();
        }
    }
    let res = state.apply_runtime().await;
    let cfg = state.config.read().await.clone();
    Json(json!({ "ok": res.is_ok(), "error": res.err(), "config": cfg })).into_response()
}

async fn api_add_quick_rule(
    State(state): State<AppState>,
    Json(mut rule): Json<RoutingRule>,
) -> impl IntoResponse {
    if rule.id.trim().is_empty() {
        rule.id = format!("rl_{}", &uuid::Uuid::new_v4().to_string()[..8]);
    }
    {
        let mut cfg = state.config.write().await;
        cfg.rules.insert(0, rule);
        normalize_config(&mut cfg);
        let _ = save_config(&cfg);
    }
    let _ = state.apply_runtime().await;
    let cfg = state.config.read().await.clone();
    Json(json!({ "ok": true, "config": cfg }))
}

#[derive(Deserialize)]
struct AppearanceReq {
    theme: Option<String>,
    theme_mode: Option<String>,
    ui_skin: Option<String>,
}

async fn api_authorize_tun(State(state): State<AppState>) -> impl IntoResponse {
    match ensure_tun_authorized().await {
        Ok(_) => {
            let apply_res = state.apply_runtime().await;
            let cfg = state.config.read().await.clone();
            Json(json!({
                "ok": apply_res.is_ok(),
                "error": apply_res.err(),
                "tun_capable": check_tun_capability(),
                "config": cfg
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

async fn api_set_appearance(
    State(state): State<AppState>,
    Json(body): Json<AppearanceReq>,
) -> impl IntoResponse {
    let sys_dark = detect_os_prefers_dark();
    let mut cfg = state.config.write().await;
    if let Some(skin) = body.ui_skin {
        cfg.ui_skin = skin;
    }
    if let Some(tmode) = body.theme_mode {
        cfg.theme_mode = tmode;
    } else if let Some(legacy) = &body.theme {
        cfg.theme_mode = legacy.clone();
    }

    cfg.theme = match cfg.theme_mode.as_str() {
        "light" => "light".to_string(),
        "dark" => "dark".to_string(),
        _ => {
            if sys_dark {
                "dark".to_string()
            } else {
                "light".to_string()
            }
        }
    };

    normalize_config(&mut cfg);
    let _ = save_config(&cfg);
    let cfg_snap = cfg.clone();
    drop(cfg);
    Json(json!({
        "ok": true,
        "theme": cfg_snap.theme,
        "theme_mode": cfg_snap.theme_mode,
        "ui_skin": cfg_snap.ui_skin,
        "custom_themes": cfg_snap.custom_themes,
        "system_prefers_dark": sys_dark
    }))
}

#[derive(Deserialize)]
struct SaveCustomThemeReq {
    id: Option<String>,
    name: String,
    bg_app: String,
    bg_surface: String,
    bg_elevated: String,
    text_main: String,
    border_subtle: String,
    accent: String,
}

async fn api_save_custom_theme(
    State(state): State<AppState>,
    Json(body): Json<SaveCustomThemeReq>,
) -> impl IntoResponse {
    let clean_name = body.name.trim().to_string();
    if clean_name.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Enter a name for your custom theme." })),
        )
            .into_response();
    }

    let sys_dark = detect_os_prefers_dark();
    let mut cfg = state.config.write().await;
    let existing_id = body
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| s.starts_with("ctm_"));

    let saved_id = if let Some(eid) = existing_id {
        if let Some(slot) = cfg.custom_themes.iter_mut().find(|t| t.id == eid) {
            slot.name = clean_name;
            slot.bg_app = body.bg_app;
            slot.bg_surface = body.bg_surface;
            slot.bg_elevated = body.bg_elevated;
            slot.text_main = body.text_main;
            slot.border_subtle = body.border_subtle;
            slot.accent = body.accent;
            eid.to_string()
        } else {
            let new_t = CustomTheme {
                id: eid.to_string(),
                name: clean_name,
                bg_app: body.bg_app,
                bg_surface: body.bg_surface,
                bg_elevated: body.bg_elevated,
                text_main: body.text_main,
                border_subtle: body.border_subtle,
                accent: body.accent,
            };
            let id_c = new_t.id.clone();
            cfg.custom_themes.push(new_t);
            id_c
        }
    } else {
        let new_t = CustomTheme {
            id: format!("ctm_{}", &uuid::Uuid::new_v4().to_string()[..8]),
            name: clean_name,
            bg_app: body.bg_app,
            bg_surface: body.bg_surface,
            bg_elevated: body.bg_elevated,
            text_main: body.text_main,
            border_subtle: body.border_subtle,
            accent: body.accent,
        };
        let id_c = new_t.id.clone();
        cfg.custom_themes.push(new_t);
        id_c
    };

    cfg.ui_skin = saved_id.clone();
    normalize_config(&mut cfg);
    let _ = save_config(&cfg);
    Json(json!({
        "ok": true,
        "theme_id": saved_id,
        "ui_skin": cfg.ui_skin,
        "custom_themes": cfg.custom_themes,
        "system_prefers_dark": sys_dark,
        "config": *cfg
    }))
    .into_response()
}

async fn api_delete_custom_theme(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let sys_dark = detect_os_prefers_dark();
    let mut cfg = state.config.write().await;
    cfg.custom_themes.retain(|t| t.id != id);
    if cfg.ui_skin == id {
        cfg.ui_skin = "emerald".to_string();
    }
    normalize_config(&mut cfg);
    let _ = save_config(&cfg);
    Json(json!({
        "ok": true,
        "ui_skin": cfg.ui_skin,
        "custom_themes": cfg.custom_themes,
        "system_prefers_dark": sys_dark,
        "config": *cfg
    }))
}

async fn api_show_ui(State(state): State<AppState>) -> impl IntoResponse {
    let port = state.web_port;
    let tok = state.token.clone();
    let slot = Arc::clone(&state.ui_pid);
    let _ = tokio::task::spawn_blocking(move || {
        crate::open_or_focus_ui_process(port, &tok, &slot);
    })
    .await;
    Json(json!({ "ok": true }))
}

async fn api_create_desktop_shortcut() -> impl IntoResponse {
    let res = tokio::task::spawn_blocking(create_desktop_shortcut)
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r);

    match res {
        Ok(path) => Json(json!({ "ok": true, "path": path, "desktop_shortcut_exists": true })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

async fn current_local_proxy_port(state: &AppState) -> Option<u16> {
    let cfg = state.config.read().await;
    if cfg.mode != OperatingMode::Direct {
        let mut sb = state.singbox.lock().await;
        if sb.is_running() && !sb.probe_only_active {
            return Some(cfg.mixed_port);
        }
    }
    None
}

async fn api_check_update(State(state): State<AppState>) -> impl IntoResponse {
    let pport = current_local_proxy_port(&state).await;
    match check_github_update(pport).await {
        Ok(info) => Json(serde_json::to_value(info).unwrap_or_default()).into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

async fn api_download_update(State(state): State<AppState>) -> impl IntoResponse {
    let pport = current_local_proxy_port(&state).await;
    let tx = state.state_tx.clone();
    let staged_slot = Arc::clone(&state.staged_update);

    tokio::spawn(async move {
        let tx_prog = tx.clone();
        let res = download_and_stage_update(pport, move |downloaded, total, percent, version, stage| {
            let _ = tx_prog.send(json!({
                "type": "update_progress",
                "stage": stage,
                "version": version,
                "downloaded": downloaded,
                "total": total,
                "percent": percent
            }));
        })
        .await;

        match res {
            Ok(staged) => {
                let ver = staged.version.clone();
                *staged_slot.lock().await = Some(staged);
                let _ = tx.send(json!({
                    "type": "update_progress",
                    "stage": "ready",
                    "version": ver,
                    "percent": 100,
                    "message": format!("Xetun v{ver} downloaded and ready to install.")
                }));
            }
            Err(e) => {
                let _ = tx.send(json!({
                    "type": "update_progress",
                    "stage": "error",
                    "message": e
                }));
            }
        }
    });

    Json(json!({
        "ok": true,
        "started": true,
        "message": "Downloading update in background..."
    }))
    .into_response()
}

async fn api_apply_staged_update(State(state): State<AppState>) -> impl IntoResponse {
    let staged_opt = state.staged_update.lock().await.take();
    let Some(staged) = staged_opt else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "No downloaded update is ready to install." })),
        )
            .into_response();
    };

    match apply_staged_update(&staged) {
        Ok(res) => {
            let bin_to_spawn = res.binary_path.clone();
            let restart_state = state.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(550)).await;
                {
                    let mut sb = restart_state.singbox.lock().await;
                    sb.stop();
                }
                if let Some(ui_pid) = *restart_state.ui_pid.lock().await {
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
                let _ = std::fs::remove_file(daemon_info_path());
                let _ = Command::new(&bin_to_spawn).spawn();
                std::process::exit(0);
            });
            Json(serde_json::to_value(res).unwrap_or_default()).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct SaveSettingsReq {
    mixed_port: u16,
    #[serde(default)]
    clash_api_port: Option<u16>,
    bypass_lan: bool,
    remote_dns: String,
}

async fn api_save_settings(
    State(state): State<AppState>,
    Json(body): Json<SaveSettingsReq>,
) -> impl IntoResponse {
    {
        let mut cfg = state.config.write().await;
        cfg.mixed_port = body.mixed_port;
        if let Some(p) = body.clash_api_port {
            if p >= 1024 {
                cfg.clash_api_port = p;
            }
        }
        cfg.bypass_lan = body.bypass_lan;
        cfg.remote_dns = body.remote_dns;
        normalize_config(&mut cfg);
        let _ = save_config(&cfg);
    }
    let res = state.apply_runtime().await;
    let cfg = state.config.read().await.clone();
    Json(json!({ "ok": res.is_ok(), "error": res.err(), "config": cfg }))
}

fn read_system_clipboard_text() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let mut candidates: Vec<(&str, &[&str])> = Vec::new();
        if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            candidates.push(("wl-paste", &["--no-newline", "--type", "text/plain;charset=utf-8"]));
            candidates.push(("wl-paste", &["--no-newline"]));
        }
        candidates.push(("xclip", &["-selection", "clipboard", "-o"]));
        candidates.push(("xsel", &["-ob"]));
        if std::env::var_os("WAYLAND_DISPLAY").is_none() {
            candidates.push(("wl-paste", &["--no-newline"]));
        }
        for (bin, args) in candidates {
            if let Ok(out) = Command::new(bin).args(args).output() {
                if out.status.success() {
                    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if !s.is_empty() {
                        return Some(s);
                    }
                }
            }
        }
        None
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        Command::new("powershell")
            .args(["-NoProfile", "-Command", "Get-Clipboard -Raw"])
            .creation_flags(0x0800_0000)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("pbpaste")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
    }
}

async fn api_get_clipboard() -> impl IntoResponse {
    let text = tokio::task::spawn_blocking(read_system_clipboard_text)
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    Json(json!({ "ok": !text.is_empty(), "text": text }))
}

async fn api_get_apps() -> impl IntoResponse {
    let apps = tokio::task::spawn_blocking(discover_linux_apps)
        .await
        .unwrap_or_default();
    Json(json!({ "apps": apps }))
}

async fn api_get_logs(State(state): State<AppState>) -> impl IntoResponse {
    let entries = state.logs.snapshot().await;
    Json(json!({ "logs": entries }))
}

async fn api_clear_logs(State(state): State<AppState>) -> impl IntoResponse {
    state.logs.clear().await;
    Json(json!({ "ok": true }))
}

async fn api_get_core_logs(State(state): State<AppState>) -> impl IntoResponse {
    let lines = state.singbox.lock().await.core_logs_snapshot();
    Json(json!({ "lines": lines }))
}

async fn api_clear_core_logs(State(state): State<AppState>) -> impl IntoResponse {
    state.singbox.lock().await.clear_core_logs();
    Json(json!({ "ok": true }))
}

async fn api_export_save(State(state): State<AppState>) -> impl IntoResponse {
    let cfg = state.config.read().await.clone();
    let json_str = match serde_json::to_string_pretty(&cfg) {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": format!("Serialization failed: {e}") })),
            )
                .into_response();
        }
    };

    let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
    let default_dir = dirs::download_dir()
        .or_else(dirs::desktop_dir)
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| std::path::PathBuf::from("/tmp"));
    let _ = std::fs::create_dir_all(&default_dir);
    let default_path = default_dir.join(format!("xetun-backup-{ts}.json"));

    let chosen_res = tokio::task::spawn_blocking(move || -> Result<Option<std::path::PathBuf>, String> {
        #[cfg(target_os = "linux")]
        {
            let default_str = default_path.to_string_lossy().to_string();
            // Try native KDE / GTK save dialog first if available on desktop
            if let Ok(out) = Command::new("kdialog")
                .args([
                    "--getsavefilename",
                    &default_str,
                    "application/json",
                    "--title",
                    "Save Xetun Backup",
                ])
                .output()
            {
                if out.status.success() {
                    let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    return Ok(if p.is_empty() { None } else { Some(std::path::PathBuf::from(p)) });
                } else if out.status.code() == Some(1) {
                    return Ok(None); // User clicked Cancel
                }
            }
            if let Ok(out) = Command::new("zenity")
                .args([
                    "--file-selection",
                    "--save",
                    "--confirm-overwrite",
                    "--title=Save Xetun Backup",
                    &format!("--filename={default_str}"),
                ])
                .output()
            {
                if out.status.success() {
                    let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    return Ok(if p.is_empty() { None } else { Some(std::path::PathBuf::from(p)) });
                } else if out.status.code() == Some(1) {
                    return Ok(None); // User clicked Cancel
                }
            }
        }
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            let file_name = default_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("xetun-backup.json")
                .replace('\'', "''");
            let init_dir = default_path
                .parent()
                .map(|p| p.to_string_lossy().replace('\'', "''"))
                .unwrap_or_default();
            let ps = format!(
                "Add-Type -AssemblyName System.Windows.Forms; \
                 $d = New-Object System.Windows.Forms.SaveFileDialog; \
                 $d.Title = 'Save Xetun Backup'; \
                 $d.Filter = 'JSON Backup (*.json)|*.json|All Files (*.*)|*.*'; \
                 $d.InitialDirectory = '{init_dir}'; \
                 $d.FileName = '{file_name}'; \
                 if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{ Write-Output $d.FileName }} else {{ exit 1 }}"
            );
            if let Ok(out) = Command::new("powershell")
                .args(["-STA", "-NoProfile", "-Command", &ps])
                .creation_flags(0x0800_0000)
                .output()
            {
                if out.status.success() {
                    let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    return Ok(if p.is_empty() { None } else { Some(std::path::PathBuf::from(p)) });
                } else if out.status.code() == Some(1) {
                    return Ok(None);
                }
            }
        }
        Ok(Some(default_path))
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|r| r);

    match chosen_res {
        Ok(None) => Json(json!({ "ok": false, "canceled": true, "message": "Export canceled" })).into_response(),
        Ok(Some(dest)) => {
            if let Some(parent) = dest.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            match std::fs::write(&dest, json_str.as_bytes()) {
                Ok(_) => {
                    let path_str = dest.to_string_lossy().to_string();
                    Json(json!({
                        "ok": true,
                        "path": path_str,
                        "size_bytes": json_str.len(),
                        "message": format!("Backup saved to {path_str}")
                    }))
                    .into_response()
                }
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "ok": false, "error": format!("Failed writing backup: {e}") })),
                )
                    .into_response(),
            }
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

async fn api_export(State(state): State<AppState>) -> impl IntoResponse {
    let cfg = state.config.read().await.clone();
    let json_str = serde_json::to_string_pretty(&cfg).unwrap_or_default();
    (
        [
            (header::CONTENT_TYPE, "application/json"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"xetun-backup.json\"",
            ),
        ],
        json_str,
    )
}

#[derive(Deserialize)]
struct ImportReq {
    raw_json: String,
    replace: bool,
}

async fn api_import(
    State(state): State<AppState>,
    Json(body): Json<ImportReq>,
) -> impl IntoResponse {
    let parsed = {
        let cfg = state.config.read().await;
        parse_import_json(&body.raw_json, &cfg)
    };

    let (profiles, rules, format_name) = match parsed {
        Ok(res) => res,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    };

    let prof_count = profiles.len();
    let rule_count = rules.len();

    {
        let mut cfg = state.config.write().await;
        if body.replace {
            cfg.missing_target_names.clear();
            cfg.profiles = profiles;
            cfg.rules = rules;
        } else {
            let mut merged_profiles = cfg.profiles.clone();
            for mut p in profiles {
                p.color = next_available_color_with_lbs(&merged_profiles, &cfg.load_balancers, None);
                merged_profiles.push(p);
            }
            cfg.profiles = merged_profiles;
            let mut next_rules = rules;
            next_rules.extend(cfg.rules.clone());
            cfg.rules = next_rules;
        }
        normalize_config(&mut cfg);
        let _ = save_config(&cfg);
    }

    let _ = state.apply_runtime().await;
    let cfg = state.config.read().await.clone();
    Json(json!({
        "ok": true,
        "format": format_name,
        "profiles_imported": prof_count,
        "rules_imported": rule_count,
        "config": cfg
    }))
    .into_response()
}

async fn ws_events(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Query(_q): Query<HashMap<String, String>>,
) -> Response {
    ws.on_upgrade(move |socket| handle_ws(socket, state))
}

async fn handle_ws(mut socket: WebSocket, state: AppState) {
    let mut log_rx = state.logs.tx.subscribe();
    let mut state_rx = state.state_tx.subscribe();

    loop {
        tokio::select! {
            res = log_rx.recv() => {
                match res {
                    Ok(entry) => {
                        let msg = json!({ "type": "log", "entry": entry }).to_string();
                        if socket.send(Message::Text(msg)).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            res = state_rx.recv() => {
                match res {
                    Ok(st) => {
                        if socket.send(Message::Text(st.to_string())).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        let tel = state.logs.telemetry_snapshot().await;
                        let msg = json!({ "type": "telemetry", "telemetry": tel }).to_string();
                        if socket.send(Message::Text(msg)).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            msg = socket.next() => {
                match msg {
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }
        }
    }
}

async fn api_get_bypass_countries(State(state): State<AppState>) -> impl IntoResponse {
    let cfg = state.config.read().await.clone();
    let countries = crate::geo_rules::list_countries_status(&cfg);
    Json(json!({
        "ok": true,
        "repo": "chocolate4u/Iran-sing-box-rules",
        "auto_update": cfg.bypass_countries_auto_update,
        "countries": countries
    }))
}

async fn api_download_bypass_country(
    State(state): State<AppState>,
    Path(code): Path<String>,
) -> impl IntoResponse {
    let proxy_port = {
        let cfg = state.config.read().await;
        let sb_running = state.singbox.lock().await.is_running();
        if sb_running && cfg.mode != OperatingMode::Direct {
            Some(cfg.mixed_port)
        } else {
            None
        }
    };

    match crate::geo_rules::download_country_rules(&code, proxy_port).await {
        Ok(changed) => {
            let need_reload = {
                let cfg = state.config.read().await;
                changed
                    && cfg
                        .bypass_countries
                        .iter()
                        .any(|c| c.eq_ignore_ascii_case(&code))
            };
            if need_reload {
                let _ = state.apply_runtime().await;
            }
            let cfg = state.config.read().await.clone();
            let countries = crate::geo_rules::list_countries_status(&cfg);
            Json(json!({
                "ok": true,
                "changed": changed,
                "auto_update": cfg.bypass_countries_auto_update,
                "countries": countries
            }))
            .into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct ToggleBypassCountryReq {
    enabled: bool,
}

async fn api_toggle_bypass_country(
    State(state): State<AppState>,
    Path(code): Path<String>,
    Json(body): Json<ToggleBypassCountryReq>,
) -> impl IntoResponse {
    let cc = code.trim().to_ascii_lowercase();
    if crate::geo_rules::find_country_def(&cc).is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": format!("Unknown country: {cc}") })),
        )
            .into_response();
    }
    if body.enabled && !crate::geo_rules::is_country_downloaded(&cc) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Please download this country's list first before enabling." })),
        )
            .into_response();
    }

    {
        let mut cfg = state.config.write().await;
        cfg.bypass_countries.retain(|c| !c.eq_ignore_ascii_case(&cc));
        if body.enabled {
            cfg.bypass_countries.push(cc.clone());
        }
        let _ = save_config(&cfg);
    }

    let apply_res = state.apply_runtime().await;
    let cfg = state.config.read().await.clone();
    let countries = crate::geo_rules::list_countries_status(&cfg);
    Json(json!({
        "ok": apply_res.is_ok(),
        "error": apply_res.err(),
        "auto_update": cfg.bypass_countries_auto_update,
        "countries": countries,
        "config": cfg
    }))
    .into_response()
}

async fn api_delete_bypass_country(
    State(state): State<AppState>,
    Path(code): Path<String>,
) -> impl IntoResponse {
    let cc = code.trim().to_ascii_lowercase();
    let was_enabled = {
        let mut cfg = state.config.write().await;
        let before = cfg.bypass_countries.len();
        cfg.bypass_countries.retain(|c| !c.eq_ignore_ascii_case(&cc));
        let changed = cfg.bypass_countries.len() != before;
        if changed {
            let _ = save_config(&cfg);
        }
        changed
    };
    let _ = crate::geo_rules::delete_country_rules(&cc);
    if was_enabled {
        let _ = state.apply_runtime().await;
    }
    let cfg = state.config.read().await.clone();
    let countries = crate::geo_rules::list_countries_status(&cfg);
    Json(json!({
        "ok": true,
        "auto_update": cfg.bypass_countries_auto_update,
        "countries": countries,
        "config": cfg
    }))
}

#[derive(Deserialize)]
struct BypassSettingsReq {
    auto_update: bool,
}

async fn api_save_bypass_settings(
    State(state): State<AppState>,
    Json(body): Json<BypassSettingsReq>,
) -> impl IntoResponse {
    let cfg = {
        let mut cfg = state.config.write().await;
        cfg.bypass_countries_auto_update = body.auto_update;
        let _ = save_config(&cfg);
        cfg.clone()
    };
    Json(json!({
        "ok": true,
        "auto_update": cfg.bypass_countries_auto_update
    }))
}

#[derive(Deserialize)]
#[allow(dead_code)]
struct WindowsElevateReq {
    mode: Option<OperatingMode>,
    active_proxy_id: Option<String>,
    auto_switch_tun: Option<bool>,
}

async fn api_windows_elevate(
    State(state): State<AppState>,
    Json(body): Json<WindowsElevateReq>,
) -> impl IntoResponse {
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (state, body);
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Windows elevation is only supported on Windows." })),
        )
            .into_response()
    }

    #[cfg(target_os = "windows")]
    {
        // Snapshot previous config so we can cleanly restore it if the user clicks "No" on UAC
        let prev_cfg = state.config.read().await.clone();
        {
            let mut cfg = state.config.write().await;
            if let Some(m) = body.mode {
                cfg.mode = m;
            }
            if let Some(pid) = body.active_proxy_id {
                cfg.active_proxy_id = pid;
            }
            if let Some(t) = body.auto_switch_tun {
                cfg.auto_switch_tun = t;
            }
            normalize_config(&mut cfg);
            let _ = save_config(&cfg);
        }

        let exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                let mut cfg = state.config.write().await;
                *cfg = prev_cfg;
                let _ = save_config(&cfg);
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "ok": false, "error": format!("Cannot locate xetun.exe: {e}") })),
                )
                    .into_response();
            }
        };

        let dir_str = exe
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let exe_str = exe.to_string_lossy().to_string();

        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteW(
                hwnd: isize,
                lp_operation: *const u16,
                lp_file: *const u16,
                lp_parameters: *const u16,
                lp_directory: *const u16,
                n_show_cmd: i32,
            ) -> isize;
        }
        let to_wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
        let verb = to_wide("runas");
        let file = to_wide(&exe_str);
        let params = to_wide("--elevated-relaunch");
        let dir = to_wide(&dir_str);

        let rc = unsafe {
            ShellExecuteW(
                0,
                verb.as_ptr(),
                file.as_ptr(),
                params.as_ptr(),
                dir.as_ptr(),
                1, // SW_SHOWNORMAL
            )
        };

        if rc <= 32 {
            // User canceled UAC or elevation failed — restore previous config and keep running!
            let mut cfg = state.config.write().await;
            *cfg = prev_cfg;
            let _ = save_config(&cfg);
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "ok": false,
                    "error": "Administrator elevation was canceled.",
                    "config": cfg.clone()
                })),
            )
                .into_response();
        }

        // UAC succeeded and elevated xetun.exe is starting (--elevated-relaunch waits for our lock).
        // Cleanly stop sing-box, close UI, remove daemon.json, and exit so elevated instance takes over!
        let exit_state = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(120)).await;
            {
                let mut sb = exit_state.singbox.lock().await;
                sb.stop();
            }
            if let Some(ui_pid) = *exit_state.ui_pid.lock().await {
                use std::os::windows::process::CommandExt;
                let _ = Command::new("taskkill")
                    .args(["/PID", &ui_pid.to_string(), "/F"])
                    .creation_flags(0x0800_0000)
                    .output();
            }
            apply_system_proxy(false, 10808);
            let _ = std::fs::remove_file(daemon_info_path());
            std::process::exit(0);
        });

        Json(json!({ "ok": true, "restarting_as_admin": true })).into_response()
    }
}

#[allow(dead_code)]
fn _check_gen(cfg: &XetunConfig) -> Result<Value, String> {
    generate_singbox_config(cfg)
}
