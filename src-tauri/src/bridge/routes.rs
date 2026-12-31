use super::hosts::HostCoordinator;
use super::providers::{self, SUPPORTED_PROXY_APPS};
use super::security::{enforce_security, require_scope, BridgeSecurityContext};
use super::types::{
    BridgeError, BridgeScope, CapabilitiesResponse, HealthResponse, HostAckRequest,
    HostAckResponse, HostRegisterRequest, HostRegisterResponse, QuotaRequest, SetModeRequest,
    SetRouteRequest, SetStackMemberRequest, SwitchRequest, BRIDGE_PROTOCOL_VERSION,
    BRIDGE_SERVICE,
};
use crate::app_config::AppType;
use crate::dsh_plugins::{
    self, DshAlignRequest, DshIsolationError, DshPluginSyncRequest, DshProfileActionRequest,
};
use crate::services::agy_account::AgyAccountManager;
use crate::services::codebuddy_account::CodebuddyAccountManager;
use crate::store::AppState;
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::HeaderMap,
    middleware,
    response::sse::{Event, KeepAlive, Sse},
    routing::{get, post},
    Json, Router,
};
use futures::stream::Stream;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::convert::Infallible;
use std::path::{Path as StdPath, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast::error::RecvError, watch, Mutex};

const MAX_BODY_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub struct BridgeAppContext {
    pub app_state: AppState,
    pub agy_accounts: Option<Arc<AgyAccountManager>>,
    pub codebuddy_accounts: Option<Arc<CodebuddyAccountManager>>,
    pub dsh_home: Option<PathBuf>,
    pub hosts: Arc<HostCoordinator>,
    pub write_lock: Arc<Mutex<()>>,
    pub scopes: Arc<Vec<BridgeScope>>,
    pub prepare_timeout_ms: u64,
    pub started_at: Instant,
    pub shutdown: watch::Receiver<bool>,
}

fn parse_json_body<T: DeserializeOwned>(body: &Bytes, rev: u64) -> Result<T, BridgeError> {
    serde_json::from_slice(body).map_err(|err| {
        BridgeError::invalid_request(
            format!("Invalid JSON payload: {}", providers::sanitize_bridge_text(&err.to_string())),
            rev,
        )
    })
}

fn redact_path_variant(text: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return text.to_string();
    }
    #[cfg(windows)]
    {
        let needle_chars: Vec<char> = needle.chars().flat_map(|c| c.to_lowercase()).collect();
        if needle_chars.is_empty() {
            return text.to_string();
        }
        let chars: Vec<(usize, char)> = text.char_indices().collect();
        let mut out = String::with_capacity(text.len());
        let mut i = 0;
        let mut last = 0;
        while i < chars.len() {
            let mut matched = true;
            let mut j = i;
            let mut k = 0;
            while k < needle_chars.len() {
                if j >= chars.len() {
                    matched = false;
                    break;
                }
                for nc in chars[j].1.to_lowercase() {
                    if k >= needle_chars.len() || nc != needle_chars[k] {
                        matched = false;
                        break;
                    }
                    k += 1;
                }
                if !matched {
                    break;
                }
                j += 1;
            }
            if matched && k == needle_chars.len() {
                out.push_str(&text[last..chars[i].0]);
                out.push_str(replacement);
                last = if j < chars.len() { chars[j].0 } else { text.len() };
                i = j;
            } else {
                i += 1;
            }
        }
        out.push_str(&text[last..]);
        out
    }
    #[cfg(not(windows))]
    {
        text.replace(needle, replacement)
    }
}

fn push_path_variants(variants: &mut Vec<String>, raw: &str) {
    if raw.is_empty() {
        return;
    }
    let trimmed = raw.trim_end_matches(['/', '\\']);
    let base = if trimmed.is_empty() || (trimmed.len() == 2 && trimmed.ends_with(':')) {
        raw.to_string()
    } else {
        trimmed.to_string()
    };
    let stripped = if let Some(rest) = base.strip_prefix(r"\\?\UNC\") {
        Some(format!(r"\\{rest}"))
    } else if let Some(rest) = base.strip_prefix(r"\\?\") {
        Some(rest.to_string())
    } else if let Some(rest) = base.strip_prefix("//?/UNC/") {
        Some(format!("//{rest}"))
    } else {
        base.strip_prefix("//?/").map(str::to_string)
    };
    for item in std::iter::once(base).chain(stripped) {
        if !item.is_empty() {
            let fwd = item.replace('\\', "/");
            let bwd = item.replace('/', "\\");
            variants.push(item);
            variants.push(fwd);
            variants.push(bwd);
        }
    }
}

fn scrub_dsh_message(msg: &str, dsh_home: &StdPath) -> String {
    let mut variants = Vec::new();
    push_path_variants(&mut variants, &dsh_home.to_string_lossy());
    if let Ok(canon) = std::fs::canonicalize(dsh_home) {
        push_path_variants(&mut variants, &canon.to_string_lossy());
    }
    variants.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    variants.dedup();
    let mut redacted = msg.to_string();
    for variant in &variants {
        redacted = redact_path_variant(&redacted, variant, "<dsh_home>");
    }
    providers::sanitize_bridge_text(&redacted)
}

fn map_dsh_error(err: DshIsolationError, dsh_home: &StdPath, rev: u64) -> BridgeError {
    match err {
        DshIsolationError::ReadOnlyProfile(msg) => {
            BridgeError::read_only_profile(scrub_dsh_message(&msg, dsh_home), rev)
        }
        DshIsolationError::DisallowedPlugin(msg) => {
            BridgeError::disallowed_plugin(scrub_dsh_message(&msg, dsh_home), rev)
        }
        DshIsolationError::ProfileDiverged(msg) => {
            BridgeError::profile_diverged(scrub_dsh_message(&msg, dsh_home), rev)
        }
        DshIsolationError::LockBusy(_) => BridgeError::switch_in_progress(rev),
        DshIsolationError::InvalidRequest(msg) => {
            BridgeError::invalid_request(scrub_dsh_message(&msg, dsh_home), rev)
        }
        DshIsolationError::Internal(msg) => {
            log::warn!(
                "[bridge] DSH isolation internal error: {}",
                scrub_dsh_message(&msg, dsh_home)
            );
            BridgeError::internal("Internal bridge error.", rev)
        }
    }
}

impl BridgeAppContext {
    fn revision(&self) -> u64 {
        self.hosts.current_revision()
    }

    fn check_scope(&self, scope: BridgeScope) -> Result<(), BridgeError> {
        require_scope(&self.scopes, scope, self.revision())
    }

    fn dsh_home(&self) -> PathBuf {
        self.dsh_home
            .clone()
            .unwrap_or_else(crate::dsh_config::data_dir)
    }
}

pub fn build_router(ctx: BridgeAppContext, security: BridgeSecurityContext) -> Router {
    Router::new()
        .route("/v1/health", get(handle_health))
        .route("/v1/capabilities", get(handle_capabilities))
        .route("/v1/hosts/register", post(handle_host_register))
        .route("/v1/hosts/:id/ack", post(handle_host_ack))
        .route("/v1/events", get(handle_events))
        .route("/v1/apps/:app/providers", get(handle_list_providers))
        .route("/v1/apps/:app/mode", get(handle_get_mode).post(handle_set_mode))
        .route("/v1/apps/:app/switch", post(handle_switch))
        .route("/v1/apps/:app/route", post(handle_set_route))
        .route("/v1/apps/:app/stack", get(handle_get_stack))
        .route("/v1/apps/:app/stack/members", post(handle_set_stack_member))
        .route("/v1/apps/:app/quota", post(handle_quota))
        .route("/v1/proxy/status", get(handle_proxy_status))
        .route(
            "/v1/dsh/profiles",
            get(handle_dsh_list_profiles).post(handle_dsh_manage_profile),
        )
        .route("/v1/dsh/align", post(handle_dsh_align))
        .route("/v1/dsh/plugins", get(handle_dsh_list_plugins))
        .route("/v1/dsh/plugins/sync", post(handle_dsh_sync_plugins))
        .with_state(ctx)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(security, enforce_security))
}

async fn handle_health(State(ctx): State<BridgeAppContext>) -> Result<Json<HealthResponse>, BridgeError> {
    ctx.check_scope(BridgeScope::Read)?;
    Ok(Json(HealthResponse {
        status: "ok",
        service: BRIDGE_SERVICE,
        version: BRIDGE_PROTOCOL_VERSION,
        revision: ctx.revision(),
        pid: std::process::id(),
        uptime_ms: ctx.started_at.elapsed().as_millis() as u64,
        lock_busy: ctx.write_lock.try_lock().is_err(),
    }))
}

async fn handle_capabilities(
    State(ctx): State<BridgeAppContext>,
) -> Result<Json<CapabilitiesResponse>, BridgeError> {
    ctx.check_scope(BridgeScope::Read)?;
    let apps = AppType::all()
        .map(|app| app.as_str().to_string())
        .collect::<Vec<_>>();
    Ok(Json(CapabilitiesResponse {
        protocol_version: BRIDGE_PROTOCOL_VERSION,
        scopes: (*ctx.scopes).clone(),
        apps,
        proxy_supported_apps: SUPPORTED_PROXY_APPS.iter().map(|s| (*s).to_string()).collect(),
        dsh_available: true,
        dsh_endpoints: true,
        revision: ctx.revision(),
    }))
}

async fn handle_host_register(
    State(ctx): State<BridgeAppContext>,
    body: Bytes,
) -> Result<Json<HostRegisterResponse>, BridgeError> {
    ctx.check_scope(BridgeScope::Read)?;
    let req: HostRegisterRequest = parse_json_body(&body, ctx.revision())?;
    let can_ack = ctx.scopes.contains(&BridgeScope::Switch);
    let res = ctx.hosts.register(req, can_ack)?;
    Ok(Json(res))
}

async fn handle_host_ack(
    State(ctx): State<BridgeAppContext>,
    Path(host_id): Path<String>,
    body: Bytes,
) -> Result<Json<HostAckResponse>, BridgeError> {
    ctx.check_scope(BridgeScope::Switch)?;
    let req: HostAckRequest = parse_json_body(&body, ctx.revision())?;
    let rev = ctx.hosts.ack(&host_id, req)?;
    Ok(Json(HostAckResponse { ok: true, revision: rev }))
}

#[derive(Debug, Deserialize)]
struct EventsQuery {
    #[serde(default)]
    host_id: Option<String>,
    #[serde(default)]
    since_revision: Option<u64>,
}

async fn handle_events(
    State(ctx): State<BridgeAppContext>,
    headers: HeaderMap,
    Query(query): Query<EventsQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, BridgeError> {
    ctx.check_scope(BridgeScope::Read)?;
    let last_event_id = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    let since = last_event_id.or(query.since_revision);

    let (replay, gap, mut rx, guard) = ctx.hosts.subscribe(query.host_id, since);
    let last_replayed = replay.last().map(|e| e.revision).unwrap_or(0);
    let current_rev = ctx.revision();
    let mut shutdown = ctx.shutdown.clone();

    let stream = async_stream::stream! {
        let _guard = guard;
        if *shutdown.borrow_and_update() {
            return;
        }
        if gap {
            let payload = json!({ "revision": current_rev, "gap": true });
            if let Ok(data) = serde_json::to_string(&payload) {
                yield Ok(Event::default().id(current_rev.to_string()).event("resync").data(data));
            }
        }
        for item in replay {
            if let Ok(data) = serde_json::to_string(&item.data) {
                yield Ok(Event::default().id(item.revision.to_string()).event(item.event).data(data));
            }
        }
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                msg = rx.recv() => match msg {
                    Ok(item) => {
                        if item.revision <= last_replayed {
                            continue;
                        }
                        if let Ok(data) = serde_json::to_string(&item.data) {
                            yield Ok(Event::default().id(item.revision.to_string()).event(item.event).data(data));
                        }
                    }
                    Err(RecvError::Lagged(_)) => {
                        let rev = ctx.revision();
                        let payload = json!({ "revision": rev, "gap": true });
                        if let Ok(data) = serde_json::to_string(&payload) {
                            yield Ok(Event::default().id(rev.to_string()).event("resync").data(data));
                        }
                    }
                    Err(RecvError::Closed) => break,
                }
            }
        }
    };

    Ok(Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    ))
}

async fn handle_list_providers(
    State(ctx): State<BridgeAppContext>,
    Path(app_raw): Path<String>,
) -> Result<Json<super::types::ProvidersResponse>, BridgeError> {
    ctx.check_scope(BridgeScope::Read)?;
    let rev = ctx.revision();
    let app = providers::parse_app(&app_raw, rev)?;
    let res = providers::list_providers(
        &ctx.app_state,
        ctx.agy_accounts.as_deref(),
        ctx.codebuddy_accounts.as_deref(),
        &app,
        rev,
    )
    .await?;
    Ok(Json(res))
}

async fn handle_get_mode(
    State(ctx): State<BridgeAppContext>,
    Path(app_raw): Path<String>,
) -> Result<Json<super::types::AppModeResponse>, BridgeError> {
    ctx.check_scope(BridgeScope::Read)?;
    let rev = ctx.revision();
    let app = providers::parse_app(&app_raw, rev)?;
    let res = providers::get_mode(
        &ctx.app_state,
        ctx.codebuddy_accounts.as_deref(),
        &app,
        rev,
    )
    .await?;
    Ok(Json(res))
}

async fn handle_set_mode(
    State(ctx): State<BridgeAppContext>,
    Path(app_raw): Path<String>,
    body: Bytes,
) -> Result<Json<super::types::AppModeResponse>, BridgeError> {
    ctx.check_scope(BridgeScope::Switch)?;
    let rev = ctx.revision();
    let app = providers::parse_app(&app_raw, rev)?;
    let req: SetModeRequest = parse_json_body(&body, rev)?;
    let _lock = ctx
        .write_lock
        .try_lock()
        .map_err(|_| BridgeError::switch_in_progress(rev))?;
    let res = providers::set_mode(&ctx.app_state, &ctx.hosts, &app, req).await?;
    Ok(Json(res))
}

async fn handle_switch(
    State(ctx): State<BridgeAppContext>,
    Path(app_raw): Path<String>,
    body: Bytes,
) -> Result<Json<super::types::SwitchResponse>, BridgeError> {
    ctx.check_scope(BridgeScope::Switch)?;
    let rev = ctx.revision();
    let app = providers::parse_app(&app_raw, rev)?;
    let req: SwitchRequest = parse_json_body(&body, rev)?;
    let _lock = ctx
        .write_lock
        .try_lock()
        .map_err(|_| BridgeError::switch_in_progress(rev))?;
    let res = providers::switch_direct(
        &ctx.app_state,
        ctx.agy_accounts.clone(),
        ctx.codebuddy_accounts.clone(),
        &ctx.hosts,
        ctx.prepare_timeout_ms,
        &app,
        &req.provider_id,
        req.force,
    )
    .await?;
    Ok(Json(res))
}

async fn handle_set_route(
    State(ctx): State<BridgeAppContext>,
    Path(app_raw): Path<String>,
    body: Bytes,
) -> Result<Json<super::types::SetRouteResponse>, BridgeError> {
    ctx.check_scope(BridgeScope::Switch)?;
    let rev = ctx.revision();
    let app = providers::parse_app(&app_raw, rev)?;
    let req: SetRouteRequest = parse_json_body(&body, rev)?;
    let _lock = ctx
        .write_lock
        .try_lock()
        .map_err(|_| BridgeError::switch_in_progress(rev))?;
    let res = providers::set_route(&ctx.app_state, &ctx.hosts, &app, req).await?;
    Ok(Json(res))
}

async fn handle_get_stack(
    State(ctx): State<BridgeAppContext>,
    Path(app_raw): Path<String>,
) -> Result<Json<serde_json::Value>, BridgeError> {
    ctx.check_scope(BridgeScope::Read)?;
    let rev = ctx.revision();
    let app = providers::parse_app(&app_raw, rev)?;
    let res = providers::get_stack(&ctx.app_state, &app, rev).await?;
    Ok(Json(res))
}

async fn handle_set_stack_member(
    State(ctx): State<BridgeAppContext>,
    Path(app_raw): Path<String>,
    body: Bytes,
) -> Result<Json<super::types::StackMemberResponse>, BridgeError> {
    ctx.check_scope(BridgeScope::Switch)?;
    let rev = ctx.revision();
    let app = providers::parse_app(&app_raw, rev)?;
    let req: SetStackMemberRequest = parse_json_body(&body, rev)?;
    let _lock = ctx
        .write_lock
        .try_lock()
        .map_err(|_| BridgeError::switch_in_progress(rev))?;
    let res = providers::set_stack_member(&ctx.app_state, &ctx.hosts, &app, req).await?;
    Ok(Json(res))
}

async fn handle_quota(
    State(ctx): State<BridgeAppContext>,
    Path(app_raw): Path<String>,
    body: Bytes,
) -> Result<Json<super::types::QuotaResponse>, BridgeError> {
    ctx.check_scope(BridgeScope::Read)?;
    let rev = ctx.revision();
    let app = providers::parse_app(&app_raw, rev)?;
    let req: QuotaRequest = parse_json_body(&body, rev)?;
    let res = providers::get_quota(
        &ctx.app_state,
        ctx.agy_accounts.as_deref(),
        ctx.codebuddy_accounts.as_deref(),
        &app,
        req.provider_id.as_deref(),
        req.lang.as_deref(),
        req.force,
        rev,
    )
    .await?;
    Ok(Json(res))
}

async fn handle_proxy_status(
    State(ctx): State<BridgeAppContext>,
) -> Result<Json<super::types::ProxyStatusResponse>, BridgeError> {
    ctx.check_scope(BridgeScope::Read)?;
    let res = providers::get_proxy_status(&ctx.app_state, ctx.revision()).await?;
    Ok(Json(res))
}

#[derive(Debug, Deserialize)]
struct DshPluginsQuery {
    #[serde(default)]
    target_profile: Option<String>,
}

async fn handle_dsh_list_profiles(
    State(ctx): State<BridgeAppContext>,
) -> Result<Json<Value>, BridgeError> {
    ctx.check_scope(BridgeScope::Read)?;
    let rev = ctx.revision();
    let dsh_home = ctx.dsh_home();
    let home_for_task = dsh_home.clone();
    let res = tokio::task::spawn_blocking(move || dsh_plugins::list_profiles_in(&home_for_task))
        .await
        .map_err(|err| {
            log::error!("[bridge] DSH list_profiles task panicked or failed: {err}");
            BridgeError::internal("Internal bridge error.", rev)
        })?
        .map_err(|err| map_dsh_error(err, &dsh_home, rev))?;
    Ok(Json(json!({
        "profiles": res.profiles,
        "active_profile": res.active_profile,
        "diverged": res.diverged,
        "revision": rev,
    })))
}

async fn handle_dsh_manage_profile(
    State(ctx): State<BridgeAppContext>,
    body: Bytes,
) -> Result<Json<Value>, BridgeError> {
    ctx.check_scope(BridgeScope::Switch)?;
    let rev = ctx.revision();
    let req: DshProfileActionRequest = parse_json_body(&body, rev)?;
    let _lock = ctx
        .write_lock
        .try_lock()
        .map_err(|_| BridgeError::switch_in_progress(rev))?;
    let action = req.action.trim().to_ascii_lowercase();
    let dsh_home = ctx.dsh_home();
    let home_for_task = dsh_home.clone();
    let (before_active, res) = tokio::task::spawn_blocking(move || {
        let before = dsh_plugins::list_profiles_in(&home_for_task)
            .ok()
            .map(|p| p.active_profile);
        let updated = dsh_plugins::manage_profile_in(&home_for_task, req)?;
        Ok::<_, DshIsolationError>((before, updated))
    })
    .await
    .map_err(|err| {
        log::error!("[bridge] DSH manage_profile task panicked or failed: {err}");
        BridgeError::internal("Internal bridge error.", rev)
    })?
    .map_err(|err| map_dsh_error(err, &dsh_home, rev))?;

    let final_rev = if action == "switch" || before_active.as_deref() != Some(res.active_profile.as_str()) {
        ctx.hosts
            .emit(
                "dsh.profile_switched",
                json!({
                    "from_profile": before_active,
                    "to_profile": res.active_profile,
                }),
            )
            .revision
    } else if action == "create" {
        ctx.hosts
            .emit(
                "config.changed",
                json!({
                    "app": "dsh",
                    "action": "create_profile",
                }),
            )
            .revision
    } else {
        ctx.revision()
    };

    Ok(Json(json!({
        "profiles": res.profiles,
        "active_profile": res.active_profile,
        "diverged": res.diverged,
        "revision": final_rev,
    })))
}

async fn handle_dsh_align(
    State(ctx): State<BridgeAppContext>,
    body: Bytes,
) -> Result<Json<Value>, BridgeError> {
    ctx.check_scope(BridgeScope::Switch)?;
    let rev = ctx.revision();
    let req: DshAlignRequest = if body.iter().all(u8::is_ascii_whitespace) {
        DshAlignRequest::default()
    } else {
        parse_json_body(&body, rev)?
    };
    let _lock = ctx
        .write_lock
        .try_lock()
        .map_err(|_| BridgeError::switch_in_progress(rev))?;
    let dsh_home = ctx.dsh_home();
    let home_for_task = dsh_home.clone();
    let res = tokio::task::spawn_blocking(move || dsh_plugins::align_profiles_in(&home_for_task, req))
        .await
        .map_err(|err| {
            log::error!("[bridge] DSH align_profiles task panicked or failed: {err}");
            BridgeError::internal("Internal bridge error.", rev)
        })?
        .map_err(|err| map_dsh_error(err, &dsh_home, rev))?;
    let final_rev = if !res.dry_run && !res.updated_profiles.is_empty() {
        ctx.hosts
            .emit(
                "config.changed",
                json!({
                    "app": "dsh",
                    "action": "align_profiles",
                    "updated_profiles": res.updated_profiles,
                }),
            )
            .revision
    } else {
        ctx.revision()
    };
    Ok(Json(json!({
        "dry_run": res.dry_run,
        "aligned_providers": res.aligned_providers,
        "updated_profiles": res.updated_profiles,
        "skipped_read_only": res.skipped_read_only,
        "revision": final_rev,
    })))
}

async fn handle_dsh_list_plugins(
    State(ctx): State<BridgeAppContext>,
    Query(query): Query<DshPluginsQuery>,
) -> Result<Json<Value>, BridgeError> {
    ctx.check_scope(BridgeScope::Read)?;
    let rev = ctx.revision();
    let target = query.target_profile.unwrap_or_else(|| dsh_plugins::ACP_PROFILE.to_string());
    let dsh_home = ctx.dsh_home();
    let home_for_task = dsh_home.clone();
    let res = tokio::task::spawn_blocking(move || dsh_plugins::list_plugins_in(&home_for_task, &target))
        .await
        .map_err(|err| {
            log::error!("[bridge] DSH list_plugins task panicked or failed: {err}");
            BridgeError::internal("Internal bridge error.", rev)
        })?
        .map_err(|err| map_dsh_error(err, &dsh_home, rev))?;
    Ok(Json(json!({
        "source_profile": res.source_profile,
        "target_profile": res.target_profile,
        "plugins": res.plugins,
        "revision": rev,
    })))
}

async fn handle_dsh_sync_plugins(
    State(ctx): State<BridgeAppContext>,
    body: Bytes,
) -> Result<Json<Value>, BridgeError> {
    ctx.check_scope(BridgeScope::Plugins)?;
    let rev = ctx.revision();
    let req: DshPluginSyncRequest = parse_json_body(&body, rev)?;
    let _lock = ctx
        .write_lock
        .try_lock()
        .map_err(|_| BridgeError::switch_in_progress(rev))?;
    let dsh_home = ctx.dsh_home();
    let home_for_task = dsh_home.clone();
    let res = tokio::task::spawn_blocking(move || dsh_plugins::sync_plugins_in(&home_for_task, req))
        .await
        .map_err(|err| {
            log::error!("[bridge] DSH sync_plugins task panicked or failed: {err}");
            BridgeError::internal("Internal bridge error.", rev)
        })?
        .map_err(|err| map_dsh_error(err, &dsh_home, rev))?;

    let final_rev = if res.added.is_empty() && res.removed.is_empty() {
        ctx.revision()
    } else {
        ctx.hosts
            .emit(
                "dsh.plugins_changed",
                json!({
                    "profile": res.profile,
                    "added": res.added,
                    "removed": res.removed,
                    "skipped": res.skipped,
                }),
            )
            .revision
    };

    Ok(Json(json!({
        "profile": res.profile,
        "added": res.added,
        "removed": res.removed,
        "skipped": res.skipped,
        "revision": final_rev,
    })))
}
