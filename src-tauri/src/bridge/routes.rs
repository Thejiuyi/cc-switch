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
use crate::services::agy_account::AgyAccountManager;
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
use serde_json::json;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast::error::RecvError, watch, Mutex};

const MAX_BODY_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub struct BridgeAppContext {
    pub app_state: AppState,
    pub agy_accounts: Option<Arc<AgyAccountManager>>,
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

impl BridgeAppContext {
    fn revision(&self) -> u64 {
        self.hosts.current_revision()
    }

    fn check_scope(&self, scope: BridgeScope) -> Result<(), BridgeError> {
        require_scope(&self.scopes, scope, self.revision())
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
        dsh_available: false,
        dsh_endpoints: false,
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
    let res = providers::list_providers(&ctx.app_state, ctx.agy_accounts.as_deref(), &app, rev).await?;
    Ok(Json(res))
}

async fn handle_get_mode(
    State(ctx): State<BridgeAppContext>,
    Path(app_raw): Path<String>,
) -> Result<Json<super::types::AppModeResponse>, BridgeError> {
    ctx.check_scope(BridgeScope::Read)?;
    let rev = ctx.revision();
    let app = providers::parse_app(&app_raw, rev)?;
    let res = providers::get_mode(&ctx.app_state, &app, rev)?;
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
        &app,
        req.provider_id.as_deref(),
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
