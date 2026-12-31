use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const BRIDGE_SERVICE: &str = "cc-switch-bridge";
pub const BRIDGE_PROTOCOL_VERSION: u32 = 1;
pub const MIN_PREPARE_TIMEOUT_MS: u64 = 2000;
pub const MAX_PREPARE_TIMEOUT_MS: u64 = 3000;
pub const DEFAULT_PREPARE_TIMEOUT_MS: u64 = 2500;
pub const DEFAULT_HEARTBEAT_INTERVAL_MS: u64 = 15000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BridgeScope {
    Read,
    Switch,
    Plugins,
}

impl BridgeScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Switch => "switch",
            Self::Plugins => "plugins",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BridgeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_bridge_scopes")]
    pub scopes: Vec<BridgeScope>,
    #[serde(default = "default_prepare_timeout_ms")]
    pub prepare_timeout_ms: u64,
}

fn default_bridge_scopes() -> Vec<BridgeScope> {
    vec![BridgeScope::Read, BridgeScope::Switch]
}

fn default_prepare_timeout_ms() -> u64 {
    DEFAULT_PREPARE_TIMEOUT_MS
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            scopes: default_bridge_scopes(),
            prepare_timeout_ms: DEFAULT_PREPARE_TIMEOUT_MS,
        }
    }
}

impl BridgeConfig {
    pub fn effective_prepare_timeout_ms(&self) -> u64 {
        self.prepare_timeout_ms
            .clamp(MIN_PREPARE_TIMEOUT_MS, MAX_PREPARE_TIMEOUT_MS)
    }

    pub fn validate_and_normalize(&mut self) -> Result<(), crate::error::AppError> {
        let mut dedup = Vec::with_capacity(self.scopes.len());
        for scope in &self.scopes {
            if !dedup.contains(scope) {
                dedup.push(*scope);
            }
        }
        self.scopes = dedup;
        self.prepare_timeout_ms = self.effective_prepare_timeout_ms();
        if self.enabled && self.scopes.is_empty() {
            return Err(crate::error::AppError::Config(
                "Local Bridge requires at least one scope when enabled.".into(),
            ));
        }
        Ok(())
    }

    pub fn has_scope(&self, scope: BridgeScope) -> bool {
        self.scopes.contains(&scope)
    }
}

/// Discovery file written atomically to `~/.cc-switch/bridge.json`.
/// Never serialized to frontend RPCs or logs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeDiscoveryFile {
    pub version: u32,
    pub service: String,
    pub pid: u32,
    pub started_at: String,
    pub base_url: String,
    pub token: String,
    pub scopes: Vec<BridgeScope>,
}

/// Safe bridge status exposed to the Tauri frontend (NEVER includes the bearer token).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BridgeStatus {
    pub enabled: bool,
    pub running: bool,
    pub base_url: Option<String>,
    pub scopes: Vec<BridgeScope>,
    pub revision: u64,
    pub registered_hosts: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct BridgeErrorBody {
    pub error: BridgeErrorDetail,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BridgeErrorDetail {
    pub code: &'static str,
    pub message: String,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

#[derive(Debug, Clone)]
pub struct BridgeError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub retryable: bool,
    pub details: Option<Value>,
    pub revision: u64,
}

impl BridgeError {
    pub fn new(
        status: StatusCode,
        code: &'static str,
        message: impl Into<String>,
        retryable: bool,
        revision: u64,
    ) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retryable,
            details: None,
            revision,
        }
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn invalid_request(message: impl Into<String>, revision: u64) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "INVALID_REQUEST", message, false, revision)
    }

    pub fn unauthorized(revision: u64) -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "UNAUTHORIZED",
            "Missing or invalid Bearer token.",
            false,
            revision,
        )
    }

    pub fn origin_rejected(revision: u64) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "ORIGIN_REJECTED",
            "Requests containing an Origin header are rejected.",
            false,
            revision,
        )
    }

    pub fn host_rejected(revision: u64) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "HOST_REJECTED",
            "Host header does not match the loopback bridge authority.",
            false,
            revision,
        )
    }

    pub fn scope_denied(scope: BridgeScope, revision: u64) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "SCOPE_DENIED",
            format!("Bridge token does not grant required scope '{}'.", scope.as_str()),
            false,
            revision,
        )
    }

    pub fn official_blocked_by_proxy(message: impl Into<String>, revision: u64) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "OFFICIAL_BLOCKED_BY_PROXY",
            message,
            false,
            revision,
        )
    }

    pub fn mode_conflict(message: impl Into<String>, revision: u64) -> Self {
        Self::new(StatusCode::CONFLICT, "MODE_CONFLICT", message, false, revision)
    }

    pub fn host_busy(message: impl Into<String>, revision: u64) -> Self {
        Self::new(StatusCode::CONFLICT, "HOST_BUSY", message, true, revision)
    }

    pub fn profile_diverged(message: impl Into<String>, revision: u64) -> Self {
        Self::new(StatusCode::CONFLICT, "PROFILE_DIVERGED", message, false, revision)
    }

    #[allow(dead_code)]
    pub fn revision_conflict(message: impl Into<String>, revision: u64) -> Self {
        Self::new(StatusCode::CONFLICT, "REVISION_CONFLICT", message, true, revision)
    }

    pub fn protocol_mismatch(message: impl Into<String>, revision: u64) -> Self {
        Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "PROTOCOL_MISMATCH",
            message,
            false,
            revision,
        )
    }

    pub fn disallowed_plugin(message: impl Into<String>, revision: u64) -> Self {
        Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "DISALLOWED_PLUGIN",
            message,
            false,
            revision,
        )
    }

    pub fn read_only_profile(message: impl Into<String>, revision: u64) -> Self {
        Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "READ_ONLY_PROFILE",
            message,
            false,
            revision,
        )
    }

    pub fn switch_in_progress(revision: u64) -> Self {
        Self::new(
            StatusCode::LOCKED,
            "SWITCH_IN_PROGRESS",
            "Another switch operation holds the write lock.",
            true,
            revision,
        )
    }

    pub fn internal(message: impl Into<String>, revision: u64) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            message,
            false,
            revision,
        )
    }

    #[allow(dead_code)]
    pub fn unavailable(message: impl Into<String>, revision: u64) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "BRIDGE_UNAVAILABLE",
            message,
            true,
            revision,
        )
    }
}

impl IntoResponse for BridgeError {
    fn into_response(self) -> Response {
        let body = BridgeErrorBody {
            error: BridgeErrorDetail {
                code: self.code,
                message: self.message,
                retryable: self.retryable,
                details: self.details,
            },
            revision: self.revision,
        };
        (self.status, Json(body)).into_response()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub service: &'static str,
    pub version: u32,
    pub revision: u64,
    pub pid: u32,
    pub uptime_ms: u64,
    pub lock_busy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilitiesResponse {
    pub protocol_version: u32,
    pub scopes: Vec<BridgeScope>,
    pub apps: Vec<String>,
    pub proxy_supported_apps: Vec<String>,
    pub dsh_available: bool,
    pub dsh_endpoints: bool,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderCapabilities {
    pub can_direct: bool,
    pub can_route: bool,
    pub can_stack: bool,
    pub requires_routing: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderItemState {
    pub is_direct_current: bool,
    pub is_route_target: bool,
    pub in_stack: bool,
    pub stack_published: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unpublished_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderItem {
    pub id: String,
    pub label: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_masked: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wire_protocol: Option<String>,
    pub capabilities: ProviderCapabilities,
    pub state: ProviderItemState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvidersResponse {
    pub app: String,
    pub mode: String,
    pub providers: Vec<ProviderItem>,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppModeResponse {
    pub app: String,
    pub mode: String,
    pub attached: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direct_provider_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_provider_id: Option<String>,
    pub supports_route: bool,
    pub supports_stack: bool,
    pub additive: bool,
    pub revision: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SetModeRequest {
    pub mode: String,
    #[serde(default)]
    pub route_provider_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SwitchRequest {
    pub provider_id: String,
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SwitchResponse {
    pub switch_id: String,
    pub app: String,
    pub active_provider_id: String,
    pub revision: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SetRouteRequest {
    pub provider_id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SetRouteResponse {
    pub app: String,
    pub kind: String,
    pub route_provider_id: String,
    pub client_config_changed: bool,
    pub revision: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SetStackMemberRequest {
    pub provider_id: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct StackMemberResponse {
    pub app: String,
    pub provider_id: String,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
    pub revision: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct QuotaRequest {
    #[serde(default)]
    pub provider_id: Option<String>,
    #[serde(default)]
    pub lang: Option<String>,
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct QuotaResponse {
    pub app: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quota: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyAppStatus {
    pub app: String,
    pub takeover: bool,
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_provider_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyStatusResponse {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_url: Option<String>,
    pub apps: Vec<ProxyAppStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agy_gateway_hint: Option<Value>,
    pub revision: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HostRegisterRequest {
    pub host_name: String,
    #[serde(default)]
    pub host_version: Option<String>,
    #[serde(default)]
    pub apps: Vec<String>,
    #[serde(default)]
    pub supports_prepare: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostRegisterResponse {
    pub host_id: String,
    pub revision: u64,
    pub heartbeat_interval_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HostAckRequest {
    pub switch_id: String,
    pub status: String,
    #[serde(default)]
    pub active_sessions: Option<u64>,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostAckResponse {
    pub ok: bool,
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BridgeEvent {
    pub revision: u64,
    pub event: &'static str,
    pub timestamp: String,
    pub data: Value,
}

/// Mask an email address so discovery/listing endpoints avoid leaking full identifiers.
pub fn mask_email(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some((local, domain)) = trimmed.split_once('@') else {
        return "***".to_string();
    };
    let mut chars = local.chars();
    let first = chars.next().unwrap_or('*');
    if local.chars().count() <= 2 {
        format!("{first}***@{domain}")
    } else {
        let last = local.chars().last().unwrap_or('*');
        format!("{first}***{last}@{domain}")
    }
}
