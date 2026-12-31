use super::types::{
    mask_email, AppModeResponse, BridgeError, ProviderCapabilities, ProviderItem, ProviderItemState,
    ProvidersResponse, ProxyAppStatus, ProxyStatusResponse, QuotaResponse, SetModeRequest,
    SetRouteRequest, SetRouteResponse, SetStackMemberRequest, StackMemberResponse,
    SwitchResponse,
};
use super::hosts::HostCoordinator;
use crate::app_config::AppType;
use crate::mode::controller::{RouteSwitchKind, StackWriteError};
use crate::provider::Provider;
use crate::services::agy_account::AgyAccountManager;
use crate::services::codebuddy_account::{CodebuddyAccount, CodebuddyAccountManager};
use crate::services::provider::official_account_cards::{
    bound_official_account_id, is_official_for_app,
};
use crate::services::provider::{agy_direct, official_provider_supports_proxy_takeover};
use crate::services::ProviderService;
use crate::store::AppState;
use serde_json::json;
use std::collections::HashMap;
use std::str::FromStr;

pub const SUPPORTED_PROXY_APPS: &[&str] = &[
    "claude",
    "claude-desktop",
    "codex",
    "gemini",
    "grokbuild",
    "agy",
];

pub fn parse_app(raw: &str, rev: u64) -> Result<AppType, BridgeError> {
    AppType::from_str(raw.trim()).map_err(|_| {
        BridgeError::invalid_request(format!("Unknown app identifier '{raw}'."), rev)
    })
}

pub async fn get_mode(
    state: &AppState,
    codebuddy_accounts: Option<&CodebuddyAccountManager>,
    app: &AppType,
    rev: u64,
) -> Result<AppModeResponse, BridgeError> {
    let spec = app.spec();
    if spec.additive {
        let direct_provider_id = if *app == AppType::Codebuddy {
            if let Some(manager) = codebuddy_accounts {
                let current_id = manager
                    .status()
                    .await
                    .ok()
                    .and_then(|s| s.current_account_id);
                resolve_codebuddy_direct_provider_id(state, current_id.as_deref())
            } else {
                None
            }
        } else {
            None
        };
        return Ok(AppModeResponse {
            app: app.as_str().to_string(),
            mode: "additive".to_string(),
            attached: false,
            direct_provider_id,
            route_provider_id: None,
            supports_route: false,
            supports_stack: false,
            additive: true,
            revision: rev,
        });
    }
    if spec.route_mode {
        let view = crate::mode::controller::app_mode_view(state, app)
            .map_err(|e| internal_logged("app_mode_view", &e, rev))?;
        return Ok(AppModeResponse {
            app: app.as_str().to_string(),
            mode: view.mode.to_string(),
            attached: view.attached,
            direct_provider_id: view.direct_provider_id,
            route_provider_id: view.route_provider_id,
            supports_route: spec.route_mode,
            supports_stack: spec.stack,
            additive: false,
            revision: rev,
        });
    }
    let current = ProviderService::current(state, app.clone())
        .ok()
        .filter(|s| !s.is_empty());
    Ok(AppModeResponse {
        app: app.as_str().to_string(),
        mode: "direct".to_string(),
        attached: false,
        direct_provider_id: current,
        route_provider_id: None,
        supports_route: false,
        supports_stack: false,
        additive: false,
        revision: rev,
    })
}

fn resolve_codebuddy_direct_provider_id(
    state: &AppState,
    current_account_id: Option<&str>,
) -> Option<String> {
    let target = current_account_id?;
    let rows = state.db.get_provider_rows(&AppType::Codebuddy).ok()?.readable;
    rows.into_iter().find_map(|(_, provider)| {
        let is_official =
            is_official_for_app(&AppType::Codebuddy, &provider) || provider.has_official_category();
        if !is_official {
            return None;
        }
        let bound = bound_official_account_id(&AppType::Codebuddy, &provider)?;
        (bound == target).then_some(provider.id)
    })
}

pub async fn list_providers(
    state: &AppState,
    agy_accounts: Option<&AgyAccountManager>,
    codebuddy_accounts: Option<&CodebuddyAccountManager>,
    app: &AppType,
    rev: u64,
) -> Result<ProvidersResponse, BridgeError> {
    let rows = state
        .db
        .get_provider_rows(app)
        .map_err(|e| internal_logged("get_provider_rows", &e.to_string(), rev))?
        .readable;

    let (codebuddy_current_account_id, codebuddy_map): (
        Option<String>,
        HashMap<String, CodebuddyAccount>,
    ) = if *app == AppType::Codebuddy {
        if let Some(manager) = codebuddy_accounts {
            match manager.status().await.ok() {
                Some(status) => (
                    status.current_account_id,
                    status
                        .accounts
                        .into_iter()
                        .map(|acct| (acct.id.clone(), acct))
                        .collect(),
                ),
                None => (None, HashMap::new()),
            }
        } else {
            (None, HashMap::new())
        }
    } else {
        (None, HashMap::new())
    };

    let mode = if *app == AppType::Codebuddy {
        let direct_provider_id = codebuddy_current_account_id.as_deref().and_then(|target| {
            rows.iter().find_map(|(_, provider)| {
                let is_official =
                    is_official_for_app(app, provider) || provider.has_official_category();
                if !is_official {
                    return None;
                }
                let bound = bound_official_account_id(app, provider)?;
                (bound == target).then(|| provider.id.clone())
            })
        });
        AppModeResponse {
            app: app.as_str().to_string(),
            mode: "additive".to_string(),
            attached: false,
            direct_provider_id,
            route_provider_id: None,
            supports_route: false,
            supports_stack: false,
            additive: true,
            revision: rev,
        }
    } else {
        get_mode(state, None, app, rev).await?
    };

    let spec = app.spec();
    let is_proxy_mode = matches!(mode.mode.as_str(), "route" | "stack");

    let stack_view = if spec.stack && mode.mode == "stack" {
        crate::mode::controller::stack_view_with_clients(state, app)
            .await
            .ok()
    } else if spec.stack {
        crate::mode::controller::stack_views(state, app).ok()
    } else {
        None
    };

    let stack_members: HashMap<&str, (bool, Option<&'static str>)> = stack_view
        .as_ref()
        .map(|sv| {
            sv.members
                .iter()
                .map(|m| {
                    let published = m.route || (m.unpublished.is_none() && !m.model_ids.is_empty());
                    (m.provider_id.as_str(), (published, m.unpublished))
                })
                .collect()
        })
        .unwrap_or_default();

    let agy_emails: HashMap<String, String> = if *app == AppType::Agy {
        if let Some(manager) = agy_accounts {
            manager
                .list()
                .await
                .into_iter()
                .filter_map(|acct| acct.email.map(|email| (acct.id, mask_email(&email))))
                .collect()
        } else {
            HashMap::new()
        }
    } else {
        HashMap::new()
    };

    let mut providers = Vec::with_capacity(rows.len());
    for (_, provider) in &rows {
        let is_official = is_official_for_app(app, provider) || provider.has_official_category();
        let bound_id = bound_official_account_id(app, provider);
        let kind = if bound_id.is_some() {
            "official_account"
        } else if is_official {
            "official_native"
        } else {
            "third_party"
        };

        let email_masked = bound_id
            .as_deref()
            .and_then(|id| agy_emails.get(id).cloned());

        let (account_key, account_domain, can_direct, blocked_reason, is_direct_current) =
            if *app == AppType::Codebuddy {
                let cb_acct = bound_id.as_deref().and_then(|id| codebuddy_map.get(id));
                let key = if is_official {
                    cb_acct
                        .map(|a| a.id.clone())
                        .or_else(|| bound_id.clone())
                } else {
                    None
                };
                let domain = if is_official {
                    cb_acct.and_then(|a| a.domain.clone())
                } else {
                    None
                };
                let (can_dir, blocked) = if is_official {
                    if bound_id.is_none() {
                        (false, Some("ACCOUNT_UNBOUND".to_string()))
                    } else if cb_acct.is_none() {
                        (false, Some("ACCOUNT_MISSING".to_string()))
                    } else if cb_acct.is_some_and(|a| a.expired) {
                        (false, Some("ACCOUNT_EXPIRED".to_string()))
                    } else {
                        (true, None)
                    }
                } else {
                    (false, None)
                };
                let is_curr = is_official
                    && bound_id.is_some()
                    && bound_id == codebuddy_current_account_id;
                (key, domain, can_dir, blocked, is_curr)
            } else {
                let requires_routing =
                    !is_official && crate::tray::provider_needs_routing(app, provider);
                let can_route = compute_can_route(app, provider, is_official);
                let blocked = if is_proxy_mode && !can_route {
                    if is_official {
                        Some("OFFICIAL_BLOCKED_BY_PROXY".to_string())
                    } else {
                        Some("CANNOT_ROUTE".to_string())
                    }
                } else if mode.mode == "direct" && requires_routing {
                    Some("REQUIRES_ROUTING".to_string())
                } else {
                    None
                };
                (
                    None,
                    None,
                    !spec.additive && !requires_routing,
                    blocked,
                    mode.direct_provider_id.as_deref() == Some(provider.id.as_str()),
                )
            };

        let wire_protocol = if *app == AppType::Agy && !is_official {
            Some(
                provider
                    .settings_config
                    .pointer("/gateway/wireProtocol")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("genai")
                    .to_string(),
            )
        } else {
            None
        };

        let can_route = compute_can_route(app, provider, is_official);
        // Official accounts (including Codex) can never join stack member lists.
        let can_stack = spec.stack && can_route && !is_official;
        let requires_routing = !is_official && crate::tray::provider_needs_routing(app, provider);

        let (in_stack, stack_published, unpublished_reason) =
            match stack_members.get(provider.id.as_str()) {
                Some((published, reason)) => (true, *published, reason.map(str::to_string)),
                None => (false, false, None),
            };

        providers.push(ProviderItem {
            id: provider.id.clone(),
            label: provider.name.clone(),
            kind: kind.to_string(),
            email_masked,
            account_key,
            account_domain,
            wire_protocol,
            capabilities: ProviderCapabilities {
                can_direct,
                can_route,
                can_stack,
                requires_routing,
                blocked_reason,
            },
            state: ProviderItemState {
                is_direct_current,
                is_route_target: mode.route_provider_id.as_deref() == Some(provider.id.as_str()),
                in_stack,
                stack_published,
                unpublished_reason,
            },
            updated_at: provider.created_at,
        });
    }

    Ok(ProvidersResponse {
        app: app.as_str().to_string(),
        mode: mode.mode,
        providers,
        revision: rev,
    })
}

fn compute_can_route(app: &AppType, provider: &Provider, is_official: bool) -> bool {
    if !app.spec().route_mode {
        return false;
    }
    if *app == AppType::Agy {
        return agy_direct::can_route(provider);
    }
    if is_official {
        return official_provider_supports_proxy_takeover(app, provider);
    }
    true
}

pub async fn set_mode(
    state: &AppState,
    hosts: &HostCoordinator,
    app: &AppType,
    req: SetModeRequest,
) -> Result<AppModeResponse, BridgeError> {
    let rev = hosts.current_revision();
    let spec = app.spec();
    if spec.additive || !spec.route_mode {
        return Err(BridgeError::mode_conflict(
            format!(
                "App '{}' uses '{}' mode and does not support switching between direct/route/stack.",
                app.as_str(),
                if spec.additive { "additive" } else { "direct" }
            ),
            rev,
        ));
    }

    let target_mode = req.mode.trim().to_ascii_lowercase();
    if !matches!(target_mode.as_str(), "direct" | "route" | "stack") {
        return Err(BridgeError::invalid_request(
            "mode must be one of: direct, route, stack.",
            rev,
        ));
    }
    if target_mode == "stack" && !spec.stack {
        return Err(BridgeError::mode_conflict(
            format!("App '{}' does not support stack mode.", app.as_str()),
            rev,
        ));
    }

    let before = get_mode(state, None, app, rev).await?;
    if matches!(target_mode.as_str(), "route" | "stack") {
        let candidate_id = req
            .route_provider_id
            .as_deref()
            .or(before.route_provider_id.as_deref())
            .or(before.direct_provider_id.as_deref());
        if let Some(pid) = candidate_id {
            if let Ok(Some(target)) = state.db.get_provider_by_id(pid, app) {
                if let Err(msg) = crate::mode::controller::reject_unsupported_official(app, &target)
                {
                    return Err(BridgeError::official_blocked_by_proxy(
                        sanitize_bridge_text(&msg),
                        rev,
                    ));
                }
            }
        }
    }

    let result = match target_mode.as_str() {
        "direct" => crate::mode::controller::exit(state, app).await,
        "route" => {
            crate::mode::controller::enter_with_route(
                state,
                app,
                false,
                req.route_provider_id.as_deref(),
            )
            .await
        }
        "stack" => {
            crate::mode::controller::enter_with_route(
                state,
                app,
                true,
                req.route_provider_id.as_deref(),
            )
            .await
        }
        _ => unreachable!(),
    };

    if let Err(err) = result {
        return Err(map_controller_error(err, hosts.current_revision()));
    }

    let after = get_mode(state, None, app, hosts.current_revision()).await?;
    hosts.emit(
        "mode.changed",
        json!({
            "app": app.as_str(),
            "from_mode": before.mode,
            "to_mode": after.mode,
            "attached": after.attached,
            "direct_provider_id": after.direct_provider_id,
            "route_provider_id": after.route_provider_id,
        }),
    );

    let proxy_status = state.proxy_service.get_status().await.ok();
    let listen_url = proxy_status
        .as_ref()
        .filter(|s| s.running)
        .map(format_listen_url);
    hosts.emit(
        "proxy.changed",
        json!({
            "enabled": proxy_status.as_ref().is_some_and(|s| s.running),
            "listen_url": listen_url,
            "apps": [app.as_str()],
        }),
    );

    Ok(AppModeResponse {
        revision: hosts.current_revision(),
        ..after
    })
}

pub async fn switch_direct(
    state: &AppState,
    agy_accounts: Option<std::sync::Arc<AgyAccountManager>>,
    codebuddy_accounts: Option<std::sync::Arc<CodebuddyAccountManager>>,
    hosts: &HostCoordinator,
    prepare_timeout_ms: u64,
    app: &AppType,
    provider_id: &str,
    force: bool,
) -> Result<SwitchResponse, BridgeError> {
    let rev = hosts.current_revision();
    let provider_id = provider_id.trim();
    if provider_id.is_empty() {
        return Err(BridgeError::invalid_request(
            "provider_id must not be empty.",
            rev,
        ));
    }

    if *app == AppType::Codebuddy {
        let target = state
            .db
            .get_provider_by_id(provider_id, app)
            .map_err(|e| internal_logged("get_provider_by_id", &e.to_string(), rev))?
            .ok_or_else(|| {
                BridgeError::invalid_request(
                    format!("Provider '{provider_id}' not found for app '{}'.", app.as_str()),
                    rev,
                )
            })?;

        let is_official = is_official_for_app(app, &target) || target.has_official_category();
        if !is_official {
            return Err(BridgeError::mode_conflict(
                "Custom CodeBuddy models coexist in models.json and cannot be direct-switched. Switch an official account card instead.",
                rev,
            ));
        }

        let account_id = bound_official_account_id(app, &target).ok_or_else(|| {
            BridgeError::invalid_request(
                "This official CodeBuddy card is not bound to an account.",
                rev,
            )
        })?;

        let manager = codebuddy_accounts.ok_or_else(|| {
            BridgeError::unavailable("CodeBuddy account manager is unavailable.", rev)
        })?;

        let from_provider_id = get_mode(state, Some(&manager), app, rev)
            .await
            .ok()
            .and_then(|m| m.direct_provider_id);

        let switch_id = hosts
            .prepare_switch(
                "codebuddy",
                from_provider_id,
                provider_id,
                prepare_timeout_ms,
                force,
            )
            .await?;

        manager
            .switch_to(&account_id)
            .await
            .map_err(|err| map_app_error(err, hosts.current_revision()))?;

        let event = hosts.emit(
            "switch.committed",
            json!({
                "switch_id": switch_id,
                "app": "codebuddy",
                "active_provider_id": provider_id,
            }),
        );

        return Ok(SwitchResponse {
            switch_id,
            app: "codebuddy".to_string(),
            active_provider_id: provider_id.to_string(),
            revision: event.revision,
        });
    }

    if app.spec().additive {
        return Err(BridgeError::mode_conflict(
            format!(
                "App '{}' uses additive mode and does not support direct switching.",
                app.as_str()
            ),
            rev,
        ));
    }

    let target = state
        .db
        .get_provider_by_id(provider_id, app)
        .map_err(|e| internal_logged("get_provider_by_id", &e.to_string(), rev))?
        .ok_or_else(|| {
            BridgeError::invalid_request(
                format!("Provider '{provider_id}' not found for app '{}'.", app.as_str()),
                rev,
            )
        })?;

    let is_official = is_official_for_app(app, &target) || target.has_official_category();
    if app.spec().route_mode && crate::mode::current::is_proxy(app) {
        if is_official && !official_provider_supports_proxy_takeover(app, &target) {
            return Err(BridgeError::official_blocked_by_proxy(
                "Official account cannot be switched while in route/stack mode. Switch to direct mode first.",
                rev,
            ));
        }
        return Err(BridgeError::mode_conflict(
            "App is currently in route/stack mode. Use POST /v1/apps/:app/route or switch back to direct mode explicitly.",
            rev,
        ));
    }

    if !is_official && crate::tray::provider_needs_routing(app, &target) {
        return Err(BridgeError::mode_conflict(
            "Provider requires routing mode; switch app to route mode first.",
            rev,
        ));
    }

    let from_provider_id = ProviderService::current(state, app.clone())
        .ok()
        .filter(|s| !s.is_empty());

    let switch_id = hosts
        .prepare_switch(
            app.as_str(),
            from_provider_id,
            provider_id,
            prepare_timeout_ms,
            force,
        )
        .await?;

    let state_clone = state.clone();
    let app_clone = app.clone();
    let target_id = provider_id.to_string();
    let switch_res = tokio::task::spawn_blocking(move || {
        if app_clone == AppType::Agy {
            if let Some(manager) = agy_accounts {
                return agy_direct::switch_direct_with_login(&state_clone, &manager, &target_id);
            }
            return agy_direct::switch_direct_only(&state_clone, &target_id);
        }
        ProviderService::switch_direct_only(&state_clone, app_clone, &target_id)
    })
    .await
    .map_err(|e| internal_logged("switch task join", &e.to_string(), rev))?;

    if let Err(err) = switch_res {
        return Err(map_app_error(err, hosts.current_revision()));
    }

    let event = hosts.emit(
        "switch.committed",
        json!({
            "switch_id": switch_id,
            "app": app.as_str(),
            "active_provider_id": provider_id,
        }),
    );

    Ok(SwitchResponse {
        switch_id,
        app: app.as_str().to_string(),
        active_provider_id: provider_id.to_string(),
        revision: event.revision,
    })
}

pub async fn set_route(
    state: &AppState,
    hosts: &HostCoordinator,
    app: &AppType,
    req: SetRouteRequest,
) -> Result<SetRouteResponse, BridgeError> {
    let rev = hosts.current_revision();
    let provider_id = req.provider_id.trim();
    if provider_id.is_empty() {
        return Err(BridgeError::invalid_request(
            "provider_id must not be empty.",
            rev,
        ));
    }
    if !app.spec().route_mode {
        return Err(BridgeError::mode_conflict(
            format!("App '{}' does not support routing.", app.as_str()),
            rev,
        ));
    }

    let before = get_mode(state, None, app, rev).await?;
    let res = crate::mode::controller::set_route(state, app, provider_id)
        .await
        .map_err(|e| map_controller_error(e, hosts.current_revision()))?;

    let kind = match res.kind {
        RouteSwitchKind::Remembered => "remembered",
        RouteSwitchKind::Route => "route",
        RouteSwitchKind::Stack => "stack",
    };

    hosts.emit(
        "route.changed",
        json!({
            "app": app.as_str(),
            "from_provider_id": before.route_provider_id,
            "to_provider_id": provider_id,
            "client_config_changed": res.client_config_changed,
        }),
    );
    if res.client_config_changed {
        hosts.emit(
            "config.changed",
            json!({
                "app": app.as_str(),
                "changed_keys": ["route", "contract"],
            }),
        );
    }

    Ok(SetRouteResponse {
        app: app.as_str().to_string(),
        kind: kind.to_string(),
        route_provider_id: provider_id.to_string(),
        client_config_changed: res.client_config_changed,
        revision: hosts.current_revision(),
    })
}

pub async fn get_stack(
    state: &AppState,
    app: &AppType,
    rev: u64,
) -> Result<serde_json::Value, BridgeError> {
    if !app.spec().stack {
        return Err(BridgeError::mode_conflict(
            format!("App '{}' does not support stack (aggregation) mode.", app.as_str()),
            rev,
        ));
    }
    let view = crate::mode::controller::stack_view_with_clients(state, app)
        .await
        .map_err(|e| map_controller_error(e, rev))?;
    let mut val = serde_json::to_value(view)
        .map_err(|e| internal_logged("serialize stack view", &e.to_string(), rev))?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("app".to_string(), json!(app.as_str()));
        obj.insert("revision".to_string(), json!(rev));
    }
    Ok(val)
}

pub async fn set_stack_member(
    state: &AppState,
    hosts: &HostCoordinator,
    app: &AppType,
    req: SetStackMemberRequest,
) -> Result<StackMemberResponse, BridgeError> {
    let rev = hosts.current_revision();
    let provider_id = req.provider_id.trim();
    if provider_id.is_empty() {
        return Err(BridgeError::invalid_request(
            "provider_id must not be empty.",
            rev,
        ));
    }
    if !app.spec().stack {
        return Err(BridgeError::mode_conflict(
            format!("App '{}' does not support stack (aggregation) mode.", app.as_str()),
            rev,
        ));
    }

    let notice = crate::mode::controller::set_stack_member(state, app, provider_id, req.enabled)
        .await
        .map_err(|err: StackWriteError| map_controller_error(err.message, hosts.current_revision()))?;

    let members: Vec<String> = crate::mode::controller::stack_views(state, app)
        .map(|sv| sv.members.into_iter().map(|m| m.provider_id).collect())
        .unwrap_or_default();

    hosts.emit(
        "stack.changed",
        json!({
            "app": app.as_str(),
            "members": members,
            "client_config_changed": true,
        }),
    );
    hosts.emit(
        "config.changed",
        json!({
            "app": app.as_str(),
            "changed_keys": ["stack.members"],
        }),
    );

    Ok(StackMemberResponse {
        app: app.as_str().to_string(),
        provider_id: provider_id.to_string(),
        enabled: req.enabled,
        notice: notice.map(str::to_string),
        revision: hosts.current_revision(),
    })
}

pub async fn get_quota(
    state: &AppState,
    agy_accounts: Option<&AgyAccountManager>,
    codebuddy_accounts: Option<&CodebuddyAccountManager>,
    app: &AppType,
    provider_id: Option<&str>,
    lang: Option<&str>,
    force: bool,
    rev: u64,
) -> Result<QuotaResponse, BridgeError> {
    if *app == AppType::Agy {
        if let Some(manager) = agy_accounts {
            let target_account_id = match provider_id {
                Some(pid) => state
                    .db
                    .get_provider_by_id(pid, app)
                    .ok()
                    .flatten()
                    .and_then(|p| bound_official_account_id(app, &p)),
                None => manager.current_account_id().await,
            };
            if let Some(account_id) = target_account_id {
                if let Some(quota) = manager.last_quota(&account_id).await {
                    let quota_json = serde_json::to_value(&quota).ok().map(sanitize_quota_json);
                    return Ok(QuotaResponse {
                        app: app.as_str().to_string(),
                        provider_id: provider_id.map(str::to_string),
                        available: true,
                        quota: quota_json,
                        message: None,
                        revision: rev,
                    });
                }
            }
        }
    }

    if *app == AppType::Codebuddy {
        if let Some(manager) = codebuddy_accounts {
            let target_account_id = match provider_id {
                Some(pid) => state
                    .db
                    .get_provider_by_id(pid, app)
                    .ok()
                    .flatten()
                    .and_then(|p| bound_official_account_id(app, &p)),
                None => manager
                    .status()
                    .await
                    .ok()
                    .and_then(|s| s.current_account_id),
            };
            if let Some(account_id) = target_account_id {
                match manager.quota(&account_id, lang.unwrap_or("zh"), force).await {
                    Ok(quota) => {
                        let available = quota.success;
                        let message = quota.error.as_deref().map(sanitize_bridge_text);
                        let quota_json = serde_json::to_value(&quota).ok().map(sanitize_quota_json);
                        return Ok(QuotaResponse {
                            app: app.as_str().to_string(),
                            provider_id: provider_id.map(str::to_string),
                            available,
                            quota: quota_json,
                            message,
                            revision: rev,
                        });
                    }
                    Err(err) => {
                        return Ok(QuotaResponse {
                            app: app.as_str().to_string(),
                            provider_id: provider_id.map(str::to_string),
                            available: false,
                            quota: None,
                            message: Some(sanitize_bridge_text(&err.to_string())),
                            revision: rev,
                        });
                    }
                }
            }
        }
    }

    Ok(QuotaResponse {
        app: app.as_str().to_string(),
        provider_id: provider_id.map(str::to_string),
        available: false,
        quota: None,
        message: Some("No cached quota available for this app/provider via Bridge API.".to_string()),
        revision: rev,
    })
}

pub async fn get_proxy_status(
    state: &AppState,
    rev: u64,
) -> Result<ProxyStatusResponse, BridgeError> {
    let status = state
        .proxy_service
        .get_status()
        .await
        .map_err(|e| internal_logged("proxy get_status", &e, rev))?;
    let takeover = state
        .proxy_service
        .get_takeover_status()
        .await
        .map_err(|e| internal_logged("proxy get_takeover_status", &e, rev))?;

    let listen_url = status.running.then(|| format_listen_url(&status));

    let app_entries = [
        (AppType::Claude, takeover.claude),
        (AppType::ClaudeDesktop, takeover.claude_desktop),
        (AppType::Codex, takeover.codex),
        (AppType::Gemini, takeover.gemini),
        (AppType::GrokBuild, takeover.grokbuild),
        (AppType::Agy, takeover.agy),
    ];

    let mut apps = Vec::with_capacity(app_entries.len());
    for (app, is_taken_over) in app_entries {
        let mode_view = get_mode(state, None, &app, rev).await.ok();
        apps.push(ProxyAppStatus {
            app: app.as_str().to_string(),
            takeover: is_taken_over,
            mode: mode_view
                .as_ref()
                .map(|m| m.mode.clone())
                .unwrap_or_else(|| "direct".to_string()),
            route_provider_id: mode_view.and_then(|m| m.route_provider_id),
        });
    }

    let agy_gateway_hint = listen_url.as_ref().map(|url| {
        json!({
            "url": format!("{url}/agy"),
            "api_key_placeholder": "PROXY_MANAGED",
            "takeover": takeover.agy,
            "env_fallback_prefix": "AGY_LLM_GATEWAY_",
        })
    });

    Ok(ProxyStatusResponse {
        enabled: status.running,
        listen_url,
        apps,
        agy_gateway_hint,
        revision: rev,
    })
}

fn format_listen_url(status: &crate::proxy::types::ProxyStatus) -> String {
    let host = match status.address.trim() {
        "" | "0.0.0.0" | "::" | "[::]" => "127.0.0.1",
        other => other,
    };
    format!("http://{host}:{}", status.port)
}

fn sanitize_quota_json(mut val: serde_json::Value) -> serde_json::Value {
    if let Some(obj) = val.as_object_mut() {
        for field in ["error", "credentialMessage"] {
            if let Some(serde_json::Value::String(s)) = obj.get(field) {
                obj.insert(
                    field.to_string(),
                    serde_json::Value::String(sanitize_bridge_text(s)),
                );
            }
        }
    }
    val
}

pub(crate) fn sanitize_bridge_text(raw: &str) -> String {
    let mut scrubbed = crate::error_for_log(raw);
    const AUTH_MARKERS: &[&str] = &["bearer ", "basic "];
    const KEY_MARKERS: &[&str] = &[
        "github_pat_",
        "sk-ant-",
        "sk-proj-",
        "sk-",
        "xai-",
        "ghp_",
        "gho_",
        "ghu_",
        "aiza",
        "ya29.",
        "1//",
    ];

    for _ in 0..16 {
        let lower = scrubbed.to_ascii_lowercase();
        let mut earliest: Option<(usize, usize, bool)> = None;
        for marker in AUTH_MARKERS {
            if let Some(idx) = lower.find(marker) {
                if earliest.is_none_or(|(best, _, _)| idx < best) {
                    earliest = Some((idx, marker.len(), true));
                }
            }
        }
        for marker in KEY_MARKERS {
            if let Some(idx) = lower.find(marker) {
                if earliest.is_none_or(|(best, _, _)| idx < best) {
                    earliest = Some((idx, marker.len(), false));
                }
            }
        }
        let Some((idx, marker_len, is_auth_header)) = earliest else {
            break;
        };
        let mut end = idx + marker_len;
        let bytes = scrubbed.as_bytes();
        if is_auth_header {
            while end < bytes.len() && bytes[end].is_ascii_whitespace() {
                end += 1;
            }
        }
        while end < bytes.len()
            && !bytes[end].is_ascii_whitespace()
            && !matches!(
                bytes[end],
                b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}' | b'\r' | b'\n'
            )
        {
            end += 1;
        }
        scrubbed.replace_range(idx..end, "[REDACTED]");
    }

    if scrubbed.chars().count() > 300 {
        scrubbed = scrubbed.chars().take(300).collect::<String>() + "...";
    }
    scrubbed
}

fn internal_logged(context: &str, detail: &str, rev: u64) -> BridgeError {
    log::warn!(
        "[LocalBridge] {context} failed: {}",
        sanitize_bridge_text(detail)
    );
    BridgeError::internal("Internal bridge error.", rev)
}

fn map_app_error(err: crate::error::AppError, rev: u64) -> BridgeError {
    if let crate::error::AppError::Localized { key, en, .. } = &err {
        if *key == "switch.official_blocked_by_proxy" || *key == "agy.account.blocked_by_proxy" {
            return BridgeError::official_blocked_by_proxy(sanitize_bridge_text(en), rev);
        }
        if *key == "switch.mode_conflict" {
            return BridgeError::mode_conflict(sanitize_bridge_text(en), rev);
        }
    }
    map_controller_error(err.to_string(), rev)
}

pub(crate) fn map_controller_error(msg: String, rev: u64) -> BridgeError {
    let clean = sanitize_bridge_text(&msg);
    let lower = clean.to_ascii_lowercase();
    if lower.contains("mode_conflict")
        || lower.contains("cannot be removed")
        || lower.contains("默认供应商不能移除")
        || lower.contains("speaks a different protocol")
        || lower.contains("协议和默认供应商不同")
    {
        return BridgeError::mode_conflict(clean, rev);
    }
    if lower.contains("official_blocked_by_proxy")
        || lower.contains("official provider")
        || lower.contains("official account")
        || lower.contains("官方供应商")
        || lower.contains("官方账号")
    {
        return BridgeError::official_blocked_by_proxy(clean, rev);
    }
    if lower.contains("protocol") || lower.contains("协议") || lower.contains("wireprotocol") {
        return BridgeError::protocol_mismatch(clean, rev);
    }
    if lower.contains("not found") || lower.contains("不存在") {
        return BridgeError::invalid_request(clean, rev);
    }
    if lower.contains("does not support") || lower.contains("不支持") {
        return BridgeError::invalid_request(clean, rev);
    }
    internal_logged("controller", &clean, rev)
}
