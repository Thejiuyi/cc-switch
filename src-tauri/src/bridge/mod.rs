pub mod discovery;
pub mod hosts;
pub mod providers;
pub mod routes;
pub mod security;
pub mod types;

#[cfg(test)]
mod tests;

pub use types::{
    BridgeConfig, BridgeDiscoveryFile, BridgeScope, BridgeStatus, BRIDGE_PROTOCOL_VERSION,
    BRIDGE_SERVICE,
};

use crate::error::AppError;
use crate::services::agy_account::AgyAccountManager;
use crate::services::codebuddy_account::CodebuddyAccountManager;
use crate::store::AppState;
use chrono::Utc;
use discovery::{default_discovery_path, generate_token, remove_discovery_file, write_discovery_file};
use hosts::HostCoordinator;
use routes::{build_router, BridgeAppContext};
use security::BridgeSecurityContext;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch, Mutex};
use tokio::task::JoinHandle;

struct DiscoveryCleanupGuard {
    path: PathBuf,
    pid: u32,
    token: String,
    armed: bool,
}

impl Drop for DiscoveryCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            remove_discovery_file(&self.path, self.pid, &self.token);
        }
    }
}

struct RunningBridge {
    base_url: String,
    token: String,
    scopes: Vec<BridgeScope>,
    pid: u32,
    hosts: Arc<HostCoordinator>,
    sse_shutdown_tx: watch::Sender<bool>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_handle: Option<JoinHandle<()>>,
}

pub struct BridgeService {
    app_state: AppState,
    agy_accounts: Option<Arc<AgyAccountManager>>,
    codebuddy_accounts: Option<Arc<CodebuddyAccountManager>>,
    discovery_path: PathBuf,
    dsh_home: Option<PathBuf>,
    write_lock: Arc<Mutex<()>>,
    lifecycle_lock: Mutex<()>,
    running: Mutex<Option<RunningBridge>>,
    last_config: Mutex<BridgeConfig>,
}

impl BridgeService {
    pub fn new(
        app_state: AppState,
        agy_accounts: Option<Arc<AgyAccountManager>>,
        codebuddy_accounts: Option<Arc<CodebuddyAccountManager>>,
    ) -> Self {
        Self {
            app_state,
            agy_accounts,
            codebuddy_accounts,
            discovery_path: default_discovery_path(),
            dsh_home: None,
            write_lock: Arc::new(Mutex::new(())),
            lifecycle_lock: Mutex::new(()),
            running: Mutex::new(None),
            last_config: Mutex::new(BridgeConfig::default()),
        }
    }

    #[cfg(test)]
    pub fn with_discovery_path(mut self, path: PathBuf) -> Self {
        self.discovery_path = path;
        self
    }

    #[cfg(test)]
    pub fn with_dsh_home(mut self, path: PathBuf) -> Self {
        self.dsh_home = Some(path);
        self
    }

    #[cfg(test)]
    pub fn write_lock(&self) -> Arc<Mutex<()>> {
        Arc::clone(&self.write_lock)
    }

    #[cfg(test)]
    pub async fn hosts(&self) -> Option<Arc<HostCoordinator>> {
        self.running
            .lock()
            .await
            .as_ref()
            .map(|r| Arc::clone(&r.hosts))
    }

    pub async fn start(&self, mut config: BridgeConfig) -> Result<BridgeStatus, AppError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        config.validate_and_normalize()?;
        self.start_locked(config).await
    }

    async fn start_locked(&self, config: BridgeConfig) -> Result<BridgeStatus, AppError> {
        let mut guard = self.running.lock().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(BridgeStatus {
                enabled: true,
                running: true,
                base_url: Some(existing.base_url.clone()),
                scopes: existing.scopes.clone(),
                revision: existing.hosts.current_revision(),
                registered_hosts: existing.hosts.registered_host_count(),
            });
        }

        let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| AppError::Config(format!("Failed to bind Local Bridge listener: {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| AppError::Config(format!("Failed to read Local Bridge port: {e}")))?;
        let bound_port = local_addr.port();
        let base_url = format!("http://127.0.0.1:{bound_port}");
        let token = generate_token()?;
        let pid = std::process::id();
        let scopes = config.scopes.clone();

        let discovery = BridgeDiscoveryFile {
            version: BRIDGE_PROTOCOL_VERSION,
            service: BRIDGE_SERVICE.to_string(),
            pid,
            started_at: Utc::now().to_rfc3339(),
            base_url: base_url.clone(),
            token: token.clone(),
            scopes: scopes.clone(),
        };
        write_discovery_file(&self.discovery_path, &discovery)?;
        let mut cleanup_guard = DiscoveryCleanupGuard {
            path: self.discovery_path.clone(),
            pid,
            token: token.clone(),
            armed: true,
        };

        let hosts = Arc::new(HostCoordinator::new());
        let (sse_shutdown_tx, sse_shutdown_rx) = watch::channel(false);
        let app_ctx = BridgeAppContext {
            app_state: self.app_state.clone(),
            agy_accounts: self.agy_accounts.clone(),
            codebuddy_accounts: self.codebuddy_accounts.clone(),
            dsh_home: self.dsh_home.clone(),
            hosts: Arc::clone(&hosts),
            write_lock: Arc::clone(&self.write_lock),
            scopes: Arc::new(scopes.clone()),
            prepare_timeout_ms: config.effective_prepare_timeout_ms(),
            started_at: Instant::now(),
            shutdown: sse_shutdown_rx,
        };
        let sec_ctx = BridgeSecurityContext {
            token: Arc::new(token.clone()),
            bound_port,
            revision: Arc::clone(&hosts.revision),
        };
        let router = build_router(app_ctx, sec_ctx);

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_handle = tokio::spawn(async move {
            let result = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
            if let Err(err) = result {
                log::warn!("[LocalBridge] server exited with error: {err}");
            }
        });

        log::info!("[LocalBridge] started on {base_url}");

        let status = BridgeStatus {
            enabled: true,
            running: true,
            base_url: Some(base_url.clone()),
            scopes: scopes.clone(),
            revision: hosts.current_revision(),
            registered_hosts: hosts.registered_host_count(),
        };

        *self.last_config.lock().await = config;
        cleanup_guard.armed = false;
        *guard = Some(RunningBridge {
            base_url,
            token,
            scopes,
            pid,
            hosts,
            sse_shutdown_tx,
            shutdown_tx: Some(shutdown_tx),
            server_handle: Some(server_handle),
        });

        Ok(status)
    }

    pub async fn stop(&self) {
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.stop_locked().await;
    }

    async fn stop_locked(&self) {
        let running = {
            let mut guard = self.running.lock().await;
            guard.take()
        };
        if let Some(mut instance) = running {
            let _ = instance.sse_shutdown_tx.send(true);
            if let Some(tx) = instance.shutdown_tx.take() {
                let _ = tx.send(());
            }
            if let Some(mut handle) = instance.server_handle.take() {
                if tokio::time::timeout(Duration::from_secs(2), &mut handle)
                    .await
                    .is_err()
                {
                    handle.abort();
                    let _ = handle.await;
                }
            }
            remove_discovery_file(&self.discovery_path, instance.pid, &instance.token);
            log::info!("[LocalBridge] stopped and cleaned up bridge.json");
        }
    }

    pub async fn reconfigure(&self, mut config: BridgeConfig) -> Result<BridgeStatus, AppError> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        config.validate_and_normalize()?;
        self.reconfigure_locked(config).await
    }

    pub async fn reconfigure_and_persist<F>(
        &self,
        mut config: BridgeConfig,
        persist: F,
    ) -> Result<BridgeStatus, AppError>
    where
        F: FnOnce(&BridgeConfig) -> Result<(), AppError>,
    {
        let _lifecycle = self.lifecycle_lock.lock().await;
        config.validate_and_normalize()?;
        let prev_config = self.last_config.lock().await.clone();
        let was_running = self.running.lock().await.is_some();
        let status = self.reconfigure_locked(config.clone()).await?;
        if let Err(err) = persist(&config) {
            self.restore_locked(prev_config, was_running).await;
            return Err(err);
        }
        Ok(status)
    }

    async fn reconfigure_locked(&self, config: BridgeConfig) -> Result<BridgeStatus, AppError> {
        let prev_config = self.last_config.lock().await.clone();
        let was_running = self.running.lock().await.is_some();
        self.stop_locked().await;
        if config.enabled {
            match self.start_locked(config).await {
                Ok(status) => Ok(status),
                Err(err) => {
                    self.restore_locked(prev_config, was_running).await;
                    Err(err)
                }
            }
        } else {
            *self.last_config.lock().await = config;
            Ok(self.status().await)
        }
    }

    async fn restore_locked(&self, prev_config: BridgeConfig, was_running: bool) {
        self.stop_locked().await;
        if was_running && prev_config.enabled {
            if let Err(err) = self.start_locked(prev_config.clone()).await {
                log::warn!("[LocalBridge] failed to restore previous bridge config: {err}");
                *self.last_config.lock().await = prev_config;
            }
        } else {
            *self.last_config.lock().await = prev_config;
        }
    }

    pub async fn emit_external_event(&self, event: &'static str, data: serde_json::Value) {
        let guard = self.running.lock().await;
        if let Some(instance) = guard.as_ref() {
            instance.hosts.emit(event, data);
        }
    }

    pub async fn status(&self) -> BridgeStatus {
        let cfg = self.last_config.lock().await.clone();
        let guard = self.running.lock().await;
        match guard.as_ref() {
            Some(instance) => BridgeStatus {
                enabled: true,
                running: true,
                base_url: Some(instance.base_url.clone()),
                scopes: instance.scopes.clone(),
                revision: instance.hosts.current_revision(),
                registered_hosts: instance.hosts.registered_host_count(),
            },
            None => BridgeStatus {
                enabled: cfg.enabled,
                running: false,
                base_url: None,
                scopes: cfg.scopes,
                revision: 0,
                registered_hosts: 0,
            },
        }
    }
}
