use super::types::{
    BridgeError, BridgeEvent, HostAckRequest, HostRegisterRequest, HostRegisterResponse,
    DEFAULT_HEARTBEAT_INTERVAL_MS, MAX_PREPARE_TIMEOUT_MS, MIN_PREPARE_TIMEOUT_MS,
};
use chrono::Utc;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};
use std::time::Duration;
use tokio::sync::{broadcast, Notify};
use uuid::Uuid;

const HISTORY_CAPACITY: usize = 128;
const CHANNEL_CAPACITY: usize = 256;
const MAX_REGISTERED_HOSTS: usize = 64;

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct RegisteredHost {
    host_id: String,
    host_name: String,
    host_version: Option<String>,
    apps: Vec<String>,
    supports_prepare: bool,
    registered_at: String,
    last_seen: std::time::Instant,
    active_sse: usize,
}

struct PendingPrepare {
    expected_hosts: HashSet<String>,
    acked_hosts: HashSet<String>,
    busy_hosts: HashMap<String, Option<String>>,
    notify: Arc<Notify>,
}

pub struct HostCoordinator {
    pub revision: Arc<AtomicU64>,
    hosts: Mutex<HashMap<String, RegisteredHost>>,
    history: Mutex<VecDeque<BridgeEvent>>,
    tx: broadcast::Sender<BridgeEvent>,
    pending_prepares: Mutex<HashMap<String, PendingPrepare>>,
}

struct PendingPrepareGuard<'a> {
    pending_prepares: &'a Mutex<HashMap<String, PendingPrepare>>,
    switch_id: String,
}

impl Drop for PendingPrepareGuard<'_> {
    fn drop(&mut self) {
        self.pending_prepares
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.switch_id);
    }
}

pub struct SseConnectionGuard {
    coordinator: Arc<HostCoordinator>,
    host_id: Option<String>,
}

impl Drop for SseConnectionGuard {
    fn drop(&mut self) {
        if let Some(host_id) = self.host_id.take() {
            self.coordinator.decrement_sse(&host_id);
        }
    }
}

impl HostCoordinator {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(CHANNEL_CAPACITY);
        Self {
            revision: Arc::new(AtomicU64::new(1)),
            hosts: Mutex::new(HashMap::new()),
            history: Mutex::new(VecDeque::with_capacity(HISTORY_CAPACITY)),
            tx,
            pending_prepares: Mutex::new(HashMap::new()),
        }
    }

    pub fn current_revision(&self) -> u64 {
        self.revision.load(Ordering::SeqCst)
    }

    pub fn next_revision(&self) -> u64 {
        self.revision.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub fn registered_host_count(&self) -> usize {
        self.hosts.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    #[cfg(test)]
    pub fn pending_prepare_count(&self) -> usize {
        self.pending_prepares
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub fn register(
        &self,
        req: HostRegisterRequest,
        can_ack: bool,
    ) -> Result<HostRegisterResponse, BridgeError> {
        let host_name = req.host_name.trim();
        if host_name.is_empty() {
            return Err(BridgeError::invalid_request(
                "host_name must not be empty.",
                self.current_revision(),
            ));
        }
        let host_id = Uuid::new_v4().to_string();
        let entry = RegisteredHost {
            host_id: host_id.clone(),
            host_name: host_name.to_string(),
            host_version: req.host_version,
            apps: req
                .apps
                .into_iter()
                .map(|a| a.trim().to_ascii_lowercase())
                .filter(|a| !a.is_empty())
                .collect(),
            // Prevent read-only hosts without switch scope from registering as prepare blockers.
            supports_prepare: req.supports_prepare && can_ack,
            registered_at: Utc::now().to_rfc3339(),
            last_seen: std::time::Instant::now(),
            active_sse: 0,
        };
        let mut hosts = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
        if hosts.len() >= MAX_REGISTERED_HOSTS {
            // Evict the oldest disconnected host first.
            let evict_id = hosts
                .iter()
                .filter(|(_, h)| h.active_sse == 0)
                .min_by_key(|(_, h)| h.last_seen)
                .map(|(id, _)| id.clone());
            if let Some(id) = evict_id {
                hosts.remove(&id);
            } else {
                return Err(BridgeError::invalid_request(
                    "Maximum number of active registered hosts reached.",
                    self.current_revision(),
                ));
            }
        }
        hosts.insert(host_id.clone(), entry);
        drop(hosts);
        Ok(HostRegisterResponse {
            host_id,
            revision: self.current_revision(),
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
        })
    }

    pub fn subscribe(
        self: &Arc<Self>,
        host_id: Option<String>,
        since_revision: Option<u64>,
    ) -> (
        Vec<BridgeEvent>,
        bool,
        broadcast::Receiver<BridgeEvent>,
        SseConnectionGuard,
    ) {
        let matched_host = if let Some(id) = host_id {
            let mut hosts = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(host) = hosts.get_mut(&id) {
                host.active_sse += 1;
                host.last_seen = std::time::Instant::now();
                Some(id)
            } else {
                None
            }
        } else {
            None
        };

        let rx = self.tx.subscribe();
        let (replay, gap) = {
            let history = self.history.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(since) = since_revision {
                let current = self.current_revision();
                let oldest = history.front().map(|e| e.revision);
                let next_expected = since.saturating_add(1);
                let gap = since > current
                    || oldest.is_some_and(|first| next_expected < first)
                    || (history.is_empty() && next_expected < current);
                let items = history
                    .iter()
                    .filter(|e| e.revision > since)
                    .cloned()
                    .collect();
                (items, gap)
            } else {
                (Vec::new(), false)
            }
        };

        let guard = SseConnectionGuard {
            coordinator: Arc::clone(self),
            host_id: matched_host,
        };
        (replay, gap, rx, guard)
    }

    fn decrement_sse(&self, host_id: &str) {
        let became_disconnected = {
            let mut hosts = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(host) = hosts.get_mut(host_id) {
                host.active_sse = host.active_sse.saturating_sub(1);
                host.last_seen = std::time::Instant::now();
                host.active_sse == 0
            } else {
                false
            }
        };
        if became_disconnected {
            let mut pending_map = self
                .pending_prepares
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for pending in pending_map.values_mut() {
                let removed_expected = pending.expected_hosts.remove(host_id);
                let removed_busy = pending.busy_hosts.remove(host_id).is_some();
                if removed_expected || removed_busy {
                    pending.acked_hosts.remove(host_id);
                    if !pending.busy_hosts.is_empty()
                        || pending.acked_hosts.len() >= pending.expected_hosts.len()
                    {
                        pending.notify.notify_waiters();
                    }
                }
            }
        }
    }

    pub fn emit(&self, event: &'static str, mut data: Value) -> BridgeEvent {
        let revision = self.next_revision();
        let timestamp = Utc::now().to_rfc3339();
        if let Some(obj) = data.as_object_mut() {
            obj.entry("revision".to_string())
                .or_insert_with(|| json!(revision));
            obj.entry("timestamp".to_string())
                .or_insert_with(|| json!(timestamp));
        }
        let item = BridgeEvent {
            revision,
            event,
            timestamp,
            data,
        };
        {
            let mut history = self.history.lock().unwrap_or_else(|e| e.into_inner());
            if history.len() == HISTORY_CAPACITY {
                history.pop_front();
            }
            history.push_back(item.clone());
        }
        let _ = self.tx.send(item.clone());
        item
    }

    pub fn ack(&self, host_id: &str, req: HostAckRequest) -> Result<u64, BridgeError> {
        let rev = self.current_revision();
        {
            let mut hosts = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
            let Some(host) = hosts.get_mut(host_id) else {
                return Err(BridgeError::invalid_request(
                    format!("Unknown host_id '{host_id}'."),
                    rev,
                ));
            };
            host.last_seen = std::time::Instant::now();
        }
        let status = req.status.trim().to_ascii_lowercase();
        if !matches!(status.as_str(), "ready" | "busy" | "skipped") {
            return Err(BridgeError::invalid_request(
                "ack status must be one of: ready, busy, skipped.",
                rev,
            ));
        }
        let mut pending_map = self
            .pending_prepares
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(pending) = pending_map.get_mut(&req.switch_id) else {
            return Err(BridgeError::invalid_request(
                format!("Unknown or expired switch_id '{}'.", req.switch_id),
                rev,
            ));
        };
        if pending.expected_hosts.contains(host_id) {
            pending.acked_hosts.insert(host_id.to_string());
            if status == "busy" {
                pending.busy_hosts.insert(host_id.to_string(), req.message);
            } else {
                pending.busy_hosts.remove(host_id);
            }
            if (!pending.busy_hosts.is_empty())
                || pending.acked_hosts.len() >= pending.expected_hosts.len()
            {
                pending.notify.notify_waiters();
            }
        }
        Ok(rev)
    }

    /// Emit `switch.prepare` and wait up to `timeout_ms` (clamped 2000..=3000ms)
    /// for connected hosts supporting prepare to ACK. Disconnected or timed-out
    /// hosts are skipped automatically.
    pub async fn prepare_switch(
        &self,
        app: &str,
        from_provider_id: Option<String>,
        to_provider_id: &str,
        timeout_ms: u64,
        force: bool,
    ) -> Result<String, BridgeError> {
        let switch_id = Uuid::new_v4().to_string();
        let bounded_ms = timeout_ms.clamp(MIN_PREPARE_TIMEOUT_MS, MAX_PREPARE_TIMEOUT_MS);
        let expected_hosts: HashSet<String> = {
            let hosts = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
            hosts
                .values()
                .filter(|h| {
                    h.supports_prepare
                        && h.active_sse > 0
                        && (h.apps.is_empty() || h.apps.iter().any(|a| a == app))
                })
                .map(|h| h.host_id.clone())
                .collect()
        };

        if expected_hosts.is_empty() {
            return Ok(switch_id);
        }

        let notify = Arc::new(Notify::new());
        {
            let mut map = self
                .pending_prepares
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.insert(
                switch_id.clone(),
                PendingPrepare {
                    expected_hosts: expected_hosts.clone(),
                    acked_hosts: HashSet::new(),
                    busy_hosts: HashMap::new(),
                    notify: Arc::clone(&notify),
                },
            );
        }
        let _pending_guard = PendingPrepareGuard {
            pending_prepares: &self.pending_prepares,
            switch_id: switch_id.clone(),
        };

        // Re-check connected hosts after inserting into pending_prepares to close
        // the race where a host disconnected right between scan and insert.
        let still_empty = {
            let hosts = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
            let mut map = self
                .pending_prepares
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(pending) = map.get_mut(&switch_id) {
                pending.expected_hosts.retain(|id| {
                    hosts.get(id).is_some_and(|h| h.active_sse > 0)
                });
                pending.expected_hosts.is_empty()
            } else {
                true
            }
        };
        if still_empty {
            return Ok(switch_id);
        }

        self.emit(
            "switch.prepare",
            json!({
                "switch_id": switch_id,
                "app": app,
                "from_provider_id": from_provider_id,
                "to_provider_id": to_provider_id,
                "deadline_ms": bounded_ms,
            }),
        );

        let deadline = tokio::time::Instant::now() + Duration::from_millis(bounded_ms);
        let busy_hosts = loop {
            let notified = notify.notified();
            tokio::pin!(notified);
            // Register the waiter BEFORE checking shared state under the mutex
            // so concurrent ack()/disconnect notifications can never be lost.
            notified.as_mut().enable();
            {
                let map = self
                    .pending_prepares
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let Some(pending) = map.get(&switch_id) else {
                    break HashMap::new();
                };
                if !force && !pending.busy_hosts.is_empty() {
                    break pending.busy_hosts.clone();
                }
                if pending.acked_hosts.len() >= pending.expected_hosts.len() {
                    break pending.busy_hosts.clone();
                }
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                let map = self
                    .pending_prepares
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                break map
                    .get(&switch_id)
                    .map(|p| p.busy_hosts.clone())
                    .unwrap_or_default();
            }
        };

        drop(_pending_guard);

        if !force && !busy_hosts.is_empty() {
            let rev = self.current_revision();
            return Err(BridgeError::host_busy(
                "One or more connected hosts reported busy during switch.prepare.",
                rev,
            )
            .with_details(json!({
                "switch_id": switch_id,
                "busy_hosts": busy_hosts
                    .into_iter()
                    .map(|(id, message)| json!({ "host_id": id, "message": message }))
                    .collect::<Vec<_>>(),
            })));
        }

        Ok(switch_id)
    }
}
