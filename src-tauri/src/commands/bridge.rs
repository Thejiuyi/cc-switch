use crate::bridge::{BridgeConfig, BridgeService, BridgeStatus};
use std::sync::Arc;
use tauri::State;

pub struct BridgeServiceState(pub Arc<BridgeService>);

#[tauri::command]
pub fn get_local_bridge_config() -> BridgeConfig {
    crate::settings::get_local_bridge_config()
}

#[tauri::command]
pub async fn set_local_bridge_config(
    bridge_state: State<'_, BridgeServiceState>,
    config: BridgeConfig,
) -> Result<BridgeStatus, String> {
    bridge_state
        .0
        .reconfigure_and_persist(config, |cfg| {
            crate::settings::set_local_bridge_config(cfg.clone())
        })
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn get_local_bridge_status(
    bridge_state: State<'_, BridgeServiceState>,
) -> Result<BridgeStatus, String> {
    Ok(bridge_state.0.status().await)
}
