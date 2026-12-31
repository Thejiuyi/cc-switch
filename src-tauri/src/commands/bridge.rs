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
    mut config: BridgeConfig,
) -> Result<BridgeStatus, String> {
    config.validate_and_normalize().map_err(|e| e.to_string())?;
    let previous = crate::settings::get_local_bridge_config();
    let status = bridge_state
        .0
        .reconfigure(config.clone())
        .await
        .map_err(|e| e.to_string())?;
    if let Err(err) = crate::settings::set_local_bridge_config(config) {
        let _ = bridge_state.0.reconfigure(previous).await;
        return Err(err.to_string());
    }
    Ok(status)
}

#[tauri::command]
pub async fn get_local_bridge_status(
    bridge_state: State<'_, BridgeServiceState>,
) -> Result<BridgeStatus, String> {
    Ok(bridge_state.0.status().await)
}
