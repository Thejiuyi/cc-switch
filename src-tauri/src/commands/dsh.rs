//! The DeepSeek account login shared by DSH Web and Desktop.

/// The DeepSeek account (OAuth) login shared by DSH Web and Desktop, with profile and balance.
#[tauri::command]
pub async fn dsh_account_status(
    remote: bool,
) -> Result<crate::services::dsh_account::DshAccountStatus, String> {
    crate::services::dsh_account::status(remote).await
}

/// Sign out of the DeepSeek account for both DSH Web and Desktop.
#[tauri::command]
pub async fn dsh_account_sign_out() -> Result<(), String> {
    crate::services::dsh_account::sign_out().await
}

/// Start a DeepSeek account browser sign-in; the UI opens `authUrl` and polls.
#[tauri::command]
pub async fn dsh_account_login_start() -> Result<crate::services::dsh_account::DshLoginStart, String>
{
    crate::services::dsh_account::start_login().await
}

/// `false` while waiting for the browser, `true` once the shared login is stored.
#[tauri::command(rename_all = "camelCase")]
pub fn dsh_account_login_poll(flow_id: String) -> Result<bool, String> {
    crate::services::dsh_account::poll_login(&flow_id)
}

#[tauri::command(rename_all = "camelCase")]
pub fn dsh_account_login_cancel(flow_id: String) {
    crate::services::dsh_account::cancel_login(&flow_id)
}

/// List DSH profiles with ownership, ACP capability, active marker, and divergence status.
#[tauri::command]
pub fn dsh_list_profiles() -> Result<crate::dsh_plugins::DshProfilesResponse, String> {
    crate::dsh_plugins::list_profiles().map_err(|error| error.to_string())
}

/// Create or switch to a CLI-managed DSH profile (`desktop` is strictly read-only).
#[tauri::command]
pub fn dsh_manage_profile(
    req: crate::dsh_plugins::DshProfileActionRequest,
) -> Result<crate::dsh_plugins::DshProfilesResponse, String> {
    crate::dsh_plugins::manage_profile(req).map_err(|error| error.to_string())
}

/// Align diverged provider definitions across CLI-managed DSH profiles (`desktop` is skipped).
#[tauri::command]
pub fn dsh_align_profiles(
    req: crate::dsh_plugins::DshAlignRequest,
) -> Result<crate::dsh_plugins::DshAlignResponse, String> {
    crate::dsh_plugins::align_profiles(req).map_err(|error| error.to_string())
}

/// Compare plugins installed in read-only `desktop` against a CLI target profile (default `acp`).
#[tauri::command(rename_all = "camelCase")]
pub fn dsh_list_plugins(
    target_profile: Option<String>,
) -> Result<crate::dsh_plugins::DshPluginsListResponse, String> {
    crate::dsh_plugins::list_plugins(target_profile.as_deref()).map_err(|error| error.to_string())
}

/// Sync allowlisted desktop plugins into a CLI-managed target profile.
#[tauri::command]
pub fn dsh_sync_plugins(
    req: crate::dsh_plugins::DshPluginSyncRequest,
) -> Result<crate::dsh_plugins::DshPluginSyncResponse, String> {
    crate::dsh_plugins::sync_plugins(req).map_err(|error| error.to_string())
}
