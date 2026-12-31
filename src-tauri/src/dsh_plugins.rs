//! DSH profile visibility, alignment, and allowlisted desktop-to-CLI plugin sync.
//!
//! `profiles/desktop/` is managed exclusively by the Electron Desktop app and is
//! strictly read-only here. CLI operations (profile create/switch, alignment,
//! and plugin sync) target only CLI-managed profiles such as `acp`.

use crate::config::atomic_write_private;
use crate::error::AppError;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map as JsonMap, Value as JsonValue};
use serde_yaml::{Mapping as YamlMapping, Value as Yaml};
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const DESKTOP_PROFILE: &str = "desktop";
pub const ACP_PROFILE: &str = "acp";
pub const WEB_PROFILE: &str = "web";
const ACTIVE_PROFILE_FILE: &str = ".cc-switch-dsh-profile.json";
const DESKTOP_HOST_BUNDLE: &str = "@deepseek-ai/dsh-desktop-host";
const ACP_APP_BUNDLE: &str = "@deepseek-ai/dsh-acp-app";
const BASE_BUNDLE: &str = "@deepseek-ai/dsh-base";
const AUTHORITATIVE_ORDER: [&str; 3] = [WEB_PROFILE, DESKTOP_PROFILE, ACP_PROFILE];
const EMBEDDING_PROFILES: [&str; 2] = ["sdk", "sdk-minimal"];
const BUILTIN_BUNDLES: [&str; 5] = [
    "@deepseek-ai/dsh-base",
    "@deepseek-ai/dsh-web-app",
    "@deepseek-ai/dsh-desktop-host",
    "@deepseek-ai/dsh-acp-app",
    "@deepseek-ai/dsh-client-ui-connectors",
];
const UI_ONLY_DENYLIST: [&str; 3] = ["dsh-whale-widget", "dshmarket", "ds-harness-remote"];
const MAX_PLUGIN_ID_LEN: usize = 214;
const MAX_DEP_SPEC_LEN: usize = 128;
const STALE_LOCK_AGE: std::time::Duration = std::time::Duration::from_secs(10 * 60);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DshProfileInfo {
    pub name: String,
    pub managed_by: String,
    pub read_only: bool,
    pub acp_capable: bool,
    pub active: bool,
    pub diverged_providers: Vec<String>,
    pub bundles: Vec<String>,
    pub path_exists: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DshProfilesResponse {
    pub profiles: Vec<DshProfileInfo>,
    pub active_profile: String,
    pub diverged: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DshProfileActionRequest {
    pub action: String,
    pub name: String,
    #[serde(default)]
    pub base_profile: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DshAlignRequest {
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DshAlignResponse {
    pub dry_run: bool,
    pub aligned_providers: Vec<String>,
    pub updated_profiles: Vec<String>,
    pub skipped_read_only: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DshPluginClassification {
    Synced,
    Syncable,
    Optional,
    UiOnlyExcluded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DshPluginInfo {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spec: Option<String>,
    pub classification: DshPluginClassification,
    pub in_desktop_bundles: bool,
    pub in_target_bundles: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DshPluginsListResponse {
    pub source_profile: String,
    pub target_profile: String,
    pub plugins: Vec<DshPluginInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DshPluginSyncRequest {
    pub target_profile: String,
    pub plugin_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DshPluginSyncResponse {
    pub profile: String,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub skipped: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DshIsolationError {
    InvalidRequest(String),
    ReadOnlyProfile(String),
    DisallowedPlugin(String),
    ProfileDiverged(String),
    LockBusy(String),
    Internal(String),
}

impl DshIsolationError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "INVALID_REQUEST",
            Self::ReadOnlyProfile(_) => "READ_ONLY_PROFILE",
            Self::DisallowedPlugin(_) => "DISALLOWED_PLUGIN",
            Self::ProfileDiverged(_) => "PROFILE_DIVERGED",
            Self::LockBusy(_) => "SWITCH_IN_PROGRESS",
            Self::Internal(_) => "INTERNAL_ERROR",
        }
    }
}

impl fmt::Display for DshIsolationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(msg)
            | Self::ReadOnlyProfile(msg)
            | Self::DisallowedPlugin(msg)
            | Self::ProfileDiverged(msg)
            | Self::LockBusy(msg)
            | Self::Internal(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for DshIsolationError {}

impl From<DshIsolationError> for AppError {
    fn from(err: DshIsolationError) -> Self {
        match err {
            DshIsolationError::InvalidRequest(msg)
            | DshIsolationError::ReadOnlyProfile(msg)
            | DshIsolationError::DisallowedPlugin(msg) => AppError::InvalidInput(msg),
            DshIsolationError::ProfileDiverged(msg) | DshIsolationError::LockBusy(msg) => {
                AppError::Conflict(msg)
            }
            DshIsolationError::Internal(msg) => AppError::Config(msg),
        }
    }
}

// ---------------------------------------------------------------------------
// Public wrappers using configured DSH home
// ---------------------------------------------------------------------------

pub fn list_profiles() -> Result<DshProfilesResponse, DshIsolationError> {
    list_profiles_in(&crate::dsh_config::data_dir())
}

pub fn manage_profile(
    req: DshProfileActionRequest,
) -> Result<DshProfilesResponse, DshIsolationError> {
    manage_profile_in(&crate::dsh_config::data_dir(), req)
}

pub fn align_profiles(req: DshAlignRequest) -> Result<DshAlignResponse, DshIsolationError> {
    align_profiles_in(&crate::dsh_config::data_dir(), req)
}

pub fn list_plugins(
    target_profile: Option<&str>,
) -> Result<DshPluginsListResponse, DshIsolationError> {
    list_plugins_in(
        &crate::dsh_config::data_dir(),
        target_profile.unwrap_or(ACP_PROFILE),
    )
}

pub fn sync_plugins(
    req: DshPluginSyncRequest,
) -> Result<DshPluginSyncResponse, DshIsolationError> {
    sync_plugins_in(&crate::dsh_config::data_dir(), req)
}

// ---------------------------------------------------------------------------
// Core parameterized implementations
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ProfileSnapshot {
    name: String,
    dir: PathBuf,
    is_symlink: bool,
    read_only: bool,
    acp_capable: bool,
    bundles: Vec<String>,
    patch_text: Option<String>,
    providers: IndexMap<String, Yaml>,
}

pub fn list_profiles_in(dsh_home: &Path) -> Result<DshProfilesResponse, DshIsolationError> {
    let snapshots = scan_profiles(dsh_home)?;
    let divergence = compute_divergence(&snapshots);
    let active_profile = resolve_active_profile(dsh_home, &snapshots);

    let profiles = snapshots
        .into_iter()
        .map(|snap| {
            let diverged_providers = divergence
                .per_profile
                .get(&snap.name)
                .cloned()
                .unwrap_or_default();
            let managed_by = if snap.read_only { "electron" } else { "cli" }.to_owned();
            let active = snap.name == active_profile;
            DshProfileInfo {
                name: snap.name,
                managed_by,
                read_only: snap.read_only,
                acp_capable: snap.acp_capable,
                active,
                diverged_providers,
                bundles: snap.bundles,
                path_exists: snap.dir.is_dir(),
            }
        })
        .collect();

    Ok(DshProfilesResponse {
        profiles,
        active_profile,
        diverged: !divergence.authoritative.is_empty(),
    })
}

pub fn manage_profile_in(
    dsh_home: &Path,
    req: DshProfileActionRequest,
) -> Result<DshProfilesResponse, DshIsolationError> {
    let name = req.name.trim();
    validate_profile_name(name)?;

    match req.action.trim() {
        "create" => {
            if name.eq_ignore_ascii_case(DESKTOP_PROFILE) || is_embedding_profile(name) {
                return Err(DshIsolationError::ReadOnlyProfile(format!(
                    "Profile '{name}' is reserved and cannot be created or modified"
                )));
            }
            let profiles_root = dsh_home.join("profiles");
            fs::create_dir_all(&profiles_root).map_err(|err| {
                DshIsolationError::Internal(format!("Failed to create profiles directory: {err}"))
            })?;
            if let Ok(meta) = fs::symlink_metadata(&profiles_root) {
                if is_symlink_or_reparse(&meta) {
                    return Err(DshIsolationError::ReadOnlyProfile(
                        "DSH profiles directory must not be a symlink or junction".into(),
                    ));
                }
            }
            let dir = profile_dir(dsh_home, name);
            match fs::symlink_metadata(&dir) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Ok(_) => {
                    return Err(DshIsolationError::InvalidRequest(format!(
                        "DSH profile '{name}' already exists"
                    )));
                }
                Err(err) => {
                    return Err(DshIsolationError::Internal(format!(
                        "Failed to inspect profile '{name}': {err}"
                    )));
                }
            }

            let patch_content = resolve_initial_patch(dsh_home, req.base_profile.as_deref())?;
            let package_json = json!({
                "name": format!("dsh-profile-{name}"),
                "private": true,
                "dependencies": {},
                "dsh": {
                    "profile": {
                        "bundles": [BASE_BUNDLE, ACP_APP_BUNDLE]
                    }
                }
            });
            let package_bytes = format_json_pretty(&package_json)?;

            // Atomic exclusive directory creation: never delete a pre-existing or concurrently created profile.
            match fs::create_dir(&dir) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Err(DshIsolationError::InvalidRequest(format!(
                        "DSH profile '{name}' already exists"
                    )));
                }
                Err(err) => {
                    return Err(DshIsolationError::Internal(format!(
                        "Failed to create profile '{name}': {err}"
                    )));
                }
            }
            let init_res = (|| {
                ensure_profile_dir_safe(dsh_home, name, &dir)?;
                let cordis_path = dir.join("cordis.yml");
                let pkg_path = dir.join("package.json");
                let patch_path = dir.join("cordis.patch.yml");
                ensure_profile_file_safe(dsh_home, &dir, &cordis_path)?;
                ensure_profile_file_safe(dsh_home, &dir, &pkg_path)?;
                ensure_profile_file_safe(dsh_home, &dir, &patch_path)?;
                write_locked_private(&cordis_path, b"[]\n")?;
                write_locked_private(&pkg_path, &package_bytes)?;
                write_locked_private(&patch_path, patch_content.as_bytes())
            })();
            if let Err(err) = init_res {
                let _ = fs::remove_dir_all(&dir);
                return Err(err);
            }
            list_profiles_in(dsh_home)
        }
        "switch" => {
            if name.eq_ignore_ascii_case(DESKTOP_PROFILE) || is_embedding_profile(name) {
                return Err(DshIsolationError::ReadOnlyProfile(format!(
                    "Profile '{name}' cannot be selected as the active CLI profile"
                )));
            }
            let dir = profile_dir(dsh_home, name);
            if !is_initialized_profile_dir(&dir) {
                return Err(DshIsolationError::InvalidRequest(format!(
                    "DSH profile '{name}' does not exist"
                )));
            }
            ensure_profile_dir_safe(dsh_home, name, &dir)?;
            let pkg = read_profile_package(&dir)?;
            if is_electron_managed(name, &pkg.bundles) {
                return Err(DshIsolationError::ReadOnlyProfile(format!(
                    "Profile '{name}' is managed by Electron and cannot be selected as the active CLI profile"
                )));
            }

            let marker_path = dsh_home.join(ACTIVE_PROFILE_FILE);
            ensure_marker_path_safe(dsh_home, &marker_path)?;
            let marker = json!({ "active_profile": name });
            let bytes = format_json_pretty(&marker)?;
            let _guard = FileLock::acquire(&marker_path)?;
            ensure_marker_path_safe(dsh_home, &marker_path)?;
            atomic_write_private(&marker_path, &bytes)
                .map_err(|err| DshIsolationError::Internal(err.to_string()))?;
            list_profiles_in(dsh_home)
        }
        other => Err(DshIsolationError::InvalidRequest(format!(
            "Unsupported DSH profile action '{other}'; expected 'create' or 'switch'"
        ))),
    }
}

fn ensure_divergence_valid_for_candidates(
    snapshots: &[ProfileSnapshot],
    divergence: &DivergenceReport,
    candidates: &[(PathBuf, ProfileSnapshot, Vec<String>)],
) -> Result<(), DshIsolationError> {
    let applied_ids: BTreeSet<&str> = candidates
        .iter()
        .flat_map(|(_, _, ids)| ids.iter().map(String::as_str))
        .collect();
    for provider_id in &applied_ids {
        if let Some(auth_node) = divergence.authoritative.get(*provider_id) {
            if yaml_has_tagged(auth_node) {
                return Err(DshIsolationError::InvalidRequest(format!(
                    "Authoritative provider '{provider_id}' uses YAML tags (such as !!js); edit cordis.patch.yml directly"
                )));
            }
        }
        if let Some(auth_profile) = divergence.authoritative_sources.get(*provider_id) {
            if let Some(source_snap) = snapshots.iter().find(|s| s.name == *auth_profile) {
                if let Some(text) = &source_snap.patch_text {
                    if slice_has_yaml_reference_tokens(text, auth_profile, "llm-pi-ai")? {
                        return Err(DshIsolationError::InvalidRequest(format!(
                            "Authoritative profile '{auth_profile}' uses YAML tags, anchors, or aliases for provider '{provider_id}'; edit cordis.patch.yml directly"
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn align_profiles_in(
    dsh_home: &Path,
    req: DshAlignRequest,
) -> Result<DshAlignResponse, DshIsolationError> {
    let snapshots = scan_profiles(dsh_home)?;
    let divergence = compute_divergence(&snapshots);

    let mut skipped_read_only = Vec::new();
    let mut candidates: Vec<(PathBuf, ProfileSnapshot, Vec<String>)> = Vec::new();

    for snap in &snapshots {
        let Some(diverged_ids) = divergence.per_profile.get(&snap.name) else {
            continue;
        };
        if diverged_ids.is_empty() {
            continue;
        }
        if snap.read_only || is_embedding_profile(&snap.name) {
            skipped_read_only.push(snap.name.clone());
            continue;
        }
        let patch_path = snap.dir.join("cordis.patch.yml");
        candidates.push((canonical_identity(&patch_path), snap.clone(), diverged_ids.clone()));
    }

    // Acquire all target locks in deterministic canonical path order so partial mutations cannot occur.
    candidates.sort_by(|(a, _, _), (b, _, _)| a.cmp(b));

    for (_, snap, _) in &candidates {
        ensure_profile_dir_safe(dsh_home, &snap.name, &snap.dir)?;
        let patch_path = snap.dir.join("cordis.patch.yml");
        ensure_profile_file_safe(dsh_home, &snap.dir, &patch_path)?;
    }
    ensure_divergence_valid_for_candidates(&snapshots, &divergence, &candidates)?;

    let (active_snapshots, active_divergence, active_candidates, _guards) = if req.dry_run {
        (snapshots, divergence, candidates, Vec::new())
    } else {
        let mut guards = Vec::with_capacity(candidates.len());
        let mut locked_keys = BTreeSet::new();
        for (key, snap, _) in &candidates {
            let patch_path = snap.dir.join("cordis.patch.yml");
            guards.push(FileLock::acquire(&patch_path)?);
            locked_keys.insert(key.clone());
        }

        // Re-read authoritative sources and targets under lock to eliminate TOCTOU staleness.
        let locked_snapshots = scan_profiles(dsh_home)?;
        let locked_div = compute_divergence(&locked_snapshots);
        let mut locked_candidates = Vec::new();
        skipped_read_only.clear();
        for snap in &locked_snapshots {
            let Some(diverged_ids) = locked_div.per_profile.get(&snap.name) else {
                continue;
            };
            if diverged_ids.is_empty() {
                continue;
            }
            if snap.read_only || is_embedding_profile(&snap.name) {
                skipped_read_only.push(snap.name.clone());
                continue;
            }
            let patch_path = snap.dir.join("cordis.patch.yml");
            let key = canonical_identity(&patch_path);
            if !locked_keys.contains(&key) {
                return Err(DshIsolationError::LockBusy(
                    "DSH profiles changed during alignment; retry shortly".into(),
                ));
            }
            locked_candidates.push((key, snap.clone(), diverged_ids.clone()));
        }
        locked_candidates.sort_by(|(a, _, _), (b, _, _)| a.cmp(b));
        ensure_divergence_valid_for_candidates(&locked_snapshots, &locked_div, &locked_candidates)?;
        (locked_snapshots, locked_div, locked_candidates, guards)
    };

    let aligned_providers: Vec<String> = active_divergence.authoritative.keys().cloned().collect();
    let _ = &active_snapshots;

    // Plan every edit (and validate YAML/read-only state under lock) before writing any file.
    let mut plan: Vec<(String, PathBuf, Option<Vec<u8>>, String)> =
        Vec::with_capacity(active_candidates.len());
    for (_, snap, diverged_ids) in &active_candidates {
        let patch_path = snap.dir.join("cordis.patch.yml");
        ensure_profile_dir_safe(dsh_home, &snap.name, &snap.dir)?;
        ensure_profile_file_safe(dsh_home, &snap.dir, &patch_path)?;
        if !req.dry_run {
            let pkg = read_profile_package(&snap.dir)?;
            if is_electron_managed(&snap.name, &pkg.bundles) {
                return Err(DshIsolationError::ReadOnlyProfile(format!(
                    "Profile '{}' became Electron-managed during alignment; aborting",
                    snap.name
                )));
            }
        }
        let original_bytes = match fs::read(&patch_path) {
            Ok(bytes) => Some(bytes),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => {
                return Err(DshIsolationError::Internal(format!(
                    "Failed to read {}/cordis.patch.yml: {err}",
                    snap.name
                )));
            }
        };
        let current_text = read_text(&patch_path)?;
        let mut entry = provider_entry(&current_text, &snap.name)?;
        {
            let providers = entry["config"]["providers"]
                .as_mapping_mut()
                .ok_or_else(|| {
                    DshIsolationError::InvalidRequest(format!(
                        "Invalid DeepSeek Harness providers mapping in profile '{}'",
                        snap.name
                    ))
                })?;
            for provider_id in diverged_ids {
                if let Some(auth_node) = active_divergence.authoritative.get(provider_id) {
                    providers.insert(Yaml::from(provider_id.as_str()), auth_node.clone());
                }
            }
        }
        let next_text = replace_entry(&current_text, &snap.name, "llm-pi-ai", Some(entry))?;
        plan.push((snap.name.clone(), patch_path, original_bytes, next_text));
    }

    let mut updated_profiles: Vec<String> = plan.iter().map(|(name, _, _, _)| name.clone()).collect();
    updated_profiles.sort();
    if req.dry_run {
        return Ok(DshAlignResponse {
            dry_run: true,
            aligned_providers,
            updated_profiles,
            skipped_read_only,
        });
    }

    let mut written: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
    for (_, patch_path, original_bytes, next_text) in plan {
        if let Err(err) = atomic_write_private(&patch_path, next_text.as_bytes()) {
            for (prev_path, prev_bytes) in written.into_iter().rev() {
                match prev_bytes {
                    Some(bytes) => {
                        let _ = atomic_write_private(&prev_path, &bytes);
                    }
                    None => {
                        let _ = fs::remove_file(&prev_path);
                    }
                }
            }
            return Err(DshIsolationError::Internal(err.to_string()));
        }
        written.push((patch_path, original_bytes));
    }

    Ok(DshAlignResponse {
        dry_run: false,
        aligned_providers,
        updated_profiles,
        skipped_read_only,
    })
}

pub fn list_plugins_in(
    dsh_home: &Path,
    target_profile: &str,
) -> Result<DshPluginsListResponse, DshIsolationError> {
    let target = if target_profile.trim().is_empty() {
        ACP_PROFILE
    } else {
        target_profile.trim()
    };
    validate_profile_name(target)?;
    let target_dir = ensure_target_writable(dsh_home, target)?;
    if !is_initialized_profile_dir(&target_dir) {
        return Err(DshIsolationError::InvalidRequest(format!(
            "DSH target profile '{target}' does not exist"
        )));
    }

    let desktop_dir = profile_dir(dsh_home, DESKTOP_PROFILE);
    let desktop_pkg = read_profile_package(&desktop_dir)?;
    let target_pkg = read_profile_package(&target_dir)?;

    let desktop_bundles: BTreeSet<&str> = desktop_pkg.bundles.iter().map(String::as_str).collect();
    let target_bundles: BTreeSet<&str> = target_pkg.bundles.iter().map(String::as_str).collect();

    let mut candidates: BTreeSet<String> = BTreeSet::new();
    for id in desktop_pkg
        .bundles
        .iter()
        .chain(desktop_pkg.dependencies.keys())
    {
        if !is_builtin_bundle(id) && validate_plugin_id(id).is_ok() {
            candidates.insert(id.clone());
        }
    }

    let plugins = candidates
        .into_iter()
        .map(|id| {
            let in_desktop_bundles = desktop_bundles.contains(id.as_str());
            let in_target_bundles = target_bundles.contains(id.as_str());
            let spec = desktop_pkg.dependencies.get(&id).cloned();

            let (classification, reason) = if let Some(reason) = ui_only_reason(&desktop_dir, &id) {
                (DshPluginClassification::UiOnlyExcluded, Some(reason))
            } else if in_target_bundles {
                (DshPluginClassification::Synced, None)
            } else if in_desktop_bundles {
                (DshPluginClassification::Syncable, None)
            } else {
                (
                    DshPluginClassification::Optional,
                    Some("Installed in desktop dependencies but not enabled in desktop bundles".into()),
                )
            };

            DshPluginInfo {
                id,
                spec,
                classification,
                in_desktop_bundles,
                in_target_bundles,
                reason,
            }
        })
        .collect();

    Ok(DshPluginsListResponse {
        source_profile: DESKTOP_PROFILE.to_owned(),
        target_profile: target.to_owned(),
        plugins,
    })
}

pub fn sync_plugins_in(
    dsh_home: &Path,
    req: DshPluginSyncRequest,
) -> Result<DshPluginSyncResponse, DshIsolationError> {
    let target = req.target_profile.trim();
    validate_profile_name(target)?;
    let target_dir = ensure_target_writable(dsh_home, target)?;
    if !is_initialized_profile_dir(&target_dir) {
        return Err(DshIsolationError::InvalidRequest(format!(
            "DSH target profile '{target}' does not exist"
        )));
    }

    let desktop_dir = profile_dir(dsh_home, DESKTOP_PROFILE);
    let desktop_pkg = read_profile_package(&desktop_dir)?;
    let catalog = list_plugins_in(dsh_home, target)?;
    let catalog_map: IndexMap<String, DshPluginInfo> = catalog
        .plugins
        .into_iter()
        .map(|info| (info.id.clone(), info))
        .collect();

    // Validate every requested ID and dependency source before locking or mutating disk.
    let mut to_add: Vec<(String, String)> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    for raw_id in &req.plugin_ids {
        validate_plugin_id(raw_id)?;
        if is_builtin_bundle(raw_id) || is_ui_only_denylisted(raw_id) {
            return Err(DshIsolationError::DisallowedPlugin(format!(
                "Plugin '{raw_id}' is excluded from CLI sync"
            )));
        }
        let Some(info) = catalog_map.get(raw_id) else {
            return Err(DshIsolationError::DisallowedPlugin(format!(
                "Plugin '{raw_id}' is not in the desktop allowlist"
            )));
        };
        match info.classification {
            DshPluginClassification::UiOnlyExcluded => {
                let detail = info
                    .reason
                    .as_deref()
                    .unwrap_or("UI-only plugin cannot be synced to CLI profiles");
                return Err(DshIsolationError::DisallowedPlugin(format!(
                    "Plugin '{raw_id}' is excluded: {detail}"
                )));
            }
            DshPluginClassification::Synced => {
                if seen.insert(raw_id.clone()) {
                    skipped.push(raw_id.clone());
                }
            }
            DshPluginClassification::Syncable | DshPluginClassification::Optional => {
                if seen.insert(raw_id.clone()) {
                    let resolved_spec = resolve_safe_sync_spec(&desktop_dir, &desktop_pkg, raw_id)?;
                    to_add.push((raw_id.clone(), resolved_spec));
                } else {
                    skipped.push(raw_id.clone());
                }
            }
        }
    }

    if to_add.is_empty() {
        return Ok(DshPluginSyncResponse {
            profile: target.to_owned(),
            added: Vec::new(),
            removed: Vec::new(),
            skipped,
        });
    }

    let target_pkg_path = target_dir.join("package.json");
    ensure_profile_file_safe(dsh_home, &target_dir, &target_pkg_path)?;
    let _guard = FileLock::acquire(&target_pkg_path)?;
    ensure_profile_dir_safe(dsh_home, target, &target_dir)?;
    ensure_profile_file_safe(dsh_home, &target_dir, &target_pkg_path)?;
    let mut doc = load_or_init_package_doc(&target_pkg_path, target)?;
    let locked_bundles: Vec<String> = doc
        .pointer("/dsh/profile/bundles")
        .and_then(JsonValue::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if is_electron_managed(target, &locked_bundles) {
        return Err(DshIsolationError::ReadOnlyProfile(format!(
            "Profile '{target}' is managed by Electron and is read-only"
        )));
    }

    let deps = ensure_object_field(&mut doc, "dependencies")?;
    let mut added = Vec::new();
    for (id, spec) in &to_add {
        if locked_bundles.iter().any(|item| item == id) {
            if !skipped.contains(id) {
                skipped.push(id.clone());
            }
            continue;
        }
        deps.insert(id.clone(), JsonValue::String(spec.clone()));
        added.push(id.clone());
    }

    if added.is_empty() {
        return Ok(DshPluginSyncResponse {
            profile: target.to_owned(),
            added,
            removed: Vec::new(),
            skipped,
        });
    }

    let bundles = ensure_bundles_array(&mut doc)?;
    for id in &added {
        let already = bundles.iter().any(|item| item.as_str() == Some(id.as_str()));
        if !already {
            bundles.push(JsonValue::String(id.clone()));
        }
    }

    let bytes = format_json_pretty(&doc)?;
    atomic_write_private(&target_pkg_path, &bytes)
        .map_err(|err| DshIsolationError::Internal(err.to_string()))?;

    Ok(DshPluginSyncResponse {
        profile: target.to_owned(),
        added,
        removed: Vec::new(),
        skipped,
    })
}

// ---------------------------------------------------------------------------
// Profile scanning, validation, and divergence detection
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct ParsedPackage {
    dependencies: IndexMap<String, String>,
    bundles: Vec<String>,
}

struct DivergenceReport {
    /// Authoritative provider YAML value for each genuinely diverged provider key.
    authoritative: IndexMap<String, Yaml>,
    /// Source profile name for each diverged provider key.
    authoritative_sources: IndexMap<String, String>,
    /// Diverged provider keys per profile name (excluding profiles that match authoritative).
    per_profile: IndexMap<String, Vec<String>>,
}

fn is_embedding_profile(name: &str) -> bool {
    EMBEDDING_PROFILES
        .iter()
        .any(|p| p.eq_ignore_ascii_case(name))
}

fn is_builtin_bundle(id: &str) -> bool {
    BUILTIN_BUNDLES.iter().any(|b| b.eq_ignore_ascii_case(id))
}

fn is_ui_only_denylisted(id: &str) -> bool {
    UI_ONLY_DENYLIST.iter().any(|b| b.eq_ignore_ascii_case(id))
}

fn is_windows_reserved_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).to_ascii_lowercase();
    matches!(
        stem.as_str(),
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

/// Walk up to the deepest existing ancestor, canonicalize it, and re-append
/// remaining components while preserving original case and `OsString` encoding.
fn resolve_preserving_case(path: &Path) -> PathBuf {
    let mut missing: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = path;
    loop {
        if let Ok(canon) = fs::canonicalize(cursor) {
            let mut out = canon;
            for part in missing.into_iter().rev() {
                out.push(part);
            }
            return out;
        }
        match (cursor.parent(), cursor.file_name()) {
            (Some(parent), Some(name)) if parent != cursor => {
                missing.push(name.to_os_string());
                cursor = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

fn canonical_identity_from_str(raw: &str) -> PathBuf {
    #[cfg(windows)]
    {
        let stripped = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{unc}")
        } else {
            raw.strip_prefix(r"\\?\").unwrap_or(raw).to_owned()
        };
        PathBuf::from(stripped.to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(raw)
    }
}

fn canonical_identity(path: &Path) -> PathBuf {
    let resolved = resolve_preserving_case(path);
    #[cfg(windows)]
    {
        let raw = resolved.to_string_lossy();
        canonical_identity_from_str(&raw)
    }
    #[cfg(not(windows))]
    {
        resolved
    }
}

fn ensure_marker_path_safe(dsh_home: &Path, marker_path: &Path) -> Result<(), DshIsolationError> {
    if let Ok(meta) = fs::symlink_metadata(marker_path) {
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            return Err(DshIsolationError::ReadOnlyProfile(
                "Refusing to write active DSH profile marker through a symlink or non-file".into(),
            ));
        }
    }
    let home_id = canonical_identity(dsh_home);
    let desktop_id = canonical_identity(&profile_dir(dsh_home, DESKTOP_PROFILE));
    let marker_id = canonical_identity(marker_path);
    if marker_id.parent() != Some(home_id.as_path()) || marker_id.starts_with(&desktop_id) {
        return Err(DshIsolationError::ReadOnlyProfile(
            "Active DSH profile marker escapes DSH home directory".into(),
        ));
    }
    Ok(())
}

fn ensure_profile_dir_safe(
    dsh_home: &Path,
    name: &str,
    dir: &Path,
) -> Result<(), DshIsolationError> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if is_symlink_or_reparse(&meta) {
            return Err(DshIsolationError::ReadOnlyProfile(format!(
                "Profile directory '{name}' must not be a symlink or junction"
            )));
        }
    }
    let profiles_root = canonical_identity(&dsh_home.join("profiles"));
    let desktop_id = canonical_identity(&profile_dir(dsh_home, DESKTOP_PROFILE));
    let target_id = canonical_identity(dir);
    if target_id == desktop_id || target_id.starts_with(&desktop_id) {
        return Err(DshIsolationError::ReadOnlyProfile(format!(
            "Profile '{name}' resolves to the read-only 'desktop' profile"
        )));
    }
    if !target_id.starts_with(&profiles_root) {
        return Err(DshIsolationError::ReadOnlyProfile(format!(
            "Profile '{name}' escapes the DSH profiles directory"
        )));
    }
    Ok(())
}

fn ensure_profile_file_safe(
    dsh_home: &Path,
    profile_dir_path: &Path,
    file_path: &Path,
) -> Result<(), DshIsolationError> {
    if let Ok(meta) = fs::symlink_metadata(file_path) {
        if is_symlink_or_reparse(&meta) {
            return Err(DshIsolationError::ReadOnlyProfile(format!(
                "Refusing to modify symlinked profile file '{}'",
                file_path.file_name().unwrap_or_default().to_string_lossy()
            )));
        }
    }
    let dir_id = canonical_identity(profile_dir_path);
    let desktop_id = canonical_identity(&profile_dir(dsh_home, DESKTOP_PROFILE));
    let file_id = canonical_identity(file_path);
    if file_id.starts_with(&desktop_id) || !file_id.starts_with(&dir_id) {
        return Err(DshIsolationError::ReadOnlyProfile(
            "Refusing to modify a file outside its CLI profile directory".into(),
        ));
    }
    Ok(())
}

fn profile_dir(dsh_home: &Path, name: &str) -> PathBuf {
    dsh_home.join("profiles").join(name)
}

fn is_initialized_profile_dir(dir: &Path) -> bool {
    dir.is_dir() && (dir.join("package.json").is_file() || dir.join("cordis.patch.yml").is_file())
}

fn validate_profile_name(name: &str) -> Result<(), DshIsolationError> {
    let bytes = name.as_bytes();
    let valid_len = (1..=32).contains(&bytes.len());
    let valid_first = bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let valid_rest = bytes
        .iter()
        .skip(1)
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-');
    if valid_len && valid_first && valid_rest && !is_windows_reserved_name(name) {
        Ok(())
    } else {
        Err(DshIsolationError::InvalidRequest(format!(
            "Invalid DSH profile name '{name}': expected ^[a-z0-9][a-z0-9_-]{{0,31}}$ and not a reserved device name"
        )))
    }
}

fn validate_plugin_id(id: &str) -> Result<(), DshIsolationError> {
    if id.is_empty() || id.len() > MAX_PLUGIN_ID_LEN {
        return Err(DshIsolationError::DisallowedPlugin(
            "Plugin ID length is invalid".into(),
        ));
    }
    if id.starts_with('-') {
        return Err(DshIsolationError::DisallowedPlugin(format!(
            "Plugin ID '{id}' must not start with '-'"
        )));
    }
    if id.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(DshIsolationError::DisallowedPlugin(format!(
            "Plugin ID '{id}' must not contain whitespace or control characters"
        )));
    }
    if id.contains("..") || id.contains('\\') {
        return Err(DshIsolationError::DisallowedPlugin(format!(
            "Plugin ID '{id}' contains disallowed path characters"
        )));
    }
    let lower = id.to_ascii_lowercase();
    if lower.starts_with("http:")
        || lower.starts_with("https:")
        || lower.starts_with("file:")
        || lower.starts_with("link:")
        || id.contains(':')
    {
        return Err(DshIsolationError::DisallowedPlugin(format!(
            "Plugin ID '{id}' must not use a URL or path specifier"
        )));
    }
    let is_safe_segment = |seg: &str| {
        !seg.is_empty()
            && !seg.starts_with('.')
            && !seg.ends_with('.')
            && !seg.starts_with('-')
            && !is_windows_reserved_name(seg)
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    let valid = if let Some(rest) = id.strip_prefix('@') {
        match rest.split_once('/') {
            Some((scope, name)) => {
                !name.contains('/') && is_safe_segment(scope) && is_safe_segment(name)
            }
            None => false,
        }
    } else {
        !id.contains('/') && is_safe_segment(id)
    };
    if !valid {
        return Err(DshIsolationError::DisallowedPlugin(format!(
            "Plugin ID '{id}' is not a valid package identifier"
        )));
    }
    Ok(())
}

fn validate_registry_dep_spec(spec: &str) -> bool {
    if spec.is_empty() || spec.len() > MAX_DEP_SPEC_LEN || spec.trim() != spec {
        return false;
    }
    if spec.contains("..") {
        return false;
    }
    if !spec.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'.' | b'_' | b'-' | b'+' | b'^' | b'~' | b'<' | b'>' | b'=' | b'*' | b'|' | b' '
            )
    }) {
        return false;
    }
    // Any '|' must appear as an exact '||' operator.
    let bytes = spec.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'|' {
            if i + 1 >= bytes.len() || bytes[i + 1] != b'|' {
                return false;
            }
            if i + 2 < bytes.len() && bytes[i + 2] == b'|' {
                return false;
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    // Reject flag-like tokens starting with '-', allowing standalone '-' only between version tokens.
    let tokens: Vec<&str> = spec.split(' ').filter(|t| !t.is_empty()).collect();
    if tokens.is_empty() {
        return false;
    }
    for (idx, token) in tokens.iter().enumerate() {
        if *token == "-" {
            let valid_range = idx > 0
                && idx + 1 < tokens.len()
                && tokens[idx - 1] != "-"
                && tokens[idx + 1] != "-"
                && tokens[idx - 1] != "||"
                && tokens[idx + 1] != "||";
            if !valid_range {
                return false;
            }
        } else if token.starts_with('-') {
            return false;
        }
    }
    true
}

fn resolve_safe_sync_spec(
    desktop_dir: &Path,
    desktop_pkg: &ParsedPackage,
    id: &str,
) -> Result<String, DshIsolationError> {
    if let Some(nm_dir) = desktop_node_module_dir(desktop_dir, id) {
        if nm_dir.is_dir() {
            return Ok(format!("link:../desktop/node_modules/{id}"));
        }
    }
    if let Some(spec) = desktop_pkg.dependencies.get(id) {
        if validate_registry_dep_spec(spec) {
            return Ok(spec.clone());
        }
        return Err(DshIsolationError::DisallowedPlugin(format!(
            "Plugin '{id}' has a disallowed dependency specifier in desktop package.json and is not installed locally"
        )));
    }
    Err(DshIsolationError::DisallowedPlugin(format!(
        "Plugin '{id}' is neither installed in desktop/node_modules nor backed by a safe registry specifier"
    )))
}

fn is_electron_managed(name: &str, bundles: &[String]) -> bool {
    name.eq_ignore_ascii_case(DESKTOP_PROFILE)
        || bundles
            .iter()
            .any(|b| b.eq_ignore_ascii_case(DESKTOP_HOST_BUNDLE))
}

fn ensure_target_writable(dsh_home: &Path, target: &str) -> Result<PathBuf, DshIsolationError> {
    if target.eq_ignore_ascii_case(DESKTOP_PROFILE) || is_embedding_profile(target) {
        return Err(DshIsolationError::ReadOnlyProfile(format!(
            "Profile '{target}' is read-only and cannot be modified"
        )));
    }
    let dir = profile_dir(dsh_home, target);
    ensure_profile_dir_safe(dsh_home, target, &dir)?;
    let pkg = read_profile_package(&dir)?;
    if is_electron_managed(target, &pkg.bundles) {
        return Err(DshIsolationError::ReadOnlyProfile(format!(
            "Profile '{target}' is managed by Electron and is read-only"
        )));
    }
    Ok(dir)
}

fn scan_profiles(dsh_home: &Path) -> Result<Vec<ProfileSnapshot>, DshIsolationError> {
    let profiles_root = dsh_home.join("profiles");
    let entries_iter = match fs::read_dir(&profiles_root) {
        Ok(iter) => iter,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(DshIsolationError::Internal(format!(
                "Failed to read {}: {err}",
                profiles_root.display()
            )));
        }
    };

    let mut names = Vec::new();
    for entry in entries_iter {
        let entry = entry.map_err(|err| {
            DshIsolationError::Internal(format!(
                "Failed to inspect {}: {err}",
                profiles_root.display()
            ))
        })?;
        let path = entry.path();
        if !is_initialized_profile_dir(&path) {
            continue;
        }
        if let Some(name) = entry.file_name().to_str() {
            names.push(name.to_owned());
        }
    }
    names.sort();

    let mut by_identity: IndexMap<PathBuf, ProfileSnapshot> = IndexMap::new();
    for name in names {
        let dir = profile_dir(dsh_home, &name);
        let identity = canonical_identity(&dir);
        let pkg = read_profile_package(&dir)?;
        let is_symlink = fs::symlink_metadata(&dir)
            .map(|m| is_symlink_or_reparse(&m))
            .unwrap_or(false);
        let read_only = is_electron_managed(&name, &pkg.bundles) || is_symlink;
        let acp_capable = pkg.bundles.iter().any(|b| b.eq_ignore_ascii_case(ACP_APP_BUNDLE));
        let patch_path = dir.join("cordis.patch.yml");
        let (patch_text, providers) = if patch_path.is_file() {
            let text = read_text(&patch_path)?;
            let providers = read_providers_map(&text, &name)?;
            (Some(text), providers)
        } else {
            (None, IndexMap::new())
        };
        let snap = ProfileSnapshot {
            name,
            dir,
            is_symlink,
            read_only,
            acp_capable,
            bundles: pkg.bundles,
            patch_text,
            providers,
        };
        if let Some(existing) = by_identity.get(&identity) {
            let rank = |s: &ProfileSnapshot| {
                (
                    s.name.eq_ignore_ascii_case(DESKTOP_PROFILE),
                    !s.is_symlink,
                    s.read_only,
                )
            };
            if rank(&snap) > rank(existing) {
                by_identity.insert(identity, snap);
            }
        } else {
            by_identity.insert(identity, snap);
        }
    }
    let mut snapshots: Vec<ProfileSnapshot> = by_identity.into_values().collect();
    snapshots.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(snapshots)
}

fn resolve_active_profile(dsh_home: &Path, snapshots: &[ProfileSnapshot]) -> String {
    let marker_path = dsh_home.join(ACTIVE_PROFILE_FILE);
    if let Ok(text) = fs::read_to_string(&marker_path) {
        if let Ok(value) = serde_json::from_str::<JsonValue>(&text) {
            if let Some(active) = value.get("active_profile").and_then(JsonValue::as_str) {
                if validate_profile_name(active).is_ok()
                    && !is_embedding_profile(active)
                    && snapshots
                        .iter()
                        .any(|snap| snap.name == active && !snap.read_only)
                {
                    return active.to_owned();
                }
            }
        }
    }
    if snapshots
        .iter()
        .any(|snap| snap.name == ACP_PROFILE && !snap.read_only)
    {
        ACP_PROFILE.to_owned()
    } else {
        WEB_PROFILE.to_owned()
    }
}

fn ensure_read_path_within(root: &Path, target: &Path, label: &str) -> Result<(), DshIsolationError> {
    let root_id = canonical_identity(root);
    let target_id = canonical_identity(target);
    if !target_id.starts_with(&root_id) {
        return Err(DshIsolationError::ReadOnlyProfile(format!(
            "Refusing to read {label} outside its DSH profile directory"
        )));
    }
    Ok(())
}

fn resolve_initial_patch(
    dsh_home: &Path,
    base_profile: Option<&str>,
) -> Result<String, DshIsolationError> {
    let profiles_root = dsh_home.join("profiles");
    if let Some(base) = base_profile.map(str::trim).filter(|s| !s.is_empty()) {
        validate_profile_name(base)?;
        let base_dir = profile_dir(dsh_home, base);
        ensure_read_path_within(&profiles_root, &base_dir, &format!("profile '{base}'"))?;
        if !is_initialized_profile_dir(&base_dir) {
            return Err(DshIsolationError::InvalidRequest(format!(
                "Base DSH profile '{base}' does not exist"
            )));
        }
        let base_patch = base_dir.join("cordis.patch.yml");
        ensure_read_path_within(&base_dir, &base_patch, &format!("{base}/cordis.patch.yml"))?;
        return if base_patch.is_file() {
            read_text(&base_patch)
        } else {
            Ok("[]\n".to_owned())
        };
    }
    for fallback in [ACP_PROFILE, WEB_PROFILE] {
        let base_dir = profile_dir(dsh_home, fallback);
        if !is_initialized_profile_dir(&base_dir) {
            continue;
        }
        if ensure_read_path_within(&profiles_root, &base_dir, fallback).is_err() {
            continue;
        }
        let patch = base_dir.join("cordis.patch.yml");
        if ensure_read_path_within(&base_dir, &patch, &format!("{fallback}/cordis.patch.yml"))
            .is_err()
        {
            continue;
        }
        if patch.is_file() {
            return read_text(&patch);
        }
    }
    Ok("[]\n".to_owned())
}

fn compute_divergence(snapshots: &[ProfileSnapshot]) -> DivergenceReport {
    let eligible: Vec<&ProfileSnapshot> = snapshots
        .iter()
        .filter(|s| !is_embedding_profile(&s.name))
        .collect();
    // Determine precedence order: web -> desktop -> acp -> remaining sorted names.
    let mut ordered_indices: Vec<usize> = Vec::with_capacity(eligible.len());
    for preferred in AUTHORITATIVE_ORDER {
        if let Some(idx) = eligible.iter().position(|s| s.name == preferred) {
            ordered_indices.push(idx);
        }
    }
    for (idx, snap) in eligible.iter().enumerate() {
        if !AUTHORITATIVE_ORDER.contains(&snap.name.as_str()) {
            ordered_indices.push(idx);
        }
    }

    // Collect every provider key present in at least one eligible profile, along with the
    // authoritative raw YAML value from the highest-precedence profile that defines it.
    let mut auth_by_key: IndexMap<String, (String, Yaml, Yaml)> = IndexMap::new();
    for &idx in &ordered_indices {
        let snap = eligible[idx];
        if snap.patch_text.is_none() {
            continue;
        }
        for (provider_id, node) in &snap.providers {
            auth_by_key
                .entry(provider_id.clone())
                .or_insert_with(|| {
                    (
                        snap.name.clone(),
                        node.clone(),
                        canonicalize_provider_yaml(node),
                    )
                });
        }
    }

    let mut authoritative: IndexMap<String, Yaml> = IndexMap::new();
    let mut authoritative_sources: IndexMap<String, String> = IndexMap::new();
    let mut per_profile: IndexMap<String, Vec<String>> = IndexMap::new();

    for (provider_id, (source_name, raw_auth, canon_auth)) in auth_by_key {
        let mut diverged_here = false;
        for snap in &eligible {
            if let Some(copy) = snap.providers.get(&provider_id) {
                if canonicalize_provider_yaml(copy) != canon_auth {
                    diverged_here = true;
                    per_profile
                        .entry(snap.name.clone())
                        .or_default()
                        .push(provider_id.clone());
                }
            }
        }
        if diverged_here {
            authoritative.insert(provider_id.clone(), raw_auth);
            authoritative_sources.insert(provider_id, source_name);
        }
    }

    // Keep provider lists deterministic.
    authoritative.sort_keys();
    authoritative_sources.sort_keys();
    for list in per_profile.values_mut() {
        list.sort();
    }

    DivergenceReport {
        authoritative,
        authoritative_sources,
        per_profile,
    }
}

/// Normalize a provider YAML node for divergence comparison (matches Branch 1 semantics):
/// - sort mapping keys recursively for order-independent comparison,
/// - default omitted `input` on sequence model entries to `["text"]`,
/// - leave explicit `input: null` untouched so it stays diverged.
fn canonicalize_provider_yaml(node: &Yaml) -> Yaml {
    let Some(mapping) = node.as_mapping() else {
        return canonicalize_yaml(node);
    };
    let mut pairs: Vec<(Yaml, Yaml)> = mapping
        .iter()
        .map(|(k, v)| {
            let val = if k.as_str() == Some("models") {
                canonicalize_models_yaml(v)
            } else {
                canonicalize_yaml(v)
            };
            (canonicalize_yaml(k), val)
        })
        .collect();
    sort_yaml_pairs(&mut pairs);
    Yaml::Mapping(pairs.into_iter().collect())
}

fn canonicalize_models_yaml(models: &Yaml) -> Yaml {
    match models {
        Yaml::Sequence(items) => Yaml::Sequence(items.iter().map(canonicalize_model_yaml).collect()),
        other => canonicalize_yaml(other),
    }
}

fn canonicalize_model_yaml(model: &Yaml) -> Yaml {
    let Some(mapping) = model.as_mapping() else {
        return canonicalize_yaml(model);
    };
    let mut has_input_key = false;
    let mut pairs: Vec<(Yaml, Yaml)> = mapping
        .iter()
        .map(|(k, v)| {
            if k.as_str() == Some("input") {
                has_input_key = true;
            }
            (canonicalize_yaml(k), canonicalize_yaml(v))
        })
        .collect();
    if !has_input_key {
        pairs.push((
            Yaml::String("input".to_owned()),
            Yaml::Sequence(vec![Yaml::String("text".to_owned())]),
        ));
    }
    sort_yaml_pairs(&mut pairs);
    Yaml::Mapping(pairs.into_iter().collect())
}

fn yaml_has_tagged(value: &Yaml) -> bool {
    match value {
        Yaml::Tagged(_) => true,
        Yaml::Sequence(items) => items.iter().any(yaml_has_tagged),
        Yaml::Mapping(map) => map.iter().any(|(k, v)| yaml_has_tagged(k) || yaml_has_tagged(v)),
        _ => false,
    }
}

fn canonicalize_yaml(value: &Yaml) -> Yaml {
    match value {
        Yaml::Sequence(items) => Yaml::Sequence(items.iter().map(canonicalize_yaml).collect()),
        Yaml::Mapping(map) => {
            let mut pairs: Vec<(Yaml, Yaml)> = map
                .iter()
                .map(|(k, v)| (canonicalize_yaml(k), canonicalize_yaml(v)))
                .collect();
            sort_yaml_pairs(&mut pairs);
            Yaml::Mapping(pairs.into_iter().collect())
        }
        other => other.clone(),
    }
}

fn sort_yaml_pairs(pairs: &mut [(Yaml, Yaml)]) {
    pairs.sort_by(|(a, _), (b, _)| yaml_sort_key(a).cmp(&yaml_sort_key(b)));
}

fn yaml_sort_key(value: &Yaml) -> String {
    match value {
        Yaml::String(s) => format!("s:{s}"),
        Yaml::Bool(b) => format!("b:{b}"),
        Yaml::Number(n) => format!("n:{n}"),
        Yaml::Null => "z:null".to_owned(),
        other => format!("o:{other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Plugin package.json helpers
// ---------------------------------------------------------------------------

fn relative_profile_file_label(path: &Path) -> String {
    let file = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    if let Some(profile) = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
    {
        format!("{profile}/{file}")
    } else {
        file.to_owned()
    }
}

fn read_profile_package(dir: &Path) -> Result<ParsedPackage, DshIsolationError> {
    let path = dir.join("package.json");
    let label = relative_profile_file_label(&path);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ParsedPackage::default());
        }
        Err(err) => {
            return Err(DshIsolationError::Internal(format!(
                "Failed to read {label}: {err}"
            )));
        }
    };
    let value: JsonValue = serde_json::from_str(&text).map_err(|err| {
        DshIsolationError::InvalidRequest(format!("Invalid JSON in {label}: {err}"))
    })?;

    let mut dependencies = IndexMap::new();
    if let Some(obj) = value.get("dependencies").and_then(JsonValue::as_object) {
        for (key, val) in obj {
            if let Some(spec) = val.as_str() {
                dependencies.insert(key.clone(), spec.to_owned());
            }
        }
    }

    let bundles = value
        .pointer("/dsh/profile/bundles")
        .and_then(JsonValue::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    Ok(ParsedPackage {
        dependencies,
        bundles,
    })
}

fn desktop_node_module_dir(desktop_dir: &Path, pkg_id: &str) -> Option<PathBuf> {
    if validate_plugin_id(pkg_id).is_err() {
        return None;
    }
    let nm_root = desktop_dir.join("node_modules");
    let mut path = nm_root.clone();
    for segment in pkg_id.split('/') {
        path.push(segment);
    }
    let root_id = canonical_identity(&nm_root);
    let target_id = canonical_identity(&path);
    if !target_id.starts_with(&root_id) {
        return None;
    }
    Some(path)
}

fn ui_only_reason(desktop_dir: &Path, pkg_id: &str) -> Option<String> {
    if is_ui_only_denylisted(pkg_id) {
        return Some("Known desktop UI-only plugin".to_owned());
    }
    let nm_root = desktop_dir.join("node_modules");
    let module_dir = desktop_node_module_dir(desktop_dir, pkg_id)?;
    let pkg_json = module_dir.join("package.json");
    if !canonical_identity(&pkg_json).starts_with(canonical_identity(&nm_root)) {
        return Some("Installed plugin package.json escapes desktop/node_modules".to_owned());
    }
    match fs::symlink_metadata(&pkg_json) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return Some("Installed plugin package.json is unreadable".to_owned()),
        Ok(meta) if is_symlink_or_reparse(&meta) => {
            // Symlink must stay contained inside desktop/node_modules (checked above).
        }
        Ok(_) => {}
    }
    let text = match fs::read_to_string(&pkg_json) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return Some("Installed plugin package.json is unreadable".to_owned()),
    };
    let value: JsonValue = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(_) => return Some("Installed plugin package.json is invalid JSON".to_owned()),
    };
    if value
        .pointer("/dsh/uiOnly")
        .and_then(JsonValue::as_bool)
        == Some(true)
    {
        return Some("Package declares dsh.uiOnly".to_owned());
    }
    for dep_key in ["dependencies", "peerDependencies"] {
        if value
            .get(dep_key)
            .and_then(JsonValue::as_object)
            .is_some_and(|map| map.keys().any(|k| k.eq_ignore_ascii_case("electron")))
        {
            return Some("Package depends on Electron".to_owned());
        }
    }
    let keywords: Vec<String> = value
        .get("keywords")
        .and_then(JsonValue::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(JsonValue::as_str)
                .map(|s| s.to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();

    if keywords.iter().any(|k| {
        matches!(
            k.as_str(),
            "dsh-client-ui" | "electron-ui" | "electron-only" | "ui-only" | "desktop-ui" | "dsh-ui"
        )
    }) {
        return Some("Package declares UI-only keywords".to_owned());
    }
    let has_electron = keywords.iter().any(|k| k == "electron");
    let has_ui = keywords
        .iter()
        .any(|k| k.contains("ui") || k.contains("widget") || k.contains("desktop"));
    if has_electron && has_ui {
        return Some("Package declares Electron UI keywords".to_owned());
    }
    None
}

fn load_or_init_package_doc(path: &Path, profile: &str) -> Result<JsonValue, DshIsolationError> {
    let label = relative_profile_file_label(path);
    match fs::read_to_string(path) {
        Ok(text) => {
            let value: JsonValue = serde_json::from_str(&text).map_err(|err| {
                DshIsolationError::InvalidRequest(format!("Invalid JSON in {label}: {err}"))
            })?;
            if !value.is_object() {
                return Err(DshIsolationError::InvalidRequest(format!(
                    "Expected JSON object in {label}"
                )));
            }
            Ok(value)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(json!({
            "name": format!("dsh-profile-{profile}"),
            "private": true,
            "dependencies": {},
            "dsh": {
                "profile": {
                    "bundles": [BASE_BUNDLE]
                }
            }
        })),
        Err(err) => Err(DshIsolationError::Internal(format!(
            "Failed to read {label}: {err}"
        ))),
    }
}

fn ensure_object_field<'a>(
    doc: &'a mut JsonValue,
    key: &str,
) -> Result<&'a mut JsonMap<String, JsonValue>, DshIsolationError> {
    let root = doc
        .as_object_mut()
        .ok_or_else(|| DshIsolationError::InvalidRequest("package.json must be an object".into()))?;
    let entry = root
        .entry(key.to_owned())
        .or_insert_with(|| JsonValue::Object(JsonMap::new()));
    entry.as_object_mut().ok_or_else(|| {
        DshIsolationError::InvalidRequest(format!("package.json field '{key}' must be an object"))
    })
}

fn ensure_bundles_array(doc: &mut JsonValue) -> Result<&mut Vec<JsonValue>, DshIsolationError> {
    let dsh = ensure_object_field(doc, "dsh")?;
    let profile = dsh
        .entry("profile".to_owned())
        .or_insert_with(|| JsonValue::Object(JsonMap::new()))
        .as_object_mut()
        .ok_or_else(|| {
            DshIsolationError::InvalidRequest("package.json field 'dsh.profile' must be an object".into())
        })?;
    let bundles = profile
        .entry("bundles".to_owned())
        .or_insert_with(|| JsonValue::Array(Vec::new()));
    bundles.as_array_mut().ok_or_else(|| {
        DshIsolationError::InvalidRequest(
            "package.json field 'dsh.profile.bundles' must be an array".into(),
        )
    })
}

fn format_json_pretty(value: &JsonValue) -> Result<Vec<u8>, DshIsolationError> {
    let mut text = serde_json::to_string_pretty(value)
        .map_err(|err| DshIsolationError::Internal(err.to_string()))?;
    text.push('\n');
    Ok(text.into_bytes())
}

// ---------------------------------------------------------------------------
// YAML patch splicing & locking (mirrors dsh_config.rs without modifying it)
// ---------------------------------------------------------------------------

fn read_text(path: &Path) -> Result<String, DshIsolationError> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(text
            .strip_prefix('\u{feff}')
            .map(str::to_owned)
            .unwrap_or(text)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(err) => Err(DshIsolationError::Internal(format!(
            "Failed to read {}: {err}",
            relative_profile_file_label(path)
        ))),
    }
}

fn entries(text: &str, profile: &str) -> Result<Vec<Yaml>, DshIsolationError> {
    let value: Yaml = serde_yaml::from_str(text).map_err(|err| {
        DshIsolationError::InvalidRequest(format!(
            "Invalid DeepSeek Harness profile YAML in '{profile}': {err}"
        ))
    })?;
    match value {
        Yaml::Null => Ok(Vec::new()),
        Yaml::Sequence(items) => Ok(items),
        _ => Err(DshIsolationError::InvalidRequest(format!(
            "DeepSeek Harness profile '{profile}' must be a YAML sequence"
        ))),
    }
}

fn provider_entry(text: &str, profile: &str) -> Result<Yaml, DshIsolationError> {
    let found: Vec<_> = entries(text, profile)?
        .into_iter()
        .filter(|entry| entry["id"].as_str() == Some("llm-pi-ai"))
        .collect();
    if found.len() > 1 {
        return Err(DshIsolationError::InvalidRequest(format!(
            "Duplicate llm-pi-ai overrides in profile '{profile}'"
        )));
    }
    let mut entry = found.into_iter().next().unwrap_or_else(|| {
        serde_yaml::to_value(json!({ "id": "llm-pi-ai", "config": { "providers": {} } })).unwrap()
    });
    if entry.get("config").is_none() {
        entry["config"] = Yaml::Mapping(YamlMapping::new());
    }
    if !entry["config"].is_mapping() {
        return Err(DshIsolationError::InvalidRequest(format!(
            "Invalid DeepSeek Harness llm-pi-ai configuration in profile '{profile}'"
        )));
    }
    if entry["config"].get("providers").is_none() {
        entry["config"]["providers"] = Yaml::Mapping(YamlMapping::new());
    }
    if !entry["config"]["providers"].is_mapping() {
        return Err(DshIsolationError::InvalidRequest(format!(
            "Invalid DeepSeek Harness providers mapping in profile '{profile}'"
        )));
    }
    Ok(entry)
}

fn read_providers_map(text: &str, profile: &str) -> Result<IndexMap<String, Yaml>, DshIsolationError> {
    let entry = provider_entry(text, profile)?;
    let mut out = IndexMap::new();
    if let Some(mapping) = entry["config"]["providers"].as_mapping() {
        for (key, value) in mapping {
            if let Some(id) = key.as_str() {
                out.insert(id.to_owned(), value.clone());
            }
        }
    }
    Ok(out)
}

fn slice_has_yaml_reference_tokens(
    text: &str,
    profile: &str,
    id: &str,
) -> Result<bool, DshIsolationError> {
    let parsed = entries(text, profile)?;
    let matching: Vec<_> = parsed
        .iter()
        .enumerate()
        .filter(|(_, item)| item["id"].as_str() == Some(id))
        .map(|(idx, _)| idx)
        .collect();
    if matching.len() > 1 {
        return Err(DshIsolationError::InvalidRequest(format!(
            "Duplicate DeepSeek Harness plugin id '{id}'"
        )));
    }
    let Some(&index) = matching.first() else {
        return Ok(false);
    };
    let mut starts = Vec::new();
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        if line.starts_with("- ") || line.trim_end() == "-" {
            starts.push(offset);
        }
        offset += line.len();
    }
    if parsed.len() != starts.len() {
        return Err(DshIsolationError::InvalidRequest(
            "Use block-style YAML for the DeepSeek Harness profile".into(),
        ));
    }
    let end = starts.get(index + 1).copied().unwrap_or(text.len());
    Ok(text[starts[index]..end]
        .lines()
        .any(crate::omp_config::has_yaml_reference_tokens))
}

fn replace_entry(
    text: &str,
    profile: &str,
    id: &str,
    entry: Option<Yaml>,
) -> Result<String, DshIsolationError> {
    let parsed = entries(text, profile)?;
    let matching: Vec<_> = parsed
        .iter()
        .enumerate()
        .filter(|(_, item)| item["id"].as_str() == Some(id))
        .map(|(idx, _)| idx)
        .collect();
    if matching.len() > 1 {
        return Err(DshIsolationError::InvalidRequest(format!(
            "Duplicate DeepSeek Harness plugin id '{id}' in profile '{profile}'"
        )));
    }
    let next = splice_patch(text, &parsed, matching.first().copied(), entry)?;
    entries(&next, profile).map_err(|_| {
        DshIsolationError::InvalidRequest(
            "This change would leave a YAML alias without its anchor; edit cordis.patch.yml directly"
                .into(),
        )
    })?;
    Ok(next)
}

fn splice_patch(
    text: &str,
    parsed: &[Yaml],
    index: Option<usize>,
    entry: Option<Yaml>,
) -> Result<String, DshIsolationError> {
    let empty = if parsed.is_empty() || (parsed.len() == 1 && index.is_some()) {
        "[]\n"
    } else {
        ""
    };
    let reserialized = entry.is_some();
    let replacement = entry
        .map(|item| serde_yaml::to_string(&vec![item]))
        .transpose()
        .map_err(|err| DshIsolationError::Internal(err.to_string()))?
        .unwrap_or_else(|| empty.to_owned());

    if parsed.is_empty() {
        let mut next: String = text
            .split_inclusive('\n')
            .filter(|line| line.trim().is_empty() || line.trim_start().starts_with('#'))
            .collect();
        if !next.is_empty() && !next.ends_with('\n') {
            next.push('\n');
        }
        next.push_str(&replacement);
        return Ok(next);
    }

    let mut starts = Vec::new();
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        if line.starts_with("- ") || line.trim_end() == "-" {
            starts.push(offset);
        }
        offset += line.len();
    }
    if parsed.len() != starts.len() {
        return Err(DshIsolationError::InvalidRequest(
            "Use block-style YAML for the DeepSeek Harness profile".into(),
        ));
    }

    if let Some(index) = index {
        let end = starts.get(index + 1).copied().unwrap_or(text.len());
        if reserialized
            && text[starts[index]..end]
                .lines()
                .any(crate::omp_config::has_yaml_reference_tokens)
        {
            return Err(DshIsolationError::InvalidRequest(
                "This DeepSeek Harness profile entry uses YAML tags (such as !!js), anchors or aliases; edit it in cordis.patch.yml directly"
                    .into(),
            ));
        }
        Ok(format!(
            "{}{}{}",
            &text[..starts[index]],
            replacement,
            &text[end..]
        ))
    } else if replacement.is_empty() {
        Ok(text.to_owned())
    } else {
        Ok(format!(
            "{}{}{}",
            text,
            if text.is_empty() || text.ends_with('\n') {
                ""
            } else {
                "\n"
            },
            replacement
        ))
    }
}

fn write_locked_private(path: &Path, bytes: &[u8]) -> Result<(), DshIsolationError> {
    let _guard = FileLock::acquire(path)?;
    atomic_write_private(path, bytes)
        .map_err(|err| DshIsolationError::Internal(err.to_string()))
}

struct FileLock(PathBuf);

impl FileLock {
    fn acquire(path: &Path) -> Result<Self, DshIsolationError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                DshIsolationError::Internal(format!(
                    "Failed to create {}: {err}",
                    parent.display()
                ))
            })?;
        }
        let target = resolve_preserving_case(path);
        let mut lock_os = target.into_os_string();
        lock_os.push(".lock");
        let lock = PathBuf::from(lock_os);
        if let Ok(meta) = fs::symlink_metadata(&lock) {
            if is_symlink_or_reparse(&meta) {
                return Err(DshIsolationError::ReadOnlyProfile(
                    "Refusing to use symlinked lock file".into(),
                ));
            }
        }
        match Self::create(&lock) {
            Ok(guard) => Ok(guard),
            Err(DshIsolationError::LockBusy(_)) if clear_stale_lock(&lock) => Self::create(&lock),
            Err(err) => Err(err),
        }
    }

    fn create(lock: &Path) -> Result<Self, DshIsolationError> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(lock)
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::AlreadyExists {
                    DshIsolationError::LockBusy(
                        "DeepSeek Harness is saving its configuration; retry shortly".into(),
                    )
                } else {
                    DshIsolationError::Internal(format!(
                        "Failed to create lock {}: {err}",
                        lock.display()
                    ))
                }
            })?;
        let guard = Self(lock.to_path_buf());
        writeln!(file, "{}", std::process::id()).map_err(|err| {
            DshIsolationError::Internal(format!("Failed to write lock {}: {err}", lock.display()))
        })?;
        Ok(guard)
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn clear_stale_lock(lock: &Path) -> bool {
    let Ok(before_meta) = fs::symlink_metadata(lock) else {
        return false;
    };
    if is_symlink_or_reparse(&before_meta) || !before_meta.is_file() {
        return false;
    }
    let before_modified = before_meta.modified().ok();
    let before_len = before_meta.len();
    #[cfg(unix)]
    let before_id = {
        use std::os::unix::fs::MetadataExt;
        (before_meta.dev(), before_meta.ino())
    };
    let before_text = fs::read_to_string(lock).ok();
    let owner_gone = before_text
        .as_deref()
        .and_then(|text| text.trim().parse::<u32>().ok())
        .is_some_and(|pid| !process_is_alive(pid));
    let too_old = before_modified
        .and_then(|modified| modified.elapsed().ok())
        .is_some_and(|age| age > STALE_LOCK_AGE);
    if !(owner_gone || too_old) {
        return false;
    }
    // Re-check identity/content immediately before unlinking to minimize TOCTOU races.
    let Ok(after_meta) = fs::symlink_metadata(lock) else {
        return false;
    };
    if is_symlink_or_reparse(&after_meta) || !after_meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (after_meta.dev(), after_meta.ino()) != before_id {
            return false;
        }
    }
    if after_meta.modified().ok() != before_modified
        || after_meta.len() != before_len
        || fs::read_to_string(lock).ok() != before_text
    {
        return false;
    }
    fs::remove_file(lock).is_ok()
}

#[cfg(unix)]
fn process_is_alive(pid: u32) -> bool {
    let Ok(pid) = i32::try_from(pid) else {
        return true;
    };
    if pid <= 0 {
        return true;
    }
    let res = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if res == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(windows)]
fn process_is_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_INVALID_PARAMETER, STILL_ACTIVE,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return true;
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return unsafe { GetLastError() } != ERROR_INVALID_PARAMETER;
    }
    let mut exit_code = 0u32;
    let queried = unsafe { GetExitCodeProcess(handle, &mut exit_code) } != 0;
    unsafe { CloseHandle(handle) };
    !queried || exit_code == STILL_ACTIVE as u32
}

#[cfg(not(any(unix, windows)))]
fn process_is_alive(_pid: u32) -> bool {
    true
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn write_file(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn seed_desktop_and_acp_plugins(root: &Path) {
        let desktop_pkg = json!({
            "name": "dsh-profile-desktop",
            "private": true,
            "dependencies": {
                "@local/browser-mcp": "link:../../local/browser-mcp",
                "billion-context": "^0.2.0",
                "ds-harness-remote": "^0.1.0",
                "dsh-comfyui": "^1.2.3",
                "dsh-purge-community": "https://example.com/dsh-purge-community-1.0.0.tgz",
                "dsh-whale-widget": "^0.5.0",
                "dshmarket": "^0.3.0",
                "ui-extra": "^0.1.0",
                "electron-ui-extra": "^0.1.0"
            },
            "dsh": {
                "profile": {
                    "bundles": [
                        "@deepseek-ai/dsh-base",
                        "@deepseek-ai/dsh-web-app",
                        "@deepseek-ai/dsh-desktop-host",
                        "billion-context",
                        "@local/browser-mcp",
                        "dsh-whale-widget",
                        "@deepseek-ai/dsh-client-ui-connectors",
                        "dshmarket",
                        "ds-harness-remote",
                        "dsh-purge-community",
                        "ui-extra",
                        "electron-ui-extra"
                    ]
                }
            }
        });
        let acp_pkg = json!({
            "name": "dsh-profile-acp",
            "private": true,
            "dependencies": {
                "dsh-purge-community": "link:../desktop/node_modules/dsh-purge-community"
            },
            "dsh": {
                "profile": {
                    "bundles": [
                        "@deepseek-ai/dsh-base",
                        "@deepseek-ai/dsh-acp-app",
                        "dsh-purge-community"
                    ]
                }
            }
        });

        write_file(
            &root.join("profiles/desktop/package.json"),
            &serde_json::to_string_pretty(&desktop_pkg).unwrap(),
        );
        write_file(
            &root.join("profiles/desktop/node_modules/ui-extra/package.json"),
            &serde_json::to_string_pretty(&json!({
                "name": "ui-extra",
                "keywords": ["dsh-client-ui"]
            }))
            .unwrap(),
        );
        write_file(
            &root.join("profiles/desktop/node_modules/electron-ui-extra/package.json"),
            &serde_json::to_string_pretty(&json!({
                "name": "electron-ui-extra",
                "keywords": ["electron", "desktop-ui"]
            }))
            .unwrap(),
        );
        write_file(
            &root.join("profiles/acp/package.json"),
            &serde_json::to_string_pretty(&acp_pkg).unwrap(),
        );
    }

    #[test]
    fn classifies_profiles_and_manages_cli_profiles() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();

        write_file(
            &root.join("profiles/desktop/package.json"),
            &serde_json::to_string_pretty(&json!({
                "name": "dsh-profile-desktop",
                "private": true,
                "dependencies": { "dsh-whale-widget": "^0.5.0" },
                "dsh": {
                    "profile": {
                        "bundles": [
                            "@deepseek-ai/dsh-base",
                            "@deepseek-ai/dsh-web-app",
                            "@deepseek-ai/dsh-desktop-host",
                            "dsh-whale-widget"
                        ]
                    }
                }
            }))
            .unwrap(),
        );
        write_file(
            &root.join("profiles/acp/package.json"),
            &serde_json::to_string_pretty(&json!({
                "name": "dsh-profile-acp",
                "private": true,
                "dependencies": {},
                "dsh": {
                    "profile": {
                        "bundles": ["@deepseek-ai/dsh-base", "@deepseek-ai/dsh-acp-app"]
                    }
                }
            }))
            .unwrap(),
        );
        write_file(
            &root.join("profiles/custom-cli/package.json"),
            &serde_json::to_string_pretty(&json!({
                "name": "dsh-profile-custom-cli",
                "private": true,
                "dependencies": {},
                "dsh": {
                    "profile": {
                        "bundles": ["@deepseek-ai/dsh-base"]
                    }
                }
            }))
            .unwrap(),
        );
        write_file(
            &root.join("profiles/electron-alt/package.json"),
            &serde_json::to_string_pretty(&json!({
                "name": "dsh-profile-electron-alt",
                "private": true,
                "dependencies": {},
                "dsh": {
                    "profile": {
                        "bundles": ["@deepseek-ai/dsh-base", "@deepseek-ai/dsh-desktop-host"]
                    }
                }
            }))
            .unwrap(),
        );

        let resp = list_profiles_in(root).unwrap();
        assert_eq!(resp.active_profile, "acp");
        assert!(!resp.diverged);

        let by_name: IndexMap<_, _> = resp
            .profiles
            .iter()
            .map(|p| (p.name.as_str(), p))
            .collect();

        let desktop = by_name["desktop"];
        assert_eq!(desktop.managed_by, "electron");
        assert!(desktop.read_only);
        assert!(!desktop.acp_capable);
        assert!(!desktop.active);

        let electron_alt = by_name["electron-alt"];
        assert_eq!(electron_alt.managed_by, "electron");
        assert!(electron_alt.read_only);

        let acp = by_name["acp"];
        assert_eq!(acp.managed_by, "cli");
        assert!(!acp.read_only);
        assert!(acp.acp_capable);
        assert!(acp.active);

        let custom = by_name["custom-cli"];
        assert_eq!(custom.managed_by, "cli");
        assert!(!custom.read_only);
        assert!(!custom.acp_capable);
        assert!(!custom.active);

        let created = manage_profile_in(
            root,
            DshProfileActionRequest {
                action: "create".into(),
                name: "worker-1".into(),
                base_profile: Some("desktop".into()),
            },
        )
        .unwrap();
        let worker = created
            .profiles
            .iter()
            .find(|p| p.name == "worker-1")
            .unwrap();
        assert_eq!(worker.managed_by, "cli");
        assert!(!worker.read_only);
        assert!(worker.acp_capable);
        assert_eq!(
            worker.bundles,
            vec!["@deepseek-ai/dsh-base", "@deepseek-ai/dsh-acp-app"]
        );
        assert!(root.join("profiles/worker-1/cordis.yml").is_file());
        assert!(root.join("profiles/worker-1/cordis.patch.yml").is_file());
        let worker_pkg: JsonValue =
            serde_json::from_str(&fs::read_to_string(root.join("profiles/worker-1/package.json")).unwrap())
                .unwrap();
        assert_eq!(worker_pkg["dependencies"], json!({}));

        let switched = manage_profile_in(
            root,
            DshProfileActionRequest {
                action: "switch".into(),
                name: "worker-1".into(),
                base_profile: None,
            },
        )
        .unwrap();
        assert_eq!(switched.active_profile, "worker-1");
        assert!(switched
            .profiles
            .iter()
            .find(|p| p.name == "worker-1")
            .unwrap()
            .active);
    }

    #[test]
    fn rejects_read_only_desktop_and_invalid_profile_mutations() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        seed_desktop_and_acp_plugins(root);
        write_file(
            &root.join("profiles/electron-copy/package.json"),
            &serde_json::to_string_pretty(&json!({
                "name": "dsh-profile-electron-copy",
                "dsh": { "profile": { "bundles": ["@deepseek-ai/dsh-desktop-host"] } }
            }))
            .unwrap(),
        );

        assert!(matches!(
            manage_profile_in(
                root,
                DshProfileActionRequest {
                    action: "create".into(),
                    name: "desktop".into(),
                    base_profile: None,
                },
            ),
            Err(DshIsolationError::ReadOnlyProfile(_))
        ));
        assert!(matches!(
            manage_profile_in(
                root,
                DshProfileActionRequest {
                    action: "switch".into(),
                    name: "desktop".into(),
                    base_profile: None,
                },
            ),
            Err(DshIsolationError::ReadOnlyProfile(_))
        ));
        assert!(matches!(
            manage_profile_in(
                root,
                DshProfileActionRequest {
                    action: "switch".into(),
                    name: "electron-copy".into(),
                    base_profile: None,
                },
            ),
            Err(DshIsolationError::ReadOnlyProfile(_))
        ));
        assert!(matches!(
            list_plugins_in(root, "desktop"),
            Err(DshIsolationError::ReadOnlyProfile(_))
        ));
        assert!(matches!(
            sync_plugins_in(
                root,
                DshPluginSyncRequest {
                    target_profile: "desktop".into(),
                    plugin_ids: vec!["billion-context".into()],
                },
            ),
            Err(DshIsolationError::ReadOnlyProfile(_))
        ));

        for bad in ["", "../evil", "BadUpper", "-dash", "a/b", "has space"] {
            assert!(
                matches!(
                    manage_profile_in(
                        root,
                        DshProfileActionRequest {
                            action: "create".into(),
                            name: bad.into(),
                            base_profile: None,
                        },
                    ),
                    Err(DshIsolationError::InvalidRequest(_))
                ),
                "expected InvalidRequest for profile name '{bad}'"
            );
        }
    }

    #[test]
    fn classifies_real_shaped_desktop_plugins() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        seed_desktop_and_acp_plugins(root);

        let resp = list_plugins_in(root, "acp").unwrap();
        assert_eq!(resp.source_profile, "desktop");
        assert_eq!(resp.target_profile, "acp");

        let by_id: IndexMap<_, _> = resp
            .plugins
            .iter()
            .map(|p| (p.id.as_str(), p))
            .collect();

        for builtin in BUILTIN_BUNDLES {
            assert!(!by_id.contains_key(builtin), "builtin {builtin} should be omitted");
        }
        for excluded in [
            "dsh-whale-widget",
            "dshmarket",
            "ds-harness-remote",
            "ui-extra",
            "electron-ui-extra",
        ] {
            assert_eq!(
                by_id[excluded].classification,
                DshPluginClassification::UiOnlyExcluded,
                "{excluded} should be ui_only_excluded"
            );
        }
        assert_eq!(
            serde_json::to_value(DshPluginClassification::UiOnlyExcluded).unwrap(),
            json!("ui_only_excluded")
        );

        let purged = by_id["dsh-purge-community"];
        assert_eq!(purged.classification, DshPluginClassification::Synced);
        assert!(purged.in_desktop_bundles);
        assert!(purged.in_target_bundles);

        let billion = by_id["billion-context"];
        assert_eq!(billion.classification, DshPluginClassification::Syncable);
        assert!(billion.in_desktop_bundles);
        assert!(!billion.in_target_bundles);

        let browser = by_id["@local/browser-mcp"];
        assert_eq!(browser.classification, DshPluginClassification::Syncable);
        assert!(browser.in_desktop_bundles);
        assert!(!browser.in_target_bundles);

        let comfy = by_id["dsh-comfyui"];
        assert_eq!(comfy.classification, DshPluginClassification::Optional);
        assert!(!comfy.in_desktop_bundles);
        assert!(!comfy.in_target_bundles);
    }

    #[test]
    fn rejects_injection_ui_only_and_unknown_plugin_ids() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        seed_desktop_and_acp_plugins(root);

        let acp_before = fs::read(root.join("profiles/acp/package.json")).unwrap();
        for bad in [
            "",
            "--registry=evil",
            "https://evil.com/x.tgz",
            "http://evil.com/x.tgz",
            "file:/tmp/evil",
            "link:../evil",
            "../escape",
            "foo\\bar",
            "bad name",
            "dsh-whale-widget",
            "dshmarket",
            "ds-harness-remote",
            "ui-extra",
            "unknown-pkg",
            "@deepseek-ai/dsh-desktop-host",
        ] {
            assert!(
                matches!(
                    sync_plugins_in(
                        root,
                        DshPluginSyncRequest {
                            target_profile: "acp".into(),
                            plugin_ids: vec![bad.into()],
                        },
                    ),
                    Err(DshIsolationError::DisallowedPlugin(_))
                ),
                "expected DisallowedPlugin for '{bad}'"
            );
        }

        // Mixed valid + disallowed batch must reject atomically without writing.
        assert!(matches!(
            sync_plugins_in(
                root,
                DshPluginSyncRequest {
                    target_profile: "acp".into(),
                    plugin_ids: vec!["billion-context".into(), "dsh-whale-widget".into()],
                },
            ),
            Err(DshIsolationError::DisallowedPlugin(_))
        ));
        assert_eq!(
            fs::read(root.join("profiles/acp/package.json")).unwrap(),
            acp_before
        );
    }

    #[test]
    fn syncs_allowlisted_plugins_without_touching_desktop() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        seed_desktop_and_acp_plugins(root);
        fs::create_dir_all(root.join("profiles/desktop/node_modules/billion-context")).unwrap();

        let desktop_before = fs::read(root.join("profiles/desktop/package.json")).unwrap();

        let result = sync_plugins_in(
            root,
            DshPluginSyncRequest {
                target_profile: "acp".into(),
                plugin_ids: vec![
                    "billion-context".into(),
                    "dsh-comfyui".into(),
                    "dsh-purge-community".into(),
                ],
            },
        )
        .unwrap();

        assert_eq!(result.profile, "acp");
        assert_eq!(result.added, vec!["billion-context", "dsh-comfyui"]);
        assert!(result.removed.is_empty());
        assert_eq!(result.skipped, vec!["dsh-purge-community"]);

        let acp_pkg: JsonValue = serde_json::from_str(
            &fs::read_to_string(root.join("profiles/acp/package.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            acp_pkg["dependencies"]["billion-context"],
            "link:../desktop/node_modules/billion-context"
        );
        assert_eq!(acp_pkg["dependencies"]["dsh-comfyui"], "^1.2.3");
        let bundles: Vec<&str> = acp_pkg["dsh"]["profile"]["bundles"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(JsonValue::as_str)
            .collect();
        assert!(bundles.contains(&"billion-context"));
        assert!(bundles.contains(&"dsh-comfyui"));
        assert!(bundles.contains(&"dsh-purge-community"));

        assert_eq!(
            fs::read(root.join("profiles/desktop/package.json")).unwrap(),
            desktop_before
        );
    }

    #[test]
    fn audit_hardening_blocks_bypasses_and_matches_branch1_semantics() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        seed_desktop_and_acp_plugins(root);

        // Reserved device names, trailing dot, and case bypasses.
        for bad_profile in ["con", "nul", "com1", "lpt9"] {
            assert!(matches!(
                manage_profile_in(
                    root,
                    DshProfileActionRequest {
                        action: "create".into(),
                        name: bad_profile.into(),
                        base_profile: None,
                    },
                ),
                Err(DshIsolationError::InvalidRequest(_))
            ));
        }
        assert!(matches!(
            manage_profile_in(
                root,
                DshProfileActionRequest {
                    action: "create".into(),
                    name: "bad-base".into(),
                    base_profile: Some("missing-profile".into()),
                },
            ),
            Err(DshIsolationError::InvalidRequest(_))
        ));
        for bad_plugin in [
            "DSH-WHALE-WIDGET",
            "dsh-whale-widget.",
            "@deepseek-ai/DSH-DESKTOP-HOST",
            "con.js",
        ] {
            assert!(
                matches!(
                    sync_plugins_in(
                        root,
                        DshPluginSyncRequest {
                            target_profile: "acp".into(),
                            plugin_ids: vec![bad_plugin.into()],
                        },
                    ),
                    Err(DshIsolationError::DisallowedPlugin(_))
                ),
                "expected DisallowedPlugin for '{bad_plugin}'"
            );
        }

        // Unvalidated fallback spec (https://) and dangling bundle-only entry must be rejected.
        write_file(
            &root.join("profiles/desktop/package.json"),
            &serde_json::to_string_pretty(&json!({
                "name": "dsh-profile-desktop",
                "private": true,
                "dependencies": {
                    "evil-tgz": "https://evil.example/pkg.tgz",
                    "billion-context": "^0.2.0",
                    "@local/browser-mcp": "link:../../local/browser-mcp"
                },
                "dsh": {
                    "profile": {
                        "bundles": [
                            "@deepseek-ai/dsh-base",
                            "@deepseek-ai/dsh-desktop-host",
                            "evil-tgz",
                            "dangling-bundle",
                            "@local/browser-mcp"
                        ]
                    }
                }
            }))
            .unwrap(),
        );
        fs::create_dir_all(root.join("profiles/desktop/node_modules/@local/browser-mcp")).unwrap();

        assert!(matches!(
            sync_plugins_in(
                root,
                DshPluginSyncRequest {
                    target_profile: "acp".into(),
                    plugin_ids: vec!["evil-tgz".into()],
                },
            ),
            Err(DshIsolationError::DisallowedPlugin(_))
        ));
        assert!(matches!(
            sync_plugins_in(
                root,
                DshPluginSyncRequest {
                    target_profile: "acp".into(),
                    plugin_ids: vec!["dangling-bundle".into()],
                },
            ),
            Err(DshIsolationError::DisallowedPlugin(_))
        ));

        // Scoped package with node_modules dir syncs via link:../desktop/node_modules/@local/browser-mcp.
        let scoped = sync_plugins_in(
            root,
            DshPluginSyncRequest {
                target_profile: "acp".into(),
                plugin_ids: vec!["@local/browser-mcp".into()],
            },
        )
        .unwrap();
        assert_eq!(scoped.added, vec!["@local/browser-mcp"]);
        let acp_pkg: JsonValue = serde_json::from_str(
            &fs::read_to_string(root.join("profiles/acp/package.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            acp_pkg["dependencies"]["@local/browser-mcp"],
            "link:../desktop/node_modules/@local/browser-mcp"
        );

        // input: null must remain diverged from omitted input (Branch 1 parity).
        write_file(
            &root.join("profiles/web/cordis.patch.yml"),
            "- id: llm-pi-ai\n  config:\n    providers:\n      p:\n        api: openai-completions\n        models:\n          - id: m1\n            input: null\n",
        );
        write_file(
            &root.join("profiles/acp/cordis.patch.yml"),
            "- id: llm-pi-ai\n  config:\n    providers:\n      p:\n        api: openai-completions\n        models:\n          - id: m1\n",
        );
        let div = list_profiles_in(root).unwrap();
        assert!(div.diverged);

        // Authoritative !!js must be refused before mutating any profile.
        write_file(
            &root.join("profiles/web/cordis.patch.yml"),
            "- id: llm-pi-ai\n  config:\n    providers:\n      p:\n        api: openai-completions\n        key: !!js process.env.SECRET\n",
        );
        let acp_before = fs::read_to_string(root.join("profiles/acp/cordis.patch.yml")).unwrap();
        assert!(matches!(
            align_profiles_in(root, DshAlignRequest { dry_run: false }),
            Err(DshIsolationError::InvalidRequest(_))
        ));
        assert_eq!(
            fs::read_to_string(root.join("profiles/acp/cordis.patch.yml")).unwrap(),
            acp_before
        );

        // Active lock returns LockBusy (SWITCH_IN_PROGRESS).
        let lock_target = root.join("profiles/acp/package.json");
        let _held = FileLock::acquire(&lock_target).unwrap();
        let err = FileLock::acquire(&lock_target).err().unwrap();
        assert_eq!(err.code(), "SWITCH_IN_PROGRESS");
    }

    #[test]
    fn aligns_profiles_with_input_normalization_and_skips_desktop() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();

        // Part 1: omitted input vs ["text"] must NOT be reported as diverged.
        write_file(
            &root.join("profiles/web/cordis.patch.yml"),
            "- id: llm-pi-ai\n  config:\n    providers:\n      norm:\n        api: openai-completions\n        baseURL: https://norm.example/v1\n        models:\n          - id: m1\n            name: Model 1\n            input:\n              - text\n",
        );
        write_file(
            &root.join("profiles/desktop/cordis.patch.yml"),
            "- id: llm-pi-ai\n  config:\n    providers:\n      norm:\n        api: openai-completions\n        baseURL: https://norm.example/v1\n        models:\n          - id: m1\n            name: Model 1\n",
        );
        write_file(
            &root.join("profiles/acp/cordis.patch.yml"),
            "- id: llm-pi-ai\n  config:\n    providers:\n      norm:\n        api: openai-completions\n        baseURL: https://norm.example/v1\n        models:\n          - id: m1\n            name: Model 1\n",
        );

        let initial = list_profiles_in(root).unwrap();
        assert!(!initial.diverged);
        let noop_align = align_profiles_in(root, DshAlignRequest { dry_run: false }).unwrap();
        assert!(noop_align.aligned_providers.is_empty());
        assert!(noop_align.updated_profiles.is_empty());
        assert!(noop_align.skipped_read_only.is_empty());

        // Part 2: genuine divergence in both desktop and acp, plus a !!js entry in acp.
        write_file(
            &root.join("profiles/web/cordis.patch.yml"),
            "- id: llm-pi-ai\n  config:\n    providers:\n      norm:\n        api: openai-completions\n        baseURL: https://norm.example/v1\n        models:\n          - id: m1\n            name: Model 1\n            input:\n              - text\n      drift:\n        api: openai-completions\n        baseURL: https://web.example/v1\n        models: []\n",
        );
        let desktop_patch = "- id: llm-pi-ai\n  config:\n    providers:\n      norm:\n        api: openai-completions\n        baseURL: https://norm.example/v1\n        models:\n          - id: m1\n            name: Model 1\n      drift:\n        api: openai-completions\n        baseURL: https://desktop.example/v1\n        models: []\n";
        let acp_patch = "- id: custom-js\n  config:\n    expr: !!js process.env.KEEP_ME\n- id: llm-pi-ai\n  config:\n    providers:\n      norm:\n        api: openai-completions\n        baseURL: https://norm.example/v1\n        models:\n          - id: m1\n            name: Model 1\n      drift:\n        api: openai-completions\n        baseURL: https://acp.example/v1\n        models: []\n";
        write_file(&root.join("profiles/desktop/cordis.patch.yml"), desktop_patch);
        write_file(&root.join("profiles/acp/cordis.patch.yml"), acp_patch);

        let before = list_profiles_in(root).unwrap();
        assert!(before.diverged);
        let before_map: IndexMap<_, _> = before
            .profiles
            .iter()
            .map(|p| (p.name.as_str(), p))
            .collect();
        assert!(before_map["web"].diverged_providers.is_empty());
        assert_eq!(before_map["desktop"].diverged_providers, vec!["drift"]);
        assert_eq!(before_map["acp"].diverged_providers, vec!["drift"]);

        // Dry-run reports changes without modifying any file.
        let dry = align_profiles_in(root, DshAlignRequest { dry_run: true }).unwrap();
        assert!(dry.dry_run);
        assert_eq!(dry.aligned_providers, vec!["drift"]);
        assert_eq!(dry.updated_profiles, vec!["acp"]);
        assert_eq!(dry.skipped_read_only, vec!["desktop"]);
        assert_eq!(
            fs::read_to_string(root.join("profiles/desktop/cordis.patch.yml")).unwrap(),
            desktop_patch
        );
        assert_eq!(
            fs::read_to_string(root.join("profiles/acp/cordis.patch.yml")).unwrap(),
            acp_patch
        );

        // Apply updates acp, preserves !!js entry, and leaves desktop untouched.
        let applied = align_profiles_in(root, DshAlignRequest { dry_run: false }).unwrap();
        assert!(!applied.dry_run);
        assert_eq!(applied.aligned_providers, vec!["drift"]);
        assert_eq!(applied.updated_profiles, vec!["acp"]);
        assert_eq!(applied.skipped_read_only, vec!["desktop"]);

        assert_eq!(
            fs::read_to_string(root.join("profiles/desktop/cordis.patch.yml")).unwrap(),
            desktop_patch
        );
        let acp_after = fs::read_to_string(root.join("profiles/acp/cordis.patch.yml")).unwrap();
        assert!(acp_after.contains("expr: !!js process.env.KEEP_ME"));
        assert!(acp_after.contains("https://web.example/v1"));
        assert!(!acp_after.contains("https://acp.example/v1"));

        let after = list_profiles_in(root).unwrap();
        let after_map: IndexMap<_, _> = after
            .profiles
            .iter()
            .map(|p| (p.name.as_str(), p))
            .collect();
        assert!(after_map["acp"].diverged_providers.is_empty());
        assert_eq!(after_map["desktop"].diverged_providers, vec!["drift"]);
    }

    #[test]
    fn round2_unc_identity_registry_spec_embedding_and_exclusive_create() {
        // H1: Windows UNC/WSL prefix stripping preserves leading \\ instead of turning into unc\...
        #[cfg(windows)]
        {
            let unc_id =
                canonical_identity_from_str(r"\\?\UNC\wsl.localhost\Ubuntu\home\u\.dsh\profiles");
            assert_eq!(
                unc_id,
                PathBuf::from(r"\\wsl.localhost\ubuntu\home\u\.dsh\profiles")
            );
            let drive_id = canonical_identity_from_str(r"\\?\F:\Paeso\Test");
            assert_eq!(drive_id, PathBuf::from(r"f:\paeso\test"));
        }

        // M3: iterative ancestor walk resolves existing ancestor even when nested dirs don't exist yet.
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        let deep = root.join("profiles/missing-a/missing-b/cordis.patch.yml");
        let deep_id = canonical_identity(&deep);
        assert!(deep_id.starts_with(canonical_identity(root)));

        // M2: stricter validate_registry_dep_spec.
        for bad in [
            "",
            "   ",
            " ^1.2.3",
            "^1.2.3 ",
            " --registry=evil",
            "--registry=evil",
            "-x",
            "-",
            "1.0.0 -",
            "- 2.0.0",
            "^1.0.0 | ^2.0.0",
            "^1.0.0 ||| ^2.0.0",
        ] {
            assert!(!validate_registry_dep_spec(bad), "should reject spec '{bad}'");
        }
        for good in [
            "^1.2.3",
            "~1.2.0",
            ">=1.0.0 <2.0.0",
            "1.0.0 - 2.0.0",
            "^1.0.0 || ^2.0.0",
        ] {
            assert!(validate_registry_dep_spec(good), "should accept spec '{good}'");
        }

        // C1: create rejects an existing directory without deleting its contents.
        let existing_dir = root.join("profiles/keep-me");
        let sentinel = existing_dir.join("sentinel.txt");
        write_file(&sentinel, "do-not-delete");
        assert!(matches!(
            manage_profile_in(
                root,
                DshProfileActionRequest {
                    action: "create".into(),
                    name: "keep-me".into(),
                    base_profile: None,
                },
            ),
            Err(DshIsolationError::InvalidRequest(_))
        ));
        assert_eq!(fs::read_to_string(&sentinel).unwrap(), "do-not-delete");

        // M4: EMBEDDING_PROFILES (sdk, sdk-minimal) excluded from divergence and blocked on switch/create/write.
        write_file(
            &root.join("profiles/web/cordis.patch.yml"),
            "- id: llm-pi-ai\n  config:\n    providers:\n      p:\n        api: openai-completions\n        baseURL: https://web.example/v1\n        models: []\n",
        );
        write_file(
            &root.join("profiles/sdk/cordis.patch.yml"),
            "- id: llm-pi-ai\n  config:\n    providers:\n      p:\n        api: openai-completions\n        baseURL: https://sdk.example/v1\n        models: []\n",
        );
        write_file(
            &root.join("profiles/sdk/package.json"),
            r#"{"name":"dsh-profile-sdk","dsh":{"profile":{"bundles":["@deepseek-ai/dsh-base"]}}}"#,
        );
        write_file(
            &root.join("profiles/sdk-minimal/package.json"),
            r#"{"name":"dsh-profile-sdk-minimal","dsh":{"profile":{"bundles":["@deepseek-ai/dsh-base"]}}}"#,
        );
        let listed = list_profiles_in(root).unwrap();
        assert!(!listed.diverged, "sdk divergence must be ignored");
        for emb in EMBEDDING_PROFILES {
            assert!(matches!(
                manage_profile_in(
                    root,
                    DshProfileActionRequest {
                        action: "switch".into(),
                        name: emb.into(),
                        base_profile: None,
                    },
                ),
                Err(DshIsolationError::ReadOnlyProfile(_))
            ));
            assert!(matches!(
                ensure_target_writable(root, emb),
                Err(DshIsolationError::ReadOnlyProfile(_))
            ));
        }

        // M1: symlink shadowing test (skip OS symlink call gracefully if Windows lacks privilege 1314).
        let acp_dir = root.join("profiles/acp");
        write_file(
            &acp_dir.join("package.json"),
            r#"{"name":"dsh-profile-acp","dsh":{"profile":{"bundles":["@deepseek-ai/dsh-base","@deepseek-ai/dsh-acp-app"]}}}"#,
        );
        let alias_dir = root.join("profiles/aaa");
        let symlink_res = {
            #[cfg(windows)]
            {
                std::os::windows::fs::symlink_dir(&acp_dir, &alias_dir)
            }
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&acp_dir, &alias_dir)
            }
        };
        match symlink_res {
            Ok(()) => {
                let scanned = list_profiles_in(root).unwrap();
                assert!(
                    scanned.profiles.iter().any(|p| p.name == "acp" && !p.read_only),
                    "real acp must win over symlink aaa"
                );
                assert!(
                    !scanned.profiles.iter().any(|p| p.name == "aaa"),
                    "symlink aaa must not shadow real acp"
                );
            }
            Err(err) if err.raw_os_error() == Some(1314) => {
                // Developer Mode disabled on Windows; marker/containment helpers still tested directly.
            }
            Err(err) => panic!("unexpected symlink_dir error: {err}"),
        }

        // C1: marker containment check rejects paths outside dsh_home or inside desktop.
        assert!(ensure_marker_path_safe(root, &root.join("profiles/desktop/package.json")).is_err());
        assert!(ensure_marker_path_safe(root, &root.join(ACTIVE_PROFILE_FILE)).is_ok());

        // M5: dry-run reports changes cleanly and leaves existing files unchanged.
        write_file(
            &root.join("profiles/acp/cordis.patch.yml"),
            "- id: llm-pi-ai\n  config:\n    providers:\n      p:\n        api: openai-completions\n        baseURL: https://acp.example/v1\n        models: []\n",
        );
        let dry = align_profiles_in(root, DshAlignRequest { dry_run: true }).unwrap();
        assert!(dry.dry_run);
        assert_eq!(dry.updated_profiles, vec!["acp"]);
    }
}
