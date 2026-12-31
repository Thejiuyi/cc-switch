use super::types::BridgeDiscoveryFile;
use crate::config::get_app_config_dir;
use crate::error::AppError;
use ring::rand::{SecureRandom, SystemRandom};
use std::fs;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;
use uuid::Uuid;

pub fn default_discovery_path() -> PathBuf {
    get_app_config_dir().join("bridge.json")
}

/// Generate a 32-byte CSPRNG bearer token encoded as 64 lowercase hex characters.
pub fn generate_token() -> Result<String, AppError> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes)
        .map_err(|_| AppError::Config("Failed to generate random bridge token".into()))?;
    let mut hex = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn ensure_not_symlink(path: &Path) -> Result<(), AppError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_symlink_or_reparse(&meta) => Err(AppError::Config(
            "Refusing to write bridge.json through a symbolic link".into(),
        )),
        Ok(_) | Err(_) => Ok(()),
    }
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

/// Atomically write `~/.cc-switch/bridge.json` with owner-only permissions created
/// BEFORE any token bytes hit disk, and without following symlinks or preserving old
/// permissive ACLs via `ReplaceFileW`.
pub fn write_discovery_file(path: &Path, doc: &BridgeDiscoveryFile) -> Result<(), AppError> {
    let mut data = serde_json::to_vec_pretty(doc)
        .map_err(|e| AppError::Config(format!("Failed to serialize bridge discovery file: {e}")))?;
    data.push(b'\n');

    ensure_not_symlink(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| AppError::Config("bridge.json path has no parent directory".into()))?;
    fs::create_dir_all(parent)
        .map_err(|e| AppError::Config(format!("Failed to create bridge.json directory: {e}")))?;
    ensure_not_symlink(parent)?;

    let tmp_name = format!(
        ".{}.tmp-{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("bridge.json"),
        Uuid::new_v4()
    );
    let tmp_path = parent.join(tmp_name);

    #[cfg(target_os = "windows")]
    let write_res = write_and_replace_windows(&tmp_path, path, &data);

    #[cfg(not(target_os = "windows"))]
    let write_res = write_and_replace_unix(&tmp_path, path, &data);

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Remove `bridge.json` only if it still matches this instance's PID and token.
pub fn remove_discovery_file(path: &Path, expected_pid: u32, expected_token: &str) {
    if ensure_not_symlink(path).is_err() {
        return;
    }
    let Ok(raw) = fs::read(path) else {
        return;
    };
    let Ok(doc) = serde_json::from_slice::<BridgeDiscoveryFile>(&raw) else {
        return;
    };
    let token_matches = doc.token.len() == expected_token.len()
        && bool::from(doc.token.as_bytes().ct_eq(expected_token.as_bytes()));
    if doc.pid == expected_pid && token_matches {
        let _ = fs::remove_file(path);
    }
}

#[cfg(not(target_os = "windows"))]
fn write_and_replace_unix(tmp_path: &Path, dest_path: &Path, data: &[u8]) -> Result<(), AppError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(tmp_path)
        .map_err(|e| AppError::Config(format!("Failed to create bridge.json temp file: {e}")))?;
    file.write_all(data)
        .and_then(|_| file.sync_all())
        .map_err(|e| AppError::Config(format!("Failed to write bridge.json temp file: {e}")))?;
    drop(file);
    ensure_not_symlink(dest_path)?;
    fs::rename(tmp_path, dest_path)
        .map_err(|e| AppError::Config(format!("Failed to commit bridge.json: {e}")))
}

#[cfg(target_os = "windows")]
fn write_and_replace_windows(
    tmp_path: &Path,
    dest_path: &Path,
    data: &[u8],
) -> Result<(), AppError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_INSUFFICIENT_BUFFER, HANDLE, HLOCAL,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
        TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FlushFileBuffers, MoveFileExW, WriteFile, CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
        FILE_GENERIC_WRITE, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(AppError::Config(
                "Failed to open process token for bridge.json ACL".into(),
            ));
        }

        let result = (|| -> Result<(), AppError> {
            let mut needed: u32 = 0;
            GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
            if needed == 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER {
                return Err(AppError::Config(
                    "Failed to query current user token size for bridge.json ACL".into(),
                ));
            }
            // Align to 8 bytes so casting to TOKEN_USER is properly aligned.
            let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
            let buf_bytes = (buffer.len() * 8) as u32;
            if GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                buf_bytes,
                &mut needed,
            ) == 0
            {
                return Err(AppError::Config(
                    "Failed to read current user SID for bridge.json ACL".into(),
                ));
            }
            let token_user = &*(buffer.as_ptr().cast::<TOKEN_USER>());

            let mut sid_str_ptr: *mut u16 = ptr::null_mut();
            if ConvertSidToStringSidW(token_user.User.Sid, &mut sid_str_ptr) == 0
                || sid_str_ptr.is_null()
            {
                return Err(AppError::Config(
                    "Failed to format current user SID for bridge.json ACL".into(),
                ));
            }
            let mut len = 0usize;
            while *sid_str_ptr.add(len) != 0 {
                len += 1;
            }
            let sid_string = String::from_utf16_lossy(std::slice::from_raw_parts(sid_str_ptr, len));
            LocalFree(sid_str_ptr as HLOCAL);

            // Protected DACL granting full control only to the current user SID, applied AT
            // file creation time so plaintext token bytes are never readable by other principals.
            let sddl = format!("D:P(A;;FA;;;{sid_string})");
            let sddl_wide: Vec<u16> = OsStr::new(&sddl).encode_wide().chain(Some(0)).collect();
            let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            ) == 0
                || sd.is_null()
            {
                return Err(AppError::Config(
                    "Failed to build security descriptor for bridge.json ACL".into(),
                ));
            }

            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };

            let tmp_wide: Vec<u16> = tmp_path.as_os_str().encode_wide().chain(Some(0)).collect();
            let handle = CreateFileW(
                tmp_wide.as_ptr(),
                FILE_GENERIC_WRITE,
                0,
                &sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            );
            LocalFree(sd as HLOCAL);

            if handle == INVALID_HANDLE_VALUE {
                let err = GetLastError();
                return Err(AppError::Config(format!(
                    "CreateFileW failed for bridge.json temp file (Win32 error {err})"
                )));
            }

            let write_res = (|| -> Result<(), AppError> {
                let mut written_total = 0usize;
                while written_total < data.len() {
                    let chunk = &data[written_total..];
                    let chunk_len = chunk.len().min(u32::MAX as usize) as u32;
                    let mut written: u32 = 0;
                    if WriteFile(handle, chunk.as_ptr(), chunk_len, &mut written, ptr::null_mut())
                        == 0
                    {
                        let err = GetLastError();
                        return Err(AppError::Config(format!(
                            "WriteFile failed for bridge.json temp file (Win32 error {err})"
                        )));
                    }
                    if written == 0 {
                        return Err(AppError::Config(
                            "WriteFile made no progress for bridge.json temp file (WriteZero)"
                                .into(),
                        ));
                    }
                    written_total += written as usize;
                }
                if FlushFileBuffers(handle) == 0 {
                    let err = GetLastError();
                    return Err(AppError::Config(format!(
                        "FlushFileBuffers failed for bridge.json temp file (Win32 error {err})"
                    )));
                }
                Ok(())
            })();
            CloseHandle(handle);
            write_res?;

            ensure_not_symlink(dest_path)?;
            // Use MoveFileExW (NOT ReplaceFileW, which preserves the replaced file's old DACL).
            let dest_wide: Vec<u16> = dest_path.as_os_str().encode_wide().chain(Some(0)).collect();
            if MoveFileExW(
                tmp_wide.as_ptr(),
                dest_wide.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            ) == 0
            {
                let err = GetLastError();
                return Err(AppError::Config(format!(
                    "MoveFileExW failed for bridge.json (Win32 error {err})"
                )));
            }
            Ok(())
        })();

        CloseHandle(token);
        result
    }
}
