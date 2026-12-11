//! Persistent access lock and explicitly armed, one-shot key-file deletion.
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};
use tauri::{Emitter, Manager};
use zeroize::Zeroizing;

use crate::commands::{self, lock, AppState, AppStatus};
use crate::{file_guard, key_file, source::Source};

pub(crate) const UNAVAILABLE: &str = "Unable to read the saved key.";

#[derive(Default)]
pub(crate) struct Controls {
    marker: Option<PathBuf>,
    deletion: Option<ArmedDeletion>,
    next_arm: u64,
    pub(crate) report: Option<String>,
    expected_key_hash: Option<[u8; 32]>,
}

#[derive(Clone)]
struct ArmedDeletion {
    id: u64,
    path: PathBuf,
    identity: file_guard::Identity,
    digest: [u8; 32],
    missing: bool,
    absences: u8,
}

impl Controls {
    pub(crate) fn armed_path(&self) -> Option<String> {
        self.deletion
            .as_ref()
            .map(|arm| arm.path.display().to_string())
    }
    pub(crate) fn disarm(&mut self) {
        self.deletion = None;
    }

    pub(crate) fn remember_key_hash(&mut self, hash: [u8; 32]) {
        self.expected_key_hash = Some(hash);
    }
}

pub(crate) fn ensure_unlocked(state: &AppState) -> Result<(), String> {
    if state.emergency_locked.load(Ordering::Acquire) {
        Err(UNAVAILABLE.into())
    } else {
        Ok(())
    }
}

pub(crate) fn restore(app: &tauri::AppHandle, state: &AppState) -> tauri::Result<()> {
    let marker = app.path().app_config_dir()?.join("emergency.lock");
    restore_marker(state, marker);
    Ok(())
}

fn restore_marker(state: &AppState, marker: PathBuf) {
    // An unreadable marker fails closed rather than silently restoring a key.
    state
        .emergency_locked
        .store(marker.try_exists().unwrap_or(true), Ordering::Release);
    lock(&state.emergency).marker = Some(marker);
    let marker = lock(&state.emergency).marker.clone().unwrap();
    if let Ok(bytes) = key_file::read_key_snapshot(&marker) {
        let expected = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| text.strip_prefix("FileEncrypt-Emergency-Lock-v1\n"))
            .and_then(|text| STANDARD.decode(text.trim()).ok())
            .and_then(|bytes| bytes.try_into().ok());
        lock(&state.emergency).expected_key_hash = expected;
    }
}

fn persist_lock(marker: &Path, expected: Option<[u8; 32]>) -> io::Result<()> {
    fs::create_dir_all(
        marker
            .parent()
            .ok_or_else(|| io::Error::other("Missing config directory"))?,
    )?;
    match OpenOptions::new().write(true).create_new(true).open(marker) {
        Ok(mut file) => {
            if let Some(hash) = expected {
                write!(
                    file,
                    "FileEncrypt-Emergency-Lock-v1\n{}\n",
                    STANDARD.encode(hash)
                )?;
            }
            file.sync_all()?;
            file_guard::sync_parent(marker)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            file_guard::regular(&fs::symlink_metadata(marker)?)?;
            file_guard::sync_parent(marker)
        }
        Err(error) => Err(error),
    }
}

// Caller holds key_change. No key activation can pass this transition.
fn lock_inner(state: &AppState) -> Result<(), String> {
    if let Some(key) = lock(&state.key).as_ref() {
        lock(&state.emergency).expected_key_hash = Some(Sha256::digest(key.as_slice()).into());
    }
    state.emergency_locked.store(true, Ordering::Release);
    commands::deactivate_file_key(state, true, UNAVAILABLE.into());
    let marker = lock(&state.emergency)
        .marker
        .clone()
        .ok_or("Emergency lock storage is unavailable.")?;
    let expected = lock(&state.emergency).expected_key_hash;
    persist_lock(&marker, expected).map_err(|error| {
        format!("Access is locked, but the lock could not be saved for restart: {error}")
    })
}

pub(crate) fn lock_key(state: &AppState) -> Result<(), String> {
    let _change = lock(&state.key_change);
    lock(&state.emergency).disarm();
    lock_inner(state)
}

#[cfg(test)]
pub(crate) fn unlock_key(state: &AppState, passphrase: Option<&str>) -> Result<(), String> {
    unlock_key_with_recovery(state, passphrase, None, None, None)
}

fn unlock_key_with_recovery(
    state: &AppState,
    passphrase: Option<&str>,
    recovery_path: Option<&Path>,
    expected_fingerprint: Option<&str>,
    settings_path: Option<&Path>,
) -> Result<(), String> {
    let (revision, path) = {
        let _change = lock(&state.key_change);
        if !state.emergency_locked.load(Ordering::Acquire) {
            return Ok(());
        }
        if state.running.load(Ordering::Acquire)
            || state.shutting_down.load(Ordering::Acquire)
            || crate::key_protection::key_operation_active(state)
        {
            return Err("Wait for the cancelled file job to finish before unlocking.".into());
        }
        (
            state.key_revision.load(Ordering::Acquire),
            recovery_path
                .map(Path::to_path_buf)
                .or_else(|| lock(&state.key_path).clone()),
        )
    };
    let mut attempt = crate::key_protection::Attempt::begin(state)?;
    crate::key_protection::verify_emergency_password(state, passphrase)?;
    // Only password guesses are throttled. A missing drive, a mistyped
    // fingerprint or a different recovery key must not lock out the owner.
    // The attempt is still held until this unlock finishes.
    attempt.success();
    if let Some(path) = recovery_path {
        crate::key_protection::ensure_key_destination(state, path)?;
    }
    // Read outside key_change, keeping the persistent lock until validation succeeds.
    let loaded = path
        .as_ref()
        .map(|path| {
            let bytes = key_file::read_key_snapshot(path).map_err(|_| UNAVAILABLE.to_string())?;
            let key = key_file::parse_key_snapshot(path, &bytes, None)
                .or_else(|error| {
                    if crate::key_protection::setup_required(state) {
                        key_file::parse_key_snapshot(path, &bytes, passphrase)
                    } else {
                        Err(error)
                    }
                })
                .map_err(|error| error.to_string())?;
            let expected = lock(&state.emergency).expected_key_hash;
            let hash: [u8; 32] = Sha256::digest(key.as_slice()).into();
            if expected.is_some_and(|expected| expected != hash) {
                return Err(
                    "This recovery file contains a different key. The access lock was preserved."
                        .into(),
                );
            }
            if recovery_path.is_some() && expected.is_none() {
                let normalize = |text: &str| {
                    text.chars()
                        .filter(|c| !c.is_whitespace())
                        .collect::<String>()
                        .to_ascii_uppercase()
                };
                if expected_fingerprint.is_none_or(|fingerprint| {
                    normalize(fingerprint) != normalize(&key_file::fingerprint(key.as_slice()))
                }) {
                    return Err(
                        "Enter the intended key's fingerprint to verify this recovery file.".into(),
                    );
                }
            }
            Ok::<_, String>((key, Sha256::digest(bytes.as_slice()).into()))
        })
        .transpose()?;
    let _change = lock(&state.key_change);
    if state.key_revision.load(Ordering::Acquire) != revision
        || state.running.load(Ordering::Acquire)
        || crate::key_protection::key_operation_active(state)
        || state.shutting_down.load(Ordering::Acquire)
    {
        return Err("Key access changed. Try the unlock shortcut again.".into());
    }
    let marker = lock(&state.emergency)
        .marker
        .clone()
        .ok_or("Emergency lock storage is unavailable.")?;
    if let Some(path) = recovery_path {
        let settings = settings_path.ok_or("The recovery key location could not be saved.")?;
        commands::write_settings_with_key_path(state, settings, path)?;
    }
    match fs::remove_file(&marker) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "The saved access lock could not be cleared: {error}"
            ))
        }
    }
    if let Err(error) = file_guard::sync_parent(&marker) {
        let _ = persist_lock(&marker, lock(&state.emergency).expected_key_hash);
        return Err(format!(
            "The access lock could not be durably cleared: {error}"
        ));
    }
    state.emergency_locked.store(false, Ordering::Release);
    if let Some((key, hash)) = loaded {
        *lock(&state.key) = Some(key);
        *lock(&state.key_file_hash) = Some(hash);
    }
    if let Some(path) = recovery_path {
        *lock(&state.key_path) = Some(path.to_path_buf());
    }
    commands::finish_emergency_unlock(state);
    drop(attempt);
    Ok(())
}

fn key_digest(source: &mut Source) -> Result<[u8; 32], String> {
    if source.len() > 4096 {
        return Err("The selected key file is too large.".into());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    (&mut source.file)
        .take(4097)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() > 4096 {
        return Err("The selected key file changed.".into());
    }
    source.check().map_err(|error| error.to_string())?;
    Ok(Sha256::digest(bytes.as_slice()).into())
}

fn arm_deletion(state: &AppState) -> Result<(), String> {
    if !cfg!(windows) {
        return Err("Emergency key deletion is available on Windows only.".into());
    }
    let (revision, path, expected) = {
        let _change = lock(&state.key_change);
        ensure_unlocked(state)?;
        if state.running.load(Ordering::Acquire)
            || state.shutting_down.load(Ordering::Acquire)
            || crate::key_protection::key_operation_active(state)
        {
            return Err("Finish the current file job before arming deletion.".into());
        }
        if lock(&state.key).is_none() {
            return Err("Load the saved key before arming deletion.".into());
        }
        (
            state.key_revision.load(Ordering::Acquire),
            lock(&state.key_path)
                .clone()
                .ok_or("Load a saved key file first.")?,
            lock(&state.key_file_hash).ok_or("Reload the saved key before arming deletion.")?,
        )
    };
    // Pin the exact file and volume as well as its contents. A different USB or
    // replacement file at the same path must never become a deletion target.
    let mut source = Source::open(&path, false).map_err(|error| error.to_string())?;
    let identity = file_guard::identity(&source.file).map_err(|error| error.to_string())?;
    if key_digest(&mut source)? != expected {
        return Err("The saved key changed. Load it again before arming deletion.".into());
    }
    let absolute = std::path::absolute(&path).map_err(|error| error.to_string())?;
    let _change = lock(&state.key_change);
    ensure_unlocked(state)?;
    if state.key_revision.load(Ordering::Acquire) != revision
        || state.running.load(Ordering::Acquire)
        || state.shutting_down.load(Ordering::Acquire)
        || crate::key_protection::key_operation_active(state)
    {
        return Err("Key access changed. Arm deletion again.".into());
    }
    let mut controls = lock(&state.emergency);
    controls.next_arm = controls.next_arm.wrapping_add(1);
    controls.deletion = Some(ArmedDeletion {
        id: controls.next_arm,
        path: absolute,
        identity,
        digest: expected,
        missing: false,
        absences: 0,
    });
    controls.report = None;
    Ok(())
}

fn disappeared(error: &io::Error) -> bool {
    // ERROR_NOT_READY (21) is a transient device state, not evidence the volume left.
    error.kind() == io::ErrorKind::NotFound || matches!(error.raw_os_error(), Some(3 | 55 | 1167))
}

fn observe_absence(arm: &mut ArmedDeletion) {
    arm.absences = arm.absences.saturating_add(1);
    if arm.absences >= 2 {
        arm.missing = true;
    }
}

fn observe_presence(arm: &mut ArmedDeletion) -> bool {
    if arm.missing {
        return true;
    }
    arm.absences = 0;
    false
}

fn deletion_held(state: &AppState) -> bool {
    #[cfg(all(windows, not(test)))]
    {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
            GetAsyncKeyState, VK_CONTROL, VK_D, VK_F11, VK_F12, VK_MENU, VK_SHIFT,
        };
        let down = |key| unsafe { GetAsyncKeyState(key as i32) < 0 };
        let _ = state;
        // Re-sample at each destructive boundary rather than trusting a
        // potentially stale value from the shortcut monitor's last tick.
        down(VK_CONTROL)
            && down(VK_SHIFT)
            && down(VK_MENU)
            && down(VK_D)
            && !down(VK_F11)
            && !down(VK_F12)
    }
    #[cfg(any(not(windows), test))]
    state.emergency_delete_held.load(Ordering::Acquire)
}

/// Runs before ordinary key refresh, even when its automatic load is disabled.
/// A genuine absent -> present transition consumes the arm whether held or not.
pub(crate) fn check_deletion(state: &AppState) -> bool {
    let Some(arm) = lock(&state.emergency).deletion.clone() else {
        return false;
    };
    let mut source = match Source::open(&arm.path, true) {
        Ok(source) => source,
        Err(error) if disappeared(&error) => {
            if let Some(current) = lock(&state.emergency)
                .deletion
                .as_mut()
                .filter(|current| current.id == arm.id)
            {
                observe_absence(current);
            }
            return false;
        }
        // Access denial/sharing errors are not evidence of a removed drive.
        Err(_) => return false,
    };
    if !arm.missing {
        if let Some(current) = lock(&state.emergency)
            .deletion
            .as_mut()
            .filter(|current| current.id == arm.id)
        {
            observe_presence(current);
        }
        return false;
    }
    let _change = lock(&state.key_change);
    let mut controls = lock(&state.emergency);
    if !controls
        .deletion
        .as_ref()
        .is_some_and(|current| current.id == arm.id)
    {
        return false;
    }
    controls.disarm();
    if !deletion_held(state) {
        controls.report =
            Some("Deletion disarmed: the key returned without the held shortcut.".into());
        return true;
    }
    drop(controls);
    let result = (|| -> Result<String, String> {
        // Lock and persist before deletion; a failed check never leaves a live key.
        lock_inner(state)?;
        if file_guard::identity(&source.file).map_err(|error| error.to_string())? != arm.identity
            || key_digest(&mut source)? != arm.digest
        {
            return Err("Deletion cancelled: a different or changed key file returned.".into());
        }
        if !deletion_held(state) {
            return Err("Deletion cancelled: the shortcut was released.".into());
        }
        #[cfg(windows)]
        {
            match source.remove().map_err(|error| format!("Key deletion failed: {error}"))? {
                crate::deletion::DeletionState::Removed => Ok("The armed key file was deleted. Deletion is now disarmed.".into()),
                _ => Ok("Key deletion was accepted but removal is not yet confirmed. Deletion is now disarmed.".into()),
            }
        }
        #[cfg(not(windows))]
        Err("Emergency key deletion is available on Windows only.".into())
    })();
    lock(&state.emergency).report = Some(result.unwrap_or_else(|error| error));
    true
}

fn publish(app: &tauri::AppHandle) {
    let state = app.state::<AppState>();
    state.key_monitor.wake();
    crate::sandbox::close_invalid_previews(app);
    let _ = app.emit("key-status-changed", commands::status(&state));
}

#[tauri::command]
pub fn emergency_lock(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
) -> Result<AppStatus, String> {
    if window.label() != "main" {
        return Err("Use emergency controls from the main window.".into());
    }
    let result = lock_key(&app.state::<AppState>());
    publish(&app);
    result?;
    Ok(commands::status(&app.state::<AppState>()))
}

#[tauri::command]
pub async fn emergency_unlock(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    passphrase: Option<String>,
    recovery_path: Option<String>,
    expected_fingerprint: Option<String>,
) -> Result<AppStatus, String> {
    if window.label() != "main" {
        return Err("Use emergency controls from the main window.".into());
    }
    let passphrase = passphrase.map(Zeroizing::new);
    let recovery_path = recovery_path
        .map(|path| PathBuf::from(path.trim()))
        .filter(|path| !path.as_os_str().is_empty());
    crate::operation::spawn_blocking(app.clone(), move || {
        let settings = if recovery_path.is_some() {
            Some(commands::settings_path(&app)?)
        } else {
            None
        };
        unlock_key_with_recovery(
            &app.state::<AppState>(),
            passphrase.as_deref().map(String::as_str),
            recovery_path.as_deref(),
            expected_fingerprint.as_deref(),
            settings.as_deref(),
        )?;
        publish(&app);
        Ok(commands::status(&app.state::<AppState>()))
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
pub async fn arm_emergency_deletion(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    enabled: bool,
) -> Result<AppStatus, String> {
    if window.label() != "main" {
        return Err("Use emergency controls from Key options.".into());
    }
    crate::operation::spawn_blocking(app.clone(), move || {
        let state = app.state::<AppState>();
        if enabled {
            arm_deletion(&state)?;
        } else {
            let _change = lock(&state.key_change);
            lock(&state.emergency).disarm();
        }
        publish(&app);
        Ok(commands::status(&state))
    })
    .await
    .map_err(|error| error.to_string())?
}

#[cfg(windows)]
pub(crate) fn start_shortcuts(app: tauri::AppHandle) {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, VK_CONTROL, VK_D, VK_F11, VK_F12, VK_MENU, VK_SHIFT,
    };
    // Only the current-down high bit is used; Windows' "pressed since last call"
    // bit is shared and unreliable. No keyboard input is recorded or stored.
    let down = |key| unsafe { GetAsyncKeyState(key as i32) < 0 };
    std::thread::spawn(move || {
        let mut lock_was_down = false;
        let mut unlock_was_down = false;
        loop {
            std::thread::sleep(std::time::Duration::from_millis(40));
            if app.get_webview_window("main").is_none() {
                break;
            }
            let ctrl_shift = down(VK_CONTROL) && down(VK_SHIFT);
            let lock_down = ctrl_shift && !down(VK_MENU) && down(VK_F12);
            let unlock_down = ctrl_shift && !down(VK_MENU) && !down(VK_F12) && down(VK_F11);
            let state = app.state::<AppState>();
            state.emergency_delete_held.store(
                ctrl_shift && down(VK_MENU) && down(VK_D) && !down(VK_F11) && !down(VK_F12),
                Ordering::Release,
            );
            if lock_down && !lock_was_down {
                let result = lock_key(&state);
                publish(&app);
                if let Err(error) = result {
                    let _ = app.emit_to("main", "emergency-action-failed", error);
                }
            }
            if unlock_down && !unlock_was_down && state.emergency_locked.load(Ordering::Acquire) {
                let _ = app.emit_to("main", "emergency-unlock-requested", ());
            }
            lock_was_down = lock_down;
            unlock_was_down = unlock_down;
        }
    });
}

#[cfg(not(windows))]
pub(crate) fn start_shortcuts(_: tauri::AppHandle) {}

#[cfg(test)]
pub(crate) fn set_test_marker(state: &AppState, path: PathBuf) {
    lock(&state.emergency).marker = Some(path);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestDir;

    fn fixture() -> (TestDir, AppState, PathBuf) {
        let dir = TestDir::new();
        let state = AppState::default();
        lock(&state.emergency).marker = Some(dir.0.join("emergency.lock"));
        crate::key_protection::set_test_access(
            &state,
            dir.0.join("access-setup.complete"),
            "correct passphrase",
        );
        let path = dir.0.join("saved.key");
        key_file::write_key_file(&path, &[42; 32]).unwrap();
        commands::restore_saved_key_from_path(&state, &path);
        (dir, state, path)
    }

    #[test]
    fn lock_survives_restart_and_blocks_all_automatic_or_manual_activation() {
        let (dir, state, path) = fixture();
        lock_key(&state).unwrap();
        assert!(lock(&state.key).is_none());
        assert!(dir.0.join("emergency.lock").exists());
        for _ in 0..3 {
            fs::remove_file(&path).unwrap();
            assert!(!commands::refresh_key_file(&state));
            key_file::write_key_file(&path, &[42; 32]).unwrap();
            assert!(!commands::refresh_key_file(&state));
            commands::restore_saved_key_from_path(&state, &path);
            assert!(lock(&state.key).is_none());
            assert_eq!(ensure_unlocked(&state).unwrap_err(), UNAVAILABLE);
        }
        let restarted = AppState::default();
        let marker = dir.0.join("emergency.lock");
        restarted
            .emergency_locked
            .store(marker.try_exists().unwrap(), Ordering::Release);
        lock(&restarted.emergency).marker = Some(marker);
        crate::key_protection::restore_setup(&restarted, dir.0.join("access-setup.complete"));
        commands::restore_saved_key_from_path(&restarted, &path);
        assert!(lock(&restarted.key).is_none());
        assert!(unlock_key(&restarted, None).is_err());
        unlock_key(&restarted, Some("correct passphrase")).unwrap();
        assert!(lock(&restarted.key).is_some());
        assert!(!restarted.emergency_locked.load(Ordering::Acquire));
    }

    #[test]
    fn failed_unlock_preserves_the_persistent_lock() {
        let (dir, state, path) = fixture();
        lock_key(&state).unwrap();
        fs::remove_file(path).unwrap();
        assert!(unlock_key(&state, None).is_err());
        assert!(state.emergency_locked.load(Ordering::Acquire));
        assert!(dir.0.join("emergency.lock").exists());
    }

    #[test]
    fn unprotected_key_still_requires_the_emergency_password_to_unlock() {
        let (_dir, state, _path) = fixture();
        lock_key(&state).unwrap();
        assert!(unlock_key(&state, None).is_err());
        assert!(state.emergency_locked.load(Ordering::Acquire));
        assert!(unlock_key(&state, Some("incorrect")).is_err());
        assert!(state.emergency_locked.load(Ordering::Acquire));
        unlock_key(&state, Some("correct passphrase")).unwrap();
        assert_eq!(lock(&state.key).as_deref(), Some(&[42; 32]));
    }

    #[test]
    fn unavailable_keys_after_a_correct_password_do_not_start_the_cooldown() {
        let (dir, state, path) = fixture();
        lock_key(&state).unwrap();
        fs::remove_file(&path).unwrap();
        for _ in 0..6 {
            assert_eq!(
                unlock_key(&state, Some("correct passphrase")).unwrap_err(),
                UNAVAILABLE
            );
        }
        key_file::write_key_file(&path, &[42; 32]).unwrap();
        unlock_key(&state, Some("correct passphrase")).unwrap();
        assert!(!state.emergency_locked.load(Ordering::Acquire));
        assert!(!dir.0.join("emergency.lock").exists());
    }

    #[test]
    fn wrong_passwords_still_start_the_cooldown() {
        let (_dir, state, _path) = fixture();
        lock_key(&state).unwrap();
        for _ in 0..5 {
            assert!(unlock_key(&state, Some("incorrect")).is_err());
        }
        assert!(unlock_key(&state, Some("correct passphrase"))
            .unwrap_err()
            .contains("Wait a minute"));
        assert!(state.emergency_locked.load(Ordering::Acquire));
    }

    #[test]
    fn lock_persistence_failure_keeps_current_access_locked() {
        let (dir, state, _) = fixture();
        let blocked = dir.0.join("blocked");
        fs::write(&blocked, b"not a directory").unwrap();
        lock(&state.emergency).marker = Some(blocked.join("emergency.lock"));
        assert!(lock_key(&state).is_err());
        assert!(state.emergency_locked.load(Ordering::Acquire));
        assert!(lock(&state.key).is_none());
    }

    #[test]
    fn credential_verified_backup_recovery_remembers_a_matching_key_before_unlocking() {
        let (directory, state, original) = fixture();
        let backup = directory.0.join("backup.key");
        key_file::write_key_file(&backup, &[42; 32]).unwrap();
        lock_key(&state).unwrap();
        fs::remove_file(&original).unwrap();
        let settings = directory.0.join("settings.json");
        assert!(unlock_key_with_recovery(
            &state,
            Some("incorrect"),
            Some(&backup),
            None,
            Some(&settings)
        )
        .is_err());
        assert!(state.emergency_locked.load(Ordering::Acquire));
        assert_eq!(lock(&state.key_path).as_deref(), Some(original.as_path()));
        let wrong_backup = directory.0.join("different.key");
        key_file::write_key_file(&wrong_backup, &[9; 32]).unwrap();
        assert!(unlock_key_with_recovery(
            &state,
            Some("correct passphrase"),
            Some(&wrong_backup),
            None,
            Some(&settings)
        )
        .is_err());
        assert!(state.emergency_locked.load(Ordering::Acquire));
        unlock_key_with_recovery(
            &state,
            Some("correct passphrase"),
            Some(&backup),
            None,
            Some(&settings),
        )
        .unwrap();
        assert!(!state.emergency_locked.load(Ordering::Acquire));
        assert_eq!(lock(&state.key_path).as_deref(), Some(backup.as_path()));
        assert_eq!(lock(&state.key).as_deref(), Some(&[42; 32]));
        let saved: serde_json::Value =
            serde_json::from_slice(&fs::read(settings).unwrap()).unwrap();
        assert_eq!(PathBuf::from(saved["key_path"].as_str().unwrap()), backup);
    }

    #[test]
    fn moved_backup_recovery_after_restart_checks_the_persisted_intended_key() {
        let (directory, state, original) = fixture();
        lock_key(&state).unwrap();
        let backup = directory.0.join("moved-backup.key");
        fs::rename(&original, &backup).unwrap();
        let restarted = AppState::default();
        restore_marker(&restarted, directory.0.join("emergency.lock"));
        crate::key_protection::restore_setup(&restarted, directory.0.join("access-setup.complete"));
        commands::restore_saved_key_from_path(&restarted, &original);
        let wrong_backup = directory.0.join("other.key");
        key_file::write_key_file(&wrong_backup, &[17; 32]).unwrap();
        let settings = directory.0.join("settings.json");
        assert!(unlock_key_with_recovery(
            &restarted,
            Some("correct passphrase"),
            Some(&wrong_backup),
            None,
            Some(&settings)
        )
        .is_err());
        unlock_key_with_recovery(
            &restarted,
            Some("correct passphrase"),
            Some(&backup),
            None,
            Some(&settings),
        )
        .unwrap();
        assert_eq!(lock(&restarted.key).as_deref(), Some(&[42; 32]));
        assert_eq!(lock(&restarted.key_path).as_deref(), Some(backup.as_path()));
    }

    #[test]
    fn backup_recovery_storage_failure_preserves_lock_and_legacy_locks_require_a_fingerprint() {
        let (directory, state, _original) = fixture();
        let backup = directory.0.join("backup.key");
        key_file::write_key_file(&backup, &[42; 32]).unwrap();
        lock_key(&state).unwrap();
        lock(&state.emergency).expected_key_hash = None;
        let settings = directory.0.join("settings.json");
        assert!(unlock_key_with_recovery(
            &state,
            Some("correct passphrase"),
            Some(&backup),
            None,
            Some(&settings)
        )
        .is_err());
        assert!(unlock_key_with_recovery(
            &state,
            Some("correct passphrase"),
            Some(&backup),
            Some("0000 0000 0000 0000"),
            Some(&settings)
        )
        .is_err());
        fs::create_dir(&settings).unwrap();
        let fingerprint = key_file::fingerprint(&[42; 32]);
        assert!(unlock_key_with_recovery(
            &state,
            Some("correct passphrase"),
            Some(&backup),
            Some(&fingerprint),
            Some(&settings)
        )
        .is_err());
        assert!(state.emergency_locked.load(Ordering::Acquire));
        assert!(directory.0.join("emergency.lock").exists());
        assert!(lock(&state.key).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn deletion_requires_arming_departure_and_held_shortcut_and_is_one_shot() {
        let (_dir, state, path) = fixture();
        state.emergency_delete_held.store(true, Ordering::Release);
        assert!(!check_deletion(&state));
        assert!(path.exists());
        arm_deletion(&state).unwrap();
        assert!(!check_deletion(&state));
        let away = path.with_extension("away");
        fs::rename(&path, &away).unwrap();
        assert!(!check_deletion(&state));
        fs::rename(&away, &path).unwrap();
        assert!(
            !check_deletion(&state),
            "one absence must not consume the arm"
        );
        assert!(path.exists());
        fs::rename(&path, &away).unwrap();
        assert!(!check_deletion(&state));
        assert!(!check_deletion(&state));
        fs::rename(&away, &path).unwrap();
        assert!(check_deletion(&state));
        assert!(!path.exists());
        assert!(state.emergency_locked.load(Ordering::Acquire));
        key_file::write_key_file(&path, &[42; 32]).unwrap();
        assert!(!check_deletion(&state));
        assert!(path.exists());
    }

    #[cfg(windows)]
    #[test]
    fn releasing_shortcut_or_replacing_the_key_preserves_files_and_disarms() {
        for different in [false, true] {
            let (_dir, state, path) = fixture();
            arm_deletion(&state).unwrap();
            let away = path.with_extension("away");
            fs::rename(&path, &away).unwrap();
            assert!(!check_deletion(&state));
            assert!(!check_deletion(&state));
            if different {
                key_file::write_key_file(&path, &[9; 32]).unwrap();
            } else {
                fs::rename(&away, &path).unwrap();
            }
            state
                .emergency_delete_held
                .store(different, Ordering::Release);
            assert!(check_deletion(&state));
            assert!(path.exists());
            assert!(lock(&state.emergency).armed_path().is_none());
        }
    }

    #[cfg(windows)]
    #[test]
    fn identical_bytes_in_a_different_file_are_not_deleted() {
        let (_dir, state, path) = fixture();
        arm_deletion(&state).unwrap();
        let away = path.with_extension("away");
        fs::rename(&path, &away).unwrap();
        assert!(!check_deletion(&state));
        assert!(!check_deletion(&state));
        key_file::write_key_file(&path, &[42; 32]).unwrap();
        state.emergency_delete_held.store(true, Ordering::Release);
        assert!(check_deletion(&state));
        assert!(path.exists());
        assert!(away.exists());
        assert!(state.emergency_locked.load(Ordering::Acquire));
    }

    #[cfg(windows)]
    #[test]
    fn sharing_errors_do_not_count_as_a_removed_drive() {
        use std::os::windows::fs::OpenOptionsExt;
        let (_dir, state, path) = fixture();
        arm_deletion(&state).unwrap();
        let held = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        check_deletion(&state);
        drop(held);
        state.emergency_delete_held.store(true, Ordering::Release);
        assert!(!check_deletion(&state));
        assert!(path.exists());
        assert!(lock(&state.emergency).armed_path().is_some());
    }

    #[test]
    fn emergency_lock_after_disconnect_rejects_a_substituted_key() {
        let (dir, state, path) = fixture();
        commands::deactivate_file_key(&state, true, "Key disconnected".into());
        assert!(lock(&state.key).is_none());
        assert!(lock(&state.key_file_hash).is_some());
        lock_key(&state).unwrap();
        key_file::write_key_file(&path, &[9; 32]).unwrap();
        let error = unlock_key(&state, Some("correct passphrase")).unwrap_err();
        assert!(error.contains("different key"), "{error}");
        assert!(state.emergency_locked.load(Ordering::Acquire));
        assert!(dir.0.join("emergency.lock").exists());
        assert!(lock(&state.key).is_none());
        key_file::write_key_file(&path, &[42; 32]).unwrap();
        unlock_key(&state, Some("correct passphrase")).unwrap();
        assert_eq!(lock(&state.key).as_deref(), Some(&[42; 32]));
    }

    #[test]
    fn one_device_not_ready_does_not_confirm_that_the_key_left() {
        let not_ready = io::Error::from_raw_os_error(21);
        assert!(!disappeared(&not_ready));
        assert!(disappeared(&io::Error::new(
            io::ErrorKind::NotFound,
            "gone"
        )));
        let mut arm = ArmedDeletion {
            id: 1,
            path: PathBuf::from("K:/vault.key"),
            identity: file_guard::Identity { volume: 1, file: 2 },
            digest: [7; 32],
            missing: false,
            absences: 0,
        };
        observe_absence(&mut arm);
        assert!(!arm.missing);
        assert!(!observe_presence(&mut arm));
        assert_eq!(arm.absences, 0);
        observe_absence(&mut arm);
        observe_absence(&mut arm);
        assert!(arm.missing);
        assert!(observe_presence(&mut arm));
    }
}
