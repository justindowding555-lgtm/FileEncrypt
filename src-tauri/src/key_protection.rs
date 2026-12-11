//! Emergency access verifiers, recovery, and migration of legacy protected keys.
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use aegis::aegis256::Aegis256;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::{Emitter, Manager};
use zeroize::Zeroizing;

use crate::commands::{self, lock, AppState, AppStatus};
use crate::crypto::{self, CryptoError};
use crate::{emergency, file_guard, key_file, source::Source};

const HEADER: &str = "FileEncrypt-Key-v3";
const ROUNDS: u32 = 600_000;
const PENDING_LIFETIME: Duration = Duration::from_secs(600);
const COOLDOWN: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(crate) struct Session {
    pending: Option<Pending>,
    failures: u8,
    retry_after: Option<Instant>,
    attempting: bool,
    setup_marker: Option<PathBuf>,
    setup_required: bool,
    needs_current_reference: bool,
    access_path: Option<PathBuf>,
    setup_upgrade: bool,
    access_reference_required: bool,
    key_operation: bool,
    disposition: Option<&'static str>,
    resume_path: Option<PathBuf>,
    startup_warning: Option<String>,
    #[cfg(test)]
    fail_setup_at: Option<&'static str>,
}

#[derive(Clone)]
struct Pending {
    token: String,
    path: PathBuf,
    revision: u64,
    identity: Option<file_guard::Identity>,
    source_hash: Option<[u8; 32]>,
    text: Zeroizing<String>,
    access_hash: Option<[u8; 32]>,
    access_identity: Option<file_guard::Identity>,
    key_update: Option<Migration>,
    backup_path: Option<PathBuf>,
    expires: Instant,
    recovery: bool,
    first_run: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Prepared {
    token: String,
    recovery_code: String,
    key_path: String,
    migration_backup_path: Option<String>,
    expires_in_seconds: u64,
}

const SETUP_COMPLETE: &[u8] = b"FileEncrypt-Access-Setup-v1\n";
const ACCESS_HEADER: &str = "FileEncrypt-Emergency-Access-v1";

struct AccessRecord {
    rounds: u32,
    salt: [u8; 16],
    password_tag: [u8; 32],
    recovery_tag: [u8; 32],
}

impl AccessRecord {
    fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > 4096 {
            return Err("Emergency access settings are damaged.".into());
        }
        let text =
            std::str::from_utf8(bytes).map_err(|_| "Emergency access settings are damaged.")?;
        let lines: Vec<_> = text.lines().collect();
        if lines.len() != 5 || lines[0] != ACCESS_HEADER {
            return Err("Emergency access settings are damaged.".into());
        }
        let rounds = lines[1]
            .strip_prefix("pbkdf2-sha256:")
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|v| (600_000..=2_000_000).contains(v))
            .ok_or("Emergency access settings are damaged.")?;
        Ok(Self {
            rounds,
            salt: *decode::<16>(lines[2]).map_err(|e| e.to_string())?,
            password_tag: *decode::<32>(lines[3]).map_err(|e| e.to_string())?,
            recovery_tag: *decode::<32>(lines[4]).map_err(|e| e.to_string())?,
        })
    }

    fn mac(&self, key: &[u8], purpose: &str) -> Hmac<Sha256> {
        let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key)
            .expect("HMAC accepts any key length");
        mac.update(
            format!(
                "{ACCESS_HEADER}\npbkdf2-sha256:{}\n{}\n{purpose}",
                self.rounds,
                STANDARD.encode(self.salt)
            )
            .as_bytes(),
        );
        mac
    }

    fn verify(&self, password: Option<&str>, recovery: Option<&str>) -> Result<(), String> {
        let (key, tag, purpose) = if let Some(code) = recovery {
            (
                recovery_material(code).map_err(|e| e.to_string())?,
                &self.recovery_tag,
                "recovery",
            )
        } else {
            let password = password
                .filter(|v| !v.is_empty())
                .ok_or("Enter your emergency password.")?;
            (
                key_file::derive_passphrase_key(password, &self.salt, self.rounds)
                    .map_err(|e| e.to_string())?,
                &self.password_tag,
                "password",
            )
        };
        self.mac(key.as_slice(), purpose)
            .verify_slice(tag)
            .map_err(|_| "Incorrect emergency password or recovery code.".into())
    }
}

#[cfg(fuzzing)]
pub(crate) fn inspect_access_bytes(bytes: &[u8]) {
    let _ = AccessRecord::parse(bytes);
}

fn access_text(password: &str) -> Result<(Zeroizing<String>, Zeroizing<String>), String> {
    let random = key_file::generate_key();
    let mut record = AccessRecord {
        rounds: ROUNDS,
        salt: [0; 16],
        password_tag: [0; 32],
        recovery_tag: [0; 32],
    };
    record.salt.copy_from_slice(&random[..16]);
    let derived = key_file::derive_passphrase_key(password, &record.salt, ROUNDS)
        .map_err(|e| e.to_string())?;
    let (recovery, code) = new_recovery();
    record.password_tag = record
        .mac(derived.as_slice(), "password")
        .finalize()
        .into_bytes()
        .into();
    record.recovery_tag = record
        .mac(recovery.as_slice(), "recovery")
        .finalize()
        .into_bytes()
        .into();
    let text = Zeroizing::new(format!(
        "{ACCESS_HEADER}\npbkdf2-sha256:{ROUNDS}\n{}\n{}\n{}\n",
        STANDARD.encode(record.salt),
        STANDARD.encode(record.password_tag),
        STANDARD.encode(record.recovery_tag)
    ));
    Ok((text, code))
}

// A staged migration keeps its key encrypted until the recovery acknowledgement.
#[derive(Clone)]
struct Migration {
    nonce: Zeroizing<[u8; 32]>,
    body: Zeroizing<Vec<u8>>,
}

impl Migration {
    fn new(key: &[u8; 32], code: &str) -> Result<Self, String> {
        let recovery = recovery_material(code).map_err(|e| e.to_string())?;
        let nonce = key_file::generate_key();
        let mut body = Zeroizing::new(key.to_vec());
        let tag = Aegis256::<32>::new(&recovery, &nonce)
            .encrypt_in_place(&mut body, b"FileEncrypt emergency migration");
        body.extend_from_slice(&tag);
        Ok(Self { nonce, body })
    }

    fn open(&self, code: &str) -> Result<Zeroizing<[u8; 32]>, String> {
        let recovery = recovery_material(code).map_err(|e| e.to_string())?;
        let mut body = self.body.clone();
        let mut tag = [0; 32];
        tag.copy_from_slice(&body[32..]);
        Aegis256::<32>::new(&recovery, &self.nonce)
            .decrypt_in_place(&mut body[..32], &tag, b"FileEncrypt emergency migration")
            .map_err(|_| "Invalid setup recovery code.")?;
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&body[..32]);
        Ok(key)
    }
}

fn access_path(state: &AppState) -> Result<PathBuf, String> {
    lock(&state.protection)
        .access_path
        .clone()
        .ok_or("Emergency access storage is unavailable.".into())
}

pub(crate) fn verify_emergency_password(
    state: &AppState,
    password: Option<&str>,
) -> Result<(), String> {
    let path = access_path(state)?;
    let bytes = match key_file::read_key_snapshot(&path) {
        Ok(bytes) => bytes,
        Err(_) if setup_required(state) => {
            // Upgrade an already locked profile from the earlier implementation.
            // Only a protected legacy key can prove its existing password here.
            let key_path = lock(&state.key_path)
                .clone()
                .ok_or("Emergency access setup is incomplete.")?;
            let key_bytes = key_file::read_key_snapshot(&key_path)
                .map_err(|_| "Emergency access setup is incomplete or unavailable.")?;
            observe_key_file(state, &key_bytes);
            if !needs_current_reference(state) {
                return Err("Emergency access setup is incomplete.".into());
            }
            key_file::parse_key_snapshot(&key_path, &key_bytes, password)
                .map_err(|e| e.to_string())?;
            return Ok(());
        }
        Err(_) => return Err("Emergency access setup is incomplete or unavailable.".into()),
    };
    AccessRecord::parse(&bytes)?.verify(password, None)
}

#[cfg(test)]
pub(crate) fn set_test_access(state: &AppState, marker: PathBuf, password: &str) {
    restore_setup(state, marker);
    let (text, _) = access_text(password).unwrap();
    crypto::atomic_write(&access_path(state).unwrap(), text.as_bytes()).unwrap();
    lock(&state.protection).setup_required = false;
}

pub(crate) fn restore(app: &tauri::AppHandle, state: &AppState) -> tauri::Result<()> {
    restore_setup(
        state,
        app.path().app_config_dir()?.join("access-setup.complete"),
    );
    Ok(())
}

pub(crate) fn restore_setup(state: &AppState, marker: PathBuf) {
    let access = marker.with_file_name("emergency-access.verifier");
    let verifier = key_file::read_key_snapshot(&access);
    let completion = key_file::read_key_snapshot(&marker);
    let verifier_valid = verifier
        .as_ref()
        .is_ok_and(|bytes| AccessRecord::parse(bytes).is_ok());
    let marker_valid = completion
        .as_ref()
        .is_ok_and(|bytes| bytes.as_slice() == SETUP_COMPLETE);
    let mut warnings = Vec::new();
    for (path, input, valid, name) in [
        (
            &access,
            &verifier,
            verifier_valid,
            "emergency access verifier",
        ),
        (
            &marker,
            &completion,
            marker_valid,
            "access setup completion marker",
        ),
    ] {
        if !valid && (input.is_ok() || !matches!(path.try_exists(), Ok(false))) {
            warnings.push(format!("The saved {name} is damaged, too large, or unavailable. Its existing contents were preserved; restore its storage or finish access setup to recover."));
        }
    }
    let completed = verifier_valid && marker_valid;
    let mut session = lock(&state.protection);
    session.access_path = Some(access);
    session.setup_upgrade = !completed && (marker_valid || verifier_valid);
    session.access_reference_required = verifier_valid && !completed;
    session.setup_required = !completed;
    session.setup_marker = Some(marker);
    session.startup_warning = (!warnings.is_empty()).then(|| warnings.join(" "));
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SetupTransaction {
    version: u8,
    key_path: PathBuf,
    key_hash: [u8; 32],
    original_key_hash: Option<[u8; 32]>,
    access_text: String,
    original_access_hash: Option<[u8; 32]>,
    settings_path: Option<PathBuf>,
}

fn transaction_path(state: &AppState) -> Result<PathBuf, String> {
    lock(&state.protection)
        .setup_marker
        .as_ref()
        .map(|marker| marker.with_file_name("access-setup.transaction.json"))
        .ok_or("Setup storage is unavailable.".into())
}

fn read_transaction(path: &Path) -> Result<Option<SetupTransaction>, String> {
    let mut file = match file_guard::open_read(path, false) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!(
                "Access setup recovery information is unavailable: {error}"
            ))
        }
    };
    let mut bytes = Vec::new();
    file.by_ref()
        .take(32_769)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > 32_768 {
        return Err("Access setup recovery information is too large.".into());
    }
    let transaction: SetupTransaction = serde_json::from_slice(&bytes)
        .map_err(|_| "Access setup recovery information is damaged.")?;
    if transaction.version != 1 || AccessRecord::parse(transaction.access_text.as_bytes()).is_err()
    {
        return Err("Access setup recovery information is damaged.".into());
    }
    Ok(Some(transaction))
}

fn remove_transaction(state: &AppState) -> Result<(), String> {
    let path = transaction_path(state)?;
    match std::fs::remove_file(&path) {
        Ok(()) => file_guard::sync_parent(&path).map_err(|e| e.to_string()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

fn setup_boundary(state: &AppState, stage: &'static str) -> Result<(), String> {
    #[cfg(test)]
    {
        let mut session = lock(&state.protection);
        if session.fail_setup_at == Some(stage) {
            session.fail_setup_at = None;
            return Err(format!("Injected {stage} publication failure."));
        }
    }
    let _ = (state, stage);
    Ok(())
}

/// Finish only a journal whose exact intended key was durably published.
/// The journal contains paths and verifiers, never a password, recovery code,
/// or encryption key. Earlier boundaries preserve the old key for a new setup.
pub(crate) fn resume_setup(app: &tauri::AppHandle, state: &AppState) {
    let settings = commands::settings_path(app).ok();
    if let Err(error) = resume_setup_to_path(state, settings.as_deref()) {
        lock(&state.protection).disposition = Some("partlyCommitted");
        lock(&state.emergency).report = Some(error);
    }
}

fn resume_setup_to_path(state: &AppState, settings: Option<&Path>) -> Result<(), String> {
    let _change = lock(&state.key_change);
    let revision = state.key_revision.load(Ordering::Acquire);
    if state.running.load(Ordering::Acquire)
        || key_operation_active(state)
        || state.shutting_down.load(Ordering::Acquire)
    {
        return Err("Finish the current operation before resuming access setup.".into());
    }
    let journal = transaction_path(state)?;
    let Some(transaction) = read_transaction(&journal)? else {
        return Ok(());
    };
    ensure_key_destination(state, &transaction.key_path)?;
    {
        let mut session = lock(&state.protection);
        session.setup_required = true;
        session.resume_path = Some(transaction.key_path.clone());
        session.disposition = Some("partlyCommitted");
    }
    let bytes = match key_file::read_key_snapshot(&transaction.key_path) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(()),
    };
    let actual: [u8; 32] = Sha256::digest(bytes.as_slice()).into();
    if actual != transaction.key_hash {
        return Ok(());
    }
    let key = key_file::parse_key_snapshot(&transaction.key_path, &bytes, None)
        .map_err(|e| e.to_string())?;
    publish_transaction_access(state, &transaction)?;
    let settings = settings.or(transaction.settings_path.as_deref());
    if let Some(settings) = settings {
        commands::write_settings_with_key_path(state, settings, &transaction.key_path)?;
    }
    let marker = lock(&state.protection)
        .setup_marker
        .clone()
        .ok_or("Setup storage is unavailable.")?;
    crypto::atomic_write(&marker, SETUP_COMPLETE).map_err(|e| e.to_string())?;
    remove_transaction(state)?;
    {
        let mut session = lock(&state.protection);
        session.setup_required = false;
        session.disposition = Some("complete");
        session.resume_path = None;
        session.setup_upgrade = false;
        session.access_reference_required = false;
        session.needs_current_reference = false;
        session.pending = None;
        session.startup_warning = None;
    }
    if state.shutting_down.load(Ordering::Acquire)
        || state.key_revision.load(Ordering::Acquire) != revision
    {
        return Err(
            "Setup was saved before key access changed. Reopen the app to load the saved key."
                .into(),
        );
    }
    lock(&state.emergency).disarm();
    crate::sandbox::revoke(state);
    *lock(&state.key_path) = Some(transaction.key_path);
    if !state.emergency_locked.load(Ordering::Acquire) {
        *lock(&state.key) = Some(key);
        *lock(&state.key_file_hash) = Some(actual);
        commands::finish_emergency_unlock(state);
    } else {
        commands::advance_key_revision(state);
    }
    Ok(())
}

fn publish_transaction_access(
    state: &AppState,
    transaction: &SetupTransaction,
) -> Result<(), String> {
    let access = access_path(state)?;
    match key_file::read_key_snapshot(&access) {
        Ok(bytes) if bytes.as_slice() == transaction.access_text.as_bytes() => return Ok(()),
        Ok(bytes)
            if Some(<[u8; 32]>::from(Sha256::digest(bytes.as_slice())))
                == transaction.original_access_hash =>
        {
            crypto::atomic_write(&access, transaction.access_text.as_bytes())
                .map_err(|e| e.to_string())?;
        }
        Ok(_) => {
            return Err(
                "Emergency access settings changed. Preserve the setup recovery information."
                    .into(),
            )
        }
        Err(_) if !access.try_exists().map_err(|e| e.to_string())? => {
            if let Some(parent) = access.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            crypto::write_transformed(&access, false, |writer| {
                writer.write_all(transaction.access_text.as_bytes())?;
                Ok(())
            })
            .map_err(|e| e.to_string())?;
        }
        Err(error) => return Err(error.to_string()),
    }
    let saved = key_file::read_key_snapshot(&access).map_err(|e| e.to_string())?;
    if saved.as_slice() != transaction.access_text.as_bytes() {
        return Err("Emergency access could not be verified. Keep the recovery code.".into());
    }
    Ok(())
}

pub(crate) fn setup_required(state: &AppState) -> bool {
    lock(&state.protection).setup_required
}

pub(crate) fn setup_warning(state: &AppState) -> Option<String> {
    lock(&state.protection).startup_warning.clone()
}

pub(crate) fn setup_is_upgrade(state: &AppState) -> bool {
    let session = lock(&state.protection);
    session.setup_upgrade || session.needs_current_reference
}

pub(crate) fn observe_key_file(state: &AppState, bytes: &[u8]) {
    let protected = is_recoverable(bytes)
        || std::str::from_utf8(bytes).is_ok_and(|text| {
            text.trim_start_matches('\u{feff}')
                .lines()
                .next()
                .is_some_and(|line| line.trim() == "FileEncrypt-Key-v2")
        });
    lock(&state.protection).needs_current_reference = protected;
}

pub(crate) fn needs_current_reference(state: &AppState) -> bool {
    let session = lock(&state.protection);
    session.needs_current_reference || session.access_reference_required
}

pub(crate) fn default_key_path(state: &AppState) -> Option<PathBuf> {
    let session = lock(&state.protection);
    session.resume_path.clone().or_else(|| {
        session
            .setup_marker
            .as_ref()
            .and_then(|path| path.parent())
            .map(|dir| dir.join("workspace.key"))
    })
}

pub(crate) fn setup_disposition(state: &AppState) -> &'static str {
    let session = lock(&state.protection);
    session.disposition.unwrap_or(if session.setup_required {
        "required"
    } else {
        "complete"
    })
}

pub(crate) fn key_operation_active(state: &AppState) -> bool {
    lock(&state.protection).key_operation
}

/// Claim key mutation ownership before dialogs, derivation, or filesystem work.
/// Job acquisition checks this claim while holding the same key_change mutex.
pub(crate) struct KeyOperation<'a> {
    state: &'a AppState,
    revision: u64,
}

impl<'a> KeyOperation<'a> {
    pub(crate) fn revision(&self) -> u64 {
        self.revision
    }
    pub(crate) fn begin(state: &'a AppState) -> Result<Self, String> {
        let _change = lock(&state.key_change);
        emergency::ensure_unlocked(state)?;
        if state.running.load(Ordering::Acquire) {
            return Err("Finish the current file job before changing keys.".into());
        }
        if state.shutting_down.load(Ordering::Acquire) {
            return Err("Shutdown is in progress.".into());
        }
        let mut session = lock(&state.protection);
        if session.key_operation {
            return Err("Wait for the current key operation to finish.".into());
        }
        session.key_operation = true;
        Ok(Self {
            state,
            revision: state.key_revision.load(Ordering::Acquire),
        })
    }

    /// Caller holds key_change across validation and the write or activation.
    pub(crate) fn validate(&self) -> Result<(), String> {
        emergency::ensure_unlocked(self.state)?;
        if self.state.shutting_down.load(Ordering::Acquire) {
            return Err("Shutdown is in progress.".into());
        }
        if self.state.running.load(Ordering::Acquire)
            || self.state.key_revision.load(Ordering::Acquire) != self.revision
        {
            return Err("Key access changed. Try the key operation again.".into());
        }
        Ok(())
    }
}

impl Drop for KeyOperation<'_> {
    fn drop(&mut self) {
        lock(&self.state.protection).key_operation = false;
    }
}

/// Application control files are never valid encryption-key destinations.
pub(crate) fn ensure_key_destination(state: &AppState, path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        if path.components().any(|part| {
            matches!(part, std::path::Component::Normal(name)
            if name.encode_wide().any(|unit| unit == b':' as u16))
        }) {
            return Err("Choose a regular key file, without a Windows data-stream suffix.".into());
        }
    }
    let Some(directory) = lock(&state.protection)
        .setup_marker
        .as_ref()
        .and_then(|marker| marker.parent())
        .map(Path::to_path_buf)
    else {
        return Ok(());
    };
    let candidate = resolved_destination(path);
    for name in [
        "settings.json",
        "emergency-access.verifier",
        "access-setup.complete",
        "access-setup.transaction.json",
        "emergency.lock",
        "selected-files.json",
        "encrypted-folders.json",
    ] {
        let reserved = directory.join(name);
        if crate::key_monitor::same_path(&candidate, &resolved_destination(&reserved))
            || matches!((Source::open(path, false), Source::open(&reserved, false)), (Ok(left), Ok(right))
                if file_guard::identity(&left.file).ok() == file_guard::identity(&right.file).ok())
        {
            return Err(
                "Choose a key location outside the application's settings and control files."
                    .into(),
            );
        }
    }
    Ok(())
}

fn resolved_destination(path: &Path) -> PathBuf {
    #[cfg(windows)]
    let normalized = win32_destination(path);
    #[cfg(windows)]
    let path = normalized.as_path();
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    absolute
        .ancestors()
        .find_map(|ancestor| {
            std::fs::canonicalize(ancestor)
                .ok()
                .map(|parent| parent.join(absolute.strip_prefix(ancestor).unwrap()))
        })
        .unwrap_or(absolute)
}

#[cfg(windows)]
fn win32_destination(path: &Path) -> PathBuf {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    let units: Vec<_> = path.as_os_str().encode_wide().collect();
    if units.starts_with(&[92, 92, 63, 92]) || units.starts_with(&[47, 47, 63, 47]) {
        return path.to_path_buf();
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        if let std::path::Component::Normal(name) = component {
            let mut units: Vec<_> = name.encode_wide().collect();
            while units.last().is_some_and(|unit| matches!(*unit, 32 | 46)) {
                units.pop();
            }
            normalized.push(std::ffi::OsString::from_wide(&units));
        } else {
            normalized.push(component.as_os_str());
        }
    }
    normalized
}

pub(crate) fn cancel(state: &AppState) {
    lock(&state.protection).pending = None;
}

/// Serialize credential checks and throttle repeated failures in this process.
pub(crate) struct Attempt<'a> {
    state: &'a AppState,
    succeeded: bool,
}

impl<'a> Attempt<'a> {
    pub(crate) fn begin(state: &'a AppState) -> Result<Self, String> {
        let mut session = lock(&state.protection);
        if session.attempting
            || session
                .retry_after
                .is_some_and(|until| until > Instant::now())
        {
            return Err("Unable to check the key reference. Wait a minute and try again.".into());
        }
        session.attempting = true;
        Ok(Self {
            state,
            succeeded: false,
        })
    }

    pub(crate) fn success(&mut self) {
        self.succeeded = true;
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        let mut session = lock(&self.state.protection);
        session.attempting = false;
        if self.succeeded {
            session.failures = 0;
            session.retry_after = None;
        } else {
            session.failures = session.failures.saturating_add(1);
            if session.failures >= 5 {
                session.failures = 0;
                session.retry_after = Some(Instant::now() + COOLDOWN);
            }
        }
    }
}

pub(crate) fn is_recoverable(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|text| {
        text.trim_start_matches('\u{feff}')
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .is_some_and(|line| line == HEADER)
    })
}

fn invalid(message: &str) -> CryptoError {
    CryptoError::InvalidKeyFile(message.into())
}

fn decode<const N: usize>(text: &str) -> Result<Zeroizing<[u8; N]>, CryptoError> {
    let bytes = Zeroizing::new(
        STANDARD
            .decode(text)
            .map_err(|_| invalid("invalid protected key"))?,
    );
    if bytes.len() != N {
        return Err(invalid("invalid protected key length"));
    }
    let mut value = Zeroizing::new([0; N]);
    value.copy_from_slice(&bytes);
    Ok(value)
}

fn recovery_material(code: &str) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if code.len() > 128 {
        return Err(invalid("invalid recovery code"));
    }
    let compact = Zeroizing::new(
        code.chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>(),
    );
    let hex = Zeroizing::new(
        compact
            .strip_prefix("FE-R1-")
            .ok_or_else(|| invalid("invalid recovery code"))?
            .replace('-', ""),
    );
    if hex.len() != 64 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(invalid("invalid recovery code"));
    }
    let mut key = Zeroizing::new([0; 32]);
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)
            .map_err(|_| invalid("invalid recovery code"))?;
    }
    Ok(key)
}

fn new_recovery() -> (Zeroizing<[u8; 32]>, Zeroizing<String>) {
    use std::fmt::Write;
    let key = key_file::generate_key();
    let mut code = Zeroizing::new(String::from("FE-R1"));
    for chunk in key.chunks(4) {
        code.push('-');
        for byte in chunk {
            write!(&mut *code, "{byte:02X}").expect("String write");
        }
    }
    (key, code)
}

#[cfg(test)]
fn seal_slot(key: &[u8; 32], wrapping: &[u8; 32], nonce: &[u8; 32], aad: &[u8]) -> String {
    let mut sealed = Zeroizing::new(key.to_vec());
    let tag = Aegis256::<32>::new(wrapping, nonce).encrypt_in_place(&mut sealed, aad);
    sealed.extend_from_slice(&tag);
    STANDARD.encode(sealed.as_slice())
}

#[cfg(test)]
fn protected_text(
    key: &[u8; 32],
    passphrase: &str,
) -> Result<(Zeroizing<String>, Zeroizing<String>), CryptoError> {
    let random = key_file::generate_key();
    let mut salt = [0; 16];
    salt.copy_from_slice(&random[..16]);
    let nonce = key_file::generate_key();
    let recovery_nonce = key_file::generate_key();
    let metadata = format!(
        "{HEADER}\npbkdf2-sha256:{ROUNDS}\n{}\n{}\n{}\n",
        STANDARD.encode(salt),
        STANDARD.encode(*nonce),
        STANDARD.encode(*recovery_nonce)
    );
    let wrapping = key_file::derive_passphrase_key(passphrase, &salt, ROUNDS)?;
    let (recovery, code) = new_recovery();
    let text = Zeroizing::new(format!(
        "{metadata}{}\n{}\n",
        seal_slot(
            key,
            &wrapping,
            &nonce,
            format!("{metadata}passphrase").as_bytes()
        ),
        seal_slot(
            key,
            &recovery,
            &recovery_nonce,
            format!("{metadata}recovery").as_bytes()
        )
    ));
    // Verify both envelopes before allowing this file to replace the original.
    if open(text.as_bytes(), Some(passphrase), None)?.as_slice() != key
        || open(text.as_bytes(), None, Some(&code))?.as_slice() != key
    {
        return Err(invalid("protected key verification failed"));
    }
    Ok((text, code))
}

pub(crate) fn open(
    bytes: &[u8],
    passphrase: Option<&str>,
    recovery: Option<&str>,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if bytes.len() > 4096 {
        return Err(invalid("key file is too large"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| invalid("invalid protected key"))?;
    let lines: Vec<_> = text
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        // Match version 1 and 2 key files: editors may add blank lines.
        .filter(|line| !line.is_empty())
        .collect();
    if lines.len() != 7 || lines[0] != HEADER {
        return Err(invalid("this key file has no recovery code"));
    }
    let rounds = lines[1]
        .strip_prefix("pbkdf2-sha256:")
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|v| (600_000..=2_000_000).contains(v))
        .ok_or_else(|| invalid("invalid key derivation settings"))?;
    let salt = decode::<16>(lines[2])?;
    let nonce = decode::<32>(lines[3])?;
    let recovery_nonce = decode::<32>(lines[4])?;
    let mut primary = decode::<64>(lines[5])?;
    let mut backup = decode::<64>(lines[6])?;
    let metadata = format!("{}\n", lines[..5].join("\n"));
    let (wrapping, nonce, sealed, purpose) = if let Some(code) = recovery {
        (
            recovery_material(code)?,
            &*recovery_nonce,
            &mut *backup,
            "recovery",
        )
    } else {
        let value = passphrase
            .filter(|v| !v.is_empty())
            .ok_or(CryptoError::KeyPassphraseRequired)?;
        (
            key_file::derive_passphrase_key(value, &salt, rounds)?,
            &*nonce,
            &mut *primary,
            "passphrase",
        )
    };
    let mut tag = [0; 32];
    tag.copy_from_slice(&sealed[32..]);
    Aegis256::<32>::new(&wrapping, nonce)
        .decrypt_in_place(
            &mut sealed[..32],
            &tag,
            format!("{metadata}{purpose}").as_bytes(),
        )
        .map_err(|_| invalid("incorrect key reference or damaged key file"))?;
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&sealed[..32]);
    Ok(key)
}

fn read_source(path: &Path) -> Result<(Source, Zeroizing<Vec<u8>>), String> {
    let mut source = Source::open(path, false).map_err(|e| e.to_string())?;
    if source.len() > 4096 {
        return Err("The selected key file is too large.".into());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    (&mut source.file)
        .take(4097)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    source.check().map_err(|e| e.to_string())?;
    if bytes.len() > 4096 {
        return Err("The selected key file changed.".into());
    }
    Ok((source, bytes))
}

fn prepare(
    state: &AppState,
    passphrase: Option<&str>,
    new_passphrase: &str,
    confirmation: &str,
    recovery_code: Option<&str>,
) -> Result<Prepared, String> {
    prepare_for_path(
        state,
        passphrase,
        new_passphrase,
        confirmation,
        recovery_code,
        None,
    )
}

fn prepare_for_path(
    state: &AppState,
    passphrase: Option<&str>,
    new_passphrase: &str,
    confirmation: &str,
    recovery_code: Option<&str>,
    first_run_path: Option<&Path>,
) -> Result<Prepared, String> {
    if new_passphrase.trim().chars().count() < 12 || new_passphrase.len() > 1024 {
        return Err(
            "Use an emergency password of at least 12 characters (at most 1024 bytes).".into(),
        );
    }
    if new_passphrase != confirmation {
        return Err("The new passwords do not match.".into());
    }
    let recovery = recovery_code.is_some();
    let first_run = first_run_path.is_some();
    let (revision, path, current, expected_hash, remembered) = {
        let _change = lock(&state.key_change);
        if first_run && !setup_required(state) {
            return Err("Access setup is already complete.".into());
        }
        if state.shutting_down.load(Ordering::Acquire)
            || state.running.load(Ordering::Acquire)
            || key_operation_active(state)
        {
            return Err("Finish the file job before changing emergency access.".into());
        }
        if !recovery {
            emergency::ensure_unlocked(state)?;
        }
        if first_run {
            if let Some(transaction) = read_transaction(&transaction_path(state)?)? {
                let hash = key_file::read_key_snapshot(&transaction.key_path)
                    .ok()
                    .map(|bytes| <[u8; 32]>::from(Sha256::digest(bytes.as_slice())));
                if hash == Some(transaction.key_hash) {
                    return Err("The saved setup needs to finish remembering its key location. Retry after the settings location is available.".into());
                }
                if hash != transaction.original_key_hash {
                    return Err("The setup key changed. Preserve the key and recovery information before starting again.".into());
                }
                // Serialize journal removal against publication by a commit.
                // No intended key was published, so no recovery asset is discarded.
                remove_transaction(state)?;
                lock(&state.protection).resume_path = Some(transaction.key_path);
            }
        }
        let remembered = lock(&state.key_path).clone();
        let path = remembered
            .clone()
            .or_else(|| lock(&state.protection).resume_path.clone())
            .or_else(|| first_run_path.map(Path::to_path_buf))
            .unwrap_or_default();
        (
            state.key_revision.load(Ordering::Acquire),
            path,
            lock(&state.key).clone(),
            *lock(&state.key_file_hash),
            remembered.is_some(),
        )
    };
    if first_run {
        ensure_key_destination(state, &path)?;
    }
    let mut attempt = Attempt::begin(state)?;
    let access = access_path(state)?;
    let (access_hash, access_identity) = if access.try_exists().map_err(|e| e.to_string())? {
        let (source, bytes) = read_source(&access)?;
        AccessRecord::parse(&bytes)?.verify(passphrase, recovery_code)?;
        (
            Some(Sha256::digest(bytes.as_slice()).into()),
            Some(file_guard::identity(&source.file).map_err(|e| e.to_string())?),
        )
    } else {
        if !first_run {
            return Err("Complete emergency access setup first.".into());
        }
        (None, None)
    };
    let create_new = first_run && !remembered && !path.try_exists().map_err(|e| e.to_string())?;
    if create_new && recovery {
        return Err("Choose the existing key file to recover the previous setup.".into());
    }
    let (identity, source_hash, migration_key) = if first_run && !create_new {
        let (source, bytes) = read_source(&path)?;
        observe_key_file(state, &bytes);
        let needs_migration = lock(&state.protection).needs_current_reference;
        // The previous implementation protected the file with the emergency
        // password. Reuse that one password, never ask for a second credential.
        let key = if needs_migration && recovery {
            open(&bytes, None, recovery_code)
        } else {
            key_file::parse_key_snapshot(&path, &bytes, passphrase.or(Some(new_passphrase)))
        }
        .map_err(|_| {
            if needs_migration {
                "Enter the password from your previous setup, or use its recovery code.".to_string()
            } else {
                "The saved key file could not be loaded.".to_string()
            }
        })?;
        let hash: [u8; 32] = Sha256::digest(bytes.as_slice()).into();
        if current
            .as_ref()
            .is_some_and(|value| value.as_slice() != key.as_slice())
            || (current.is_some() && expected_hash.is_some_and(|expected| expected != hash))
        {
            return Err("The saved key changed. Start setup again.".into());
        }
        source.check().map_err(|e| e.to_string())?;
        (
            Some(file_guard::identity(&source.file).map_err(|e| e.to_string())?),
            Some(hash),
            if needs_migration { Some(key) } else { None },
        )
    } else if create_new {
        (None, None, Some(key_file::generate_key()))
    } else {
        (None, None, None)
    };
    attempt.success();
    let (text, code) = access_text(new_passphrase)?;
    let key_update = migration_key
        .as_ref()
        .map(|key| Migration::new(key, &code))
        .transpose()?;
    let _change = lock(&state.key_change);
    if state.key_revision.load(Ordering::Acquire) != revision
        || state.running.load(Ordering::Acquire)
        || key_operation_active(state)
        || state.shutting_down.load(Ordering::Acquire)
    {
        return Err("Key access changed. Start setup again.".into());
    }
    if !recovery {
        emergency::ensure_unlocked(state)?;
    }
    let token = crypto::opaque_file_name().to_string_lossy().into_owned();
    let backup_path = if identity.is_some() && key_update.is_some() {
        Some(path.with_file_name(format!("emergency-migration-backup-{token}.key")))
    } else {
        None
    };
    let prepared = Prepared {
        token: token.clone(),
        recovery_code: code.to_string(),
        key_path: path.display().to_string(),
        migration_backup_path: backup_path.as_ref().map(|path| path.display().to_string()),
        expires_in_seconds: PENDING_LIFETIME.as_secs(),
    };
    lock(&state.protection).pending = Some(Pending {
        token,
        path,
        revision,
        identity,
        source_hash,
        text,
        access_hash,
        access_identity,
        key_update,
        backup_path,
        expires: Instant::now() + PENDING_LIFETIME,
        recovery,
        first_run,
    });
    lock(&state.protection).disposition = Some("prepared");
    Ok(prepared)
}

#[cfg(test)]
fn commit(state: &AppState, token: &str, recovery_saved: bool) -> Result<(), String> {
    commit_with_activation(state, token, recovery_saved, None, None)
}

fn commit_with_activation(
    state: &AppState,
    token: &str,
    recovery_saved: bool,
    activation_code: Option<&str>,
    settings_path: Option<&Path>,
) -> Result<(), String> {
    if !recovery_saved {
        return Err("Save the recovery code separately before continuing.".into());
    }
    let _change = lock(&state.key_change);
    let pending = lock(&state.protection)
        .pending
        .as_ref()
        .filter(|pending| pending.token == token)
        .cloned()
        .ok_or("Start access setup again.")?;
    let journal_exists = pending.first_run
        && transaction_path(state)?
            .try_exists()
            .map_err(|e| e.to_string())?;
    if (!journal_exists && pending.expires < Instant::now())
        || pending.revision != state.key_revision.load(Ordering::Acquire)
        || state.running.load(Ordering::Acquire)
        || key_operation_active(state)
        || state.shutting_down.load(Ordering::Acquire)
    {
        let mut session = lock(&state.protection);
        session.pending = None;
        session.disposition = Some("restartRequired");
        return Err("Key access changed or setup expired. Start setup again.".into());
    }
    if !pending.recovery {
        emergency::ensure_unlocked(state)?;
    }
    let access = access_path(state)?;
    let mut activated_key = None;
    let mut intended_bytes = None;
    if pending.first_run {
        ensure_key_destination(state, &pending.path)?;
        if !setup_required(state) {
            return Err("Access setup is already complete.".into());
        }
        let code = activation_code.ok_or("Save the displayed recovery code before continuing.")?;
        AccessRecord::parse(pending.text.as_bytes())?.verify(None, Some(code))?;
        if let Some(migration) = &pending.key_update {
            let key = migration.open(code)?;
            intended_bytes = Some(key_file::key_file_bytes(&key, None).map_err(|e| e.to_string())?);
            activated_key = Some(key);
        } else {
            let (source, bytes) = read_source(&pending.path)?;
            if pending.identity
                != Some(file_guard::identity(&source.file).map_err(|e| e.to_string())?)
                || pending.source_hash != Some(Sha256::digest(bytes.as_slice()).into())
            {
                let mut session = lock(&state.protection);
                session.pending = None;
                session.disposition = Some("restartRequired");
                return Err(
                    "The saved key file changed. The original was preserved; start setup again."
                        .into(),
                );
            }
            activated_key = Some(
                key_file::parse_key_snapshot(&pending.path, &bytes, None)
                    .map_err(|e| e.to_string())?,
            );
            intended_bytes = Some(bytes);
        }
    }
    let transaction = intended_bytes.as_ref().map(|bytes| SetupTransaction {
        version: 1,
        key_path: pending.path.clone(),
        key_hash: Sha256::digest(bytes.as_slice()).into(),
        original_key_hash: pending.source_hash,
        access_text: pending.text.to_string(),
        original_access_hash: pending.access_hash,
        settings_path: settings_path.map(Path::to_path_buf),
    });
    let result = (|| -> Result<(), String> {
        // Validate credentials before journaling. A retry accepts only the exact
        // intended verifier, never an unrelated credential replacement.
        if let Ok((source, bytes)) = read_source(&access) {
            let hash: [u8; 32] = Sha256::digest(bytes.as_slice()).into();
            if bytes.as_slice() != pending.text.as_bytes()
                && (Some(hash) != pending.access_hash
                    || pending.access_identity
                        != Some(file_guard::identity(&source.file).map_err(|e| e.to_string())?))
            {
                return Err("Emergency access settings changed. Start setup again.".into());
            }
        } else if access.try_exists().map_err(|e| e.to_string())? || pending.access_hash.is_some() {
            return Err("Emergency access settings are unavailable or changed. Retry when they are available.".into());
        }
        if let Some(transaction) = &transaction {
            let journal = transaction_path(state)?;
            if let Some(previous) = read_transaction(&journal)? {
                if previous.key_path != transaction.key_path
                    || previous.key_hash != transaction.key_hash
                    || previous.access_text != transaction.access_text
                {
                    return Err("A different setup transaction is pending. Preserve its recovery information.".into());
                }
            } else {
                let json = serde_json::to_vec(transaction).map_err(|e| e.to_string())?;
                crypto::atomic_write(&journal, &json).map_err(|e| e.to_string())?;
            }
            lock(&state.protection).disposition = Some("partlyCommitted");
            lock(&state.protection).resume_path = Some(pending.path.clone());
            let existing = match read_source(&pending.path) {
                Ok(value) => Some(value),
                Err(_) if !pending.path.try_exists().map_err(|e| e.to_string())? => None,
                Err(error) => return Err(error),
            };
            let already_saved = existing.as_ref().is_some_and(|(_, bytes)| {
                <[u8; 32]>::from(Sha256::digest(bytes.as_slice())) == transaction.key_hash
            });
            if !already_saved {
                if let Some((source, bytes)) = existing {
                    if pending.identity
                        != Some(file_guard::identity(&source.file).map_err(|e| e.to_string())?)
                        || pending.source_hash != Some(Sha256::digest(bytes.as_slice()).into())
                    {
                        return Err("The saved key file changed. The original was preserved; start setup again.".into());
                    }
                    if let Some(backup) = &pending.backup_path {
                        ensure_key_destination(state, backup)?;
                        if !backup.try_exists().map_err(|e| e.to_string())? {
                            crypto::write_transformed(backup, false, |writer| { writer.write_all(bytes.as_slice())?; Ok(()) })
                                .map_err(|e| format!("Could not back up the original key; it was left unchanged. {e}"))?;
                        }
                        if key_file::read_key_snapshot(backup)
                            .map_err(|e| e.to_string())?
                            .as_slice()
                            != bytes.as_slice()
                        {
                            return Err("Could not back up the original key; an existing backup differs and the key was left unchanged.".into());
                        }
                        source.check().map_err(|e| e.to_string())?;
                    }
                    drop(source);
                } else if pending.identity.is_some() {
                    return Err(
                        "The saved key file is unavailable. Reconnect it before continuing.".into(),
                    );
                }
                let bytes = intended_bytes.as_ref().unwrap();
                setup_boundary(state, "key")?;
                if pending.identity.is_some() {
                    crypto::atomic_write(&pending.path, bytes).map_err(|e| e.to_string())?;
                } else {
                    crypto::write_transformed(&pending.path, false, |writer| {
                        writer.write_all(bytes)?;
                        Ok(())
                    })
                    .map_err(|e| e.to_string())?;
                }
            }
            let bytes = key_file::read_key_snapshot(&pending.path).map_err(|e| e.to_string())?;
            if <[u8; 32]>::from(Sha256::digest(bytes.as_slice())) != transaction.key_hash {
                return Err("The saved key changed. Preserve the recovery information.".into());
            }
            setup_boundary(state, "verifier")?;
            publish_transaction_access(state, transaction)?;
            if let Some(path) = settings_path {
                setup_boundary(state, "settings")?;
                commands::write_settings_with_key_path(state, path, &pending.path)?;
            }
            let marker = lock(&state.protection)
                .setup_marker
                .clone()
                .ok_or("Setup storage is unavailable.")?;
            setup_boundary(state, "marker")?;
            crypto::atomic_write(&marker, SETUP_COMPLETE).map_err(|e| e.to_string())?;
            remove_transaction(state)?;
        } else {
            let transaction = SetupTransaction {
                version: 1,
                key_path: pending.path.clone(),
                key_hash: [0; 32],
                original_key_hash: None,
                access_text: pending.text.to_string(),
                original_access_hash: pending.access_hash,
                settings_path: None,
            };
            publish_transaction_access(state, &transaction)?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        // Retain the acknowledged staged operation for retry. It contains only
        // an encrypted migration and verifiers, and never silently regenerates.
        if error.contains("changed") || error.contains("different setup") {
            let mut session = lock(&state.protection);
            session.pending = None;
            session.disposition = Some("restartRequired");
        }
        return Err(error);
    }
    if state.shutting_down.load(Ordering::Acquire)
        || state.key_revision.load(Ordering::Acquire) != pending.revision
    {
        let mut session = lock(&state.protection);
        session.pending = None;
        session.disposition = Some("complete");
        if pending.first_run {
            session.setup_required = false;
            session.access_reference_required = false;
            session.needs_current_reference = false;
            session.startup_warning = None;
        }
        return Err("Access settings were saved, but key access changed before activation. Reopen the app to load the saved key.".into());
    }
    if let Some(key) = activated_key {
        let bytes = key_file::read_key_snapshot(&pending.path).map_err(|e| e.to_string())?;
        lock(&state.emergency).disarm();
        crate::sandbox::revoke(state);
        *lock(&state.key_path) = Some(pending.path.clone());
        if !state.emergency_locked.load(Ordering::Acquire) {
            *lock(&state.key) = Some(key);
            *lock(&state.key_file_hash) = Some(Sha256::digest(bytes.as_slice()).into());
            commands::finish_emergency_unlock(state);
        } else {
            commands::advance_key_revision(state);
        }
    } else {
        commands::advance_key_revision(state);
    }
    let mut session = lock(&state.protection);
    session.pending = None;
    session.disposition = Some("complete");
    session.resume_path = None;
    if pending.first_run {
        session.setup_required = false;
        session.needs_current_reference = false;
        session.access_reference_required = false;
        session.setup_upgrade = false;
        session.startup_warning = None;
    }
    Ok(())
}

#[tauri::command]
pub async fn prepare_first_run(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    path: String,
    passphrase: Option<String>,
    new_passphrase: String,
    confirmation: String,
    recovery_code: Option<String>,
) -> Result<Prepared, String> {
    let passphrase = passphrase.map(Zeroizing::new);
    let new_passphrase = Zeroizing::new(new_passphrase);
    let confirmation = Zeroizing::new(confirmation);
    let recovery_code = recovery_code.map(Zeroizing::new);
    if window.label() != "main" {
        return Err("Set up access from the main window.".into());
    }
    let path = PathBuf::from(path.trim());
    if path.as_os_str().is_empty() {
        return Err("Choose a key file location before continuing.".into());
    }
    crate::operation::spawn_blocking(app.clone(), move || {
        prepare_for_path(
            &app.state::<AppState>(),
            passphrase.as_deref().map(String::as_str),
            &new_passphrase,
            &confirmation,
            recovery_code.as_deref().map(String::as_str),
            Some(&path),
        )
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn prepare_key_protection(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    passphrase: Option<String>,
    new_passphrase: String,
    confirmation: String,
    recovery_code: Option<String>,
) -> Result<Prepared, String> {
    if window.label() != "main" {
        return Err("Use access settings from the main window.".into());
    }
    let passphrase = passphrase.map(Zeroizing::new);
    let new_passphrase = Zeroizing::new(new_passphrase);
    let confirmation = Zeroizing::new(confirmation);
    let recovery_code = recovery_code.map(Zeroizing::new);
    crate::operation::spawn_blocking(app.clone(), move || {
        prepare(
            &app.state::<AppState>(),
            passphrase.as_deref().map(String::as_str),
            &new_passphrase,
            &confirmation,
            recovery_code.as_deref().map(String::as_str),
        )
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn commit_key_protection(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    token: String,
    recovery_saved: bool,
    activation_code: Option<String>,
) -> Result<AppStatus, String> {
    let activation_code = activation_code.map(Zeroizing::new);
    if window.label() != "main" {
        return Err("Use access settings from the main window.".into());
    }
    crate::operation::spawn_blocking(app.clone(), move || {
        let state = app.state::<AppState>();
        let settings = commands::settings_path(&app)?;
        let result = if token.is_empty() && recovery_saved {
            resume_setup_to_path(&state, Some(&settings)).and_then(|()| {
                if setup_required(&state) {
                    Err("No setup key has been published yet. Start over to finish setup.".into())
                } else {
                    Ok(())
                }
            })
        } else {
            commit_with_activation(
                &state,
                &token,
                recovery_saved,
                activation_code.as_deref().map(String::as_str),
                Some(&settings),
            )
        };
        crate::sandbox::close_invalid_previews(&app);
        let status = commands::status(&state);
        let _ = app.emit("key-status-changed", &status);
        result?;
        Ok(status)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn cancel_key_protection(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    token: String,
) -> Result<(), String> {
    if window.label() != "main" {
        return Err("Use access settings from the main window.".into());
    }
    crate::operation::spawn_blocking(app.clone(), move || {
        let state = app.state::<AppState>();
        let _change = lock(&state.key_change);
        let mut session = lock(&state.protection);
        if session
            .pending
            .as_ref()
            .is_some_and(|pending| pending.token == token)
        {
            session.pending = None;
        }
        Ok(())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestDir;

    const PASSPHRASE: &str = "a long unique key reference";
    const REPLACEMENT: &str = "a different long key reference";

    #[test]
    fn emergency_access_tags_match_existing_format_vectors() {
        // Serialized tags independently generated with Python's HMAC-SHA256.
        let record = AccessRecord::parse(
            concat!(
                "FileEncrypt-Emergency-Access-v1\npbkdf2-sha256:600000\n",
                "AAECAwQFBgcICQoLDA0ODw==\n",
                "GISHJgFUoq/RejhTkQHvRRJs1ZTWCtdi/BIgPvKKpWc=\n",
                "Zde3dU7XbipWP85uBExAGSO01DyUtlOZ3dQPden7IUQ=\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let key: [u8; 32] = std::array::from_fn(|index| index as u8);
        record
            .mac(&key, "password")
            .verify_slice(&record.password_tag)
            .unwrap();
        record
            .mac(&key, "recovery")
            .verify_slice(&record.recovery_tag)
            .unwrap();
        assert!(record
            .mac(&key, "password")
            .verify_slice(&record.recovery_tag)
            .is_err());
    }

    fn fixture() -> (TestDir, AppState, PathBuf) {
        let dir = TestDir::new();
        let state = AppState::default();
        let path = dir.0.join("saved.key");
        key_file::write_key_file(&path, &[42; 32]).unwrap();
        commands::restore_saved_key_from_path(&state, &path);
        restore_setup(&state, dir.0.join("access-setup.complete"));
        emergency::set_test_marker(&state, dir.0.join("emergency.lock"));
        (dir, state, path)
    }

    #[test]
    fn both_credentials_open_the_same_key_without_persisting_secrets_and_reject_tampering() {
        let (text, code) = protected_text(&[42; 32], PASSPHRASE).unwrap();
        assert!(!text.contains(PASSPHRASE));
        assert!(!text.contains(code.as_str()));
        assert!(!text.contains(&STANDARD.encode([42; 32])));
        assert!(open(text.as_bytes(), None, None).is_err());
        assert!(open(text.as_bytes(), Some("incorrect reference"), None).is_err());
        assert!(open(text.as_bytes(), None, Some(&new_recovery().1)).is_err());
        assert_eq!(
            open(text.as_bytes(), None, Some(&code)).unwrap().as_slice(),
            &[42; 32]
        );
        assert_eq!(
            key_file::parse_key_snapshot(Path::new("saved.key"), text.as_bytes(), Some(PASSPHRASE))
                .unwrap()
                .as_slice(),
            &[42; 32]
        );
        // Each envelope authenticates the common metadata and its own purpose.
        for index in 1..7 {
            let mut lines: Vec<_> = text.lines().map(str::to_owned).collect();
            if index == 1 {
                lines[index] = "pbkdf2-sha256:600001".into();
            } else {
                let replacement = if lines[index].starts_with('A') {
                    "B"
                } else {
                    "A"
                };
                lines[index].replace_range(..1, replacement);
            }
            let damaged = lines.join("\n");
            // A damaged primary ciphertext need not prevent legitimate recovery.
            if index != 5 {
                assert!(open(damaged.as_bytes(), None, Some(&code)).is_err());
            }
        }
        let mut lines: Vec<_> = text.lines().collect();
        lines.swap(5, 6);
        assert!(open(lines.join("\n").as_bytes(), None, Some(&code)).is_err());
        assert!(open(text.as_bytes(), None, Some("FE-R1-invalid")).is_err());
        assert!(open(
            text.replace("600000", "1").as_bytes(),
            Some(PASSPHRASE),
            None
        )
        .is_err());
    }

    fn first_setup(state: &AppState, path: &Path) -> Prepared {
        let setup =
            prepare_for_path(state, None, PASSPHRASE, PASSPHRASE, None, Some(path)).unwrap();
        commit_with_activation(state, &setup.token, true, Some(&setup.recovery_code), None)
            .unwrap();
        setup
    }

    #[test]
    fn staging_preserves_key_and_credentials_until_acknowledgement_and_rejects_replaced_files() {
        let (_dir, state, path) = fixture();
        let original = std::fs::read(&path).unwrap();
        assert!(prepare_for_path(&state, None, "short", "short", None, Some(&path)).is_err());
        assert!(
            prepare_for_path(&state, None, PASSPHRASE, "different", None, Some(&path)).is_err()
        );
        let setup =
            prepare_for_path(&state, None, PASSPHRASE, PASSPHRASE, None, Some(&path)).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert!(!access_path(&state).unwrap().exists());
        assert!(commit(&state, &setup.token, false).is_err());
        assert!(commit(&state, "unrelated token", true).is_err());
        key_file::write_key_file(&path, &[7; 32]).unwrap();
        let changed = std::fs::read(&path).unwrap();
        assert!(commit_with_activation(
            &state,
            &setup.token,
            true,
            Some(&setup.recovery_code),
            None
        )
        .is_err());
        assert_eq!(std::fs::read(&path).unwrap(), changed);
        assert!(!access_path(&state).unwrap().exists());
        assert!(lock(&state.protection).pending.is_none());
    }

    #[test]
    fn recovery_changes_only_emergency_credentials_and_never_clears_the_lock() {
        let (dir, state, path) = fixture();
        let original = std::fs::read(&path).unwrap();
        let setup = first_setup(&state, &path);
        let first_access = key_file::read_key_snapshot(&access_path(&state).unwrap()).unwrap();
        assert_eq!(
            key_file::read_key_file(&path).unwrap().as_slice(),
            &[42; 32]
        );
        emergency::lock_key(&state).unwrap();
        assert!(prepare(&state, Some(PASSPHRASE), REPLACEMENT, REPLACEMENT, None).is_err());
        let recovered = prepare(
            &state,
            None,
            REPLACEMENT,
            REPLACEMENT,
            Some(&setup.recovery_code),
        )
        .unwrap();
        assert_eq!(
            key_file::read_key_snapshot(&access_path(&state).unwrap())
                .unwrap()
                .as_slice(),
            first_access.as_slice()
        );
        commit(&state, &recovered.token, true).unwrap();
        assert!(state.emergency_locked.load(Ordering::Acquire));
        assert!(dir.0.join("emergency.lock").exists());
        assert!(lock(&state.key).is_none());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        let saved = key_file::read_key_snapshot(&access_path(&state).unwrap()).unwrap();
        let record = AccessRecord::parse(&saved).unwrap();
        assert!(record.verify(Some(PASSPHRASE), None).is_err());
        assert!(record.verify(None, Some(&setup.recovery_code)).is_err());
        record.verify(None, Some(&recovered.recovery_code)).unwrap();
        assert!(emergency::unlock_key(&state, None).is_err());
        assert!(emergency::unlock_key(&state, Some(PASSPHRASE)).is_err());
        emergency::unlock_key(&state, Some(REPLACEMENT)).unwrap();
        assert_eq!(lock(&state.key).as_ref().unwrap().as_slice(), &[42; 32]);
        assert!(!dir.0.join("emergency.lock").exists());
        let restarted = AppState::default();
        restore_setup(&restarted, dir.0.join("access-setup.complete"));
        commands::restore_saved_key_from_path(&restarted, &path);
        assert!(lock(&restarted.key).is_some());
    }

    #[test]
    fn legacy_setup_migrates_the_same_key_with_one_password_or_its_recovery_code() {
        for recovery in [false, true] {
            let (dir, state, path) = fixture();
            let (legacy, old_code) = protected_text(&[42; 32], PASSPHRASE).unwrap();
            crypto::atomic_write(&path, legacy.as_bytes()).unwrap();
            commands::restore_saved_key_from_path(&state, &path);
            assert!(lock(&state.key).is_none());
            assert!(setup_required(&state));
            if recovery {
                emergency::lock_key(&state).unwrap();
            }
            let password = if recovery { REPLACEMENT } else { PASSPHRASE };
            let setup = prepare_for_path(
                &state,
                None,
                password,
                password,
                if recovery { Some(&old_code) } else { None },
                Some(&path),
            )
            .unwrap();
            assert_eq!(
                key_file::read_key_snapshot(&path).unwrap().as_slice(),
                legacy.as_bytes()
            );
            commit_with_activation(&state, &setup.token, true, Some(&setup.recovery_code), None)
                .unwrap();
            let backup = PathBuf::from(setup.migration_backup_path.as_ref().unwrap());
            assert_eq!(std::fs::read(&backup).unwrap(), legacy.as_bytes());
            assert_eq!(
                open(&std::fs::read(&backup).unwrap(), None, Some(&old_code))
                    .unwrap()
                    .as_slice(),
                &[42; 32]
            );
            assert_eq!(
                key_file::read_key_file(&path).unwrap().as_slice(),
                &[42; 32]
            );
            verify_emergency_password(&state, Some(password)).unwrap();
            if recovery {
                assert!(state.emergency_locked.load(Ordering::Acquire));
                assert!(lock(&state.key).is_none());
                assert!(dir.0.join("emergency.lock").exists());
                emergency::unlock_key(&state, Some(password)).unwrap();
            }
            let bytes = std::fs::read(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            assert!(commands::refresh_key_file(&state));
            assert!(lock(&state.key).is_none());
            std::fs::write(&path, &bytes).unwrap();
            assert!(commands::refresh_key_file(&state));
            assert_eq!(lock(&state.key).as_ref().unwrap().as_slice(), &[42; 32]);
            let restarted = AppState::default();
            restore_setup(&restarted, dir.0.join("access-setup.complete"));
            commands::restore_saved_key_from_path(&restarted, &path);
            assert_eq!(lock(&restarted.key).as_ref().unwrap().as_slice(), &[42; 32]);
        }
    }

    #[test]
    fn verifier_contains_no_credentials_and_changed_settings_cannot_be_overwritten() {
        let (_dir, state, path) = fixture();
        let setup = first_setup(&state, &path);
        let access = access_path(&state).unwrap();
        let bytes = std::fs::read(&access).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(!text.contains(PASSPHRASE));
        assert!(!text.contains(&setup.recovery_code));
        assert!(!text.contains(&STANDARD.encode([42; 32])));
        assert!(prepare(&state, Some("incorrect"), REPLACEMENT, REPLACEMENT, None).is_err());
        let next = prepare(&state, Some(PASSPHRASE), REPLACEMENT, REPLACEMENT, None).unwrap();
        let (changed, _) = access_text("another valid emergency password").unwrap();
        crypto::atomic_write(&access, changed.as_bytes()).unwrap();
        assert!(commit(&state, &next.token, true).is_err());
        assert_eq!(std::fs::read(&access).unwrap(), changed.as_bytes());
    }

    #[test]
    fn a_failed_migration_backup_preserves_the_original_key_and_does_not_publish_credentials() {
        let (_dir, state, path) = fixture();
        key_file::write_protected_key_file(&path, &[42; 32], PASSPHRASE).unwrap();
        let original = std::fs::read(&path).unwrap();
        commands::restore_saved_key_from_path(&state, &path);
        let setup =
            prepare_for_path(&state, None, PASSPHRASE, PASSPHRASE, None, Some(&path)).unwrap();
        let backup = PathBuf::from(setup.migration_backup_path.as_ref().unwrap());
        std::fs::write(&backup, "existing backup").unwrap();
        assert!(commit_with_activation(
            &state,
            &setup.token,
            true,
            Some(&setup.recovery_code),
            None
        )
        .unwrap_err()
        .contains("back up"));
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), "existing backup");
        assert!(!access_path(&state).unwrap().exists());
        assert!(lock(&state.key).is_none());
    }

    #[test]
    fn emergency_password_recovery_works_without_the_key_drive_but_does_not_unlock_it() {
        let (_dir, state, path) = fixture();
        let setup = first_setup(&state, &path);
        let bytes = std::fs::read(&path).unwrap();
        emergency::lock_key(&state).unwrap();
        std::fs::remove_file(&path).unwrap();
        let recovered = prepare(
            &state,
            None,
            REPLACEMENT,
            REPLACEMENT,
            Some(&setup.recovery_code),
        )
        .unwrap();
        commit(&state, &recovered.token, true).unwrap();
        assert!(state.emergency_locked.load(Ordering::Acquire));
        assert!(!path.exists());
        assert!(lock(&state.key).is_none());
        std::fs::write(&path, bytes).unwrap();
        assert!(!commands::refresh_key_file(&state));
        assert!(lock(&state.key).is_none());
        emergency::unlock_key(&state, Some(REPLACEMENT)).unwrap();
        assert_eq!(lock(&state.key).as_ref().unwrap().as_slice(), &[42; 32]);
    }

    #[test]
    fn protected_key_files_open_with_blank_lines_and_windows_line_endings() {
        let key = [7; 32];
        let (text, code) = protected_text(&key, "reference").unwrap();
        for edited in [
            format!("{}\n\n", text.as_str()),
            format!("\n{}", text.as_str()),
            text.replace('\n', "\r\n\r\n"),
        ] {
            assert!(is_recoverable(edited.as_bytes()));
            assert_eq!(
                open(edited.as_bytes(), Some("reference"), None)
                    .unwrap()
                    .as_slice(),
                key
            );
            assert_eq!(
                open(edited.as_bytes(), None, Some(&code))
                    .unwrap()
                    .as_slice(),
                key
            );
            assert_eq!(
                key_file::parse_key_snapshot(
                    Path::new("saved.key"),
                    edited.as_bytes(),
                    Some("reference")
                )
                .unwrap()
                .as_slice(),
                key
            );
        }
    }

    #[test]
    fn failed_attempts_are_serialized_and_throttled_without_disabling_the_lock() {
        let (_dir, state, _) = fixture();
        emergency::lock_key(&state).unwrap();
        for _ in 0..5 {
            let attempt = Attempt::begin(&state).unwrap();
            assert!(Attempt::begin(&state).is_err());
            drop(attempt);
        }
        assert!(Attempt::begin(&state).is_err());
        assert!(state.emergency_locked.load(Ordering::Acquire));
        lock(&state.protection).retry_after = Some(Instant::now() - Duration::from_secs(1));
        let mut attempt = Attempt::begin(&state).unwrap();
        attempt.success();
        drop(attempt);
        assert_eq!(lock(&state.protection).failures, 0);
        assert!(lock(&state.protection).retry_after.is_none());
    }

    #[test]
    fn first_launch_keeps_key_loading_automatic_and_creates_only_emergency_verifiers_after_acknowledgement(
    ) {
        let dir = TestDir::new();
        let state = AppState::default();
        let marker = dir.0.join("access-setup.complete");
        restore_setup(&state, marker.clone());
        assert!(setup_required(&state));
        let path = default_key_path(&state).unwrap();
        let settings = dir.0.join("settings.json");
        let setup =
            prepare_for_path(&state, None, PASSPHRASE, PASSPHRASE, None, Some(&path)).unwrap();
        assert!(!path.exists());
        assert!(!marker.exists());
        assert!(lock(&state.key).is_none());
        assert!(commit_with_activation(
            &state,
            &setup.token,
            false,
            Some(&setup.recovery_code),
            Some(&settings)
        )
        .is_err());
        assert!(!path.exists());
        assert!(setup_required(&state));
        commit_with_activation(
            &state,
            &setup.token,
            true,
            Some(&setup.recovery_code),
            Some(&settings),
        )
        .unwrap();
        assert!(!setup_required(&state));
        let active = lock(&state.key).clone().unwrap();
        assert!(key_file::read_key_file(&path).is_ok());
        verify_emergency_password(&state, Some(PASSPHRASE)).unwrap();
        assert_eq!(
            key_file::read_key_file_with_passphrase(&path, None)
                .unwrap()
                .as_slice(),
            active.as_slice()
        );
        assert_eq!(std::fs::read(&marker).unwrap(), SETUP_COMPLETE);
        let preferences = std::fs::read_to_string(&settings).unwrap();
        assert!(!preferences.contains(PASSPHRASE));
        assert!(!preferences.contains(&setup.recovery_code));
        let saved_path: serde_json::Value = serde_json::from_str(&preferences).unwrap();
        assert_eq!(
            PathBuf::from(saved_path["key_path"].as_str().unwrap()),
            path
        );
        let restarted = AppState::default();
        restore_setup(&restarted, marker);
        assert!(!setup_required(&restarted));
        commands::restore_saved_key_from_path(&restarted, &path);
        assert!(lock(&restarted.key).is_some());
    }

    #[test]
    fn an_existing_dev_profile_requires_setup_and_preserves_its_original_key() {
        let (dir, state, path) = fixture();
        restore_setup(&state, dir.0.join("access-setup.complete"));
        assert!(setup_required(&state));
        let other_path = dir.0.join("different.key");
        let setup = prepare_for_path(
            &state,
            None,
            PASSPHRASE,
            PASSPHRASE,
            None,
            Some(&other_path),
        )
        .unwrap();
        assert_eq!(setup.key_path, path.display().to_string());
        assert_eq!(
            key_file::read_key_file(&path).unwrap().as_slice(),
            &[42; 32]
        );
        commit_with_activation(&state, &setup.token, true, Some(&setup.recovery_code), None)
            .unwrap();
        assert_eq!(lock(&state.key).as_ref().unwrap().as_slice(), &[42; 32]);
        assert!(!other_path.exists());
        assert!(!setup_required(&state));
        assert!(prepare_for_path(
            &state,
            Some(PASSPHRASE),
            REPLACEMENT,
            REPLACEMENT,
            None,
            Some(&path)
        )
        .is_err());
    }

    #[test]
    fn incomplete_or_missing_setup_repeats_and_a_missing_saved_key_is_never_replaced() {
        let (dir, state, path) = fixture();
        let marker = dir.0.join("access-setup.complete");
        std::fs::write(&marker, "incomplete").unwrap();
        restore_setup(&state, marker.clone());
        assert!(setup_required(&state));
        std::fs::remove_file(&path).unwrap();
        let alternate = dir.0.join("replacement.key");
        assert!(
            prepare_for_path(&state, None, PASSPHRASE, PASSPHRASE, None, Some(&alternate)).is_err()
        );
        assert!(!path.exists());
        assert!(!alternate.exists());
        let restarted = AppState::default();
        restore_setup(&restarted, marker);
        assert!(setup_required(&restarted));
    }

    #[test]
    fn setup_publication_boundaries_retain_the_token_and_resume_without_regenerating_a_saved_key() {
        for stage in ["key", "verifier", "settings", "marker"] {
            let directory = TestDir::new();
            let state = AppState::default();
            let marker = directory.0.join("access-setup.complete");
            restore_setup(&state, marker.clone());
            let key_path = directory.0.join("saved.key");
            let settings = directory.0.join("settings.json");
            let setup =
                prepare_for_path(&state, None, PASSPHRASE, PASSPHRASE, None, Some(&key_path))
                    .unwrap();
            lock(&state.protection).fail_setup_at = Some(stage);
            let failure = commit_with_activation(
                &state,
                &setup.token,
                true,
                Some(&setup.recovery_code),
                Some(&settings),
            );
            assert!(failure.unwrap_err().contains(stage));
            assert_eq!(setup_disposition(&state), "partlyCommitted");
            assert!(setup_required(&state));
            assert_eq!(
                lock(&state.protection).pending.as_ref().unwrap().token,
                setup.token
            );
            assert!(lock(&state.key).is_none());
            let published_before_retry = key_file::read_key_snapshot(&key_path).ok();
            let restarted = AppState::default();
            restore_setup(&restarted, marker);
            resume_setup_to_path(&restarted, Some(&settings)).unwrap();
            if stage == "key" {
                assert!(setup_required(&restarted));
                assert_eq!(
                    default_key_path(&restarted).as_deref(),
                    Some(key_path.as_path())
                );
                commit_with_activation(
                    &state,
                    &setup.token,
                    true,
                    Some(&setup.recovery_code),
                    Some(&settings),
                )
                .unwrap();
            } else {
                assert!(!setup_required(&restarted));
                assert_eq!(
                    key_file::read_key_snapshot(&key_path).unwrap().as_slice(),
                    published_before_retry.unwrap().as_slice()
                );
            }
            assert!(settings.exists());
            assert!(!transaction_path(&state).unwrap().exists());
            let json: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&settings).unwrap()).unwrap();
            assert_eq!(PathBuf::from(json["key_path"].as_str().unwrap()), key_path);
        }
    }

    #[test]
    fn recoverable_setup_retries_keep_the_same_key_and_expiry_does_not_abort_a_partial_commit() {
        let directory = TestDir::new();
        let state = AppState::default();
        restore_setup(&state, directory.0.join("access-setup.complete"));
        let path = directory.0.join("saved.key");
        let settings = directory.0.join("settings.json");
        let setup =
            prepare_for_path(&state, None, PASSPHRASE, PASSPHRASE, None, Some(&path)).unwrap();
        lock(&state.protection).fail_setup_at = Some("settings");
        assert!(commit_with_activation(
            &state,
            &setup.token,
            true,
            Some(&setup.recovery_code),
            Some(&settings)
        )
        .is_err());
        let saved = std::fs::read(&path).unwrap();
        lock(&state.protection).pending.as_mut().unwrap().expires =
            Instant::now() - Duration::from_secs(1);
        commit_with_activation(
            &state,
            &setup.token,
            true,
            Some(&setup.recovery_code),
            Some(&settings),
        )
        .unwrap();
        assert_eq!(std::fs::read(path).unwrap(), saved);
        assert_eq!(setup_disposition(&state), "complete");
    }

    #[test]
    fn control_destinations_and_aliases_are_reserved_but_unrelated_basenames_are_allowed() {
        let directory = TestDir::new();
        let state = AppState::default();
        restore_setup(&state, directory.0.join("access-setup.complete"));
        for name in [
            "settings.json",
            "emergency-access.verifier",
            "access-setup.complete",
            "emergency.lock",
            "access-setup.transaction.json",
            "selected-files.json",
            "encrypted-folders.json",
        ] {
            let reserved = directory.0.join(name);
            assert!(ensure_key_destination(&state, &reserved).is_err());
            assert!(ensure_key_destination(&state, &directory.0.join("subdir").join(name)).is_ok());
            #[cfg(windows)]
            {
                assert!(ensure_key_destination(
                    &state,
                    &PathBuf::from(
                        reserved
                            .display()
                            .to_string()
                            .replace('\\', "/")
                            .to_uppercase()
                    )
                )
                .is_err());
                assert!(ensure_key_destination(
                    &state,
                    &reserved.with_file_name(format!("{name}. "))
                )
                .is_err());
                assert!(ensure_key_destination(
                    &state,
                    &reserved.with_file_name(format!("{name}:recovery"))
                )
                .is_err());
            }
        }
        let reserved = directory.0.join("settings.json");
        std::fs::write(&reserved, b"configuration").unwrap();
        let alias = directory.0.join("alias.key");
        std::fs::hard_link(reserved, &alias).unwrap();
        assert!(ensure_key_destination(&state, &alias).is_err());
    }

    #[test]
    fn key_operation_ownership_excludes_jobs_and_revalidates_after_emergency_lock() {
        let (_directory, state, _path) = fixture();
        let operation = KeyOperation::begin(&state).unwrap();
        assert!(KeyOperation::begin(&state).is_err());
        assert!(crate::operation::Running::begin(&state).is_err());
        emergency::lock_key(&state).unwrap();
        assert!(operation.validate().is_err());
        drop(operation);
        assert!(!key_operation_active(&state));
        state.emergency_locked.store(false, Ordering::Release);
        let running = crate::operation::Running::begin(&state).unwrap();
        assert!(KeyOperation::begin(&state).is_err());
        drop(running);
        assert!(KeyOperation::begin(&state).is_ok());
    }

    #[test]
    fn absent_setup_files_are_normal_but_invalid_existing_files_are_reported_and_preserved() {
        let directory = TestDir::new();
        let state = AppState::default();
        let marker = directory.0.join("access-setup.complete");
        restore_setup(&state, marker.clone());
        assert!(setup_warning(&state).is_none());
        let damaged = b"damaged completion marker";
        std::fs::write(&marker, damaged).unwrap();
        restore_setup(&state, marker.clone());
        assert!(setup_warning(&state).unwrap().contains("completion marker"));
        assert_eq!(std::fs::read(&marker).unwrap(), damaged);
        assert!(setup_required(&state));
        std::fs::remove_file(&marker).unwrap();
        std::fs::create_dir(&marker).unwrap();
        restore_setup(&state, marker.clone());
        assert!(setup_warning(&state).unwrap().contains("unavailable"));
        assert!(marker.is_dir());
        std::fs::remove_dir(&marker).unwrap();
        let verifier = marker.with_file_name("emergency-access.verifier");
        std::fs::write(&verifier, b"damaged verifier").unwrap();
        restore_setup(&state, marker);
        assert!(setup_warning(&state).unwrap().contains("access verifier"));
        assert_eq!(std::fs::read(verifier).unwrap(), b"damaged verifier");
    }

    #[test]
    fn oversized_marker_never_counts_as_completion_and_existing_verifier_requires_upgrade_credentials(
    ) {
        let directory = TestDir::new();
        let state = AppState::default();
        let marker = directory.0.join("access-setup.complete");
        std::fs::write(&marker, vec![0; 1_000_000]).unwrap();
        restore_setup(&state, marker.clone());
        assert!(setup_required(&state));
        assert!(setup_warning(&state).unwrap().contains("completion marker"));
        assert_eq!(std::fs::metadata(&marker).unwrap().len(), 1_000_000);
        let (access, _) = access_text(PASSPHRASE).unwrap();
        crypto::atomic_write(&access_path(&state).unwrap(), access.as_bytes()).unwrap();
        restore_setup(&state, marker.clone());
        assert!(setup_required(&state));
        assert!(setup_is_upgrade(&state));
        crypto::atomic_write(&marker, SETUP_COMPLETE).unwrap();
        restore_setup(&state, marker);
        assert!(!setup_required(&state));
        assert!(setup_warning(&state).is_none());
    }
}
