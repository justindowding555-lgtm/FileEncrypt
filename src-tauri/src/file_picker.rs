//! Read-only filesystem browsing and authenticated filename headers for selection.
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::{Emitter, Manager};

use crate::commands::{lock, AppState};
use crate::{archive_read, crypto, source::Source};

const MAX_ENTRIES: usize = 10_000;
const NAME_BATCH_SIZE: usize = 32;
const FOLDER_BATCH_SIZE: usize = 4;
const MAX_FOLDER_SCAN_ENTRIES: usize = 100_000;
pub(crate) const WARMUP_FOLDERS: usize = 16;
const WARMUP_SCAN_ENTRIES: usize = 2_000;
const WARMUP_TIME: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScanInterrupt {
    Paused,
    Budget,
}

pub(crate) struct ScanBudget<'a> {
    remaining: usize,
    deadline: Option<Instant>,
    count_archive_headers: bool,
    paused: &'a dyn Fn() -> bool,
    pub(crate) interrupt: Option<ScanInterrupt>,
}

impl<'a> ScanBudget<'a> {
    pub(crate) fn warmup(paused: &'a dyn Fn() -> bool) -> Self {
        Self::limited(
            WARMUP_SCAN_ENTRIES,
            Some(Instant::now() + WARMUP_TIME),
            paused,
        )
    }

    pub(crate) fn background(paused: &'a dyn Fn() -> bool) -> Self {
        let mut budget = Self::limited(MAX_FOLDER_SCAN_ENTRIES, None, paused);
        budget.count_archive_headers = true;
        budget
    }

    pub(crate) fn limited(
        remaining: usize,
        deadline: Option<Instant>,
        paused: &'a dyn Fn() -> bool,
    ) -> Self {
        Self {
            remaining,
            deadline,
            count_archive_headers: deadline.is_some(),
            paused,
            interrupt: None,
        }
    }

    fn note(&mut self, reason: ScanInterrupt) {
        if self.interrupt.is_none() {
            self.interrupt = Some(reason);
        }
    }

    pub(crate) fn checkpoint(&mut self) -> Result<(), String> {
        if (self.paused)() {
            self.note(ScanInterrupt::Paused);
            return Err("Indexing paused for foreground work.".into());
        }
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.note(ScanInterrupt::Budget);
            return Err("Background indexing reached its time budget.".into());
        }
        Ok(())
    }

    fn step(&mut self) -> Result<(), String> {
        self.checkpoint()?;
        if self.remaining == 0 {
            self.note(ScanInterrupt::Budget);
            return Err(
                "This folder tree exceeds the scan limit. Browse a smaller subfolder.".into(),
            );
        }
        self.remaining -= 1;
        Ok(())
    }
}

#[derive(Serialize)]
pub struct PickerWarmup {
    pub(crate) processed: usize,
    pub(crate) paused: bool,
    pub(crate) incomplete: usize,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PickerWarmupProgress {
    request_id: u32,
    processed: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PickerEntry {
    path: String,
    name: String,
    folder: bool,
    encrypted: bool,
    archive: bool,
    selectable: bool,
}

#[derive(Serialize)]
pub struct PickerLocation {
    label: String,
    path: String,
}

#[derive(Serialize)]
pub struct PickerDirectory {
    path: String,
    parent: Option<String>,
    entries: Vec<PickerEntry>,
    locations: Vec<PickerLocation>,
    cacheable: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PickerName {
    input: String,
    original_name: Option<String>,
    error: Option<String>,
}

#[derive(Serialize)]
pub struct PickerArchive {
    input: String,
    encrypted: bool,
    state: &'static str,
    error: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PickerFolder {
    pub(crate) input: String,
    pub(crate) contains_encrypted: Option<bool>,
    pub(crate) error: Option<String>,
}

// Stop at the first match. Traverse iteratively, without following links or
// accumulating descendant paths, and report incomplete scans separately from
// empty folders so an unreadable subtree cannot hide encrypted files.
fn folder_contains_encrypted(path: &Path, limit: usize) -> Result<bool, String> {
    let mut budget = ScanBudget::background(&|| false);
    budget.remaining = limit;
    scan_folder(path, &mut budget)
}

fn scan_folder(path: &Path, budget: &mut ScanBudget<'_>) -> Result<bool, String> {
    budget.checkpoint()?;
    if !path.is_absolute() {
        return Err("Enter an absolute folder path.".into());
    }
    let metadata = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if linked(&metadata) || !metadata.is_dir() {
        return Err("Choose a regular, absolute folder path.".into());
    }
    let mut directories = vec![fs::read_dir(path).map_err(|error| error.to_string())?];
    let mut incomplete = None;
    while let Some(directory) = directories.last_mut() {
        budget.checkpoint()?;
        let Some(entry) = directory.next() else {
            directories.pop();
            continue;
        };
        budget.step()?;
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                incomplete = Some(error.to_string());
                continue;
            }
        };
        let kind = match entry.file_type() {
            Ok(kind) => kind,
            Err(error) => {
                incomplete = Some(error.to_string());
                continue;
            }
        };
        if kind.is_symlink() {
            continue;
        }
        if kind.is_dir() {
            match entry.metadata() {
                Ok(metadata) if crate::file_guard::is_link(&metadata) => continue,
                Ok(_) => {}
                Err(error) => {
                    incomplete = Some(error.to_string());
                    continue;
                }
            }
            if directories.len() >= 1024 {
                return Err(
                    "This folder tree is too deep to check. Browse a smaller subfolder.".into(),
                );
            }
            match fs::read_dir(entry.path()) {
                Ok(directory) => directories.push(directory),
                Err(error) => incomplete = Some(error.to_string()),
            }
        } else if kind.is_file() {
            let path = entry.path();
            if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("fenc"))
            {
                return Ok(true);
            }
            if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"))
            {
                match encrypted_archive_with(&path, || {
                    // Background scans also bound archive header work, even
                    // after the short startup time budget has expired.
                    if budget.count_archive_headers {
                        budget.step()
                    } else {
                        budget.checkpoint()
                    }
                }) {
                    Ok(true) => return Ok(true),
                    Err(error @ (crypto::CryptoError::Io(_) | crypto::CryptoError::Truncated)) => {
                        incomplete = Some(error.to_string())
                    }
                    _ => {}
                }
            }
        }
    }
    budget.checkpoint()?;
    match incomplete {
        Some(error) => Err(error),
        None => Ok(false),
    }
}

pub(crate) fn check_folder(input: String) -> PickerFolder {
    let result = folder_contains_encrypted(Path::new(&input), MAX_FOLDER_SCAN_ENTRIES);
    folder_result(input, result)
}

pub(crate) fn check_folder_with_budget(input: String, budget: &mut ScanBudget<'_>) -> PickerFolder {
    let result = scan_folder(Path::new(&input), budget);
    folder_result(input, result)
}

fn folder_result(input: String, result: Result<bool, String>) -> PickerFolder {
    match result {
        Ok(found) => PickerFolder {
            input,
            contains_encrypted: Some(found),
            error: None,
        },
        Err(error) => PickerFolder {
            input,
            contains_encrypted: None,
            error: Some(error),
        },
    }
}

// Recognition is structural and does not require a key or read file bodies.
// Authentication still happens through normal verification after selection.
fn encrypted_archive(path: &Path) -> Result<bool, crypto::CryptoError> {
    encrypted_archive_with(path, || Ok(()))
}

fn encrypted_archive_with(
    path: &Path,
    mut checkpoint: impl FnMut() -> Result<(), String>,
) -> Result<bool, crypto::CryptoError> {
    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"))
    {
        return Ok(false);
    }
    let checkpoint_error = |message| {
        crypto::CryptoError::Io(std::io::Error::new(std::io::ErrorKind::WouldBlock, message))
    };
    checkpoint().map_err(checkpoint_error)?;
    let mut source = Source::open(path, false)?;
    {
        let mut checked = crate::operation::CheckedReader {
            inner: &mut source.file,
            checkpoint: || checkpoint().map_err(|message| crate::operation::cancelled(&message)),
        };
        let entries = archive_read::entries_from_reader(&mut checked)?;
        for entry in &entries {
            let mut reader = archive_read::entry_reader(&mut checked, entry, None)?;
            if !crypto::encrypted_header(&mut reader)? {
                return Ok(false);
            }
        }
    }
    checkpoint().map_err(checkpoint_error)?;
    source.check()?;
    Ok(true)
}

fn linked(metadata: &fs::Metadata) -> bool {
    // Match normal selection: cloud files remain usable, links are not followed.
    crate::file_guard::is_link(metadata)
}

fn appears_as_folder(metadata: &fs::Metadata) -> bool {
    if metadata.is_dir() {
        return true;
    }
    // Current Rust reports junctions as symlinks, which clears is_dir().
    // They still belong with folders in the listing, and remain unselectable.
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTypeExt;
        metadata.file_type().is_symlink_dir()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn directory(path: &Path) -> Result<PickerDirectory, String> {
    let display_path = crate::commands::representable_path(path)?;
    if !path.is_absolute() {
        return Err("Enter an absolute folder path.".into());
    }
    let metadata = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if linked(&metadata) || !metadata.is_dir() {
        return Err("Choose a regular folder, rather than a linked folder or file.".into());
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(path).map_err(|error| error.to_string())? {
        if entries.len() >= MAX_ENTRIES {
            return Err("This folder has more than 10,000 items. Enter a subfolder path or use the system picker.".into());
        }
        let entry = entry.map_err(|error| error.to_string())?;
        let path = entry.path();
        let metadata = entry.metadata().map_err(|error| error.to_string())?;
        let link = crate::file_guard::is_link(&metadata);
        let folder = appears_as_folder(&metadata);
        let selectable = !link && (folder || metadata.is_file());
        let encrypted = !folder
            && path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("fenc"));
        let archive = !folder
            && path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"));
        let name = entry.file_name().into_string().map_err(|_| "This folder contains a filename that cannot be represented by the app. Use a UTF-8 filename.".to_string())?;
        let path = path
            .into_os_string()
            .into_string()
            .map_err(|_| "This path cannot be represented by the app.".to_string())?;
        entries.push(PickerEntry {
            name,
            path,
            folder,
            encrypted,
            archive,
            selectable,
        });
    }
    entries.sort_by_cached_key(|entry| (!entry.folder, entry.name.to_lowercase()));
    Ok(PickerDirectory {
        path: display_path,
        parent: path
            .parent()
            .map(crate::commands::representable_path)
            .transpose()?,
        entries,
        locations: Vec::new(),
        cacheable: false,
    })
}

fn locations(app: &tauri::AppHandle) -> Vec<PickerLocation> {
    let mut locations = Vec::new();
    for (label, path) in [
        ("Home", app.path().home_dir()),
        ("Downloads", app.path().download_dir()),
        ("Documents", app.path().document_dir()),
        ("Desktop", app.path().desktop_dir()),
    ] {
        if let Ok(path) = path {
            let Ok(path) = crate::commands::representable_path(&path) else {
                continue;
            };
            locations.push(PickerLocation {
                label: label.into(),
                path,
            });
        }
    }
    #[cfg(windows)]
    {
        // SAFETY: this API takes no pointers and returns a drive-letter bitmask.
        let drives = unsafe { windows_sys::Win32::Storage::FileSystem::GetLogicalDrives() };
        for index in 0..26 {
            if drives & (1 << index) != 0 {
                let letter = (b'A' + index as u8) as char;
                locations.push(PickerLocation {
                    label: format!("Drive {letter}:"),
                    path: format!("{letter}:\\"),
                });
            }
        }
    }
    #[cfg(not(windows))]
    locations.push(PickerLocation {
        label: "Filesystem".into(),
        path: "/".into(),
    });
    locations
}

fn key_current(state: &AppState, revision: u64) -> bool {
    state.key_revision.load(Ordering::Acquire) == revision
        && !state.emergency_locked.load(Ordering::Acquire)
        && !state.running.load(Ordering::Acquire)
}

fn read_names(
    state: &AppState,
    revision: u64,
    paths: Vec<String>,
) -> Result<Vec<PickerName>, String> {
    let key = {
        let _change = lock(&state.key_change);
        if !key_current(state, revision) {
            return Err("The loaded key changed. Reopen the folder to read names.".into());
        }
        lock(&state.key)
            .clone()
            .ok_or("Load a key to read encrypted filenames.")?
    };
    let mut names = Vec::with_capacity(paths.len());
    for input in paths {
        if !key_current(state, revision) {
            return Err("The loaded key changed. Reopen the folder to read names.".into());
        }
        let result = (|| {
            let path = Path::new(&input);
            let mut source = Source::open(path, false)?;
            let name = if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"))
            {
                let entries = archive_read::entries_from_reader(&mut source.file)?;
                archive_read::inspect_bundle_from_reader(&mut source.file, &key, &entries)?.name
            } else if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("fenc"))
            {
                Some(crypto::sandbox_name(&key, path, &mut source.file)?)
            } else {
                return Err(crypto::CryptoError::NotEncrypted);
            };
            source.check()?;
            Ok(name)
        })();
        names.push(match result {
            Ok(name) => PickerName {
                input,
                original_name: name,
                error: None,
            },
            Err(error) => PickerName {
                input,
                original_name: None,
                error: Some(error.to_string()),
            },
        });
    }
    if !key_current(state, revision) {
        return Err("The loaded key changed. Reopen the folder to read names.".into());
    }
    Ok(names)
}

#[tauri::command]
pub async fn browse_file_picker(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    path: Option<String>,
) -> Result<PickerDirectory, String> {
    if window.label() != "main" {
        return Err("Browse files from the main window.".into());
    }
    crate::operation::spawn_blocking(app.clone(), move || {
        let path = path
            .map(PathBuf::from)
            .map(Ok)
            .unwrap_or_else(|| app.path().home_dir().map_err(|error| error.to_string()))?;
        let index = app.state::<crate::folder_index::FolderIndex>();
        let monitored = index.monitor_directory(&path);
        let revision = index.revision();
        let mut result = directory(&path)?;
        result.cacheable = monitored && revision == index.revision();
        result.locations = locations(&app);
        Ok(result)
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
pub async fn classify_file_picker_archives(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    paths: Vec<String>,
) -> Result<Vec<PickerArchive>, String> {
    if window.label() != "main" || paths.is_empty() || paths.len() > NAME_BATCH_SIZE {
        return Err("Check between 1 and 32 archives in the main window.".into());
    }
    crate::operation::spawn_blocking(app.clone(), move || {
        paths
            .into_iter()
            .map(|input| match encrypted_archive(Path::new(&input)) {
                Ok(encrypted) => PickerArchive {
                    input,
                    encrypted,
                    state: if encrypted {
                        "recognized"
                    } else {
                        "unrecognized"
                    },
                    error: None,
                },
                Err(crypto::CryptoError::NotAFile(_)) | Err(crypto::CryptoError::NotEncrypted) => {
                    PickerArchive {
                        input,
                        encrypted: false,
                        state: "unrecognized",
                        error: None,
                    }
                }
                Err(error) => PickerArchive {
                    input,
                    encrypted: false,
                    state: "unavailable",
                    error: Some(error.to_string()),
                },
            })
            .collect()
    })
    .await
    .map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn classify_file_picker_folders(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    paths: Vec<String>,
) -> Result<Vec<PickerFolder>, String> {
    if window.label() != "main" || paths.is_empty() || paths.len() > FOLDER_BATCH_SIZE {
        return Err("Check between 1 and 4 folders in the main window.".into());
    }
    crate::operation::spawn_blocking(app.clone(), move || {
        let index = app.state::<crate::folder_index::FolderIndex>();
        let results = paths.into_iter().map(|input| index.get(input)).collect();
        index.save();
        results
    })
    .await
    .map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn warm_file_picker_folders(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    paths: Vec<String>,
    request_id: u32,
) -> Result<PickerWarmup, String> {
    if window.label() != "main"
        || paths.is_empty()
        || paths.len() > WARMUP_FOLDERS
        || paths.iter().any(|path| !Path::new(path).is_absolute())
    {
        return Err("Warm up between 1 and 16 absolute folder paths in the main window.".into());
    }
    crate::operation::spawn_blocking(app.clone(), move || {
        let state = app.state::<AppState>();
        let index = app.state::<crate::folder_index::FolderIndex>();
        let result = index.warm(
            paths,
            || state.running.load(Ordering::Acquire) || state.shutting_down.load(Ordering::Acquire),
            |processed| {
                let _ = app.emit_to(
                    "main",
                    "file-picker-warmup-progress",
                    PickerWarmupProgress {
                        request_id,
                        processed,
                    },
                );
            },
        );
        index.save();
        result
    })
    .await
    .map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn refresh_file_picker_index(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    path: String,
) -> Result<(), String> {
    if window.label() != "main" || !Path::new(&path).is_absolute() {
        return Err("Refresh an absolute folder path from the main window.".into());
    }
    crate::operation::spawn_blocking(app.clone(), move || {
        app.state::<crate::folder_index::FolderIndex>()
            .refresh(Path::new(&path))
    })
    .await
    .map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn read_file_picker_names(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    key_revision: u64,
    paths: Vec<String>,
) -> Result<Vec<PickerName>, String> {
    if window.label() != "main" || paths.is_empty() || paths.len() > NAME_BATCH_SIZE {
        return Err("Read names for between 1 and 32 files in the main window.".into());
    }
    crate::operation::spawn_blocking(app.clone(), move || {
        read_names(&app.state::<AppState>(), key_revision, paths)
    })
    .await
    .map_err(|error| error.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{crypto::JobOptions, test_support::TestDir};
    use zeroize::Zeroizing;

    #[test]
    fn warmup_budget_is_shared_and_expired_or_paused_scans_are_incomplete() {
        let dir = TestDir::new();
        let a = dir.0.join("a");
        let b = dir.0.join("b");
        fs::create_dir(&a).unwrap();
        fs::create_dir(&b).unwrap();
        for folder in [&a, &b] {
            fs::write(folder.join("one.txt"), b"plain").unwrap();
            fs::write(folder.join("two.txt"), b"plain").unwrap();
        }
        let mut budget =
            ScanBudget::limited(3, Some(Instant::now() + Duration::from_secs(5)), &|| false);
        assert_eq!(
            check_folder_with_budget(a.display().to_string(), &mut budget).contains_encrypted,
            Some(false)
        );
        assert_eq!(budget.remaining, 1);
        assert_eq!(budget.interrupt, None);
        let incomplete = check_folder_with_budget(b.display().to_string(), &mut budget);
        assert_eq!(incomplete.contains_encrypted, None);
        assert!(incomplete.error.is_some());
        assert_eq!(budget.remaining, 0);
        assert_eq!(budget.interrupt, Some(ScanInterrupt::Budget));

        budget.remaining = 100;
        budget.deadline = Some(Instant::now() - Duration::from_secs(1));
        let expired = check_folder_with_budget(a.display().to_string(), &mut budget);
        assert_eq!(expired.contains_encrypted, None);
        assert!(expired.error.unwrap().contains("time budget"));
        let mut paused = ScanBudget::warmup(&|| true);
        let result = check_folder_with_budget(a.display().to_string(), &mut paused);
        assert_eq!(result.contains_encrypted, None);
        assert!(result.error.unwrap().contains("paused"));
        assert_eq!(paused.interrupt, Some(ScanInterrupt::Paused));
    }

    #[test]
    fn warmup_can_interrupt_a_scan_between_files() {
        let dir = TestDir::new();
        for n in 0..20 {
            fs::write(dir.0.join(format!("plain-{n}.txt")), b"plain").unwrap();
        }
        let checkpoints = std::cell::Cell::new(0);
        let paused = || {
            checkpoints.set(checkpoints.get() + 1);
            checkpoints.get() >= 8
        };
        let mut budget = ScanBudget::warmup(&paused);
        let result = check_folder_with_budget(dir.0.display().to_string(), &mut budget);
        assert_eq!(result.contains_encrypted, None);
        assert!(result.error.unwrap().contains("paused"));
        assert!(budget.remaining < WARMUP_SCAN_ENTRIES);
    }

    #[test]
    fn warmup_archive_header_budget_cannot_cache_an_encrypted_zip_as_empty() {
        let dir = TestDir::new();
        let folder = dir.0.join("folder");
        fs::create_dir(&folder).unwrap();
        let inputs: Vec<_> = (0..2)
            .map(|n| {
                let path = dir.0.join(format!("secret-{n}.txt"));
                fs::write(&path, b"private contents").unwrap();
                path
            })
            .collect();
        crate::archive::encrypt_to_zip(
            &[42; 32],
            &inputs,
            &JobOptions {
                overwrite: false,
                remove_original: false,
                key_file: None,
                output_dir: Some(folder.clone()),
            },
        )
        .unwrap();
        let mut budget =
            ScanBudget::limited(3, Some(Instant::now() + Duration::from_secs(5)), &|| false);
        let result = check_folder_with_budget(folder.display().to_string(), &mut budget);
        assert_eq!(result.contains_encrypted, None);
        assert!(result.error.is_some());
        let mut background = ScanBudget::background(&|| false);
        background.remaining = 3;
        let result = check_folder_with_budget(folder.display().to_string(), &mut background);
        assert_eq!(result.contains_encrypted, None);
        assert_eq!(background.interrupt, Some(ScanInterrupt::Budget));
        let mut background = ScanBudget::background(&|| false);
        assert_eq!(
            check_folder_with_budget(folder.display().to_string(), &mut background)
                .contains_encrypted,
            Some(true)
        );
        assert_eq!(
            check_folder(folder.display().to_string()).contains_encrypted,
            Some(true)
        );
    }

    #[test]
    fn folder_filter_finds_nested_encrypted_files_and_ignores_plain_zip_trees() {
        let dir = TestDir::new();
        let empty = dir.0.join("empty");
        fs::create_dir_all(empty.join("nested")).unwrap();
        fs::write(empty.join("nested/plain.txt"), b"plain").unwrap();
        // A valid ordinary ZIP with no entries is not an encrypted bundle.
        let mut zip = vec![0x50, 0x4b, 0x05, 0x06];
        zip.resize(22, 0);
        fs::write(empty.join("ordinary.zip"), zip).unwrap();
        assert!(!folder_contains_encrypted(&empty, 100).unwrap());

        let encrypted = dir.0.join("encrypted");
        fs::create_dir_all(encrypted.join("nested/deeper")).unwrap();
        fs::write(encrypted.join("nested/deeper/opaque.FENC"), b"encrypted").unwrap();
        assert!(folder_contains_encrypted(&encrypted, 100).unwrap());

        let zip_folder = dir.0.join("zip-folder");
        fs::create_dir_all(zip_folder.join("nested")).unwrap();
        let input = dir.0.join("secret.txt");
        fs::write(&input, b"private contents").unwrap();
        crate::archive::encrypt_to_zip(
            &[42; 32],
            &[input],
            &JobOptions {
                overwrite: false,
                remove_original: false,
                key_file: None,
                output_dir: Some(zip_folder.join("nested")),
            },
        )
        .unwrap();
        assert!(folder_contains_encrypted(&zip_folder, 100).unwrap());
        assert!(!folder_contains_encrypted(&empty, 100).unwrap());
    }

    #[test]
    fn incomplete_folder_scans_are_distinct_from_empty_folders() {
        let dir = TestDir::new();
        fs::create_dir_all(dir.0.join("nested/deeper")).unwrap();
        fs::write(dir.0.join("plain.txt"), b"plain").unwrap();
        assert!(folder_contains_encrypted(&dir.0, 1).is_err());
        assert!(!folder_contains_encrypted(&dir.0, 10).unwrap());
        assert!(folder_contains_encrypted(Path::new("relative"), 10).is_err());
        let missing = check_folder(dir.0.join("missing").display().to_string());
        assert!(missing.contains_encrypted.is_none());
        assert!(missing.error.is_some());
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 2);
    }

    #[test]
    fn archive_filter_recognizes_encrypted_payloads_without_a_key() {
        let dir = TestDir::new();
        let input = dir.0.join("secret.txt");
        fs::write(&input, b"private contents").unwrap();
        let bundle = crate::archive::encrypt_to_zip(
            &[42; 32],
            &[input],
            &JobOptions {
                overwrite: false,
                remove_original: false,
                key_file: None,
                output_dir: None,
            },
        )
        .unwrap()
        .path;
        assert!(encrypted_archive(&bundle).unwrap());
        // An ordinary ZIP can contain a randomly named .fenc entry too. The
        // payload must have our encrypted header, not just that extension.
        let entries = archive_read::entries(&bundle).unwrap();
        let mut plain = fs::read(&bundle).unwrap();
        let offset = entries[0].data_offset as usize;
        plain[offset..offset + 5].copy_from_slice(b"plain");
        let ordinary = dir.0.join("ordinary.zip");
        fs::write(&ordinary, plain).unwrap();
        assert!(archive_read::entries(&ordinary).is_ok());
        assert!(!encrypted_archive(&ordinary).unwrap_or(false));
        fs::write(dir.0.join("not-a-zip.zip"), b"plain").unwrap();
        assert!(!encrypted_archive(&dir.0.join("not-a-zip.zip")).unwrap_or(false));
        assert!(!encrypted_archive(&dir.0.join("missing.zip")).unwrap_or(false));
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 4);
    }

    #[test]
    fn browse_lists_plain_files_folders_and_encrypted_files_without_creating_outputs() {
        let dir = TestDir::new();
        fs::create_dir(dir.0.join("folder")).unwrap();
        fs::write(dir.0.join("plain.txt"), b"plain").unwrap();
        fs::write(dir.0.join("opaque.FENC"), b"not an encrypted header").unwrap();
        fs::write(dir.0.join("bundle.zip"), b"zip").unwrap();
        let result = directory(&dir.0).unwrap();
        assert_eq!(result.entries.len(), 4);
        assert!(result.entries[0].folder);
        assert!(
            result
                .entries
                .iter()
                .find(|entry| entry.name == "opaque.FENC")
                .unwrap()
                .encrypted
        );
        assert!(
            result
                .entries
                .iter()
                .find(|entry| entry.name == "bundle.zip")
                .unwrap()
                .archive
        );
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 4);
        assert!(directory(Path::new("relative")).is_err());
    }

    #[test]
    fn zip_names_require_the_current_key_and_do_not_extract_contents() {
        let dir = TestDir::new();
        let root = dir.0.join("Photos");
        fs::create_dir(&root).unwrap();
        let input = root.join("image.txt");
        fs::write(&input, b"private contents").unwrap();
        let zip = crate::archive::encrypt_to_zip_with_progress(
            &[42; 32],
            &[input],
            &JobOptions {
                overwrite: false,
                remove_original: false,
                key_file: None,
                output_dir: None,
            },
            Some(&root),
            true,
            None,
            None,
        )
        .unwrap();
        let before = fs::read_dir(&root).unwrap().count();
        let state = AppState::default();
        state.key_revision.store(1, Ordering::Release);
        *lock(&state.key) = Some(Zeroizing::new([42; 32]));
        let paths = vec![zip.path.display().to_string()];
        let result = read_names(&state, 1, paths.clone()).unwrap();
        assert_eq!(result[0].original_name.as_deref(), Some("Photos.zip"));
        assert!(result[0].error.is_none());
        *lock(&state.key) = Some(Zeroizing::new([43; 32]));
        let result = read_names(&state, 1, paths.clone()).unwrap();
        assert!(result[0].original_name.is_none());
        assert!(result[0].error.is_some());
        state.key_revision.store(2, Ordering::Release);
        assert!(read_names(&state, 1, paths).is_err());
        assert_eq!(fs::read_dir(&root).unwrap().count(), before);
    }

    #[test]
    fn filenames_require_the_correct_current_key_and_do_not_read_or_restore_the_body() {
        let dir = TestDir::new();
        let input = dir.0.join("secret.txt");
        fs::write(&input, b"private contents").unwrap();
        let encrypted = crypto::encrypt_file(
            &[42; 32],
            &input,
            &JobOptions {
                overwrite: false,
                remove_original: false,
                key_file: None,
                output_dir: None,
            },
        )
        .unwrap();
        let mut bytes = fs::read(&encrypted).unwrap();
        *bytes.last_mut().unwrap() ^= 1; // A filename is not a full-file verification.
        fs::write(&encrypted, bytes).unwrap();
        let state = AppState::default();
        state.key_revision.store(1, Ordering::Release);
        assert!(read_names(&state, 1, vec![encrypted.display().to_string()]).is_err());
        *lock(&state.key) = Some(Zeroizing::new([42; 32]));
        let result = read_names(&state, 1, vec![encrypted.display().to_string()]).unwrap();
        assert_eq!(result[0].original_name.as_deref(), Some("secret.txt"));
        assert!(crypto::verify_file(&[42; 32], &encrypted, None).is_err());
        *lock(&state.key) = Some(Zeroizing::new([43; 32]));
        assert!(
            read_names(&state, 1, vec![encrypted.display().to_string()]).unwrap()[0]
                .original_name
                .is_none()
        );
        state.key_revision.store(2, Ordering::Release);
        assert!(read_names(&state, 1, vec![encrypted.display().to_string()]).is_err());
        state.emergency_locked.store(true, Ordering::Release);
        assert!(read_names(&state, 2, vec![encrypted.display().to_string()]).is_err());
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 2);
    }

    fn stored_zip(name: &str, payload: &[u8]) -> Vec<u8> {
        let name = name.as_bytes();
        let size = u32::try_from(payload.len()).unwrap();
        let name_len = u16::try_from(name.len()).unwrap();
        let push_u16 = |buf: &mut Vec<u8>, value: u16| buf.extend_from_slice(&value.to_le_bytes());
        let push_u32 = |buf: &mut Vec<u8>, value: u32| buf.extend_from_slice(&value.to_le_bytes());
        let mut zip = Vec::new();
        push_u32(&mut zip, 0x0403_4b50);
        push_u16(&mut zip, 20);
        for _ in 0..4 {
            push_u16(&mut zip, 0);
        }
        push_u32(&mut zip, 0);
        push_u32(&mut zip, size);
        push_u32(&mut zip, size);
        push_u16(&mut zip, name_len);
        push_u16(&mut zip, 0);
        zip.extend_from_slice(name);
        zip.extend_from_slice(payload);
        let offset = u32::try_from(zip.len()).unwrap();
        push_u32(&mut zip, 0x0201_4b50);
        push_u16(&mut zip, 20);
        push_u16(&mut zip, 20);
        for _ in 0..4 {
            push_u16(&mut zip, 0);
        }
        push_u32(&mut zip, 0);
        push_u32(&mut zip, size);
        push_u32(&mut zip, size);
        push_u16(&mut zip, name_len);
        push_u16(&mut zip, 0);
        push_u16(&mut zip, 0);
        push_u16(&mut zip, 0);
        push_u16(&mut zip, 0);
        push_u32(&mut zip, 0);
        push_u32(&mut zip, 0);
        zip.extend_from_slice(name);
        let central_size = u32::try_from(zip.len()).unwrap() - offset;
        push_u32(&mut zip, 0x0605_4b50);
        push_u16(&mut zip, 0);
        push_u16(&mut zip, 0);
        push_u16(&mut zip, 1);
        push_u16(&mut zip, 1);
        push_u32(&mut zip, central_size);
        push_u32(&mut zip, offset);
        push_u16(&mut zip, 0);
        zip
    }

    #[test]
    fn a_truncated_encrypted_entry_is_not_cached_as_an_ordinary_zip() {
        let dir = TestDir::new();
        let short = dir.0.join("short");
        fs::create_dir(&short).unwrap();
        fs::write(
            short.join("bundle.zip"),
            stored_zip("0123456789abcdef0123456789abcdef.fenc", b"abcd"),
        )
        .unwrap();
        assert!(folder_contains_encrypted(&short, 100).is_err());
        let ordinary = dir.0.join("ordinary");
        fs::create_dir(&ordinary).unwrap();
        let mut empty = vec![0x50, 0x4b, 0x05, 0x06];
        empty.resize(22, 0);
        fs::write(ordinary.join("notes.zip"), empty).unwrap();
        assert!(!folder_contains_encrypted(&ordinary, 100).unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn directory_junctions_are_not_followed_or_used_as_output_parents() {
        let dir = TestDir::new();
        let selected = dir.0.join("selected");
        let outside = dir.0.join("outside");
        fs::create_dir(&selected).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(selected.join("local.txt"), b"local").unwrap();
        fs::write(outside.join("hidden.fenc"), b"secret").unwrap();
        let junction = selected.join("link");
        let status = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&outside)
            .status()
            .unwrap();
        assert!(status.success());
        let metadata = fs::symlink_metadata(&junction).unwrap();
        assert!(crate::file_guard::is_link(&metadata));
        assert!(appears_as_folder(&metadata));
        assert!(!folder_contains_encrypted(&selected, 100).unwrap());
        let listing = directory(&selected).unwrap();
        let link = listing
            .entries
            .iter()
            .find(|entry| entry.name == "link")
            .unwrap();
        assert!(link.folder);
        assert!(!link.selectable);
        let output = junction.join("out.fenc");
        assert!(crate::file_guard::pin_output_parents(&output).is_err());
        assert!(fs::read_dir(&outside)
            .unwrap()
            .all(|entry| entry.unwrap().file_name() != "out.fenc"));
        let cycle = selected.join("cycle");
        assert!(std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&cycle)
            .arg(&selected)
            .status()
            .unwrap()
            .success());
        assert!(!folder_contains_encrypted(&selected, 100).unwrap());
        fs::remove_dir(&cycle).unwrap();
        fs::remove_dir(&junction).unwrap();
    }
}
