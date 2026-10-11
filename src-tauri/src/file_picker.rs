//! Read-only filesystem browsing and authenticated filename headers for selection.
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use serde::Serialize;
use tauri::Manager;

use crate::commands::{lock, AppState};
use crate::{archive_read, crypto, source::Source};

const MAX_ENTRIES: usize = 10_000;
const NAME_BATCH_SIZE: usize = 32;
const FOLDER_BATCH_SIZE: usize = 4;
const MAX_FOLDER_SCAN_ENTRIES: usize = 100_000;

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
    if !path.is_absolute() {
        return Err("Enter an absolute folder path.".into());
    }
    let metadata = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if linked(&metadata) || !metadata.is_dir() {
        return Err("Choose a regular, absolute folder path.".into());
    }
    let mut directories = vec![fs::read_dir(path).map_err(|error| error.to_string())?];
    let mut visited = 0;
    let mut incomplete = None;
    while let Some(directory) = directories.last_mut() {
        let Some(entry) = directory.next() else {
            directories.pop();
            continue;
        };
        visited += 1;
        if visited > limit {
            return Err(
                "This folder tree exceeds the scan limit. Browse a smaller subfolder.".into(),
            );
        }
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
                match encrypted_archive(&path) {
                    Ok(true) => return Ok(true),
                    Err(crypto::CryptoError::Io(error)) => incomplete = Some(error.to_string()),
                    _ => {}
                }
            }
        }
    }
    match incomplete {
        Some(error) => Err(error),
        None => Ok(false),
    }
}

pub(crate) fn check_folder(input: String) -> PickerFolder {
    match folder_contains_encrypted(Path::new(&input), MAX_FOLDER_SCAN_ENTRIES) {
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
    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"))
    {
        return Ok(false);
    }
    let mut source = Source::open(path, false)?;
    let entries = archive_read::entries_from_reader(&mut source.file)?;
    for entry in &entries {
        let mut reader = archive_read::entry_reader(&mut source.file, entry, None)?;
        if !crypto::encrypted_header(&mut reader)? {
            return Ok(false);
        }
    }
    source.check()?;
    Ok(true)
}

fn linked(metadata: &fs::Metadata) -> bool {
    // Match normal selection: cloud files remain usable, links are not followed.
    metadata.file_type().is_symlink()
}

fn directory(path: &Path) -> Result<PickerDirectory, String> {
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
        let kind = entry.file_type().map_err(|error| error.to_string())?;
        let folder = kind.is_dir();
        let selectable = !kind.is_symlink() && (folder || kind.is_file());
        let encrypted = !folder
            && path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("fenc"));
        let archive = !folder
            && path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"));
        entries.push(PickerEntry {
            name: entry.file_name().to_string_lossy().into_owned(),
            path: path.display().to_string(),
            folder,
            encrypted,
            archive,
            selectable,
        });
    }
    entries.sort_by(|a, b| {
        b.folder
            .cmp(&a.folder)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    Ok(PickerDirectory {
        path: path.display().to_string(),
        parent: path.parent().map(|parent| parent.display().to_string()),
        entries,
        locations: Vec::new(),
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
            locations.push(PickerLocation {
                label: label.into(),
                path: path.display().to_string(),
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
            if !path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("fenc"))
            {
                return Err(crypto::CryptoError::NotEncrypted);
            }
            let mut source = Source::open(path, false)?;
            let name = crypto::sandbox_name(&key, path, &mut source.file)?;
            source.check()?;
            Ok(name)
        })();
        names.push(match result {
            Ok(name) => PickerName {
                input,
                original_name: Some(name),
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
    tauri::async_runtime::spawn_blocking(move || {
        let path = path
            .map(PathBuf::from)
            .map(Ok)
            .unwrap_or_else(|| app.path().home_dir().map_err(|error| error.to_string()))?;
        let mut result = directory(&path)?;
        result.locations = locations(&app);
        Ok(result)
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
pub async fn classify_file_picker_archives(
    window: tauri::WebviewWindow,
    paths: Vec<String>,
) -> Result<Vec<PickerArchive>, String> {
    if window.label() != "main" || paths.is_empty() || paths.len() > NAME_BATCH_SIZE {
        return Err("Check between 1 and 32 archives in the main window.".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        paths
            .into_iter()
            .map(|input| {
                let encrypted = encrypted_archive(Path::new(&input)).unwrap_or(false);
                PickerArchive { input, encrypted }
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
    tauri::async_runtime::spawn_blocking(move || {
        let index = app.state::<crate::folder_index::FolderIndex>();
        let results = paths.into_iter().map(|input| index.get(input)).collect();
        index.save();
        results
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
    tauri::async_runtime::spawn_blocking(move || {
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
    tauri::async_runtime::spawn_blocking(move || {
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
}
