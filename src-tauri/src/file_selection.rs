//! Remember the Files list independently of keys and decrypted sandbox data.
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::Manager;

use crate::commands::{lock, AppState};

const MAX_FILES: usize = 10_000;
const MAX_SAVED_BYTES: usize = 16 * 1024 * 1024;

#[derive(Serialize)]
pub struct SelectedFileMetadata {
    input: String,
    bytes: Option<u64>,
    error: Option<String>,
}

/// Fetch sizes for the current visible selection without reading file contents.
#[tauri::command]
pub async fn get_selected_file_metadata(
    window: tauri::WebviewWindow,
    paths: Vec<String>,
) -> Result<Vec<SelectedFileMetadata>, String> {
    if window.label() != "main" || paths.len() > 100 {
        return Err("Read up to 100 selected file sizes from the main window.".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        paths
            .into_iter()
            .map(|input| {
                let result = fs::symlink_metadata(&input).and_then(|metadata| {
                    crate::file_guard::regular(&metadata)?;
                    Ok(metadata.len())
                });
                match result {
                    Ok(bytes) => SelectedFileMetadata {
                        input,
                        bytes: Some(bytes),
                        error: None,
                    },
                    Err(error) => SelectedFileMetadata {
                        input,
                        bytes: None,
                        error: Some(error.to_string()),
                    },
                }
            })
            .collect()
    })
    .await
    .map_err(|error| error.to_string())
}

#[derive(Default)]
pub struct SelectionStore {
    generation: AtomicU32,
    latest: Mutex<(u32, u64)>,
}

impl SelectionStore {
    fn begin_session(&self) -> Result<u32, String> {
        self.generation
            .try_update(Ordering::AcqRel, Ordering::Acquire, |generation| {
                generation.checked_add(1)
            })
            .map(|previous| previous + 1)
            .map_err(|_| "Too many file selection sessions. Restart FileEncrypt.".into())
    }
}

#[derive(Default, Serialize, Deserialize)]
pub struct FileSelection {
    paths: Vec<String>,
    #[serde(default)]
    roots: HashMap<String, String>,
}

impl FileSelection {
    fn normalize(mut self) -> Result<Self, String> {
        if self.paths.len() > MAX_FILES {
            return Err("FileEncrypt can remember up to 10,000 selected files.".into());
        }
        let mut seen = HashSet::new();
        self.paths.retain(|path| {
            !path.is_empty() && seen.insert(crate::commands::comparison_path(Path::new(path)))
        });
        let identities: HashMap<_, _> = self
            .paths
            .iter()
            .map(|path| {
                (
                    crate::commands::comparison_path(Path::new(path)),
                    path.clone(),
                )
            })
            .collect();
        self.roots = self
            .roots
            .into_iter()
            .filter_map(|(path, root)| {
                let display =
                    identities.get(&crate::commands::comparison_path(Path::new(&path)))?;
                (!root.is_empty()).then(|| (display.clone(), root))
            })
            .collect();
        Ok(self)
    }
}

fn selection_path(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let dir = app
        .path()
        .app_config_dir()
        .map_err(|error| error.to_string())?;
    fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
    Ok(dir.join("selected-files.json"))
}

fn read_selection(path: &Path) -> Result<FileSelection, String> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(FileSelection::default());
        }
        Err(error) => return Err(error.to_string()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_SAVED_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() > MAX_SAVED_BYTES {
        return Err("The remembered file selection is too large to restore.".into());
    }
    serde_json::from_slice::<FileSelection>(&bytes)
        .map_err(|error| error.to_string())?
        .normalize()
}

fn write_selection(
    store: &SelectionStore,
    path: &Path,
    generation: u32,
    revision: u64,
    selection: FileSelection,
) -> Result<(), String> {
    let mut latest = lock(&store.latest);
    if generation == 0 || generation != store.generation.load(Ordering::Acquire) {
        return Err(
            "The file selection session has changed. Reload the main window to save it.".into(),
        );
    }
    if (generation, revision) <= *latest {
        return Ok(());
    }
    let selection = selection.normalize()?;
    let bytes = serde_json::to_vec(&selection).map_err(|error| error.to_string())?;
    if bytes.len() > MAX_SAVED_BYTES {
        return Err("The file selection is too large to remember.".into());
    }
    // Async IPC calls can arrive out of order. Never let an older selection
    // undo a newer Remove or Clear list, even if its write fails.
    *latest = (generation, revision);
    crate::crypto::atomic_write(path, &bytes).map_err(|error| error.to_string())
}

fn restore_selection(state: &AppState, path: &Path) -> Result<Option<FileSelection>, String> {
    if lock(&state.key).is_none() || lock(&state.key_path).is_none() {
        return Ok(None);
    }
    read_selection(path).map(Some)
}

#[tauri::command]
pub fn begin_selection_session(
    window: tauri::WebviewWindow,
    store: tauri::State<'_, SelectionStore>,
) -> Result<u32, String> {
    if window.label() != "main" {
        return Err("Begin the file selection session in the main window.".into());
    }
    store.begin_session()
}

#[tauri::command]
pub async fn remember_selected_files(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    generation: u32,
    revision: u64,
    selection: FileSelection,
) -> Result<(), String> {
    if window.label() != "main" {
        return Err("Update the file selection from the main window.".into());
    }
    crate::operation::spawn_blocking(app.clone(), move || {
        write_selection(
            &app.state::<SelectionStore>(),
            &selection_path(&app)?,
            generation,
            revision,
            selection,
        )
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
pub async fn restore_selected_files(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
) -> Result<Option<FileSelection>, String> {
    if window.label() != "main" {
        return Err("Restore the file selection in the main window.".into());
    }
    crate::operation::spawn_blocking(app.clone(), move || {
        // Finish any accepted save from the previous page before restoring.
        let store = app.state::<SelectionStore>();
        let _latest = lock(&store.latest);
        let state = app.state::<AppState>();
        restore_selection(&state, &selection_path(&app)?)
    })
    .await
    .map_err(|error| error.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestDir;
    use zeroize::Zeroizing;

    fn selection() -> FileSelection {
        FileSelection {
            paths: vec![
                "E:/encrypted/notes.fenc".into(),
                "E:/encrypted/photos.zip".into(),
            ],
            roots: HashMap::from([("E:/encrypted/notes.fenc".into(), "E:/encrypted".into())]),
        }
    }

    #[test]
    fn selection_round_trips_across_launches_after_loading_a_saved_key() {
        let dir = TestDir::new();
        let path = dir.0.join("selected-files.json");
        let store = SelectionStore::default();
        let generation = store.begin_session().unwrap();
        write_selection(&store, &path, generation, 1, selection()).unwrap();
        let reopened = AppState::default();
        assert!(restore_selection(&reopened, &path).unwrap().is_none());
        *lock(&reopened.key) = Some(Zeroizing::new([42; 32]));
        assert!(
            restore_selection(&reopened, &path).unwrap().is_none(),
            "session keys do not restore a saved selection"
        );
        *lock(&reopened.key_path) = Some(dir.0.join("saved.key"));
        let restored = restore_selection(&reopened, &path).unwrap().unwrap();
        assert_eq!(restored.paths, selection().paths);
        assert_eq!(restored.roots, selection().roots);
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    }

    #[test]
    fn newer_removals_and_clear_cannot_be_undone_by_delayed_saves() {
        let dir = TestDir::new();
        let path = dir.0.join("selected-files.json");
        let store = SelectionStore::default();
        let generation = store.begin_session().unwrap();
        write_selection(&store, &path, generation, 1, selection()).unwrap();
        let mut removed = selection();
        removed.paths.remove(0);
        write_selection(&store, &path, generation, 3, removed).unwrap();
        write_selection(&store, &path, generation, 2, selection()).unwrap();
        let restored = read_selection(&path).unwrap();
        assert_eq!(restored.paths, vec!["E:/encrypted/photos.zip"]);
        assert!(restored.roots.is_empty());
        let reloaded = store.begin_session().unwrap();
        assert!(write_selection(&store, &path, generation, 5, selection()).is_err());
        write_selection(&store, &path, reloaded, 1, FileSelection::default()).unwrap();
        assert!(write_selection(&store, &path, generation, 6, selection()).is_err());
        assert!(read_selection(&path).unwrap().paths.is_empty());
        // The next app launch starts a fresh revision sequence.
        let restarted = SelectionStore::default();
        let generation = restarted.begin_session().unwrap();
        write_selection(&restarted, &path, generation, 1, selection()).unwrap();
        assert_eq!(read_selection(&path).unwrap().paths, selection().paths);
    }

    #[test]
    fn missing_lists_and_older_path_only_lists_restore_without_errors() {
        let dir = TestDir::new();
        let path = dir.0.join("selected-files.json");
        assert!(read_selection(&path).unwrap().paths.is_empty());
        fs::write(
            &path,
            br#"{"paths":["E:/notes.fenc","E:/notes.fenc","","E:/photos.zip"]}"#,
        )
        .unwrap();
        let restored = read_selection(&path).unwrap();
        assert_eq!(restored.paths, vec!["E:/notes.fenc", "E:/photos.zip"]);
        assert!(restored.roots.is_empty());
    }

    #[test]
    fn oversized_or_corrupt_lists_do_not_replace_a_saved_selection() {
        let dir = TestDir::new();
        let path = dir.0.join("selected-files.json");
        let store = SelectionStore::default();
        let generation = store.begin_session().unwrap();
        write_selection(&store, &path, generation, 1, selection()).unwrap();
        let oversized = FileSelection {
            paths: vec!["E:/file.fenc".into(); MAX_FILES + 1],
            roots: HashMap::new(),
        };
        assert!(write_selection(&store, &path, generation, 2, oversized).is_err());
        assert_eq!(read_selection(&path).unwrap().paths, selection().paths);
        fs::write(&path, b"{interrupted").unwrap();
        assert!(read_selection(&path).is_err());
    }
}
