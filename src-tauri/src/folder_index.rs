//! Cached encrypted-folder presence, invalidated by native filesystem events.
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime};

use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager};

use crate::commands::lock;
use crate::file_picker::{check_folder, PickerFolder};

const MAX_CACHED_FOLDERS: usize = 10_000;
const MAX_WATCHED_ROOTS: usize = 32;
const MAX_SAVED_BYTES: u64 = 16 * 1024 * 1024;
// Native events can be lost without an error on some filesystems. Old results
// are revalidated on use rather than being trusted indefinitely.
const CACHE_LIFETIME: Duration = Duration::from_secs(300);

#[derive(Clone, PartialEq, Eq)]
struct FolderStamp {
    created: Option<SystemTime>,
    modified: Option<SystemTime>,
}

struct Entry {
    input: String,
    found: Option<bool>,
    checked: Option<Instant>,
    signature: Option<FolderStamp>,
    revision: u64,
    used: u64,
}

#[derive(Default)]
struct Index {
    entries: HashMap<PathBuf, Entry>,
    roots: Vec<PathBuf>,
    revision: u64,
    watch_epoch: u64,
    used: u64,
    save_needed: bool,
}

#[derive(Clone, Serialize)]
pub struct Changes {
    folders: Vec<String>,
    paths: Vec<String>,
    reset: bool,
}

type ChangeListener = Arc<dyn Fn(Changes) + Send + Sync>;

#[derive(Default)]
struct WatchState {
    watcher: Option<RecommendedWatcher>,
    epoch: u64,
}

#[derive(Default)]
pub struct FolderIndex {
    index: Arc<Mutex<Index>>,
    watcher: Mutex<WatchState>,
    work: Mutex<()>,
    saved_path: Mutex<Option<PathBuf>>,
    listener: Mutex<Option<ChangeListener>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedIndex {
    version: u8,
    folders: Vec<SavedFolder>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedFolder {
    path: String,
    encrypted: bool,
}

fn normalized(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let text = path.to_string_lossy().replace('/', "\\");
        let text = if let Some(rest) = text.strip_prefix("\\\\?\\UNC\\") {
            format!("\\\\{rest}")
        } else {
            text.strip_prefix("\\\\?\\").unwrap_or(&text).to_owned()
        };
        PathBuf::from(text.to_lowercase())
    }
    #[cfg(not(windows))]
    path.to_path_buf()
}

impl Index {
    fn invalidate(&mut self, paths: &[PathBuf], reset: bool) -> Changes {
        self.revision = self.revision.wrapping_add(1);
        let paths: Vec<_> = paths.iter().map(|path| normalized(path)).collect();
        let mut folders = Vec::new();
        for (folder, entry) in &mut self.entries {
            if reset
                || paths
                    .iter()
                    .any(|path| path.starts_with(folder) || folder.starts_with(path))
            {
                entry.checked = None;
                entry.revision = self.revision;
                folders.push(entry.input.clone());
            }
        }
        Changes {
            folders,
            paths: paths
                .iter()
                .map(|path| path.display().to_string())
                .collect(),
            reset,
        }
    }

    fn event(&mut self, event: notify::Result<Event>) -> Option<Changes> {
        match event {
            Ok(event) if !event.need_rescan() && matches!(event.kind, EventKind::Access(_)) => None,
            Ok(event) if !event.need_rescan() && !event.paths.is_empty() => {
                Some(self.invalidate(&event.paths, false))
            }
            _ => {
                self.roots.clear();
                self.watch_epoch = self.watch_epoch.wrapping_add(1);
                Some(self.invalidate(&[], true))
            }
        }
    }
}

fn new_watcher(
    index: Weak<Mutex<Index>>,
    listener: Option<ChangeListener>,
) -> notify::Result<RecommendedWatcher> {
    RecommendedWatcher::new(
        move |event| {
            let Some(index) = index.upgrade() else {
                return;
            };
            let changes = lock(&index).event(event);
            if let (Some(changes), Some(listener)) = (changes, &listener) {
                listener(changes);
            }
        },
        Config::default().with_follow_symlinks(false),
    )
}

impl FolderIndex {
    fn watch(&self, root: &Path) -> bool {
        let key = normalized(root);
        let mut watch = lock(&self.watcher);
        let epoch = lock(&self.index).watch_epoch;
        if watch.epoch != epoch {
            watch.watcher = None;
            watch.epoch = epoch;
        }
        {
            let index = lock(&self.index);
            if index.roots.iter().any(|parent| key.starts_with(parent)) {
                return true;
            }
            if index.roots.len() >= MAX_WATCHED_ROOTS {
                return false;
            }
        }
        if watch.watcher.is_none() {
            watch.watcher =
                new_watcher(Arc::downgrade(&self.index), lock(&self.listener).clone()).ok();
        }
        let Some(watcher) = &mut watch.watcher else {
            return false;
        };
        if watcher.watch(root, RecursiveMode::Recursive).is_err() {
            return false;
        }
        let mut index = lock(&self.index);
        // An error during watch setup must not establish trusted coverage.
        if index.watch_epoch != epoch {
            return false;
        }
        index.roots.push(key);
        true
    }

    pub fn get(&self, input: String) -> PickerFolder {
        self.get_with(input, check_folder)
    }

    fn get_with(&self, input: String, scan: impl FnOnce(String) -> PickerFolder) -> PickerFolder {
        let _work = lock(&self.work);
        let path = Path::new(&input);
        let metadata = fs::symlink_metadata(path);
        let valid = path.is_absolute()
            && metadata
                .as_ref()
                .is_ok_and(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink());
        if !valid {
            return scan(input);
        }
        let Ok(actual) = fs::canonicalize(path) else {
            return scan(input);
        };
        // Watch the parent as well as descendants so folder moves/deletion are
        // observed. Install the watch before scanning to close the startup gap.
        let monitored = self.watch(actual.parent().unwrap_or(&actual));
        let key = normalized(&actual);
        let metadata = metadata.unwrap();
        let signature = FolderStamp {
            created: metadata.created().ok(),
            modified: metadata.modified().ok(),
        };
        let revision = {
            let mut index = lock(&self.index);
            index.used = index.used.wrapping_add(1);
            let used = index.used;
            let revision = index.revision;
            if !index.entries.contains_key(&key) && index.entries.len() >= MAX_CACHED_FOLDERS {
                if let Some(oldest) = index
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.used)
                    .map(|(key, _)| key.clone())
                {
                    index.entries.remove(&oldest);
                }
            }
            let entry = index.entries.entry(key.clone()).or_insert_with(|| Entry {
                input: input.clone(),
                found: None,
                checked: None,
                signature: None,
                revision,
                used,
            });
            entry.input.clone_from(&input);
            entry.used = used;
            if monitored
                && entry.signature.as_ref() == Some(&signature)
                && entry
                    .checked
                    .is_some_and(|checked| checked.elapsed() < CACHE_LIFETIME)
            {
                return PickerFolder {
                    input,
                    contains_encrypted: entry.found,
                    error: None,
                };
            }
            entry.revision
        };
        let mut result = scan(input);
        let mut index = lock(&self.index);
        let still_monitored = index.roots.iter().any(|root| key.starts_with(root));
        if let Some(entry) = index.entries.get_mut(&key) {
            if entry.revision != revision {
                // A concurrent edit can turn an empty folder into a match.
                // Keep it visible until the queued change notification refreshes it.
                result.contains_encrypted = None;
                result.error = Some(
                    "This folder changed while it was being checked. Refresh it to check again."
                        .into(),
                );
            } else if let Some(found) = result.contains_encrypted {
                let changed = entry.found != Some(found);
                entry.found = Some(found);
                entry.signature = Some(signature);
                entry.checked = (monitored && still_monitored).then(Instant::now);
                index.save_needed |= changed;
            } else {
                entry.checked = None;
            }
        }
        result
    }

    pub fn restore(&self, app: &tauri::AppHandle) {
        let emitter = app.clone();
        *lock(&self.listener) = Some(Arc::new(move |changes| {
            // Only the main window receives filesystem paths.
            let _ = emitter.emit_to("main", "file-picker-index-changed", changes);
        }));
        if let Ok(dir) = app.path().app_cache_dir() {
            let path = dir.join("encrypted-folders.json");
            self.load(&path);
            *lock(&self.saved_path) = Some(path);
        }
    }

    fn load(&self, path: &Path) {
        let read = || -> Option<SavedIndex> {
            let file = fs::File::open(path).ok()?;
            let mut bytes = Vec::new();
            file.take(MAX_SAVED_BYTES + 1)
                .read_to_end(&mut bytes)
                .ok()?;
            if bytes.len() as u64 > MAX_SAVED_BYTES {
                return None;
            }
            let saved: SavedIndex = serde_json::from_slice(&bytes).ok()?;
            (saved.version == 1 && saved.folders.len() <= MAX_CACHED_FOLDERS).then_some(saved)
        };
        let Some(saved) = read() else {
            return;
        };
        let mut index = lock(&self.index);
        for folder in saved.folders {
            let path = Path::new(&folder.path);
            if !path.is_absolute() {
                continue;
            }
            // Nothing restored from disk is trusted: monitoring stopped while
            // the app was closed, so each folder is revalidated on first use.
            index.entries.insert(
                normalized(path),
                Entry {
                    input: folder.path,
                    found: Some(folder.encrypted),
                    checked: None,
                    signature: None,
                    revision: 0,
                    used: 0,
                },
            );
        }
    }

    pub fn save(&self) {
        let _work = lock(&self.work);
        let Some(path) = lock(&self.saved_path).clone() else {
            return;
        };
        let saved = {
            let index = lock(&self.index);
            if !index.save_needed {
                return;
            }
            SavedIndex {
                version: 1,
                folders: index
                    .entries
                    .values()
                    .filter_map(|entry| {
                        entry.found.map(|encrypted| SavedFolder {
                            path: entry.input.clone(),
                            encrypted,
                        })
                    })
                    .collect(),
            }
        };
        let Ok(bytes) = serde_json::to_vec(&saved) else {
            return;
        };
        if bytes.len() as u64 > MAX_SAVED_BYTES {
            return;
        }
        let write = || -> Result<(), crate::crypto::CryptoError> {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            crate::crypto::atomic_write(&path, &bytes)
        };
        if write().is_ok() {
            lock(&self.index).save_needed = false;
        }
    }

    pub fn refresh(&self, path: &Path) {
        let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        lock(&self.index).invalidate(&[path], false);
    }

    pub fn stop(&self) {
        lock(&self.watcher).watcher = None;
        *lock(&self.listener) = None;
        let mut index = lock(&self.index);
        index.roots.clear();
        index.watch_epoch = index.watch_epoch.wrapping_add(1);
        index.invalidate(&[], true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{crypto::JobOptions, test_support::TestDir};
    use notify::event::{DataChange, ModifyKind};
    use std::cell::Cell;

    fn changed(path: &Path) -> Event {
        Event::new(EventKind::Modify(ModifyKind::Data(DataChange::Any)))
            .add_path(path.to_path_buf())
    }

    fn scan(index: &FolderIndex, path: &Path, count: &Cell<usize>) -> PickerFolder {
        index.get_with(path.display().to_string(), |input| {
            count.set(count.get() + 1);
            check_folder(input)
        })
    }

    // Keep cache-state tests deterministic; native delivery is tested separately.
    fn monitored_index(root: &Path) -> FolderIndex {
        let index = FolderIndex::default();
        lock(&index.index)
            .roots
            .push(normalized(&fs::canonicalize(root).unwrap()));
        index
    }

    #[test]
    fn cached_scans_are_reused_and_deep_changes_invalidate_only_their_ancestors() {
        let dir = TestDir::new();
        let a = dir.0.join("a");
        let b = dir.0.join("b");
        fs::create_dir_all(a.join("nested")).unwrap();
        fs::create_dir(&b).unwrap();
        let index = monitored_index(&dir.0);
        let count = Cell::new(0);
        assert_eq!(scan(&index, &a, &count).contains_encrypted, Some(false));
        assert_eq!(scan(&index, &b, &count).contains_encrypted, Some(false));
        assert_eq!(scan(&index, &a, &count).contains_encrypted, Some(false));
        assert_eq!(count.get(), 2);
        let nested = a.join("nested/new.fenc");
        fs::write(&nested, b"encrypted").unwrap();
        lock(&index.index).event(Ok(changed(&nested)));
        assert_eq!(scan(&index, &a, &count).contains_encrypted, Some(true));
        assert_eq!(scan(&index, &b, &count).contains_encrypted, Some(false));
        assert_eq!(
            count.get(),
            3,
            "the unaffected sibling must reuse its result"
        );
        index.stop();
    }

    #[test]
    fn closed_app_cache_is_revalidated_and_contains_no_decrypted_names() {
        let dir = TestDir::new();
        let folder = dir.0.join("folder");
        fs::create_dir(&folder).unwrap();
        let encrypted = folder.join("opaque.fenc");
        fs::write(&encrypted, b"encrypted").unwrap();
        let saved = dir.0.join("cache.json");
        let index = monitored_index(&dir.0);
        *lock(&index.saved_path) = Some(saved.clone());
        assert_eq!(
            index.get(folder.display().to_string()).contains_encrypted,
            Some(true)
        );
        index.save();
        index.stop();
        let bytes = fs::read(&saved).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["folders"][0].as_object().unwrap().len(), 2);
        assert!(!String::from_utf8(bytes).unwrap().contains("opaque.fenc"));
        fs::remove_file(encrypted).unwrap(); // Change made while monitoring is stopped.
        let reopened = FolderIndex::default();
        reopened.load(&saved);
        assert!(lock(&reopened.index)
            .entries
            .values()
            .all(|entry| entry.checked.is_none()));
        assert_eq!(
            reopened
                .get(folder.display().to_string())
                .contains_encrypted,
            Some(false)
        );
        reopened.stop();
    }

    #[test]
    fn moving_and_removing_encrypted_files_updates_both_folder_trees() {
        let dir = TestDir::new();
        let a = dir.0.join("a");
        let b = dir.0.join("b");
        fs::create_dir_all(a.join("nested")).unwrap();
        fs::create_dir_all(b.join("nested")).unwrap();
        let old = a.join("nested/file.fenc");
        let new = b.join("nested/file.fenc");
        fs::write(&old, b"encrypted").unwrap();
        let index = monitored_index(&dir.0);
        let count = Cell::new(0);
        assert_eq!(scan(&index, &a, &count).contains_encrypted, Some(true));
        assert_eq!(scan(&index, &b, &count).contains_encrypted, Some(false));
        fs::rename(&old, &new).unwrap();
        let renamed = Event::new(EventKind::Modify(ModifyKind::Name(
            notify::event::RenameMode::Both,
        )))
        .add_path(old)
        .add_path(new.clone());
        let changes = lock(&index.index).event(Ok(renamed)).unwrap();
        assert_eq!(changes.folders.len(), 2);
        assert_eq!(scan(&index, &a, &count).contains_encrypted, Some(false));
        assert_eq!(scan(&index, &b, &count).contains_encrypted, Some(true));
        fs::remove_file(&new).unwrap();
        lock(&index.index).event(Ok(Event::new(EventKind::Remove(
            notify::event::RemoveKind::File,
        ))
        .add_path(new)));
        assert_eq!(scan(&index, &b, &count).contains_encrypted, Some(false));
        assert_eq!(scan(&index, &a, &count).contains_encrypted, Some(false));
        assert_eq!(
            count.get(),
            5,
            "deletion must not rescan the unaffected tree"
        );
        index.stop();
    }

    #[test]
    fn overflow_errors_and_expired_or_unmonitored_results_require_a_new_scan() {
        let dir = TestDir::new();
        let folder = dir.0.join("folder");
        fs::create_dir(&folder).unwrap();
        let index = FolderIndex::default();
        let count = Cell::new(0);
        scan(&index, &folder, &count);
        let key = normalized(&fs::canonicalize(&folder).unwrap());
        lock(&index.index).entries.get_mut(&key).unwrap().checked =
            Some(Instant::now() - CACHE_LIFETIME - Duration::from_secs(1));
        scan(&index, &folder, &count);
        assert_eq!(count.get(), 2);
        let mut overflow = Event::new(EventKind::Other);
        overflow.attrs.set_flag(notify::event::Flag::Rescan);
        let changes = lock(&index.index).event(Ok(overflow)).unwrap();
        assert!(changes.reset);
        assert!(lock(&index.index).roots.is_empty());
        scan(&index, &folder, &count);
        assert_eq!(count.get(), 3);
        lock(&index.index).event(Err(notify::Error::generic("drive disconnected")));
        scan(&index, &folder, &count);
        assert_eq!(count.get(), 4);
        index.stop();
        // Simulate a platform unable to add more watches. Such results may be
        // shown for this scan, but must never become a trusted negative cache.
        lock(&index.index).roots = (0..MAX_WATCHED_ROOTS)
            .map(|n| dir.0.join(format!("other-{n}")))
            .collect();
        scan(&index, &folder, &count);
        scan(&index, &folder, &count);
        assert_eq!(count.get(), 6);
    }

    #[test]
    fn changes_during_a_scan_cannot_cache_a_false_negative() {
        let dir = TestDir::new();
        fs::create_dir(dir.0.join("nested")).unwrap();
        let index = monitored_index(&dir.0);
        let result = index.get_with(dir.0.display().to_string(), |input| {
            let path = dir.0.join("nested/new.fenc");
            fs::write(&path, b"encrypted").unwrap();
            lock(&index.index).event(Ok(changed(&path)));
            PickerFolder {
                input,
                contains_encrypted: Some(false),
                error: None,
            }
        });
        assert!(result.contains_encrypted.is_none());
        assert!(result.error.is_some());
        assert!(lock(&index.index)
            .entries
            .values()
            .all(|entry| entry.checked.is_none()));
        index.stop();
    }

    #[test]
    fn native_notifications_detect_zip_content_changes_without_reopening_the_picker() {
        let dir = TestDir::new();
        let source = dir.0.join("secret.txt");
        fs::write(&source, b"private contents").unwrap();
        let zip = crate::archive::encrypt_to_zip(
            &[42; 32],
            &[source],
            &JobOptions {
                overwrite: false,
                remove_original: false,
                key_file: None,
                output_dir: None,
            },
        )
        .unwrap()
        .path;
        let folder = dir.0.join("folder");
        fs::create_dir_all(folder.join("nested")).unwrap();
        let target = folder.join("nested/bundle.zip");
        fs::copy(zip, &target).unwrap();
        let index = FolderIndex::default();
        assert_eq!(
            index.get(folder.display().to_string()).contains_encrypted,
            Some(true)
        );
        let key = normalized(&fs::canonicalize(&folder).unwrap());
        fs::write(&target, b"now an ordinary, unencrypted file").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while lock(&index.index)
            .entries
            .get(&key)
            .unwrap()
            .checked
            .is_some()
        {
            assert!(
                Instant::now() < deadline,
                "native watcher did not invalidate the changed ZIP"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            index.get(folder.display().to_string()).contains_encrypted,
            Some(false)
        );
        index.stop();
    }
}
