//! Cached encrypted-folder presence, invalidated by native filesystem events.
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime};

use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager};

use crate::commands::lock;
use crate::file_picker::{
    check_folder, check_folder_with_budget, PickerFolder, PickerWarmup, ScanBudget, ScanInterrupt,
};
use crate::folder_notifications::{NotificationDebouncer, NotificationSender};

const MAX_CACHED_FOLDERS: usize = 10_000;
// Count both recursive trees and shallow parents against the native handle cap.
const MAX_WATCHED_ROOTS: usize = 32;
const MAX_DIRECTORY_WATCHES: usize = 32;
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

impl Entry {
    fn invalidate(&mut self, revision: u64, folders: &mut Vec<String>) {
        // One rename can name both a parent and its child. Visit each record
        // once per event while still advancing dirty records during a scan.
        if self.revision != revision {
            self.checked = None;
            self.revision = revision;
            folders.push(self.input.clone());
        }
    }
}

#[derive(Default)]
struct Index {
    entries: BTreeMap<PathBuf, Entry>,
    roots: Vec<PathBuf>,
    revision: u64,
    watch_epoch: u64,
    used: u64,
    save_needed: bool,
}

#[derive(Clone, Serialize)]
pub struct Changes {
    pub(crate) folders: Vec<String>,
    pub(crate) paths: Vec<String>,
    pub(crate) reset: bool,
}

type ChangeListener = Arc<dyn Fn(Changes) + Send + Sync>;

#[derive(Default)]
struct WatchState {
    watcher: Option<RecommendedWatcher>,
    epoch: u64,
    recursive: BTreeMap<PathBuf, PathBuf>,
    parents: BTreeMap<PathBuf, PathBuf>,
}

#[derive(Default)]
struct DirectoryWatchState {
    watcher: Option<RecommendedWatcher>,
    epoch: u64,
    roots: Vec<(PathBuf, PathBuf)>,
    paths: BTreeMap<PathBuf, PathBuf>,
    stamps: BTreeMap<PathBuf, FolderStamp>,
}

#[derive(Default)]
pub struct FolderIndex {
    index: Arc<Mutex<Index>>,
    watcher: Mutex<WatchState>,
    directory_watcher: Mutex<DirectoryWatchState>,
    work: Mutex<()>,
    saved_path: Mutex<Option<PathBuf>>,
    listener: Mutex<Option<ChangeListener>>,
    notifications: Mutex<Option<NotificationDebouncer>>,
    foreground: AtomicUsize,
}

struct ForegroundRequest<'a>(&'a AtomicUsize);

impl Drop for ForegroundRequest<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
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
        if reset {
            for entry in self.entries.values_mut() {
                entry.invalidate(self.revision, &mut folders);
            }
        } else {
            for path in &paths {
                // File edits only affect cached ancestors. Directory removal
                // or rename also affects cached descendants. PathBuf orders
                // by components, so that subtree is one contiguous range.
                for ancestor in path.ancestors().skip(1) {
                    if let Some(entry) = self.entries.get_mut(ancestor) {
                        entry.invalidate(self.revision, &mut folders);
                    }
                }
                for (folder, entry) in self.entries.range_mut(path.clone()..) {
                    if !folder.starts_with(path) {
                        break;
                    }
                    entry.invalidate(self.revision, &mut folders);
                }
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
    notifications: Option<NotificationSender>,
) -> notify::Result<RecommendedWatcher> {
    RecommendedWatcher::new(
        move |event| {
            let Some(index) = index.upgrade() else {
                return;
            };
            let changes = lock(&index).event(event);
            // Invalidation happens for every raw event, before batching. Do
            // not collapse transient creates/deletes or either rename path.
            if let (Some(changes), Some(notifications)) = (changes, &notifications) {
                notifications.push(changes);
            }
        },
        Config::default().with_follow_symlinks(false),
    )
}

type WatchLayout = BTreeMap<PathBuf, (PathBuf, bool)>;

fn watch_layout(roots: &[(PathBuf, PathBuf)]) -> WatchLayout {
    let mut layout: WatchLayout = roots
        .iter()
        .map(|(key, actual)| (key.clone(), (actual.clone(), true)))
        .collect();
    for (_, actual) in roots {
        if let Some(parent) = actual.parent() {
            let key = normalized(parent);
            // A recursive ancestor already covers this parent. In particular,
            // never retain a shallow registration for a promoted tree root.
            if roots.iter().any(|(root, _)| key.starts_with(root)) {
                continue;
            }
            layout.entry(key).or_insert((parent.to_path_buf(), false));
        }
    }
    layout
}

fn bounded_watch_plan(existing: Vec<(PathBuf, PathBuf)>, root: &Path) -> Vec<(PathBuf, PathBuf)> {
    let key = normalized(root);
    let mut roots: Vec<_> = existing
        .into_iter()
        .filter(|(child, _)| !child.starts_with(&key))
        .collect();
    roots.push((key, root.to_path_buf()));
    while watch_layout(&roots).len() > MAX_WATCHED_ROOTS {
        roots.remove(0);
    }
    roots
}

fn obsolete_watches(previous: &WatchLayout, desired: &WatchLayout) -> Vec<PathBuf> {
    previous
        .iter()
        .filter(|(key, (_, recursive))| desired.get(*key).is_none_or(|(_, mode)| mode != recursive))
        .map(|(_, (actual, _))| actual.clone())
        .collect()
}

impl FolderIndex {
    pub(crate) fn revision(&self) -> u64 {
        lock(&self.index).revision
    }

    // Browsing needs only immediate-child events and ancestor rename events.
    // Share the existing event batcher without recursively watching the tree.
    pub(crate) fn monitor_directory(&self, path: &Path) -> bool {
        let Ok(metadata) = fs::symlink_metadata(path) else {
            return false;
        };
        if !path.is_absolute() || !metadata.is_dir() || crate::file_guard::is_link(&metadata) {
            return false;
        }
        let signature = FolderStamp {
            created: metadata.created().ok(),
            modified: metadata.modified().ok(),
        };
        let Ok(actual) = fs::canonicalize(path) else {
            return false;
        };
        let Some(listener) = lock(&self.listener).clone() else {
            return false;
        };
        let sender = {
            let mut notifications = lock(&self.notifications);
            if notifications.is_none() {
                let Ok(debouncer) = NotificationDebouncer::new(listener) else {
                    return false;
                };
                *notifications = Some(debouncer);
            }
            notifications.as_ref().unwrap().sender()
        };
        let mut watch = lock(&self.directory_watcher);
        let epoch = lock(&self.index).watch_epoch;
        if watch.epoch != epoch {
            *watch = DirectoryWatchState {
                epoch,
                ..Default::default()
            };
        }
        let key = normalized(&actual);
        if watch.stamps.get(&key) == Some(&signature) {
            return true;
        }
        // A directory can be deleted and recreated at the same path while
        // closed. Its old native handle must not make the new listing cacheable.
        if let Some(previous) = watch.paths.remove(&key) {
            if watch
                .watcher
                .as_mut()
                .is_none_or(|watcher| watcher.unwatch(&previous).is_err())
            {
                *watch = DirectoryWatchState::default();
                sender.push(Changes {
                    folders: Vec::new(),
                    paths: Vec::new(),
                    reset: true,
                });
                watch.epoch = epoch;
            }
        }
        // Unwatching a deleted directory can deliver its final error synchronously.
        // Establish the new registration against the epoch after that callback.
        let registration_epoch = lock(&self.index).watch_epoch;
        if registration_epoch != epoch {
            *watch = DirectoryWatchState {
                epoch: registration_epoch,
                ..Default::default()
            };
        }
        if watch.watcher.is_none() {
            watch.watcher = new_watcher(Arc::downgrade(&self.index), Some(sender.clone())).ok();
        }
        let mut roots = watch.roots.clone();
        roots.retain(|(root, _)| *root != key);
        roots.push((key.clone(), actual));
        let layout = |roots: &[(PathBuf, PathBuf)]| {
            let mut paths = BTreeMap::new();
            for (_, actual) in roots {
                for path in std::iter::once(actual.as_path()).chain(actual.parent()) {
                    paths.insert(normalized(path), path.to_path_buf());
                }
            }
            paths
        };
        while layout(&roots).len() > MAX_DIRECTORY_WATCHES {
            roots.remove(0);
        }
        let desired = layout(&roots);
        let previous = watch.paths.clone();
        let applied = (|| -> notify::Result<()> {
            let watcher = watch
                .watcher
                .as_mut()
                .ok_or_else(|| notify::Error::generic("Watcher unavailable"))?;
            for (key, actual) in &previous {
                if !desired.contains_key(key) {
                    watcher.unwatch(actual)?;
                }
            }
            for (key, actual) in &desired {
                if !previous.contains_key(key) {
                    watcher.watch(actual, RecursiveMode::NonRecursive)?;
                }
            }
            Ok(())
        })();
        if applied.is_err() || lock(&self.index).watch_epoch != registration_epoch {
            *watch = DirectoryWatchState::default();
            sender.push(Changes {
                folders: Vec::new(),
                paths: Vec::new(),
                reset: true,
            });
            return false;
        }
        let removed: Vec<_> = watch
            .roots
            .iter()
            .filter(|(key, _)| !roots.iter().any(|(retained, _)| retained == key))
            .map(|(_, path)| path.display().to_string())
            .collect();
        watch.roots = roots;
        watch.paths = desired;
        let retained: Vec<_> = watch.roots.iter().map(|(key, _)| key.clone()).collect();
        watch.stamps.retain(|key, _| retained.contains(key));
        watch.stamps.insert(key, signature);
        if !removed.is_empty() {
            sender.push(Changes {
                folders: Vec::new(),
                paths: removed,
                reset: false,
            });
        }
        true
    }

    fn watch(&self, root: &Path) -> bool {
        let key = normalized(root);
        let mut watch = lock(&self.watcher);
        let epoch = lock(&self.index).watch_epoch;
        if watch.epoch != epoch {
            watch.watcher = None;
            watch.parents.clear();
            watch.recursive.clear();
            watch.epoch = epoch;
        }
        {
            let index = lock(&self.index);
            if index.roots.iter().any(|parent| key.starts_with(parent)) {
                return true;
            }
        }
        if watch.watcher.is_none() {
            let mut notifications = lock(&self.notifications);
            if notifications.is_none() {
                if let Some(listener) = lock(&self.listener).clone() {
                    let Ok(debouncer) = NotificationDebouncer::new(listener) else {
                        // Without a refresh channel, never trust a negative
                        // result beyond the current scan.
                        return false;
                    };
                    *notifications = Some(debouncer);
                }
            }
            // Keep the same batcher when rescan/error recovery replaces the
            // native watcher: its queued reset must reach the explorer.
            watch.watcher = new_watcher(
                Arc::downgrade(&self.index),
                notifications.as_ref().map(NotificationDebouncer::sender),
            )
            .ok();
        }
        let existing = lock(&self.index)
            .roots
            .iter()
            .filter_map(|key| {
                watch
                    .recursive
                    .get(key)
                    .map(|actual| (key.clone(), actual.clone()))
            })
            .collect();
        let roots = bounded_watch_plan(existing, root);
        let mut desired = watch_layout(&roots);
        let previous: WatchLayout = watch
            .parents
            .iter()
            .map(|(key, actual)| (key.clone(), (actual.clone(), false)))
            .chain(
                watch
                    .recursive
                    .iter()
                    .map(|(key, actual)| (key.clone(), (actual.clone(), true))),
            )
            .collect();
        let applied = (|| -> notify::Result<()> {
            let watcher = watch
                .watcher
                .as_mut()
                .ok_or_else(|| notify::Error::generic("Watcher unavailable"))?;
            // Remove obsolete registrations before additions, using exactly the
            // raw path registered with notify (including Windows long prefixes).
            for actual in obsolete_watches(&previous, &desired) {
                watcher.unwatch(&actual)?;
            }
            for (key, (actual, recursive)) in &mut desired {
                if let Some((registered, mode)) =
                    previous.get(key).filter(|(_, mode)| mode == recursive)
                {
                    actual.clone_from(registered);
                    debug_assert_eq!(mode, recursive);
                } else {
                    watcher.watch(
                        actual,
                        if *recursive {
                            RecursiveMode::Recursive
                        } else {
                            RecursiveMode::NonRecursive
                        },
                    )?;
                }
            }
            Ok(())
        })();
        let mut index = lock(&self.index);
        if applied.is_err() || index.watch_epoch != epoch {
            // Dropping the watcher also clears any registrations created before
            // a failed promotion; no incomplete coverage can be trusted.
            watch.watcher = None;
            watch.parents.clear();
            watch.recursive.clear();
            index.roots.clear();
            index.revision = index.revision.wrapping_add(1);
            for entry in index.entries.values_mut() {
                entry.checked = None;
            }
            return false;
        }
        let retained: Vec<_> = roots.iter().map(|(key, _)| key.clone()).collect();
        if index.roots.iter().any(|key| !retained.contains(key)) {
            index.revision = index.revision.wrapping_add(1);
            for entry in index.entries.values_mut() {
                entry.checked = None;
            }
        }
        index.roots = retained;
        watch.recursive = desired
            .iter()
            .filter(|(_, (_, mode))| *mode)
            .map(|(key, (actual, _))| (key.clone(), actual.clone()))
            .collect();
        watch.parents = desired
            .into_iter()
            .filter(|(_, (_, mode))| !mode)
            .map(|(key, (actual, _))| (key, actual))
            .collect();
        true
    }

    pub fn get(&self, input: String) -> PickerFolder {
        self.foreground.fetch_add(1, Ordering::AcqRel);
        let _foreground = ForegroundRequest(&self.foreground);
        self.get_with(input, check_folder)
    }

    pub(crate) fn warm(
        &self,
        paths: Vec<String>,
        busy: impl Fn() -> bool,
        progress: impl FnMut(usize),
    ) -> PickerWarmup {
        let paused = || busy() || self.foreground.load(Ordering::Acquire) > 0;
        self.warm_with(paths, ScanBudget::warmup(&paused), &paused, progress)
    }

    fn warm_with<'a>(
        &self,
        paths: Vec<String>,
        mut budget: ScanBudget<'a>,
        paused: &'a dyn Fn() -> bool,
        mut progress: impl FnMut(usize),
    ) -> PickerWarmup {
        let mut processed = 0;
        let mut incomplete = 0;
        let mut background = false;
        for input in paths {
            if paused() {
                return PickerWarmup {
                    processed,
                    paused: true,
                    incomplete,
                };
            }
            if background {
                budget = ScanBudget::background(paused);
            }
            if budget.checkpoint().is_err() {
                if budget.interrupt == Some(ScanInterrupt::Paused) {
                    return PickerWarmup {
                        processed,
                        paused: true,
                        incomplete,
                    };
                }
                background = true;
                budget = ScanBudget::background(paused);
            }
            let mut result = self.get_with(input.clone(), |input| {
                check_folder_with_budget(input, &mut budget)
            });
            if result.contains_encrypted.is_none()
                && budget.interrupt == Some(ScanInterrupt::Budget)
                && !background
            {
                // The short startup pass is only a head start. Retry its partial
                // tree once, then give each remaining tree its own scan limit.
                background = true;
                budget = ScanBudget::background(paused);
                result = self.get_with(input, |input| check_folder_with_budget(input, &mut budget));
            }
            if result.contains_encrypted.is_some() {
                processed += 1;
                progress(processed);
                continue;
            }
            // Pauses leave the current folder unfinished so it can resume.
            // Unreadable trees and the full per-folder scan limit are terminal
            // incomplete checks; neither should stop the remaining folders.
            if paused() || budget.interrupt == Some(ScanInterrupt::Paused) {
                return PickerWarmup {
                    processed,
                    paused: true,
                    incomplete,
                };
            }
            incomplete += 1;
            processed += 1;
            progress(processed);
        }
        PickerWarmup {
            processed,
            paused: false,
            incomplete,
        }
    }

    fn get_with(&self, input: String, scan: impl FnOnce(String) -> PickerFolder) -> PickerFolder {
        let _work = lock(&self.work);
        let path = Path::new(&input);
        let metadata = fs::symlink_metadata(path);
        let valid = path.is_absolute()
            && metadata
                .as_ref()
                .is_ok_and(|metadata| metadata.is_dir() && !crate::file_guard::is_link(metadata));
        if !valid {
            return scan(input);
        }
        let Ok(actual) = fs::canonicalize(path) else {
            return scan(input);
        };
        // Watch the parent as well as descendants so folder moves/deletion are
        // observed. Install the watch before scanning to close the startup gap.
        let monitored = self.watch(&actual);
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
        *lock(&self.directory_watcher) = DirectoryWatchState::default();
        {
            let mut watch = lock(&self.watcher);
            watch.watcher = None;
            watch.parents.clear();
            watch.recursive.clear();
        }
        let notifications = lock(&self.notifications).take();
        drop(notifications);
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

    #[test]
    fn browsed_directory_events_survive_recreation_without_recursive_indexing() {
        let dir = TestDir::new();
        let folder = dir.0.join("browse");
        fs::create_dir(&folder).unwrap();
        let index = FolderIndex::default();
        let (tx, rx) = std::sync::mpsc::channel();
        *lock(&index.listener) = Some(Arc::new(move |changes| {
            let _ = tx.send(changes);
        }));
        assert!(index.monitor_directory(&folder));
        // Monitoring a plain listing must not invoke encrypted-tree indexing.
        assert!(lock(&index.index).entries.is_empty());
        let receive_path = |path: &Path| {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let changes = rx
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .unwrap();
                if changes
                    .paths
                    .iter()
                    .any(|input| normalized(Path::new(input)) == normalized(path))
                {
                    break;
                }
            }
        };
        let first = folder.join("first.txt");
        fs::write(&first, b"synthetic").unwrap();
        receive_path(&first);
        fs::remove_file(first).unwrap();
        fs::remove_dir(&folder).unwrap();
        fs::create_dir(&folder).unwrap();
        assert!(index.monitor_directory(&folder));
        let second = folder.join("second.txt");
        fs::write(&second, b"synthetic").unwrap();
        receive_path(&second);
        index.stop();
    }

    #[test]
    fn shallow_parent_promotion_retains_recursive_registration_and_actual_paths() {
        let base = std::env::temp_dir().join("FileEncrypt-Watch-Promotion");
        let child = base.join("Nested");
        let roots = vec![(normalized(&child), child.clone())];
        let previous = watch_layout(&roots);
        assert!(!previous[&normalized(&base)].1);
        let promoted = bounded_watch_plan(roots, &base);
        let desired = watch_layout(&promoted);
        assert!(desired[&normalized(&base)].1);
        let removals = obsolete_watches(&previous, &desired);
        assert!(removals.contains(&base));
        assert!(removals.contains(&child));
        // Once promoted, parent pruning must never unwatch the recursive root.
        assert!(obsolete_watches(&desired, &watch_layout(&promoted)).is_empty());
        assert_eq!(desired[&normalized(&base)].0, base);
    }

    #[test]
    fn recursive_and_shallow_native_registrations_share_one_bounded_budget() {
        let base = std::env::temp_dir().join("FileEncrypt-Watch-Budget");
        let mut roots = Vec::new();
        for number in 0..100 {
            let root = base.join(format!("Parent-{number}")).join("Indexed");
            roots = bounded_watch_plan(roots, &root);
            let layout = watch_layout(&roots);
            assert!(layout.len() <= MAX_WATCHED_ROOTS);
            assert_eq!(roots.last().unwrap().1, root);
            assert_eq!(
                layout.values().filter(|(_, recursive)| *recursive).count(),
                roots.len()
            );
        }
        assert_eq!(roots.len(), MAX_WATCHED_ROOTS / 2);
    }

    #[cfg(windows)]
    #[test]
    fn obsolete_windows_watches_use_the_exact_registered_long_path() {
        let actual = PathBuf::from(r"\\?\C:\FileEncrypt\MixedCase\Tree");
        let key = normalized(&actual);
        assert_ne!(key, actual);
        let previous = BTreeMap::from([(key, (actual.clone(), true))]);
        assert_eq!(obsolete_watches(&previous, &BTreeMap::new()), vec![actual]);
    }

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

    fn cached_entry(path: &Path) -> Entry {
        Entry {
            input: path.display().to_string(),
            found: Some(false),
            checked: Some(Instant::now()),
            signature: None,
            revision: 17,
            used: 0,
        }
    }

    #[test]
    fn interrupted_background_scan_stays_dirty_and_foreground_checks_take_priority() {
        let dir = TestDir::new();
        for n in 0..20 {
            fs::write(dir.0.join(format!("plain-{n}.txt")), b"plain").unwrap();
        }
        let index = monitored_index(&dir.0);
        let input = dir.0.display().to_string();
        let checkpoints = Cell::new(0);
        let mut progress = Vec::new();
        let paused = || {
            checkpoints.set(checkpoints.get() + 1);
            checkpoints.get() >= 8
        };
        let result = index.warm_with(
            vec![input.clone()],
            ScanBudget::limited(100, Some(Instant::now() - Duration::from_secs(1)), &paused),
            &paused,
            |processed| progress.push(processed),
        );
        assert_eq!(result.processed, 0);
        assert!(result.paused);
        assert!(progress.is_empty());
        let key = normalized(&fs::canonicalize(&dir.0).unwrap());
        assert!(lock(&index.index).entries[&key].checked.is_none());
        assert_eq!(lock(&index.index).entries[&key].found, None);

        index.foreground.fetch_add(1, Ordering::AcqRel);
        let foreground = ForegroundRequest(&index.foreground);
        let result = index.warm(
            vec![input.clone()],
            || false,
            |_| panic!("Paused work must not report completion"),
        );
        assert!(result.paused && result.processed == 0);
        drop(foreground);
        assert_eq!(index.get(input.clone()).contains_encrypted, Some(false));
        let result = index.warm(vec![input], || false, |processed| progress.push(processed));
        assert!(!result.paused && result.processed == 1);
        assert_eq!(progress, [1]);
        assert!(lock(&index.index).entries[&key].checked.is_some());
    }

    #[test]
    fn warmup_reports_live_progress_and_resumes_with_request_relative_counts() {
        let dir = TestDir::new();
        let paths: Vec<_> = ["a", "b"]
            .into_iter()
            .map(|name| {
                let path = dir.0.join(name);
                fs::create_dir(&path).unwrap();
                path.display().to_string()
            })
            .collect();
        let index = monitored_index(&dir.0);
        let paused = Cell::new(false);
        let mut progress = Vec::new();
        let result = index.warm(
            paths.clone(),
            || paused.get(),
            |processed| {
                // Progress delivery must not hold the scan or cache locks.
                assert!(index.work.try_lock().is_ok());
                assert!(index.index.try_lock().is_ok());
                progress.push(processed);
                paused.set(true);
            },
        );
        assert!(result.paused);
        assert_eq!(result.processed, 1);
        assert_eq!(progress, [1]);
        progress.clear();
        let result = index.warm(
            paths[1..].to_vec(),
            || false,
            |processed| progress.push(processed),
        );
        assert!(!result.paused);
        assert_eq!(result.processed, 1);
        assert_eq!(progress, [1]);
        progress.clear();
        let result = index.warm(paths, || false, |processed| progress.push(processed));
        assert_eq!(result.processed, 2);
        assert_eq!(
            progress,
            [1, 2],
            "Cached folders also contribute to progress"
        );
    }

    #[test]
    fn startup_budget_exhaustion_continues_through_all_sixteen_folder_trees() {
        let dir = TestDir::new();
        let paths: Vec<_> = (0..16)
            .map(|n| {
                let path = dir.0.join(format!("folder-{n}"));
                fs::create_dir(&path).unwrap();
                if n == 1 {
                    for file in 0..4 {
                        fs::write(path.join(format!("plain-{file}.txt")), b"plain").unwrap();
                    }
                } else if n == 0 {
                    fs::write(path.join("one.txt"), b"plain").unwrap();
                } else {
                    fs::write(path.join("secret.fenc"), b"marker").unwrap();
                }
                path.display().to_string()
            })
            .collect();
        let index = monitored_index(&dir.0);
        let paused = || false;
        let mut progress = Vec::new();
        let result = index.warm_with(
            paths.clone(),
            ScanBudget::limited(2, Some(Instant::now() + Duration::from_secs(5)), &paused),
            &paused,
            |processed| {
                assert!(index.work.try_lock().is_ok());
                progress.push(processed);
            },
        );
        assert_eq!(result.processed, 16);
        assert_eq!(result.incomplete, 0);
        assert!(!result.paused);
        assert_eq!(progress, (1..=16).collect::<Vec<_>>());
        let key = normalized(&fs::canonicalize(&paths[0]).unwrap());
        assert_eq!(lock(&index.index).entries[&key].found, Some(false));
        assert!(lock(&index.index).entries[&key].checked.is_some());
        assert_eq!(lock(&index.index).entries.len(), 16);
        assert_eq!(index.get(paths[0].clone()).contains_encrypted, Some(false));
        assert_eq!(index.get(paths[1].clone()).contains_encrypted, Some(false));
        assert_eq!(index.get(paths[2].clone()).contains_encrypted, Some(true));
    }

    #[test]
    fn expired_startup_budget_continues_in_background_and_can_pause_and_resume() {
        let dir = TestDir::new();
        let paths: Vec<_> = ["first", "second"]
            .into_iter()
            .map(|name| {
                let path = dir.0.join(name);
                fs::create_dir(&path).unwrap();
                path.display().to_string()
            })
            .collect();
        let index = monitored_index(&dir.0);
        let pause = Cell::new(false);
        let paused = || pause.get();
        let mut progress = Vec::new();
        let result = index.warm_with(
            paths.clone(),
            ScanBudget::limited(100, Some(Instant::now() - Duration::from_secs(1)), &paused),
            &paused,
            |processed| {
                progress.push(processed);
                pause.set(true);
            },
        );
        assert_eq!(result.processed, 1);
        assert_eq!(result.incomplete, 0);
        assert!(result.paused);
        assert_eq!(progress, [1]);
        let second = normalized(&fs::canonicalize(&paths[1]).unwrap());
        assert!(!lock(&index.index).entries.contains_key(&second));
        pause.set(false);
        progress.clear();
        let result = index.warm(paths[1..].to_vec(), paused, |processed| {
            progress.push(processed)
        });
        assert_eq!(result.processed, 1);
        assert!(!result.paused);
        assert_eq!(progress, [1]);
        assert_eq!(lock(&index.index).entries[&second].found, Some(false));
    }

    #[test]
    fn startup_warmup_reports_unreadable_folders_and_checks_later_folders() {
        let dir = TestDir::new();
        let readable = dir.0.join("readable");
        fs::create_dir(&readable).unwrap();
        fs::write(readable.join("secret.fenc"), b"marker").unwrap();
        let index = monitored_index(&dir.0);
        let paused = || false;
        let mut progress = Vec::new();
        let result = index.warm_with(
            vec![
                dir.0.join("missing").display().to_string(),
                readable.display().to_string(),
            ],
            ScanBudget::limited(100, Some(Instant::now() - Duration::from_secs(1)), &paused),
            &paused,
            |processed| progress.push(processed),
        );
        assert_eq!(result.processed, 2);
        assert_eq!(result.incomplete, 1);
        assert!(!result.paused);
        assert_eq!(progress, [1, 2]);
        assert_eq!(
            index.get(readable.display().to_string()).contains_encrypted,
            Some(true)
        );
    }

    #[test]
    fn warmup_entry_budget_retries_the_partial_folder_and_checks_later_folders() {
        let dir = TestDir::new();
        let finished = dir.0.join("finished");
        let partial = dir.0.join("partial");
        let untouched = dir.0.join("untouched");
        fs::create_dir(&finished).unwrap();
        fs::create_dir(&partial).unwrap();
        fs::create_dir(&untouched).unwrap();
        fs::write(finished.join("one.txt"), b"plain").unwrap();
        for n in 0..4 {
            fs::write(partial.join(format!("file-{n}.txt")), b"plain").unwrap();
        }
        fs::write(untouched.join("secret.fenc"), b"marker").unwrap();
        let index = monitored_index(&dir.0);
        let paused = || false;
        let mut progress = Vec::new();
        let result = index.warm_with(
            vec![
                finished.display().to_string(),
                partial.display().to_string(),
                untouched.display().to_string(),
            ],
            ScanBudget::limited(2, Some(Instant::now() + Duration::from_secs(5)), &paused),
            &paused,
            |processed| progress.push(processed),
        );
        assert!(!result.paused);
        assert_eq!(result.processed, 3);
        assert_eq!(result.incomplete, 0);
        assert_eq!(progress, [1, 2, 3]);
        let entries = lock(&index.index);
        let finished_key = normalized(&fs::canonicalize(&finished).unwrap());
        assert_eq!(entries.entries[&finished_key].found, Some(false));
        assert!(entries.entries[&finished_key].checked.is_some());
        let partial_key = normalized(&fs::canonicalize(&partial).unwrap());
        let partial_entry = &entries.entries[&partial_key];
        assert_eq!(partial_entry.found, Some(false));
        assert!(partial_entry.checked.is_some());
        let untouched_key = normalized(&fs::canonicalize(&untouched).unwrap());
        assert_eq!(entries.entries[&untouched_key].found, Some(true));
    }

    #[test]
    fn warmup_time_budget_starts_the_next_folder_with_a_background_budget() {
        let dir = TestDir::new();
        let folder = dir.0.join("later");
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("secret.fenc"), b"marker").unwrap();
        let index = monitored_index(&dir.0);
        let paused = || false;
        let mut progress = Vec::new();
        let result = index.warm_with(
            vec![folder.display().to_string()],
            ScanBudget::limited(100, Some(Instant::now() - Duration::from_secs(1)), &paused),
            &paused,
            |processed| progress.push(processed),
        );
        assert_eq!(result.processed, 1);
        assert_eq!(result.incomplete, 0);
        assert!(!result.paused);
        assert_eq!(progress, [1]);
        let key = normalized(&fs::canonicalize(&folder).unwrap());
        assert_eq!(lock(&index.index).entries[&key].found, Some(true));
    }

    #[test]
    fn warmup_counts_an_unreadable_folder_and_continues() {
        let dir = TestDir::new();
        let first = dir.0.join("first");
        let third = dir.0.join("third");
        fs::create_dir(&first).unwrap();
        fs::create_dir(&third).unwrap();
        let index = monitored_index(&dir.0);
        let paused = || false;
        let mut progress = Vec::new();
        let result = index.warm_with(
            vec![
                first.display().to_string(),
                dir.0.join("missing").display().to_string(),
                third.display().to_string(),
            ],
            ScanBudget::limited(20, Some(Instant::now() + Duration::from_secs(5)), &paused),
            &paused,
            |processed| progress.push(processed),
        );
        assert!(!result.paused);
        assert_eq!(result.processed, 3);
        assert_eq!(progress, [1, 2, 3]);
        let entries = lock(&index.index);
        assert_eq!(
            entries.entries[&normalized(&fs::canonicalize(&first).unwrap())].found,
            Some(false)
        );
        assert_eq!(
            entries.entries[&normalized(&fs::canonicalize(&third).unwrap())].found,
            Some(false)
        );
    }

    #[test]
    fn targeted_invalidation_matches_a_full_scan_for_overlapping_paths_and_prefix_siblings() {
        let dir = TestDir::new();
        let root = normalized(&dir.0);
        let mut records = vec![root.clone()];
        for name in ["a", "a-b", "a0", "b", "Mixed", "with space"] {
            records.push(root.join(name));
            for n in 0..24 {
                records.push(root.join(name).join(format!("child-{n}")));
            }
        }
        let mut events = vec![
            vec![root.clone()],
            vec![root.join("a"), root.join("b/child-2")],
            vec![root.join("a"), root.join("a/child-3"), root.join("a")],
            vec![root.parent().unwrap().to_path_buf()],
            vec![root.with_file_name("unrelated")],
        ];
        events.extend(
            records
                .iter()
                .map(|path| vec![path.join("nested/file.fenc")]),
        );
        for paths in events {
            let mut index = Index {
                revision: 17,
                ..Index::default()
            };
            index.entries = records
                .iter()
                .map(|path| (normalized(path), cached_entry(path)))
                .collect();
            let expected: std::collections::BTreeSet<_> = index
                .entries
                .iter()
                .filter(|(folder, _)| {
                    paths.iter().any(|path| {
                        let path = normalized(path);
                        path.starts_with(folder) || folder.starts_with(&path)
                    })
                })
                .map(|(_, entry)| entry.input.clone())
                .collect();
            let changes = index.invalidate(&paths, false);
            assert_eq!(
                changes.folders.len(),
                expected.len(),
                "duplicate invalidation"
            );
            assert_eq!(
                changes
                    .folders
                    .into_iter()
                    .collect::<std::collections::BTreeSet<_>>(),
                expected
            );
            for entry in index.entries.values() {
                assert_eq!(entry.checked.is_none(), expected.contains(&entry.input));
                assert_eq!(
                    entry.revision,
                    if expected.contains(&entry.input) {
                        18
                    } else {
                        17
                    }
                );
            }
        }
    }

    #[test]
    fn split_folder_renames_and_subtree_deletion_invalidate_descendants() {
        let dir = TestDir::new();
        let root = normalized(&dir.0);
        let old = root.join("old");
        let new = root.join("new");
        let sibling = root.join("old-other");
        let mut index = Index {
            revision: 17,
            ..Index::default()
        };
        for path in [
            &root,
            &old,
            &old.join("deep"),
            &new,
            &new.join("deep"),
            &sibling,
        ] {
            index.entries.insert(path.clone(), cached_entry(path));
        }
        for (path, mode) in [
            (&old, notify::event::RenameMode::From),
            (&new, notify::event::RenameMode::To),
        ] {
            index.event(Ok(
                Event::new(EventKind::Modify(ModifyKind::Name(mode))).add_path(path.clone())
            ));
        }
        for (path, entry) in &index.entries {
            assert_eq!(entry.checked.is_none(), path != &sibling);
        }
        for entry in index.entries.values_mut() {
            entry.checked = Some(Instant::now());
        }
        index.event(Ok(Event::new(EventKind::Remove(
            notify::event::RemoveKind::Folder,
        ))
        .add_path(new.clone())));
        for (path, entry) in &index.entries {
            assert_eq!(
                entry.checked.is_none(),
                path == &root || path.starts_with(&new)
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_case_and_extended_unc_paths_share_the_same_subtree() {
        let mut index = Index {
            revision: 17,
            ..Index::default()
        };
        let folder = PathBuf::from(r"\\server\share\Folder");
        let sibling = PathBuf::from(r"\\server\share\Folder-other");
        for path in [&folder, &folder.join("deep"), &sibling] {
            index.entries.insert(normalized(path), cached_entry(path));
        }
        let changes = index.invalidate(&[PathBuf::from(r"\\?\UNC\SERVER\SHARE\FOLDER")], false);
        assert_eq!(changes.folders.len(), 2);
        assert!(index.entries[&normalized(&sibling)].checked.is_some());
    }

    #[test]
    fn watcher_recreation_preserves_the_pending_reset_notification() {
        let dir = TestDir::new();
        let index = FolderIndex::default();
        let (tx, rx) = std::sync::mpsc::channel();
        *lock(&index.listener) = Some(Arc::new(move |changes| {
            tx.send(changes).unwrap();
        }));
        assert!(index.watch(&dir.0));
        let reset = lock(&index.index)
            .event(Err(notify::Error::generic("lost events")))
            .unwrap();
        lock(&index.notifications)
            .as_ref()
            .unwrap()
            .sender()
            .push(reset);
        assert!(index.watch(&dir.0));
        assert!(rx.recv_timeout(Duration::from_secs(5)).unwrap().reset);
        index.stop();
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
        // Full stale coverage is evicted before a new root is installed.
        // The newly watched root can be trusted without growing the limit.
        lock(&index.index).roots = (0..MAX_WATCHED_ROOTS)
            .map(|n| dir.0.join(format!("other-{n}")))
            .collect();
        scan(&index, &folder, &count);
        scan(&index, &folder, &count);
        assert_eq!(count.get(), 5);
        assert!(lock(&index.index).roots.len() <= MAX_WATCHED_ROOTS);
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
        let settled = || {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let result = index.get(folder.display().to_string());
                let overlapped = result
                    .error
                    .as_deref()
                    .is_some_and(|error| error.contains("changed while it was being checked"));
                if result.contains_encrypted.is_some() || !overlapped {
                    return result;
                }
                assert!(Instant::now() < deadline, "native events did not settle");
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        assert_eq!(settled().contains_encrypted, Some(true));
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
        assert_eq!(settled().contains_encrypted, Some(false));
        index.stop();
    }

    #[test]
    fn native_moves_folder_renames_and_deletions_revalidate_presence_and_reach_the_batch() {
        let dir = TestDir::new();
        let a = dir.0.join("a");
        let b = dir.0.join("b");
        fs::create_dir_all(a.join("deep")).unwrap();
        fs::create_dir_all(b.join("deep")).unwrap();
        let old = a.join("deep/file.fenc");
        let moved = b.join("deep/file.fenc");
        fs::write(&old, b"encrypted").unwrap();
        let index = FolderIndex::default();
        let (tx, rx) = std::sync::mpsc::channel();
        *lock(&index.listener) = Some(Arc::new(move |changes| {
            tx.send(changes).unwrap();
        }));
        let presence = |path: &Path| {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let result = index.get(path.display().to_string());
                if result.contains_encrypted.is_some()
                    || !result
                        .error
                        .as_deref()
                        .is_some_and(|error| error.contains("changed while it was being checked"))
                {
                    return result.contains_encrypted;
                }
                // Delayed native events can overlap a scan, especially when
                // the full suite runs concurrently. Unknown is the correct
                // safe result; it must remain dirty and be checked again.
                assert!(lock(&index.index).entries[&normalized(path)]
                    .checked
                    .is_none());
                assert!(Instant::now() < deadline, "native events did not settle");
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        assert_eq!(presence(&a), Some(true));
        assert_eq!(presence(&b), Some(false));
        assert_eq!(presence(&b.join("deep")), Some(false));
        let dirty = |paths: &[&Path]| {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if paths.iter().all(|path| {
                    lock(&index.index).entries[&normalized(path)]
                        .checked
                        .is_none()
                }) {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "native event failed to invalidate a cached folder"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        let notification_for = |paths: &[&Path]| {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut received = std::collections::BTreeSet::new();
            loop {
                let changes = rx
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .unwrap();
                assert!(!changes.reset, "native watcher unexpectedly lost events");
                received.extend(changes.paths);
                if paths
                    .iter()
                    .all(|path| received.contains(&normalized(path).display().to_string()))
                {
                    return;
                }
            }
        };
        fs::rename(&old, &moved).unwrap();
        dirty(&[&a, &b, &b.join("deep")]);
        assert_eq!(presence(&a), Some(false));
        assert_eq!(presence(&b), Some(true));
        assert_eq!(presence(&b.join("deep")), Some(true));
        notification_for(&[&old, &moved]);

        let renamed = b.join("renamed");
        fs::rename(b.join("deep"), &renamed).unwrap();
        dirty(&[&b, &b.join("deep")]);
        assert_eq!(presence(&b), Some(true));
        assert_eq!(presence(&renamed), Some(true));
        assert_eq!(presence(&b.join("deep")), None);
        notification_for(&[&b.join("deep"), &renamed]);

        fs::remove_file(renamed.join("file.fenc")).unwrap();
        fs::remove_dir(&renamed).unwrap();
        dirty(&[&b, &renamed]);
        assert_eq!(presence(&b), Some(false));
        assert_eq!(presence(&renamed), None);
        assert_eq!(presence(&a), Some(false));
        notification_for(&[&renamed]);
        index.stop();
    }
}
