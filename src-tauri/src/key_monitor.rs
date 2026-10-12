//! Event wakeups supplement key validation; notifications never authorize access.
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use notify::{Config, RecommendedWatcher, RecursiveMode, Watcher};
use tauri::{Emitter, Manager};

use crate::commands::{self, lock};

const FALLBACK: Duration = Duration::from_secs(1);
const RETRIES: [Duration; 4] = [
    Duration::from_millis(100),
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_secs(1),
];

#[derive(Default)]
struct Events {
    changed: bool,
    volume: bool,
    directory: bool,
    watch_lost: bool,
    stopped: bool,
}

impl Events {
    fn pending(&self) -> bool {
        self.changed || self.volume || self.directory || self.watch_lost || self.stopped
    }

    fn external(&self) -> bool {
        self.volume || self.directory || self.watch_lost
    }
}

#[derive(Default)]
pub(crate) struct Signal {
    pending: Mutex<Events>,
    ready: Condvar,
    notifications_active: AtomicBool,
}

impl Signal {
    pub(crate) fn wake(&self) {
        lock(&self.pending).changed = true;
        self.ready.notify_one();
    }

    #[cfg(any(windows, test))]
    fn volume(&self) {
        lock(&self.pending).volume = true;
        self.ready.notify_one();
    }

    fn directory(&self, lost: bool) {
        let mut pending = lock(&self.pending);
        pending.directory = true;
        pending.watch_lost |= lost;
        self.ready.notify_one();
    }

    pub(crate) fn stop(&self) {
        lock(&self.pending).stopped = true;
        self.ready.notify_one();
    }

    pub(crate) fn notifications_active(&self) -> bool {
        self.notifications_active.load(Ordering::Acquire)
    }

    fn set_notifications_active(&self, active: bool) -> bool {
        self.notifications_active.swap(active, Ordering::AcqRel) != active
    }

    fn wait(&self, deadline: Option<Instant>) -> Events {
        let mut pending = lock(&self.pending);
        while !pending.pending() {
            pending = match deadline {
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    self.ready
                        .wait_timeout(pending, remaining)
                        .unwrap_or_else(|error| error.into_inner())
                        .0
                }
                None => self
                    .ready
                    .wait(pending)
                    .unwrap_or_else(|error| error.into_inner()),
            };
        }
        let stopped = pending.stopped;
        let events = std::mem::take(&mut *pending);
        // Shutdown remains latched, even if another waiter or callback wakes.
        pending.stopped = stopped;
        events
    }
}

pub(crate) struct Settings {
    pub path: Option<PathBuf>,
    pub revision: u64,
    pub waiting: bool,
    pub armed: bool,
    pub sandbox_active: bool,
}

impl Settings {
    fn interval(&self) -> Option<Duration> {
        if self.armed {
            Some(Duration::from_millis(250))
        } else if self.sandbox_active {
            Some(Duration::from_millis(500))
        } else if self.path.is_none() {
            None
        } else {
            // Arrival can precede a readable mount, and directory watches can
            // disappear silently. Keep recovery checks fast after retries end;
            // notifications supplement this fallback rather than replace it.
            Some(FALLBACK)
        }
    }
}

#[derive(Default)]
struct Schedule {
    interval: Option<Duration>,
    periodic: Option<Instant>,
    retry: Option<(Instant, usize)>,
}

impl Schedule {
    fn update(&mut self, now: Instant, interval: Option<Duration>, waiting: bool, external: bool) {
        if self.interval != interval || self.periodic.is_some_and(|deadline| deadline <= now) {
            self.interval = interval;
            self.periodic = interval.map(|interval| now + interval);
        }
        // Events must not keep pushing a security heartbeat into the future.
        if !waiting {
            self.retry = None;
        } else if self.retry.is_some_and(|(deadline, _)| deadline <= now) {
            let index = self.retry.unwrap().1 + 1;
            self.retry = RETRIES.get(index).map(|delay| (now + *delay, index));
        } else if external && self.retry.is_none() {
            self.retry = Some((now + RETRIES[0], 0));
        }
    }

    fn deadline(&self) -> Option<Instant> {
        match (self.periodic, self.retry.map(|(deadline, _)| deadline)) {
            (Some(left), Some(right)) => Some(left.min(right)),
            (left, right) => left.or(right),
        }
    }
}

#[derive(Default)]
struct ParentWatch {
    path: Option<PathBuf>,
    revision: u64,
    watcher: Option<RecommendedWatcher>,
    local_volume: bool,
    volume_absent: bool,
}

impl ParentWatch {
    fn bind(&mut self, settings: &Settings, signal: &Arc<Signal>, reset: bool) {
        let new_path = self.path != settings.path;
        if !new_path && self.revision == settings.revision && self.watcher.is_some() && !reset {
            return;
        }
        self.watcher = None;
        if new_path {
            self.local_volume = false;
        }
        self.path.clone_from(&settings.path);
        self.revision = settings.revision;
        self.volume_absent = false;
        let Some(path) = &self.path else { return };
        if let Some(local) = local_volume(path) {
            self.local_volume = local;
        } else {
            // Retain known local coverage when that same drive disappears.
            self.volume_absent = self.local_volume;
        }
        let Some(parent) = path.parent() else { return };
        let target = path.clone();
        let watched_parent = parent.to_path_buf();
        let callback = signal.clone();
        let Ok(mut watcher) = RecommendedWatcher::new(
            move |event: notify::Result<notify::Event>| match event {
                Err(_) => callback.directory(true),
                Ok(event) if key_event(&event, &target, &watched_parent) => {
                    callback.directory(event.need_rescan());
                }
                _ => {}
            },
            Config::default().with_follow_symlinks(false),
        ) else {
            return;
        };
        if watcher.watch(parent, RecursiveMode::NonRecursive).is_ok() {
            self.watcher = Some(watcher);
        }
    }

    fn covered(&self, native: bool) -> bool {
        native
            && self.path.is_some()
            && self.local_volume
            && (self.watcher.is_some() || self.volume_absent)
    }
}

fn key_event(event: &notify::Event, key: &std::path::Path, parent: &std::path::Path) -> bool {
    use notify::event::{MetadataKind, ModifyKind};
    // Some platforms report our own validation reads. Never feed these back
    // into another read; rescan flags still take precedence over event kinds.
    event.need_rescan()
        || (!matches!(
            event.kind,
            notify::EventKind::Access(_)
                | notify::EventKind::Modify(ModifyKind::Metadata(MetadataKind::AccessTime))
        ) && event
            .paths
            .iter()
            .any(|path| same_path(path, key) || same_path(path, parent)))
}

#[cfg(windows)]
fn local_volume(path: &std::path::Path) -> Option<bool> {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    use windows_sys::Win32::System::WindowsProgramming::{
        DRIVE_FIXED, DRIVE_NO_ROOT_DIR, DRIVE_REMOVABLE,
    };
    let text = path.as_os_str().to_string_lossy();
    let bytes = text.as_bytes();
    // UNC, mapped network drives, and unusual path forms retain fast fallback.
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || !matches!(bytes[2], b'\\' | b'/')
    {
        return Some(false);
    }
    let root = [bytes[0] as u16, b':' as u16, b'\\' as u16, 0];
    // SAFETY: root is a terminated UTF-16 drive-root string.
    match unsafe { GetDriveTypeW(root.as_ptr()) } {
        DRIVE_FIXED | DRIVE_REMOVABLE => Some(true),
        DRIVE_NO_ROOT_DIR => None,
        _ => Some(false),
    }
}

#[cfg(not(windows))]
fn local_volume(_: &std::path::Path) -> Option<bool> {
    Some(false)
}

#[cfg(windows)]
pub(crate) fn same_path(left: &std::path::Path, right: &std::path::Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Globalization::{CompareStringOrdinal, CSTR_EQUAL};
    let normalize = |path: &std::path::Path| {
        path.as_os_str()
            .encode_wide()
            .map(|unit| {
                if unit == b'/' as u16 {
                    b'\\' as u16
                } else {
                    unit
                }
            })
            .collect::<Vec<_>>()
    };
    let left = normalize(left);
    let right = normalize(right);
    let (Ok(left_len), Ok(right_len)) = (i32::try_from(left.len()), i32::try_from(right.len()))
    else {
        return false;
    };
    // SAFETY: both buffers are valid for the explicit lengths; no terminator is required.
    unsafe {
        CompareStringOrdinal(left.as_ptr(), left_len, right.as_ptr(), right_len, 1) == CSTR_EQUAL
    }
}

#[cfg(not(windows))]
pub(crate) fn same_path(left: &std::path::Path, right: &std::path::Path) -> bool {
    left == right
}

#[cfg(windows)]
mod windows {
    use super::Signal;
    use std::ffi::c_void;
    use std::sync::Arc;
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        CM_Register_Notification, CM_Unregister_Notification, CM_NOTIFY_ACTION,
        CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL, CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL,
        CM_NOTIFY_EVENT_DATA, CM_NOTIFY_FILTER, CM_NOTIFY_FILTER_0_0,
        CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE, CR_SUCCESS, HCMNOTIFICATION,
    };
    use windows_sys::Win32::System::Ioctl::GUID_DEVINTERFACE_VOLUME;

    pub(super) struct Registration {
        handle: HCMNOTIFICATION,
        context: Option<Arc<Signal>>,
    }

    unsafe extern "system" fn callback(
        _: HCMNOTIFICATION,
        context: *const c_void,
        action: CM_NOTIFY_ACTION,
        _: *const CM_NOTIFY_EVENT_DATA,
        _: u32,
    ) -> u32 {
        if !context.is_null()
            && matches!(
                action,
                CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL | CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL
            )
        {
            // SAFETY: the Arc allocation remains alive until unregister finishes all callbacks.
            let signal = unsafe { &*context.cast::<Signal>() };
            signal.volume();
        }
        0 // ERROR_SUCCESS; notifications only wake a worker and never perform I/O.
    }

    impl Registration {
        pub(super) fn new(signal: Arc<Signal>) -> Option<Self> {
            let mut filter = CM_NOTIFY_FILTER {
                cbSize: std::mem::size_of::<CM_NOTIFY_FILTER>() as u32,
                FilterType: CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE,
                ..Default::default()
            };
            filter.u.DeviceInterface = CM_NOTIFY_FILTER_0_0 {
                ClassGuid: GUID_DEVINTERFACE_VOLUME,
            };
            let context = signal;
            let mut handle = std::ptr::null_mut();
            // SAFETY: filter/context are valid; context's allocation stays stable on success.
            let result = unsafe {
                CM_Register_Notification(
                    &filter,
                    Arc::as_ptr(&context).cast(),
                    Some(callback),
                    &mut handle,
                )
            };
            if result == CR_SUCCESS {
                Some(Self {
                    handle,
                    context: Some(context),
                })
            } else {
                None
            }
        }
    }

    impl Drop for Registration {
        fn drop(&mut self) {
            // SAFETY: called by the worker, never from a callback. Unregister waits
            // for callbacks before their context may be released.
            let result = unsafe { CM_Unregister_Notification(self.handle) };
            if result != CR_SUCCESS {
                // A failed unregister cannot authorize freeing a live callback context.
                if let Some(context) = self.context.take() {
                    std::mem::forget(context);
                }
            }
        }
    }
}

pub(crate) fn start(app: tauri::AppHandle) {
    std::thread::spawn(move || {
        let signal = app.state::<commands::AppState>().key_monitor.clone();
        #[cfg(windows)]
        let registration = windows::Registration::new(signal.clone());
        #[cfg(windows)]
        let native = registration.is_some();
        #[cfg(not(windows))]
        let native = false;
        let mut watch = ParentWatch::default();
        let mut schedule = Schedule::default();
        let mut events = Events {
            changed: true,
            ..Default::default()
        };
        loop {
            if events.stopped || app.get_webview_window("main").is_none() {
                break;
            }
            let state = app.state::<commands::AppState>();
            let before = commands::key_monitor_settings(&state);
            watch.bind(&before, &signal, events.volume || events.watch_lost);
            // Always re-open and authenticate after a notification. Initial checks
            // also cover existing volumes and changes while a watch was being bound.
            let changed = commands::refresh_key_file(&state);
            let after = commands::key_monitor_settings(&state);
            watch.bind(&after, &signal, false);
            let coverage_changed = signal.set_notifications_active(watch.covered(native));
            if changed || coverage_changed || events.external() {
                crate::sandbox::close_invalid_previews(&app);
                let _ = app.emit("key-status-changed", commands::status(&state));
            }
            schedule.update(
                Instant::now(),
                after.interval(),
                after.waiting,
                events.external(),
            );
            events = signal.wait(schedule.deadline());
        }
        signal.set_notifications_active(false);
        // Watch handles and the native registration are dropped on this worker.
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings {
            path: Some("F:/saved.key".into()),
            revision: 1,
            waiting: true,
            armed: false,
            sandbox_active: false,
        }
    }

    #[test]
    fn recovery_keeps_a_fast_fallback_without_weakening_security_intervals() {
        let mut settings = settings();
        assert_eq!(settings.interval(), Some(Duration::from_secs(1)));
        settings.sandbox_active = true;
        assert_eq!(settings.interval(), Some(Duration::from_millis(500)));
        settings.armed = true;
        assert_eq!(settings.interval(), Some(Duration::from_millis(250)));
        settings.armed = false;
        settings.sandbox_active = false;
        settings.waiting = false;
        assert_eq!(settings.interval(), Some(Duration::from_secs(1)));
        settings.path = None;
        assert_eq!(settings.interval(), None);
    }

    #[test]
    fn queued_notifications_are_not_lost_and_shutdown_stays_latched() {
        let signal = Signal::default();
        signal.wake();
        signal.volume();
        signal.directory(true);
        signal.directory(false);
        let events = signal.wait(None);
        assert!(events.changed && events.volume && events.directory && events.watch_lost);
        assert!(!signal.wait(Some(Instant::now())).pending());
        signal.stop();
        assert!(signal.wait(None).stopped);
        assert!(signal.wait(None).stopped);
    }

    #[test]
    fn event_bursts_cannot_postpone_a_sandbox_heartbeat() {
        let now = Instant::now();
        let mut schedule = Schedule::default();
        let interval = Some(Duration::from_millis(500));
        schedule.update(now, interval, false, false);
        for millis in [100, 200, 490] {
            schedule.update(now + Duration::from_millis(millis), interval, false, true);
            assert_eq!(schedule.deadline(), Some(now + Duration::from_millis(500)));
        }
        schedule.update(now + Duration::from_millis(500), interval, false, false);
        assert_eq!(schedule.deadline(), Some(now + Duration::from_secs(1)));
    }

    #[test]
    fn arrival_retries_are_bounded_and_do_not_restart_on_state_wakeups() {
        let now = Instant::now();
        let mut schedule = Schedule::default();
        let interval = settings().interval();
        schedule.update(now, interval, true, true);
        // The periodic check at 1,000 ms runs between arrival retries.
        for millis in [100, 350, 850, 1000, 1850] {
            let elapsed = Duration::from_millis(millis);
            assert_eq!(schedule.deadline(), Some(now + elapsed));
            schedule.update(now + elapsed, interval, true, false);
        }
        assert!(schedule.retry.is_none());
        assert_eq!(schedule.deadline(), Some(now + Duration::from_secs(2)));
        schedule.update(now + Duration::from_secs(2), interval, true, false);
        assert!(schedule.retry.is_none());
        assert_eq!(schedule.deadline(), Some(now + Duration::from_secs(3)));
    }

    #[test]
    fn delayed_mount_and_missing_arrival_recover_on_the_fast_fallback() {
        let now = Instant::now();
        for arrival in [true, false] {
            for readable_at in [Duration::from_secs(2), Duration::from_millis(5200)] {
                let mut schedule = Schedule::default();
                let interval = settings().interval();
                schedule.update(now, interval, true, arrival);
                let detected_at = loop {
                    let check_at = schedule.deadline().unwrap();
                    if check_at >= now + readable_at {
                        break check_at.duration_since(now);
                    }
                    schedule.update(check_at, interval, true, false);
                };
                assert!(detected_at - readable_at <= Duration::from_secs(1));
                assert_eq!(
                    detected_at,
                    if readable_at == Duration::from_secs(2) {
                        Duration::from_secs(2)
                    } else {
                        Duration::from_secs(6)
                    }
                );
            }
        }
    }

    #[test]
    fn successfully_loading_or_unloading_cancels_arrival_retries() {
        let now = Instant::now();
        let mut schedule = Schedule::default();
        schedule.update(now, Some(FALLBACK), true, true);
        schedule.update(now, Some(FALLBACK), false, false);
        assert!(schedule.retry.is_none());
        schedule.update(now, None, false, false);
        assert_eq!(schedule.deadline(), None);
    }

    #[test]
    fn parent_watch_detects_creation_and_atomic_replacement_of_a_missing_key() {
        let directory = crate::test_support::TestDir::new();
        let path = directory.0.join("saved.key");
        let signal = Arc::new(Signal::default());
        let mut settings = settings();
        settings.path = Some(path.clone());
        let mut watch = ParentWatch::default();
        watch.bind(&settings, &signal, false);
        assert!(watch.watcher.is_some());
        std::fs::write(&path, b"first generated key").unwrap();
        assert!(
            signal
                .wait(Some(Instant::now() + Duration::from_secs(3)))
                .directory
        );
        // A new callback channel excludes late events from the initial write.
        let replacement_signal = Arc::new(Signal::default());
        watch.bind(&settings, &replacement_signal, true);
        crate::crypto::atomic_write(&path, b"second generated key").unwrap();
        assert!(
            replacement_signal
                .wait(Some(Instant::now() + Duration::from_secs(3)))
                .directory
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"second generated key");
    }

    #[test]
    fn validation_reads_and_unrelated_sibling_changes_cannot_create_a_wakeup_loop() {
        use notify::event::{AccessKind, MetadataKind, ModifyKind, RenameMode};
        let key = std::path::Path::new("F:/keys/saved.key");
        let parent = key.parent().unwrap();
        for kind in [
            notify::EventKind::Access(AccessKind::Any),
            notify::EventKind::Modify(ModifyKind::Metadata(MetadataKind::AccessTime)),
        ] {
            assert!(!key_event(
                &notify::Event::new(kind).add_path(key.to_path_buf()),
                key,
                parent
            ));
        }
        let rename = notify::Event::new(notify::EventKind::Modify(ModifyKind::Name(
            RenameMode::Both,
        )));
        assert!(key_event(
            &rename
                .clone()
                .add_path(parent.join("temporary.key"))
                .add_path(key.to_path_buf()),
            key,
            parent
        ));
        assert!(!key_event(
            &rename.add_path(parent.join("unrelated.txt")),
            key,
            parent
        ));
    }

    #[cfg(windows)]
    #[test]
    fn native_volume_registration_releases_its_callback_context() {
        let signal = Arc::new(Signal::default());
        let registration = windows::Registration::new(signal.clone())
            .expect("Windows volume notification registration should succeed");
        assert_eq!(Arc::strong_count(&signal), 2);
        drop(registration);
        assert_eq!(Arc::strong_count(&signal), 1);
    }

    #[cfg(windows)]
    #[test]
    fn windows_notification_paths_match_unicode_case_and_slash_variants() {
        assert!(same_path(
            std::path::Path::new("f:/Keys/Clé.KEY"),
            std::path::Path::new("F:\\keys\\CLÉ.key")
        ));
        assert!(!same_path(
            std::path::Path::new("F:/keys/other.key"),
            std::path::Path::new("F:/keys/saved.key")
        ));
    }
}
