//! One bounded notification window; filesystem invalidation stays synchronous.
use std::collections::BTreeSet;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::commands::lock;
use crate::folder_index::Changes;

const WINDOW: Duration = Duration::from_millis(200);
const MAX_ITEMS: usize = 16_384;
const MAX_BYTES: usize = 1024 * 1024;

#[derive(Default)]
struct Batch {
    folders: BTreeSet<String>,
    paths: BTreeSet<String>,
    bytes: usize,
    reset: bool,
}

impl Batch {
    fn add(&mut self, changes: Changes) {
        if self.reset {
            return;
        }
        if changes.reset {
            self.reset();
            return;
        }
        for (items, values) in [
            (&mut self.folders, changes.folders),
            (&mut self.paths, changes.paths),
        ] {
            for value in values {
                let bytes = value.len();
                if items.insert(value) {
                    self.bytes += bytes;
                }
            }
        }
        if self.folders.len() + self.paths.len() > MAX_ITEMS || self.bytes > MAX_BYTES {
            // A reset preserves correctness when a large burst cannot fit in
            // a bounded payload. Raw backend invalidations already happened.
            self.reset();
        }
    }

    fn reset(&mut self) {
        self.folders.clear();
        self.paths.clear();
        self.bytes = 0;
        self.reset = true;
    }

    fn take(&mut self) -> Changes {
        let batch = std::mem::take(self);
        Changes {
            folders: batch.folders.into_iter().collect(),
            paths: batch.paths.into_iter().collect(),
            reset: batch.reset,
        }
    }
}

#[derive(Default)]
struct Pending {
    batch: Batch,
    // Events that arrive after this window has already latched a reset.
    // They must not disappear into that reset: a recreated directory watch
    // reports the lost handle, then has to report files created once the new
    // watch is installed.
    queued: Batch,
    deadline: Option<Instant>,
    queued_deadline: Option<Instant>,
    stopped: bool,
}

#[derive(Default)]
struct Shared {
    pending: Mutex<Pending>,
    ready: Condvar,
}

#[derive(Clone)]
pub(crate) struct NotificationSender(Arc<Shared>, Duration);

impl NotificationSender {
    pub(crate) fn push(&self, changes: Changes) {
        let mut pending = lock(&self.0.pending);
        if pending.stopped {
            return;
        }
        if pending.batch.reset && !changes.reset {
            if pending.queued_deadline.is_none() {
                pending.queued_deadline = Some(Instant::now() + self.1);
            }
            pending.queued.add(changes);
            return;
        }
        pending.batch.add(changes);
        if pending.deadline.is_none() {
            // A fixed window bounds latency even while writes keep arriving.
            // Only the first event wakes the worker; there is no polling loop.
            pending.deadline = Some(Instant::now() + self.1);
            self.0.ready.notify_one();
        }
    }
}

pub(crate) struct NotificationDebouncer {
    sender: NotificationSender,
    worker: Option<JoinHandle<()>>,
}

impl NotificationDebouncer {
    pub(crate) fn new(listener: Arc<dyn Fn(Changes) + Send + Sync>) -> std::io::Result<Self> {
        Self::with_window(listener, WINDOW)
    }

    fn with_window(
        listener: Arc<dyn Fn(Changes) + Send + Sync>,
        window: Duration,
    ) -> std::io::Result<Self> {
        let shared = Arc::new(Shared::default());
        let sender = NotificationSender(shared.clone(), window);
        let worker = thread::Builder::new()
            .name("folder-notifications".into())
            .spawn(move || {
                let mut pending = lock(&shared.pending);
                loop {
                    if pending.stopped {
                        break;
                    }
                    match pending.deadline {
                        None => {
                            pending = shared
                                .ready
                                .wait(pending)
                                .unwrap_or_else(|e| e.into_inner());
                        }
                        Some(deadline) if deadline > Instant::now() => {
                            let wait = deadline.saturating_duration_since(Instant::now());
                            pending = shared
                                .ready
                                .wait_timeout(pending, wait)
                                .unwrap_or_else(|e| e.into_inner())
                                .0;
                        }
                        Some(_) => {
                            let changes = pending.batch.take();
                            pending.deadline = None;
                            if pending.queued_deadline.is_some() {
                                pending.batch = std::mem::take(&mut pending.queued);
                                pending.deadline = pending.queued_deadline.take();
                            }
                            drop(pending);
                            listener(changes);
                            pending = lock(&shared.pending);
                        }
                    }
                }
            })?;
        Ok(Self {
            sender,
            worker: Some(worker),
        })
    }

    pub(crate) fn sender(&self) -> NotificationSender {
        self.sender.clone()
    }
}

impl Drop for NotificationDebouncer {
    fn drop(&mut self) {
        lock(&self.sender.0.pending).stopped = true;
        self.sender.0.ready.notify_one();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn changes(folders: &[&str], paths: &[&str], reset: bool) -> Changes {
        Changes {
            folders: folders.iter().map(|s| s.to_string()).collect(),
            paths: paths.iter().map(|s| s.to_string()).collect(),
            reset,
        }
    }

    #[test]
    fn batch_keeps_both_rename_paths_and_transient_changes_without_duplicates() {
        let mut batch = Batch::default();
        batch.add(changes(&["a", "b"], &["a/old", "b/new"], false));
        batch.add(changes(&["a"], &["a/old", "a/temporary"], false));
        let output = batch.take();
        assert_eq!(output.folders, ["a", "b"]);
        assert_eq!(output.paths, ["a/old", "a/temporary", "b/new"]);
        assert!(!output.reset);
    }

    #[test]
    fn explicit_reset_and_payload_overflow_cannot_drop_refreshes() {
        let mut batch = Batch::default();
        batch.add(changes(&["a"], &["old"], false));
        batch.add(changes(&[], &[], true));
        batch.add(changes(&["b"], &["new"], false));
        let reset = batch.take();
        assert!(reset.reset && reset.paths.is_empty() && reset.folders.is_empty());
        batch.add(Changes {
            folders: vec![],
            paths: (0..=MAX_ITEMS).map(|n| n.to_string()).collect(),
            reset: false,
        });
        assert!(batch.take().reset);
        batch.add(changes(&[], &[&"x".repeat(MAX_BYTES + 1)], false));
        assert!(batch.take().reset);
    }

    #[test]
    fn events_after_a_reset_are_delivered_in_the_next_batch() {
        let (tx, rx) = mpsc::channel();
        let debouncer = NotificationDebouncer::with_window(
            Arc::new(move |changes| tx.send(changes).unwrap()),
            Duration::from_millis(30),
        )
        .unwrap();
        let sender = debouncer.sender();
        sender.push(changes(&[], &[], true));
        sender.push(changes(&[], &["second.txt"], false));
        let reset = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(reset.reset && reset.paths.is_empty() && reset.folders.is_empty());
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap().paths,
            ["second.txt"]
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn deadline_is_not_extended_and_callback_can_queue_the_next_batch() {
        let (tx, rx) = mpsc::channel();
        let sender_slot = Arc::new(Mutex::new(None::<NotificationSender>));
        let callback_slot = sender_slot.clone();
        let debouncer = NotificationDebouncer::with_window(
            Arc::new(move |changes| {
                if changes.paths == ["first", "second"] {
                    lock(&callback_slot)
                        .as_ref()
                        .unwrap()
                        .push(super::tests::changes(&[], &["next"], false));
                }
                tx.send(changes).unwrap();
            }),
            Duration::from_millis(30),
        )
        .unwrap();
        let sender = debouncer.sender();
        *lock(&sender_slot) = Some(sender.clone());
        sender.push(changes(&[], &["first"], false));
        let deadline = lock(&sender.0.pending).deadline;
        sender.push(changes(&[], &["second"], false));
        assert_eq!(lock(&sender.0.pending).deadline, deadline);
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap().paths,
            ["first", "second"]
        );
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap().paths,
            ["next"]
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn stopping_cancels_pending_work_and_wakes_an_idle_worker() {
        let (tx, rx) = mpsc::channel();
        let debouncer = NotificationDebouncer::new(Arc::new(move |changes| {
            tx.send(changes).unwrap();
        }))
        .unwrap();
        let sender = debouncer.sender();
        sender.push(changes(&[], &["pending"], false));
        drop(debouncer);
        sender.push(changes(&[], &["after-stop"], false));
        assert!(rx.try_recv().is_err());
        drop(NotificationDebouncer::new(Arc::new(|_| panic!("idle notification"))).unwrap());
    }
}
