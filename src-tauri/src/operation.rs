//! Shared worker ownership and cooperative, non-retrying cancellation.
use crate::commands::{lock, AppState};
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::atomic::Ordering;

pub(crate) fn cancelled(message: &str) -> io::Error {
    // Read::read_exact retries Interrupted indefinitely. A persistent app
    // cancellation must be returned to the caller instead.
    io::Error::new(io::ErrorKind::WouldBlock, message)
}

pub(crate) fn check(state: &AppState, revision: u64) -> io::Result<()> {
    if state.cancelled.load(Ordering::Acquire)
        || state.shutting_down.load(Ordering::Acquire)
        || state.emergency_locked.load(Ordering::Acquire)
        || state.key_revision.load(Ordering::Acquire) != revision
    {
        return Err(cancelled("Operation cancelled or the loaded key changed."));
    }
    Ok(())
}

pub(crate) struct Running<'a>(&'a AppState);
impl<'a> Running<'a> {
    pub(crate) fn begin(state: &'a AppState) -> Result<Self, String> {
        let _change = lock(&state.key_change);
        if state.shutting_down.load(Ordering::Acquire)
            || state.update_preparing.load(Ordering::Acquire)
        {
            return Err("Shutdown is in progress. Wait for cleanup to finish.".into());
        }
        if crate::key_protection::key_operation_active(state)
            || state.running.swap(true, Ordering::AcqRel)
        {
            return Err("An operation is already running.".into());
        }
        state.cancelled.store(false, Ordering::Release);
        Ok(Self(state))
    }
}
impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.running.store(false, Ordering::Release);
        self.0.key_monitor.wake();
    }
}

fn register_worker(state: &AppState) -> bool {
    let _gate = lock(&state.worker_gate);
    if state.shutting_down.load(Ordering::Acquire) || state.update_preparing.load(Ordering::Acquire)
    {
        return false;
    }
    state.active_workers.fetch_add(1, Ordering::AcqRel);
    true
}

pub(crate) struct CheckedReader<R, F> {
    pub(crate) inner: R,
    pub(crate) checkpoint: F,
}
impl<R: Read, F: FnMut() -> io::Result<()>> Read for CheckedReader<R, F> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        (self.checkpoint)()?;
        self.inner.read(bytes)
    }
}
impl<R: Seek, F: FnMut() -> io::Result<()>> Seek for CheckedReader<R, F> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        (self.checkpoint)()?;
        self.inner.seek(position)
    }
}

pub(crate) trait ShutdownResult {
    fn shutdown() -> Self;
}
impl<T> ShutdownResult for Result<T, String> {
    fn shutdown() -> Self {
        Err("Shutdown is in progress. Wait for cleanup to finish.".into())
    }
}
impl<T> ShutdownResult for Vec<T> {
    fn shutdown() -> Self {
        Vec::new()
    }
}
impl ShutdownResult for () {
    fn shutdown() {}
}
impl ShutdownResult for crate::file_picker::PickerWarmup {
    fn shutdown() -> Self {
        Self {
            processed: 0,
            paused: true,
            incomplete: 0,
        }
    }
}

/// Registration and shutdown share a gate: work is either counted before the
/// shutdown request or declined without touching keys, files, or preview data.
pub(crate) fn spawn_blocking<R: Send + ShutdownResult + 'static>(
    app: tauri::AppHandle,
    work: impl FnOnce() -> R + Send + 'static,
) -> tauri::async_runtime::JoinHandle<R> {
    use tauri::Manager;
    if !register_worker(&app.state::<AppState>()) {
        return tauri::async_runtime::spawn_blocking(R::shutdown);
    }
    struct Worker(tauri::AppHandle);
    impl Drop for Worker {
        fn drop(&mut self) {
            self.0
                .state::<AppState>()
                .active_workers
                .fetch_sub(1, Ordering::AcqRel);
        }
    }
    let worker = Worker(app);
    tauri::async_runtime::spawn_blocking(move || {
        let _worker = worker;
        work()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn permanent_cancellation_is_not_retried_by_exact_reads() {
        for prefix in [0, 1, 4] {
            let mut calls = 0;
            let mut reader = CheckedReader {
                inner: io::Cursor::new(vec![0; 32]),
                checkpoint: || {
                    calls += 1;
                    Err(cancelled("cancelled"))
                },
            };
            reader.inner.set_position(prefix);
            assert_eq!(
                reader.read_exact(&mut [0; 16]).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            assert_eq!(calls, 1);
        }
    }

    #[test]
    fn shutdown_closes_worker_admission_and_accounts_for_preexisting_work() {
        let state = AppState::default();
        assert!(register_worker(&state));
        crate::commands::request_shutdown(&state);
        assert!(!register_worker(&state));
        assert_eq!(state.active_workers.load(Ordering::Acquire), 1);
        assert!(!crate::commands::shutdown_ready(&state));
        state.active_workers.fetch_sub(1, Ordering::AcqRel);
        assert!(crate::commands::shutdown_ready(&state));
    }

    #[test]
    fn update_preparation_closes_worker_admission_without_latching_shutdown() {
        let state = AppState::default();
        assert!(register_worker(&state));
        state.update_preparing.store(true, Ordering::Release);
        assert!(!register_worker(&state));
        assert_eq!(state.active_workers.load(Ordering::Acquire), 1);
        assert!(Running::begin(&state).is_err());
        state.update_preparing.store(false, Ordering::Release);
        assert!(register_worker(&state));
        assert!(!state.shutting_down.load(Ordering::Acquire));
    }

    #[test]
    fn a_new_planning_operation_clears_a_previous_job_cancellation() {
        let state = AppState::default();
        state.cancelled.store(true, Ordering::Release);
        let _running = Running::begin(&state).unwrap();
        check(&state, 0).unwrap();
    }
}
