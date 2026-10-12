//! Background authentication without outputs, deletion, or retained plaintext.
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::Manager;

use crate::commands::{lock, AppState};
use crate::{archive_read, crypto, source::Source};

#[derive(Default)]
pub struct VerificationState {
    pub(crate) work: Mutex<()>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationResult {
    input: String,
    state: &'static str,
    message: String,
    entry_count: usize,
    complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    original_name: Option<String>,
}

fn check(state: &AppState, revision: u64) -> io::Result<()> {
    if state.key_revision.load(Ordering::Acquire) != revision
        || state.emergency_locked.load(Ordering::Acquire)
        || state.shutting_down.load(Ordering::Acquire)
        || state.running.load(Ordering::Acquire)
    {
        return Err(io::Error::new(
            // read_exact retries Interrupted; propagate the pause so foreground
            // jobs can acquire the work lock and release protected file handles.
            io::ErrorKind::WouldBlock,
            "Verification paused.",
        ));
    }
    Ok(())
}

struct CheckedReader<'a> {
    file: &'a mut File,
    state: &'a AppState,
    revision: u64,
    started: Instant,
}
impl Read for CheckedReader<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        check(self.state, self.revision)?;
        if self.started.elapsed() > Duration::from_secs(2) {
            return Err(crate::operation::cancelled(AUTO_BUDGET));
        }
        self.file.read(bytes)
    }
}
impl Seek for CheckedReader<'_> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        check(self.state, self.revision)?;
        if self.started.elapsed() > Duration::from_secs(2) {
            return Err(crate::operation::cancelled(AUTO_BUDGET));
        }
        self.file.seek(position)
    }
}

const AUTO_BUDGET: &str = "Automatic verification reached its 2-second/256-MiB work budget. Open file actions and choose Finish check.";
struct VerificationBudget<'a> {
    state: &'a AppState,
    revision: u64,
    started: Instant,
    remaining: u64,
}
impl Write for VerificationBudget<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        check(self.state, self.revision)?;
        if self.started.elapsed() > Duration::from_secs(2) || bytes.len() as u64 > self.remaining {
            return Err(crate::operation::cancelled(AUTO_BUDGET));
        }
        self.remaining -= bytes.len() as u64;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn authenticate(
    state: &AppState,
    key: &[u8; 32],
    revision: u64,
    path: &Path,
) -> Result<(usize, bool, Option<String>), crypto::CryptoError> {
    check(state, revision)?;
    let mut source = Source::open(path, false)?;
    let started = Instant::now();
    let mut budget = VerificationBudget {
        state,
        revision,
        started,
        remaining: 256 * 1024 * 1024,
    };
    let mut reader = BufReader::new(CheckedReader {
        file: &mut source.file,
        state,
        revision,
        started,
    });
    let result = if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"))
    {
        let entries = archive_read::entries_from_reader(&mut reader)?;
        if entries.is_empty() {
            return Err(crypto::CryptoError::NotAFile(
                "The ZIP contains no encrypted files to verify.".into(),
            ));
        }
        let info = archive_read::inspect_bundle_from_reader(&mut reader, key, &entries)?;
        for entry in &entries {
            check(state, revision)?;
            let mut member = archive_read::entry_reader(&mut reader, entry, None)?;
            crypto::verify_named_reader_with_sink(key, &mut member, &mut budget)?;
        }
        (entries.len(), info.complete, info.name)
    } else {
        let name = crypto::verify_reader(key, path, &mut reader, &mut budget)?;
        (1, true, Some(name))
    };
    drop(reader);
    source.check()?;
    check(state, revision)?;
    Ok(result)
}

fn verify(state: &AppState, revision: u64, paths: Vec<String>) -> Vec<VerificationResult> {
    let key = {
        let _change = lock(&state.key_change);
        if check(state, revision).is_ok() {
            lock(&state.key).clone()
        } else {
            None
        }
    };
    paths.into_iter().map(|input| {
        let result = key.as_ref().map(|key| authenticate(state, key, revision, Path::new(&input)));
        let (status, message, entry_count, complete, original_name) = match result {
            Some(Ok((count, complete, name))) => ("verified", if complete {
                if count == 1 { "Authenticated with the loaded key.".into() }
                else { format!("All {count} files and the ZIP file list authenticated with the loaded key.") }
            } else { format!("All {count} entries authenticated. This older ZIP's complete file list cannot be authenticated.") }, count, complete, name),
            _ if key.is_none() || check(state, revision).is_err() => ("pending", "Waiting to verify with the loaded key.".into(), 0, false, None),
            Some(Err(crypto::CryptoError::Io(error))) if error.to_string() == AUTO_BUDGET => ("deferred", AUTO_BUDGET.into(), 0, false, None),
            Some(Err(crypto::CryptoError::Io(error))) if error.kind() == io::ErrorKind::WouldBlock => ("pending", "Verification paused for another operation.".into(), 0, false, None),
            Some(Err(error)) => ("failed", error.to_string(), 0, false, None),
            None => unreachable!(),
        };
        VerificationResult { input, state: status, message, entry_count, complete, original_name }
    }).collect()
}

#[tauri::command]
pub async fn verify_selected_files(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    key_revision: u64,
    paths: Vec<String>,
) -> Result<Vec<VerificationResult>, String> {
    if window.label() != "main" || paths.is_empty() || paths.len() > 32 {
        return Err("Verify between 1 and 32 selected files from the main window.".into());
    }
    crate::operation::spawn_blocking(app.clone(), move || {
        let verifier = app.state::<VerificationState>();
        let _work = lock(&verifier.work);
        verify(&app.state::<AppState>(), key_revision, paths)
    })
    .await
    .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decoded_verification_budget_stops_expansion_and_obeys_foreground_preemption() {
        let state = AppState::default();
        let mut budget = VerificationBudget {
            state: &state,
            revision: 0,
            started: Instant::now(),
            remaining: 3,
        };
        budget.write_all(b"abc").unwrap();
        assert_eq!(budget.write_all(b"d").unwrap_err().to_string(), AUTO_BUDGET);
        budget.remaining = 10;
        state.running.store(true, Ordering::Release);
        assert_eq!(
            budget.write_all(b"x").unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(budget.remaining, 10);
    }

    use crate::{archive, crypto::JobOptions, test_support::TestDir};
    use std::fs;
    use zeroize::Zeroizing;

    fn loaded() -> AppState {
        let state = AppState::default();
        *lock(&state.key) = Some(Zeroizing::new([42; 32]));
        state.key_revision.store(1, Ordering::Release);
        state
    }

    fn options() -> JobOptions {
        JobOptions {
            overwrite: false,
            remove_original: false,
            key_file: None,
            output_dir: None,
        }
    }

    #[test]
    fn automatic_verification_authenticates_each_file_without_creating_outputs() {
        let dir = TestDir::new();
        let input = dir.0.join("private.txt");
        fs::write(&input, b"private contents").unwrap();
        let encrypted = crypto::encrypt_file(&[42; 32], &input, &options()).unwrap();
        let wrong_key = crypto::encrypt_file(&[43; 32], &input, &options()).unwrap();
        let before = fs::read_dir(&dir.0).unwrap().count();
        let results = verify(
            &loaded(),
            1,
            vec![
                encrypted.display().to_string(),
                wrong_key.display().to_string(),
            ],
        );
        assert_eq!(results[0].state, "verified");
        assert_eq!(results[0].entry_count, 1);
        assert_eq!(results[0].original_name.as_deref(), Some("private.txt"));
        assert_eq!(
            serde_json::to_value(&results[0]).unwrap()["originalName"],
            "private.txt"
        );
        assert_eq!(results[1].state, "failed");
        assert!(results[1].original_name.is_none());
        let mut bytes = fs::read(&encrypted).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(&encrypted, bytes).unwrap();
        let damaged = verify(&loaded(), 1, vec![encrypted.display().to_string()]).remove(0);
        assert_eq!(damaged.state, "failed");
        assert!(damaged.original_name.is_none());
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), before);
        assert_eq!(fs::read(&input).unwrap(), b"private contents");
    }

    #[test]
    fn a_zip_gets_a_checkmark_only_when_every_entry_authenticates() {
        let dir = TestDir::new();
        let inputs: Vec<_> = ["one.txt", "two.txt"]
            .into_iter()
            .map(|name| {
                let input = dir.0.join(name);
                fs::write(&input, name.as_bytes()).unwrap();
                input
            })
            .collect();
        let zip = archive::encrypt_to_zip_with_progress(
            &[42; 32],
            &inputs,
            &options(),
            Some(&dir.0),
            true,
            None,
            None,
        )
        .unwrap();
        let before = fs::read_dir(&dir.0).unwrap().count();
        let state = loaded();
        let result = verify(&state, 1, vec![zip.path.display().to_string()]).remove(0);
        assert_eq!(result.state, "verified");
        assert_eq!(result.entry_count, 2);
        let expected_name = format!("{}.zip", dir.0.file_name().unwrap().to_str().unwrap());
        assert_eq!(
            result.original_name.as_deref(),
            Some(expected_name.as_str())
        );
        assert!(result.complete);
        let entries = archive_read::entries(&zip.path).unwrap();
        let last = &entries[1];
        let mut bytes = fs::read(&zip.path).unwrap();
        bytes[(last.data_offset + last.size - 1) as usize] ^= 1;
        fs::write(&zip.path, bytes).unwrap();
        let damaged = verify(&state, 1, vec![zip.path.display().to_string()]).remove(0);
        assert_eq!(damaged.state, "failed");
        assert!(damaged.original_name.is_none());
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), before);
    }

    #[test]
    fn key_changes_and_foreground_jobs_pause_the_background_checker() {
        let dir = TestDir::new();
        let input = dir.0.join("private.txt");
        fs::write(&input, b"private contents").unwrap();
        let encrypted = crypto::encrypt_file(&[42; 32], &input, &options()).unwrap();
        let state = loaded();
        state.running.store(true, Ordering::Release);
        assert_eq!(
            verify(&state, 1, vec![encrypted.display().to_string()])[0].state,
            "pending"
        );
        state.running.store(false, Ordering::Release);
        state.key_revision.store(2, Ordering::Release);
        assert_eq!(
            verify(&state, 1, vec![encrypted.display().to_string()])[0].state,
            "pending"
        );
        let mut file = File::open(encrypted).unwrap();
        let mut reader = CheckedReader {
            file: &mut file,
            state: &state,
            revision: 2,
            started: Instant::now(),
        };
        assert_eq!(reader.read(&mut [0; 4]).unwrap(), 4);
        state.running.store(true, Ordering::Release);
        assert_eq!(
            reader.read_exact(&mut [0; 4]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}
