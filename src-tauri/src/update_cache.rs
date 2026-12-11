//! One atomically published package. Cached metadata is untrusted until the
//! updater authenticates both the bytes and their announced version.
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;

use memmap2::{Mmap, MmapOptions};
use tauri_plugin_updater::{Update, Updater};
use tokio::io::AsyncWriteExt;

const MAGIC: &[u8; 8] = b"FEUPD01\0";
const MAX_METADATA: usize = 1024 * 1024;
const MAX_PACKAGE: u64 = 512 * 1024 * 1024;

pub(crate) struct CachedUpdate {
    pub update: Update,
    pub package: Package,
}

/// Tauri verifies and installs a byte slice. A read-only file mapping keeps
/// the backing pages reclaimable instead of allocating a package-sized buffer.
pub(crate) struct Package {
    bytes: Mmap,
    _file: File,
}

impl AsRef<[u8]> for Package {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Package {
    fn from_temporary(staged: TemporaryPackage) -> Result<Self, String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if staged
                .0
                .metadata()
                .map_err(|error| error.to_string())?
                .nlink()
                != 0
            {
                return Err("Could not unlink the temporary update package.".into());
            }
        }
        // Flush the staged file before mapping it, including on Windows where
        // temporary files can otherwise stay dirty in the system cache.
        staged.0.sync_data().map_err(|error| error.to_string())?;
        // SAFETY: tempfile unlinks the Unix file and opens the Windows file
        // with exclusive sharing. Its only handle moves into the read-only map.
        unsafe { Self::map(staged.0, 0) }
    }

    // The caller must ensure the file cannot change until the map is dropped.
    unsafe fn map(file: File, offset: u64) -> Result<Self, String> {
        let len = file
            .metadata()
            .map_err(|error| error.to_string())?
            .len()
            .checked_sub(offset)
            .filter(|len| *len > 0)
            .ok_or("The update package is empty.")?;
        check_download_size(len)?;
        let bytes = unsafe {
            MmapOptions::new()
                .offset(offset)
                .len(len as usize)
                .map(&file)
        }
        .map_err(|error| error.to_string())?;
        #[cfg(unix)]
        let _ = bytes.advise(memmap2::Advice::Sequential);
        Ok(Self { bytes, _file: file })
    }
}

pub(crate) struct TemporaryPackage(File);

pub(crate) fn temporary_package(path: &Path) -> Result<TemporaryPackage, String> {
    let dir = path
        .parent()
        .ok_or("The update cache directory is unavailable.")?;
    fs::create_dir_all(dir).map_err(|error| error.to_string())?;
    tempfile::tempfile_in(dir)
        .map(TemporaryPackage)
        .map_err(|error| error.to_string())
}

fn check_download_size(bytes: u64) -> Result<(), String> {
    if bytes > MAX_PACKAGE {
        return Err("The update package exceeds the 512 MiB download limit.".into());
    }
    Ok(())
}

pub(crate) async fn download(
    update: &Update,
    staged: TemporaryPackage,
    timeout: Duration,
    mut progress: impl FnMut(u64, Option<u64>),
) -> Result<TemporaryPackage, String> {
    use reqwest::header::{HeaderValue, ACCEPT};

    let mut headers = update.headers.clone();
    headers
        .entry(ACCEPT)
        .or_insert(HeaderValue::from_static("application/octet-stream"));
    let mut client = reqwest::Client::builder()
        .user_agent(concat!("FileEncrypt/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .timeout(timeout);
    if update.no_proxy {
        client = client.no_proxy();
    } else if let Some(proxy) = &update.proxy {
        client =
            client.proxy(reqwest::Proxy::all(proxy.as_str()).map_err(|error| error.to_string())?);
    }
    let mut response = client
        .build()
        .map_err(|error| error.to_string())?
        .get(update.download_url.clone())
        .headers(headers)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|error| error.to_string())?;
    let total = response.content_length();
    if let Some(total) = total {
        check_download_size(total)?;
    }

    let mut file = tokio::fs::File::from_std(staged.0);
    let mut downloaded = 0u64;
    while let Some(chunk) = response.chunk().await.map_err(|error| error.to_string())? {
        downloaded = downloaded.saturating_add(chunk.len() as u64);
        check_download_size(downloaded)?;
        file.write_all(&chunk)
            .await
            .map_err(|error| error.to_string())?;
        progress(downloaded, total);
    }
    file.flush().await.map_err(|error| error.to_string())?;
    Ok(TemporaryPackage(file.into_std().await))
}

pub(crate) fn save_download(
    path: &Path,
    updater: &Updater,
    update: Update,
    staged: TemporaryPackage,
) -> Result<CachedUpdate, String> {
    let package = Package::from_temporary(staged)?;
    save(path, updater, &update, package.as_ref())?;
    Ok(CachedUpdate { update, package })
}

fn save(path: &Path, updater: &Updater, update: &Update, bytes: &[u8]) -> Result<(), String> {
    // Restore also enforces signed versions when the development configuration
    // has not opted in. Never persist a package that cannot be restored safely.
    let restored = updater
        .restore_update(update.raw_json.clone())
        .map_err(|error| error.to_string())?
        .ok_or("This package is no longer an update.")?;
    restored.verify(bytes).map_err(|error| error.to_string())?;
    let metadata = serde_json::to_vec(&update.raw_json).map_err(|error| error.to_string())?;
    if metadata.len() > MAX_METADATA || bytes.len() as u64 > MAX_PACKAGE {
        return Err("The downloaded update is too large to save.".into());
    }
    crate::publication::write(path, true, None, |writer| {
        writer.write_all(MAGIC)?;
        writer.write_all(&(metadata.len() as u32).to_le_bytes())?;
        writer.write_all(&metadata)?;
        writer.write_all(bytes)?;
        Ok(())
    })
    .map(|_| ())
    .map_err(|error| error.to_string())
}

pub(crate) fn remove(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Could not remove the downloaded update: {error}")),
    }
}

pub(crate) fn load(path: &Path, updater: &Updater) -> Result<Option<CachedUpdate>, String> {
    let mut file = match crate::file_guard::open_read(path, false) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("Could not read the downloaded update: {error}")),
    };
    let result = (move || {
        let mut header = [0; 12];
        file.read_exact(&mut header)
            .map_err(|error| error.to_string())?;
        if &header[..8] != MAGIC {
            return Err("Invalid saved package header.".to_string());
        }
        let metadata_len = u32::from_le_bytes(header[8..].try_into().unwrap()) as usize;
        if metadata_len > MAX_METADATA {
            return Err("Saved release metadata is too large.".into());
        }
        let mut metadata = vec![0; metadata_len];
        file.read_exact(&mut metadata)
            .map_err(|error| error.to_string())?;
        let raw_json = serde_json::from_slice(&metadata).map_err(|error| error.to_string())?;
        let Some(update) = updater
            .restore_update(raw_json)
            .map_err(|error| error.to_string())?
        else {
            return Ok(None);
        };
        let offset = (header.len() + metadata_len) as u64;
        #[cfg(windows)]
        // SAFETY: open_read denies write and delete sharing, including existing
        // writable mappings. Package keeps that handle open until after unmapping.
        let package = unsafe { Package::map(file, offset)? };
        #[cfg(not(windows))]
        let package = {
            // Unix readers do not prevent another process from truncating a file.
            // Map an unlinked snapshot, then verify and install from that same snapshot.
            let size = file.metadata().map_err(|error| error.to_string())?.len();
            check_download_size(size.saturating_sub(offset))?;
            let mut staged = temporary_package(path)?;
            let copied = io::copy(&mut file.take(MAX_PACKAGE + 1), &mut staged.0)
                .map_err(|error| error.to_string())?;
            check_download_size(copied)?;
            Package::from_temporary(staged)?
        };
        update
            .verify(package.as_ref())
            .map_err(|error| error.to_string())?;
        Ok(Some(CachedUpdate { update, package }))
    })();
    // Failed and obsolete loads have released the read handle before removal.
    match result {
        Ok(Some(cached)) => Ok(Some(cached)),
        Ok(None) => {
            remove(path)?;
            Ok(None)
        }
        Err(error) => {
            remove(path)?;
            Err(format!("The downloaded update could not be verified and was discarded. Download it again. {error}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde_json::json;
    use tauri_plugin_updater::UpdaterExt;

    // Public upstream fixture: throwaway key and the payload `test`, signed for 2.0.0.
    const PUBLIC_KEY: &str = "untrusted comment: minisign public key: A49EF4746FA6E6D7\nRWTX5qZvdPSepDGWg2bz8n6ArQnBMwgQK1geVosorcbLzcunD+KJ+cYe";
    const SIGNATURE: &str = "untrusted comment: signature from tauri secret key\nRUTX5qZvdPSepPF2zsjvP/L/TQtBLRnWRvaq+4omK1UEugtQp/USrGiI1v762sDy3id3aor7bRC9ETyeot6lMHHrWoZ5hjUM1Qc=\ntrusted comment: timestamp:1791649051\tfile:payload\tversion:2.0.0\nDDq2CLOEl5cQmC2eJRHlnZPVViOZsu1CjpPKQoei4A/XBfkDqGO0B+QMrcrHgEQ5qV3mne75tdFWhJpqUXh9AA==";

    #[test]
    fn download_package_limit_keeps_the_boundary() {
        assert!(check_download_size(MAX_PACKAGE - 1).is_ok());
        assert!(check_download_size(MAX_PACKAGE).is_ok());
        assert!(check_download_size(MAX_PACKAGE + 1).is_err());
    }

    fn updater() -> Updater {
        let mut context = tauri::test::mock_context(tauri::test::noop_assets());
        context.config_mut().plugins.0.insert(
            "updater".into(),
            json!({ "pubkey": STANDARD.encode(PUBLIC_KEY) }),
        );
        let app = tauri::test::mock_builder()
            .plugin(tauri_plugin_updater::Builder::new().build())
            .build(context)
            .unwrap();
        app.updater_builder()
            .pubkey(STANDARD.encode(PUBLIC_KEY))
            .target("test-target")
            .executable_path("runtime-path/File.app/Contents/MacOS/File")
            .endpoints(vec!["https://example.invalid/update".parse().unwrap()])
            .unwrap()
            .configure_client(|_| panic!("cached updates must not make network requests"))
            .build()
            .unwrap()
    }

    fn update(updater: &Updater) -> Update {
        updater.restore_update(json!({
            "version": "2.0.0", "notes": "Saved notes",
            "platforms": { "test-target": {
                "url": "https://example.invalid/package", "signature": STANDARD.encode(SIGNATURE)
            }}
        })).unwrap().unwrap()
    }

    #[test]
    fn cached_update_round_trips_offline_and_rejects_modified_bytes() {
        let dir = crate::test_support::TestDir::new();
        let path = dir.0.join("pending-update.bin");
        let updater = updater();
        let update = update(&updater);
        use std::io::Write;

        let mut staged = temporary_package(&path).unwrap();
        staged.0.write_all(b"te").unwrap();
        staged.0.write_all(b"st").unwrap();
        let downloaded = save_download(&path, &updater, update, staged).unwrap();
        assert_eq!(downloaded.package.as_ref(), b"test");
        drop(downloaded);
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
        let cached = load(&path, &updater).unwrap().unwrap();
        assert_eq!(cached.package.as_ref(), b"test");
        assert_eq!(cached.update.version, "2.0.0");
        assert_eq!(cached.update.body.as_deref(), Some("Saved notes"));
        drop(cached);
        let mut package = fs::read(&path).unwrap();
        *package.last_mut().unwrap() ^= 1;
        fs::write(&path, package).unwrap();
        assert!(load(&path, &updater).err().unwrap().contains("discarded"));
        assert!(!path.exists());
    }

    #[test]
    fn cached_metadata_cannot_relabel_an_older_signed_package() {
        let dir = crate::test_support::TestDir::new();
        let path = dir.0.join("pending-update.bin");
        let updater = updater();
        save(&path, &updater, &update(&updater), b"test").unwrap();
        let mut package = fs::read(&path).unwrap();
        let version = package
            .windows(5)
            .position(|bytes| bytes == b"2.0.0")
            .unwrap();
        package[version..version + 5].copy_from_slice(b"9.0.0");
        fs::write(&path, package).unwrap();
        assert!(load(&path, &updater).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn invalid_download_never_replaces_a_previously_saved_package() {
        let dir = crate::test_support::TestDir::new();
        let path = dir.0.join("pending-update.bin");
        let updater = updater();
        let update = update(&updater);
        save(&path, &updater, &update, b"test").unwrap();
        use std::io::Write;

        let mut staged = temporary_package(&path).unwrap();
        staged.0.write_all(b"corrupted").unwrap();
        assert!(save_download(&path, &updater, update, staged).is_err());
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
        let cached = load(&path, &updater).unwrap().unwrap();
        assert_eq!(cached.package.as_ref(), b"test");
    }

    #[test]
    fn obsolete_and_incomplete_caches_are_discarded() {
        let dir = crate::test_support::TestDir::new();
        let path = dir.0.join("pending-update.bin");
        let updater = updater();
        for obsolete in [false, true] {
            save(&path, &updater, &update(&updater), b"test").unwrap();
            let mut package = fs::read(&path).unwrap();
            if obsolete {
                let version = package
                    .windows(5)
                    .position(|bytes| bytes == b"2.0.0")
                    .unwrap();
                package[version..version + 5].copy_from_slice(b"0.0.0");
            } else {
                package.truncate(15);
            }
            fs::write(&path, package).unwrap();
            if obsolete {
                assert!(load(&path, &updater).unwrap().is_none());
            } else {
                assert!(load(&path, &updater).is_err());
            }
            assert!(!path.exists());
            assert!(load(&path, &updater).unwrap().is_none());
        }
    }
}
