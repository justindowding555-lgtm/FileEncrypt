//! One atomically published package. Cached metadata is untrusted until the
//! updater authenticates both the bytes and their announced version.
use std::fs;
use std::io::{self, Read};
use std::path::Path;

use tauri_plugin_updater::{Update, Updater};

const MAGIC: &[u8; 8] = b"FEUPD01\0";
const MAX_METADATA: usize = 1024 * 1024;
const MAX_PACKAGE: u64 = 512 * 1024 * 1024;

pub(crate) struct CachedUpdate {
    pub update: Update,
    pub bytes: Vec<u8>,
}

pub(crate) fn save(
    path: &Path,
    updater: &Updater,
    update: &Update,
    bytes: &[u8],
) -> Result<(), String> {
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
    let mut package = Vec::with_capacity(12 + metadata.len() + bytes.len());
    package.extend_from_slice(MAGIC);
    package.extend_from_slice(&(metadata.len() as u32).to_le_bytes());
    package.extend_from_slice(&metadata);
    package.extend_from_slice(bytes);
    fs::create_dir_all(
        path.parent()
            .ok_or("The update cache directory is unavailable.")?,
    )
    .map_err(|error| error.to_string())?;
    crate::crypto::atomic_write(path, &package).map_err(|error| error.to_string())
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
    let result = (|| {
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
        let mut bytes = Vec::new();
        file.by_ref()
            .take(MAX_PACKAGE + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| error.to_string())?;
        if bytes.len() as u64 > MAX_PACKAGE {
            return Err("Saved package is too large.".into());
        }
        update.verify(&bytes).map_err(|error| error.to_string())?;
        Ok(Some(CachedUpdate { update, bytes }))
    })();
    // Close the read handle before removing an obsolete or damaged cache on Windows.
    drop(file);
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
        save(&path, &updater, &update, b"test").unwrap();
        let cached = load(&path, &updater).unwrap().unwrap();
        assert_eq!(cached.bytes, b"test");
        assert_eq!(cached.update.version, "2.0.0");
        assert_eq!(cached.update.body.as_deref(), Some("Saved notes"));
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
        assert!(save(&path, &updater, &update, b"corrupted").is_err());
        assert_eq!(load(&path, &updater).unwrap().unwrap().bytes, b"test");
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
