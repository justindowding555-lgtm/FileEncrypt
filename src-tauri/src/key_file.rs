//! Text key file the window can write and read back.
//!
//! ```text
//! FileEncrypt-Key-v1
//! <32-byte key, standard base64>
//! ```
//!
//! The second line may also be 64 hex characters. Files this app writes
//! always use base64.

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read};
use std::path::Path;

use aegis::aegis256::Aegis256;
use aes_gcm::aead::Generate;
use aes_gcm::{Aes256Gcm, Key};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{self, CryptoError};
use crate::publication::{self, PublishedFile};

const HEADER: &str = "FileEncrypt-Key-v1";
const PROTECTED_HEADER: &str = "FileEncrypt-Key-v2";
const KDF_ROUNDS: u32 = 600_000;
const MAX_KEY_FILE_BYTES: u64 = 4096;

pub fn generate_key() -> Zeroizing<[u8; 32]> {
    let mut generated = Key::<Aes256Gcm>::generate();
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(generated.as_slice());
    Zeroize::zeroize(generated.as_mut_slice());
    key
}

pub fn fingerprint(key: &[u8]) -> String {
    let digest = Sha256::digest(key);
    let mut fingerprint = String::with_capacity(19);
    for (index, byte) in digest[..8].iter().enumerate() {
        if index != 0 && index.is_multiple_of(2) {
            fingerprint.push(' ');
        }
        write!(&mut fingerprint, "{byte:02X}").expect("writing to a String cannot fail");
    }
    fingerprint
}

#[cfg(test)]
pub fn write_key_file(path: &Path, key: &[u8; 32]) -> Result<(), CryptoError> {
    let body = plain_key_text(key);
    crypto::atomic_write(path, body.as_bytes())
}

/// Derive and serialize outside the key-change commit mutex.
pub(crate) fn key_file_bytes(
    key: &[u8; 32],
    passphrase: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let text = match passphrase.filter(|value| !value.is_empty()) {
        Some(value) => protected_key_text(key, value)?,
        None => plain_key_text(key),
    };
    Ok(Zeroizing::new(text.as_bytes().to_vec()))
}

#[cfg(fuzzing)]
pub(crate) fn inspect_protected_format(bytes: &[u8]) {
    if bytes.len() > MAX_KEY_FILE_BYTES as usize {
        return;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    let lines: Vec<_> = text
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if lines.len() == 5 && lines[0] == PROTECTED_HEADER {
        let _ = lines[1]
            .strip_prefix("pbkdf2-sha256:")
            .and_then(|rounds| rounds.parse::<u32>().ok())
            .filter(|rounds| (600_000..=2_000_000).contains(rounds));
        for (text, size) in lines[2..].iter().zip([16, 32, 64]) {
            let _ = STANDARD
                .decode(text)
                .ok()
                .filter(|bytes| bytes.len() == size);
        }
    }
}

fn plain_key_text(key: &[u8; 32]) -> Zeroizing<String> {
    let encoded = Zeroizing::new(STANDARD.encode(key));
    Zeroizing::new(format!("{HEADER}\n{}\n", encoded.as_str()))
}

pub(crate) fn derive_passphrase_key(
    passphrase: &str,
    salt: &[u8; 16],
    rounds: u32,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if passphrase.is_empty() || passphrase.len() > 1024 || !(600_000..=2_000_000).contains(&rounds)
    {
        return Err(CryptoError::InvalidKeyMaterial);
    }
    Ok(pbkdf2_sha256(passphrase.as_bytes(), salt, rounds))
}

fn pbkdf2_sha256(passphrase: &[u8], salt: &[u8], rounds: u32) -> Zeroizing<[u8; 32]> {
    // PBKDF2-HMAC-SHA256, one block for a 32-byte derived key.
    let base = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(passphrase)
        .expect("HMAC accepts any key length");
    let mut mac = base.clone();
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut block = mac.finalize().into_bytes();
    let mut output = Zeroizing::new([0u8; 32]);
    output.copy_from_slice(&block);
    for _ in 1..rounds {
        let mut mac = base.clone();
        mac.update(&block);
        block = mac.finalize().into_bytes();
        for (out, part) in output.iter_mut().zip(block.iter()) {
            *out ^= *part;
        }
    }
    block.as_mut_slice().zeroize();
    output
}

#[cfg(test)]
pub fn write_protected_key_file(
    path: &Path,
    key: &[u8; 32],
    passphrase: &str,
) -> Result<(), CryptoError> {
    let text = protected_key_text(key, passphrase)?;
    crypto::atomic_write(path, text.as_bytes())
}

fn protected_key_text(key: &[u8; 32], passphrase: &str) -> Result<Zeroizing<String>, CryptoError> {
    if passphrase.is_empty() {
        return Err(CryptoError::InvalidKeyFile(
            "enter a passphrase to protect the key".into(),
        ));
    }
    let random = Key::<Aes256Gcm>::generate();
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&random[..16]);
    let nonce_random = Key::<Aes256Gcm>::generate();
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&nonce_random);
    let wrapping = derive_passphrase_key(passphrase, &salt, KDF_ROUNDS)?;
    let mut body = Zeroizing::new(key.to_vec());
    let tag = Aegis256::<32>::new(&wrapping, &nonce)
        .encrypt_in_place(&mut body, PROTECTED_HEADER.as_bytes());
    body.extend_from_slice(&tag);
    let text = Zeroizing::new(format!(
        "{PROTECTED_HEADER}\npbkdf2-sha256:{KDF_ROUNDS}\n{}\n{}\n{}\n",
        STANDARD.encode(salt),
        STANDARD.encode(nonce),
        STANDARD.encode(body.as_slice())
    ));
    Ok(text)
}

/// Keep the recovery key protected for the entire rotation, including deletion.
pub(crate) struct RotationKey {
    file: PublishedFile,
    hash: [u8; 32],
}

impl RotationKey {
    pub(crate) fn check(&self) -> io::Result<()> {
        self.file.check().map_err(|error| {
            io::Error::other(format!(
                "New key file is unavailable at {}: {error}",
                self.file.path.display()
            ))
        })
    }

    pub(crate) fn checked_hash(&self) -> Result<[u8; 32], CryptoError> {
        self.check()?;
        let bytes = read_key_snapshot(&self.file.path)?;
        let actual: [u8; 32] = Sha256::digest(bytes.as_slice()).into();
        self.check()?;
        if actual != self.hash {
            return Err(CryptoError::InvalidKeyFile(
                "new key file changed during rotation".into(),
            ));
        }
        Ok(actual)
    }
}

pub(crate) fn create_rotation_key(
    path: &Path,
    key: &[u8; 32],
    passphrase: Option<&str>,
    callback: Option<&crypto::ProgressCallback<'_>>,
) -> Result<RotationKey, CryptoError> {
    let text = match passphrase.filter(|value| !value.is_empty()) {
        Some(value) => protected_key_text(key, value)?,
        None => plain_key_text(key),
    };
    let hash = Sha256::digest(text.as_bytes()).into();
    // Publication refuses replacement atomically, even if a file appears after preflight.
    let file = publication::write(path, false, callback, |writer| {
        writer.write_all(text.as_bytes())?;
        Ok(())
    })?;
    let saved = RotationKey { file, hash };
    saved.checked_hash()?;
    Ok(saved)
}

#[cfg(test)]
pub fn read_key_file(path: &Path) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    read_key_file_with_passphrase(path, None)
}

pub fn read_key_file_with_passphrase(
    path: &Path,
    passphrase: Option<&str>,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let bytes = read_key_snapshot(path)?;
    parse_key_snapshot(path, &bytes, passphrase)
}

pub(crate) fn read_key_snapshot(path: &Path) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let file = fs::File::open(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            CryptoError::InvalidKeyFile(format!("key file not found: {}", path.display()))
        } else {
            err.into()
        }
    })?;
    if !file.metadata()?.is_file() {
        return Err(CryptoError::NotAFile(format!(
            "not a file: {}",
            path.display()
        )));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_KEY_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err(CryptoError::InvalidKeyFile("key file is too large".into()));
    }
    Ok(bytes)
}

/// Bind sandbox access to the exact file bytes that were validated, including
/// passphrase-protected files, without retaining their passphrase.
#[cfg(test)]
pub(crate) fn checked_file_hash(
    path: &Path,
    key: &[u8; 32],
    passphrase: Option<&str>,
) -> Result<[u8; 32], CryptoError> {
    let bytes = read_key_snapshot(path)?;
    let reopened = parse_key_snapshot(path, &bytes, passphrase)?;
    if reopened.as_slice() != key {
        return Err(CryptoError::InvalidKeyFile(
            "key file changed; load it again".into(),
        ));
    }
    Ok(Sha256::digest(bytes.as_slice()).into())
}
pub(crate) fn parse_key_snapshot(
    path: &Path,
    bytes: &[u8],
    passphrase: Option<&str>,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if bytes.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err(CryptoError::InvalidKeyFile("key file is too large".into()));
    }
    if crate::key_protection::is_recoverable(bytes) {
        return crate::key_protection::open(bytes, passphrase, None);
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| CryptoError::InvalidKeyFile("key file is not valid text".into()))?;
    parse_key_file(path, text, passphrase)
}

pub fn parse_key_material(text: &str) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if text.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err(CryptoError::InvalidKeyMaterial);
    }
    let compact = Zeroizing::new(
        text.trim()
            .trim_start_matches('\u{feff}')
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect::<String>(),
    );
    if compact.is_empty() {
        return Err(CryptoError::InvalidKeyMaterial);
    }
    decode_key_bytes(&compact)
}

fn parse_key_file(
    path: &Path,
    text: &str,
    passphrase: Option<&str>,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let text = text.trim_start_matches('\u{feff}');
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if lines.len() == 5 && lines[0] == PROTECTED_HEADER {
        let passphrase = passphrase
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                CryptoError::InvalidKeyFile("this key file needs its passphrase".into())
            })?;
        let rounds: u32 = lines[1]
            .strip_prefix("pbkdf2-sha256:")
            .and_then(|value| value.parse().ok())
            .ok_or_else(|| CryptoError::InvalidKeyFile("invalid key derivation settings".into()))?;
        let salt = STANDARD
            .decode(lines[2])
            .map_err(|_| CryptoError::InvalidKeyFile("invalid key salt".into()))?;
        let nonce = STANDARD
            .decode(lines[3])
            .map_err(|_| CryptoError::InvalidKeyFile("invalid key nonce".into()))?;
        let mut sealed = Zeroizing::new(
            STANDARD
                .decode(lines[4])
                .map_err(|_| CryptoError::InvalidKeyFile("invalid protected key".into()))?,
        );
        if salt.len() != 16 || nonce.len() != 32 || sealed.len() != 64 {
            return Err(CryptoError::InvalidKeyFile(
                "invalid protected key length".into(),
            ));
        }
        let wrapping =
            derive_passphrase_key(passphrase, salt.as_slice().try_into().unwrap(), rounds)?;
        let mut tag = [0u8; 32];
        tag.copy_from_slice(&sealed[32..]);
        sealed.truncate(32);
        Aegis256::<32>::new(&wrapping, nonce.as_slice().try_into().unwrap())
            .decrypt_in_place(&mut sealed, &tag, PROTECTED_HEADER.as_bytes())
            .map_err(|_| {
                CryptoError::InvalidKeyFile("wrong passphrase or damaged key file".into())
            })?;
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&sealed);
        return Ok(key);
    }
    if lines.len() != 2 || lines[0] != HEADER {
        return Err(CryptoError::InvalidKeyFile(format!(
            "{} is not a FileEncrypt key file. Expected a FileEncrypt-Key-v1 line, then the key",
            path.display()
        )));
    }
    parse_key_material(lines[1]).map_err(|_| {
        CryptoError::InvalidKeyFile(format!(
            "{}: the key line must be 32 bytes in hex or standard base64",
            path.display()
        ))
    })
}

fn decode_key_bytes(compact: &str) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if compact.len() == 64 && compact.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return decode_hex(compact);
    }
    let mut bytes = match STANDARD.decode(compact) {
        Ok(bytes) => bytes,
        Err(_) => match STANDARD_NO_PAD.decode(compact) {
            Ok(bytes) => bytes,
            Err(_) => return Err(CryptoError::InvalidKeyMaterial),
        },
    };
    if bytes.len() != 32 {
        bytes.zeroize();
        return Err(CryptoError::InvalidKeyMaterial);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&bytes);
    bytes.zeroize();
    Ok(key)
}

fn decode_hex(text: &str) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut key = Zeroizing::new([0u8; 32]);
    let bytes = text.as_bytes();
    for index in 0..32 {
        let pair = &bytes[index * 2..index * 2 + 2];
        let encoded = std::str::from_utf8(pair).map_err(|_| CryptoError::InvalidKeyMaterial)?;
        key[index] =
            u8::from_str_radix(encoded, 16).map_err(|_| CryptoError::InvalidKeyMaterial)?;
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir {
        path: std::path::PathBuf,
    }

    impl TempDir {
        fn new() -> Self {
            static N: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "fileencrypt-key-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn rotation_key_refuses_a_destination_created_during_publication() {
        let dir = TempDir::new();
        let path = dir.path.join("new.key");
        let callback = |_| {
            fs::write(&path, b"another application's file")?;
            Ok(())
        };
        assert!(matches!(
            create_rotation_key(&path, &[7; 32], None, Some(&callback)),
            Err(CryptoError::OutputExists(_))
        ));
        assert_eq!(fs::read(&path).unwrap(), b"another application's file");
        assert_eq!(fs::read_dir(&dir.path).unwrap().count(), 1);
    }

    #[test]
    fn rotation_keys_keep_the_hash_of_the_saved_bytes() {
        let dir = TempDir::new();
        for passphrase in [None, Some("rotation passphrase")] {
            let path = dir.path.join(if passphrase.is_some() {
                "protected.key"
            } else {
                "plain.key"
            });
            let key = [7; 32];
            let saved = create_rotation_key(&path, &key, passphrase, None).unwrap();
            assert_eq!(
                saved.checked_hash().unwrap(),
                checked_file_hash(&path, &key, passphrase).unwrap()
            );
            #[cfg(windows)]
            {
                assert!(fs::write(&path, b"changed").is_err());
                assert!(fs::remove_file(&path).is_err());
                assert_eq!(saved.checked_hash().unwrap(), saved.hash);
            }
            #[cfg(not(windows))]
            {
                let bytes = fs::read(&path).unwrap();
                fs::write(&path, vec![b'x'; bytes.len()]).unwrap();
                assert!(saved.checked_hash().is_err());
            }
            drop(saved);
            fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    fn written_key_roundtrips_and_is_not_raw_bytes() {
        let dir = TempDir::new();
        let path = dir.path.join("vault.key");
        let key = generate_key();
        write_key_file(&path, &key).unwrap();
        let loaded = read_key_file(&path).unwrap();
        assert_eq!(loaded.as_slice(), key.as_slice());
        assert_eq!(fingerprint(loaded.as_slice()), fingerprint(key.as_slice()));

        let stored = fs::read(&path).unwrap();
        assert!(!stored.windows(32).any(|window| window == key.as_slice()));
        let text = String::from_utf8(stored).unwrap();
        assert!(text.starts_with("FileEncrypt-Key-v1\n"));

        let replacement = [0x22u8; 32];
        write_key_file(&path, &replacement).unwrap();
        assert_eq!(read_key_file(&path).unwrap().as_slice(), &replacement);
    }

    #[test]
    fn hex_whitespace_and_unpadded_base64_are_accepted() {
        let dir = TempDir::new();
        let path = dir.path.join("hex.key");
        let key = [0xabu8; 32];
        let hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
        fs::write(&path, format!("\u{feff}FileEncrypt-Key-v1\n{hex}\n")).unwrap();
        assert_eq!(read_key_file(&path).unwrap().as_slice(), &key);

        let encoded = Zeroizing::new(STANDARD.encode(key));
        let unpadded = encoded.trim_end_matches('=');
        let spaced = format!("FileEncrypt-Key-v1\n\n{unpadded}\n");
        fs::write(&path, spaced).unwrap();
        assert_eq!(read_key_file(&path).unwrap().as_slice(), &key);

        let parsed = parse_key_material(&format!("  {}  ", encoded.as_str())).unwrap();
        assert_eq!(parsed.as_slice(), &key);
    }

    #[test]
    fn malformed_key_files_are_rejected() {
        let dir = TempDir::new();
        let path = dir.path.join("bad.key");

        fs::write(&path, "nope\n").unwrap();
        assert_matches!(read_key_file(&path), Err(CryptoError::InvalidKeyFile(_)));

        fs::write(&path, "FileEncrypt-Key-v1\nYQ==\n").unwrap();
        assert_matches!(read_key_file(&path), Err(CryptoError::InvalidKeyFile(_)));

        let good = STANDARD.encode([1u8; 32]);
        fs::write(&path, format!("FileEncrypt-Key-v1\n{good}\nextra\n")).unwrap();
        assert_matches!(read_key_file(&path), Err(CryptoError::InvalidKeyFile(_)));

        fs::write(&path, vec![0, 159, 146, 150]).unwrap();
        assert!(read_key_file(&path).is_err());
        assert!(parse_key_material("  ").is_err());
        assert_ne!(fingerprint(&[1u8; 32]), fingerprint(&[2u8; 32]));
    }

    #[test]
    fn protected_key_requires_the_right_passphrase() {
        let dir = TempDir::new();
        let path = dir.path.join("protected.key");
        let key = [0x5a; 32];
        write_protected_key_file(&path, &key, "a long backup passphrase").unwrap();
        assert!(read_key_file(&path).is_err());
        assert!(read_key_file_with_passphrase(&path, Some("wrong passphrase")).is_err());
        assert_eq!(
            read_key_file_with_passphrase(&path, Some("a long backup passphrase"))
                .unwrap()
                .as_slice(),
            &key
        );
        assert!(!fs::read(&path).unwrap().windows(32).any(|part| part == key));
    }

    #[test]
    fn pbkdf2_matches_published_sha256_vector() {
        let derived = pbkdf2_sha256(b"password", b"salt", 1);
        let actual: String = derived.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(
            actual,
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
    }

    #[test]
    fn pbkdf2_matches_independent_openssl_vectors_for_binary_and_long_inputs() {
        // Fixtures independently generated by Python hashlib.pbkdf2_hmac,
        // which uses OpenSSL rather than the application's HMAC loop.
        let long_password = vec![b'p'; 200];
        let binary_salt: Vec<u8> = (0..=255).collect();
        let cases: &[(&[u8], &[u8], u32, &str)] = &[
            (
                b"password",
                b"salt",
                2,
                "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
            ),
            (
                b"password",
                b"salt",
                4096,
                "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
            ),
            (
                b"pass\0word",
                b"sa\0lt",
                4096,
                "89b69d0516f829893c696226650a86878c029ac13ee276509d5ae58b6466a724",
            ),
            (
                &long_password,
                &binary_salt,
                4096,
                "fdaaf54f4cac30e2cb729163744388da8b7e62dee28836be10475e3da4632707",
            ),
            (
                b"",
                b"",
                2,
                "97398411d6aea43a77acef92226ab8278d4db0668bd1d7a76a725f7680ac45c5",
            ),
        ];
        for (password, salt, rounds, expected) in cases {
            let derived = pbkdf2_sha256(password, salt, *rounds);
            let actual: String = derived.iter().map(|byte| format!("{byte:02x}")).collect();
            assert_eq!(actual, *expected);
        }
    }
}
