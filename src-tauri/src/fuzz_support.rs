//! Bounded, in-memory format probes. Compiled only by cargo-fuzz (`cfg(fuzzing)`).
//! No filesystem writes, UI, production keys, or expensive password derivation.

use std::io::{self, Cursor, Read};
use std::path::Path;

const MAX_INPUT: usize = 256 * 1024;
const TEST_KEY: [u8; 32] = [0x53; 32];

pub fn encrypted_formats(bytes: &[u8]) {
    let bytes = &bytes[..bytes.len().min(MAX_INPUT)];
    let _ = crate::crypto::encrypted_header(&mut Cursor::new(bytes));
    let _ = crate::crypto::inspect_named_reader(&TEST_KEY, &mut Cursor::new(bytes));
    let _ = crate::crypto::verify_reader(
        &TEST_KEY,
        Path::new("fuzz.fenc"),
        &mut Cursor::new(bytes),
        &mut io::sink(),
    );
}

pub fn key_formats(bytes: &[u8]) {
    let bytes = &bytes[..bytes.len().min(4096)];
    crate::key_file::inspect_protected_format(bytes);
    crate::key_protection::inspect_access_bytes(bytes);
    let _ = crate::key_file::parse_key_snapshot(Path::new("fuzz.key"), bytes, None);
    // Recovery authenticates the v3 slot without invoking PBKDF2.
    let _ = crate::key_protection::open(
        bytes,
        None,
        Some("FE-R1-5353535353535353535353535353535353535353535353535353535353535353"),
    );
}

pub fn authenticated_metadata(bytes: &[u8]) {
    let bytes = &bytes[..bytes.len().min(8192)];
    if bytes.len() < 3 {
        return;
    }
    let name_len = usize::from(bytes[1]).min(bytes.len() - 2);
    let name = String::from_utf8_lossy(&bytes[2..2 + name_len]);
    // Deliberately authenticate invalid paths and arbitrary compressed streams:
    // ordinary random ciphertext rarely reaches post-authentication validation.
    let body = &bytes[2 + name_len..];
    let declared = u64::from(bytes[2]) * 256; // <= 65,280 decoded bytes.
    if let Ok(ciphertext) =
        crate::crypto::fuzz_authenticated_named(&TEST_KEY, &name, body, bytes[0] & 1 != 0, declared)
    {
        encrypted_formats(&ciphertext);
        cancellation(&ciphertext);
    }
}

pub fn cancellation(bytes: &[u8]) {
    let bytes = &bytes[..bytes.len().min(MAX_INPUT)];
    struct CancelReader<'a> {
        bytes: &'a [u8],
        offset: usize,
        cancel_at: usize,
        calls: usize,
    }
    impl Read for CancelReader<'_> {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            assert!(
                self.calls <= MAX_INPUT + 2,
                "Cancellation/read loop exceeded its bound"
            );
            if self.offset >= self.cancel_at {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "operation cancelled",
                ));
            }
            let count = output
                .len()
                .min(3)
                .min(self.cancel_at - self.offset)
                .min(self.bytes.len() - self.offset);
            output[..count].copy_from_slice(&self.bytes[self.offset..self.offset + count]);
            self.offset += count;
            Ok(count)
        }
    }
    for cancel_at in [0, 1, 5, 129, 161, 512, bytes.len() / 2, bytes.len()] {
        let mut reader = CancelReader {
            bytes,
            offset: 0,
            cancel_at: cancel_at.min(bytes.len()),
            calls: 0,
        };
        let _ = crate::crypto::verify_reader(
            &TEST_KEY,
            Path::new("fuzz.fenc"),
            &mut reader,
            &mut io::sink(),
        );
    }
}
