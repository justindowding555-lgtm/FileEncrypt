#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| file_encrypt_lib::fuzz_support::authenticated_metadata(data));
