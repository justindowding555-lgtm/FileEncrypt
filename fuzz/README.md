# Bounded format coverage

Targets use public wrappers compiled only under `cfg(fuzzing)`. They do not read
private files, publish outputs, or use production keys.

| Target | Coverage and budget |
| --- | --- |
| `zip_reader` | Archive directory parser; libFuzzer input cap 256 KiB |
| `encrypted_formats` | Version/header/name slots and encrypted-body validation; input cap 256 KiB; format chunk maximum remains 16 MiB |
| `key_formats` | Plain, protected-v2 metadata, recoverable-v3, and access verifier formats; 4 KiB; no costly password derivation |
| `authenticated_metadata` | Authenticated relative names, bundle bindings, arbitrary compressed bodies, and declared lengths under a test key; 8 KiB input and at most 65,280 decoded bytes |
| `cancellation` | Exact-read boundaries using partial three-byte reads and permanent cancellation; <=256 KiB input with a bounded read-call assertion |

Password derivation has independent published/differential fixtures in Rust unit
tests; fuzzing does not lower the production PBKDF2 work factor.

Generate the existing ZIP seeds with `python fuzz/generate_corpus.py`. With
nightly Rust, cargo-fuzz and Tauri Linux build prerequisites installed, an
explicitly requested campaign can use:

```sh
python3 scripts/prepare-dependencies.py
cd fuzz
cargo fuzz run authenticated_metadata -- -max_total_time=60 -max_len=8192 -rss_limit_mb=1024
```

The CI matrix uses all five bounded targets. Adding targets and verifying their
compile shape does not establish absence of parser bugs. No fuzz campaign was
executed as part of this audit implementation.
