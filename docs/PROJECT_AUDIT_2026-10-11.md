FileEncrypt project audit
Implementation follow-up: [47-finding implementation status and validation limits](PROJECT_AUDIT_IMPLEMENTATION_2026-10-11.md). The report below is the historical review of the originally audited commit.
October 11, 2026 — reviewed commit c36d7adc83962e8d3114f5d2e257670949918966; expanded after a second audit pass

This report reviews correctness, cryptography, data preservation, concurrency, performance, code organization, UI, accessibility, tests, dependencies, and release tooling. Its permanent location is docs/PROJECT_AUDIT_2026-10-11.md; the original temporary copy was moved here. This report is the only new project document. No application source, tests, configuration, or dependencies were changed. Development/test compilation produced ordinary ignored build artifacts. No dev server, native app smoke test, fuzz smoke run, production build, installer, release package, update installation, or release publication was started.

The expanded report contains 47 labeled findings and improvement opportunities. The second pass added B14–B16, U06, P09, S07, and E08–E09, strengthened the shutdown evidence, clarified the platform scope of preview resizing, checked actual HTML selector targets, and added bounded catalog measurements and additional advisory dispositions. These additions are integrated into the relevant sections below.

The strongest urgent finding is a foreground cancellation error that can make an exact-read operation retry indefinitely. Other concrete defects concern first-run setup persistence and key destinations, ZIP plan resource limits, selection continuity after rotation, archive classification, and UI state. The reviewed cryptographic construction has substantial safeguards; this audit did not establish an authentication bypass or nonce-reuse defect. Passing existing tests does not cover the newly identified trigger conditions.

Priority meanings: P1 should be fixed before the next release because it can defeat cancellation/emergency recovery or seriously impair availability; P2 is a meaningful correctness, resource, or accessibility issue for a planned maintenance release; P3 is lower-impact resilience, usability, or maintainability work. “Source-confirmed” means the relevant execution path is established by code inspection, not that a native runtime reproduction was performed. “Candidate” and “requires validation” explicitly identify observations that have not been measured or reproduced.

| First priorities | Priority | Reason |
| --- | --- | --- |
| B01: persistent cancellation returned as Interrupted | P1 | Exact reads can retry forever, keeping the job and handles alive |
| B14: process exit without worker completion | P2 | Closing during a write can bypass cleanup of an unpublished plaintext partial |
| B02–B03: incomplete first-run commit and reserved-path collisions | P2 | Setup can report inconsistent state or overwrite the newly saved key |
| B04–B05: aggregate archive limits and cancellable planning | P2 | Multiple bundles can produce excessive plans; preparing cannot stop promptly |
| B06: selected paths after successful rotation | P2 | The new key is active while the old or deleted files remain selected |
| B07–B09: classification and Windows selection identity | P2 | Valid encrypted ZIPs disappear, ordinary ZIPs appear failed, aliases block jobs |
| B10 and U01/U06: update deadlines, preview sizing, and warning contrast | P2 | A stalled request can keep the app busy; Windows previews lack resizing and light-theme warnings are faint |
| P01–P03: picker rendering, scan preemption, blocking key work | P2 | High-value responsiveness improvements with identifiable repeated/blocking work |

The review covered all 22 Rust files under src-tauri/src (17,155 lines including inline tests), eight JavaScript files under src, two HTML files, the stylesheet, three JavaScript test files, all ten scripts, manifests and lockfiles, capabilities, Tauri configuration, GitHub workflows, fuzz target/corpus tooling, and existing project documentation. Prior audit documents were used as historical context; findings here were checked against the current commit.

| Area | Reviewed material |
| --- | --- |
| Cryptographic formats and key handling | crypto, key_file, key_protection, key_monitor |
| Archives and streams | archive, archive_read, stream_hash, verification, fuzz |
| Filesystem publication and deletion | source, file_guard, publication, deletion |
| Application orchestration | commands, emergency, lib, main, selection persistence |
| Browsing and indexing | file_picker, folder_index, folder_notifications |
| Read-only preview | sandbox Rust backend; sandbox-content, sandbox-viewer, sandbox-preview |
| Frontend and UI | main.js, file-picker.js, theme.js, HTML, styles, icons |
| Quality and delivery | unit tests, build/CSP/icon scripts, updater verification, release scripts, CI, locks |

Validation performed:

| Check | Result |
| --- | --- |
| Direct Node execution of the three existing test files | 156 passed; zero failed, skipped, or cancelled |
| Existing Rust library tests, locked/offline, via MSVC helper | 179 passed; zero failed or ignored; test execution approximately 143 seconds |
| cargo fmt --check | Passed |
| npm run lint: strict Clippy for all targets/features | Passed in the development profile |
| Linux dependency tree inspection | Confirmed glib 0.18.5 through the Tauri GTK/WebKit stack |
| npm audit --json --ignore-scripts | Incomplete: registry advisory request failed in this environment |
| Automated complete Cargo advisory scan | Not run: cargo-audit and a local advisory database were unavailable |
| Attempted OSV batch advisory query in the second pass | Incomplete: the sandbox denied the outbound socket before a response was received; no scan result |
| Static HTML selector/resource consistency | 199 unique main-page IDs; all 144 literal main selectors, 30 picker aliases, and 15 literal preview selectors resolve, including one dynamically created preview option; local main-page script/style paths exist |
| CSS color-token contrast calculations | Light warning text: 3.8067:1 on white and 3.6113:1 on inset background; U06 includes context and interpretation |
| Existing sandbox benchmark script | Failed with ReferenceError: createFilePicker is not defined; E09 documents the reproduced tooling defect |
| Supplemental read-only catalog probe | Passed sort/count assertions for 10,000 synthetic files; seven-sample medians: 28.163 ms fresh sort, 0.003 ms same-view lookup, 0.356 ms search with cached sort |
| Locked shutdown dependency source | Inspected Tauri 2.12.2, tauri-runtime-wry 2.12.1, Tao 0.37.1, and Wry 0.57.0; confirmed direct process-exit path and Windows zoom settings |
| Git status before initial checks / after report relocation | Initially clean; only docs/PROJECT_AUDIT_2026-10-11.md added afterward; no tracked implementation changes |

A direct PowerShell invocation of Clippy did not preserve the compiler-argument separator and was rejected before analysis. The repository’s documented npm run lint wrapper was then used successfully. This is a validation invocation issue, not evidence that project lint fails.

The UI review was static and used the existing logic tests. Contrast values were computed from the declared CSS tokens, rather than measured from a rendered webview. The supplemental catalog probe ran in Node v24.14.1 against synthetic data with no private-file access or DOM rendering. It does not measure native frame rate, screen-reader output, OS media behavior, removable-device latency, power-loss durability, full cryptographic throughput, or the separate filesystem picker’s rendering cost. Linux/macOS runtime branches were inspected rather than executed. The dependency investigation below is deliberately not presented as a clean full dependency scan. The original 335 passing project tests and lint/format results remain the baseline; unchanged application code did not justify rerunning that entire suite solely for a report revision.

**B01 — P1: cancellation can indefinitely retry an encrypted-header read. Source-confirmed, high confidence.**

Foreground jobs return io::ErrorKind::Interrupted when cancellation or emergency lock is active: [src-tauri/src/commands.rs:1973](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:1973>). Rotation does the same at [src-tauri/src/commands.rs:1479](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:1479>). ProgressReader forwards the callback error at [src-tauri/src/crypto.rs:189](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/crypto.rs:189>), and ZIP EntryReader forwards it at [src-tauri/src/archive_read.rs:345](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/archive_read.rs:345>). Encrypted fixed headers, name nonces, and name frames use read_exact, including [src-tauri/src/crypto.rs:1123](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/crypto.rs:1123>), [src-tauri/src/crypto.rs:1146](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/crypto.rs:1146>), and [src-tauri/src/crypto.rs:1459](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/crypto.rs:1459>).

Rust read_exact retries Interrupted rather than returning it. Once the cancellation flag remains set, each retry produces the same error without advancing the input. A cancellation that reaches one of these exact reads can therefore spin the worker indefinitely. The job remains running, protected source handles and cloned key material remain alive, CPU can remain occupied, and emergency unlock can be blocked waiting for the cancelled job to finish. This concerns cancellation at specific read boundaries; it does not mean every cancellation currently hangs. The retry semantics are documented in the [Rust Read documentation](https://doc.rust-lang.org/std/io/trait.Read.html#method.read_exact).

The background verifier already recognizes this issue and uses WouldBlock, with an explanatory comment at [src-tauri/src/verification.rs:37](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/verification.rs:37>). Foreground cancellation needs the same consistent, non-retried semantics or a dedicated exact-read implementation that distinguishes permanent cancellation from transient OS interruption.

Recommended acceptance coverage: cancel before the fixed header, during a partial header, before the name nonce/frame, and during a ZIP entry header for decrypt, foreground verify, and rotation. Confirm worker completion, running-state release, source-handle release, and bounded callback invocation. These should be bounded regression tests, not a test that waits indefinitely.

**B02 — P2: first-run setup is not a recoverable multi-file commit. Source-confirmed persistence inconsistency.**

Setup creates/migrates the key at [src-tauri/src/key_protection.rs:777](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/key_protection.rs:777>), publishes the credential verifier at [src-tauri/src/key_protection.rs:792](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/key_protection.rs:792>), and changes the active key/path in memory at [src-tauri/src/key_protection.rs:809](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/key_protection.rs:809>). Settings and the completion marker are written afterward at [src-tauri/src/key_protection.rs:830](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/key_protection.rs:830>). On restart, restore_setup treats a parseable verifier as sufficient completion evidence at [src-tauri/src/key_protection.rs:245](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/key_protection.rs:245>), independently of whether settings or the completion marker were saved.

A disk-full/permission/publication failure, or process exit between these steps, can leave setup complete on the next launch while the selected key path was never persisted. The key normally still exists on disk; this finding does not establish loss of already encrypted files. The user can nevertheless lose automatic loading and must rediscover the saved key location.

The pending setup token is taken before the commit succeeds at [src-tauri/src/key_protection.rs:715](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/key_protection.rs:715>). The frontend preserves its displayed token and recovery code after an error at [src/main.js:1061](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:1061>), so a retry can present a now-invalid staged operation. “Start over” exists, but a partially published verifier can then require the previous password while the first-run UI hides that input. The precise visible sequence depends on status timing; the inconsistent saved state and consumed token are established in source.

Recommendation: make setup a resumable transaction with explicit prepared, partly committed, and complete states. Persist enough nonsecret recovery metadata to resume the same key and show its path. Return staged-state disposition after failure so the UI knows whether retry or restart is required.

Recommended coverage: fail key publication, verifier publication, settings publication, and marker publication independently; restart after each boundary; preserve the original key; confirm a user can finish without hidden credentials or an invalid token.

**B03 — P2: key destinations can collide with application control files. Source-confirmed, unusual but deterministic path choice.**

First-run path validation does not reserve control-file destinations: [src-tauri/src/key_protection.rs:548](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/key_protection.rs:548>) and [src-tauri/src/key_protection.rs:845](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/key_protection.rs:845>). If the chosen new key destination is the configuration directory’s settings.json, setup writes key bytes there and later atomically replaces them with settings JSON: [src-tauri/src/key_protection.rs:783](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/key_protection.rs:783>), [src-tauri/src/key_protection.rs:832](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/key_protection.rs:832>), [src-tauri/src/commands.rs:2348](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:2348>). The persisted key path then points to invalid key content.

Choosing access-setup.complete similarly allows the later marker write to replace the key. Choosing emergency-access.verifier creates a key where credential publication needs to occur, causing failure and subsequent parsing of the wrong format.

On a fresh installation there ordinarily are no files encrypted with this new key yet, so this is not automatically a catastrophic existing-data-loss scenario. It is still a deterministic destruction/corruption of the newly created recovery asset.

Recommendation: reserve settings, credential verifier, setup marker, lock marker, and other application-owned state paths in every key-write workflow, including generation, typed-key saving, first run, and rotation. Compare platform-normalized paths and aliases.

Recommended coverage: each reserved basename at its actual app-config path, equivalent Windows spellings, and a normal file with the same basename in an unrelated directory. Reject collisions before any writes.

**B04 — P2: job planning has no aggregate limit on expanded archive members. Source-confirmed bounds gap.**

The request is limited to 10,000 selected paths at [src-tauri/src/commands.rs:1560](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:1560>). Each ZIP may contain up to 10,000 members at [src-tauri/src/archive_read.rs:108](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/archive_read.rs:108>). Planning appends a PreviewItem for every member from every selected ZIP without limiting their combined count at [src-tauri/src/commands.rs:1612](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:1612>) and [src-tauri/src/commands.rs:1641](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:1641>).

A selection of many valid bundles can therefore create millions of plan items, repeated path strings, normalized-path cache entries, and large IPC arrays. The arithmetic ceiling from the two independent limits is 100 million members; the actual process would likely run out of practical resources earlier. Verify is a particularly clear trigger because duplicate restored output paths do not prevent it from expanding the plan. Visible pagination limits DOM size but cannot limit backend allocation or serialization.

Recommendation: enforce aggregate member and metadata-byte budgets before growing collections, or stream/page plans and results. The sandbox already has a combined member cap at [src-tauri/src/sandbox.rs:309](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/sandbox.rs:309>) that offers a precedent.

Recommended coverage: several individually legal archives whose combined member count and path-byte totals exceed the job limit. Verify bounded rejection before producing a giant plan.

**B05 — P2: planning is not cancellable. Source-confirmed.**

run_job acquires the running slot and clears cancellation before calling plan_job: [src-tauri/src/commands.rs:1256](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:1256>). plan_job performs metadata reads, ZIP parsing, name authentication, and output-conflict checks without cancellation checkpoints: [src-tauri/src/commands.rs:1552](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:1552>).

Cancel during “Preparing...” can record the flag while the plan continues scanning large selections or slow network paths. The running slot and cloned key are retained until planning returns; emergency locking revokes the active state promptly but does not end this worker phase. Eventually execution checks cancellation, provided planning finishes.

Recommendation: propagate cancellation/revision checks through planning and directory/name readers, use bounded checkpoints, and report the preparation stage. A cancellation checkpoint cannot by itself interrupt an already blocking OS filesystem call; slow-device/network timeouts require a separate policy.

Recommended coverage: cancel after one planned input, during archive member iteration, and after emergency lock. Stop before further work/output publication and release the running slot.

**B06 — P2: complete rotation leaves old files selected after activating the new key. Source-confirmed.**

The rotation handler renders results and applies the new status at [src/main.js:1834](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:1834>), but never updates selected paths. Normal encryption explicitly calls replaceEncryptedInputs at [src/main.js:2102](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:2102>). Rotation writes distinct output paths at [src-tauri/src/crypto.rs:489](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/crypto.rs:489>) and activates the new key after complete success at [src-tauri/src/commands.rs:1469](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:1469>).

After successful rotation the selected list still contains old-key ciphertext, or deleted input paths when removal succeeded. Automatic verification, View in sandbox, and Decrypt then target files that do not match the active key. The user must manually reconstruct the list despite success.

Recommendation: replace inputs with rotated outputs and persist the selection only after confirmed new-key activation. For partial rotation or failed activation, preserve the old-key context and offer an explicit action to select successful new outputs.

Recommended coverage: full success with retained originals; full success with originals removed; partial success; final activation failure; correct selected-file persistence across restart.

**B07 — P2: archive I/O failures become “ordinary ZIP” and hide valid bundles. Source-confirmed.**

classify_file_picker_archives converts every recognition error to false at [src-tauri/src/file_picker.rs:463](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/file_picker.rs:463>). The frontend caches that value at [src/file-picker.js:341](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/file-picker.js:341>), and the encrypted-only filter excludes those files at [src/file-picker.js:229](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/file-picker.js:229>).

A genuine FileEncrypt ZIP can disappear when read sharing is denied, permissions fail, or a device temporarily cannot read it. No per-file explanation distinguishes “not an encrypted bundle” from “cannot inspect.” Releasing a read lock need not produce a filesystem change event that refreshes the false classification.

Recommendation: return recognized, unrecognized, and unavailable/error states. Keep unknown files visible with an explanation and retry affordance, following the existing folder classifier’s uncertainty behavior. Recognition should remain separate from full authentication.

Recommended coverage: genuine encrypted ZIP with a read-denying handle, later released; permission/read error; ordinary ZIP; malformed FileEncrypt candidate; useful retry without closing the picker.

**B08 — P2: equivalent Windows paths can duplicate a selection and block jobs. Source-confirmed normalization mismatch.**

addSelectedFiles uses raw string identity at [src/main.js:138](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:138>). The picker has a normalized metadata path key at [src/file-picker.js:16](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/file-picker.js:16>), but its selected map also uses raw strings. Backend expansion deduplicates within an individual addition at [src-tauri/src/commands.rs:784](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:784>), while job planning uses normalized comparisons across the entire request at [src-tauri/src/commands.rs:1608](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:1608>).

Adding the same physical file in separate actions under equivalent drive/path case or long-path representations can create duplicate rows. The backend then rejects the job as duplicate input rather than treating the second addition as already selected.

Recommendation: use a shared platform-aware identity consistently for membership, roots, verification, removal, and persistence; retain a display/original path separately. Do not apply Windows case-folding indiscriminately on case-sensitive systems.

Recommended coverage: repeated additions with drive-case, slash, long-path, and UNC variants; overlapping roots; removal by either presentation; distinct case-sensitive Unix paths.

**B09 — P2: ordinary ZIPs are shown as failed encrypted files in the main selection. Source-confirmed UI classification issue.**

The main view treats every .zip as an encrypted verification candidate at [src/main.js:169](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:169>) and [src/main.js:219](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:219>). Its status/count logic does the same at [src/main.js:504](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:504>), and ZIPs are excluded from the plain encryption count at [src/main.js:527](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:527>). The picker already distinguishes ordinary ZIPs from FileEncrypt bundles; ordinary ZIPs are valid inputs to encryption in the backend.

Selecting a normal ZIP for encryption starts verification that fails because the archive is not a FileEncrypt bundle. The UI reports a failed encrypted candidate even though Encrypt remains an appropriate action. A lone ordinary ZIP also receives the plural “Encrypt files” label because the plain-file count is zero.

Recommendation: carry structural archive classification into the main selection. Show normal ZIPs as plain files ready for encryption and preserve authentication errors for recognized encrypted bundles.

Recommended coverage: ordinary ZIP, recognized valid bundle, damaged recognized bundle, mixed selection, and singular/plural action labels.

**B10 — P2: update requests have no explicit deadline or cancellation path. Source-confirmed request policy; indefinite stall not reproduced.**

Both updater builders omit timeout configuration at [src-tauri/src/commands.rs:152](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:152>) and [src-tauri/src/commands.rs:178](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:178>). The locked updater implementation (2.13.2) uses a reqwest client without an explicit timeout unless one is supplied; the locked reqwest client defaults total/read timeouts to None. The UI awaits the operation inside run, which holds state.busy until completion at [src/main.js:828](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:828>); update click handlers are at [src/main.js:2006](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:2006>).

A connection that remains established but stops sending a response/download can leave many controls disabled for an unbounded period. Installation callbacks are empty, so a slow download also provides no useful progress. This does not establish a signature bypass.

Recommendation: set check/connect/read deadlines, add bounded cancellation/retry behavior, and expose download progress. Ensure cancellation does not begin after installation has crossed an irreversible boundary. The installed plugin’s Update object initializes its download timeout separately, so verify download deadlines explicitly rather than assuming a builder setting propagates.

Recommended coverage: stalled response body, check timeout, partial download, retry after failure, controls restored, and a new update becoming available between check and install. The latter also merits a clear display/confirmation policy because installation performs a fresh check rather than installing a pinned previously displayed object.

**B11 — P3: output-folder persistence errors are discarded. Source-confirmed.**

store_output_dir updates memory and ignores write_settings failure at [src-tauri/src/commands.rs:2204](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:2204>). The output-folder commands return apparent success at [src-tauri/src/commands.rs:907](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:907>) and [src-tauri/src/commands.rs:918](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:918>).

A config write failure leaves a usable current setting that is not remembered on restart, contrary to the usual visible behavior. Key-path persistence already surfaces a warning at [src-tauri/src/commands.rs:2237](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:2237>).

Recommendation: preserve the in-memory choice but surface a concise save warning. Keep preference persistence distinct from job/output success.

Recommended coverage: unwritable settings destination, successful in-memory use, honest message, and subsequent successful persistence.

**B12 — P3: explicit deletion retry outcomes are not recoverable under the old receipt after a lost response. Source-confirmed protocol behavior; dropped-IPC scenario not reproduced.**

retry_deletion removes the old receipt before running the retry at [src-tauri/src/commands.rs:397](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:397>) and re-registers a new retained/pending result at [src-tauri/src/commands.rs:410](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:410>). Unlike automatic pending checks, a successful explicit retry is not cached under the original receipt ID.

If the backend retries deletion and its response is lost, the UI can retain an old “retained/pending” result. A repeated call under the old token cannot recover the outcome or new token. This is a resilience issue; it does not mean a retry can delete a changed source without revalidation.

Recommendation: keep operation IDs stable and cache terminal/new-state results until the report is retired, so repeat calls are idempotent.

Recommended coverage: backend completion with intentionally discarded response, repeat request under the original ID, and recovery of the same outcome without a second destructive action.

**B13 — P3: archive readers flatten meaningful I/O errors into corruption. Source-confirmed error mapping.**

The ZIP exact-read helper maps read failures to “truncated archive” at [src-tauri/src/archive_read.rs:38](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/archive_read.rs:38>). That hides device, permission, and pause/cancellation context. The verification layer can recognize a still-active pause, but timing changes can leave a transient read interruption reported as malformed data.

Recommendation: reserve truncation for UnexpectedEof and preserve other causes through typed error propagation. Integrate this with B01/B05 cancellation conventions and B07 classification.

Recommended coverage: actual truncation, access-denied read, unavailable device, and cancelled/paused verification produce distinct actionable states.

**B14 — P2: normal application exit does not wait for active workers to finish cleanup. Source-confirmed lifecycle gap; residual-file outcome not reproduced natively.**

The main-window close handler at [src/main.js:1663](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:1663>) delays destruction only to flush a dirty file selection. It does not inspect jobRunning or await job completion. Backend destruction and exit handlers at [src-tauri/src/lib.rs:48](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/lib.rs:48>) and [src-tauri/src/lib.rs:118](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/lib.rs:118>) stop watchers and call clear_key_on_close. That function records cancellation and clears stored state at [src-tauri/src/commands.rs:1222](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:1222>), but does not join running file workers or wait for the running flag to clear.

This is more than an unknown framework behavior. The locked Tauri 2.12.2 App::run implementation calls the Wry runtime, and locked tauri-runtime-wry 2.12.1 calls Tao’s event loop. The locked [Tao 0.37.1 Windows event loop](https://github.com/tauri-apps/tao/blob/tao-v0.37.1/src/platform_impl/windows/event_loop.rs#L225) exits the process after its loop returns. Rust documents that [process::exit skips destructors on all thread stacks](https://doc.rust-lang.org/std/process/fn.exit.html). Tauri’s cleanup_before_exit clears framework resource tables; it does not join the project’s blocking workers. These dependency implementations were inspected locally at their exact locked versions.

Partial-output removal is performed by explicit error handling or the Partial destructor at [src-tauri/src/publication.rs:50](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/publication.rs:50>) and [src-tauri/src/publication.rs:71](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/publication.rs:71>). A worker still inside a slow read/write or publication operation when process exit occurs therefore has no guaranteed opportunity to remove its .fe-partial-* file. During decryption that file can contain plaintext already written to disk. Outputs do not use delete-on-close at creation: [src-tauri/src/file_guard.rs:175](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/file_guard.rs:175>). Closing OS handles alone is not this cleanup mechanism.

The confirmed defect is the missing shutdown-completion contract. Actual residual bytes, timing, and filesystem behavior require an explicitly authorized process-level reproduction. Completed outputs and preserved originals are not automatically lost, and no such native experiment was run here. Session-selection flushing is a separate concern in B16.

Recommendation: intercept close/exit before window destruction, request cancellation, and keep a bounded shutdown state until worker completion and publication cleanup are acknowledged. Handle delayed I/O explicitly and prevent new jobs during shutdown. Preserve main-key clearing and sandbox revocation promptly. Document unavoidable crash/forced-termination limits; startup cleanup must validate ownership rather than delete every file whose name resembles a partial.

Recommended coverage: instrumented worker-completion tests, followed by separately authorized native close-during-encrypt/decrypt/rotation checks on fast and delayed storage. Inspect partial files, running-state release, preview closure, and both keys after rotation. The report proposes these checks without executing smoke tests.

**B15 — P2/P3: non-Windows no-replace publication requires hard-link support. Source-confirmed compatibility limitation.**

The non-Windows branch at [src-tauri/src/file_guard.rs:277](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/file_guard.rs:277>) uses fs::rename when replacement is allowed, but uses fs::hard_link(from, to) followed by removal of the temporary name when overwrite is false. This preserves the important no-clobber guarantee, but adds a filesystem-capability requirement beyond creating, writing, and renaming files. [Rust’s hard_link documentation](https://doc.rust-lang.org/std/fs/fn.hard_link.html) describes the filesystem operation used here.

On a mounted filesystem that disallows hard links, a job can write the complete temporary output and then fail to publish it. This affects ordinary non-overwrite encryption/decryption and is unavoidable for new ZIP bundles, which publish with overwrite false at [src-tauri/src/archive.rs:193](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/archive.rs:193>). The Windows handle-rename branch does not have this dependency. No Linux/macOS mounted-volume test was performed; the failure condition follows from the chosen system operation.

Recommendation: either provide a platform-supported atomic no-replace rename path with equivalent race protection, or detect/document the limitation before a large transformation and return an actionable destination error. Do not replace it with an existence check followed by an ordinary overwriting rename.

Recommended coverage: filesystem adapters that return unsupported/permission-denied for hard links while allowing writes/renames, existing-output races, and temporary cleanup. Validate supported mounted-volume behavior in a later authorized platform test.

**B16 — P3: selection-persistence failure is swallowed before the close handler destroys the window. Source-confirmed.**

flushSelectedFiles clears dirty before the write and catches a persistence rejection by showing an alert at [src/main.js:282](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:282>). The returned promise consequently resolves despite failure. The close handler awaits that promise and then unconditionally destroys the window at [src/main.js:1667](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:1667>). The newly displayed error can disappear with the window, and the user’s latest Remove/Clear/addition is not saved.

Backend revision ordering intentionally advances the accepted revision before atomic publication at [src-tauri/src/file_selection.rs:85](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/file_selection.rs:85>). That correctly prevents an older request from undoing a newer edit, but retrying the same revision would be ignored. A recovery policy therefore needs to issue a fresh revision as well as restore the frontend’s unsaved state.

Recommendation: propagate a structured flush outcome, retain dirty state after failure, and let close-time handling present a reviewable retry or explicit close-without-saving choice. Avoid an automatic endless retry against an unavailable destination. Selection-file failure does not corrupt encrypted bodies or key material.

Recommended coverage: reject remember_selected_files during ordinary editing and during close; keep the window available to show the failure; retry with a greater revision; confirm an older pending write cannot restore removed files.

**U01 — P2: Windows text and media previews lack a supported enlargement control. Source-confirmed accessibility limitation.**

Outer-window preview handlers intercept Ctrl+wheel and Ctrl/Cmd plus, minus, and zero regardless of kind at [src/sandbox-preview.js:217](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/sandbox-preview.js:217>). The receiving zoom function only works for images at [src/sandbox-preview.js:80](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/sandbox-preview.js:80>). Events originating inside the opaque iframe are distinct and do not bubble through the outer document; the outer handlers alone do not establish every platform’s frame behavior. Text uses a fixed 14px font at [src/sandbox-content.js:3](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/sandbox-content.js:3>).

The Windows finding has additional backend evidence: native zoom is enabled only for image windows at [src-tauri/src/sandbox.rs:828](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/sandbox.rs:828>). Locked Wry 0.57.0 applies that flag to both WebView2 SetIsZoomControlEnabled and SetIsPinchZoomEnabled. Text/audio/video windows thus disable the usual native zoom route and provide no equivalent text/control sizing mechanism. Other operating systems’ actual frame zoom behavior was not tested.

Windows text/audio/video users lose familiar enlargement shortcuts with no equivalent text/control sizing mechanism. Image-content zoom also does not enlarge toolbar text. System-wide display scaling remains separate from a supported in-app text-resizing route. The [W3C resize-text guidance](https://www.w3.org/WAI/WCAG22/Understanding/resize-text.html) provides a useful 200% usability target.

Recommendation: scope image zoom interception to images; provide deliberate text/control sizing within the trusted viewer for other kinds. Preserve opaque-frame isolation. This is a demonstrated missing affordance, not a formal accessibility certification verdict.

Recommended coverage: text-size changes, keyboard enlargement from toolbar and frame focus, media-control sizing, reset, and image zoom remaining correct.

**U02 — P2/P3: “Show containing folder” does not reveal items on later pages. Source-confirmed.**

The action navigates then selects the entry at [src/main.js:1431](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:1431>). Navigation resets the folder to page zero at [src/main.js:1219](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:1219>), while sandbox pages contain 48 rows at [src/main.js:1370](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:1370>). Selection only marks rendered buttons.

For a search result whose folder position is after row 48, the folder opens but the selected file is invisible. Recovery can create the same mismatch for a previous preview.

Recommendation: locate the target in the sorted folder entries, set its page, render, and focus/reveal its row.

Recommended coverage: target on page one, page two, and the final partial page; repeated filenames in different folders; recovery of a later-page item.

**U03 — P3: list reconstruction loses keyboard focus and retains old report page state. Source-confirmed.**

Removing a file rebuilds the visible list at [src/main.js:636](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:636>) without deliberate focus transfer. renderPaged replaces child rows and retains the previous page when given new arrays at [src/main.js:455](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:455>) and [src/main.js:493](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:493>). Only sandbox drawing explicitly resets its inner scroll.

Keyboard removal drops the focused control. A new job report/preview can start on the previous report’s later page, subject only to clamping, and some lists can retain a bottom scroll position after a page change.

Recommendation: preserve focus by identity, choose a sensible adjacent control after removal, reset page state when replacing a report, and reset appropriate inner scroll containers when navigating pages.

Recommended coverage: remove first/middle/last visible file by keyboard; remove the last item on a page; replace a report while on a later page; page navigation after scrolling to the bottom.

**U04 — P3: open preview frames do not synchronize theme changes. Source-confirmed.**

The frame receives a theme snapshot in srcdoc at [src/sandbox-content.js:252](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/sandbox-content.js:252>). theme.js changes the outer document/native window at [src/theme.js:25](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/theme.js:25>) and [src/theme.js:59](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/theme.js:59>), while the private viewer’s message handler only supports zoom at [src/sandbox-viewer.js:40](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/sandbox-viewer.js:40>).

Changing the app theme can leave preview content/player backgrounds on the old theme while the outer window changes.

Recommendation: send a narrowly validated light/dark theme message to the active private frame. Avoid reloading large media solely for a theme change.

Recommended coverage: open text/image/audio/video previews while switching both ways, reject arbitrary theme messages, preserve playback position.

**U05 — P3: job progress has no explicit accessible name. Source-confirmed markup gap.**

The progress element at [src/index.html:152](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/index.html:152>) is unnamed. The enclosing section and adjacent live paragraph have labels/content, but neither explicitly names the element.

Recommendation: associate a stable label with the progress element and describe its changing stage/file separately. Also associate password-purpose/minimum-length guidance with fields at [src/index.html:300](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/index.html:300>) and [src/index.html:343](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/index.html:343>).

Recommended coverage: rendered accessible names and descriptions, coherent progress announcements, and no excessive repeated filename announcements.

**U06 — P2: light-theme warning text falls below the usual small-text contrast target. Computed from source colors.**

The light-theme warning token is #ad790b at [src/styles.css:14](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/styles.css:14>). It colors the disconnected-key fingerprint/status at [src/styles.css:210](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/styles.css:210>), where the key panel uses #f8f9fa and the text is 0.9rem, or 12.6 CSS pixels at the 14px root size. This is small text even at the declared semibold weight.

Using the standard sRGB relative-luminance calculation, the declared pairs produce:

| Declared pair | Ratio | Interpretation |
| --- | --- | --- |
| Light warning #ad790b / inset #f8f9fa | 3.6113:1 | Below 4.5:1 for small text; actual disconnected-key text pair |
| Light warning #ad790b / panel #ffffff | 3.8067:1 | Below 4.5:1 wherever the warning token is used for small text on white |
| Light muted #686e78 / inset #f8f9fa | 4.8707:1 | Above the same small-text target |
| Light main text #24272d / white | 14.9667:1 | Strong contrast |
| Dark warning #e9bc54 / inset #202326 | 8.8629:1 | Above the small-text target |

The [W3C contrast-minimum guidance](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html) specifies 4.5:1 for ordinary text and explains that CSS foreground/background values are appropriate for this calculation. This is a measured token-pair issue, rather than a blanket accessibility-conformance verdict. Disabled controls and purely decorative icons have different treatment.

Recommendation: use a darker light-theme warning text color, or separate warning-text and warning-icon tokens while keeping the meaning visible without color alone. Verify the disconnected status and recovery screens at ordinary and enlarged text sizes.

A related lower-priority review item is the very faint line token: #e3e5e8 against white is 1.2621:1, and the dark line token against the dark panel is 1.3983:1. Some editable-field boundaries may depend on these colors. Determine whether the boundary is necessary to identify each control before treating a ratio as a failure; [W3C non-text-contrast guidance](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html) makes that distinction. Existing light focus outlines are approximately 4.1522:1 on white and should be preserved. No rendered forced-colors/high-contrast test was performed.

Recommended coverage: source-token contrast checks plus a later authorized rendered review of warning text, editable fields, focused controls, native selects, and forced-color themes. Do not infer a complete UI verdict from token calculations alone.

**P01 — P2: file-picker virtualization still performs repeated full-directory filtering/sorting/remounting. Source-confirmed complexity; native latency unmeasured.**

Every render filters and sorts the full directory and forces viewport redraw at [src/file-picker.js:226](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/file-picker.js:226>). Archive classification renders after each batch of 32 at [src/file-picker.js:331](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/file-picker.js:331>); folder classification after each batch of four at [src/file-picker.js:350](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/file-picker.js:350>). Name lookup with search active also rerenders, and search input is synchronous at [src/file-picker.js:684](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/file-picker.js:684>).

The DOM is bounded, but the computation preceding it is repeated. A directory with 10,000 folders can cause roughly 2,500 full-list sort/filter passes as metadata finishes, even when ordering is unchanged. Recreated viewport rows also rebuild their handlers.

Recommendation: cache sorted order, invalidate it only for relevant metadata/sort changes, update visible metadata in place, coalesce metadata rendering, and debounce search. The existing sandbox search/cache behavior is a useful model.

Measure later with near-limit ordinary-file, all-folder, all-ZIP, and mixed directories; include search while metadata arrives. Record long tasks, render count, allocation, and input responsiveness. No throughput/frame-rate claim is made here.

**P02 — P2: background warmup budgets do not cover the complete ZIP directory parse. Source-confirmed checkpoint gap; delay unmeasured.**

Warmup claims a 2,000-entry/250ms cooperative budget at [src-tauri/src/file_picker.rs:18](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/file_picker.rs:18>). encrypted_archive_with parses the entire directory before the per-entry checkpoints at [src-tauri/src/file_picker.rs:262](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/file_picker.rs:262>). The parser accepts 10,000 members and performs repeated central/local header reads at [src-tauri/src/archive_read.rs:121](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/archive_read.rs:121>). FolderIndex holds its shared work mutex across the scan at [src-tauri/src/folder_index.rs:295](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/folder_index.rs:295>).

One large or slow archive can exceed the intended budget before checking for foreground work. Active picker checks queue behind that parser phase, undermining the intended priority behavior. The 250ms value is cooperative, so it also cannot constrain a single blocking OS read.

Recommendation: thread budget/cancellation callbacks through directory parsing, batch sequential metadata reads, and yield scan ownership at bounded units. Preserve all parser checks.

Measure later with large local archives and controlled slow readers; assert foreground preemption and bounded parsing checkpoints rather than relying only on elapsed wall-clock time.

**P03 — P2: key commands do blocking filesystem/password work on async command execution paths. Source-confirmed.**

Key generation/saving/loading/backup/backup-check commands are async but execute blocking work directly in [src-tauri/src/commands.rs:930](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:930>) through the backup-check path at [src-tauri/src/commands.rs:1180](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:1180>). Password derivation can involve hundreds of thousands of iterations at [src-tauri/src/key_file.rs:63](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/key_file.rs:63>). Native dialogs, network key paths, reads, writes, and syncs can also block.

Recommendation: move blocking work into bounded spawn_blocking tasks, snapshot required inputs, and revalidate key revision/exclusivity on commit. Merely adding more workers would not resolve concurrent key-state ownership.

Measure later with password-protected keys and slow/device paths, observing status/emergency responsiveness while the operation is pending.

**P04 — P3: recursive folder watches can cover much broader trees than the browsed folders. Candidate for measurement.**

FolderIndex watches a classified folder’s parent recursively at [src-tauri/src/folder_index.rs:311](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/folder_index.rs:311>) and [src-tauri/src/folder_index.rs:240](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/folder_index.rs:240>). Watched roots persist until shutdown and are bounded by count at [src-tauri/src/folder_index.rs:213](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/folder_index.rs:213>), not tree breadth.

Browsing near a user home or drive root can subscribe to unrelated trees and sustain notification traffic. This is a confirmed subscription policy; excessive CPU/handles were not measured.

Recommendation: consider recursive watches for indexed trees plus shallow parent watches for moves/deletion, consolidate coverage, and evict stale roots. Recheck cached-negative trust after coverage changes.

**P05 — P3: several local allocation/I/O opportunities remain. Candidates; quantify before prioritizing.**

Backend picker sorting lowercases both names during each comparison at [src-tauri/src/file_picker.rs:315](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/file_picker.rs:315>); precomputed sort keys would avoid repeated temporary strings. The archive parser performs many small read_at/seek operations at [src-tauri/src/archive_read.rs:126](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/archive_read.rs:126>) and [src-tauri/src/archive_read.rs:146](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/archive_read.rs:146>); bounded buffered metadata reads may reduce latency without weakening validation.

Image navigation repeatedly scans/allocates the image-ID list at [src-tauri/src/sandbox.rs:901](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/sandbox.rs:901>); cache immutable image IDs in the session. Legacy AES-GCM decryption allocates a new vector per frame at [src-tauri/src/crypto.rs:1580](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/crypto.rs:1580>) and [src-tauri/src/crypto.rs:1685](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/crypto.rs:1685>); modern AEGIS paths already reuse buffers.

Recommendation: prioritize only after profiling representative large selections/legacy files. Keep cancellation, authentication, zeroizing ownership, and bounded-memory constraints intact.

**P06 — P3: duplicate additions trigger avoidable re-verification. Source-confirmed repeated work.**

addSelectedFiles queues all supplied paths even if the selection did not change at [src/main.js:162](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:162>). queueFileVerification replaces existing verified/in-flight entries with new pending tokens at [src/main.js:219](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:219>).

Reselecting an already selected file or overlapping folder repeats authentication and discards useful in-flight results. Filesystem changes can require re-verification, so optimization must retain a freshness policy.

Recommendation: requeue newly added or explicitly invalidated entries; retain valid current-key results and provide an intentional reverify action.

**P07 — P3: Windows write-through publication deserves throughput measurement. Candidate, not a recommendation to weaken durability.**

Publication partials use FILE_FLAG_WRITE_THROUGH at [src-tauri/src/file_guard.rs:175](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/file_guard.rs:175>), alongside explicit flush/sync and atomic rename at [src-tauri/src/publication.rs:115](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/publication.rs:115>). Streaming writes are generally around the chunk size.

Write-through on every chunk may add material storage latency, especially on removable/network storage. Its actual cost was not measured, and it participates in an important durability policy.

Recommendation: benchmark current behavior against carefully specified alternatives that retain the required saved-output and original-deletion guarantees. A faster result without equivalent crash guarantees would not be an acceptable optimization.

**P08 — P3: compressed automatic verification and media decoding need resource policies beyond stored-byte limits. Requires validation.**

Compressed verification checks authenticated decoded length at [src-tauri/src/crypto.rs:1322](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/crypto.rs:1322>), but does not impose a global work/time budget on all selected inputs. A very large valid compressed file can consume substantial CPU in automatic verification.

Sandbox image limits/budget estimation at [src-tauri/src/sandbox.rs:549](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/sandbox.rs:549>) and [src-tauri/src/sandbox.rs:565](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/sandbox.rs:565>) address decoded canvas size and transport copies, but animated GIF/WebP caches and media decoders can have additional browser-process memory costs.

Recommendation: measure worst-case expansion/decode behavior, consider visible verification progress and foreground preemption, and treat native decoder memory as a separate uncertainty. Do not claim that the existing aggregate budget strictly bounds all webview memory.

**P09 — P2/P3: ZIP encryption retains every source handle even where deletion is unsupported. Source-confirmed resource growth; platform limit not measured.**

When remove_original is selected, ZIP encryption keeps each opened Source in held until the whole bundle is published: [src-tauri/src/archive.rs:207](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/archive.rs:207>) and [src-tauri/src/archive.rs:220](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/archive.rs:220>). Retention is necessary for the Windows guarantee that originals cannot change before cleanup, but it is unconditional across platforms. On non-Windows targets, deletion is deliberately refused at [src-tauri/src/deletion.rs:185](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/deletion.rs:185>) and the deletion-access flag is ignored at [src-tauri/src/file_guard.rs:68](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/file_guard.rs:68>).

A supported 10,000-file bundle request can therefore retain approximately one source handle per member plus transient cloned readers and output/framework handles. On a process with a lower open-file limit, enabling “Delete originals after success” can make a large bundle fail mid-creation even though no deletion can occur on that platform. Without that option, each Source is dropped after its member completes. The precise failure threshold depends on the process and OS configuration; no fixed universal limit is claimed.

Recommendation: normalize the effective deletion policy by platform before processing, clearly expose that policy in the UI, and avoid retaining deletion-only handles where deletion is impossible. Preserve the necessary Windows pinning guarantee and add explicit resource handling for large Windows bundles rather than weakening source protection.

Recommended coverage: count simultaneously held resources for delete-enabled versus delete-disabled bundles under the non-Windows policy; exercise a controlled low handle budget; confirm failure leaves originals intact and reports/cleans temporary output. A later platform benchmark can establish the real threshold.

**S01 — P2/P3: enforce main-only custom-command authorization consistently. Hardening; no exploit demonstrated.**

All custom commands are registered together at [src-tauri/src/lib.rs:64](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/lib.rs:64>). Some operations explicitly validate a main-window caller, while key/job and certain sandbox commands do not receive/check a caller window. The restricted preview capability at [src-tauri/capabilities/sandbox-preview.json:6](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/capabilities/sandbox-preview.json:6>) establishes limited core/plugin permissions, but alone does not prove all custom commands are inaccessible there.

The [Tauri capability documentation](https://v2.tauri.app/security/capabilities/) explains that application commands require deliberate permission configuration to apply capability restrictions; custom commands are otherwise treated differently from plugin commands.

Recommendation: add a common caller/command authorization layer or explicit app-command permissions, including raw sandbox reads and key/job mutation commands. Verify denial from preview windows. The existing opaque iframe, escaped content, restricted CSP, and preview-target bindings are meaningful protections; this finding does not establish file-driven script execution, privilege escalation, or remote code execution.

**S02 — P2/P3: backend key changes rely on frontend exclusivity. Hardening, not a demonstrated normal-UI race.**

Several saved-key commands and remember_key do not enforce state.running at [src-tauri/src/commands.rs:930](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:930>), [src-tauri/src/commands.rs:1049](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:1049>), and [src-tauri/src/commands.rs:2213](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:2213>). use_typed_key checks it before the later key-change commit at [src-tauri/src/commands.rs:1007](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:1007>).

Concurrent direct IPC could replace the active key/path while a job continues using its old snapshot, and key generation could overwrite the saved old key. The normal frontend sets busy and disables these controls, so the obvious click sequence is already prevented.

Recommendation: enforce operation ownership at backend commit/destructive boundaries, including the period before overwriting key files; preserve rotation’s deliberate final activation exception. Test direct concurrency independently of UI disabled states.

**S03 — P2: the Linux dependency graph includes an affected glib version. Advisory match confirmed; application exploitability unestablished.**

The lockfile contains glib 0.18.5. A target-specific cargo tree confirms it enters through Tauri’s GTK/WebKit stack on Linux. [RustSec RUSTSEC-2024-0429](https://rustsec.org/advisories/RUSTSEC-2024-0429.html) identifies VariantStrIter unsoundness in the 0.15-to-before-0.20 range and lists 0.20 or later as patched.

This is a concrete version/advisory match for a Linux dependency. It is not evidence that this Windows build compiles that code, or that project inputs reach the affected iterator. The project has no direct glib use.

Recommendation: document target-specific reachability, track an upstream-compatible Tauri/GTK solution, and include this in an automated dependency audit with any scoped exception justified by reachability. Do not force an incompatible transitive upgrade blindly.

Spot checks found the locked anyhow 1.0.104 outside the affected range in [RUSTSEC-2026-0190](https://rustsec.org/advisories/RUSTSEC-2026-0190), and quick-xml 0.42.0 above the patched floor in [RUSTSEC-2026-0194](https://rustsec.org/advisories/RUSTSEC-2026-0194.html) and [RUSTSEC-2026-0195](https://rustsec.org/advisories/RUSTSEC-2026-0195.html). These checks do not substitute for scanning all 504 packages in the lockfile.

**S04 — P3: emergency lock persistence does not explicitly sync parent-directory namespace changes. Crash-durability limitation.**

Creation syncs the marker file at [src-tauri/src/emergency.rs:62](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/emergency.rs:62>), while removal at unlock does not sync the containing directory. On systems that require parent-directory synchronization for durable create/unlink, immediate power loss may lose a newly created lock or resurrect a removed one.

Normal restart persistence is covered by tests and passed. No power-loss experiment was performed.

Recommendation: specify platform-specific lock/unlock durability and synchronize namespace transitions where supported, consistent with the publication layer.

**S05 — P2/P3: emergency recovery cannot select a healthy backup at a new path while locked. Documented design limitation.**

unlock_key must read the remembered key_path at [src-tauri/src/emergency.rs:111](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/emergency.rs:111>) before it clears the lock. Main key loading is denied while locked at [src-tauri/src/commands.rs:1055](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:1055>). If a USB returns under another drive letter or the original is lost but a verified backup remains elsewhere, the correct emergency password alone does not provide a route to that backup inside the app.

Recommendation: after successful credential verification, offer an explicit location/backup recovery route that verifies the intended key before changing the persistent locked state. Preserve fail-closed behavior. This would be a deliberate product-policy improvement, not a fix for an authentication bypass.

**S06 — P3: path, permissions, and shutdown assumptions deserve targeted validation. Unresolved hardening cases.**

Output-parent safety checks use pathnames at [src-tauri/src/crypto.rs:1297](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/crypto.rs:1297>), followed by later directory creation/namespace publication at [src-tauri/src/publication.rs:101](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/publication.rs:101>). Concurrent ancestor rename/junction changes should be tested; an arbitrary-path extraction exploit was not established.

Windows new files inherit destination directory ACLs and permit compatible readers during protected writes at [src-tauri/src/file_guard.rs:184](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/file_guard.rs:184>). Key files saved in shared folders need an intentional permissions policy or clear guidance. Unix files are explicitly created with mode 0600 at [src-tauri/src/file_guard.rs:191](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/file_guard.rs:191>); a presumed default-0644 key exposure was checked and ruled out.

The second pass resolved the framework-level shutdown uncertainty: the locked event loop can exit the process without waiting for the project’s workers. B14 now covers that confirmed lifecycle gap separately; actual residual-file behavior still needs a process-level reproduction. It is no longer sufficient to assume that worker RAII always runs on ordinary close.

Lossy filesystem-to-String conversions at [src-tauri/src/commands.rs:743](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:743>) and [src-tauri/src/file_picker.rs:307](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/file_picker.rs:307>) cannot round-trip non-UTF-8 Unix names or unusual unpaired-surrogate Windows paths. Reject/display unsupported paths clearly, or use encoded backend identifiers.

**S07 — P3: the Linux build graph includes an unmaintained procedural-macro dependency. Confirmed maintenance advisory; no runtime vulnerability claimed.**

proc-macro-error 1.0.4 is present in the lockfile. Locked/offline target-tree inspection places it beneath glib-macros 0.18.5 and gtk3-macros 0.18.2 in the Linux Tauri stack. The same Windows target-tree query has no applicable dependency to print. [RustSec RUSTSEC-2024-0370](https://rustsec.org/advisories/RUSTSEC-2024-0370.html) classifies the crate as unmaintained and lists no patched version. This is a build-time maintenance concern, distinct from S03’s glib iterator unsoundness and from a demonstrated application exploit.

Recommendation: track a compatible upstream replacement and record the target/build-time scope of any temporary exception. Do not suppress every Linux advisory under a broad GTK exception, and do not force an incompatible transitive substitution solely to silence an informational finding.

The expanded advisory check also ruled out several plausible false positives:

| Checked advisory | Locked package / disposition |
| --- | --- |
| [RUSTSEC-2023-0096](https://rustsec.org/advisories/RUSTSEC-2023-0096.html), AES-GCM failure-buffer behavior | aes-gcm 0.10.3 meets the patched floor of 0.10.3 |
| [GHSA-w28w-mhc8-qvjv](https://github.com/tauri-apps/tauri/security/advisories/GHSA-w28w-mhc8-qvjv), cross-webview channel fetching | tauri 2.12.2 is above the patched floor of 2.11.6 |
| [RUSTSEC-2026-0221](https://rustsec.org/advisories/RUSTSEC-2026-0221.html), event-listener tags | event-listener is absent from this lockfile; this advisory was not assigned to the project |
| [RUSTSEC-2024-0415](https://rustsec.org/advisories/RUSTSEC-2024-0415.html), GTK3 maintenance | Withdrawn after development resumed; not an active finding |

These are dated, targeted dispositions checked on October 11, 2026. They do not establish that every Cargo or npm dependency is advisory-free. The second-pass batch query was blocked before returning any results, and no dependencies were installed or upgraded.

**E01 — P2: frontend tests do not verify actual HTML wiring or native UI behavior. Confirmed coverage limitation.**

The fixture creates an element for any requested ID at [tests/frontend.test.mjs:36](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/tests/frontend.test.mjs:36>), without parsing index.html. It synthesizes focus even for disabled controls, stores simplified handlers, does not reproduce event bubbling/default activation, closes dialogs synchronously, and supplies synthetic layout observations at [tests/frontend.test.mjs:15](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/tests/frontend.test.mjs:15>).

These tests are valuable for state machines and stale responses, but missing HTML IDs can pass. A supplemental source/markup check in this audit found no current missing literal targets: index.html has 199 unique IDs; all 144 literal main.js selectors and 30 literal picker aliases resolve; all 15 literal private-preview selectors resolve against its 15 static IDs and the explicitly created preview-zoom-custom option. Main-page script/style references also exist. This rules out a current obvious wiring defect within that check’s scope; it does not repair the test fixture’s blind spot or prove all dynamically constructed selectors correct. Real disabled-control behavior, keyboard activation, layout, virtualization dimensions, media decode, CSP enforcement, and assistive semantics remain unestablished.

Recommendation: complement the logic suite with HTML/selector consistency and rendered accessibility tests. Keep native smoke verification an explicitly authorized follow-up; none was performed here.

**E02 — P2/P3: CI and release workflows do not enforce the same quality gates. Source-confirmed configuration gap.**

The test workflow runs Rust and frontend tests at [.github/workflows/tests.yml:17](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/.github/workflows/tests.yml:17>), but does not run formatting, strict Clippy, JavaScript lint, or dependency advisory checks. The release workflow builds/signs and creates a draft at [.github/workflows/release.yml:36](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/.github/workflows/release.yml:36>) without independently running or explicitly depending on tests/quality gates.

The local release script checks Tauri/npm/Cargo version equality at [scripts/build-release.ps1:18](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/scripts/build-release.ps1:18>). The workflow’s manifest step checks npm versus Tauri, but does not apply the same Cargo comparison. Release commands also do not request --locked explicitly.

Recommendation: share a validation gate across local/CI releases, require a known tested commit, check all version sources, run locked dependency resolution, and surface targeted advisory exceptions. This is a release-control improvement; no faulty published artifact was inspected.

**E03 — P3: signing credentials are available to all steps in the release job. Supply-chain hardening opportunity.**

The private key/password are configured as job-wide environment values at [.github/workflows/release.yml:12](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/.github/workflows/release.yml:12>). Thus checkout, setup actions, npm installation, and later CLI steps execute while those credentials are in the environment. Workflow actions/toolchains use mutable tags or stable channels.

Recommendation: scope signing secrets to the actual signing step, narrow job/step permissions, pin critical actions/toolchains where practical, and use protected release environments. No secret disclosure was observed, and this audit did not read private signing keys or credentials.

**E04 — P3: signed artifacts are not bound to the source commit by the local publish validator. Release-provenance limitation.**

publish-release verifies signatures/manifest, requires a clean tree, and targets the current commit at [scripts/publish-release.ps1:13](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/scripts/publish-release.ps1:13>) and [scripts/publish-release.ps1:18](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/scripts/publish-release.ps1:18>). That validates trusted artifact bytes and version, but cannot establish that an existing local installer was built from that particular commit.

A stale same-version installer can therefore be associated with a newer clean source commit if the operator does not rebuild. Signatures authenticate the artifact/signing key rather than source provenance.

Recommendation: write build provenance (commit, toolchain, lockfile digest, build configuration) with the artifact and validate it before drafting/publishing. Consider CI-only releases or attestations for a stronger chain.

The signature/version verifier itself checks installer bytes, trusted metadata, expected version, signature identity, and manifest correspondence at [scripts/verify-update.mjs:7](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/scripts/verify-update.mjs:7>). These are useful existing controls.

**E05 — P3: split responsibilities and centralize operation/cancellation conventions. Maintainability improvement.**

commands.rs combines settings, updater, key handling, dialogs, planning, execution, rotation, receipts, and tests. main.js combines application status, persistence, jobs, emergency setup, explorer, recovery, and reports. Single-file and ZIP rotation duplicate channel/worker/error orchestration at [src-tauri/src/crypto.rs:527](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/crypto.rs:527>) and [src-tauri/src/crypto.rs:609](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/crypto.rs:609>). Running-slot/RAII guards are duplicated across operations.

Recommendation: extract cohesive modules while keeping one explicit state-transition/lock-order policy. Centralize typed cancellation errors, running ownership, key revision checks, normalized identity, and publication outcomes first; B01 demonstrates the consequence of divergent conventions. Avoid a broad rewrite before targeted correctness fixes have regression coverage.

The manually implemented PBKDF2 at [src-tauri/src/key_file.rs:75](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/key_file.rs:75>) has a published-vector test and was not found incorrect. A maintained dedicated implementation or broader independent vectors could reduce custom security-sensitive code. Any change must preserve format compatibility.

**E06 — P2/P3: fuzz coverage is concentrated on the ZIP directory parser. Coverage improvement.**

The sole target at [fuzz/fuzz_targets/zip_reader.rs:5](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/fuzz/fuzz_targets/zip_reader.rs:5>) calls inspect_zip_bytes. It does not exercise encrypted headers/name slots, protected/recovery key formats, compressed-body validation, authenticated malformed metadata under a test key, or cancellation callbacks.

Recommendation: add bounded parser/format targets, differential vectors for credential derivation, and cancellation fault injection. The CI workflow’s current short fuzz smoke run was inspected but not executed during this audit.

**E07 — P3: align documentation/UI promises with their precise guarantees. Product/documentation improvement.**

Keep distinctions explicit: emergency mode is an application lock rather than encryption of ordinary readable key files; original deletion is filesystem deletion rather than secure erasure; ZIP recognition is structural rather than authentication; legacy bundles cannot authenticate completeness; preview transport/estimated budgets do not bound every browser decoder allocation; zeroization applies to owned buffers rather than every library/browser transient copy.

The README already documents many of these distinctions well. The remaining improvements are accurate per-stage cancellation/warmup wording, visibility of setup expiry/partial commit, and clear recovery through a moved key/backup. Optional bulk/range selection and a concise destructive-options review summary would improve usability. The existing default-off review option is not an authorization defect: the user deliberately selects overwrite/deletion options.

**E08 — P3: a few startup state files lack the bounds and failure visibility used elsewhere. Source-confirmed resilience gap.**

read_settings reads the entire settings.json with fs::read_to_string and converts read/parse errors to None at [src-tauri/src/commands.rs:2353](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:2353>). Startup then returns without restoring settings at [src-tauri/src/commands.rs:491](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/commands.rs:491>). A corrupt/unreadable existing settings file is indistinguishable from having no preferences, so the user may lose the explanation for a missing remembered key path or output folder. An accidentally huge state file is fully allocated before parsing fails.

When no valid access verifier is found, restore_setup also reads the entire completion marker to compare it to a tiny constant at [src-tauri/src/key_protection.rs:252](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/key_protection.rs:252>). That read does not need unbounded input. By comparison, key snapshots have a 4,096-byte cap, and file-selection/folder-index restoration already uses bounded reads at [src-tauri/src/file_selection.rs:60](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/file_selection.rs:60>) and [src-tauri/src/folder_index.rs:399](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src-tauri/src/folder_index.rs:399>).

This concerns local-state robustness, not an established remote denial-of-service route. The application normally writes small valid files, and a person able to change local configuration already has significant local access.

Recommendation: distinguish absent from corrupt/unavailable preferences, apply schema-appropriate bounded reads, and preserve the existing file for recovery while surfacing a useful startup message. Check a completion marker by bounded content/length rather than reading an arbitrary file in full. Avoid silently overwriting forensic/recovery context as part of a fallback.

Recommended coverage: missing, malformed, unreadable, oversized, and valid settings/marker inputs; ensure normal first-run behavior and explicit recovery when the remembered state cannot be restored.

**E09 — P3: the checked-in sandbox benchmark no longer loads its required frontend dependency. Reproduced tooling failure.**

Running node scripts/benchmark-sandbox.mjs against the unchanged project exits with code 1 and ReferenceError: createFilePicker is not defined. Its measure function creates a VM context and evaluates only main.js at [scripts/benchmark-sandbox.mjs:22](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/scripts/benchmark-sandbox.mjs:22>) and [scripts/benchmark-sandbox.mjs:27](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/scripts/benchmark-sandbox.mjs:27>). main.js now constructs the filesystem picker at module evaluation time at [src/main.js:451](<C:/Users/justi/Downloads/OtherProgramming/FileEncrypt/src/main.js:451>); the required createFilePicker definition lives in file-picker.js. Browser HTML loads that file, while this benchmark does not.

This failure occurs before the first timing sample. The bundled tool therefore cannot currently substantiate its fresh-sort/cache/search measurements or compare the working tree with an older revision. It is a benchmark-maintenance bug rather than evidence that the actual app fails to load.

A separate read-only, in-memory audit probe loaded the unchanged file-picker.js and main.js into the VM before exercising the same catalog functions. It did not modify the script or add project files. The probe checked numeric sort order and 10,000-item counts, warmed each workload, and collected seven samples under Node v24.14.1:

| Synthetic catalog workload | Median |
| --- | --- |
| Fresh full name sort of 10,000 flat text-file names | 28.163 ms |
| Repeated lookup of the unchanged visible view | 0.003 ms |
| Search/category filtering using a cached full sort | 0.356 ms |

These measurements support the value of the existing sandbox sort/view cache. They describe this host, synthetic flat names, a VM, and catalog logic only. They exclude rendering, filesystem I/O, IPC, crypto, hierarchical catalogs, actual webview frame scheduling, and the separate filesystem picker addressed in P01. They are not an app-throughput benchmark or a cross-machine performance guarantee.

Recommendation: make the benchmark load an explicit version-compatible dependency set, or expose a narrow catalog entry point that the tool can evaluate independently. Define how --baseline handles historical revisions whose dependencies differ; mixing current support code with arbitrary old main.js can invalidate a comparison. Include the benchmark’s own launch/expectation contract in relevant tooling checks without turning timings into brittle CI pass/fail thresholds.

Recommended coverage: direct current-tree execution, a compatible historical baseline, a clear unsupported-baseline error, numeric sort correctness, and meaningful timing output. No benchmark repair was implemented.

**Existing protections worth preserving.**

Authenticated filenames, per-file key derivation, fresh nonces/prefixes, authenticated framing/final chunks, and bounded chunk sizes are present. Current bundles authenticate membership/count and bind entry metadata/display names; removal of a current manifest fails validation. Older bundles remain readable with honest completeness warnings and retained originals.

Filesystem publication uses exclusive short random partial names, complete-write/flush boundaries, atomic replacement, protected handles, and explicit retained-partial/durability reporting. Windows sources and outputs are protected against concurrent writers/deleters during cleanup. Named-stream checks prevent deletion when main-stream-only encryption would omit additional data. Non-Windows automatic deletion deliberately retains originals.

Deletion retries validate source and outputs by identity, size, and SHA256. Ordinary processing hashes streams rather than adding full body rereads, and bundle output receipts are shared. Automatic pending checks only observe previously accepted deletion and cache confirmations.

Sandbox content is authenticated before display and preview sizes/dimensions are bounded. Opaque iframe isolation, fixed script/style hashes, escaped content, message source/origin/channel checks, preview-label bindings, key revision checks, saved-key heartbeats, and key-loss revocation are present. Plaintext HTML/source is shown as text, and unsupported active formats are excluded.

The second-pass markup check found unique HTML IDs and no missing literal frontend selector targets. Theme tokens generally provide strong ordinary-text contrast, apart from the warning pair in U06. The supplemental measurements confirm that repeated sandbox catalog views avoid repeated sorting, while E09 explains why the shipped benchmark could not collect those measurements itself. The bundled explorer icon generation also preserves the referenced Lucide license artifact.

Folder notifications invalidate trusted cache state before batched UI events, keep a fixed debounce window, and reset on overflow. Saved selections are bounded, atomic, coalesced, and revision-ordered. Decrypted explorer names and transient state are cleared on key loss. The existing suites cover many tamper, compatibility, source replacement, output conflict, stale-response, recovery, and cancellation-body/publication/deletion cases.

**Suggested implementation order for a later authorized change.**

| Order | Work | Minimum evidence before completion |
| --- | --- | --- |
| 1 | B01 cancellation semantics and B14 shutdown coordination | Bounded header/ZIP cancellation tests; worker completion before exit; partial cleanup acknowledged |
| 2 | B02–B03 setup transaction and reserved destinations | Fault injection at every commit boundary; restart/retry recoverable |
| 3 | B04–B05 aggregate planning budgets and cancellation | Multiple-archive limits and preparation cancellation regressions |
| 4 | B06–B09 selection/classification correctness | Successful rotation continuity; aliases; ordinary and unavailable ZIP states |
| 5 | B10–B13/B16 deadlines, persistence, retry, and errors | Controlled stalled reads; close-time save failure; lost-response idempotence |
| 6 | U01–U06 accessibility and navigation | Actual HTML/accessible-tree checks, contrast checks, and authorized native UI review |
| 7 | P01–P03/P09 performance and B15 platform publication | Near-limit resource benchmarks; foreground preemption; non-Windows no-replace capability handling |
| 8 | S01–S07 and E01–E09 hardening/delivery | Caller-denial tests; current target advisories; provenance/CI gates; bounded startup state; working benchmark |

No findings were implemented. No new project tests were added. The supplemental selector, contrast, dependency-source, and catalog probes were read-only checks; the report is the only new project file. Recommendations and regression/process-level test cases above are proposed future work. The report is a source and existing-check audit, not a proof that the project contains no other bugs or a certification of cryptographic security. Remaining explicit gaps are full automated advisory coverage, native accessibility/layout/media measurements, Linux/macOS runtime validation, process-close/forced-termination experiments, power-loss behavior, and representative storage/cryptographic throughput. These limits remain visible rather than being treated as completed checks.
