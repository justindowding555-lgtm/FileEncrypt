# Audit implementation — October 11, 2026

This is the implementation companion to [the original 47-finding audit](PROJECT_AUDIT_2026-10-11.md). The audit remains a historical account of the reviewed commit; its statements that no findings were implemented describe that earlier review. This change addresses the findings through targeted code, UI, tests, release gates and bounded tooling. Candidate measurements and platform/process experiments are kept separate from established code behavior.

| Finding | Implemented response | Remaining validation or dependency |
| --- | --- | --- |
| B01 | Shared permanent cancellation uses a non-retried I/O error; bounded exact-header/name/ZIP cancellation regressions | No native cancellation experiment |
| B02 | Restartable nonsecret setup transaction, recorded key location/fingerprint, resumable partial publication and retry disposition | Abrupt power loss during every boundary remains unmeasured |
| B03 | Reserve application control destinations and platform aliases before every key write | Normal directory ACLs still govern access |
| B04 | Combined planned-item and path/metadata budgets reject aggregate archive expansion before growth | Device latency varies |
| B05 | Cancellation/revision checkpoints through job planning and ZIP/name iteration; preparation state shown | An already blocked filesystem call cannot be forcibly interrupted |
| B06 | Complete rotation replaces successful selected inputs with their new ciphertext paths | Partial rotation keeps its explicit old/new-key distinction |
| B07 | Archive recognition separates ordinary archives from unavailable/error states | No removable/network-device latency measurement |
| B08 | Shared normalized Windows identity handles case, slash, extended-prefix and alias spellings in selection/verification | Native exotic path spellings have explicit rejection |
| B09 | Ordinary ZIPs stay ordinary; unavailable ZIPs retain a visible explanation | Recognition remains structural rather than authentication |
| B10 | Explicit updater request/download deadlines, cancellation UI and late-result guards | No stalled native updater installation exercised |
| B11 | Output preference persistence failures surface to the user | Startup recovery preserves damaged state |
| B12 | Terminal explicit deletion-retry outcomes remain recoverable under their original receipt after a lost response | Process restart still ends in-memory receipts |
| B13 | Archive fixed reads preserve cancellation and device/access errors rather than flattening them into corruption | No network-share runtime test |
| B14 | Worker ownership/shutdown gate prevents normal exit until cancellation and cleanup finish, including key/planning/preview work | Forced termination, OS shutdown and actual residual-file experiments remain separate |
| B15 | Native no-replace publication on Linux/macOS where supported; unsupported capability is explicit | Linux/macOS runtime and unusual filesystems were not exercised |
| B16 | Close waits for saved-selection completion; failure offers retry, return, or an explicit close choice | Native window-close behavior not smoke-tested |
| U01 | Text/media size controls enlarge isolated content and controls on Windows; preview accessibility sizing | Native accessibility/decoder/layout review remains pending |
| U02 | Show-containing-folder navigates to the containing page and selected item | Real keyboard navigation remains pending |
| U03 | Focus continuity on file/result rerender and report-page reset | Screen-reader output not measured |
| U04 | Theme changes propagate to already open previews | Native OS theme switching not exercised |
| U05 | Job progress has an accessible name and an intentionally paced status announcement | Actual assistive-technology output not measured |
| U06 | Light warning colors meet the ordinary small-text contrast target in token calculations | Rendered display/color conditions not measured |
| P01 | Picker sorted/visible-view caches, invalidation and render-signature checks avoid repeat full work and unchanged row remounting | Native frame scheduling and actual large directories not benchmarked |
| P02 | Warmup ZIP metadata reads have shared cooperative entry/time checkpoints and foreground preemption | A blocked OS call remains outside cooperative timing |
| P03 | Blocking key filesystem/KDF operations move to bounded blocking workers with revision/ownership checks | Slow protected/network keys need native measurement |
| P04 | Recursive indexed-tree watches plus shallow parent watches; consolidate/promote/evict coverage within 32 registrations and invalidate lost negative trust | Watch traffic/handle measurements across representative trees pending |
| P05 | Precomputed lowercase picker sort keys, bounded central-directory buffer, cached immutable image IDs, two reusable zeroizing legacy buffers | Representative throughput/allocation profiling still needed |
| P06 | Only new/changed selections requeue verification; explicit Recheck selected files retains intentional freshness | Filesystem invalidation remains part of freshness policy |
| P07 | Durable write/flush/publication flags preserved; opt-in synthetic Windows storage measurement supplied | Actual internal/removable/network storage throughput and crash-equivalent alternatives unmeasured |
| P08 | Automatic verification has 2-second/256-MiB decoded-work budgets with reader/sink checkpoints, foreground preemption and a deferred state; explicit Verify handles foreground work | Browser animation/media decoder memory remains an uncertainty; opt-in process sampling supplied |
| P09 | Non-Windows bundles release deletion-only source handles; Windows delete-enabled bundles reject more than 512 source handles before output; platform policy shown | OS handle limits and near-limit real bundles unmeasured |
| S01 | Common main-window authorization applies to custom privileged commands; denial tests cover preview callers | Opaque-frame/CSP protections retained |
| S02 | Backend operation ownership and key revision checks cover mutation/write boundaries and deliberate rotation activation | Direct concurrency unit coverage, not a native stress run |
| S03 | Verified GLib 0.18.5 source backport of the upstream mutable output-pointer fix; exact archive/tree hashes and patch resolution checked in both lockfiles | This is a local compatible backport, not an upstream 0.18 release; macOS runtime remains untested |
| S04 | Unix namespace synchronization after emergency marker create/remove; Windows write-through publication and explicit durability scope | No claim of physical-directory flush guarantees or power-loss testing |
| S05 | Credential-verified emergency recovery can select/validate a moved key or backup location while staying fail closed | This does not recover a lost encryption key |
| S06 | Windows ancestor handles pin output paths through publication/cleanup; rename-denial regressions; unsupported non-Unicode paths reject explicitly; key ACL guidance | Linux/macOS ancestor-race runtime and forced-process termination remain unmeasured |
| S07 | Both GTK macro packages use manyhow span handling and syn diagnostics through a small abort-only adapter; both abandoned proc-macro-error variants are absent from both lockfiles | The adapter supports the exact GTK 0.18 diagnostic subset, not the whole former dependency API |
| E01 | Real HTML parser checks IDs, selectors/resources, control labels, dialog names, ARIA references and tab wiring alongside logic tests | Native rendered accessibility, media/layout and CSP behavior need explicit UI testing |
| E02 | Windows/Linux CI and local release use the same quality gate: verified dependency patches, versions/locks, JS lint, HTML, Node tests, fmt, locked strict Clippy/Rust tests and full advisory audits | Final post-commit build evidence is recorded in the generated quality receipt and artifact provenance |
| E03 | Signing secrets scoped to signing; SHA-pinned actions and versioned toolchains; GitHub release environment configured with owner review, main-only deployment and both signing secrets | Self-review is permitted for the sole owner; configuration does not publish or trigger a release |
| E04 | Build provenance binds commit, input/lock/config digests, toolchain/options, quality receipt and artifact/signature hashes; validate before draft/upload | Local sidecar is not independent cryptographic attestation |
| E05 | Extract shared operation/cancellation/worker policy and centralize identities/publication outcomes; expand independent PBKDF2 vectors | Cohesive targeted extraction rather than a broad rewrite |
| E06 | Five bounded fuzz targets include authenticated malformed metadata/compression and cancellation; key/KDF independent fixtures | No fuzz campaign executed; no absence-of-bugs claim |
| E07 | Precise cancellation/setup/recovery, deletion, emergency, preview memory and release guarantees documented; bounded bulk/range picker selection and effective overwrite/deletion policy review summary | Human/device-level promises remain limited to actual checks |
| E08 | Bounded settings/marker restoration distinguishes missing from damaged/unavailable state and preserves recovery context | Real permission/disk failures not induced through the native app |
| E09 | Benchmark loads matching per-revision support files, rejects unsupported baselines, asserts numeric ordering and emits meaningful timing samples | Synthetic VM/catalog measurements exclude DOM, IPC, filesystem and crypto throughput |

## Guarantees and operation behavior

Cancellation is cooperative during preparation, archive metadata/name reads, encrypted-header/body reads, preview work and original removal. Normal close revokes key access, cancels work and waits for owned workers to release handles and finish partial cleanup. An already blocking filesystem call, forced process termination and power loss are separate OS/storage concerns.

First-run preparation expires after ten minutes before a saved transaction is committed. Recoverable saved setup metadata records the key path/fingerprint without storing its raw key, password or recovery secret. A partial saved setup offers retry/resume rather than reusing a consumed token or silently generating a replacement key. Keep the displayed key path and a verified backup. A moved key/healthy backup can be selected through credential-verified emergency recovery; emergency credentials do not recreate a lost key.

Emergency mode is an application lock, and normally readable key files remain readable outside the app. New Windows key files inherit the destination directory's ACL: choose a private directory, review sharing permissions and keep backups in a separately protected location. Unix-created key files use mode 0600. Ordinary original deletion is not secure erasure. Structural ZIP recognition is not authentication; legacy bundles cannot authenticate completeness. Rust zeroization covers owned secret buffers, not every library/browser copy. Preview accounting does not strictly bound native decoder allocations.

## Initial audit validation and measurements

This section records the initial audit implementation checks before the preview/selection follow-up and release/dependency preparation below. Its earlier dependency exceptions and build hold are superseded by the later work.

The implementation uses focused regression tests for new trigger conditions, normal development checks and the shared gates. The tooling checks independently verify malformed HTML references, baseline-launch/numeric-sort behavior, exact advisory exception matching/expiry and stale-artifact provenance rejection. Release policy tests also check gate-before-signing, locked builds, action/toolchain pins and provenance-before-upload. The synthetic catalog benchmark succeeds for the working tree and the compatible `HEAD` baseline; timing values are host/workload dependent and are not pass/fail thresholds.

| Final development check | Result |
| --- | --- |
| Locked Rust library tests | 209 passed; zero failed or ignored |
| Node suite, including CSP, frontend, HTML, benchmark and release tooling | 191 passed; zero failed, cancelled, skipped or todo |
| Rust formatting and strict locked all-target/all-feature Clippy | Passed |
| JavaScript lint and actual HTML selector/resource/semantic checks | Passed |
| All five fuzz target development compilation checks | Passed; no fuzz loop executed |
| PowerShell release and measurement script parsing | Passed without signing, publishing or measurement execution |
| Working-tree and compatible historical catalog benchmark contracts | Passed count and numeric-order assertions; timings informational |
| Live npm audit | Zero vulnerabilities |
| Both complete Cargo lockfile scans using cargo-audit 0.22.2 | Main 505 / fuzz 526 dependencies; zero unreviewed findings; only the two exact dated Linux/build-time exceptions in each graph |

Some Windows unit tests require access outside the restricted tool sandbox to pin real ancestor directory handles; the successful Rust run used that authorized environment. This does not constitute native app smoke testing.

No dev server, native app smoke test, fuzz campaign, production build, installer, release package, update installation or publication was started for this work. Native accessibility/layout/media, Linux/macOS runtime, actual process-close/forced-termination, power-loss and representative storage/crypto throughput remain explicit validation limits. Full live advisory scans completed for npm and both `src-tauri/Cargo.lock` and `fuzz/Cargo.lock`. npm reported zero vulnerabilities; each Cargo graph reported only the two exact dated exceptions for Linux glib 0.18.5 and build-time proc-macro-error 1.0.4. Those affected upstream dependencies remain unchanged. The fuzz scan also found yanked yoke-derive 0.8.3; a precise fuzz-only update to unyanked 0.8.4, already used by the app graph, removed that warning and the shared exact-exception checker accepted both rescanned reports with zero rejected findings. The RustSec database commit was `7eebec69c352c7191b1f13eb95dd510eeca5d1de`, updated October 9, 2026. A future tool/database/registry request failure fails the gate, never becomes a clean scan.

The following measurements are opt-in and were **not executed**. Use PowerShell 7 on Windows:

```powershell
# Synthetic data in a fresh scratch directory; compare per-write policy costs
# while retaining explicit durable flushing and write-through publication.
pwsh -File scripts/measure-publication.ps1 -Directory <measurement-directory> -SizeMiB 64 -Samples 5

# Supply IDs of an already running development app and its webview processes.
# Perform an explicitly requested representative workload separately.
pwsh -File scripts/measure-resources.ps1 -ProcessIds 1234,5678 -Workload "compressed verification / animated-image preview" -DurationSeconds 60
```

Publication measurements use random synthetic bytes and preserve the application policy; they do not prove crash-equivalent alternatives. Process samples report private bytes, working set, CPU and handle counts for explicitly supplied processes. They exclude GPU allocation, paging/dumps and unsampled decoder processes. Record host, storage/filesystem, selected process IDs, workload and cold/warm state with each result before drawing performance conclusions.

## Follow-up: preview lifecycle and encryption eligibility

The user's native preview test exposed a missed command boundary: the private window called the main-only `check_sandbox` heartbeat. Its denied request was interpreted as lost key access and triggered repeated automatic reopening. Private windows now call `check_sandbox_preview`, which derives the session from the registered calling window. Raw sandbox commands remain main-only. Closure events distinguish an active backend session from an actual revoked session, so a preview IPC/access failure can be retried explicitly without reopening windows indefinitely. Actual key loss still clears content and supports recovery after reconnection.

The Encrypt button now requires an eligible plaintext selection. Recognized encrypted bundles and `.fenc` files cannot keep it enabled; ZIPs still being classified or unavailable are excluded until confirmed ordinary. Mixed encryption jobs include only eligible plaintext files, retaining the already encrypted selections.

Regression coverage exercises the private preview's actual command names against authorization, repeated healthy heartbeats, closure/retry without automatic reopening, key-loss revocation, ciphertext-only selections, and mixed-selection encryption. The queued-preview cancellation test now synchronizes worker startup and allows scheduling contention from parallel password tests while still requiring cancellation to finish before the active read is released. The complete suites passed: 194 Node tests and 211 Rust library tests, with strict all-target/all-feature Clippy, Rust formatting, JavaScript lint, HTML checks, and Git whitespace checks passing. Commit, release build, and publication remain on hold while the reported bugs are reviewed; no native smoke test was run for this follow-up.

## Release and Linux dependency preparation

The user resumed committing, testing and local release building after the bug fixes; publication remains on hold. Application version 0.1.3 is synchronized in the frontend, Tauri manifest, Rust package and both independent lockfiles.

The removed `vendor/` tree stays removed. Three compact patch definitions and a diagnostic adapter are tracked; `.dependency-cache/` is generated and ignored. Preparation verifies each official crate archive checksum before safe, bounded extraction, requires the exact edit counts, and pins each complete patched source tree. GLib's upstream two-line fix uses a mutable output pointer in `VariantStrIter`. Both GTK macro packages use manyhow 0.14.0 for span handling with syn compile-error generation and the abort-only adapter; both unmaintained macro-error packages are removed. Hash, archive/path/context, lockfile fallback and advisory-source regressions guard these boundaries. Both complete Cargo graphs and npm were rescanned successfully with no advisory exceptions. Auditors may exclude path packages from their normal registry scan, so source-tree verification and manifest/lock resolution checks remain mandatory.

The live GitHub `release` environment now requires review by the repository owner and limits deployment to the `main` branch. The existing updater key and password were encrypted for GitHub and stored as environment secrets after the user's explicit approval. Only secret names and configuration metadata were inspected to verify storage; no private values were logged. No release workflow was triggered.

Windows/Linux quality CI includes the Tauri Linux system libraries and the pinned dependency preparation. The Linux Rust suite includes borrowed UTF-8 variant iteration, GLib clone capture and GTK template/attribute compilation without initializing GTK or opening a native window. The final after-commit Windows gate receipt and signed artifact provenance are generated under `src-tauri/target/`; executable/installer sizes are compared against the preserved October 11 baseline. Native installer, update installation, and smoke testing remain separate from these checks.

Linux execution exposed a missing post-read source check in single-file encryption/decryption; the write callback now validates the same opened source before publishing. The bundle regression also verifies the intended Unix behavior: sources are released after their checked reads, changed originals remain on disk, and the encrypted snapshot still restores the original bytes. No Windows source-sharing guarantee is asserted on Unix.
