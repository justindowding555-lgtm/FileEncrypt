import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { auditFindings, registryAuditLock, validatePatchedLock } from "../scripts/audit-dependencies.mjs";
import { validateProvenance } from "../scripts/release-provenance.mjs";
import { checkVersions } from "../scripts/check-versions.mjs";

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
const ordered = (source, ...markers) => {
  let previous = -1;
  for (const marker of markers) {
    const position = source.indexOf(marker, previous + 1);
    assert.ok(position > previous, `Missing or out-of-order release boundary: ${marker}`);
    previous = position;
  }
};

test("all app and lockfile versions agree", () => assert.match(checkVersions(), /^\d+\.\d+\.\d+/));
test("advisory exceptions match only exact advisory, crate, and version and expire", () => {
  const entry = { id: "RUSTSEC-test", package: "glib", version: "0.18.5", expires: "2027-01-11", scope: "Linux", reason: "tracked", tracking: "https://example.test" };
  const finding = { advisory: { id: entry.id }, package: { name: entry.package, version: entry.version } };
  const report = { vulnerabilities: { list: [finding] }, warnings: {} };
  assert.equal(auditFindings(report, [entry], "2026-10-11").rejected.length, 0);
  assert.equal(auditFindings(report, [{ ...entry, version: "0.18.4" }], "2026-10-11").rejected.length, 1);
  assert.throws(() => auditFindings(report, [entry], "2027-01-12"), /expired/);
  assert.throws(() => auditFindings({}, [], "2026-10-11"), /complete report/);
});
test("source backports never excuse the vulnerable registry package or another advisory", () => {
  const patch = { name: "glib", version: "0.18.5", advisory: "RUSTSEC-2024-0429", treeSha256: "verified" };
  const finding = { advisory: { id: patch.advisory }, package: { name: patch.name, version: patch.version, source: null } };
  const report = (item) => ({ vulnerabilities: { list: [item] }, warnings: {} });
  assert.equal(auditFindings(report(finding), [], undefined, [patch]).remediated.length, 1);
  assert.equal(auditFindings(report({ ...finding, package: { ...finding.package, source: "registry+https://github.com/rust-lang/crates.io-index" } }), [], undefined, [patch]).rejected.length, 1);
  assert.equal(auditFindings(report({ ...finding, advisory: { id: "RUSTSEC-other" } }), [], undefined, [patch]).rejected.length, 1);
});
test("both lockfiles resolve the verified compatibility patches and omit abandoned macro packages", () => {
  const patches = JSON.parse(read("scripts/dependency-patches.json")).packages;
  for (const directory of ["src-tauri", "fuzz"]) {
    const lock = read(`${directory}/Cargo.lock`), cargo = read(`${directory}/Cargo.toml`);
    validatePatchedLock(lock, cargo, patches);
    assert.throws(() => validatePatchedLock(lock.replace('name = "soup3-sys"', 'source = "registry+https://github.com/rust-lang/crates.io-index"\nname = "soup3-sys"'), cargo, patches), /verified local patch/);
    assert.throws(() => validatePatchedLock(`${lock}\n[[package]]\nname = "proc-macro-error2"\nversion = "2.0.1"\n`, cargo, patches), /Unmaintained/);
  }
});
test("the complete advisory scan restores all patched upstream identities and checksums", () => {
  const patches = JSON.parse(read("scripts/dependency-patches.json")).packages;
  for (const directory of ["src-tauri", "fuzz"]) {
    const lock = read(`${directory}/Cargo.lock`);
    const audited = registryAuditLock(lock, patches).replace(/\r\n/g, "\n");
    assert.equal(registryAuditLock(lock.replace(/\r?\n/g, "\r\n"), patches).replace(/\r\n/g, "\n"), audited);
    for (const patch of patches) {
      assert.ok(audited.includes(`name = "${patch.name}"\nversion = "${patch.version}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "${patch.archiveSha256}"`));
    }
    assert.throws(() => registryAuditLock(lock.replace('name = "soup3-sys"', 'name = "missing"'), patches), /omitted/);
    assert.throws(() => registryAuditLock(lock, patches.map((p) => ({ ...p, archiveSha256: "invalid" }))), /match/);
    assert.equal((audited.match(/^\[\[package\]\]$/gm) ?? []).length, (lock.match(/^\[\[package\]\]\r?$/gm) ?? []).length);
  }
});

test("dependency extraction rejects escaping archives and source or patch tampering", () => {
  const result = spawnSync(process.platform === "win32" ? "python" : "python3", [fileURLToPath(new URL("dependency_patches_test.py", import.meta.url))], { encoding: "utf8" });
  assert.equal(result.status, 0, result.error?.message ?? result.stderr);
});
test("provenance rejects stale source, modified artifacts, and incomplete quality gates", () => {
  const expected = { commit: "source-commit", version: "0.1.2", sources: { tree: "tree" }, artifact: { name: "setup.exe", sha256: "artifact", signatureSha256: "sig" } };
  const record = { schema: 1, ...expected, quality: { commit: expected.commit, clean: true, sources: expected.sources,
    checks: ["versions", "javascript-lint", "html-semantics", "frontend-tests", "rust-format", "clippy", "rust-tests", "advisories"] },
    build: { profile: "release", locked: true, bundles: "nsis", rustc: "1.99", node: "24" } };
  validateProvenance(record, expected);
  assert.throws(() => validateProvenance(record, { ...expected, commit: "new-commit" }), /different source commit/);
  assert.throws(() => validateProvenance(record, { ...expected, artifact: { ...expected.artifact, sha256: "new-bytes" } }), /bytes differ/);
  assert.throws(() => validateProvenance({ ...record, quality: { ...record.quality, checks: ["versions"] } }, expected), /incomplete/);
});

test("CI and release enforce the same pinned, complete gate before signing", () => {
  const ci = read(".github/workflows/tests.yml"), release = read(".github/workflows/release.yml");
  for (const source of [ci, release]) {
    const actions = [...source.matchAll(/^\s*- uses:\s*(\S+)/gm)].map((match) => match[1]);
    assert.ok(actions.length >= 4);
    for (const action of actions) assert.match(action, /@[0-9a-f]{40}$/, "Actions must use immutable commit pins");
    assert.match(source, /^permissions:\r?\n {2}contents: read$/m);
    assert.match(source, /persist-credentials: false/);
    assert.match(source, /node-version: '24\.14\.1'/);
    assert.match(source, /toolchain: '1\.99\.0'/);
    ordered(source, "npm ci", "cargo install cargo-audit --version 0.22.2 --locked", "node scripts/quality-gate.mjs");
  }
  assert.match(release, /^ {4}environment: release$/m);
  assert.match(release, /^ {4}permissions:\r?\n {6}contents: write$/m);
  const steps = release.split(/^ {6}- /m).slice(1);
  const secretSteps = steps.filter((step) => /secrets\.TAURI_SIGNING_PRIVATE_KEY/.test(step));
  assert.equal(secretSteps.length, 1, "Signing secrets must be scoped to exactly one step");
  assert.match(secretSteps[0], /npm run tauri build -- --config[^\n]+--bundles nsis -- --locked/);
  assert.ok(!release.split("    steps:")[0].includes("secrets."), "Job environment must not expose signing secrets");
  ordered(release, "node scripts/quality-gate.mjs", "npm run tauri build -- --config", "release-provenance.mjs record", "release-provenance.mjs verify", "gh release create");
  assert.match(steps.at(-1), /"\$installer\.provenance\.json"/);
});

test("local signing clears inherited secrets while checking source and publishing requires provenance", () => {
  const build = read("scripts/build-release.ps1"), publish = read("scripts/publish-release.ps1");
  const gate = build.indexOf("node scripts/quality-gate.mjs");
  assert.ok(gate > 0);
  for (const name of ["TAURI_SIGNING_PRIVATE_KEY", "TAURI_SIGNING_PRIVATE_KEY_PATH", "TAURI_SIGNING_PRIVATE_KEY_PASSWORD"]) {
    assert.ok(build.indexOf(`Remove-Item Env:${name}`) < gate, `${name} must be removed before tests and dependency audits`);
  }
  ordered(build, "git status --porcelain", "node scripts/quality-gate.mjs", "$env:TAURI_SIGNING_PRIVATE_KEY = (Get-Content", "npm run tauri build -- --config", "release-provenance.mjs record");
  ordered(publish, "git status --porcelain", "release-provenance.mjs verify", "verify-update.mjs", "git credential fill", "Invoke-RestMethod -Method Post");
  assert.match(publish, /\$artifactPaths = @\([^\n]*"\$installer\.provenance\.json"\)/);
  assert.equal((publish.match(/foreach \(\$path in \$artifactPaths\)/g) ?? []).length, 2, "All four assets require upload and final digest validation");
});

test("both release commands pass the installed Tauri parser and forward locking to Cargo", () => {
  const cli = fileURLToPath(new URL("../node_modules/@tauri-apps/cli/tauri.js", import.meta.url));
  for (const path of ["scripts/build-release.ps1", ".github/workflows/release.yml"]) {
    const line = read(path).match(/npm run tauri build ([^\r\n]+)/)?.[1];
    assert.ok(line, `Missing release command in ${path}`);
    const npmArgs = line.trim().split(/\s+/);
    assert.equal(npmArgs.shift(), "--");
    const boundary = npmArgs.indexOf("--");
    assert.ok(boundary > 0, "Cargo locking needs its own argument boundary");
    assert.deepEqual(npmArgs.slice(boundary + 1), ["--locked"]);
    // Help exits in Tauri's parser, before its hooks, compiler or bundler run.
    const result = spawnSync(process.execPath, [cli, "build", ...npmArgs.slice(0, boundary), "--help", ...npmArgs.slice(boundary)], { encoding: "utf8" });
    assert.equal(result.status, 0, result.error?.message ?? result.stderr);
    assert.match(result.stdout, /Command line arguments passed to the runner/);
  }
});

test("release PowerShell scripts parse without running signing or publication", { skip: process.platform !== "win32" }, () => {
  const paths = ["scripts/release.ps1", "scripts/build-release.ps1", "scripts/create-update-manifest.ps1", "scripts/publish-release.ps1"].map((path) => fileURLToPath(new URL(`../${path}`, import.meta.url)));
  for (const path of paths) {
    const result = spawnSync("powershell.exe", ["-NoProfile", "-Command", "$tokens=$null; $errors=$null; [System.Management.Automation.Language.Parser]::ParseFile($env:FILEENCRYPT_PARSE_TARGET,[ref]$tokens,[ref]$errors) > $null; if($errors.Count){$errors | ForEach-Object {Write-Error $_}; exit 1}"], { encoding: "utf8", env: { ...process.env, FILEENCRYPT_PARSE_TARGET: path } });
    assert.equal(result.status, 0, result.error?.message ?? result.stderr);
  }
});
