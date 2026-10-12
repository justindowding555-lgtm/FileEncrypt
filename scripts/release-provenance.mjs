import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { basename, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { checkVersions } from "./check-versions.mjs";
import { prepareDependencies } from "./prepare-dependencies.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const git = (...args) => execFileSync("git", args, { cwd: root, encoding: "utf8" }).trim();
const hash = (path) => createHash("sha256").update(readFileSync(path)).digest("hex");
export function sourceDigests() {
  prepareDependencies({ check: true, json: true });
  const paths = git("ls-files", "-z").split("\0").filter(Boolean).sort();
  const tree = createHash("sha256");
  for (const path of paths) tree.update(path).update("\0").update(hash(resolve(root, path))).update("\0");
  return { tree: tree.digest("hex"), npmLock: hash(resolve(root, "package-lock.json")),
    cargoLock: hash(resolve(root, "src-tauri/Cargo.lock")), fuzzCargoLock: hash(resolve(root, "fuzz/Cargo.lock")),
    configuration: hash(resolve(root, "src-tauri/tauri.release.conf.json")) };
}
export function validateProvenance(record, expected) {
  assert.equal(record.schema, 1, "Unsupported provenance schema");
  assert.equal(record.commit, expected.commit, "Artifact was built from a different source commit");
  assert.equal(record.version, expected.version, "Artifact provenance version mismatch");
  assert.deepEqual(record.sources, expected.sources, "Build inputs or lockfiles changed since the build");
  assert.equal(record.artifact.name, expected.artifact.name, "Artifact filename mismatch");
  assert.equal(record.artifact.sha256, expected.artifact.sha256, "Artifact bytes differ from the recorded build");
  assert.equal(record.artifact.signatureSha256, expected.artifact.signatureSha256, "Artifact signature changed since the build");
  assert.equal(record.quality.commit, expected.commit, "Quality gate checked a different source commit");
  assert.equal(record.quality.clean, true, "Quality gate did not check a committed, clean tree");
  assert.deepEqual(record.quality.sources, expected.sources, "Quality gate checked different build inputs");
  assert.deepEqual(record.quality.checks, ["versions", "javascript-lint", "html-semantics", "frontend-tests", "rust-format", "clippy", "rust-tests", "advisories"], "Quality gate receipt is incomplete");
  assert.equal(record.build.profile, "release");
  assert.equal(record.build.locked, true);
  assert.equal(record.build.bundles, "nsis");
  assert.ok(record.build.rustc && record.build.node, "Build toolchain provenance is missing");
  return record;
}
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [mode, input] = process.argv.slice(2);
  assert.ok(["record", "verify"].includes(mode) && input, "Usage: node scripts/release-provenance.mjs <record|verify> <installer>");
  assert.equal(git("status", "--porcelain"), "", "Release source must be committed and clean");
  const installer = resolve(input), sidecar = `${installer}.provenance.json`;
  const expected = { commit: git("rev-parse", "HEAD"), version: checkVersions(), sources: sourceDigests(),
    artifact: { name: basename(installer), sha256: hash(installer), signatureSha256: hash(`${installer}.sig`) } };
  if (mode === "record") {
    const quality = JSON.parse(readFileSync(resolve(root, "src-tauri/target/quality-gate.json"), "utf8"));
    const record = { schema: 1, ...expected, quality, builtAt: new Date().toISOString(), build: { profile: "release", locked: true,
      bundles: "nsis", rustc: execFileSync("rustc", ["--version"], { encoding: "utf8" }).trim(), node: process.version } };
    validateProvenance(record, expected);
    writeFileSync(sidecar, JSON.stringify(record, null, 2) + "\n");
  } else validateProvenance(JSON.parse(readFileSync(sidecar, "utf8")), expected);
  console.log(`Build provenance ${mode === "record" ? "recorded" : "verified"} for ${expected.commit}.`);
}
