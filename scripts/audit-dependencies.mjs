import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { prepareDependencies } from "./prepare-dependencies.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
export function auditFindings(report, exceptions, today = new Date().toISOString().slice(0, 10), patched = []) {
  const known = new Map();
  for (const entry of exceptions) {
    assert.ok(entry.id && entry.package && entry.version && entry.scope && entry.reason && entry.tracking, "An advisory exception lacks its exact scope or rationale");
    assert.match(entry.expires, /^\d{4}-\d{2}-\d{2}$/);
    assert.ok(entry.expires >= today, `Advisory exception ${entry.id} expired ${entry.expires}`);
    known.set(`${entry.id}:${entry.package}:${entry.version}`, entry);
  }
  assert.ok(Array.isArray(report.vulnerabilities?.list), "Cargo advisory scan did not return a complete report");
  const findings = [...report.vulnerabilities.list, ...Object.values(report.warnings ?? {}).flat()];
  const rejected = [], accepted = [], remediated = [];
  for (const finding of findings) {
    const entry = known.get(`${finding.advisory?.id}:${finding.package?.name}:${finding.package?.version}`);
    const verifiedPatch = patched.find((item) => item.advisory === finding.advisory?.id
      && item.name === finding.package?.name && item.version === finding.package?.version
      && finding.package?.source === null);
    if (entry) accepted.push(entry);
    else if (verifiedPatch) remediated.push(verifiedPatch);
    else rejected.push(finding);
  }
  return { accepted, rejected, remediated };
}

export function validatePatchedLock(lock, cargo, verified) {
  const packages = lock.split(/^\[\[package\]\]\r?$/m).slice(1);
  for (const patch of verified) {
    const matches = packages.filter((block) => block.match(/^name = "([^"]+)"/m)?.[1] === patch.name);
    assert.equal(matches.length, 1, `Expected exactly one patched ${patch.name} package`);
    assert.equal(matches[0].match(/^version = "([^"]+)"/m)?.[1], patch.version);
    assert.ok(!/^source =|^checksum =/m.test(matches[0]), `${patch.name} must resolve to the verified local patch`);
    assert.ok(cargo.includes(`${patch.name} = { path = "../.dependency-cache/${patch.name}-${patch.version}" }`), "Cargo manifest does not select the verified patch");
  }
  assert.ok(!packages.some((block) => /^name = "proc-macro-error(?:-attr)?2?"$/m.test(block)), "Unmaintained macro diagnostic package remains in the dependency graph");
  for (const [name, version] of [["gtk", "0.19"], ["glib", "0.22"]]) {
    const matches = packages.filter((block) => block.match(/^name = "([^"]+)"/m)?.[1] === name);
    assert.equal(matches.length, 1, `Expected one current ${name} binding`);
    assert.ok(matches[0].match(/^version = "([^"]+)"/m)?.[1].startsWith(`${version}.`), `Outdated ${name} binding remains`);
  }
  assert.ok(!packages.some((block) => /^name = "generic-array"$/m.test(block)), "Obsolete generic-array branch remains");
}

// cargo-audit must also inspect the upstream identities of local compatibility
// patches. Restoring the verified archive checksums prevents path dependencies
// from silently dropping those crates from the registry advisory scan.
export function registryAuditLock(lock, patches) {
  const restored = new Set();
  const result = lock.split(/(?=^\[\[package\]\]\r?$)/m).map((block) => {
    const name = block.match(/^name = "([^"]+)"/m)?.[1];
    const patch = patches.find((entry) => entry.name === name);
    if (!patch) return block;
    assert.ok(!restored.has(name), `Duplicate audit identity for ${name}`);
    assert.ok(!/^source =|^checksum =/m.test(block), `Expected a verified local ${name}`);
    assert.match(patch.archiveSha256, /^[0-9a-f]{64}$/);
    assert.equal(block.match(/^version = "([^"]+)"/m)?.[1], patch.version);
    restored.add(name);
    return block.replace(/^(version = "[^"]+")\r?$/m,
      `$1\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "${patch.archiveSha256}"`);
  }).join("");
  assert.equal(restored.size, patches.length, "Audit lockfile omitted a patched upstream package");
  return result;
}

function jsonCommand(command, args, options = {}) {
  const result = spawnSync(command, args, { cwd: root, encoding: "utf8", maxBuffer: 8 * 1024 * 1024, ...options });
  if (result.error) throw new Error(`Cannot run ${command}; install cargo-audit for Cargo advisory checks.`, { cause: result.error });
  let report;
  try { report = JSON.parse(result.stdout); }
  catch { throw new Error(`Advisory scan failed instead of returning a report: ${result.stderr.trim()}`); }
  return { report, status: result.status };
}
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const patched = prepareDependencies({ json: true });
  // Fixed command text only; cmd launches npm.cmd without Node's deprecated
  // shell:true argument interpolation. No credentials or caller input here.
  const npmResult = process.platform === "win32"
    ? jsonCommand("cmd.exe", ["/d", "/s", "/c", "npm.cmd audit --json --ignore-scripts"])
    : jsonCommand("npm", ["audit", "--json", "--ignore-scripts"]);
  assert.ok(!npmResult.report.error, `npm audit request failed: ${JSON.stringify(npmResult.report.error)}`);
  assert.equal(npmResult.status, 0, "npm audit reported vulnerabilities; review and resolve them before releasing");
  const policy = JSON.parse(readFileSync(new URL("dependency-exceptions.json", import.meta.url), "utf8"));
  assert.equal(policy.schema, 1);
  for (const lockfile of ["src-tauri/Cargo.lock", "fuzz/Cargo.lock"]) {
    const lock = readFileSync(new URL(`../${lockfile}`, import.meta.url), "utf8");
    validatePatchedLock(lock,
      readFileSync(new URL(`../${lockfile.replace("Cargo.lock", "Cargo.toml")}`, import.meta.url), "utf8"), patched);
    console.log(`${lockfile}: verified ${patched.length} patched source trees and local lockfile resolution`);
    const directory = mkdtempSync(join(tmpdir(), "fileencrypt-audit-"));
    const auditLock = join(directory, "Cargo.lock");
    let scan;
    try {
      writeFileSync(auditLock, registryAuditLock(lock, patched));
      scan = jsonCommand("cargo", ["audit", "--json", "--file", auditLock]);
    } finally {
      rmSync(auditLock, { force: true });
      rmdirSync(directory);
    }
    const { report, status } = scan;
    assert.ok(status === 0 || status === 1, `${lockfile}: Cargo audit failed before completing`);
    const { accepted, rejected, remediated } = auditFindings(report, policy.exceptions, undefined, patched);
    for (const entry of accepted) console.log(`${lockfile}: temporary advisory exception ${entry.id} ${entry.package}@${entry.version}; ${entry.scope}; expires ${entry.expires}; ${entry.tracking}`);
    for (const entry of remediated) console.log(`${lockfile}: verified source backport ${entry.advisory} ${entry.name}@${entry.version}; SHA256 ${entry.treeSha256}`);
    assert.equal(rejected.length, 0, `${lockfile}: unreviewed Cargo advisories: ${JSON.stringify(rejected.map((item) => ({ id: item.advisory?.id, package: item.package })))}`);
  }
  console.log("npm and both complete Cargo lockfile advisory scans completed.");
}
