import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
export function checkVersions() {
  const pkg = JSON.parse(read("package.json"));
  const npmLock = JSON.parse(read("package-lock.json"));
  const tauri = JSON.parse(read("src-tauri/tauri.conf.json"));
  const cargo = read("src-tauri/Cargo.toml").match(/\[package\]([\s\S]*?)(?:\n\[|$)/)?.[1].match(/^version\s*=\s*"([^"]+)"/m)?.[1];
  const cargoLock = read("src-tauri/Cargo.lock").match(/\[\[package\]\]\r?\nname = "file-encrypt"\r?\nversion = "([^"]+)"/)?.[1];
  const fuzzCargoLock = read("fuzz/Cargo.lock").match(/\[\[package\]\]\r?\nname = "file-encrypt"\r?\nversion = "([^"]+)"/)?.[1];
  assert.match(pkg.version, /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/, "Package version must be SemVer");
  for (const [name, version] of Object.entries({ tauri: tauri.version, cargo, cargoLock, fuzzCargoLock, npmLock: npmLock.version, npmLockRoot: npmLock.packages[""].version })) {
    assert.equal(version, pkg.version, `${name} version must match package.json (${pkg.version})`);
  }
  return pkg.version;
}
if (process.argv[1] === fileURLToPath(import.meta.url)) console.log(`All application and lockfile versions match ${checkVersions()}.`);
