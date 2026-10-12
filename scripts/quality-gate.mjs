import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { checkVersions } from "./check-versions.mjs";
import { buildSandboxCsp } from "./build-csp.mjs";
import { sourceDigests } from "./release-provenance.mjs";
import { prepareDependencies } from "./prepare-dependencies.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
if (process.argv.length > 2) throw new Error("Usage: node scripts/quality-gate.mjs (all gates are mandatory)");
function run(command, args) {
  const env = { ...process.env };
  // Shared release validation must never inherit updater signing credentials.
  delete env.TAURI_SIGNING_PRIVATE_KEY;
  delete env.TAURI_SIGNING_PRIVATE_KEY_PATH;
  delete env.TAURI_SIGNING_PRIVATE_KEY_PASSWORD;
  const result = spawnSync(command, args, { cwd: root, stdio: "inherit", env });
  if (result.error || result.status !== 0) throw new Error(`Quality gate failed: ${command} ${args.join(" ")}`, { cause: result.error });
}
function cargo(args) {
  if (process.platform === "win32") run("powershell.exe", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", resolve(root, "scripts/with-msvc.ps1"), "cargo", ...args]);
  else run("cargo", args);
}
const version = checkVersions();
prepareDependencies();
buildSandboxCsp();
run(process.execPath, ["node_modules/eslint/bin/eslint.js", "src", "scripts", "tests", "eslint.config.mjs"]);
run(process.execPath, ["scripts/check-html.mjs"]);
run(process.execPath, ["--test", "tests/*.test.mjs"]);
cargo(["fmt", "--manifest-path", "src-tauri/Cargo.toml", "--check"]);
run(process.execPath, ["scripts/lint.mjs"]);
cargo(["test", "--manifest-path", "src-tauri/Cargo.toml", "--lib", "--locked"]);
run(process.execPath, ["scripts/audit-dependencies.mjs"]);
const commit = execFileSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8" }).trim();
const clean = !execFileSync("git", ["status", "--porcelain"], { cwd: root, encoding: "utf8" }).trim();
mkdirSync(resolve(root, "src-tauri/target"), { recursive: true });
writeFileSync(resolve(root, "src-tauri/target/quality-gate.json"), JSON.stringify({ schema: 1, version, commit, clean,
  completedAt: new Date().toISOString(), sources: sourceDigests(), checks: ["versions", "javascript-lint", "html-semantics", "frontend-tests", "rust-format", "clippy", "rust-tests", "advisories"] }, null, 2) + "\n");
console.log(`Quality gate passed for ${commit}.`);
