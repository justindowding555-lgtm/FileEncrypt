import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { buildSandboxCsp } from "./build-csp.mjs";
import { prepareDependencies } from "./prepare-dependencies.mjs";

const [command, ...options] = process.argv.slice(2);
const runnerArgs = options.indexOf("--");
const cliOptions = runnerArgs === -1 ? options : options.slice(0, runnerArgs);
const help = cliOptions.includes("--help") || cliOptions.includes("-h");

// Generate before the CLI reads its configuration (hooks run after that read).
if (!help && ["dev", "build", "bundle"].includes(command)) {
  prepareDependencies();
  buildSandboxCsp();
}

let frontend;
try {
  if (!help && command === "build") {
    const { stageFrontend } = await import("./build-frontend.mjs");
    frontend = await stageFrontend();
    options.unshift("--config", frontend.config);
  }

  const cli = fileURLToPath(new URL("../node_modules/@tauri-apps/cli/tauri.js", import.meta.url));
  const args = command === undefined ? [cli] : [cli, command, ...options];
  const result = process.platform === "win32"
    ? spawnSync("powershell.exe", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
        fileURLToPath(new URL("with-msvc.ps1", import.meta.url)), process.execPath, ...args], { stdio: "inherit" })
    : spawnSync(process.execPath, args, { stdio: "inherit" });
  if (result.error) { console.error(result.error.message); process.exitCode = 1; }
  else process.exitCode = result.status ?? 1;
} finally {
  frontend?.cleanup();
}
