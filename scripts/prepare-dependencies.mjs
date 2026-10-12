import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

export function prepareDependencies({ check = false, json = false } = {}) {
  const args = [fileURLToPath(new URL("prepare-dependencies.py", import.meta.url))];
  if (check) args.push("--check");
  if (json) args.push("--json");
  const result = spawnSync(process.platform === "win32" ? "python" : "python3", args,
    { encoding: "utf8", stdio: json ? "pipe" : "inherit" });
  if (result.error || result.status !== 0) throw new Error("Dependency patch preparation/verification failed", { cause: result.error ?? result.stderr });
  return json ? JSON.parse(result.stdout) : undefined;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) prepareDependencies();
