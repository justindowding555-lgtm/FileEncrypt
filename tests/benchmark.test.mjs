import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";

test("benchmark launches with current tree and matching historical dependency files", () => {
  const output = JSON.parse(execFileSync(process.execPath, ["scripts/benchmark-sandbox.mjs", "--baseline", "HEAD"], { encoding: "utf8" }));
  assert.equal(output.files, 10000);
  assert.equal(output.results.length, 6);
  for (const row of output.results) assert.ok(Number.isFinite(row.medianMs) && row.medianMs >= 0);
});
test("benchmark reports unsupported baselines clearly", () => {
  const result = spawnSync(process.execPath, ["scripts/benchmark-sandbox.mjs", "--baseline", "definitely-not-a-fileencrypt-ref"], { encoding: "utf8" });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Unsupported benchmark baseline/);
});
