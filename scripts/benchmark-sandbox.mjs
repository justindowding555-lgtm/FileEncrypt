import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

// Measure the actual catalog functions without opening a webview or reading
// private files. Optional --baseline <git-ref> compares the same input/workload.
const args = process.argv.slice(2);
if (args.length && (args.length !== 2 || args[0] !== "--baseline")) {
  throw new Error("Usage: node scripts/benchmark-sandbox.mjs [--baseline <git-ref>]");
}
const root = fileURLToPath(new URL("../", import.meta.url));
const files = Array.from({ length: 10_000 }, (_, index) => ({
  id: index, name: `file${(index * 7919) % 10_000}.txt`, kind: "text",
}));
const expected = files.map((item) => item.name).sort(new Intl.Collator(undefined, {
  numeric: true, sensitivity: "base",
}).compare);

export function measure(label, sources) {
  const context = vm.createContext({
    document: { readyState: "loading", addEventListener() {} },
    window: {}, files,
  });
  // Every support file comes from the same tree as main.js. Never combine a
  // historical entry point with today's picker or catalog implementation.
  for (const [filename, source] of sources) vm.runInContext(source, context, { filename, timeout: 5000 });
  vm.runInContext("sandbox.items=files; indexSandboxFiles()", context);
  const actual = Array.from(vm.runInContext("sandboxVisibleEntries().map(item=>item.label)", context));
  assert.equal(actual.length, expected.length);
  assert.ok(actual.every((name, index) => name === expected[index]), "Numeric filename order changed");
  const workloads = [
    ["Fresh name sort", "sandbox.query=''; sandbox.category=''; sandbox.visibleEntries=null; sandbox.sortedEntries=null; sandboxVisibleEntries()"],
    ["Repeat same view", "sandboxVisibleEntries()"],
    ["Search filter (cached sort)", "sandbox.query='file'; sandbox.category='text'; sandbox.visibleEntries=null; sandboxVisibleEntries()"],
  ];
  const results = [];
  for (const [workload, code] of workloads) {
    vm.runInContext(code, context); // Warm up each workload before sampling.
    const times = [];
    for (let sample = 0; sample < 7; sample++) {
      const start = performance.now();
      const entries = vm.runInContext(code, context, { timeout: 5000 });
      times.push(performance.now() - start);
      assert.equal(entries.length, files.length);
      assert.ok(Array.from(entries).every((entry, index) => entry.label === expected[index]), "Numeric sort/filter order changed");
    }
    times.sort((a, b) => a - b);
    results.push({ version: label, workload, medianMs: Number(times[3].toFixed(3)) });
  }
  return results;
}

export function loadSources(ref) {
  const read = (path) => ref ? execFileSync("git", ["show", `${ref}:${path}`], {
    cwd: root, encoding: "utf8", maxBuffer: 2 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"],
  }) : fs.readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
  try {
    const main = read("src/main.js");
    const sources = [];
    if (/\bcreateFilePicker\s*\(/.test(main)) sources.push(["file-picker.js", read("src/file-picker.js")]);
    sources.push(["main.js", main]);
    return sources;
  } catch (error) {
    throw new Error(`Unsupported benchmark baseline ${ref ?? "working tree"}: cannot load its matching source files`, { cause: error });
  }
}

export function runBenchmark(ref) {
  const results = [];
  if (ref) {
    try { results.push(...measure(ref, loadSources(ref))); }
    catch (error) { throw new Error(`Unsupported benchmark baseline ${ref}: expected the sandbox catalog contract (indexSandboxFiles/sandboxVisibleEntries and matching support files)`, { cause: error }); }
  }
  results.push(...measure("Working tree", loadSources()));
  return { files: files.length, samples: 7, runtime: process.version, results };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) console.log(JSON.stringify(runBenchmark(args[1]), null, 2));
