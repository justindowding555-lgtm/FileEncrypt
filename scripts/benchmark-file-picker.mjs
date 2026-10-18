import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import vm from "node:vm";

// Isolated performance investigation: synthetic files, no Tauri build, webview,
// user files, keys, or running app interaction. Compare the working directory
// function with a per-path-metadata baseline compiled only into this benchmark.
const sizes = [100, 1_000, 10_000];
const samples = 9;
const read = (name) => fs.readFileSync(new URL(`../${name}`, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const between = (source, start, end) => {
  const from = source.indexOf(start), to = source.indexOf(end, from + start.length);
  assert.ok(from >= 0 && to > from, `Cannot extract ${start}`);
  return source.slice(from, to);
};
const pickerSource = read("src/file-picker.js");
const rustSource = read("src-tauri/src/file_picker.rs");
const commands = read("src-tauri/src/commands.rs");
const guard = read("src-tauri/src/file_guard.rs");
const listing = between(rustSource, "fn directory(path:", "fn locations(");
assert.equal(listing.split("entry.metadata()").length, 2);
const baseline = listing.replace("fn directory(", "fn directory_per_path(")
  .replace("entry.metadata()", "fs::symlink_metadata(&path)");
const structs = ["PickerEntry", "PickerLocation", "PickerDirectory"].map((name) => {
  const match = rustSource.match(new RegExp(`pub struct ${name} \\{[\\s\\S]*?\\n\\}`));
  assert.ok(match, `Cannot extract ${name}`);
  return match[0];
}).join("\n");
const nativeSource = `
#![allow(dead_code)]
use std::{collections::{HashMap, HashSet}, fs, path::Path, time::Instant};
const MAX_ENTRIES: usize = 10_000;
${structs}
mod file_guard {
    use std::fs::Metadata;
    ${between(guard, "pub fn is_link(", "pub fn configure_read(")}
}
mod commands {
    use std::{fs, path::{Path, PathBuf}};
    ${between(commands, "pub(crate) fn representable_path(", "fn expand_paths_with_roots(")}
    ${between(commands, "pub(crate) fn comparison_path(", "fn bundle_root(")}
}
use commands::{comparison_path, representable_path};
${commands.match(/pub struct SelectedPaths \{[\s\S]*?\n\}/)[0]}
${between(commands, "fn expand_paths_with_roots(", "#[cfg(test)]\nfn expand_paths(")}
${between(commands, "fn walk_paths(", "#[tauri::command]\npub async fn pick_save_path(")}
${between(rustSource, "fn linked(metadata:", "fn directory(path:")}
${listing}
${baseline}
fn main() {
    let root = std::env::args().nth(1).expect("synthetic fixture root");
    for size in [100usize, 1_000, 10_000] {
        let folder = Path::new(&root).join(format!("files-{size}"));
        fs::create_dir(&folder).unwrap();
        for index in 0..size {
            fs::write(folder.join(format!("file-{}.txt", (index * 7919) % size)), b"synthetic").unwrap();
        }
        // Both functions must produce the same full listing on this fixture.
        let original = directory_per_path(&folder).unwrap();
        let alternative = directory(&folder).unwrap();
        assert_eq!(original.entries.len(), size);
        assert_eq!(alternative.entries.len(), size);
        for (a, b) in original.entries.iter().zip(&alternative.entries) {
            assert_eq!((&a.path, &a.name, a.folder, a.encrypted, a.archive, a.selectable),
                       (&b.path, &b.name, b.folder, b.encrypted, b.archive, b.selectable));
        }
        let mut current_times = Vec::new();
        let mut candidate_times = Vec::new();
        let mut selection_times = Vec::new();
        // Alternate order; filesystem caches have been warmed by the checks.
        for sample in 0..${samples} {
            for which in if sample % 2 == 0 { [0, 1] } else { [1, 0] } {
                let start = Instant::now();
                let result = if which == 0 { directory_per_path(&folder) } else { directory(&folder) }.unwrap();
                std::hint::black_box(result);
                let elapsed = start.elapsed().as_secs_f64() * 1000.0;
                if which == 0 { current_times.push(elapsed); } else { candidate_times.push(elapsed); }
            }
            let start = Instant::now();
            let selected = expand_paths_with_roots(vec![folder.to_str().unwrap().to_owned()]).unwrap();
            selection_times.push(start.elapsed().as_secs_f64() * 1000.0);
            assert_eq!(selected.paths.len(), size);
            assert_eq!(selected.roots.len(), size);
        }
        current_times.sort_by(f64::total_cmp);
        candidate_times.sort_by(f64::total_cmp);
        selection_times.sort_by(f64::total_cmp);
        println!("{size} {:.3} {:.3} {:.3}", current_times[${Math.floor(samples / 2)}], candidate_times[${Math.floor(samples / 2)}], selection_times[${Math.floor(samples / 2)}]);
    }
}
`;

function frontendBenchmark() {
  const refs = new Map();
  const element = (fragment = false) => ({
    fragment, children: [], style: {}, handlers: new Map(), scrollTop: 0,
    classList: { toggle() {} },
    append(...items) { for (const item of items) this.children.push(...(item.fragment ? item.children : [item])); },
    replaceChildren(...items) { this.children = []; this.append(...items); },
    setAttribute() {},
    addEventListener(name, callback) { this.handlers.set(name, callback); },
  });
  const document = {
    getElementById(id) { if (!refs.has(id)) refs.set(id, element()); return refs.get(id); },
    createElement: () => element(), createDocumentFragment: () => element(true),
  };
  const timers = new Map();
  let timerId = 0;
  const state = { files: [], keyLoaded: false };
  const context = vm.createContext({
    document, getState: () => state, icon: () => element(),
    setTimeout(callback, delay) { timers.set(++timerId, { callback, delay }); return timerId; },
    clearTimeout(id) { timers.delete(id); },
  });
  // Expose existing functions only in the in-memory copy used for measurement.
  vm.runInContext(read("src/file-types.js"), context);
  const marker = "return { open, init, applyStatus, applySelection, applyChanges, startWarmup, applyActivity, applyWarmupProgress };";
  assert.ok(pickerSource.includes(marker), "Picker benchmark hook needs updating");
  vm.runInContext(pickerSource.replace(marker,
    "return { init, benchmark: { picker, setEntries, render, invalidateCatalog } };"), context);
  const instance = vm.runInContext(`createFilePicker({document, getState, icon,
    isBlocked: () => false, baseName: (value) => value.split('/').at(-1),
    invoke: () => { throw new Error('Benchmark must not invoke Tauri'); }})`, context);
  instance.init();
  const { picker, setEntries, render, invalidateCatalog } = instance.benchmark;
  picker.active = true;
  picker.path = "C:/synthetic";
  const measure = (work) => {
    work();
    const times = Array.from({ length: samples }, () => {
      const start = performance.now(); work(); return performance.now() - start;
    }).sort((a, b) => a - b);
    return Number(times[Math.floor(samples / 2)].toFixed(3));
  };
  const results = sizes.map((size) => {
    const entries = Array.from({ length: size }, (_, index) => ({
      path: `C:/synthetic/file-${(index * 7919) % size}.txt`,
      name: `file-${(index * 7919) % size}.txt`, selectable: true,
      folder: false, encrypted: false, archive: false,
    }));
    // Production Rust sends lowercase lexicographic order before JS applies
    // numeric order. Match that input rather than exaggerate with random order.
    entries.sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
    setEntries(entries);
    const freshSortAndRenderMs = measure(() => { picker.query = ""; invalidateCatalog(); render(true); });
    const cachedViewMs = measure(() => render());
    let query = false;
    const searchAndRenderMs = measure(() => { query = !query; picker.query = query ? "file-9" : "file-1"; render(true); });
    picker.query = ""; render(true);
    assert.equal(refs.get("picker-item-count").textContent, `${size} items`);
    const visibleRows = refs.get("picker-list").children.length;
    assert.ok(visibleRows < 30, "Picker no longer virtualizes these rows");
    // Capture the delay through the actual input listener, without sleeping.
    timers.clear();
    refs.get("picker-search").value = "file-9";
    refs.get("picker-search").handlers.get("input")();
    const inputTimer = [...timers.values()];
    assert.equal(inputTimer.length, 1);
    inputTimer[0].callback();
    return { entries: size, freshSortAndRenderMs, cachedViewMs, searchAndRenderMs,
      inputDelayMs: inputTimer[0].delay, visibleRows };
  });
  return results;
}

const tempRoot = path.resolve(os.tmpdir());
const temporary = fs.mkdtempSync(path.join(tempRoot, "fileencrypt-picker-benchmark-"));
try {
  const sourcePath = path.join(temporary, "picker-benchmark.rs");
  const executable = path.join(temporary, process.platform === "win32" ? "picker-benchmark.exe" : "picker-benchmark");
  fs.writeFileSync(sourcePath, nativeSource);
  const compiler = execFileSync("rustc", ["--version"], { encoding: "utf8", windowsHide: true }).trim();
  // Default rustc settings are unoptimized: no production build or installer.
  execFileSync("rustc", ["--edition=2021", sourcePath, "-o", executable], { windowsHide: true, timeout: 60_000, stdio: ["ignore", "pipe", "pipe"] });
  const output = execFileSync(executable, [temporary], { encoding: "utf8", windowsHide: true, timeout: 60_000 });
  const native = output.trim().split(/\r?\n/).map((line) => {
    const [entries, perPathMetadataListingMs, currentListingMs, folderAcceptMs] = line.split(" ").map(Number);
    return { entries, perPathMetadataListingMs, currentListingMs, folderAcceptMs,
      speedup: Number((perPathMetadataListingMs / currentListingMs).toFixed(2)) };
  });
  console.log(JSON.stringify({ runtime: process.version, compiler, platform: process.platform,
    samples, nativeBuild: "unoptimized standalone extraction",
    limits: "Warm synthetic flat folders; no IPC, real DOM layout/paint, encrypted headers, network/cloud latency, or live Everything comparison.",
    native, frontend: frontendBenchmark() }, null, 2));
} finally {
  // Delete only the exact directory this process created in the named temp root.
  assert.equal(path.dirname(path.resolve(temporary)), tempRoot);
  assert.ok(path.basename(temporary).startsWith("fileencrypt-picker-benchmark-"));
  assert.equal(fs.lstatSync(temporary).isSymbolicLink(), false);
  fs.rmSync(temporary, { recursive: true, force: true });
}
