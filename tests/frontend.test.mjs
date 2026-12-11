import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { createHash } from "node:crypto";
import { inspectHtml } from "../scripts/check-html.mjs";

function fixture(invoke, script = "main", automaticVerification = false, automaticDecode = true, explicitArchiveClassification = false) {
  let created = 0;
  let nextTimer = 0;
  const timers = new Map();
  const frames = new Map();
  let nextFrame = 0;
  const refs = new Map();
  const markup = fs.readFileSync(new URL(`../src/${script === "main" ? "index.html" : "sandbox-preview.html"}`, import.meta.url), "utf8");
  const markupIds = new Set([...markup.matchAll(/\bid="([^"]+)"/g)].map((match) => match[1]));
  const events = new Map();
  const resizeObservers = [];
  function element(fragment = false) {
    const item = { fragment, children: [], handlers: new Map(), attributes: new Map(), value: "", checked: false, style: {}, offsetWidth: 220, offsetHeight: 120,
      classList: { toggle() {}, add() {}, remove() {} },
      append(...items) { for (const item of items) {
        this.children.push(...(item.fragment ? item.children : [item]));
        if (automaticDecode && item.contentWindow) queueMicrotask(() => {
          context.testFrame = item;
          vm.runInContext('handlePrivatePreviewMessage({source:testFrame.contentWindow,origin:"null",data:{channel:"fileencrypt-preview",type:"ready",kind:previewWindow.kind}})', context);
        });
      } },
      replaceChildren(...items) { this.children = []; this.append(...items); },
      setAttribute(name, value) { this.attributes.set(name, value); }, removeAttribute(name) { this.attributes.delete(name); },
      addEventListener(name, callback) { this.handlers.set(name, callback); }, focus() { if (!this.disabled) document.activeElement = this; },
      getBoundingClientRect() { return { left: 0, top: 0, right: 1100, bottom: 780 }; },
      contains(target) { return this === target || this.children.some((child) => child.contains?.(target)); },
      showModal() { this.open = true; }, close() { this.open = false; this.handlers.get("close")?.(); },
    };
    Object.defineProperty(item, "id", { get() { return this.elementId; }, set(value) { this.elementId = value; refs.set(value, this); } });
    return item;
  }
  const documentHandlers = new Map(), windowHandlers = new Map();
  const document = { readyState: "loading", documentElement: { dataset: { theme: "light" }, style: {} }, addEventListener(name, callback) { documentHandlers.set(name, callback); }, defaultView: {
    requestAnimationFrame(callback) { frames.set(++nextFrame, callback); return nextFrame; },
    cancelAnimationFrame(id) { frames.delete(id); },
    getComputedStyle(target) { return { paddingTop: target.paddingTop || "0px", paddingBottom: target.paddingBottom || "0px", getPropertyValue() { return ""; } }; },
    ResizeObserver: class { constructor(callback) { this.callback = callback; resizeObservers.push(this); } observe(target) { this.target = target; } },
  },
    getElementById(id) {
      if (!refs.has(id)) {
        assert.ok(markupIds.has(id), `Missing real HTML target: #${id}`);
        refs.set(id, element());
      }
      return refs.get(id);
    },
    createElement(tag) { created++; const item = element(); item.tagName = tag.toUpperCase(); if (tag === "iframe") item.contentWindow = { messages: [], postMessage(data) { this.messages.push(data); } }; return item; }, createDocumentFragment() { return element(true); },
  };
  const context = vm.createContext({ document, atob, TextDecoder, Error, window: { addEventListener(name, callback) { windowHandlers.set(name, callback); }, __TAURI__: {
    core: { invoke(command, args) {
      if (command === "begin_selection_session") return context.testBeginSelectionSession?.() ?? 1;
      if (command === "begin_inline_pinch_session") return 1;
      if (command === "classify_file_picker_archives" && script === "main" && !explicitArchiveClassification && !refs.get("picker-dialog")?.open) {
        return Promise.resolve(args.paths.map((input) => ({ input, state: "recognized", encrypted: true })));
      }
      if (command === "verify_selected_files" && !automaticVerification) {
        return Promise.resolve(args.paths.map((input) => ({ input, state: "verified", complete: true, entryCount: 1 })));
      }
      return invoke?.(command, args);
    } }, event: { async listen(name, callback) { events.set(name, callback); } },
  } },
    setTimeout(callback, delay) { const id = ++nextTimer; if (delay === 16) { queueMicrotask(callback); return id; } timers.set(id, { callback, delay }); return id; },
    clearTimeout(id) { timers.delete(id); },
  });
  for (const file of ["explorer-icons.js", "file-types.js", "sandbox-viewer.js", "sandbox-hashes.generated.js", "sandbox-content.js", "file-picker.js", "sandbox-preview.js", ...(script === "main" ? ["main.js"] : [])]) {
    vm.runInContext(fs.readFileSync(new URL(`../src/${file}`, import.meta.url), "utf8"), context);
  }
  return { context, refs, timers, frames, events, documentHandlers, windowHandlers, resize: () => resizeObservers.forEach((observer) => observer.callback()), count: () => created, evaluate: (code) => vm.runInContext(code, context),
    fireFrame() { for (const [id, callback] of [...frames]) { frames.delete(id); callback(); } },
    fireTimer() {
      const [id, timer] = timers.entries().next().value;
      timers.delete(id);
      return timer.callback();
    },
    fireDelay(delay) {
      const entry = [...timers].find(([, timer]) => timer.delay === delay);
      if (!entry) return;
      timers.delete(entry[0]);
      return entry[1].callback();
    },
  };
}

const fileActions = (row) => row.children[1];
const fileMenuButton = (row) => fileActions(row).children[0];
const filePanel = (row) => fileActions(row).children[1];
const fileDetail = (row) => filePanel(row).children[0];
const fileRemove = (row) => filePanel(row).children.at(-1);

test("added encrypted files and folder ZIPs verify with an icon before the filename", async () => {
  let finish;
  const calls = [];
  const ui = fixture((command, args) => {
    calls.push({ command, args });
    return new Promise((resolve) => { finish = resolve; });
  }, "main", true);
  ui.evaluate('state.keyLoaded=true; state.keyRevision=1; fileVerification.ready=true; state.archiveClasses.set(pathIdentity("C:/folder/bundle.zip"),{state:"recognized"}); renderResults([{input:"earlier.txt",ok:true,message:"Encrypted"}]); addSelectedFiles({paths:["C:/folder/one.fenc","C:/folder/bundle.zip","C:/folder/plain.txt"],roots:{"C:/folder/one.fenc":"C:/folder"}})');
  assert.equal(calls.length, 1);
  assert.equal(calls[0].command, "verify_selected_files");
  assert.equal(JSON.stringify(calls[0].args), '{"paths":["C:/folder/one.fenc","C:/folder/bundle.zip"],"keyRevision":1}');
  const rows = ui.refs.get("file-list").children;
  const heading = rows[0].children[0].children[0];
  assert.match(heading.children[0].className, /is-checking/);
  assert.match(rows[0].children[0].children[2].className, /file-glyph-encryptedFile/);
  assert.match(rows[1].children[0].children[2].className, /file-glyph-archive/);
  assert.equal(rows[1].children[0].children[2].innerHTML, ui.evaluate('EXPLORER_ICONS.archive'));
  assert.equal(heading.children[1].textContent, "one.fenc");
  assert.equal(rows[0].children[0].children.length, 3);
  assert.equal(filePanel(rows[0]).hidden, true);
  assert.equal(rows[2].children[0].children[0].children.length, 2);
  assert.match(rows[2].children[0].children[0].children[0].className, /is-unencrypted/);
  assert.equal(ui.refs.get("action-hint").textContent, "1 file ready to encrypt. 2 files awaiting verification.");
  const before = ui.count();
  finish(calls[0].args.paths.map((input) => ({ input, state: "verified", complete: true,
    originalName: input.endsWith(".fenc") ? "private notes.txt" : "Photos.zip", entryCount: input.endsWith(".zip") ? 2 : 1 })));
  await settle();
  assert.match(heading.children[0].className, /is-verified/);
  assert.match(heading.children[0].innerHTML, /<circle/);
  assert.equal(ui.count(), before);
  assert.equal(ui.refs.get("action-hint").textContent, "1 file ready to encrypt. 2 files verified and ready to view or decrypt.");
  assert.equal(heading.children[1].textContent, "private notes.txt");
  assert.match(fileDetail(rows[0]).textContent, /TXT file · Verified/);
  assert.equal(rows[0].children[0].children[1].textContent, fileDetail(rows[0]).textContent);
  assert.match(rows[0].children[0].children[2].className, /file-glyph-text/);
  assert.equal(fileMenuButton(rows[0]).attributes.get("aria-label"), "Actions for private notes.txt");
  assert.match(fileMenuButton(rows[0]).innerHTML, /<circle/);
  assert.equal(heading.children[1].title, "private notes.txt · C:/folder/one.fenc");
  assert.equal(fileDetail(rows[1]).textContent, "ZIP file · 2 files · Verified");
  assert.match(rows[1].children[0].children[2].className, /file-glyph-archive/);
  assert.equal(rows[1].children[0].children[0].children[1].textContent, "Photos.zip");
  assert.equal(rows[1].children[0].children[0].children[1].title, "Photos.zip · C:/folder/bundle.zip");
  assert.equal(ui.refs.get("result-summary").textContent, "1 succeeded, 0 failed");
  assert.equal(ui.evaluate('fileVerification.labels.get("C:/folder/one.fenc").retryCheck.hidden'), true);
  assert.doesNotMatch(fs.readFileSync(new URL("../src/main.js", import.meta.url), "utf8"), /Expected result/);
});

test("encryption replaces successful inputs, keeps failures, and remembers only selected output paths", async () => {
  const results = [
    { input: "C:/folder/one.txt", output: "C:/output/one.fenc", ok: true, deletion: { state: "retained", source: "C:/folder/one.txt" } },
    { input: "C:/folder/two.txt", output: "C:/output/two.fenc", ok: true },
    { input: "C:/folder/failed.txt", output: null, ok: false },
  ];
  const saves = [];
  const ui = fixture(async (command, args) => {
    if (command === "run_job") return results;
    if (command === "get_status") return { keyLoaded: true, fingerprint: "1234" };
    if (command === "remember_selected_files") saves.push(JSON.parse(JSON.stringify(args.selection)));
  });
  ui.evaluate('state.keyLoaded=true; state.keyFingerprint="1234"; addSelectedFiles({paths:["C:/folder/one.txt","C:/folder/two.txt","C:/folder/failed.txt","C:/unprocessed.txt","C:/output/one.fenc"],roots:{"C:/folder/one.txt":"C:/folder","C:/folder/failed.txt":"C:/folder"}}); state.pendingJob={request:{operation:"encrypt"},preview:{canRun:true},revision:state.planRevision}');
  await ui.evaluate("startJob();");
  await ui.evaluate("flushSelectedFiles()");
  const expected = ["C:/output/one.fenc", "C:/output/two.fenc", "C:/folder/failed.txt", "C:/unprocessed.txt"];
  assert.equal(ui.evaluate("JSON.stringify(state.files)"), JSON.stringify(expected));
  assert.equal(ui.evaluate("state.fileSet.size"), 4);
  assert.equal(ui.refs.get("file-list").children.length, 4);
  assert.equal(ui.refs.get("action-hint").textContent, "2 files ready to encrypt. 2 files awaiting verification.");
  assert.deepEqual(saves.at(-1), { paths: expected, roots: { "C:/folder/failed.txt": "C:/folder" } });
});

test("ZIP encryption selects the shared archive once and does not re-add removed inputs", async () => {
  let finish;
  const ui = fixture(async (command) => {
    if (command === "run_job") return new Promise((resolve) => { finish = resolve; });
    if (command === "get_status") return { keyLoaded: true, fingerprint: "1234" };
  });
  ui.evaluate('state.keyLoaded=true; state.keyFingerprint="1234"; addSelectedFiles(["C:/one.txt","C:/two.txt","C:/removed.txt"]); state.pendingJob={request:{operation:"encrypt",zip:true},preview:{canRun:true},revision:state.planRevision}');
  const running = ui.evaluate("startJob()");
  ui.evaluate('state.keyLoaded=false; state.keyDisconnected=true; renderControls()');
  fileRemove(ui.refs.get("file-list").children[2]).handlers.get("click")();
  finish([
    { input: "C:/one.txt", output: "C:/bundle.zip", ok: true },
    { input: "C:/two.txt", output: "C:/bundle.zip", ok: true },
    { input: "C:/removed.txt", output: "C:/removed.fenc", ok: true },
  ]);
  await running;
  assert.equal(ui.evaluate("JSON.stringify(state.files)"), '["C:/bundle.zip"]');
  assert.equal(ui.evaluate("state.fileSet.size"), 1);
});

test("verified original filenames and type icons clear on key loss and failed verification", () => {
  const ui = fixture();
  ui.evaluate('state.keyLoaded=true; state.keyFingerprint="1234"; state.keyRevision=1; state.archiveClasses.set(pathIdentity("C:/bundle.zip"),{state:"recognized"}); addSelectedFiles(["C:/opaque.fenc","C:/bundle.zip","C:/plain.zip"]); fileVerification.entries.set("C:/opaque.fenc",{state:"verified",originalName:"secret.txt"}); updateFileVerification("C:/opaque.fenc"); fileVerification.entries.set("C:/bundle.zip",{state:"verified",originalName:"private.zip"}); updateFileVerification("C:/bundle.zip")');
  const row = ui.refs.get("file-list").children[0];
  const glyphs = ui.refs.get("file-list").children.map((item) => item.children[0].children[2]);
  const hiddenIcons = ui.evaluate('[EXPLORER_ICONS.encryptedFile, EXPLORER_ICONS.archive, EXPLORER_ICONS.archive]');
  assert.match(glyphs[0].className, /file-glyph-text/);
  assert.match(glyphs[1].className, /file-glyph-archive/);
  assert.match(glyphs[2].className, /file-glyph-archive/);
  const name = row.children[0].children[0].children[1];
  const detail = fileDetail(row);
  assert.equal(name.textContent, "secret.txt");
  ui.evaluate('applyStatus({keyLoaded:false,startupKeyUnavailable:true,fingerprint:null,keyRevision:2},false)');
  assert.equal(name.textContent, "opaque.fenc");
  assert.match(row.children[0].children[1].textContent, /Encrypted file/);
  assert.deepEqual(glyphs.map((glyph) => glyph.innerHTML), Array.from(hiddenIcons));
  assert.match(row.children[0].children[2].className, /file-glyph-encryptedFile/);
  assert.equal(name.title, "C:/opaque.fenc");
  assert.match(detail.textContent, /Encrypted file · Key disconnected/);
  assert.doesNotMatch(detail.textContent, /secret|TXT/);
  ui.evaluate('state.keyLoaded=true; state.keyDisconnected=false; fileVerification.entries.set("C:/opaque.fenc",{state:"failed",originalName:"untrusted.txt"}); updateFileVerification("C:/opaque.fenc")');
  assert.equal(name.textContent, "opaque.fenc");
  assert.match(detail.textContent, /Encrypted file · Verification failed/);
  assert.doesNotMatch(detail.textContent, /untrusted|TXT/);
  assert.deepEqual(glyphs.map((glyph) => glyph.innerHTML), Array.from(hiddenIcons));
  ui.evaluate('renderFiles()');
  assert.deepEqual(ui.refs.get("file-list").children.map((item) => item.children[0].children[2].innerHTML), Array.from(hiddenIcons));
});

test("key loss, emergency lock, and key replacement hide decrypted media types until verified again", () => {
  const statuses = [
    { keyLoaded: false, fingerprint: "1234", keyRevision: 1 },
    { keyLoaded: false, startupKeyUnavailable: true, fingerprint: null, keyRevision: 2 },
    { keyLoaded: true, emergencyLocked: true, fingerprint: "1234", keyRevision: 2 },
    { keyLoaded: true, fingerprint: "other", keyRevision: 2 },
  ];
  for (const status of statuses) {
    const ui = fixture();
    ui.evaluate('state.keyLoaded=true; state.keyFingerprint="1234"; state.keyRevision=1; addSelectedFiles(["C:/image.fenc","C:/audio.fenc","C:/video.fenc","C:/archive.fenc","C:/plain.png"])');
    const types = ["image", "audio", "video", "archive"];
    for (const [index, extension] of ["png", "mp3", "mp4", "zip"].entries()) {
      ui.context.path = `C:/${types[index]}.fenc`;
      ui.context.originalName = `secret.${extension}`;
      ui.evaluate('fileVerification.entries.set(path,{state:"verified",originalName}); updateFileVerification(path)');
    }
    const glyphs = () => ui.refs.get("file-list").children.map((row) => row.children[0].children[2]);
    assert.deepEqual(glyphs().map((glyph) => glyph.className), [...types, "image"].map((kind) => `file-glyph file-glyph-${kind}`));
    ui.context.status = status;
    ui.evaluate('applyStatus(status,false)');
    const hiddenKinds = ["encryptedFile", "encryptedFile", "encryptedFile", "encryptedFile", "image"].map((kind) => `file-glyph file-glyph-${kind}`);
    assert.deepEqual(glyphs().map((glyph) => glyph.className), hiddenKinds);
    ui.evaluate('renderFiles()');
    assert.deepEqual(glyphs().map((glyph) => glyph.className), hiddenKinds);
    ui.evaluate('state.keyLoaded=true; state.keyDisconnected=false; fileVerification.entries.set("C:/image.fenc",{state:"verified",originalName:"secret.png"}); updateFileVerification("C:/image.fenc")');
    assert.equal(glyphs()[0].className, "file-glyph file-glyph-image");
    for (const verificationState of ["pending", "checking", "failed", "deferred"]) {
      ui.context.verificationState = verificationState;
      ui.evaluate('fileVerification.entries.set("C:/image.fenc",{state:verificationState,originalName:"secret.png"}); updateFileVerification("C:/image.fenc")');
      assert.equal(glyphs()[0].className, "file-glyph file-glyph-encryptedFile");
    }
  }
});

test("automatic verification handles large selections in bounded batches", async () => {
  const batches = [];
  const ui = fixture(async (command, args) => {
    assert.equal(command, "verify_selected_files");
    batches.push(args.paths.length);
    return args.paths.map((input) => ({ input, state: "verified", complete: true }));
  }, "main", true);
  ui.evaluate('state.keyLoaded=true; fileVerification.ready=true; addSelectedFiles(Array.from({length:70},(_,i)=>`C:/folder/${i}.fenc`))');
  await settle();
  assert.deepEqual(batches, [32, 32, 6]);
  assert.equal(ui.evaluate('[...fileVerification.entries.values()].every(result=>result.state==="verified")'), true);
  assert.equal(ui.refs.get("action-hint").textContent, "70 files verified and ready to view or decrypt.");
  assert.equal(ui.evaluate("state.busy"), false);
});

test("key changes invalidate checkmarks and ignore verification from the previous key", async () => {
  const requests = [];
  const ui = fixture((command, args) => new Promise((resolve) => { requests.push({ args, resolve }); }), "main", true);
  ui.evaluate('fileVerification.ready=true; addSelectedFiles(["C:/private.fenc"])');
  assert.equal(requests.length, 0);
  ui.context.loaded = { ...savedKeyStatus, keyRevision: 1 };
  ui.evaluate('applyStatus(loaded,false)');
  assert.equal(requests.length, 1);
  ui.context.changed = { ...savedKeyStatus, fingerprint: "other", keyRevision: 2 };
  ui.evaluate('applyStatus(changed,false)');
  requests[0].resolve([{ input: "C:/private.fenc", state: "verified", complete: true }]);
  await settle();
  assert.equal(requests.length, 2);
  assert.equal(requests[1].args.keyRevision, 2);
  assert.equal(ui.evaluate('fileVerification.entries.get("C:/private.fenc").state'), "checking");
  requests[1].resolve([{ input: "C:/private.fenc", state: "failed", message: "Authentication failed" }]);
  await settle();
  assert.match(ui.refs.get("file-list").children[0].children[0].children[0].children[0].title, /Authentication failed/);
  assert.equal(ui.refs.get("action-hint").textContent, "1 file failed verification.");
});

test("removing and adding the same file ignores the previous verification result", async () => {
  const requests = [];
  const ui = fixture((command, args) => new Promise((resolve) => { requests.push({ args, resolve }); }), "main", true);
  ui.evaluate('state.keyLoaded=true; fileVerification.ready=true; addSelectedFiles(["C:/private.fenc"])');
  fileRemove(ui.refs.get("file-list").children[0]).handlers.get("click")();
  ui.evaluate('addSelectedFiles(["C:/private.fenc"])');
  requests[0].resolve([{ input: "C:/private.fenc", state: "verified", complete: true }]);
  await settle();
  assert.equal(requests.length, 2);
  assert.equal(ui.evaluate('fileVerification.entries.get("C:/private.fenc").state'), "checking");
  requests[1].resolve([{ input: "C:/private.fenc", state: "verified", complete: false, message: "Older ZIP completeness cannot be authenticated." }]);
  await settle();
  const badge = ui.refs.get("file-list").children[0].children[0].children[0].children[0];
  assert.match(badge.className, /is-partial/);
  assert.match(badge.title, /completeness/);
});

test("verification pauses for foreground work without repeatedly retrying a paused batch", async () => {
  let calls = 0;
  const ui = fixture(async (command, args) => {
    calls++;
    return args.paths.map((input) => ({ input, state: calls === 1 ? "pending" : "verified", complete: true }));
  }, "main", true);
  ui.evaluate('state.keyLoaded=true; state.busy=true; fileVerification.ready=true; addSelectedFiles(["C:/private.fenc"])');
  await settle();
  assert.equal(calls, 0);
  ui.evaluate('state.busy=false; startAutomaticVerification()');
  await settle();
  assert.equal(calls, 1);
  ui.evaluate('startAutomaticVerification()');
  await settle();
  assert.equal(calls, 2);
  assert.equal(ui.evaluate('fileVerification.entries.get("C:/private.fenc").state'), "verified");
});

test("large selections stay paged and unrelated actions do not recreate rows", async () => {
  const ui = fixture();
  ui.evaluate('addSelectedFiles(Array.from({length:10000},(_,i)=>`C:/folder/${i}.txt`))');
  assert.equal(ui.refs.get("file-list").children.length, 100);
  const before = ui.count();
  await ui.evaluate("run(async()=>null,false)");
  assert.equal(ui.count(), before);
  ui.evaluate('addSelectedFiles(Array.from({length:10000},(_,i)=>`C:/folder/${i}.txt`))');
  assert.equal(ui.evaluate("state.files.length"), 10000);
  assert.equal(ui.evaluate("state.fileSet.size"), 10000);
});

test("selection additions enforce the total limit before changing files or roots", () => {
  const calls = [];
  const ui = fixture(async (command) => { calls.push(command); });
  ui.evaluate('savedSelection.ready=true; addSelectedFiles(Array.from({length:6000},(_,i)=>`C:/first/${i}.txt`))');
  const before = calls.length;
  assert.throws(() => ui.evaluate('addSelectedFiles({paths:["C:/first/0.txt",...Array.from({length:6000},(_,i)=>`C:/second/${i}.txt`)],roots:{"C:/first/0.txt":"C:/changed"}})'), /at most 10,000 files in total/);
  assert.equal(ui.evaluate("state.files.length"), 6000);
  assert.equal(ui.evaluate("state.fileSet.size"), 6000);
  assert.equal(ui.evaluate("state.folderRoots.size"), 0);
  assert.equal(calls.length, before);
  ui.evaluate('addSelectedFiles(Array.from({length:4000},(_,i)=>`C:/second/${i}.txt`)); addSelectedFiles(["C:/second/0.txt","C:/second/0.txt"])');
  assert.equal(ui.evaluate("state.files.length"), 10000);
  assert.throws(() => ui.evaluate('addSelectedFiles(["C:/extra.txt"])'), /at most 10,000/);
});

test("partial key rotation rechecks selected files even when the old key stays loaded", async () => {
  let rotated = false;
  let checks = 0;
  const status = { ...savedKeyStatus, keyRevision: 1 };
  const ui = fixture(async (command, args) => {
    if (command === "get_status") return status;
    if (command === "restore_selected_files") return { paths: [], roots: {} };
    if (command === "verify_selected_files") {
      checks++;
      return args.paths.map((input) => ({ input, state: rotated && input === "C:/first.fenc" ? "failed" : "verified", complete: true }));
    }
    if (command === "rotate_key") {
      rotated = true;
      return { results: [{ input: "C:/first.fenc", output: "C:/rotated.fenc", ok: true }, { input: "C:/second.fenc", ok: false }], status, newKeyPath: "C:/new.key", notice: "Rotation was incomplete. New key file: C:/new.key." };
    }
  }, "main", true);
  await ui.evaluate("init()");
  ui.evaluate('addSelectedFiles(["C:/first.fenc","C:/second.fenc"])');
  await settle();
  assert.equal(checks, 1);
  assert.equal(ui.evaluate('fileVerification.entries.get("C:/first.fenc").state'), "verified");
  await ui.refs.get("rotate-key").handlers.get("click")();
  await settle();
  assert.equal(checks, 2);
  assert.equal(ui.evaluate('fileVerification.entries.get("C:/first.fenc").state'), "failed");
  assert.equal(ui.evaluate('fileVerification.entries.get("C:/second.fenc").state'), "verified");
  assert.equal(ui.evaluate("state.results.length"), 2);
  assert.match(ui.refs.get("alert").textContent, /C:\/new\.key/);
});

test("rotation reports preserve recovery instructions during emergency lock", async () => {
  const ui = fixture(async (command) => {
    if (command === "get_status") return { ...savedKeyStatus, keyRevision: 1 };
    if (command === "restore_selected_files") return { paths: [], roots: {} };
    if (command === "rotate_key") return {
      results: [{ input: "C:/first.fenc", output: "C:/rotated.fenc", ok: true }],
      status: { ...savedKeyStatus, keyRevision: 2, keyLoaded: false, emergencyLocked: true, message: "Unable to read the saved key." },
      newKeyPath: "C:/new.key", notice: "Files were rotated, but the new key could not be activated. New key file: C:/new.key.",
    };
  });
  await ui.evaluate("init()");
  ui.evaluate('addSelectedFiles(["C:/first.fenc"])');
  await ui.refs.get("rotate-key").handlers.get("click")();
  assert.equal(ui.evaluate("state.results.length"), 1);
  assert.equal(ui.refs.get("startup-key-dialog").open, true);
  assert.match(ui.refs.get("key-recovery-alert").textContent, /New key file: C:\/new\.key/);
});

test("removing a file on a later page updates the correct selection", () => {
  const ui = fixture();
  ui.evaluate('addSelectedFiles(Array.from({length:250},(_,i)=>`C:/folder/${i}.txt`))');
  ui.refs.get("file-pages").children[2].handlers.get("click")();
  const remove = fileRemove(ui.refs.get("file-list").children[0]);
  remove.handlers.get("click")();
  assert.equal(ui.evaluate('state.fileSet.has(pathIdentity("C:/folder/100.txt"))'), false);
  assert.equal(ui.evaluate('state.fileSet.has(pathIdentity("C:/folder/0.txt"))'), true);
  assert.equal(ui.evaluate("state.files.length"), 249);
});

test("results and previews render a bounded number of rows", () => {
  const ui = fixture();
  ui.evaluate('renderResults(Array.from({length:10000},(_,i)=>({input:`${i}.fenc`,ok:true,message:"Verified"})))');
  assert.equal(ui.refs.get("results").children.length, 100);
  ui.evaluate('renderPaged("preview-list","preview-pages",Array.from({length:10000},(_,i)=>i),()=>document.createElement("li"))');
  assert.equal(ui.refs.get("preview-list").children.length, 100);
});

test("Verify shows original names and counts files inside ZIPs without implying saved outputs", async () => {
  const results = [
    { input: "C:/opaque.fenc", originalName: "private notes.txt", output: null, ok: true, message: "Verified" },
    { input: "C:/bundle.zip / a.fenc", originalName: "first/report.txt", output: null, ok: true, message: "Verified" },
    { input: "C:/bundle.zip / b.fenc", originalName: "second/report.txt", output: null, ok: true, message: "Verified" },
    { input: "C:/bundle.zip / damaged.fenc", originalName: "unverified.txt", output: null, ok: false, message: "Authentication failed" },
  ];
  const calls = [];
  const ui = fixture(async (command, args) => {
    calls.push({ command, args });
    if (command === "run_job") return results;
    return { keyLoaded: true, keyPath: "C:/vault.key", fingerprint: "1234" };
  });
  ui.evaluate('state.keyLoaded=true; state.pendingJob={request:{operation:"verify",paths:["C:/opaque.fenc","C:/bundle.zip"]},preview:{canRun:true},revision:state.planRevision}');
  await ui.evaluate("startJob()");
  assert.equal(ui.refs.get("result-summary").textContent, "4 files | 3 verified, 1 failed");
  const rows = ui.refs.get("results").children.map((item) => item.children[0]);
  assert.equal(rows[0].children[0].textContent, "private notes.txt");
  assert.equal(rows[0].children[1].textContent, "Verified");
  assert.equal(rows[0].children[0].title, "C:/opaque.fenc → private notes.txt");
  assert.equal(rows[1].children[0].textContent, "first/report.txt");
  assert.equal(rows[2].children[0].textContent, "second/report.txt");
  assert.match(rows[3].children[0].textContent, /damaged\.fenc$/);
  assert.doesNotMatch(rows[3].children[0].textContent, /unverified/);
  assert.deepEqual(calls.map(({ command }) => command), ["run_job", "get_status"]);
  assert.equal(calls[0].args.request.operation, "verify");
  ui.context.singleResult = [results[0]];
  ui.evaluate('renderResults(singleResult, "verify")');
  assert.equal(ui.refs.get("result-summary").textContent, "1 file | 1 verified, 0 failed");
});


test("deletion retry updates the original status without repeating the successful copy", async () => {
  const calls = [];
  const ui = fixture(async (command, args) => {
    calls.push({ command, args });
    return { state: "removed", source: "C:/source.txt", reason: null, retryId: null };
  });
  ui.evaluate('renderResults([{input:"C:/source.txt",output:"C:/saved.fenc",ok:true,message:"Encrypted",deletion:{state:"retained",source:"C:/source.txt",reason:"File is open",retryId:"receipt"}}])');
  assert.match(ui.refs.get("result-summary").textContent, /1 succeeded, 0 failed.*1 originals retained/);
  const button = ui.refs.get("results").children[0].children[0].children[3];
  assert.equal(button.textContent, "Retry deletion");
  await button.handlers.get("click")();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].command, "retry_deletion");
  assert.equal(calls[0].args.retryId, "receipt");
  assert.equal(ui.evaluate("state.results[0].ok"), true);
  assert.equal(ui.evaluate("state.results[0].deletion.state"), "removed");
  assert.equal(ui.refs.get("result-summary").textContent, "1 succeeded, 0 failed");
  assert.equal(ui.refs.get("results").children[0].children[0].children.length, 3);
  assert.equal(ui.refs.get("progress-panel").hidden, true);
});

test("pending deletions update automatically without blocking controls or requiring a button", async () => {
  let finish;
  const calls = [];
  const ui = fixture((command, args) => {
    calls.push({ command, args });
    return new Promise((resolve) => { finish = resolve; });
  });
  ui.evaluate('renderResults([{input:"bundle.zip",ok:true,message:"Decrypted",deletion:{state:"pending",source:"bundle.zip",retryId:"receipt"}}]); renderControls()');
  const text = ui.refs.get("results").children[0].children[0];
  assert.equal(text.children.length, 3);
  assert.match(text.children[2].textContent, /Checking automatically/);
  assert.equal(ui.timers.size, 1);
  const running = ui.fireTimer();
  assert.equal(calls[0].command, "check_pending_deletions");
  assert.equal(JSON.stringify(calls[0].args.retryIds), '["receipt"]');
  assert.equal(ui.evaluate("state.busy"), false);
  assert.equal(ui.evaluate("state.jobRunning"), false);
  assert.equal(ui.refs.get("add-files").disabled, false);
  assert.equal(ui.refs.get("cancel-job").disabled, true);
  await ui.evaluate("checkPendingDeletions()");
  assert.equal(calls.length, 1);
  finish([{ retryId: "receipt", deletion: { state: "removed", source: "bundle.zip", retryId: null, reason: null } }]);
  await running;
  assert.equal(ui.evaluate("state.results[0].deletion.state"), "removed");
  assert.equal(ui.refs.get("result-summary").textContent, "1 succeeded, 0 failed");
  assert.equal(ui.timers.size, 0);
});

test("automatic checks pause during jobs and do not redraw unchanged pending rows", async () => {
  let calls = 0;
  const ui = fixture(async () => {
    calls++;
    return [{ retryId: "receipt", deletion: { state: "pending", source: "bundle.zip", retryId: "receipt", reason: "Waiting" } }];
  });
  ui.evaluate('renderResults([{input:"bundle.zip",ok:true,message:"Decrypted",deletion:{state:"pending",source:"bundle.zip",retryId:"receipt",reason:"Waiting"}}]); state.busy=true');
  await ui.fireTimer();
  assert.equal(calls, 0);
  assert.equal(ui.timers.size, 1);
  ui.evaluate("state.busy=false");
  const before = ui.count();
  await ui.fireTimer();
  assert.equal(calls, 1);
  assert.equal(ui.count(), before);
  assert.equal(ui.timers.size, 1);
});

test("an in-flight automatic check cannot overwrite a newer report", async () => {
  let finish;
  const ui = fixture(() => new Promise((resolve) => { finish = resolve; }));
  ui.evaluate('renderResults([{input:"old.zip",ok:true,message:"Decrypted",deletion:{state:"pending",source:"old.zip",retryId:"old"}}])');
  const running = ui.fireTimer();
  ui.evaluate('renderResults([{input:"new.fenc",ok:true,message:"Verified"}])');
  finish([{ retryId: "old", deletion: { state: "removed", source: "old.zip", retryId: null } }]);
  await running;
  assert.equal(ui.evaluate("state.results[0].input"), "new.fenc");
  assert.equal(ui.evaluate("state.results[0].deletion"), undefined);
  assert.equal(ui.timers.size, 0);
});

test("a check finishing during another job still records the confirmed deletion", async () => {
  let finish;
  const ui = fixture(() => new Promise((resolve) => { finish = resolve; }));
  ui.evaluate('renderResults([{input:"bundle.zip",ok:true,message:"Decrypted",deletion:{state:"pending",source:"bundle.zip",retryId:"receipt"}}])');
  const running = ui.fireTimer();
  ui.evaluate("state.busy=true; state.jobRunning=true");
  finish([{ retryId: "receipt", deletion: { state: "removed", source: "bundle.zip", retryId: null } }]);
  await running;
  assert.equal(ui.evaluate("state.results[0].deletion.state"), "removed");
  assert.equal(ui.evaluate("state.busy"), true);
  assert.equal(ui.evaluate("state.jobRunning"), true);
  assert.equal(ui.timers.size, 0);
});

test("automatic checks cover pending rows across pages in bounded batches and leave retained files alone", async () => {
  const checked = new Set();
  const sizes = [];
  const ui = fixture(async (command, { retryIds }) => {
    assert.equal(command, "check_pending_deletions");
    sizes.push(retryIds.length);
    return retryIds.map((retryId) => {
      checked.add(retryId);
      return { retryId, deletion: { state: "pending", source: `${retryId}.zip`, retryId, reason: "Waiting" } };
    });
  });
  ui.evaluate('renderResults([...Array.from({length:250},(_,i)=>({input:`${i}.zip`,ok:true,message:"Decrypted",deletion:{state:"pending",source:`${i}.zip`,retryId:String(i),reason:"Waiting"}})), {input:"retained.txt",ok:true,deletion:{state:"retained",source:"retained.txt",retryId:"retained"}}, {input:"expired.zip",ok:true,deletion:{state:"pending",source:"expired.zip",retryId:null}}])');
  for (let i = 0; i < 3; i++) await ui.fireTimer();
  assert.equal(checked.size, 250);
  assert.equal(checked.has("retained"), false);
  assert.ok(sizes.every((size) => size <= 100));
  assert.equal(ui.evaluate("state.results[250].deletion.retryId"), "retained");
  assert.equal(ui.refs.get("results").children.length, 100);
  assert.equal(ui.timers.size, 1);
  ui.evaluate("renderResults([])");
  assert.equal(ui.timers.size, 0);
});

test("automatic checks back off after errors and stop on an expired receipt without claiming retention", async () => {
  let calls = 0;
  const ui = fixture(async () => {
    if (++calls <= 4) throw new Error("IPC unavailable");
    return [{ retryId: "receipt", deletion: null }];
  });
  ui.evaluate('renderResults([{input:"bundle.zip",ok:true,message:"Decrypted",deletion:{state:"pending",source:"bundle.zip",retryId:"receipt"}}])');
  for (const expectedDelay of [2000, 4000, 8000, 10000]) {
    await ui.fireTimer();
    assert.equal(ui.timers.values().next().value.delay, expectedDelay);
    assert.equal(ui.evaluate("state.results[0].deletion.state"), "pending");
  }
  await ui.fireTimer();
  assert.equal(ui.evaluate("state.results[0].deletion.state"), "pending");
  assert.equal(ui.evaluate("state.results[0].deletion.retryId"), null);
  assert.match(ui.evaluate("state.results[0].deletion.reason"), /no longer available/);
  assert.equal(ui.timers.size, 0);
});

const savedKeyStatus = { keyLoaded: true, keyPath: "C:/vault.key", fingerprint: "1234", sandboxAvailable: true };
const textPreview = (text = "private contents") => ({ kind: "text", mime: "text/plain", data: Buffer.from(text).toString("base64") });

test("encrypted selections keep key-dependent actions disabled without a duplicate Files warning", () => {
  const ui = fixture();
  ui.evaluate('addSelectedFiles(["C:/notes.txt"])');
  ui.evaluate('addSelectedFiles(["C:/private.FENC", "C:/bundle.zip"])');
  assert.equal(ui.refs.has("missing-key-warning"), false);
  assert.equal(ui.refs.get("decrypt").disabled, true);
  assert.equal(ui.refs.get("view-sandbox").disabled, true);
  assert.doesNotMatch(fs.readFileSync(new URL("../src/index.html", import.meta.url), "utf8"), /id="missing-key-warning"/);
  ui.context.status = savedKeyStatus;
  ui.evaluate("applyStatus(status, false)");
  assert.equal(ui.refs.get("decrypt").disabled, false);
});

const disconnectedKeyStatus = {
  keyLoaded: false, keyPath: "C:/vault.key", fingerprint: null,
  sandboxAvailable: false, startupKeyUnavailable: true,
};

test("files and folders can be added without a key and show blue key badges until a key is loaded", async () => {
  const calls = [];
  const ui = fixture(async (command, args) => {
    calls.push(command);
    if (command === "get_status") return { keyLoaded: false, keyRevision: 0 };
    if (command === "browse_file_picker") return pickerDirectory("C:/", [pickerEntry("C:/folder", { folder: true })], null);
    if (command === "pick_input_files") return ["C:/notes.txt", "C:/private.fenc"];
    if (command === "expand_dropped_paths") return { paths: ["C:/folder/bundle.zip"], roots: { "C:/folder/bundle.zip": "C:/folder" } };
    if (command === "verify_selected_files") return args.paths.map((input) => ({ input, state: "verified", complete: true }));
  }, "main", true);
  await ui.evaluate("init()");
  assert.equal(ui.refs.get("add-files").disabled, false);
  assert.equal(ui.refs.has("add-folder"), false);
  const filesPicking = ui.refs.get("add-files").handlers.get("click")();
  await settle();
  await ui.refs.get("picker-system").handlers.get("click")();
  await filesPicking;
  const folderPicking = ui.refs.get("add-files").handlers.get("click")();
  await settle();
  pickerCheckbox(ui, "C:/folder").handlers.get("click")();
  await ui.refs.get("picker-accept").handlers.get("click")();
  await folderPicking;
  assert.equal(ui.evaluate("state.files.length"), 3);
  assert.equal(calls.includes("verify_selected_files"), false);
  for (const row of ui.refs.get("file-list").children) {
    const badge = row.children[0].children[0].children[0];
    assert.match(badge.className, /is-needsKey/);
    assert.equal(badge.innerHTML, ui.evaluate("EXPLORER_ICONS.needsKey"));
    assert.match(badge.title, /Load a key/);
    assert.ok(!fileMenuButton(row).disabled);
    assert.equal(fileRemove(row).disabled, false);
  }
  ui.context.loaded = { ...savedKeyStatus, keyRevision: 1 };
  ui.evaluate("applyStatus(loaded,false)");
  await settle();
  assert.match(ui.refs.get("file-list").children[0].children[0].children[0].children[0].className, /is-unencrypted/);
  assert.match(ui.refs.get("file-list").children[1].children[0].children[0].children[0].className, /is-verified/);
});

test("disconnected selection remains editable while a cancelled operation is winding down", async () => {
  const ui = fixture(async (command) => {
    if (command === "get_status") return { ...savedKeyStatus, keyRevision: 1 };
    if (command === "pick_input_files") return ["C:/new.fenc"];
    if (command === "browse_file_picker") return { path: "C:/", parent: null, entries: [], locations: [] };
  });
  await ui.evaluate("init()");
  ui.evaluate('addSelectedFiles(["C:/old.fenc"]); state.busy=true; state.jobRunning=true');
  ui.events.get("key-status-changed")({ payload: { ...disconnectedKeyStatus, keyRevision: 2 } });
  const remove = fileRemove(ui.refs.get("file-list").children[0]);
  assert.equal(remove.disabled, false);
  assert.equal(ui.refs.get("add-files").disabled, false);
  assert.equal(ui.refs.get("choose-recovery-key").disabled, false);
  ui.refs.get("choose-recovery-key").handlers.get("click")();
  assert.equal(ui.refs.get("startup-key-dialog").open, false);
  remove.handlers.get("click")();
  assert.equal(ui.evaluate("state.files.length"), 0);
  const picking = ui.refs.get("add-files").handlers.get("click")();
  await settle();
  await ui.refs.get("picker-system").handlers.get("click")();
  await picking;
  assert.equal(ui.evaluate('state.fileSet.has(pathIdentity("C:/new.fenc"))'), true);
  assert.equal(ui.evaluate("state.busy"), true, "editing the selection must not unlock the pending operation");
  assert.match(ui.refs.get("file-list").children[0].children[0].children[0].children[0].className, /is-disconnected/);
});

const settle = () => new Promise(setImmediate);

const pickerDirectory = (path, entries, parent = "C:/") => ({ path, parent, entries, locations: [{ label: "Home", path: "C:/" }] });
const pickerEntry = (path, options = {}) => ({ path, name: path.split("/").at(-1), folder: false,
  encrypted: /\.fenc$/i.test(path), archive: /\.zip$/i.test(path), selectable: true, ...options });
const pickerButton = (ui, path) => ui.refs.get("picker-list").children.map((row) => row.children[0]).find((button) => button.pickerPath === path);
const pickerCheckbox = (ui, path) => pickerButton(ui, path)?.pickerCheckbox;

test("one picker adds files, ZIPs, and multiple folders together while browsing preserves the selection", async () => {
  let accepted;
  const folder = "C:/vault/photos", other = "C:/vault/documents", zip = "C:/vault/bundle.zip", file = "C:/vault/notes.txt";
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return args.path === folder
      ? pickerDirectory(folder, [pickerEntry(`${folder}/image.png`)], "C:/vault")
      : pickerDirectory("C:/vault", [pickerEntry(folder, { folder: true }), pickerEntry(other, { folder: true }), pickerEntry(zip), pickerEntry(file)]);
    if (command === "classify_file_picker_archives") return args.paths.map((input) => ({ input, encrypted: false }));
    if (command === "expand_dropped_paths") {
      accepted = [...args.paths];
      return { paths: [zip, file, `${folder}/image.png`, `${other}/draft.txt`],
        roots: { [`${folder}/image.png`]: folder, [`${other}/draft.txt`]: other } };
    }
  });
  ui.evaluate("filePicker.init()");
  const picking = ui.evaluate("selectFiles(()=>filePicker.open())");
  await settle();
  assert.equal(ui.refs.get("picker-heading").textContent, "Choose files or folders");
  pickerButton(ui, zip).handlers.get("click")();
  assert.equal(ui.refs.get("picker-selection").textContent, "1 file selected", "A ZIP is selected as a file");
  pickerButton(ui, file).handlers.get("click")();
  pickerCheckbox(ui, folder).handlers.get("click")();
  pickerCheckbox(ui, other).handlers.get("click")();
  assert.equal(pickerCheckbox(ui, folder).checked, true);
  assert.equal(pickerCheckbox(ui, other).checked, true);
  assert.equal(ui.refs.get("picker-path").value, "C:/vault", "Checking folders does not open them");
  assert.equal(ui.refs.get("picker-selection").textContent, "2 files and 2 folders selected");
  assert.equal(ui.refs.get("picker-accept").textContent, "Add selection");
  pickerCheckbox(ui, other).handlers.get("click")();
  assert.equal(ui.refs.get("picker-selection").textContent, "2 files and 1 folder selected");
  pickerCheckbox(ui, other).handlers.get("click")();
  pickerButton(ui, folder).handlers.get("click")();
  await settle();
  assert.equal(ui.refs.get("picker-path").value, folder);
  assert.equal(ui.refs.get("picker-selection").textContent, "2 files and 2 folders selected");
  assert.equal(pickerCheckbox(ui, `${folder}/image.png`).checked, false, "Included contents use an unchecked disabled state");
  assert.equal(pickerCheckbox(ui, `${folder}/image.png`).disabled, true);
  await ui.refs.get("picker-accept").handlers.get("click")();
  await picking;
  assert.deepEqual(accepted, [zip, file, folder, other]);
  assert.equal(ui.evaluate("JSON.stringify(state.files)"), JSON.stringify([zip, file, `${folder}/image.png`, `${other}/draft.txt`]));
  assert.equal(ui.evaluate('state.folderRoots.get("C:/vault/photos/image.png")'), folder);
  assert.equal(ui.evaluate('state.folderRoots.get("C:/vault/documents/draft.txt")'), other);
});

test("already added files and folder roots stay visible, disabled, and unchecked across views, search, refresh, and reopening", async () => {
  const zip = "C:/vault/bundle.zip", folder = "C:/vault/photos", child = `${folder}/one.txt`, remaining = "C:/vault/notes.txt";
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", [
      pickerEntry("c:/VAULT/BUNDLE.ZIP"), pickerEntry("c:/VAULT/PHOTOS", { folder: true }),
      pickerEntry("C:/vault/photos-other", { folder: true }), pickerEntry("C:/vault/individual", { folder: true }), pickerEntry(remaining),
    ]);
    if (command === "classify_file_picker_archives") return args.paths.map((input) => ({ input, encrypted: false }));
  });
  ui.context.selection = { paths: [zip, child, "C:/vault/individual/one.txt"], roots: { [child]: "C:\\vault\\photos\\" } };
  ui.evaluate("addSelectedFiles(selection); filePicker.init(); filePicker.open()");
  await settle();
  const checkDisabled = () => {
    for (const path of ["c:/VAULT/BUNDLE.ZIP", "c:/VAULT/PHOTOS"]) {
      assert.equal(pickerButton(ui, path).disabled, true);
      assert.equal(pickerCheckbox(ui, path).disabled, true);
      assert.equal(pickerCheckbox(ui, path).checked, false);
      assert.equal(pickerButton(ui, path).children[2].textContent, "Already added");
      assert.match(pickerCheckbox(ui, path).attributes.get("aria-label"), /Already added/);
    }
    assert.equal(ui.refs.get("picker-item-count").textContent, "5 items");
    assert.ok(pickerButton(ui, "C:/vault/photos-other"), "A folder with a similar prefix remains available");
    assert.ok(pickerButton(ui, "C:/vault/individual"), "Adding one child file does not hide its parent folder");
  };
  checkDisabled();
  ui.refs.get("picker-grid").handlers.get("click")();
  checkDisabled();
  ui.refs.get("picker-search").value = "bundle";
  ui.refs.get("picker-search").handlers.get("input")(); ui.fireFrame();
  assert.equal(ui.refs.get("picker-list").children.length, 1, "Search still shows an already added ZIP");
  assert.equal(pickerButton(ui, "c:/VAULT/BUNDLE.ZIP").disabled, true);
  assert.equal(pickerCheckbox(ui, "c:/VAULT/BUNDLE.ZIP").checked, false);
  assert.equal(ui.refs.get("picker-select-visible").disabled, true);
  ui.refs.get("picker-search").value = "";
  ui.refs.get("picker-search").handlers.get("input")(); ui.fireFrame();
  await ui.refs.get("picker-refresh").handlers.get("click")();
  checkDisabled();
  ui.refs.get("picker-cancel").handlers.get("click")();
  ui.evaluate("filePicker.open()"); await settle();
  checkDisabled();
  ui.refs.get("picker-cancel").handlers.get("click")();
  fileRemove(ui.refs.get("file-list").children[1]).handlers.get("click")();
  fileRemove(ui.refs.get("file-list").children[0]).handlers.get("click")();
  ui.evaluate("filePicker.open()"); await settle();
  assert.equal(pickerCheckbox(ui, "c:/VAULT/BUNDLE.ZIP").disabled, false, "Removed files can be selected again");
  assert.equal(pickerCheckbox(ui, "c:/VAULT/PHOTOS").disabled, false, "A folder becomes available when its files leave the list");
  assert.doesNotMatch(pickerButton(ui, "c:/VAULT/BUNDLE.ZIP").children[2].textContent, /Already added/);
  ui.refs.get("picker-cancel").handlers.get("click")();
});

test("bulk and keyboard selection include folders and discard deleted folder selections", async () => {
  let removed = false;
  const folder = "C:/vault/folder", zip = "C:/vault/one.zip";
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", [
      ...removed ? [] : [pickerEntry(folder, { folder: true })], pickerEntry(zip), pickerEntry("C:/vault/blocked", { folder: true, selectable: false }),
    ]);
    if (command === "classify_file_picker_archives") return args.paths.map((input) => ({ input, encrypted: false }));
  });
  ui.evaluate("filePicker.init(); filePicker.open()"); await settle();
  ui.refs.get("picker-select-visible").handlers.get("click")();
  assert.equal(ui.refs.get("picker-selection").textContent, "1 file and 1 folder selected");
  ui.refs.get("picker-clear").handlers.get("click")();
  assert.equal(ui.refs.get("picker-selection").textContent, "0 items selected");
  assert.equal(ui.refs.get("picker-accept").disabled, true);
  pickerCheckbox(ui, folder).handlers.get("click")();
  pickerCheckbox(ui, folder).handlers.get("keydown")({ key: "End", shiftKey: true, preventDefault() {} });
  assert.equal(ui.refs.get("picker-selection").textContent, "1 file and 1 folder selected");
  assert.equal(ui.context.document.activeElement, pickerCheckbox(ui, zip), "Keyboard ranges stay on selection controls");
  removed = true;
  ui.context.change = { paths: [folder] };
  ui.evaluate("filePicker.applyChanges(change)"); await settle();
  assert.equal(ui.refs.get("picker-selection").textContent, "1 file selected");
  ui.refs.get("picker-cancel").handlers.get("click")();
});

test("disabled added files retain original names, reject bulk selection, and update immediately when the list changes", async () => {
  const path = "C:/vault/opaque.fenc";
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", [pickerEntry(path)]);
    if (command === "read_file_picker_names") return args.paths.map((input) => ({ input, originalName: "plan.txt", error: null }));
  });
  ui.evaluate('state.keyLoaded=true; addSelectedFiles(["C:/vault/opaque.fenc"]); filePicker.init(); filePicker.open()');
  await settle();
  assert.equal(pickerButton(ui, path).children[1].textContent, "plan.txt");
  assert.equal(pickerButton(ui, path).children[2].textContent, "Already added");
  assert.equal(pickerButton(ui, path).children[2].hidden, false);
  assert.equal(pickerButton(ui, path).disabled, true);
  assert.equal(pickerButton(ui, path).attributes.get("aria-pressed"), "false");
  assert.equal(pickerCheckbox(ui, path).checked, false);
  assert.equal(pickerCheckbox(ui, path).disabled, true);
  setPickerEncryptedOnly(ui, true);
  assert.equal(ui.refs.get("picker-list").children.length, 1);
  assert.equal(ui.refs.get("picker-select-visible").disabled, true);
  ui.refs.get("picker-scroll").handlers.get("keydown")({ key: "a", ctrlKey: true, preventDefault() {} });
  pickerCheckbox(ui, path).handlers.get("click")();
  assert.equal(ui.refs.get("picker-selection").textContent, "0 items selected");
  assert.equal(ui.refs.get("picker-accept").disabled, true);
  fileRemove(ui.refs.get("file-list").children[0]).handlers.get("click")();
  assert.equal(pickerCheckbox(ui, path).disabled, false);
  assert.equal(pickerCheckbox(ui, path).checked, false);
  assert.equal(pickerButton(ui, path).children[2].hidden, true);
  assert.equal(ui.refs.get("picker-select-visible").disabled, false);
  pickerCheckbox(ui, path).handlers.get("click")();
  assert.equal(pickerCheckbox(ui, path).checked, true);
  ui.evaluate('addSelectedFiles(["C:/vault/opaque.fenc"])');
  assert.equal(pickerCheckbox(ui, path).disabled, true);
  assert.equal(pickerCheckbox(ui, path).checked, false);
  assert.equal(ui.refs.get("picker-selection").textContent, "0 items selected");
  ui.refs.get("picker-cancel").handlers.get("click")();
});

test("folder names open with one click without selecting or accepting files", async () => {
  let expansions = 0;
  const folder = "C:/vault/folder", file = `${folder}/one.txt`;
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return args.path === folder
      ? pickerDirectory(folder, [pickerEntry(file)], "C:/vault")
      : pickerDirectory("C:/vault", [pickerEntry(folder, { folder: true })]);
    if (command === "expand_dropped_paths") { expansions++; return { paths: args.paths, roots: {} }; }
  });
  ui.evaluate("filePicker.init(); filePicker.open()"); await settle();
  const folderButton = pickerButton(ui, folder);
  assert.equal(folderButton.attributes.get("aria-label"), "Open folder folder");
  assert.equal(folderButton.children[4].children[0].innerHTML, ui.evaluate('EXPLORER_ICONS.chevron'));
  folderButton.handlers.get("click")(); await settle();
  assert.equal(ui.refs.get("picker-path").value, folder);
  assert.equal(ui.refs.get("picker-selection").textContent, "0 items selected");
  pickerCheckbox(ui, file).handlers.get("click")();
  assert.equal(pickerCheckbox(ui, file).checked, true);
  assert.equal(ui.refs.get("picker-selection").textContent, "1 file selected");
  assert.equal(pickerButton(ui, file).handlers.has("dblclick"), false, "Double-clicking a file cannot submit a multi-selection early");
  assert.equal(expansions, 0);
  assert.equal(ui.refs.get("picker-dialog").open, true);
  ui.refs.get("picker-cancel").handlers.get("click")();
});

test("folder selection consolidates descendants and consistently disables included files and folders without checking them", async () => {
  const folder = "C:/vault/photos", deep = `${folder}/deep`, file = `${folder}/one.txt`, zip = "C:/vault/bundle.zip";
  let accepted;
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") {
      if (args.path === folder) return pickerDirectory(folder, [pickerEntry(deep, { folder: true }), pickerEntry(file)], "C:/vault");
      if (args.path === deep) return pickerDirectory(deep, [pickerEntry(`${deep}/two.txt`)], folder);
      return pickerDirectory("C:/vault", [pickerEntry(folder, { folder: true }), pickerEntry(zip)]);
    }
    if (command === "classify_file_picker_archives") return args.paths.map((input) => ({ input, encrypted: false }));
    if (command === "expand_dropped_paths") { accepted = [...args.paths]; return { paths: args.paths, roots: {} }; }
  });
  ui.evaluate("filePicker.init(); filePicker.open()"); await settle();
  pickerButton(ui, folder).handlers.get("click")(); await settle();
  pickerCheckbox(ui, file).handlers.get("click")();
  pickerCheckbox(ui, deep).handlers.get("click")();
  assert.equal(ui.refs.get("picker-selection").textContent, "1 file and 1 folder selected");
  ui.refs.get("picker-up").handlers.get("click")(); await settle();
  pickerCheckbox(ui, folder).handlers.get("click")();
  assert.equal(ui.refs.get("picker-selection").textContent, "1 folder selected", "Selecting a parent replaces its separately selected descendants");
  pickerCheckbox(ui, zip).handlers.get("click")();
  pickerButton(ui, folder).handlers.get("click")(); await settle();
  assert.equal(pickerCheckbox(ui, file).checked, false);
  assert.equal(pickerCheckbox(ui, file).disabled, true);
  assert.equal(pickerButton(ui, file).children[2].textContent, "Included with photos");
  assert.equal(pickerCheckbox(ui, deep).checked, false);
  assert.equal(pickerCheckbox(ui, deep).disabled, true);
  assert.equal(pickerButton(ui, deep).disabled, true);
  assert.equal(pickerButton(ui, deep).children[4].hidden, true);
  assert.equal(ui.refs.get("picker-select-visible").disabled, true);
  pickerButton(ui, deep).handlers.get("click")(); await settle();
  assert.equal(ui.refs.get("picker-path").value, folder, "Disabled folder rows cannot be opened");
  ui.refs.get("picker-path").value = deep;
  await ui.refs.get("picker-go").handlers.get("click")();
  assert.equal(ui.refs.get("picker-path").value, deep);
  assert.equal(pickerCheckbox(ui, `${deep}/two.txt`).checked, false);
  assert.equal(pickerCheckbox(ui, `${deep}/two.txt`).disabled, true);
  ui.refs.get("picker-up").handlers.get("click")(); await settle();
  ui.refs.get("picker-up").handlers.get("click")(); await settle();
  pickerCheckbox(ui, folder).handlers.get("click")();
  assert.equal(ui.refs.get("picker-selection").textContent, "1 file selected");
  pickerButton(ui, folder).handlers.get("click")(); await settle();
  assert.equal(pickerCheckbox(ui, file).checked, false);
  assert.equal(pickerCheckbox(ui, file).disabled, false);
  assert.equal(pickerCheckbox(ui, deep).checked, false);
  assert.equal(pickerCheckbox(ui, deep).disabled, false);
  assert.equal(ui.refs.get("picker-select-visible").disabled, false);
  await ui.refs.get("picker-accept").handlers.get("click")();
  assert.deepEqual(accepted, [zip]);
});

test("Ctrl and Cmd+A select filtered files and folders beyond the viewport without accepting", async () => {
  for (const modifier of ["ctrlKey", "metaKey"]) {
    const folder = "C:/vault/match-folder", last = "C:/vault/match-39.txt";
    const ui = fixture(async (command) => {
      if (command === "browse_file_picker") return pickerDirectory("C:/vault", [
        pickerEntry(folder, { folder: true }), pickerEntry("C:/vault/other.txt"),
        ...Array.from({ length: 40 }, (_, n) => pickerEntry(`C:/vault/match-${n}.txt`)),
      ]);
      assert.notEqual(command, "expand_dropped_paths");
    });
    ui.evaluate("filePicker.init(); filePicker.open()"); await settle();
    ui.refs.get("picker-search").value = "match";
    ui.refs.get("picker-search").handlers.get("input")(); ui.fireFrame();
    assert.equal(pickerCheckbox(ui, last), undefined);
    let prevented = false;
    ui.refs.get("picker-scroll").handlers.get("keydown")({ key: "a", [modifier]: true, preventDefault() { prevented = true; } });
    assert.equal(prevented, true);
    assert.equal(ui.refs.get("picker-selection").textContent, "40 files and 1 folder selected");
    assert.equal(pickerCheckbox(ui, folder).checked, true);
    ui.refs.get("picker-clear").handlers.get("click")();
    assert.equal(pickerCheckbox(ui, folder).checked, false);
    assert.equal(ui.refs.get("picker-selection").textContent, "0 items selected");
    assert.equal(ui.refs.get("picker-dialog").open, true);
    ui.refs.get("picker-cancel").handlers.get("click")();
  }
});

test("bulk picker selection spans the filtered listing, skips blocked entries, and respects the combined limit", async () => {
  let accepted;
  const entries = [pickerEntry("c:/existing/0.txt"), pickerEntry("C:/vault/folder", { folder: true, selectable: false }),
    pickerEntry("C:/vault/blocked.txt", { selectable: false }),
    ...Array.from({ length: 100 }, (_, n) => pickerEntry(`C:/vault/file-${n}.txt`))];
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", entries);
    if (command === "expand_dropped_paths") { accepted = [...args.paths]; return { paths: args.paths, roots: {} }; }
  });
  ui.evaluate('state.files=Array.from({length:9998},(_,i)=>`C:/existing/${i}.txt`); filePicker.init(); filePicker.open("files")');
  await settle();
  ui.refs.get("picker-select-visible").handlers.get("click")();
  assert.equal(ui.refs.get("picker-selection").textContent, "2 files selected");
  assert.match(ui.refs.get("picker-status").textContent, /limited to 10,000 files in total/);
  await ui.refs.get("picker-accept").handlers.get("click")();
  assert.equal(accepted.length, 2);
  assert.equal(accepted.includes("c:/existing/0.txt"), false, "Already added aliases are disabled and cannot be bulk selected");
  assert.equal(accepted.includes("C:/vault/blocked.txt"), false);
  assert.equal(accepted.includes("C:/vault/folder"), false);
  ui.context.accepted = accepted;
  assert.equal(ui.evaluate("new Set([...state.files,...accepted].map(pathIdentity)).size"), 10000);

  const all = fixture(async (command) => command === "browse_file_picker" ? pickerDirectory("C:/vault", entries) : undefined);
  all.evaluate('filePicker.init(); filePicker.open("files")');
  await settle();
  const rendered = all.refs.get("picker-list").children.length;
  all.refs.get("picker-search").value = "file-";
  all.refs.get("picker-search").handlers.get("input")(); all.fireFrame();
  all.refs.get("picker-select-visible").handlers.get("click")();
  assert.equal(all.refs.get("picker-selection").textContent, "100 files selected", "Bulk selection includes matches outside the virtual viewport");
  assert.ok(rendered < 100);
  all.evaluate('state.busy=true; state.keyLoaded=true; filePicker.applyActivity()');
  assert.equal(all.refs.get("picker-clear").disabled, true);
  assert.equal(all.refs.get("picker-select-visible").disabled, true);
  all.refs.get("picker-clear").handlers.get("click")();
  assert.equal(all.refs.get("picker-selection").textContent, "100 files selected");
  all.evaluate('state.busy=false; filePicker.applyActivity()');
  all.refs.get("picker-clear").handlers.get("click")();
  assert.equal(all.refs.get("picker-selection").textContent, "0 items selected");
});

test("Shift picker ranges follow current sort and filter identities while retaining other folders", async () => {
  let accepted;
  const outside = "C:/elsewhere/keep.txt", first = "C:/range/alpha-1.txt", last = "C:/range/alpha-3.txt";
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return args.path === "C:/range" ? pickerDirectory("C:/range", [
      pickerEntry(first), pickerEntry("C:/range/alpha-2.txt", { selectable: false }), pickerEntry(last), pickerEntry("C:/range/beta.txt"),
    ]) : pickerDirectory("C:/elsewhere", [pickerEntry(outside)]);
    if (command === "expand_dropped_paths") { accepted = [...args.paths]; return { paths: args.paths, roots: {} }; }
  });
  ui.evaluate('filePicker.init(); filePicker.open("files")');
  await settle();
  pickerButton(ui, outside).handlers.get("click")();
  ui.refs.get("picker-path").value = "C:/range";
  await ui.refs.get("picker-go").handlers.get("click")();
  ui.refs.get("picker-search").value = "alpha";
  ui.refs.get("picker-search").handlers.get("input")(); ui.fireFrame();
  ui.refs.get("picker-sort").value = "name-desc";
  ui.refs.get("picker-sort").handlers.get("change")();
  pickerButton(ui, last).handlers.get("click")();
  ui.refs.get("picker-sort").value = "name";
  ui.refs.get("picker-sort").handlers.get("change")();
  pickerButton(ui, first).handlers.get("click")({ shiftKey: true });
  assert.equal(ui.refs.get("picker-selection").textContent, "3 files selected");
  assert.equal(pickerButton(ui, "C:/range/alpha-2.txt").attributes.get("aria-pressed"), "false");
  assert.equal(pickerButton(ui, "C:/range/beta.txt"), undefined);
  await ui.refs.get("picker-accept").handlers.get("click")();
  assert.deepEqual(accepted, [outside, last, first]);

  ui.evaluate('filePicker.open("files")');
  await settle();
  ui.refs.get("picker-path").value = "C:/range";
  await ui.refs.get("picker-go").handlers.get("click")();
  pickerButton(ui, first).handlers.get("click")();
  pickerButton(ui, first).handlers.get("keydown")({ key: "End", shiftKey: true, preventDefault() {} });
  assert.equal(ui.refs.get("picker-selection").textContent, "3 files selected", "Keyboard ranges skip the disabled entry");
  ui.refs.get("picker-clear").handlers.get("click")();
  assert.equal(ui.refs.get("picker-selection").textContent, "0 items selected");
});

test("picker arrows skip a disabled row and leave it unselected", async () => {
  const ui = fixture(async (command) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", [
      pickerEntry("C:/vault/one.txt"), pickerEntry("C:/vault/two.txt", { selectable: false }), pickerEntry("C:/vault/three.txt"),
    ]);
  });
  ui.evaluate('filePicker.init(); filePicker.open("files")');
  await settle();
  const down = { key: "ArrowDown", preventDefault() {} };
  pickerButton(ui, "C:/vault/one.txt").handlers.get("keydown")(down);
  ui.context.document.activeElement.handlers.get("keydown")(down);
  assert.equal(ui.context.document.activeElement.pickerPath, "C:/vault/three.txt");
  assert.equal(pickerButton(ui, "C:/vault/two.txt").attributes.get("aria-pressed"), "false");
  ui.context.document.activeElement.handlers.get("keydown")({ key: "ArrowUp", preventDefault() {} });
  assert.equal(ui.context.document.activeElement.pickerPath, "C:/vault/one.txt");
  assert.equal(pickerButton(ui, "C:/vault/two.txt").attributes.get("aria-pressed"), "false");
});

test("the file picker searches unlocked names and adds the actual encrypted path, without previewing contents", async () => {
  const calls = [];
  const ui = fixture(async (command, args) => {
    calls.push({ command, args });
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", [
      pickerEntry("C:/vault/opaque.fenc"), pickerEntry("C:/vault/plain.txt"), pickerEntry("C:/vault/bundle.zip"),
      pickerEntry("C:/vault/subfolder", { folder: true }), pickerEntry("C:/vault/link.fenc", { selectable: false }),
    ]);
    if (command === "read_file_picker_names") {
      assert.deepEqual(JSON.parse(JSON.stringify(args.paths)), ["C:/vault/opaque.fenc"]);
      return [{ input: args.paths[0], originalName: "private notes.txt", error: null }];
    }
    if (command === "classify_file_picker_archives") return args.paths.map((input) => ({ input, encrypted: false }));
    if (command === "expand_dropped_paths") return { paths: args.paths, roots: {} };
  });
  ui.evaluate('filePicker.init(); state.keyLoaded=true; state.keyRevision=1');
  const picking = ui.evaluate('selectFiles(()=>filePicker.open("files"))');
  await settle();
  const button = pickerButton(ui, "C:/vault/opaque.fenc");
  assert.match(button.className, /is-encrypted/);
  assert.equal(button.children[1].textContent, "private notes.txt");
  assert.equal(button.children[2].hidden, true);
  assert.equal(button.title, "private notes.txt\nC:/vault/opaque.fenc");
  assert.equal(pickerButton(ui, "C:/vault/link.fenc").disabled, true);
  ui.refs.get("picker-search").value = "PRIVATE NOTES";
  ui.refs.get("picker-search").handlers.get("input")(); ui.fireFrame();
  assert.equal(ui.refs.get("picker-list").children.length, 1);
  pickerButton(ui, "C:/vault/opaque.fenc").handlers.get("click")();
  await ui.refs.get("picker-accept").handlers.get("click")();
  await picking;
  assert.equal(ui.evaluate("JSON.stringify(state.files)"), '["C:/vault/opaque.fenc"]');
  assert.equal(ui.evaluate("state.selectionBusy"), false);
  assert.equal(ui.refs.get("picker-dialog").open, false);
  assert.equal(ui.refs.get("picker-list").children.length, 0);
  assert.deepEqual(calls.map(({ command }) => command), ["browse_file_picker", "read_file_picker_names", "classify_file_picker_archives", "expand_dropped_paths"]);
});

test("picker dismissal keeps its layout until every exit transition finishes", async () => {
  for (const action of ["close", "cancel", "escape", "accept"]) {
    const ui = fixture(async (command, args) => {
      if (command === "browse_file_picker") return pickerDirectory("C:/vault", [pickerEntry("C:/vault/plain.txt")]);
      if (command === "expand_dropped_paths") return { paths: args.paths, roots: {} };
    });
    ui.evaluate('filePicker.init()');
    const picking = ui.evaluate('filePicker.open("files")');
    await settle();
    pickerButton(ui, "C:/vault/plain.txt").handlers.get("click")();
    const list = ui.refs.get("picker-list"), rows = list.children, height = list.style.height;
    let finishOpacity, finishTransform;
    ui.refs.get("picker-dialog").getAnimations = () => [
      { transitionProperty: "opacity", finished: new Promise((resolve) => { finishOpacity = resolve; }) },
      { transitionProperty: "transform", finished: new Promise((resolve) => { finishTransform = resolve; }) },
    ];
    if (action === "escape") ui.refs.get("picker-dialog").handlers.get("cancel")({ preventDefault() {} });
    else await ui.refs.get(`picker-${action}`).handlers.get("click")();
    const selection = await picking;
    assert.equal(selection.paths.length, action === "accept" ? 1 : 0);
    assert.equal(ui.refs.get("picker-dialog").open, false);
    assert.equal(list.children, rows);
    assert.equal(list.style.height, height);
    assert.equal(ui.timers.size, 0);
    finishOpacity();
    await settle();
    assert.equal(list.children, rows);
    finishTransform();
    await settle();
    assert.equal(list.children.length, 0);
    assert.equal(list.style.height, "0px");
  }
});

test("an old picker close event or cancelled transition cannot clear a reopened picker", async () => {
  const ui = fixture(async (command) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", [pickerEntry("C:/vault/plain.txt")]);
  });
  ui.evaluate('filePicker.init(); filePicker.open("files")');
  await settle();
  const dialog = ui.refs.get("picker-dialog");
  dialog.close = function () { this.open = false; };
  let cancel;
  const finished = new Promise((resolve, reject) => { cancel = reject; });
  dialog.getAnimations = () => [{ transitionProperty: "transform", finished }];
  ui.refs.get("picker-close").handlers.get("click")();
  ui.evaluate('filePicker.open("files")');
  await settle();
  const rows = ui.refs.get("picker-list").children;
  dialog.handlers.get("close")();
  cancel(new Error("Transition cancelled by reopening"));
  await settle();
  assert.equal(dialog.open, true);
  assert.equal(ui.refs.get("picker-list").children, rows);
  assert.equal(rows.length, 1);
});

test("key changes discard a closing picker immediately and late names cannot repopulate it", async () => {
  let finishNames, finishExit;
  const ui = fixture(async (command) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", [pickerEntry("C:/vault/one.fenc")]);
    if (command === "read_file_picker_names") return new Promise((resolve) => { finishNames = resolve; });
  });
  ui.evaluate('filePicker.init(); state.keyLoaded=true; filePicker.open("files")');
  await settle();
  const finished = new Promise((resolve) => { finishExit = resolve; });
  ui.refs.get("picker-dialog").getAnimations = () => [{ transitionProperty: "opacity", finished }];
  ui.refs.get("picker-close").handlers.get("click")();
  const rows = ui.refs.get("picker-list").children;
  finishNames([{ input: "C:/vault/one.fenc", originalName: "late-secret.txt" }]);
  await settle();
  assert.equal(ui.refs.get("picker-list").children, rows);
  assert.equal(rows[0].children[0].children[1].textContent, "one.fenc");
  ui.evaluate('state.keyRevision++; filePicker.applyStatus()');
  assert.equal(ui.refs.get("picker-list").children.length, 0);
  finishExit();
  await settle();
  assert.equal(ui.refs.get("picker-list").children.length, 0);
});

test("picker dismissal clears immediately without exit transitions", async () => {
  for (const animations of [undefined, [], [{ finished: new Promise(() => {}) }]]) {
    const ui = fixture(async (command) => {
      if (command === "browse_file_picker") return pickerDirectory("C:/vault", [pickerEntry("C:/vault/plain.txt")]);
    });
    ui.evaluate('filePicker.init(); filePicker.open("files")');
    await settle();
    if (animations) ui.refs.get("picker-dialog").getAnimations = () => animations;
    ui.refs.get("picker-cancel").handlers.get("click")();
    assert.equal(ui.refs.get("picker-list").children.length, 0);
    assert.equal(ui.timers.size, 0);
  }
});

test("launch warm-up uses the restored starting folder, stays bounded, and does not block startup", async () => {
  const calls = [];
  let finishWarmup;
  const ui = fixture(async (command, args) => {
    calls.push({ command, args });
    if (command === "get_status") return savedKeyStatus;
    if (command === "restore_selected_files") return { paths: ["C:/likely/one.fenc"], roots: {} };
    if (command === "browse_file_picker") {
      assert.equal(args.path, "C:/likely");
      return pickerDirectory("C:/likely", [pickerEntry("C:/likely/link", { folder: true, selectable: false }),
        ...Array.from({ length: 30 }, (_, n) => pickerEntry(`C:/likely/folder-${n}`, { folder: true }))]);
    }
    if (command === "warm_file_picker_folders") return new Promise((resolve) => { finishWarmup = resolve; });
  });
  await ui.evaluate("init()");
  await settle();
  const warmup = calls.find((call) => call.command === "warm_file_picker_folders");
  assert.equal(warmup.args.paths.length, 16);
  assert.ok(warmup.args.paths.every((path) => path.startsWith("C:/likely/folder-")));
  assert.notEqual(ui.refs.get("picker-dialog").open, true);
  assert.deepEqual(calls.map(({ command }) => command), ["get_status", "restore_selected_files", "get_selected_file_metadata", "browse_file_picker", "warm_file_picker_folders"]);
  finishWarmup({ processed: 16, paused: false });
  await settle();
  ui.evaluate("renderControls(); filePicker.startWarmup()");
  await settle();
  assert.equal(calls.filter((call) => call.command === "warm_file_picker_folders").length, 1);
});

test("the header indicator receives live startup progress, preserves final and paused counts, and rejects stale events", async () => {
  const requests = [];
  const ui = fixture(async (command, args) => {
    if (command === "get_status") return savedKeyStatus;
    if (command === "restore_selected_files") return { paths: [], roots: {} };
    if (command === "browse_file_picker") return pickerDirectory("C:/likely", ["a", "b", "c"].map((name) => pickerEntry(`C:/likely/${name}`, { folder: true })));
    if (command === "warm_file_picker_folders") return new Promise((resolve) => requests.push({ args, resolve }));
  });
  await ui.evaluate("init()");
  await settle();
  const indicator = ui.refs.get("indexing-progress");
  const count = ui.refs.get("indexing-progress-count");
  const bar = ui.refs.get("indexing-progress-bar");
  assert.equal(indicator.hidden, false);
  assert.equal(count.textContent, "0 / 3");
  assert.equal(bar.attributes.get("aria-valuemax"), "3");
  assert.equal(ui.refs.get("indexing-progress-icon").children[0].innerHTML, ui.evaluate("EXPLORER_ICONS.indexing"));
  const emit = (requestId, processed) => ui.events.get("file-picker-warmup-progress")({ payload: { requestId, processed } });
  emit(requests[0].args.requestId, 1);
  assert.equal(count.textContent, "1 / 3");
  assert.equal(bar.attributes.get("aria-valuenow"), "1");
  assert.ok(Math.abs(parseFloat(ui.refs.get("indexing-progress-fill").style.width) - 100 / 3) < 0.001);
  emit(requests[0].args.requestId, 0);
  emit(9999, 3);
  assert.equal(count.textContent, "1 / 3");
  ui.evaluate("state.jobRunning=true; renderControls()");
  requests[0].resolve({ processed: 1, paused: true });
  await settle();
  assert.equal(count.textContent, "1 / 3");
  assert.equal(indicator.hidden, false);
  assert.match(bar.attributes.get("aria-valuetext"), /paused during file processing/);
  assert.equal(ui.timers.size, 0, "Paused indexing must not schedule a hide or retry timer");
  ui.evaluate("state.jobRunning=false; renderControls()");
  await settle();
  emit(requests[0].args.requestId, 3);
  assert.equal(count.textContent, "1 / 3");
  emit(requests[1].args.requestId, 1);
  assert.equal(count.textContent, "2 / 3");
  requests[1].resolve({ processed: 2, paused: false });
  await settle();
  assert.equal(count.textContent, "Indexing complete");
  assert.equal(bar.hidden, true);
  assert.equal(ui.refs.get("indexing-progress-fill").style.width, "100%");
  assert.equal(ui.timers.size, 1, "Completed indexing schedules one dismissal");
  assert.equal(indicator.hidden, false);
  emit(requests[1].args.requestId, 0);
  ui.evaluate("renderControls()");
  assert.equal(indicator.hidden, false);
  assert.equal(count.textContent, "Indexing complete", "Late events must not change finished progress");
  ui.evaluate("filePicker.open('files')");
  assert.equal(indicator.hidden, true);
  await settle();
  ui.refs.get("picker-cancel").handlers.get("click")();
  assert.equal(indicator.hidden, false, "The final count returns to its header position after closing the picker");
  assert.equal(count.textContent, "Indexing complete");
  ui.fireDelay(2500);
  assert.equal(indicator.hidden, true);
  ui.evaluate("renderControls()");
  assert.equal(indicator.hidden, true, "Completed indexing stays dismissed on later renders");
});

test("startup warm-up waits for a file job and resumes only the unfinished folders", async () => {
  const calls = [];
  let finishWarmup;
  const ui = fixture(async (command, args) => {
    calls.push({ command, args });
    if (command === "browse_file_picker") return pickerDirectory("C:/likely", Array.from({ length: 4 }, (_, n) => pickerEntry(`C:/likely/folder-${n}`, { folder: true })));
    if (command === "warm_file_picker_folders") {
      if (!finishWarmup) return new Promise((resolve) => { finishWarmup = resolve; });
      return { processed: args.paths.length, paused: false };
    }
  });
  ui.evaluate("state.jobRunning=true; filePicker.startWarmup()");
  assert.equal(calls.length, 0);
  ui.evaluate("state.jobRunning=false; renderControls()");
  await settle();
  assert.equal(calls.length, 2);
  ui.evaluate("state.busy=true; renderControls()");
  finishWarmup({ processed: 2, paused: true });
  await settle();
  assert.equal(calls.length, 2);
  ui.evaluate("state.busy=false; renderControls()");
  await settle();
  const resumed = calls.filter((call) => call.command === "warm_file_picker_folders")[1];
  assert.deepEqual([...resumed.args.paths], ["C:/likely/folder-2", "C:/likely/folder-3"]);
  ui.evaluate("renderControls()");
  await settle();
  assert.equal(calls.length, 3);
});

test("a late paused warm-up response cannot miss a job that has already finished", async () => {
  let finishWarmup, warms = 0;
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/likely", [pickerEntry("C:/likely/folder", { folder: true })]);
    if (command === "warm_file_picker_folders") {
      warms++;
      if (warms === 1) return new Promise((resolve) => { finishWarmup = resolve; });
      return { processed: args.paths.length, paused: false };
    }
  });
  ui.evaluate("filePicker.startWarmup()");
  await settle();
  ui.evaluate("state.busy=true; renderControls(); state.busy=false; renderControls()");
  finishWarmup({ processed: 0, paused: true });
  await settle();
  assert.equal(warms, 2);
});

test("an unavailable startup folder falls back to Home and an unexpectedly stopped worker reports incomplete checks", async () => {
  const paths = [];
  let warms = 0;
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") {
      paths.push(args.path);
      if (args.path) throw "Drive unavailable";
      return pickerDirectory("C:/home", Array.from({ length: 16 }, (_, n) => pickerEntry(`C:/home/folder-${n}`, { folder: true })));
    }
    if (command === "warm_file_picker_folders") { warms++; return { processed: 1, paused: false }; }
  });
  ui.evaluate("state.keyPath='D:/missing/key'; filePicker.startWarmup()");
  await settle();
  assert.deepEqual(paths, ["D:/missing", null]);
  ui.evaluate("renderControls(); renderControls()");
  await settle();
  assert.equal(warms, 1);
  assert.equal(ui.refs.get("indexing-progress").hidden, false);
  assert.equal(ui.refs.get("indexing-progress-count").textContent, "Indexing finished (15 incomplete)", "Stopped work must not look like a running index");
  assert.equal(ui.refs.get("indexing-progress-bar").hidden, true);
  assert.match(ui.refs.get("indexing-progress-bar").attributes.get("aria-valuetext"), /1 of 16 items checked; 15 folders could not be fully checked/);
});

test("background indexing keeps incomplete results across pauses and does not report false completion", async () => {
  const requests = [];
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/likely", ["a", "b", "c"].map((name) => pickerEntry(`C:/likely/${name}`, { folder: true })));
    if (command === "warm_file_picker_folders") return new Promise((resolve) => requests.push({ args, resolve }));
  });
  ui.evaluate("filePicker.startWarmup()");
  await settle();
  ui.evaluate("state.busy=true; renderControls()");
  requests[0].resolve({ processed: 1, paused: true, incomplete: 1 });
  await settle();
  assert.equal(ui.refs.get("indexing-progress-count").textContent, "1 / 3");
  assert.equal(ui.timers.size, 0);
  ui.evaluate("state.busy=false; renderControls()");
  await settle();
  assert.deepEqual([...requests[1].args.paths], ["C:/likely/b", "C:/likely/c"]);
  requests[1].resolve({ processed: 2, paused: false, incomplete: 0 });
  await settle();
  const count = ui.refs.get("indexing-progress-count");
  assert.equal(count.textContent, "Indexing finished (1 incomplete)");
  assert.equal(count.attributes.get("aria-hidden"), "false");
  assert.equal(ui.refs.get("indexing-progress-bar").hidden, true);
  assert.match(ui.refs.get("indexing-progress").title, /3 of 3 items checked; 1 folder could not be fully checked/);
  assert.equal(ui.timers.size, 0, "Incomplete indexing must keep its explanation visible");
  ui.evaluate("renderControls(); renderControls()");
  await settle();
  assert.equal(requests.length, 2, "Terminal failures must not be retried in a loop");
});

test("startup warm-up yields to an opened picker without delaying its directory read", async () => {
  const browses = [];
  let warms = 0;
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return new Promise((resolve) => browses.push(resolve));
    if (command === "classify_file_picker_folders") return args.paths.map((input) => ({ input, containsEncrypted: false, error: null }));
    if (command === "warm_file_picker_folders") { warms++; return { processed: args.paths.length, paused: false }; }
  });
  ui.evaluate("filePicker.init(); filePicker.startWarmup(); filePicker.open('files')");
  assert.equal(browses.length, 2);
  const directory = () => pickerDirectory("C:/likely", [pickerEntry("C:/likely/folder", { folder: true })]);
  browses[0](directory());
  browses[1](directory());
  await settle();
  assert.ok(pickerButton(ui, "C:/likely/folder"));
  assert.equal(warms, 0);
  ui.refs.get("picker-cancel").handlers.get("click")();
  await settle();
  assert.equal(warms, 1);
});

test("picker indexing progress covers folders, archive checks, and readable names before filtering", async () => {
  const names = [];
  let archives, folders;
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", [
      pickerEntry("C:/vault/plain.txt"), pickerEntry("C:/vault/one.fenc"), pickerEntry("C:/vault/bundle.zip"),
      pickerEntry("C:/vault/a", { folder: true }), pickerEntry("C:/vault/b", { folder: true }),
      pickerEntry("C:/vault/link", { folder: true, selectable: false }),
    ]);
    if (command === "read_file_picker_names") return new Promise((resolve) => { names.push({ args, resolve }); });
    if (command === "classify_file_picker_archives") return new Promise((resolve) => { archives = resolve; });
    if (command === "classify_file_picker_folders") return new Promise((resolve) => { folders = resolve; });
  });
  ui.evaluate("filePicker.init(); state.keyLoaded=true; filePicker.open('files')");
  setPickerEncryptedOnly(ui, true);
  await settle();
  assert.equal(ui.refs.get("picker-status").textContent, "(1/5) finished indexing");
  assert.equal(ui.refs.get("picker-index-spinner").hidden, false);
  assert.equal(ui.refs.get("indexing-progress").hidden, true);
  ui.refs.get("picker-search").value = "nothing matches";
  ui.refs.get("picker-search").handlers.get("input")(); ui.fireFrame();
  assert.equal(ui.refs.get("picker-status").textContent, "(1/5) finished indexing", "The total includes filtered and offscreen items");
  assert.equal(ui.refs.get("indexing-progress").hidden, true);
  ui.refs.get("picker-search").value = "";
  ui.refs.get("picker-search").handlers.get("input")(); ui.fireFrame();
  folders(["a", "b"].map((name) => ({ input: `C:/vault/${name}`, containsEncrypted: false, error: null })));
  await settle();
  assert.equal(ui.refs.get("picker-status").textContent, "(3/5) finished indexing");
  assert.equal(ui.refs.get("indexing-progress").hidden, true);
  archives([{ input: "C:/vault/bundle.zip", encrypted: true }]);
  await settle();
  assert.equal(ui.refs.get("picker-status").textContent, "(3/5) finished indexing", "The archive name still needs the loaded key");
  names[0].resolve([{ input: "C:/vault/one.fenc", originalName: "secret.txt", error: null }]);
  await settle();
  assert.equal(ui.refs.get("picker-status").textContent, "(4/5) finished indexing");
  assert.equal(JSON.stringify(names[1].args.paths), '["C:/vault/bundle.zip"]');
  names[1].resolve([{ input: "C:/vault/bundle.zip", originalName: "Photos.zip", error: null }]);
  await settle();
  assert.equal(ui.refs.get("picker-status").textContent, "(5/5) finished indexing");
  assert.equal(ui.refs.get("picker-index-spinner").hidden, true);
  assert.equal(ui.refs.get("indexing-progress").hidden, true);
  assert.equal(ui.timers.size, 0, "Picker progress must not schedule a completion timer");
  const bundle = pickerButton(ui, "C:/vault/bundle.zip");
  assert.equal(bundle.children[1].textContent, "Photos.zip");
  assert.equal(bundle.children[2].hidden, true);
  assert.equal(bundle.title, "Photos.zip\nC:/vault/bundle.zip");
  setPickerEncryptedOnly(ui, false);
  assert.ok(pickerButton(ui, "C:/vault/a"), "unchecked filter must keep empty folders browsable");
  ui.refs.get("picker-cancel").handlers.get("click")();
  assert.equal(ui.refs.get("picker-index-spinner").hidden, true);
});

test("the header indicator hides throughout picker work and returns after closing without using a popover", async () => {
  const requests = [], layers = [], warms = [];
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", ["a", "b"].map((name) => pickerEntry(`C:/vault/${name}`, { folder: true })));
    if (command === "classify_file_picker_folders") return new Promise((resolve) => requests.push({ args, resolve }));
    if (command === "warm_file_picker_folders") return new Promise((resolve) => warms.push({ args, resolve }));
  });
  ui.evaluate("document.getElementById('indexing-progress')");
  const indicator = ui.refs.get("indexing-progress");
  indicator.showPopover = () => layers.push("show");
  indicator.hidePopover = () => layers.push("hide");
  const focus = {};
  ui.context.originalFocus = focus;
  ui.evaluate("document.activeElement=originalFocus; state.keyLoaded=true; filePicker.init(); filePicker.startWarmup()");
  await settle();
  assert.deepEqual(layers, []);
  assert.equal(ui.evaluate("document.activeElement"), focus);
  assert.equal(indicator.hidden, false);
  ui.evaluate("filePicker.open('files')");
  setPickerEncryptedOnly(ui, true);
  assert.equal(indicator.hidden, true, "Opening the picker immediately hides the background indicator");
  assert.deepEqual(layers, []);
  await settle();
  ui.context.warmupProgress = { requestId: warms[0].args.requestId, processed: 1 };
  ui.evaluate("filePicker.applyWarmupProgress(warmupProgress)");
  assert.equal(indicator.hidden, true, "Background events must not reopen the toast while the picker is open");
  warms[0].resolve({ processed: 1, paused: true });
  await settle();
  requests[0].resolve(requests[0].args.paths.map((input) => ({ input, containsEncrypted: false, error: null })));
  await settle();
  assert.equal(ui.refs.get("picker-status").textContent, "(2/2) finished indexing");
  assert.equal(indicator.hidden, true);
  ui.evaluate("filePicker.applyChanges({folders:['C:/vault/a'],paths:['C:/vault/a/new.fenc']})");
  assert.equal(ui.refs.get("picker-status").textContent, "(1/2) finished indexing");
  assert.equal(ui.refs.get("picker-index-spinner").hidden, false);
  assert.equal(indicator.hidden, true);
  assert.equal(ui.timers.size, 0);
  requests[1].resolve([{ input: "C:/vault/a", containsEncrypted: true, error: null }]);
  await settle();
  assert.equal(indicator.hidden, true);
  ui.evaluate("filePicker.applyChanges({folders:['C:/vault/b'],paths:['C:/vault/b/new.fenc']})");
  ui.refs.get("picker-cancel").handlers.get("click")();
  assert.equal(indicator.hidden, false, "Unfinished background progress becomes visible after closing the picker");
  assert.equal(ui.refs.get("indexing-progress-count").textContent, "1 / 2");
  assert.deepEqual(layers, []);
  requests[2].resolve([{ input: "C:/vault/b", containsEncrypted: true, error: null }]);
  await settle();
  assert.equal(ui.refs.get("indexing-progress-count").textContent, "1 / 2", "Late picker checks must not alter background progress");
  assert.deepEqual([...warms[1].args.paths], ["C:/vault/b"]);
  warms[1].resolve({ processed: 1, paused: false });
  await settle();
  assert.equal(ui.refs.get("indexing-progress-count").textContent, "Indexing complete");
  assert.equal(ui.timers.size, 1);
  ui.evaluate("filePicker.open('files')");
  assert.equal(indicator.hidden, true);
  await settle();
  ui.refs.get("picker-cancel").handlers.get("click")();
  assert.equal(indicator.hidden, false);
  assert.equal(ui.refs.get("indexing-progress-count").textContent, "Indexing complete");
});

test("picker folder indexing pauses during file jobs and discards the older batch", async () => {
  const requests = [];
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", Array.from({ length: 5 }, (_, n) => pickerEntry(`C:/vault/folder-${n}`, { folder: true })));
    if (command === "classify_file_picker_folders") return new Promise((resolve) => requests.push({ args, resolve }));
  });
  ui.evaluate("filePicker.init(); filePicker.open('files')");
  setPickerEncryptedOnly(ui, true);
  await settle();
  ui.evaluate("state.jobRunning=true; renderControls()");
  assert.match(ui.refs.get("picker-status").textContent, /Paused during file processing/);
  assert.equal(ui.refs.get("picker-index-spinner").hidden, true);
  requests[0].resolve(requests[0].args.paths.map((input) => ({ input, containsEncrypted: true, error: null })));
  await settle();
  assert.match(ui.refs.get("picker-status").textContent, /^\(0\/5\)/);
  ui.evaluate("state.jobRunning=false; renderControls()");
  assert.equal(ui.refs.get("picker-index-spinner").hidden, false);
  for (const index of [1, 2]) {
    requests[index].resolve(requests[index].args.paths.map((input) => ({ input, containsEncrypted: false, error: null })));
    await settle();
  }
  assert.match(ui.refs.get("picker-status").textContent, /^\(5\/5\)/);
  assert.equal(ui.refs.get("picker-index-spinner").hidden, true);
  ui.refs.get("picker-cancel").handlers.get("click")();
});

test("the encrypted-only filter hides ordinary ZIPs and recognizes encrypted ZIPs without a loaded key", async () => {
  let classify;
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", [
      pickerEntry("C:/vault/one.fenc"), pickerEntry("C:/vault/ordinary.zip"), pickerEntry("C:/vault/bundle.zip"),
      pickerEntry("C:/vault/subfolder", { folder: true }), pickerEntry("C:/vault/link.zip", { selectable: false }),
    ]);
    if (command === "classify_file_picker_archives") {
      assert.deepEqual([...args.paths].sort(), ["C:/vault/bundle.zip", "C:/vault/ordinary.zip"]);
      return new Promise((resolve) => { classify = resolve; });
    }
    if (command === "classify_file_picker_folders") return args.paths.map((input) => ({ input, containsEncrypted: true, error: null }));
    assert.notEqual(command, "read_file_picker_names", "classification does not need a key");
  });
  ui.evaluate("filePicker.init()");
  const picking = ui.evaluate('filePicker.open("files")');
  await settle();
  ui.refs.get("picker-encrypted-only").checked = true;
  ui.refs.get("picker-encrypted-only").handlers.get("change")();
  assert.equal(ui.refs.get("picker-list").children.length, 4, "Unknown archives remain visible until inspected");
  assert.equal(pickerButton(ui, "C:/vault/ordinary.zip").disabled, true);
  ui.refs.get("picker-select-visible").handlers.get("click")();
  assert.equal(ui.refs.get("picker-selection").textContent, "1 file and 1 folder selected");
  classify([{ input: "C:/vault/ordinary.zip", encrypted: false }, { input: "C:/vault/bundle.zip", encrypted: true }]);
  await settle();
  assert.equal(ui.refs.get("picker-list").children.length, 3);
  assert.equal(pickerButton(ui, "C:/vault/ordinary.zip"), undefined);
  assert.equal(pickerButton(ui, "C:/vault/link.zip"), undefined);
  assert.equal(pickerButton(ui, "C:/vault/bundle.zip").disabled, false);
  assert.match(pickerButton(ui, "C:/vault/bundle.zip").className, /is-encrypted/);
  assert.equal(pickerButton(ui, "C:/vault/bundle.zip").children[3].textContent, "Encrypted ZIP");
  ui.refs.get("picker-encrypted-only").checked = false;
  ui.refs.get("picker-encrypted-only").handlers.get("change")();
  assert.equal(pickerButton(ui, "C:/vault/ordinary.zip").children[3].textContent, "ZIP archive");
  ui.refs.get("picker-cancel").handlers.get("click")();
  await picking;
});

test("late archive classification cannot populate a new folder or a closed picker", async () => {
  const requests = [];
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory(args.path || "C:/vault", [pickerEntry(`${args.path || "C:/vault"}/bundle.zip`)]);
    if (command === "classify_file_picker_archives") return new Promise((resolve) => requests.push({ args, resolve }));
  });
  ui.evaluate("filePicker.init()");
  const picking = ui.evaluate('filePicker.open("files")');
  await settle();
  ui.refs.get("picker-path").value = "D:/other";
  ui.refs.get("picker-go").handlers.get("click")();
  await settle();
  requests[0].resolve([{ input: requests[0].args.paths[0], encrypted: true }]);
  await settle();
  assert.equal(pickerButton(ui, "C:/vault/bundle.zip"), undefined);
  assert.equal(pickerButton(ui, "D:/other/bundle.zip").children[3].textContent, "ZIP archive");
  ui.refs.get("picker-cancel").handlers.get("click")();
  await picking;
  requests[1].resolve([{ input: requests[1].args.paths[0], encrypted: true }]);
  await settle();
  assert.equal(ui.refs.get("picker-list").children.length, 0);
});

test("file picker selection survives browsing and history, while folders remain navigable in the encrypted filter", async () => {
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return args.path === "C:/vault/subfolder"
      ? pickerDirectory(args.path, [pickerEntry("C:/vault/subfolder/two.fenc")], "C:/vault")
      : pickerDirectory("C:/vault", [pickerEntry("C:/vault/one.fenc"), pickerEntry("C:/vault/plain.txt"), pickerEntry("C:/vault/subfolder", { folder: true })]);
    if (command === "classify_file_picker_folders") return args.paths.map((input) => ({ input, containsEncrypted: true, error: null }));
    if (command === "expand_dropped_paths") return { paths: args.paths, roots: {} };
  });
  ui.evaluate("filePicker.init()");
  const picking = ui.evaluate('filePicker.open("files")');
  await settle();
  ui.refs.get("picker-encrypted-only").checked = true;
  ui.refs.get("picker-encrypted-only").handlers.get("change")();
  assert.equal(ui.refs.get("picker-list").children.length, 2);
  pickerButton(ui, "C:/vault/one.fenc").handlers.get("click")();
  pickerButton(ui, "C:/vault/subfolder").handlers.get("click")();
  await settle();
  pickerButton(ui, "C:/vault/subfolder/two.fenc").handlers.get("click")();
  await ui.refs.get("picker-back").handlers.get("click")();
  assert.equal(pickerButton(ui, "C:/vault/one.fenc").attributes.get("aria-pressed"), "true");
  assert.equal(ui.refs.get("picker-selection").textContent, "2 files selected");
  assert.equal(ui.refs.get("picker-forward").disabled, false);
  await ui.refs.get("picker-accept").handlers.get("click")();
  assert.deepEqual(JSON.parse(JSON.stringify(await picking)), { paths: ["C:/vault/one.fenc", "C:/vault/subfolder/two.fenc"], roots: {} });
});

const setPickerEncryptedOnly = (ui, checked) => {
  ui.refs.get("picker-encrypted-only").checked = checked;
  ui.refs.get("picker-encrypted-only").handlers.get("change")();
};

test("a backend batch rechecks affected folders immediately and normalizes Windows path variants", async () => {
  const scans = [];
  let browses = 0, hasEncrypted = false;
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") {
      browses++;
      return pickerDirectory("C:/vault", ["a", "b"].map((name) => pickerEntry(`C:/vault/${name}`, { folder: true })));
    }
    if (command === "classify_file_picker_folders") {
      scans.push([...args.paths]);
      return args.paths.map((input) => ({ input, containsEncrypted: input.endsWith("/a") && hasEncrypted, error: null }));
    }
  });
  ui.evaluate("filePicker.init()");
  const picking = ui.evaluate('filePicker.open("files")');
  await settle();
  setPickerEncryptedOnly(ui, true);
  await settle();
  assert.equal(ui.refs.get("picker-list").children.length, 0);
  hasEncrypted = true;
  ui.context.change = { folders: ["\\\\?\\C:\\VAULT\\A"], paths: ["C:\\VAULT\\A\\nested\\new.fenc"] };
  ui.evaluate("change.folders.push('c:/vault/a'); filePicker.applyChanges(change)");
  assert.ok(pickerButton(ui, "C:/vault/a"), "an invalidated negative must stay visible pending its new check");
  assert.equal(pickerButton(ui, "C:/vault/b"), undefined);
  assert.equal(ui.timers.size, 0, "the frontend must not add a second debounce window");
  assert.equal(scans.length, 2, "the batch starts revalidation synchronously");
  await settle();
  assert.deepEqual(scans, [["C:/vault/a", "C:/vault/b"], ["C:/vault/a"]]);
  assert.equal(browses, 1, "a deep change must not reread the current directory");
  assert.ok(pickerButton(ui, "C:/vault/a"));
  ui.refs.get("picker-cancel").handlers.get("click")();
  await picking;
});

test("ZIP content notifications cancel stale archive classification", async () => {
  const requests = [];
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", [pickerEntry("C:/vault/bundle.zip")]);
    if (command === "classify_file_picker_archives") return new Promise((resolve) => requests.push(resolve));
  });
  ui.evaluate("filePicker.init()");
  const picking = ui.evaluate('filePicker.open("files")');
  await settle();
  setPickerEncryptedOnly(ui, true);
  ui.evaluate('filePicker.applyChanges({paths:["C:/vault/bundle.zip"]})');
  await settle();
  assert.equal(requests.length, 2);
  requests[1]([{ input: "C:/vault/bundle.zip", encrypted: false }]);
  await settle();
  requests[0]([{ input: "C:/vault/bundle.zip", encrypted: true }]);
  await settle();
  assert.equal(pickerButton(ui, "C:/vault/bundle.zip"), undefined, "the earlier result cannot restore a changed ZIP");
  ui.refs.get("picker-cancel").handlers.get("click")();
  await picking;
});

test("live directory updates preserve search, view, selection, and unchanged folder metadata", async () => {
  let updated = false;
  const scans = [];
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", [
      pickerEntry("C:/vault/match.fenc"), pickerEntry("C:/vault/empty", { folder: true }),
      ...(updated ? [pickerEntry("C:/vault/match-new.fenc")] : []),
    ]);
    if (command === "classify_file_picker_folders") {
      scans.push([...args.paths]);
      return args.paths.map((input) => ({ input, containsEncrypted: false, error: null }));
    }
  });
  ui.evaluate("filePicker.init()");
  const picking = ui.evaluate('filePicker.open("files")');
  await settle();
  setPickerEncryptedOnly(ui, true);
  await settle();
  pickerButton(ui, "C:/vault/match.fenc").handlers.get("click")();
  ui.refs.get("picker-grid").handlers.get("click")();
  ui.refs.get("picker-search").value = "match";
  ui.refs.get("picker-search").handlers.get("input")(); ui.fireFrame();
  updated = true;
  ui.evaluate('filePicker.applyChanges({paths:["C:/vault/match-new.fenc"]})');
  await settle();
  assert.ok(pickerButton(ui, "C:/vault/match-new.fenc"));
  assert.equal(pickerButton(ui, "C:/vault/match.fenc").attributes.get("aria-pressed"), "true");
  assert.equal(ui.refs.get("picker-search").value, "match");
  assert.equal(ui.refs.get("picker-list").className, "explorer-grid");
  assert.equal(ui.refs.get("picker-selection").textContent, "1 file selected");
  assert.equal(ui.refs.get("picker-back").disabled, true, "refreshing must not add a history entry");
  assert.deepEqual(scans, [["C:/vault/empty"]]);
  ui.refs.get("picker-cancel").handlers.get("click")();
  await picking;
});

test("manual refresh and watcher reset force folder revalidation without losing the selection", async () => {
  const commands = [];
  let scans = 0;
  const ui = fixture(async (command, args) => {
    commands.push(command);
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", [pickerEntry("C:/vault/one.fenc"), pickerEntry("C:/vault/sub", { folder: true })]);
    if (command === "classify_file_picker_folders") {
      scans++;
      return args.paths.map((input) => ({ input, containsEncrypted: scans === 1, error: null }));
    }
    if (command === "refresh_file_picker_index") assert.equal(args.path, "C:/vault");
  });
  ui.evaluate("filePicker.init()");
  const picking = ui.evaluate('filePicker.open("files")');
  await settle();
  setPickerEncryptedOnly(ui, true);
  await settle();
  pickerButton(ui, "C:/vault/one.fenc").handlers.get("click")();
  await ui.refs.get("picker-refresh").handlers.get("click")();
  await settle();
  assert.equal(scans, 2);
  assert.equal(pickerButton(ui, "C:/vault/sub"), undefined);
  assert.equal(pickerButton(ui, "C:/vault/one.fenc").attributes.get("aria-pressed"), "true");
  assert.equal(ui.refs.get("picker-refresh").disabled, false);
  ui.evaluate('filePicker.applyChanges({reset:true})');
  await settle();
  assert.equal(scans, 3);
  assert.equal(commands.filter((command) => command === "refresh_file_picker_index").length, 2);
  ui.refs.get("picker-cancel").handlers.get("click")();
  await picking;
});

test("in-flight filesystem refreshes cannot repopulate a closed or navigated picker", async () => {
  let finishRefresh;
  let browses = 0;
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") {
      browses++;
      if (browses === 2 || browses === 4) return new Promise((resolve) => { finishRefresh = resolve; });
      return pickerDirectory(args.path || "C:/vault", [pickerEntry(`${args.path || "C:/vault"}/one.fenc`)]);
    }
  });
  ui.evaluate("filePicker.init()");
  const picking = ui.evaluate('filePicker.open("files")');
  await settle();
  ui.evaluate('filePicker.applyChanges({paths:["C:/vault/new.fenc"]})');
  await settle();
  ui.refs.get("picker-path").value = "D:/other";
  await ui.refs.get("picker-go").handlers.get("click")();
  finishRefresh(pickerDirectory("C:/vault", [pickerEntry("C:/vault/stale.fenc")]));
  await settle();
  assert.equal(ui.refs.get("picker-path").value, "D:/other");
  assert.equal(pickerButton(ui, "C:/vault/stale.fenc"), undefined);
  ui.evaluate('filePicker.applyChanges({paths:["D:/other/new.fenc"]})');
  assert.equal(ui.timers.size, 0);
  ui.refs.get("picker-cancel").handlers.get("click")();
  await picking;
  assert.equal(ui.timers.size, 0);
  finishRefresh(pickerDirectory("D:/other", [pickerEntry("D:/other/stale.fenc")]));
  await settle();
  assert.equal(browses, 4);
  assert.equal(ui.refs.get("picker-list").children.length, 0);
});

test("batches arriving during initial loading and refresh are drained without a frontend timer", async () => {
  const replies = [];
  let browses = 0;
  const ui = fixture(async (command) => {
    if (command === "browse_file_picker") {
      browses++;
      return new Promise((resolve) => replies.push(resolve));
    }
  });
  ui.evaluate("filePicker.init(); filePicker.open('files')");
  ui.evaluate('filePicker.applyChanges({paths:["C:/vault/created.fenc"]})');
  replies.shift()(pickerDirectory("C:/vault", []));
  await settle();
  assert.equal(browses, 2, "a loading race must reread the directory immediately");
  ui.evaluate('filePicker.applyChanges({paths:["C:/vault/renamed.fenc","C:/vault/created.fenc"]})');
  assert.equal(browses, 2, "only one directory request runs at a time");
  replies.shift()(pickerDirectory("C:/vault", [pickerEntry("C:/vault/created.fenc")]));
  await settle();
  assert.equal(browses, 3, "the next batch is drained when refresh finishes");
  replies.shift()(pickerDirectory("C:/vault", [pickerEntry("C:/vault/renamed.fenc")]));
  await settle();
  assert.ok(pickerButton(ui, "C:/vault/renamed.fenc"));
  assert.equal(pickerButton(ui, "C:/vault/created.fenc"), undefined);
  assert.equal(ui.timers.size, 0, "Refreshes must run without a frontend timer");
  ui.refs.get("picker-cancel").handlers.get("click")();
});

test("folder ancestor renames and deletions refresh the current directory, but prefix siblings do not", async () => {
  let browses = 0, deleted = false;
  const ui = fixture(async (command) => {
    if (command === "browse_file_picker") {
      browses++;
      if (deleted) throw "Folder no longer exists";
      return pickerDirectory("C:/vault/tree/deep", [pickerEntry("C:/vault/tree/deep/one.fenc")]);
    }
  });
  ui.evaluate("filePicker.init(); filePicker.open('folder')");
  await settle();
  ui.evaluate('filePicker.applyChanges({paths:["C:/vault/tree-other"]})');
  assert.equal(browses, 1);
  deleted = true;
  ui.evaluate('filePicker.applyChanges({paths:["C:/vault/tree","D:/moved"]})');
  await settle();
  assert.equal(browses, 2);
  assert.equal(ui.refs.get("picker-list").children.length, 0);
  assert.equal(ui.refs.get("picker-accept").disabled, true);
  assert.equal(ui.refs.get("picker-status").textContent, "Folder no longer exists");
  ui.refs.get("picker-cancel").handlers.get("click")();
});

test("deleted and renamed files leave the current selection while selections from other folders remain", async () => {
  let updated = false;
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") {
      const path = args.path || "C:/other";
      return pickerDirectory(path, path === "C:/other" ? [pickerEntry("C:/other/keep.fenc")]
        : updated ? [pickerEntry("C:/vault/new.fenc")]
          : [pickerEntry("C:/vault/old.fenc"), pickerEntry("C:/vault/deleted.fenc")]);
    }
  });
  ui.evaluate("filePicker.init(); filePicker.open('files')");
  await settle();
  pickerButton(ui, "C:/other/keep.fenc").handlers.get("click")();
  ui.refs.get("picker-path").value = "C:/vault";
  await ui.refs.get("picker-go").handlers.get("click")();
  pickerButton(ui, "C:/vault/old.fenc").handlers.get("click")();
  pickerButton(ui, "C:/vault/deleted.fenc").handlers.get("click")();
  assert.equal(ui.refs.get("picker-selection").textContent, "3 files selected");
  updated = true;
  ui.evaluate('filePicker.applyChanges({paths:["C:/vault/old.fenc","C:/vault/new.fenc","C:/vault/deleted.fenc"]})');
  await settle();
  assert.equal(ui.refs.get("picker-selection").textContent, "1 file selected");
  assert.ok(pickerButton(ui, "C:/vault/new.fenc"));
  ui.refs.get("picker-path").value = "C:/other";
  await ui.refs.get("picker-go").handlers.get("click")();
  assert.equal(pickerButton(ui, "C:/other/keep.fenc").attributes.get("aria-pressed"), "true");
  ui.refs.get("picker-cancel").handlers.get("click")();
});

test("UNC variants and Unix root notifications refresh immediately", async () => {
  for (const [root, changed] of [["//server/share", "\\\\?\\UNC\\SERVER\\SHARE\\new.fenc"], ["/", "/new.fenc"]]) {
    let browses = 0;
    const ui = fixture(async (command) => {
      if (command === "browse_file_picker") { browses++; return pickerDirectory(root, []); }
    });
    ui.evaluate("filePicker.init(); filePicker.open('files')");
    await settle();
    ui.context.batch = { paths: [changed] };
    ui.evaluate("filePicker.applyChanges(batch)");
    assert.equal(browses, 2);
    assert.equal(ui.timers.size, 0);
    await settle();
    ui.refs.get("picker-cancel").handlers.get("click")();
  }
});

test("a batch received while adding files is drained if the operation fails", async () => {
  let rejectAdd, updated = false, browses = 0;
  const ui = fixture(async (command) => {
    if (command === "browse_file_picker") {
      browses++;
      return pickerDirectory("C:/vault", [pickerEntry(`C:/vault/${updated ? "new" : "old"}.fenc`)]);
    }
    if (command === "expand_dropped_paths") return new Promise((_, reject) => { rejectAdd = reject; });
  });
  ui.evaluate("filePicker.init(); filePicker.open('files')");
  await settle();
  pickerButton(ui, "C:/vault/old.fenc").handlers.get("click")();
  const adding = ui.refs.get("picker-accept").handlers.get("click")();
  updated = true;
  ui.evaluate('filePicker.applyChanges({paths:["C:/vault/old.fenc","C:/vault/new.fenc"]})');
  assert.equal(browses, 1);
  rejectAdd("The file moved");
  await adding;
  await settle();
  assert.equal(browses, 2);
  assert.ok(pickerButton(ui, "C:/vault/new.fenc"));
  assert.equal(ui.timers.size, 0, "Refreshes must run without a frontend timer");
  ui.refs.get("picker-cancel").handlers.get("click")();
});

test("the encrypted filter hides empty folder trees, preserves encrypted descendants, and explains incomplete scans", async () => {
  const scans = [];
  let emptyNowHasEncryptedFiles = false;
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", [
      ...["empty", "nested", "zip-only", "unreadable"].map((name) => pickerEntry(`C:/vault/${name}`, { folder: true })),
      pickerEntry("C:/vault/link", { folder: true, selectable: false }), pickerEntry("C:/vault/one.fenc"),
    ]);
    if (command === "classify_file_picker_folders") {
      scans.push([...args.paths]);
      return args.paths.map((input) => ({ input,
        containsEncrypted: input.endsWith("unreadable") ? null : input.endsWith("empty") ? emptyNowHasEncryptedFiles : true,
        error: input.endsWith("unreadable") ? "Access denied" : null,
      }));
    }
    assert.notEqual(command, "read_file_picker_names", "folder presence checks do not need a key");
  });
  ui.evaluate("filePicker.init()");
  const picking = ui.evaluate('filePicker.open("folder")');
  await settle();
  assert.equal(scans.length, 0, "ordinary browsing defers recursive checks");
  pickerCheckbox(ui, "C:/vault/empty").handlers.get("click")();
  assert.equal(ui.refs.get("picker-selection").textContent, "1 folder selected");
  setPickerEncryptedOnly(ui, true);
  await settle();
  assert.equal(pickerButton(ui, "C:/vault/empty"), undefined);
  assert.equal(pickerButton(ui, "C:/vault/link"), undefined);
  assert.ok(pickerButton(ui, "C:/vault/nested"));
  assert.ok(pickerButton(ui, "C:/vault/zip-only"));
  assert.equal(ui.refs.get("picker-selection").textContent, "0 items selected");
  assert.match(pickerButton(ui, "C:/vault/unreadable").children[2].textContent, /Could not fully check/);
  assert.match(pickerButton(ui, "C:/vault/unreadable").title, /Access denied/);
  assert.match(ui.refs.get("picker-status").textContent, /could not be checked/);
  assert.deepEqual(scans.map((batch) => batch.length), [4]);
  setPickerEncryptedOnly(ui, false);
  assert.ok(pickerButton(ui, "C:/vault/empty"));
  assert.ok(pickerButton(ui, "C:/vault/link"));
  emptyNowHasEncryptedFiles = true;
  setPickerEncryptedOnly(ui, true);
  await settle();
  assert.ok(pickerButton(ui, "C:/vault/empty"), "toggling the filter refreshes folders changed on disk");
  assert.equal(scans.length, 2);
  ui.refs.get("picker-cancel").handlers.get("click")();
  await picking;
});

test("folder presence checks use small batches and finish with an empty list when no folders match", async () => {
  const batches = [];
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault",
      Array.from({ length: 9 }, (_, index) => pickerEntry(`C:/vault/folder-${index}`, { folder: true })));
    if (command === "classify_file_picker_folders") {
      batches.push(args.paths.length);
      return args.paths.map((input) => ({ input, containsEncrypted: false, error: null }));
    }
  });
  ui.evaluate("filePicker.init()");
  const picking = ui.evaluate('filePicker.open("files")');
  await settle();
  setPickerEncryptedOnly(ui, true);
  assert.equal(ui.refs.get("picker-index-spinner").hidden, false);
  await settle();
  assert.deepEqual(batches, [4, 4, 1]);
  assert.equal(ui.refs.get("picker-list").children.length, 0);
  assert.equal(ui.refs.get("picker-empty").hidden, false);
  assert.equal(ui.refs.get("picker-index-spinner").hidden, true);
  ui.refs.get("picker-cancel").handlers.get("click")();
  await picking;
});

test("late folder scans cannot undo a forced refresh, replace a new location, or repopulate a closed picker", async () => {
  const requests = [];
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory(args.path || "C:/vault",
      [pickerEntry(`${args.path || "C:/vault"}/subfolder`, { folder: true })]);
    if (command === "classify_file_picker_folders") return new Promise((resolve) => requests.push({ args, resolve }));
  });
  ui.evaluate("filePicker.init()");
  const picking = ui.evaluate('filePicker.open("files")');
  await settle();
  setPickerEncryptedOnly(ui, true);
  setPickerEncryptedOnly(ui, false);
  assert.equal(ui.refs.get("picker-index-spinner").hidden, true, "turning off the filter stops foreground indexing");
  await ui.refs.get("picker-refresh").handlers.get("click")();
  await settle();
  setPickerEncryptedOnly(ui, true);
  requests[1].resolve([{ input: "C:/vault/subfolder", containsEncrypted: true, error: null }]);
  await settle();
  requests[0].resolve([{ input: "C:/vault/subfolder", containsEncrypted: false, error: null }]);
  await settle();
  assert.ok(pickerButton(ui, "C:/vault/subfolder"));
  for (const path of ["D:/other", "E:/new"]) {
    ui.refs.get("picker-path").value = path;
    ui.refs.get("picker-go").handlers.get("click")();
    await settle();
  }
  requests[2].resolve([{ input: "D:/other/subfolder", containsEncrypted: false, error: null }]);
  await settle();
  assert.equal(pickerButton(ui, "D:/other/subfolder"), undefined);
  assert.ok(pickerButton(ui, "E:/new/subfolder"));
  assert.equal(ui.refs.get("picker-index-spinner").hidden, false);
  ui.refs.get("picker-cancel").handlers.get("click")();
  await picking;
  requests[3].resolve([{ input: "E:/new/subfolder", containsEncrypted: true, error: null }]);
  await settle();
  assert.equal(ui.refs.get("picker-list").children.length, 0);
});

test("folder picking expands the chosen folder through the existing bounded selection logic", async () => {
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", [pickerEntry("C:/vault/subfolder", { folder: true }), pickerEntry("C:/vault/file.fenc")]);
    if (command === "expand_dropped_paths") {
      assert.equal(JSON.stringify(args.paths), '["C:/vault/subfolder"]');
      return { paths: ["C:/vault/subfolder/one.fenc"], roots: { "C:/vault/subfolder/one.fenc": "C:/vault/subfolder" } };
    }
  });
  ui.evaluate("filePicker.init()");
  const picking = ui.evaluate('selectFiles(()=>filePicker.open("folder"))');
  await settle();
  assert.equal(pickerButton(ui, "C:/vault/file.fenc").disabled, false);
  pickerCheckbox(ui, "C:/vault/subfolder").handlers.get("click")();
  await ui.refs.get("picker-accept").handlers.get("click")();
  await picking;
  assert.equal(ui.evaluate('state.folderRoots.get("C:/vault/subfolder/one.fenc")'), "C:/vault/subfolder");
});

test("picker key changes clear original names and ignore delayed responses after disconnection and cancellation", async () => {
  const requests = [];
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", [
      pickerEntry("C:/vault/opaque.fenc"), pickerEntry("C:/vault/bundle.zip", { encryptedArchive: true }),
    ]);
    if (command === "read_file_picker_names") return new Promise((resolve) => requests.push({ args, resolve }));
  });
  ui.evaluate('filePicker.init(); state.keyLoaded=true; state.keyRevision=1; state.keyFingerprint="1234"');
  const picking = ui.evaluate('filePicker.open("files")');
  await settle();
  requests[0].resolve([
    { input: "C:/vault/opaque.fenc", originalName: "secret.txt", error: null },
    { input: "C:/vault/bundle.zip", originalName: "Photos.zip", error: null },
  ]);
  await settle();
  assert.equal(pickerButton(ui, "C:/vault/opaque.fenc").children[1].textContent, "secret.txt");
  assert.equal(pickerButton(ui, "C:/vault/bundle.zip").children[1].textContent, "Photos.zip");
  ui.evaluate('applyStatus({keyLoaded:false,startupKeyUnavailable:true,keyRevision:2,fingerprint:null},false)');
  assert.equal(pickerButton(ui, "C:/vault/opaque.fenc").children[1].textContent, "opaque.fenc");
  assert.doesNotMatch(pickerButton(ui, "C:/vault/opaque.fenc").title, /secret/);
  assert.equal(pickerButton(ui, "C:/vault/bundle.zip").children[1].textContent, "bundle.zip");
  assert.doesNotMatch(pickerButton(ui, "C:/vault/bundle.zip").title, /Photos/);
  ui.evaluate('applyStatus({keyLoaded:true,keyRevision:3,fingerprint:"other"},false)');
  await settle();
  ui.evaluate('applyStatus({keyLoaded:false,startupKeyUnavailable:true,keyRevision:4,fingerprint:null},false)');
  requests[1].resolve([
    { input: "C:/vault/opaque.fenc", originalName: "wrong-session.txt", error: null },
    { input: "C:/vault/bundle.zip", originalName: "Wrong session.zip", error: null },
  ]);
  await settle();
  assert.equal(pickerButton(ui, "C:/vault/opaque.fenc").children[1].textContent, "opaque.fenc");
  assert.equal(pickerButton(ui, "C:/vault/bundle.zip").children[1].textContent, "bundle.zip");
  ui.evaluate('applyStatus({keyLoaded:true,keyRevision:5,fingerprint:"1234"},false)');
  await settle();
  ui.refs.get("picker-cancel").handlers.get("click")();
  assert.deepEqual(JSON.parse(JSON.stringify(await picking)), { paths: [], roots: {} });
  requests[2].resolve([{ input: "C:/vault/opaque.fenc", originalName: "late-secret.txt", error: null }]);
  await settle();
  assert.equal(ui.refs.get("picker-list").children.length, 0);
  assert.equal(ui.refs.get("picker-list").style.height, "0px");
});

test("picker scrolling unloads distant rows, preserves selections, and supports grid resizing and keyboard navigation", async () => {
  const batches = [];
  const entries = Array.from({ length: 200 }, (_, index) => pickerEntry(`C:/vault/${String(index).padStart(3, "0")}.fenc`));
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", entries);
    if (command === "read_file_picker_names") {
      batches.push(args.paths.length);
      return args.paths.map((input) => ({ input, originalName: `<img src=x onerror=bad> ${input.split("/").at(-1)}`, error: null }));
    }
  });
  ui.evaluate('filePicker.init(); state.keyLoaded=true; state.keyRevision=1');
  const picking = ui.evaluate('filePicker.open("files")');
  await settle();
  assert.deepEqual(batches, [32, 32, 32, 32, 32, 32, 8]);
  assert.ok(ui.refs.get("picker-list").children.length < 30);
  const label = ui.refs.get("picker-list").children[0].children[0].children[1];
  assert.match(label.textContent, /^<img/);
  assert.equal(label.innerHTML, undefined);
  pickerButton(ui, "C:/vault/000.fenc").handlers.get("click")();
  const scroll = ui.refs.get("picker-scroll"), list = ui.refs.get("picker-list");
  scroll.scrollTop = 5600;
  scroll.handlers.get("scroll")();
  assert.equal(pickerButton(ui, "C:/vault/000.fenc"), undefined);
  assert.ok(pickerButton(ui, "C:/vault/100.fenc"));
  assert.ok(list.children.length < 30);
  pickerButton(ui, "C:/vault/100.fenc").handlers.get("click")();
  scroll.scrollTop = 0;
  scroll.handlers.get("scroll")();
  assert.equal(pickerButton(ui, "C:/vault/000.fenc").attributes.get("aria-pressed"), "true");
  assert.equal(ui.refs.get("picker-selection").textContent, "2 files selected");
  pickerButton(ui, "C:/vault/000.fenc").handlers.get("keydown")({ key: "End", preventDefault() {} });
  assert.equal(ui.context.document.activeElement.pickerPath, "C:/vault/199.fenc");
  assert.equal(pickerButton(ui, "C:/vault/000.fenc"), undefined);
  list.clientWidth = 700;
  ui.refs.get("picker-grid").handlers.get("click")();
  assert.ok(list.children.length < 60);
  assert.equal(list.children[0].style.top, list.children[1].style.top);
  assert.notEqual(list.children[0].style.left, list.children[1].style.left);
  const wideCount = list.children.length;
  list.clientWidth = 360;
  ui.resize();
  assert.ok(list.children.length < wideCount);
  scroll.scrollTop = 100000;
  scroll.handlers.get("scroll")();
  assert.ok(pickerButton(ui, "C:/vault/199.fenc"));
  assert.ok(list.children.length < 60);
  scroll.clientHeight = 400;
  scroll.paddingTop = "8px";
  scroll.paddingBottom = "18px";
  scroll.scrollTop = 100000;
  scroll.handlers.get("scroll")();
  assert.equal(scroll.scrollTop, parseFloat(list.style.height) - 374, "the final row stays reachable with viewport padding");
  ui.refs.get("picker-search").value = "000";
  ui.refs.get("picker-search").handlers.get("input")(); ui.fireFrame();
  assert.equal(scroll.scrollTop, 0);
  assert.equal(list.children.length, 1);
  assert.equal(pickerButton(ui, "C:/vault/000.fenc").attributes.get("aria-pressed"), "true");
  ui.refs.get("picker-cancel").handlers.get("click")();
  await picking;
  assert.equal(list.children.length, 0);
});

test("picker scrolling keeps keyboard focus on a visible enabled row", async () => {
  const entries = Array.from({ length: 200 }, (_, index) => pickerEntry(`C:/vault/${String(index).padStart(3, "0")}.txt`));
  const ui = fixture(async (command) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", entries);
  });
  ui.evaluate('filePicker.init(); filePicker.open("files")');
  await settle();
  pickerButton(ui, "C:/vault/000.txt").focus();
  const scroll = ui.refs.get("picker-scroll");
  scroll.scrollTop = 5600;
  scroll.handlers.get("scroll")();
  const active = ui.context.document.activeElement;
  const visible = ui.refs.get("picker-list").children.map((row) => row.children[0]);
  assert.ok(visible.includes(active));
  assert.notEqual(active.pickerPath, "C:/vault/000.txt");
  const before = Number(active.pickerPath.match(/(\d+)\.txt$/)[1]);
  active.handlers.get("keydown")({ key: "ArrowDown", preventDefault() {} });
  assert.equal(Number(ui.context.document.activeElement.pickerPath.match(/(\d+)\.txt$/)[1]), before + 1);
});

test("a late folder response cannot replace a newer picker location", async () => {
  let finishFirst;
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") {
      if (args.path === null) return new Promise((resolve) => { finishFirst = resolve; });
      return pickerDirectory(args.path, [pickerEntry(args.path + "/new.fenc")]);
    }
  });
  ui.evaluate("filePicker.init()");
  const picking = ui.evaluate('filePicker.open("files")');
  await settle();
  ui.refs.get("picker-path").value = "D:/new";
  ui.refs.get("picker-go").handlers.get("click")();
  await settle();
  finishFirst(pickerDirectory("C:/stale", [pickerEntry("C:/stale/old.fenc")]));
  await settle();
  assert.equal(ui.refs.get("picker-path").value, "D:/new");
  assert.equal(pickerButton(ui, "C:/stale/old.fenc"), undefined);
  ui.refs.get("picker-cancel").handlers.get("click")();
  await picking;
});

test("the system picker remains available while a folder read is stalled", async () => {
  let finishBrowse;
  const ui = fixture(async (command) => {
    if (command === "browse_file_picker") return new Promise((resolve) => { finishBrowse = resolve; });
    if (command === "pick_input_files") return ["D:/chosen.fenc"];
  });
  ui.evaluate("filePicker.init()");
  const picking = ui.evaluate('filePicker.open("files")');
  await settle();
  await ui.refs.get("picker-system").handlers.get("click")();
  assert.equal(JSON.stringify(await picking), '["D:/chosen.fenc"]');
  finishBrowse(pickerDirectory("C:/stale", [pickerEntry("C:/stale/old.fenc")]));
  await settle();
  assert.equal(ui.refs.get("picker-dialog").open, false);
  assert.equal(ui.refs.get("picker-list").children.length, 0);
});

test("startup restores remembered paths and folder roots when a saved key is loaded", async () => {
  const selection = { paths: ["E:/encrypted/notes.fenc", "E:/encrypted/photos.zip"], roots: { "E:/encrypted/notes.fenc": "E:/encrypted" } };
  const calls = [];
  const ui = fixture(async (command) => {
    calls.push(command);
    if (command === "get_status") return { ...savedKeyStatus, keyRevision: 1 };
    if (command === "restore_selected_files") return selection;
  });
  await ui.evaluate("init()");
  assert.equal(ui.evaluate("JSON.stringify(state.files)"), JSON.stringify(selection.paths));
  assert.ok(ui.events.has("file-picker-index-changed"));
  assert.equal(ui.evaluate("state.folderRoots.get('E:/encrypted/notes.fenc')"), "E:/encrypted");
  assert.equal(ui.evaluate("state.fileSet.size"), 2);
  assert.equal(ui.refs.get("file-list").children.length, 2);
  assert.equal(ui.refs.get("file-count").textContent, "(2)");
  assert.equal(ui.refs.get("view-sandbox").disabled, false);
  assert.equal(ui.evaluate("state.pendingJob"), null);
  assert.deepEqual(calls, ["get_status", "restore_selected_files", "get_selected_file_metadata", "browse_file_picker"]);
  ui.events.get("key-status-changed")({ payload: { ...savedKeyStatus, keyRevision: 2 } });
  await settle();
  assert.deepEqual(calls, ["get_status", "restore_selected_files", "get_selected_file_metadata", "browse_file_picker"], "later status changes do not reload the list");
});

test("a remembered list waits for an unavailable or protected file key and restores after it is loaded", async () => {
  for (const initial of [disconnectedKeyStatus, { ...disconnectedKeyStatus, startupKeyUnavailable: false }]) {
    const calls = [];
    const ui = fixture(async (command) => {
      calls.push(command);
      if (command === "get_status") return { ...initial, keyRevision: 1 };
      if (command === "restore_selected_files") return { paths: ["E:/private.fenc"], roots: {} };
    });
    await ui.evaluate("init()");
    assert.equal(ui.evaluate("state.files.length"), 0);
    assert.deepEqual(calls, ["get_status", "browse_file_picker"]);
    ui.context.unlocked = { ...savedKeyStatus, keyRevision: 2 };
    await ui.evaluate("run(async()=>unlocked,true)");
    await settle();
    assert.equal(ui.evaluate("JSON.stringify(state.files)"), '["E:/private.fenc"]');
    assert.deepEqual(calls, ["get_status", "browse_file_picker", "restore_selected_files", "get_selected_file_metadata"]);
  }
});

test("additions, removals, and clearing update the selection remembered for the next launch", async () => {
  let remembered = { paths: ["E:/private.fenc"], roots: { "E:/private.fenc": "E:/" } };
  const saves = [];
  const invoke = async (command, args) => {
    if (command === "get_status") return savedKeyStatus;
    if (command === "restore_selected_files") return remembered;
    if (command === "remember_selected_files") {
      const snapshot = JSON.parse(JSON.stringify(args));
      saves.push(snapshot);
      remembered = snapshot.selection;
    }
  };
  const ui = fixture(invoke);
  await ui.evaluate("init()");
  ui.evaluate('addSelectedFiles({paths:["E:/folder/new.zip"],roots:{"E:/folder/new.zip":"E:/folder"}})');
  await ui.evaluate("flushSelectedFiles()");
  assert.deepEqual(saves[0].selection, { paths: ["E:/private.fenc", "E:/folder/new.zip"], roots: { "E:/private.fenc": "E:/", "E:/folder/new.zip": "E:/folder" } });
  ui.evaluate('addSelectedFiles(["E:/folder/new.zip"])');
  assert.equal(saves.length, 1, "unchanged selections are not saved again");
  fileRemove(ui.refs.get("file-list").children[0]).handlers.get("click")();
  await ui.evaluate("flushSelectedFiles()");
  assert.deepEqual(saves[1].selection, { paths: ["E:/folder/new.zip"], roots: { "E:/folder/new.zip": "E:/folder" } });
  ui.refs.get("clear-files").handlers.get("click")();
  await ui.evaluate("flushSelectedFiles()");
  assert.deepEqual(saves[2].selection, { paths: [], roots: {} });
  assert.deepEqual(saves.map(({ revision }) => revision), [1, 2, 3]);
  const reopened = fixture(invoke);
  await reopened.evaluate("init()");
  assert.equal(reopened.evaluate("state.files.length"), 0);
  assert.equal(reopened.refs.get("file-empty").hidden, false);
});

test("selection saves coalesce bursts and window close waits for the latest in-flight change", async () => {
  const saves = [];
  let finishFirst, closing, destroyed = false, prevented = false;
  const ui = fixture(async (command, args) => {
    if (command === "get_status") return savedKeyStatus;
    if (command === "remember_selected_files") {
      saves.push(JSON.parse(JSON.stringify(args)));
      if (saves.length === 1) return new Promise((resolve) => { finishFirst = resolve; });
    }
  });
  ui.context.testCurrentWindow = {
    async onCloseRequested(callback) { closing = callback; },
    async destroy() { destroyed = true; },
  };
  ui.evaluate('window.__TAURI__.window={getCurrentWindow:()=>testCurrentWindow}');
  await ui.evaluate("init()");
  ui.evaluate('addSelectedFiles(["C:/one.txt"]); addSelectedFiles(["C:/two.txt"])');
  assert.equal(saves.length, 0);
  assert.equal([...ui.timers.values()].filter((timer) => timer.delay === 150).length, 1);
  const flushing = ui.fireTimer();
  await settle();
  assert.deepEqual(saves[0].selection.paths, ["C:/one.txt", "C:/two.txt"]);
  ui.refs.get("clear-files").handlers.get("click")();
  const closed = closing({ preventDefault() { prevented = true; } });
  assert.equal(prevented, true);
  assert.equal(destroyed, false);
  finishFirst();
  await flushing;
  await closed;
  assert.equal(saves.length, 2);
  assert.deepEqual(saves[1].selection, { paths: [], roots: {} });
  assert.ok(saves[1].revision > saves[0].revision);
  assert.equal(destroyed, true);
  assert.equal(ui.timers.size, 0);
  const permissions = JSON.parse(fs.readFileSync(new URL("../src-tauri/capabilities/default.json", import.meta.url))).permissions;
  assert.ok(permissions.includes("core:window:allow-destroy"));

  // A slow initial status read must not prevent saving an early user edit on close.
  const earlySaves = [];
  let finishStatus, earlyClosing, earlyDestroyed = false;
  const early = fixture(async (command, args) => {
    if (command === "get_status") return new Promise((resolve) => { finishStatus = resolve; });
    if (command === "remember_selected_files") earlySaves.push(JSON.parse(JSON.stringify(args)));
  });
  early.context.testCurrentWindow = {
    async onCloseRequested(callback) { earlyClosing = callback; },
    async destroy() { earlyDestroyed = true; },
  };
  early.evaluate('window.__TAURI__.window={getCurrentWindow:()=>testCurrentWindow}');
  const initializing = early.evaluate("init()");
  await settle();
  early.evaluate('addSelectedFiles(["C:/early.txt"])');
  assert.equal(early.evaluate("savedSelection.ready"), false);
  await earlyClosing({ preventDefault() {} });
  assert.deepEqual(earlySaves[0].selection.paths, ["C:/early.txt"]);
  assert.equal(earlyDestroyed, true);
  finishStatus(savedKeyStatus);
  await initializing;
  early.evaluate("clearTimeout(savedSelection.timer)");
});

test("late startup restoration cannot resurrect cleared files or overwrite a new selection", async () => {
  for (const clear of [true, false]) {
    let finish;
    const saves = [];
    const ui = fixture(async (command, args) => {
      if (command === "get_status") return savedKeyStatus;
      if (command === "restore_selected_files") return new Promise((resolve) => { finish = resolve; });
      if (command === "remember_selected_files") saves.push(JSON.parse(JSON.stringify(args.selection)));
    });
    const initializing = ui.evaluate("init()");
    await settle();
    ui.evaluate('addSelectedFiles(["C:/new.fenc"])');
    if (clear) ui.refs.get("clear-files").handlers.get("click")();
    finish({ paths: ["E:/old.fenc"], roots: {} });
    await initializing;
    assert.equal(ui.evaluate("JSON.stringify(state.files)"), clear ? "[]" : '["C:/new.fenc"]');
    await ui.evaluate("flushSelectedFiles()");
    assert.deepEqual(saves.at(-1), { paths: clear ? [] : ["C:/new.fenc"], roots: {} });
  }
});

test("key loss during startup defers the list until a fresh restore after reconnection", async () => {
  let finish;
  let reads = 0;
  const selection = { paths: ["E:/private.fenc"], roots: {} };
  const ui = fixture(async (command) => {
    if (command === "get_status") return { ...savedKeyStatus, keyRevision: 1 };
    if (command === "restore_selected_files") {
      if (++reads === 1) return new Promise((resolve) => { finish = resolve; });
      return selection;
    }
  });
  const initializing = ui.evaluate("init()");
  await settle();
  ui.events.get("key-status-changed")({ payload: { ...disconnectedKeyStatus, keyRevision: 2 } });
  finish(selection);
  await initializing;
  assert.equal(ui.evaluate("state.files.length"), 0);
  ui.events.get("key-status-changed")({ payload: { ...savedKeyStatus, keyRevision: 3 } });
  await settle();
  assert.equal(reads, 2);
  assert.equal(ui.evaluate("JSON.stringify(state.files)"), JSON.stringify(selection.paths));
});

test("key reconnection keeps file selection and options without restarting work or restoring a cleared list", async () => {
  const calls = [];
  const ui = fixture(async (command) => {
    calls.push(command);
    return { ...savedKeyStatus, keyRevision: 1 };
  });
  await ui.evaluate("init()");
  ui.evaluate('addSelectedFiles({paths:["F:/encrypted/one.fenc","F:/encrypted/two.fenc"],roots:{"F:/encrypted/one.fenc":"F:/encrypted","F:/encrypted/two.fenc":"F:/encrypted"}}); $("overwrite").checked=true; $("remove-original").checked=true; $("output-dir").value="C:/restored"');
  const files = ui.evaluate("JSON.stringify(state.files)");
  const roots = ui.evaluate("JSON.stringify([...state.folderRoots])");
  await ui.evaluate("flushSelectedFiles()");
  const changed = ui.events.get("key-status-changed");
  changed({ payload: { ...disconnectedKeyStatus, keyRevision: 2 } });
  assert.equal(ui.refs.has("key-recovery-files"), false);
  assert.equal(ui.refs.get("file-list").children.length, 2);
  changed({ payload: { ...savedKeyStatus, keyRevision: 3 } });
  await settle();
  assert.equal(ui.evaluate("JSON.stringify(state.files)"), files);
  assert.equal(ui.evaluate("JSON.stringify([...state.folderRoots])"), roots);
  assert.equal(ui.evaluate("state.fileSet.size"), 2);
  assert.equal(ui.refs.get("file-count").textContent, "(2)");
  assert.equal(ui.refs.get("decrypt").disabled, false);
  assert.equal(ui.refs.get("overwrite").checked, true);
  assert.equal(ui.refs.get("remove-original").checked, true);
  assert.equal(ui.refs.get("output-dir").value, "C:/restored");
  assert.deepEqual(calls, ["get_status", "restore_selected_files", "browse_file_picker", "get_selected_file_metadata", "remember_selected_files"]);
  changed({ payload: { ...disconnectedKeyStatus, keyRevision: 4 } });
  ui.refs.get("startup-key-dialog").close();
  ui.refs.get("clear-files").handlers.get("click")();
  changed({ payload: { ...savedKeyStatus, keyRevision: 5 } });
  await ui.evaluate("flushSelectedFiles()");
  assert.equal(ui.evaluate("state.files.length"), 0);
  assert.equal(ui.refs.get("decrypt").disabled, true);
  assert.equal(ui.refs.has("key-recovery-files"), false);
  assert.deepEqual(calls, ["get_status", "restore_selected_files", "browse_file_picker", "get_selected_file_metadata", "remember_selected_files", "remember_selected_files"]);
});

test("a preview finishing after disconnect and reconnect cannot reveal stale names or start a job", async () => {
  for (const operation of ["encrypt", "decrypt", "verify"]) {
    for (const reviewFirst of [false, true]) {
      let finish;
      const calls = [];
      const ui = fixture((command) => {
        calls.push(command);
        return new Promise((resolve) => { finish = resolve; });
      });
      ui.context.loaded = { ...savedKeyStatus, keyRevision: 1 };
      ui.context.inputPath = operation === "encrypt" ? "C:/plain.txt" : "C:/private.fenc";
      ui.evaluate('applyStatus(loaded,false); addSelectedFiles([inputPath])');
      ui.refs.get("review-first").checked = reviewFirst;
      const preparing = ui.evaluate(`prepareJob("${operation}")`);
      ui.context.disconnected = { ...disconnectedKeyStatus, keyRevision: 2 };
      ui.context.reconnected = { ...savedKeyStatus, keyRevision: 3 };
      ui.evaluate("applyStatus(disconnected,false); applyStatus(reconnected,false)");
      finish({ canRun: true, items: [{ input: ui.context.inputPath, output: "private name.txt", bytes: 1 }], warnings: [], totalBytes: 1 });
      await preparing;
      assert.deepEqual(calls, ["preview_job"]);
      assert.equal(ui.evaluate("state.pendingJob"), null);
      assert.equal(ui.refs.get("preview-panel").hidden, true);
      assert.equal(ui.refs.get("start-job").disabled, true);
      assert.equal(ui.refs.get("file-list").children.length, 1);
    }
  }
});

test("optional job review summarizes the effective destructive policies and option changes invalidate it", async () => {
  const requests = [];
  const ui = fixture(async (command, args) => {
    if (command === "get_status") return savedKeyStatus;
    if (command === "restore_selected_files") return { paths: [], roots: {} };
    if (command === "browse_file_picker") return pickerDirectory("C:/", []);
    if (command === "preview_job") {
      requests.push(args.request);
      return { canRun: true, items: [{ input: "C:/one.txt", output: "C:/one.fenc", bytes: 1 }], warnings: [], totalBytes: 1 };
    }
  });
  await ui.evaluate("init()");
  assert.equal(ui.refs.get("review-first").checked, false);
  ui.evaluate('addSelectedFiles(["C:/one.txt"]); $("review-first").checked=true');
  await ui.evaluate('prepareJob("encrypt")');
  assert.match(ui.refs.get("preview-summary").textContent, /Existing outputs: preserved\. Originals: retained\./);
  ui.refs.get("overwrite").checked = ui.refs.get("remove-original").checked = true;
  ui.refs.get("overwrite").handlers.get("change")();
  assert.equal(ui.evaluate("state.pendingJob"), null);
  assert.equal(ui.refs.get("preview-panel").hidden, true);
  await ui.evaluate('prepareJob("encrypt")');
  assert.match(ui.refs.get("preview-summary").textContent, /Existing outputs: may be replaced/);
  assert.match(ui.refs.get("preview-summary").textContent, /deleted after verified success using normal deletion, not secure erasure/);
  assert.equal(requests.at(-1).removeOriginal, true);
  ui.evaluate('state.originalDeletionSupported=false');
  await ui.evaluate('prepareJob("encrypt")');
  assert.equal(requests.at(-1).removeOriginal, false);
  assert.match(ui.refs.get("preview-summary").textContent, /Originals: retained/);
  ui.evaluate('addSelectedFiles(["C:/one.fenc"])');
  await ui.evaluate('prepareJob("verify")');
  assert.deepEqual([...requests.at(-1).paths], ["C:/one.fenc"]);
  assert.equal(requests.at(-1).outputDir, "");
  assert.equal(requests.at(-1).removeOriginal, false);
  assert.equal(requests.at(-1).overwrite, false);
  assert.doesNotMatch(ui.refs.get("preview-summary").textContent, /Existing outputs|Originals/);
});

test("reloading the same key discards reviewed work and requires a fresh plan before starting", async () => {
  const calls = [];
  const ui = fixture(async (command) => {
    calls.push(command);
    if (command === "preview_job") return { canRun: true, items: [{ input: "C:/private.fenc", output: "Verify only", bytes: 1 }], warnings: [], totalBytes: 1 };
    if (command === "run_job") return [{ input: "C:/private.fenc", ok: true, message: "Verified" }];
    return { ...savedKeyStatus, keyRevision: 2 };
  });
  ui.context.loaded = { ...savedKeyStatus, keyRevision: 1 };
  ui.evaluate('applyStatus(loaded,false); addSelectedFiles(["C:/private.fenc"]); $("review-first").checked=true');
  await ui.evaluate('prepareJob("verify")');
  assert.equal(ui.refs.get("start-job").disabled, false);
  ui.context.oldPlan = ui.evaluate("state.pendingJob");
  ui.context.reloaded = { ...savedKeyStatus, keyRevision: 2 };
  ui.evaluate("applyStatus(reloaded,false)");
  assert.equal(ui.evaluate("state.pendingJob"), null);
  assert.equal(ui.refs.get("preview-panel").hidden, true);
  ui.evaluate("state.pendingJob=oldPlan");
  await ui.evaluate("startJob()");
  assert.deepEqual(calls, ["preview_job"]);
  await ui.evaluate('prepareJob("verify")');
  await ui.evaluate("startJob()");
  assert.deepEqual(calls, ["preview_job", "preview_job", "run_job", "get_status"]);
});

test("filesystem changes discard approved restore plans and a fresh run sends the new approval", async () => {
  const path = "C:/private.fenc";
  const input = { input: path, output: "C:/restored/private.txt", bytes: 10 };
  const approvals = [];
  let plan = 0;
  const ui = fixture(async (command, args) => {
    if (command === "preview_job") return { canRun: true, items: [input], warnings: [], totalBytes: 10, approval: String(++plan) };
    if (command === "run_job") { approvals.push(args.approval); return []; }
    if (command === "get_status") return savedKeyStatus;
  });
  ui.evaluate('state.keyLoaded=true; addSelectedFiles(["C:/private.fenc"]); $("review-first").checked=true');
  await ui.evaluate('prepareJob("decrypt")');
  ui.evaluate('invalidateSelectedFiles({paths:["C:/private.fenc"]})');
  await ui.evaluate("startJob()");
  assert.deepEqual(approvals, []);
  await ui.evaluate('prepareJob("decrypt")');
  await ui.evaluate("startJob()");
  assert.deepEqual(approvals, ["2"]);
});

test("emergency lock redacts verified filenames and late verification results", async () => {
  let finish;
  const result = { input: "C:/private.fenc", originalName: "private.txt", ok: true, message: "Verified" };
  const locked = { ...savedKeyStatus, keyLoaded: false, emergencyLocked: true, keyRevision: 2 };
  const ui = fixture(async (command) => {
    if (command === "get_status") return locked;
    if (command === "run_job") return new Promise((resolve) => { finish = resolve; });
  });
  ui.context.locked = locked;
  ui.context.result = result;
  ui.evaluate('state.keyLoaded=true; state.keyRevision=1; renderResults([result], "verify"); state.pendingJob={request:{operation:"verify"},preview:{canRun:true},revision:state.planRevision}');
  const checking = ui.evaluate("startJob()");
  await settle();
  ui.evaluate("applyStatus(locked, false)");
  assert.equal(ui.evaluate("state.results[0].originalName"), undefined);
  finish([result]);
  await checking;
  assert.equal(ui.evaluate("state.results[0].originalName"), undefined);
});

async function recoveryFixture(newWindow = true) {
  const calls = [];
  let keyStatus = { ...savedKeyStatus, keyRevision: 1 };
  let available = true;
  let opened = 0;
  const ui = fixture(async (command, args) => {
    calls.push({ command, args });
    if (command === "get_status" || command === "recheck_key_file") return keyStatus;
    if (command === "check_sandbox" && !available) throw new Error("Sandbox locked. Key file unavailable.");
    if (command === "open_sandbox") {
      if (!available) throw new Error("Sandbox locked. Key file unavailable.");
      return { sessionId: String(++opened), items: [{ id: 0, name: "first.txt", kind: "text" }, { id: 1, name: "second.txt", kind: "text" }], warnings: [] };
    }
    if (command === "read_sandbox_file") return textPreview(`preview ${opened}/${args.itemId}`);
    if (command === "open_inline_sandbox_preview") return { sessionId: String(opened), item: { id: args.itemId, name: args.itemId ? "second.txt" : "first.txt", kind: "text" }, navigation: { previous: args.itemId > 0, next: args.itemId < 1, index: args.itemId + 1, total: 2 } };
    if (command === "read_sandbox_preview") return textPreview(`preview ${opened}`);
  });
  await ui.evaluate('init()');
  ui.evaluate('addSelectedFiles(["C:/private.fenc", "C:/bundle.zip"])');
  await ui.evaluate('flushSelectedFiles()');
  await ui.evaluate('openSandbox()');
  await ui.evaluate(`viewSandboxFile(sandbox.items[1], ${newWindow})`);
  return {
    ui, calls, setAvailable(value) { available = value; },
    change(status, emit = true) {
      keyStatus = status;
      if (emit) ui.events.get("key-status-changed")({ payload: status });
    },
  };
}

test("emergency locking closes the explorer, cancels recovery, and keeps selected paths", async () => {
  const { ui, change, calls } = await recoveryFixture();
  ui.evaluate('$("key-text").value="secret"; $("key-passphrase").value="secret"');
  const paths = ui.evaluate("JSON.stringify(state.files)");
  change({ ...savedKeyStatus, keyRevision: 2, keyLoaded: false, fingerprint: null,
    emergencyLocked: true, startupKeyUnavailable: true, sandboxAvailable: false });
  assert.equal(ui.refs.get("sandbox-dialog").open, false);
  assert.equal(ui.evaluate("sandbox.recovery"), null);
  assert.equal(ui.evaluate("JSON.stringify(state.files)"), paths);
  assert.equal(ui.refs.get("key-text").value, "");
  assert.equal(ui.refs.get("key-passphrase").value, "");
  assert.equal(ui.refs.get("startup-key-heading").textContent, "Key unavailable");
  assert.equal(ui.refs.get("startup-key-description").textContent, "The saved key file could not be opened.");
  assert.equal(ui.refs.get("startup-key-instructions").hidden, true);
  ui.refs.get("choose-recovery-key").handlers.get("click")();
  for (let revision = 3; revision < 6; revision++) {
    change({ ...savedKeyStatus, keyRevision: revision, emergencyLocked: true });
    assert.equal(ui.evaluate("state.keyLoaded"), false);
    assert.equal(ui.refs.get("key-message").textContent, "Unable to read the saved key.");
  }
  change({ ...savedKeyStatus, keyRevision: 6, emergencyLocked: false });
  await settle();
  assert.equal(ui.refs.get("sandbox-dialog").open, false);
  assert.equal(calls.filter(({ command }) => command === "open_sandbox_preview").length, 1);
});

test("emergency shortcuts ignore repeat, extra modifiers, and native-handled keys", async () => {
  const calls = [];
  const ui = fixture(async (command) => {
    calls.push(command);
    return { ...savedKeyStatus, emergencyLocked: true, keyLoaded: false };
  });
  ui.evaluate('state.emergencyShortcutsNative=true; handleEmergencyShortcut({key:"F12",ctrlKey:true,shiftKey:true,preventDefault(){}})');
  ui.evaluate('state.emergencyShortcutsNative=false; handleEmergencyShortcut({key:"F12",ctrlKey:true,shiftKey:true,repeat:true,preventDefault(){}})');
  ui.evaluate('handleEmergencyShortcut({key:"F12",ctrlKey:true,shiftKey:true,altKey:true,preventDefault(){}})');
  ui.evaluate('handleEmergencyShortcut({key:"F10",ctrlKey:true,shiftKey:true,preventDefault(){}})');
  assert.deepEqual(calls, []);
  await ui.evaluate('handleEmergencyShortcut({key:"F12",ctrlKey:true,shiftKey:true,preventDefault(){}})');
  assert.deepEqual(calls, ["emergency_lock"]);
});

test("Browse and load remains usable during emergency lock and reports the fake read error", async () => {
  const calls = [];
  const locked = { ...savedKeyStatus, keyLoaded: false, emergencyLocked: true,
    emergencyShortcutsNative: true, startupKeyUnavailable: true, sandboxAvailable: false };
  const ui = fixture(async (command) => {
    calls.push(command);
    if (command === "get_status") return locked;
    if (command === "browse_key") throw "Unable to read the saved key.";
  });
  await ui.evaluate("init()");
  ui.refs.get("choose-recovery-key").handlers.get("click")();
  const browse = ui.refs.get("browse-load");
  assert.equal(browse.disabled, false);
  browse.handlers.get("click")();
  await settle();
  assert.equal(calls.filter((command) => command === "browse_key").length, 1);
  assert.equal(ui.refs.get("startup-key-dialog").open, true);
  assert.equal(ui.refs.get("startup-key-description").textContent, "The saved key file could not be opened.");
  assert.equal(ui.refs.get("alert").hidden, true);
  assert.equal(ui.refs.get("key-recovery-alert").hidden, true);
  assert.equal(ui.evaluate("state.emergencyLocked"), true);
  assert.equal(ui.evaluate("state.keyLoaded"), false);
  assert.equal(browse.disabled, false);
  ui.refs.get("choose-recovery-key").handlers.get("click")();
  browse.handlers.get("click")();
  await settle();
  assert.equal(ui.refs.get("startup-key-dialog").open, true);
  assert.equal(ui.refs.get("key-recovery-alert").hidden, true);
  ui.refs.get("choose-recovery-key").handlers.get("click")();
  ui.evaluate('openKeyOptions(); showAlert("Unable to read  the saved key.")');
  assert.equal(ui.refs.get("key-dialog").open, false);
  assert.equal(ui.refs.get("startup-key-dialog").open, true);
  assert.equal(ui.refs.get("key-dialog-alert").hidden, true);
});

test("protected emergency unlock clears each submitted passphrase and stays locked after failure", async () => {
  const calls = [];
  let finishUnlock;
  const locked = { ...savedKeyStatus, keyRevision: 1, keyLoaded: false, emergencyLocked: true,
    emergencyShortcutsNative: true, startupKeyUnavailable: true, sandboxAvailable: false };
  const ui = fixture(async (command, args) => {
    calls.push({ command, args });
    if (command === "get_status") return locked;
    if (command === "emergency_unlock") {
      await new Promise((resolve) => { finishUnlock = resolve; });
      if (args.passphrase !== "correct") throw "This key file needs its passphrase.";
      return { ...savedKeyStatus, keyRevision: 2, emergencyLocked: false, emergencyShortcutsNative: true };
    }
  });
  await ui.evaluate("init()");
  const failedUnlock = ui.events.get("emergency-unlock-requested")();
  assert.equal(ui.refs.get("key-unlock-loading").hidden, false);
  assert.equal(ui.refs.get("key-dialog").open, true);
  assert.equal(ui.refs.get("key-passphrase").disabled, true);
  assert.equal(ui.refs.get("load").disabled, true);
  await ui.events.get("emergency-unlock-requested")();
  assert.equal(calls.filter(({ command }) => command === "emergency_unlock").length, 1);
  finishUnlock();
  await failedUnlock;
  assert.equal(ui.refs.get("key-unlock-loading").hidden, true);
  assert.equal(ui.refs.get("key-passphrase").disabled, false);
  assert.equal(ui.refs.get("load").disabled, false);
  assert.equal(ui.evaluate("state.emergencyLocked"), true);
  assert.equal(ui.refs.get("key-dialog").open, true);
  assert.equal(ui.refs.get("startup-key-dialog").open, false);
  assert.match(ui.refs.get("key-dialog-alert").textContent, /passphrase/);
  ui.refs.get("key-passphrase").value = "correct";
  const successfulUnlock = ui.events.get("emergency-unlock-requested")();
  assert.equal(ui.refs.get("key-unlock-loading").hidden, false);
  assert.equal(ui.refs.get("key-passphrase").value, "");
  finishUnlock();
  await successfulUnlock;
  assert.equal(ui.refs.get("key-unlock-loading").hidden, true);
  assert.equal(ui.refs.get("key-passphrase").disabled, false);
  assert.equal(ui.evaluate("state.emergencyLocked"), false);
  assert.equal(ui.evaluate("state.keyLoaded"), true);
  assert.equal(calls.filter(({ command }) => command === "emergency_unlock").length, 2);
});

test("key deletion cannot be armed until explicitly enabled and can be disarmed", async () => {
  const calls = [];
  const ui = fixture(async (command, args) => {
    calls.push({ command, args });
    if (command === "get_status") return { ...savedKeyStatus, emergencyShortcutsNative: true };
    if (command === "arm_emergency_deletion") return { ...savedKeyStatus, emergencyShortcutsNative: true,
      emergencyDeletionArmed: args.enabled, emergencyDeletionPath: args.enabled ? "C:/saved.key" : null };
  });
  await ui.evaluate("init()");
  const arm = ui.refs.get("arm-emergency-deletion");
  assert.equal(arm.disabled, true);
  arm.handlers.get("click")();
  assert.equal(calls.some(({ command }) => command === "arm_emergency_deletion"), false);
  const enable = ui.refs.get("enable-emergency-deletion");
  enable.checked = true;
  enable.handlers.get("change")();
  assert.equal(arm.disabled, false);
  arm.handlers.get("click")();
  await settle();
  assert.equal(ui.evaluate("state.emergencyDeletionArmed"), true);
  assert.equal(enable.disabled, true);
  assert.equal(ui.refs.get("emergency-deletion-path").textContent, "C:/saved.key");
  ui.refs.get("disarm-emergency-deletion").handlers.get("click")();
  await settle();
  assert.equal(ui.evaluate("state.emergencyDeletionArmed"), false);
  assert.equal(ui.refs.get("disarm-emergency-deletion").hidden, true);
});

test("reconnecting the same key opens a fresh sandbox and restores the previous preview", async () => {
  const { ui, calls, change } = await recoveryFixture();
  ui.evaluate('showAlert("An unrelated file error")');
  const changed = ui.events.get("key-status-changed");
  change({ ...disconnectedKeyStatus, keyRevision: 2 });
  assert.equal(ui.refs.get("startup-key-dialog").open, true);
  assert.equal(ui.refs.get("sandbox-dialog").open, false);
  assert.equal(ui.refs.has("startup-key-options"), false);
  assert.equal(ui.refs.get("file-list").children.length, 2);
  assert.equal(ui.evaluate('JSON.stringify(state.files)'), '["C:/private.fenc","C:/bundle.zip"]');
  for (const row of ui.refs.get("file-list").children) {
    const badge = row.children[0].children[0].children[0];
    assert.match(badge.className, /is-disconnected/);
    assert.match(badge.title, /Key disconnected/);
    assert.equal(badge.innerHTML, ui.evaluate("EXPLORER_ICONS.disconnected"));
  }
  assert.equal(ui.refs.get("startup-key-path").textContent, "C:/vault.key");
  assert.equal(ui.refs.get("fingerprint").textContent, "Key disconnected");
  assert.equal(ui.refs.get("current-key-icon").innerHTML, ui.evaluate("EXPLORER_ICONS.unplug"));
  assert.match(ui.refs.get("current-key-icon").className, /is-disconnected/);
  assert.equal(ui.refs.get("key-message").textContent, "Reconnect your key drive to continue.");
  assert.equal(ui.refs.get("key-filename").textContent, "vault.key");
  assert.equal(ui.refs.get("key-filename").title, "C:/vault.key");
  assert.equal(ui.refs.get("key-filename").hidden, false);
  assert.equal(ui.refs.has("missing-key-warning"), false);
  assert.equal(ui.refs.get("decrypt").disabled, true);
  assert.equal(ui.evaluate("sandbox.sessionId"), null);
  assert.equal(ui.refs.has("sandbox-preview"), false);
  assert.equal(ui.refs.get("sandbox-list").children.length, 0);
  assert.equal(ui.refs.get("key-recovery-sandbox").hidden, false);
  assert.equal(ui.evaluate("sandbox.recovery.itemId"), 1);
  assert.doesNotMatch(ui.evaluate("JSON.stringify(sandbox.recovery)"), /second\.txt|preview 1/);

  changed({ payload: { ...savedKeyStatus, keyRevision: 3, message: "Key reconnected and loaded." } });
  await settle();
  assert.equal(ui.refs.get("startup-key-dialog").open, false);
  assert.equal(ui.refs.get("sandbox-dialog").open, true);
  assert.equal(ui.refs.get("file-list").children.length, 2);
  for (const row of ui.refs.get("file-list").children) {
    assert.match(row.children[0].children[0].children[0].className, /is-verified/);
  }
  assert.equal(ui.refs.get("decrypt").disabled, false);
  assert.equal(ui.refs.get("view-sandbox").disabled, false);
  assert.equal(ui.refs.get("key-message").textContent, "");
  assert.equal(ui.refs.get("fingerprint").textContent, "Key loaded");
  assert.equal(ui.refs.get("fingerprint").title, "Fingerprint: 1234");
  assert.equal(ui.refs.get("alert").textContent, "An unrelated file error");
  assert.equal(ui.evaluate("sandbox.sessionId"), "2");
  assert.equal(ui.evaluate("sandbox.openedItemId"), 1);
  const previewOpenings = calls.filter(({ command }) => command === "open_sandbox_preview");
  assert.equal(previewOpenings.length, 2);
  assert.equal(previewOpenings[1].args.sessionId, "2");
  assert.equal(ui.evaluate("sandbox.recovery"), null);
  const openings = calls.filter(({ command }) => command === "open_sandbox");
  assert.equal(openings.length, 2);
  assert.equal(JSON.stringify(openings[1].args.paths), '["C:/private.fenc","C:/bundle.zip"]');
  ui.evaluate("resetSandbox()");
});

test("removing or clearing disconnected files prevents recovery from reopening removed sources", async () => {
  for (const clear of [false, true]) {
    const { ui, calls, change } = await recoveryFixture();
    change({ ...disconnectedKeyStatus, keyRevision: 2 });
    ui.refs.get("choose-recovery-key").handlers.get("click")();
    if (clear) ui.refs.get("clear-files").handlers.get("click")();
    else fileRemove(ui.refs.get("file-list").children[1]).handlers.get("click")();
    change({ ...savedKeyStatus, keyRevision: 3 });
    await settle();
    const openings = calls.filter(({ command }) => command === "open_sandbox");
    assert.equal(openings.length, clear ? 1 : 2);
    if (!clear) assert.equal(JSON.stringify(openings[1].args.paths), '["C:/private.fenc"]');
    assert.equal(calls.filter(({ command }) => command === "open_sandbox_preview").length, 1);
    ui.evaluate("resetSandbox()");
  }
});

test("a delayed close event from hiding the sandbox cannot clear a restored viewer", async () => {
  const { ui, change } = await recoveryFixture();
  const dialog = ui.refs.get("sandbox-dialog");
  const closed = dialog.handlers.get("close");
  dialog.close = function () { this.open = false; };
  change({ ...disconnectedKeyStatus, keyRevision: 2 });
  assert.equal(dialog.open, false);
  assert.equal(ui.evaluate("sandbox.hiddenClosures"), 1);
  change({ ...savedKeyStatus, keyRevision: 3 });
  await settle();
  assert.equal(dialog.open, true);
  assert.equal(ui.evaluate("sandbox.sessionId"), "2");
  closed();
  assert.equal(ui.evaluate("sandbox.hiddenClosures"), 0);
  assert.equal(ui.evaluate("sandbox.sessionId"), "2");
  assert.equal(ui.evaluate("sandbox.openedItemId"), 1);
  ui.evaluate("resetSandbox()");
});

test("closing the sandbox revokes access immediately and keeps its layout until exit finishes", async () => {
  const { ui, calls } = await recoveryFixture();
  let finishOpacity, finishTransform;
  const opacity = new Promise((resolve) => { finishOpacity = resolve; });
  const transform = new Promise((resolve) => { finishTransform = resolve; });
  ui.refs.get("sandbox-dialog").getAnimations = () => [
    { transitionProperty: "opacity", finished: opacity },
    { transitionProperty: "transform", finished: transform },
  ];
  const rows = ui.refs.get("sandbox-list").children;
  ui.refs.get("close-sandbox").handlers.get("click")();
  assert.equal(ui.refs.get("sandbox-dialog").open, false);
  assert.equal(ui.evaluate("sandbox.sessionId"), null);
  assert.equal(ui.evaluate("sandbox.items.length"), 0);
  assert.equal(ui.evaluate("sandbox.recovery"), null);
  assert.equal(ui.timers.size, 0);
  assert.equal(ui.refs.get("sandbox-list").children, rows);
  assert.ok(calls.some(({ command, args }) => command === "close_sandbox" && args.sessionId === "1"));
  finishOpacity();
  await settle();
  assert.equal(ui.refs.get("sandbox-list").children, rows);
  finishTransform();
  await settle();
  assert.equal(ui.refs.get("sandbox-list").children.length, 0);
  assert.equal(ui.evaluate("sandbox.closingPresentation"), null);
});

test("Escape closes the sandbox immediately and keeps the presentation until exit finishes", async () => {
  const { ui, calls } = await recoveryFixture();
  let finish;
  const finished = new Promise((resolve) => { finish = resolve; });
  ui.refs.get("sandbox-dialog").getAnimations = () => [{ transitionProperty: "transform", finished }];
  let prevented = false;
  ui.refs.get("sandbox-dialog").handlers.get("cancel")({ preventDefault() { prevented = true; } });
  assert.equal(prevented, true);
  assert.equal(ui.refs.get("sandbox-dialog").open, false);
  assert.equal(ui.evaluate("sandbox.sessionId"), null);
  assert.equal(ui.refs.get("sandbox-list").children.length, 2);
  assert.ok(calls.some(({ command, args }) => command === "close_sandbox" && args.sessionId === "1"));
  finish();
  await settle();
  assert.equal(ui.refs.get("sandbox-list").children.length, 0);
});

test("key loss or replacement clears a closing sandbox before its animation finishes", async () => {
  for (const status of [disconnectedKeyStatus, { ...savedKeyStatus, fingerprint: "different-key" },
    { ...disconnectedKeyStatus, emergencyLocked: true }, savedKeyStatus]) {
    const { ui, change } = await recoveryFixture();
    let finish;
    const finished = new Promise((resolve) => { finish = resolve; });
    ui.refs.get("sandbox-dialog").getAnimations = () => [{ transitionProperty: "transform", finished }];
    ui.refs.get("close-sandbox").handlers.get("click")();
    assert.equal(ui.refs.get("sandbox-list").children.length, 2);
    change({ ...status, keyRevision: 2 });
    assert.equal(ui.refs.get("sandbox-list").children.length, 0);
    assert.equal(ui.refs.get("sandbox-folders").children.length, 0);
    assert.equal(ui.refs.get("sandbox-search").value, "");
    assert.equal(ui.evaluate("sandbox.closingPresentation"), null);
    assert.equal(ui.evaluate("sandbox.recovery"), null);
    finish();
    await settle();
    assert.equal(ui.refs.get("sandbox-list").children.length, 0);
  }
});

test("finishing or cancelling an old close animation cannot erase a reopened sandbox", async () => {
  for (const cancel of [false, true]) {
    const { ui } = await recoveryFixture();
    let finish, reject;
    const finished = new Promise((resolve, fail) => { finish = resolve; reject = fail; });
    ui.refs.get("sandbox-dialog").getAnimations = () => [{ transitionProperty: "transform", finished }];
    ui.refs.get("close-sandbox").handlers.get("click")();
    await ui.evaluate("openSandbox()");
    const rows = ui.refs.get("sandbox-list").children;
    if (cancel) reject(new Error("Transition cancelled"));
    else finish();
    await settle();
    assert.equal(ui.refs.get("sandbox-dialog").open, true);
    assert.equal(ui.evaluate("sandbox.sessionId"), "2");
    assert.equal(ui.refs.get("sandbox-list").children, rows);
    assert.equal(rows.length, 2);
    ui.evaluate("resetSandbox()");
  }
});

test("a queued voluntary close event cannot reset a sandbox that already reopened", async () => {
  const { ui, calls } = await recoveryFixture();
  const dialog = ui.refs.get("sandbox-dialog");
  const closed = dialog.handlers.get("close");
  dialog.close = function () { this.open = false; };
  ui.refs.get("close-sandbox").handlers.get("click")();
  assert.equal(ui.evaluate("sandbox.sessionId"), null, "Revocation must not wait for the native close event");
  assert.ok(calls.some(({ command, args }) => command === "close_sandbox" && args.sessionId === "1"));
  await ui.evaluate("openSandbox()");
  closed();
  assert.equal(ui.evaluate("sandbox.sessionId"), "2");
  assert.equal(ui.refs.get("sandbox-list").children.length, 2);
  ui.evaluate("resetSandbox()");
});

test("a sandbox without exit transitions clears immediately even with unrelated animations", async () => {
  for (const animations of [[], [{ finished: new Promise(() => {}) }]]) {
    const { ui } = await recoveryFixture();
    ui.refs.get("sandbox-dialog").getAnimations = () => animations;
    ui.refs.get("close-sandbox").handlers.get("click")();
    assert.equal(ui.refs.get("sandbox-list").children.length, 0);
    assert.equal(ui.evaluate("sandbox.closingPresentation"), null);
    assert.equal(ui.evaluate("sandbox.sessionId"), null);
    assert.equal(ui.timers.size, 0);
  }
});

test("disconnecting the key clears the sandbox immediately even when exit transitions are running", async () => {
  const { ui, change } = await recoveryFixture();
  ui.refs.get("sandbox-dialog").getAnimations = () => [{ transitionProperty: "transform", finished: new Promise(() => {}) }];
  change({ ...disconnectedKeyStatus, keyRevision: 2 });
  assert.equal(ui.refs.get("sandbox-dialog").open, false);
  assert.equal(ui.refs.get("sandbox-list").children.length, 0);
  assert.equal(ui.evaluate("sandbox.sessionId"), null);
  assert.equal(ui.evaluate("sandbox.closingPresentation"), null);
  assert.equal(ui.evaluate("sandbox.recovery.itemId"), 1);
  ui.evaluate("resetSandbox()");
});

test("native notifications recover the sandbox without frontend disconnected-key polling", async () => {
  const { ui, calls, change } = await recoveryFixture();
  change({ ...disconnectedKeyStatus, keyRevision: 2, keyNotificationsActive: true });
  assert.equal(ui.evaluate("sandbox.sessionId"), null);
  assert.equal(ui.evaluate("sandbox.recoveryTimer"), null);
  assert.equal(ui.timers.size, 0);
  change({ ...savedKeyStatus, keyRevision: 3, keyNotificationsActive: true });
  await settle();
  assert.equal(ui.evaluate("sandbox.sessionId"), "2");
  assert.equal(ui.evaluate("sandbox.openedItemId"), 1);
  assert.equal(calls.filter(({ command }) => command === "recheck_key_file").length, 0);
  ui.evaluate("resetSandbox()");
});

test("losing native notification coverage restores frontend recovery checks", async () => {
  const { ui, calls, change } = await recoveryFixture();
  change({ ...disconnectedKeyStatus, keyRevision: 2, keyNotificationsActive: true });
  assert.equal(ui.timers.size, 0);
  change({ ...disconnectedKeyStatus, keyRevision: 2, keyNotificationsActive: false });
  assert.equal(ui.timers.values().next().value.delay, 1000);
  await ui.fireTimer();
  await settle();
  assert.equal(calls.filter(({ command }) => command === "recheck_key_file").length, 1);
  assert.equal(ui.evaluate("sandbox.sessionId"), null);
  change({ ...disconnectedKeyStatus, keyRevision: 2, keyNotificationsActive: true });
  assert.equal(ui.timers.size, 0);
  ui.evaluate("resetSandbox()");
});

test("viewer-only key loss retains a recovery check even with native notifications", async () => {
  const { ui, setAvailable, change } = await recoveryFixture();
  change({ ...savedKeyStatus, keyRevision: 1, keyNotificationsActive: true });
  setAvailable(false);
  await ui.fireTimer();
  assert.equal(ui.evaluate("state.keyLoaded"), true);
  assert.equal(ui.timers.values().next().value.delay, 1000);
  setAvailable(true);
  await ui.fireTimer();
  await settle();
  assert.equal(ui.evaluate("sandbox.sessionId"), "2");
  assert.equal(ui.evaluate("sandbox.openedItemId"), 1);
  ui.evaluate("resetSandbox()");
});

test("a quick key reconnect recovers even before the global key monitor reports removal", async () => {
  const { ui, setAvailable } = await recoveryFixture();
  setAvailable(false);
  await ui.fireTimer();
  assert.equal(ui.evaluate("state.keyLoaded"), true);
  assert.equal(ui.evaluate("sandbox.sessionId"), null);
  assert.equal(ui.timers.values().next().value.delay, 1000);
  setAvailable(true);
  await ui.fireTimer();
  await settle();
  assert.equal(ui.evaluate("sandbox.sessionId"), "2");
  assert.equal(ui.evaluate("sandbox.openedItemId"), 1);
  ui.evaluate("resetSandbox()");
});

test("key-loss preview closures restore the sandbox and last opened file in every event order", async () => {
  for (const order of ["preview-first", "status-first", "sandbox-first"]) {
    const { ui, calls, change, setAvailable } = await recoveryFixture();
    // Selecting a different file must not replace the preview to recover.
    ui.evaluate("selectSandboxEntry(sandbox.entries[0])");
    setAvailable(false);
    const previewClosed = () => ui.events.get("sandbox-preview-closed")({ payload: { sessionId: "1", itemId: 1, locked: true } });
    const disconnected = () => change({ ...disconnectedKeyStatus, keyRevision: 2 });
    if (order === "preview-first") {
      previewClosed();
      disconnected();
    } else if (order === "status-first") {
      disconnected();
      previewClosed();
    } else {
      ui.events.get("sandbox-locked")({ payload: "1" });
      previewClosed();
      disconnected();
    }
    assert.equal(ui.refs.get("sandbox-dialog").open, false);
    assert.equal(ui.evaluate("sandbox.sessionId"), null);
    assert.equal(ui.evaluate("sandbox.recovery.itemId"), 1);
    assert.equal(ui.refs.get("sandbox-list").children.length, 0);
    setAvailable(true);
    change({ ...savedKeyStatus, keyRevision: 3 });
    await settle();
    assert.equal(ui.refs.get("sandbox-dialog").open, true);
    assert.equal(ui.evaluate("sandbox.sessionId"), "2");
    assert.equal(ui.evaluate("sandbox.openedItemId"), 1);
    const previews = calls.filter(({ command }) => command === "open_sandbox_preview");
    assert.equal(previews.length, 2);
    assert.equal(previews[1].args.itemId, 1);
    assert.equal(previews[1].args.sessionId, "2");
    previewClosed();
    assert.equal(ui.evaluate("sandbox.sessionId"), "2", "late closure from the old session cannot lock the restored sandbox");
    ui.evaluate("resetSandbox()");
  }
});

test("sandbox recovery waits for a protected key to be unlocked in Key options", async () => {
  const { ui, calls, change } = await recoveryFixture();
  change({ ...disconnectedKeyStatus, keyRevision: 2 });
  change({ ...disconnectedKeyStatus, keyRevision: 3, startupKeyUnavailable: false, message: "Key file needs its passphrase." });
  assert.equal(ui.refs.get("startup-key-dialog").open, false);
  assert.equal(ui.evaluate("sandbox.sessionId"), null);
  assert.equal(ui.evaluate("sandbox.recovery.waitingForUnlock"), true);
  assert.equal(ui.timers.size, 0);
  ui.refs.get("open-key-options").handlers.get("click")();
  assert.equal(ui.refs.get("key-dialog").open, true);
  change({ ...savedKeyStatus, keyRevision: 4 });
  assert.equal(calls.filter(({ command }) => command === "open_sandbox").length, 1);
  ui.refs.get("key-dialog").close();
  await settle();
  assert.equal(ui.evaluate("sandbox.sessionId"), "2");
  assert.equal(ui.evaluate("sandbox.openedItemId"), 1);
  ui.evaluate("resetSandbox()");
});

test("closing, unloading, or switching keys cancels automatic sandbox recovery", async () => {
  for (const action of ["close", "unload", "switch"]) {
    const { ui, calls, change, setAvailable } = await recoveryFixture();
    if (action === "unload") {
      setAvailable(false);
      await ui.fireTimer();
      change({ ...disconnectedKeyStatus, keyRevision: 2, startupKeyUnavailable: false });
    } else if (action === "close") {
      ui.refs.get("sandbox-dialog").close();
      change({ ...disconnectedKeyStatus, keyRevision: 2 });
    } else {
      change({ ...disconnectedKeyStatus, keyRevision: 2 });
      change({ ...savedKeyStatus, keyRevision: 3, fingerprint: "different-key" });
    }
    assert.equal(ui.evaluate("sandbox.recovery"), null);
    setAvailable(true);
    change({ ...savedKeyStatus, keyRevision: 4 });
    await settle();
    assert.equal(calls.filter(({ command }) => command === "open_sandbox").length, 1);
    assert.equal(ui.evaluate("sandbox.sessionId"), null);
    assert.equal(ui.timers.size, 0);
  }
});

test("reconnected sandbox waits for an in-flight action to finish", async () => {
  const { ui, calls, change } = await recoveryFixture();
  let finish;
  ui.context.work = new Promise((resolve) => { finish = resolve; });
  const working = ui.evaluate("run(() => work, false)");
  change({ ...disconnectedKeyStatus, keyRevision: 2 });
  change({ ...savedKeyStatus, keyRevision: 3 });
  assert.equal(calls.filter(({ command }) => command === "open_sandbox").length, 1);
  finish(null);
  await working;
  await settle();
  assert.equal(ui.evaluate("sandbox.sessionId"), "2");
  ui.evaluate("resetSandbox()");
});

test("Back to files only dismisses the popup and key picking stays in the main window", async () => {
  const calls = [];
  let selected = false;
  const ui = fixture(async (command) => {
    calls.push(command);
    if (command === "browse_key") {
      assert.equal(ui.refs.get("startup-key-dialog").open, false);
      if (!selected) throw new Error("This key needs its passphrase. Open Key options to unlock it.");
      return { ...savedKeyStatus, keyRevision: 2 };
    }
    return { ...disconnectedKeyStatus, keyRevision: 1 };
  });
  await ui.evaluate("init()");
  assert.equal(ui.refs.has("check-key-again"), false);
  assert.equal(ui.refs.has("close-startup-key"), false);
  ui.refs.get("choose-recovery-key").handlers.get("click")();
  assert.equal(ui.refs.get("startup-key-dialog").open, false);
  assert.equal(calls.includes("browse_key"), false);
  ui.refs.get("browse-load").handlers.get("click")();
  await settle();
  assert.equal(ui.refs.get("startup-key-dialog").open, false);
  assert.equal(ui.refs.get("alert").hidden, false);
  assert.match(ui.refs.get("alert").textContent, /passphrase/);
  selected = true;
  ui.refs.get("browse-load").handlers.get("click")();
  await settle();
  assert.equal(ui.refs.get("startup-key-dialog").open, false);
  assert.equal(ui.evaluate("state.keyLoaded"), true);
  assert.equal(calls.filter((command) => command === "browse_key").length, 2);
});

test("a protected key returning clears the disconnect popup but still requires unlocking", async () => {
  const ui = fixture(async () => ({ ...disconnectedKeyStatus, keyRevision: 1 }));
  await ui.evaluate("init()");
  assert.equal(ui.refs.get("startup-key-dialog").open, true);
  ui.refs.get("startup-key-dialog").close();
  ui.events.get("key-status-changed")({ payload: { ...disconnectedKeyStatus, keyRevision: 1 } });
  assert.equal(ui.refs.get("startup-key-dialog").open, false);
  // Reopen the existing warning to check that recovery closes it itself.
  ui.refs.get("startup-key-dialog").showModal();
  ui.events.get("key-status-changed")({ payload: {
    ...disconnectedKeyStatus, keyRevision: 2, startupKeyUnavailable: false,
    message: "Key file reconnected. This key file needs its passphrase.",
  } });
  assert.equal(ui.refs.get("startup-key-dialog").open, false);
  assert.equal(ui.refs.get("fingerprint").textContent, "No key loaded");
  assert.match(ui.refs.get("key-message").textContent, /needs its passphrase/);
  assert.equal(ui.refs.get("decrypt").disabled, true);
});

test("repeated recovery checks share one read while a key drive is stalled", async () => {
  let finish;
  let calls = 0;
  const ui = fixture(() => {
    calls++;
    return new Promise((resolve) => { finish = resolve; });
  });
  const first = ui.evaluate("recheckKeyFileStatus()");
  const expired = assert.rejects(first, /taking too long/);
  ui.fireTimer();
  await expired;
  const second = ui.evaluate("recheckKeyFileStatus()");
  assert.equal(calls, 1);
  finish(savedKeyStatus);
  assert.equal(await second, savedKeyStatus);
  assert.equal(ui.timers.size, 0);
});

test("an invalid encrypted source does not start automatic key recovery", async () => {
  const ui = fixture(async () => { throw new Error("This file is not a FileEncrypt file."); });
  readySandbox(ui);
  await ui.evaluate("openSandbox()");
  assert.equal(ui.evaluate("sandbox.recovery"), null);
  assert.equal(ui.timers.size, 0);
  assert.match(ui.refs.get("sandbox-status").textContent, /not a FileEncrypt file/);
});

test("late status responses cannot undo key removal or reconnection", async () => {
  const ui = fixture(async () => ({ ...savedKeyStatus, keyRevision: 1 }));
  await ui.evaluate("init()");
  const changed = ui.events.get("key-status-changed");
  changed({ payload: { ...disconnectedKeyStatus, keyRevision: 2 } });
  ui.context.oldStatus = { ...savedKeyStatus, keyRevision: 1 };
  ui.evaluate("applyStatus(oldStatus, true)");
  assert.equal(ui.evaluate("state.keyLoaded"), false);
  assert.equal(ui.refs.get("startup-key-dialog").open, true);
  changed({ payload: { ...savedKeyStatus, keyRevision: 3 } });
  changed({ payload: { ...disconnectedKeyStatus, keyRevision: 2 } });
  assert.equal(ui.evaluate("state.keyLoaded"), true);
  assert.equal(ui.refs.get("startup-key-dialog").open, false);
});

function readySandbox(ui) {
  ui.context.savedKeyStatus = savedKeyStatus;
  ui.evaluate('applyStatus(savedKeyStatus, false); addSelectedFiles(["C:/private.fenc"])');
}

test("sandbox control requires a saved key even when a session key is loaded", () => {
  const ui = fixture();
  readySandbox(ui);
  assert.equal(ui.refs.get("view-sandbox").disabled, false);
  ui.evaluate('applyStatus({keyLoaded:true,keyPath:null,fingerprint:"1234",sandboxAvailable:true},false)');
  assert.equal(ui.refs.get("view-sandbox").disabled, true);
  assert.equal(ui.refs.get("decrypt").disabled, false);
  assert.equal(ui.refs.get("key-filename").hidden, true);
  assert.equal(ui.refs.get("key-filename").textContent, "");
  assert.equal(ui.refs.get("key-filename").title, "");
  assert.equal(ui.refs.get("fingerprint").textContent, "Session key");
  ui.evaluate('applyStatus({keyLoaded:true,keyPath:null,fingerprint:"1234",message:"Key loaded for this session only. It will be cleared when you close the app."},false)');
  assert.match(ui.refs.get("key-message").textContent, /session only/);
  ui.evaluate('applyStatus({keyLoaded:true,keyPath:null,fingerprint:"1234",message:"Key loaded. Could not save preferences."},false)');
  assert.match(ui.refs.get("key-message").textContent, /Could not save preferences/);
});

test("private preview heartbeats use only authorized window-bound commands", async () => {
  const allowed = new Set(["sandbox_preview_info", "read_sandbox_preview", "check_sandbox_preview", "cancel_sandbox_preview_read", "close_sandbox_preview", "navigate_sandbox_preview"]);
  const calls = [];
  const ui = fixture(async (command, args) => {
    calls.push({ command, args });
    if (!allowed.has(command)) throw new Error("This command is available only from its authorized window.");
    if (command === "sandbox_preview_info") return { sessionId: "1", item: { id: 0, name: "private.txt", kind: "text" } };
    if (command === "read_sandbox_preview") return textPreview();
  }, "sandbox-preview");
  await ui.evaluate("initPrivatePreview()");
  for (let turn = 0; turn < 5; turn++) await ui.fireDelay(500);
  assert.equal(ui.evaluate("previewWindow.closed"), false);
  assert.equal(ui.refs.get("preview-content").children.length, 1);
  const checks = calls.filter(({ command }) => command === "check_sandbox_preview");
  assert.ok(checks.length >= 7);
  assert.ok(checks.every(({ args }) => !args || !("sessionId" in args)));
  assert.ok(!calls.some(({ command }) => command === "close_sandbox_preview"));
});

test("a preview access failure with a healthy session does not auto-reopen windows", async () => {
  const { ui, calls, change } = await recoveryFixture();
  ui.events.get("sandbox-preview-closed")({ payload: { sessionId: "1", itemId: 1, locked: true, sessionActive: true } });
  assert.equal(ui.evaluate("sandbox.sessionId"), "1");
  assert.equal(ui.evaluate("sandbox.recovery"), null);
  assert.equal(ui.evaluate("sandbox.openedItemId"), null);
  assert.match(ui.refs.get("sandbox-status").textContent, /Open the file again to retry/);
  for (let turn = 0; turn < 5; turn++) {
    await ui.fireDelay(1000);
    change({ ...savedKeyStatus, keyRevision: 1 });
    await settle();
  }
  assert.equal(calls.filter(({ command }) => command === "open_sandbox_preview").length, 1);
  await ui.evaluate("viewSandboxFile(sandbox.items[1], true)");
  assert.equal(calls.filter(({ command }) => command === "open_sandbox_preview").length, 2, "An explicit retry still opens the selected file");
  ui.evaluate("resetSandbox()");
});

test("Encrypt is disabled for ciphertext-only selections and mixed jobs include only plaintext", async () => {
  const requests = [];
  const ui = fixture(async (command, args) => {
    if (command === "preview_job") {
      requests.push(args.request);
      return { canRun: false, items: [], warnings: [], totalBytes: 0 };
    }
  }, "main", false, true, true);
  ui.evaluate('state.keyLoaded=true; state.archiveClasses.set(pathIdentity("C:/bundle.zip"),{state:"recognized"}); addSelectedFiles(["C:/private.FENC","C:/bundle.zip"])');
  assert.equal(ui.refs.get("encrypt").disabled, true);
  await ui.evaluate('prepareJob("encrypt")');
  assert.equal(requests.length, 0);
  ui.evaluate('state.archiveClasses.set(pathIdentity("C:/pending.zip"),{state:"checking"}); state.archiveClasses.set(pathIdentity("C:/unavailable.zip"),{state:"unavailable"}); addSelectedFiles(["C:/pending.zip","C:/unavailable.zip"])');
  assert.equal(ui.refs.get("encrypt").disabled, true);
  ui.evaluate('addSelectedFiles(["C:/plain.txt"])');
  assert.equal(ui.refs.get("encrypt").disabled, false);
  assert.equal(ui.refs.get("encrypt").textContent, "Encrypt file");
  ui.evaluate('state.archiveClasses.set(pathIdentity("C:/ordinary.zip"),{state:"unrecognized"}); addSelectedFiles(["C:/ordinary.zip"])');
  assert.equal(ui.refs.get("encrypt").textContent, "Encrypt files");
  await ui.evaluate('prepareJob("encrypt")');
  assert.deepEqual(Array.from(requests[0].paths), ["C:/plain.txt", "C:/ordinary.zip"]);
});

test("native preview isolates file content and permits only the fixed viewer script", async () => {
  const calls = [];
  const content = textPreview('<script>parent.stolen=true</script><img src="https://example.com/leak">');
  const ui = fixture(async (command, args) => {
    calls.push({ command, args });
    if (command === "sandbox_preview_info") return { sessionId: "1", item: { id: 0, name: "private.html", kind: "text" } };
    if (command === "read_sandbox_preview") return content;
  }, "sandbox-preview");
  await ui.evaluate("initPrivatePreview()");
  const frame = ui.refs.get("preview-content").children[0];
  assert.equal(frame.attributes.get("sandbox"), "allow-scripts");
  assert.equal(frame.attributes.get("referrerpolicy"), "no-referrer");
  assert.match(frame.srcdoc, /&lt;script&gt;/);
  assert.doesNotMatch(frame.srcdoc, /<script>parent.stolen|<img src="https:/);
  assert.equal((frame.srcdoc.match(/<script>/g) || []).length, 1);
  assert.ok(frame.srcdoc.includes(ui.evaluate("SANDBOX_VIEWER_SCRIPT")));
  assert.match(frame.srcdoc, /default-src 'none'/);
  assert.match(frame.srcdoc, /img-src data:; media-src data:/);
  assert.equal(content.data, "");
  assert.ok(calls.every(({ command }) => ["sandbox_preview_info", "read_sandbox_preview", "check_sandbox_preview", "cancel_sandbox_preview_read"].includes(command)));
  ui.evaluate("closePrivatePreview()");
  assert.equal(ui.refs.get("preview-content").children.length, 0);
  assert.equal(ui.evaluate("document.title"), "Private preview - FileEncrypt");
  assert.equal(ui.timers.size, 0);
});

test("sandbox preview allows only the exact style and trusted script hashes", () => {
  const ui = fixture();
  const hash = "sha256-" + createHash("sha256").update(ui.evaluate("SANDBOX_STYLE")).digest("base64");
  assert.equal(ui.evaluate("SANDBOX_STYLE_HASH"), hash);
  const config = JSON.parse(fs.readFileSync(new URL("../src-tauri/tauri.windows.conf.json", import.meta.url), "utf8"));
  assert.ok(config.app.security.csp.includes(`'${hash}'`));
  const scriptHash = "sha256-" + createHash("sha256").update(ui.evaluate("SANDBOX_VIEWER_SCRIPT")).digest("base64");
  assert.equal(ui.evaluate("SANDBOX_VIEWER_SCRIPT_HASH"), scriptHash);
  assert.ok(config.app.security.csp.includes(`script-src 'self' '${scriptHash}'`));
  assert.ok(!config.app.security.csp.includes("unsafe-inline"));
  assert.doesNotMatch(config.app.security.csp, /'unsafe-eval'/);
});

test("media stays inside the isolated document and active image formats are refused", () => {
  const ui = fixture();
  ui.context.content = { kind: "image", mime: "image/png", data: "cHJpdmF0ZQ==" };
  const html = ui.evaluate("sandboxDocument(content)");
  assert.match(html, /<img src="data:image\/png;base64,cHJpdmF0ZQ=="/);
  assert.equal(ui.context.content.data, "");
  ui.context.content = { kind: "image", mime: "image/svg+xml", data: "cHJpdmF0ZQ==" };
  assert.throws(() => ui.evaluate("sandboxDocument(content)"), /Unsupported preview format/);
});

test("audio preview uses a private player and keeps the file inside the frame", () => {
  const ui = fixture();
  ui.context.content = { kind: "audio", mime: "audio/mpeg", data: "cHJpdmF0ZQ==" };
  const frame = ui.evaluate('createSandboxFrame(content, "C:/Music/demo & live.mp3")');
  assert.equal(frame.attributes.get("sandbox"), "allow-scripts");
  assert.match(frame.srcdoc, /<body data-kind="audio">/);
  assert.match(frame.srcdoc, /<main class="player"/);
  assert.match(frame.srcdoc, /<audio id="preview-media" src="data:audio\/mpeg;base64,cHJpdmF0ZQ=="/);
  assert.doesNotMatch(frame.srcdoc, /<audio[^>]*\scontrols\b/);
  assert.match(frame.srcdoc, />demo &amp; live\.mp3</);
  assert.doesNotMatch(frame.srcdoc, /Music\/demo|controls controlslist|\son\w+=|allow-same-origin|unsafe-inline/);
  assert.equal((frame.srcdoc.match(/data:audio\/mpeg;base64,/g) || []).length, 1);
  assert.equal((frame.srcdoc.match(/<rect x="\d+" y="56" width="4" height="0"/g) || []).length, 56);
  assert.equal(ui.context.content.data, "");
  ui.context.content = { kind: "audio", mime: "audio/wav", data: "cHJpdmF0ZQ==" };
  const hostile = ui.evaluate('sandboxDocument(content, "<img src=x onerror=alert(1)>")');
  assert.match(hostile, /&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.doesNotMatch(hostile, /<img src=x/);
});

test("video preview uses custom controls and escapes names inside the opaque frame", () => {
  const ui = fixture();
  ui.context.content = { kind: "video", mime: "video/mp4", data: "cHJpdmF0ZQ==" };
  const frame = ui.evaluate('createSandboxFrame(content, "C:/Videos/demo & live.mp4")');
  assert.equal(frame.attributes.get("sandbox"), "allow-scripts");
  assert.equal(frame.attributes.get("referrerpolicy"), "no-referrer");
  assert.match(frame.srcdoc, /<main class="video-player"/);
  assert.match(frame.attributes.get("allow"), /picture-in-picture \*/);
  assert.doesNotMatch(frame.srcdoc, /<video[^>]*disablepictureinpicture/i);
  const { ids } = inspectHtml(frame.srcdoc);
  assert.equal(ids.get("video-pip").parentNode, ids.get("video-focus").parentNode);
  assert.equal(ids.get("video-fit").parentNode, ids.get("video-settings-panel"));
  assert.match(frame.srcdoc, /<video id="preview-media" src="data:video\/mp4;base64,cHJpdmF0ZQ=="/);
  assert.doesNotMatch(frame.srcdoc, /<video[^>]*\scontrols(?:\s|>)/);
  assert.match(frame.srcdoc, />demo &amp; live\.mp4</);
  assert.doesNotMatch(frame.srcdoc, /Videos\/demo|\son\w+=|allow-same-origin|unsafe-inline/);
  assert.equal((frame.srcdoc.match(/data:video\/mp4;base64,/g) || []).length, 1);
  assert.equal(ui.context.content.data, "");
  ui.context.content = { kind: "video", mime: "video/webm", data: "cHJpdmF0ZQ==" };
  const hostile = ui.evaluate('sandboxDocument(content, \'<img src=x onerror="alert(1)">.webm\')');
  assert.match(hostile, /&lt;img src=x onerror=&quot;alert\(1\)&quot;&gt;\.webm/);
  assert.doesNotMatch(hostile, /<img src=x/);
});

test("video transport, timeline, volume, and playback states follow the media", () => {
  const viewer = viewerFixture("video", { readyState: 4, videoWidth: 1920, videoHeight: 1080 });
  const control = (id) => viewer.elements.get(id);
  const click = (id) => control(id).handlers.get("click")();
  assert.equal(control("video-resolution").textContent, "1920 × 1080");
  assert.equal(control("video-resolution").hidden, false);
  assert.equal(control("player-duration").textContent, "3:00");
  click("video-overlay-play");
  viewer.flush();
  assert.equal(viewer.media.paused, false);
  assert.equal(control("video-overlay-play").hidden, true);
  assert.equal(control("player").classList.classes.has("is-playing"), true);
  assert.equal(control("player-play").attributes["aria-label"], "Pause");
  click("player-forward");
  assert.equal(viewer.media.currentTime, 10);
  const seek = control("player-seek");
  seek.value = "500";
  seek.handlers.get("input")();
  seek.handlers.get("change")();
  assert.equal(viewer.media.currentTime, 90);
  assert.equal(control("player-current").textContent, "1:30");
  assert.equal(control("player-fill").style.width, "50%");
  control("player-volume").value = "35";
  control("player-volume").handlers.get("input")();
  click("player-mute");
  assert.equal(viewer.media.muted, true);
  click("player-mute");
  assert.equal(viewer.media.volume, 0.35);
  click("player-rate");
  assert.equal(viewer.media.playbackRate, 1.25);
  viewer.mediaHandlers.get("waiting")();
  assert.equal(control("video-waiting").hidden, false);
  assert.equal(control("video-overlay-play").hidden, true);
  viewer.mediaHandlers.get("playing")();
  assert.equal(control("video-waiting").hidden, true);
  viewer.mediaHandlers.get("click")();
  viewer.flush();
  assert.equal(viewer.media.paused, true);
  assert.equal(control("video-overlay-label").textContent, "Resume video");
  viewer.media.ended = true;
  viewer.mediaHandlers.get("ended")();
  assert.equal(control("video-overlay-label").textContent, "Replay video");
  click("video-overlay-play");
  viewer.flush();
  assert.equal(viewer.media.currentTime, 0);
  assert.equal(viewer.media.paused, false);
  viewer.handlers.get("pagehide")();
  assert.equal(viewer.media.paused, true);
});

test("video playback rejection restores an actionable overlay and retry clears the error", async () => {
  const viewer = viewerFixture("video", { readyState: 4 });
  viewer.media.play = function () { this.paused = false; return Promise.reject(new Error("Playback denied")); };
  viewer.elements.get("video-overlay-play").handlers.get("click")();
  viewer.flush();
  await settle();
  assert.equal(viewer.media.paused, true);
  assert.equal(viewer.elements.get("video-overlay-play").hidden, false);
  assert.equal(viewer.elements.get("video-overlay-label").textContent, "Try playback again");
  assert.equal(viewer.elements.get("video-waiting").hidden, true);
  assert.equal(viewer.elements.get("player-state").textContent, "Could not start playback. Try again.");
  assert.equal(viewer.elements.get("player").classList.classes.has("has-playback-error"), true);
  viewer.media.play = function () { this.paused = false; return Promise.resolve(); };
  viewer.elements.get("video-overlay-play").handlers.get("click")();
  viewer.flush();
  assert.equal(viewer.elements.get("video-overlay-play").hidden, true);
  assert.equal(viewer.elements.get("player").classList.classes.has("has-playback-error"), false);
});

test("video shortcuts respect sliders and Escape exits fullscreen before closing the preview", () => {
  const viewer = viewerFixture("video", { readyState: 4 });
  const player = viewer.elements.get("player");
  const acknowledge = (value) => viewer.handlers.get("message")({ source: viewer.parent, data: { channel: "fileencrypt-preview", type: "fullscreen", value } });
  const key = (value, target) => viewer.handlers.get("keydown")({ key: value, target, preventDefault() {} });
  key("k");
  assert.equal(viewer.media.paused, false);
  key("l");
  assert.equal(viewer.media.currentTime, 10);
  key("j");
  assert.equal(viewer.media.currentTime, 0);
  key("ArrowRight", { tagName: "INPUT" });
  assert.equal(viewer.media.currentTime, 0);
  key("ArrowRight");
  assert.equal(viewer.media.currentTime, 5);
  key("f", { tagName: "INPUT" });
  assert.equal(player.classList.classes.has("is-fullscreen"), false);
  key("f");
  assert.equal(viewer.sent.at(-1).type, "fullscreen");
  assert.equal(viewer.sent.at(-1).value, true);
  assert.equal(player.classList.classes.has("is-fullscreen"), false, "wait for the native window acknowledgement");
  acknowledge(true);
  assert.equal(player.classList.classes.has("is-fullscreen"), true);
  assert.equal(viewer.elements.get("video-focus").attributes["aria-pressed"], "true");
  const messages = viewer.sent.length;
  key("Escape");
  assert.equal(viewer.sent.length, messages + 1);
  assert.equal(viewer.sent.at(-1).type, "fullscreen");
  assert.equal(viewer.sent.at(-1).value, false);
  acknowledge(false);
  assert.equal(player.classList.classes.has("is-fullscreen"), false);
  viewer.elements.get("video-fit").handlers.get("click")();
  assert.equal(viewer.elements.get("video-screen").classList.classes.has("is-fill"), true);
  assert.equal(viewer.elements.get("video-fit").attributes["aria-pressed"], "true");
  viewer.elements.get("video-fit").handlers.get("click")();
  assert.equal(viewer.elements.get("video-screen").classList.classes.has("is-fill"), false);
  viewer.elements.get("video-screen").handlers.get("dblclick")();
  acknowledge(true);
  assert.equal(player.classList.classes.has("is-fullscreen"), true);
  key("Escape");
  acknowledge(false);
  key("Escape");
  assert.equal(viewer.sent.at(-1).type, "close");
});

test("picture-in-picture is hidden without runtime support and waits for video metadata", () => {
  assert.equal(viewerFixture("video").elements.get("video-pip").hidden, true);
  const viewer = pictureInPictureFixture({ readyState: 0, videoWidth: 0 });
  const pip = viewer.elements.get("video-pip");
  assert.equal(pip.hidden, false);
  assert.equal(pip.disabled, true);
  viewer.media.readyState = 1;
  viewer.media.videoWidth = 1920;
  viewer.mediaHandlers.get("loadedmetadata")();
  assert.equal(pip.disabled, false);
  viewer.media.readyState = 0;
  viewer.mediaHandlers.get("emptied")();
  assert.equal(pip.disabled, true);
  const blocked = pictureInPictureFixture({ document: { pictureInPictureEnabled: false } });
  assert.equal(blocked.elements.get("video-pip").hidden, true);
});

test("picture-in-picture follows native entry and exit without restarting playback", async () => {
  const viewer = pictureInPictureFixture();
  const pip = viewer.elements.get("video-pip");
  const click = () => pip.handlers.get("click")();
  const document = viewer.context.document;
  viewer.media.currentTime = 42;
  viewer.media.paused = false;
  viewer.handlers.get("message")({ source: viewer.parent, data: { channel: "fileencrypt-preview", type: "fullscreen", value: true } });
  const entering = click();
  assert.equal(pip.disabled, true, "ignore repeated clicks while entering");
  await click();
  await entering;
  assert.equal(viewer.requests(), 1);
  assert.equal(document.pictureInPictureElement, viewer.media);
  assert.equal(pip.attributes["aria-pressed"], "true");
  assert.equal(pip.attributes["aria-label"], "Exit picture-in-picture");
  assert.equal(pip.disabled, false);
  assert.equal(viewer.sent.at(-1).type, "fullscreen");
  assert.equal(viewer.sent.at(-1).value, false, "leave native fullscreen when the video floats");
  assert.equal(viewer.media.currentTime, 42);
  assert.equal(viewer.media.paused, false);
  await click();
  assert.equal(viewer.exits(), 1);
  assert.equal(pip.attributes["aria-pressed"], "false");
  assert.equal(pip.attributes.title, "Picture-in-Picture");
  await click();
  await document.exitPictureInPicture();
  assert.equal(pip.attributes["aria-pressed"], "false", "closing the native window updates the control");
  await click();
  viewer.elements.get("video-focus").handlers.get("click")();
  await settle();
  assert.equal(document.pictureInPictureElement, null, "entering fullscreen closes PiP");
  assert.equal(viewer.sent.at(-1).type, "fullscreen");
  assert.equal(viewer.sent.at(-1).value, true);
});

test("picture-in-picture failures restore the control and allow another attempt", async () => {
  const viewer = pictureInPictureFixture();
  const pip = viewer.elements.get("video-pip");
  const request = viewer.media.requestPictureInPicture;
  viewer.media.requestPictureInPicture = () => Promise.reject(new Error("Runtime rejected PiP"));
  await pip.handlers.get("click")();
  assert.equal(pip.disabled, false);
  assert.equal(pip.attributes["aria-pressed"], "false");
  assert.match(viewer.elements.get("player-state").textContent, /Could not change picture-in-picture/);
  viewer.media.requestPictureInPicture = request;
  await pip.handlers.get("click")();
  assert.equal(pip.attributes["aria-pressed"], "true");
});

test("hiding or unloading a video closes only its own floating window and pauses playback", async () => {
  for (const action of ["hide", "pagehide"]) {
    const viewer = pictureInPictureFixture();
    await viewer.elements.get("video-pip").handlers.get("click")();
    viewer.media.paused = false;
    viewer.media.currentTime = 42;
    if (action === "pagehide") viewer.handlers.get("pagehide")();
    else viewer.handlers.get("message")({ source: viewer.parent, data: { channel: "fileencrypt-preview", type: "visibility", visible: false } });
    await settle();
    assert.equal(viewer.media.paused, true);
    assert.equal(viewer.media.currentTime, 42);
    assert.equal(viewer.context.document.pictureInPictureElement, null);
    assert.equal(viewer.elements.get("video-pip").disabled, true);
    assert.equal(viewer.exits(), 1);
    viewer.context.document.pictureInPictureElement = {};
    viewer.handlers.get("pagehide")();
    assert.equal(viewer.exits(), 1, "do not close a different video's PiP window");
  }
});

test("a late picture-in-picture request cannot revive a hidden or unloaded preview", async () => {
  for (const action of ["hide", "reopen", "pagehide"]) {
    const viewer = pictureInPictureFixture();
    let complete;
    viewer.media.requestPictureInPicture = () => new Promise((resolve) => { complete = resolve; });
    const entering = viewer.elements.get("video-pip").handlers.get("click")();
    const visibility = (visible) => viewer.handlers.get("message")({ source: viewer.parent, data: { channel: "fileencrypt-preview", type: "visibility", visible } });
    if (action === "pagehide") viewer.handlers.get("pagehide")();
    else visibility(false);
    if (action === "reopen") visibility(true);
    viewer.context.document.pictureInPictureElement = viewer.media;
    viewer.mediaHandlers.get("enterpictureinpicture")();
    complete();
    await entering;
    assert.equal(viewer.context.document.pictureInPictureElement, null);
    assert.equal(viewer.media.paused, true);
    assert.equal(viewer.elements.get("video-pip").attributes["aria-pressed"], "false");
    if (action === "reopen") assert.equal(viewer.elements.get("video-pip").disabled, false);
  }
});

test("a failed floating-window cleanup revokes the hidden preview instead of retaining it", async () => {
  const viewer = pictureInPictureFixture();
  await viewer.elements.get("video-pip").handlers.get("click")();
  viewer.context.document.exitPictureInPicture = () => Promise.reject(new Error("Could not close floating window"));
  viewer.handlers.get("message")({ source: viewer.parent, data: { channel: "fileencrypt-preview", type: "visibility", visible: false } });
  await settle();
  assert.equal(viewer.media.paused, true);
  assert.equal(viewer.sent.at(-1).type, "error");
  assert.equal(viewer.sent.at(-1).kind, "video");
});

test("video settings keep cropping accessible and dismiss before fullscreen or the preview", () => {
  const viewer = viewerFixture("video", { readyState: 4 });
  const control = (id) => viewer.elements.get(id);
  const settings = control("video-settings");
  const toggle = control("video-settings-toggle");
  const panel = control("video-settings-panel");
  const fill = control("video-fit");
  settings.children = [toggle, panel];
  panel.children = [fill];
  control("video-dock").children = [settings];
  control("player-play").handlers.get("click")();
  toggle.handlers.get("click")();
  assert.equal(toggle.attributes["aria-expanded"], "true");
  assert.equal(panel.hidden, false);
  assert.equal(viewer.context.document.activeElement, fill);
  viewer.flush();
  assert.equal(control("player").classList.classes.has("is-idle"), false, "keep open settings visible during playback");
  fill.handlers.get("click")();
  assert.equal(fill.attributes["aria-pressed"], "true");
  assert.equal(control("video-screen").classList.classes.has("is-fill"), true);
  viewer.handlers.get("keydown")({ key: "Escape", preventDefault() {} });
  assert.equal(panel.hidden, true);
  assert.equal(viewer.context.document.activeElement, toggle);
  assert.equal(viewer.sent.some(({ type }) => type === "close" || type === "fullscreen"), false);
  toggle.handlers.get("click")();
  viewer.handlers.get("pointerdown")({ target: control("video-screen") });
  assert.equal(panel.hidden, true);
  toggle.handlers.get("click")();
  viewer.handlers.get("focusin")({ target: control("video-pip") });
  assert.equal(panel.hidden, true);
});

test("a video surface click waits, and a double-click requests fullscreen without starting playback", () => {
  const viewer = viewerFixture("video", { readyState: 4 });
  const player = viewer.elements.get("player");
  const overlay = viewer.elements.get("video-overlay-play");
  const screen = viewer.elements.get("video-screen");
  let plays = 0;
  viewer.media.play = function () { plays++; this.paused = false; this.ended = false; return Promise.resolve(); };
  const surface = (handlers, detail) => handlers.get("click")({ detail });
  const doubleClick = () => screen.handlers.get("dblclick")({ preventDefault() {} });
  surface(overlay.handlers, 1);
  surface(overlay.handlers, 2);
  doubleClick();
  assert.equal(viewer.sent.at(-1).type, "fullscreen");
  assert.equal(viewer.sent.at(-1).value, true);
  assert.equal(viewer.media.paused, true);
  assert.equal(viewer.timers.size, 0);
  assert.equal(plays, 0);
  viewer.flush();
  assert.equal(plays, 0);
  assert.equal(viewer.media.paused, true);
  surface(viewer.mediaHandlers, 1);
  surface(viewer.mediaHandlers, 2);
  doubleClick();
  assert.equal(viewer.sent.at(-1).value, false);
  assert.equal(player.classList.classes.has("is-fullscreen"), false);
  assert.equal(viewer.media.paused, true);
  assert.equal(viewer.timers.size, 0);
  assert.equal(plays, 0);
  surface(overlay.handlers, 1);
  assert.equal(viewer.media.paused, true);
  assert.equal(plays, 0);
  viewer.flush();
  assert.equal(plays, 1);
  assert.equal(viewer.media.paused, false);
  surface(overlay.handlers, 1);
  viewer.handlers.get("pagehide")();
  assert.equal(viewer.timers.size, 0);
  viewer.flush();
  assert.equal(viewer.media.paused, true);
  assert.equal(plays, 1);
});

test("fullscreen uses the native window, acknowledges actual state, and restores the previous mode", async () => {
  for (const initiallyFullscreen of [false, true]) {
    const ui = fixture();
    const changes = [];
    ui.context.window.__TAURI__.window = { getCurrentWindow: () => ({
      isFullscreen: async () => initiallyFullscreen,
      setFullscreen: async (value) => { changes.push(value); },
    }) };
    ui.evaluate('previewWindow.kind="video"; previewWindow.frame=createSandboxFrame({kind:"video",mime:"video/mp4",data:""}, "clip.mp4")');
    const frame = ui.evaluate("previewWindow.frame");
    ui.evaluate('handlePrivatePreviewMessage({source:previewWindow.frame.contentWindow,origin:"null",data:{channel:"fileencrypt-preview",type:"fullscreen",value:true}})');
    await ui.evaluate("previewFullscreen.task");
    assert.deepEqual(changes, [true]);
    assert.equal(ui.evaluate("previewFullscreen.active"), true);
    assert.equal(frame.contentWindow.messages.at(-1).value, true);
    await ui.evaluate("setPrivateVideoFullscreen(false)");
    assert.deepEqual(changes, [true, initiallyFullscreen]);
    assert.equal(ui.evaluate("previewFullscreen.active"), false);
    assert.equal(frame.contentWindow.messages.at(-1).value, false);
  }
});

test("closing during a native fullscreen request restores the window without reviving the preview", async () => {
  const ui = fixture();
  const changes = [];
  let entered;
  ui.context.window.__TAURI__.window = { getCurrentWindow: () => ({
    isFullscreen: async () => false,
    setFullscreen(value) {
      changes.push(value);
      return value ? new Promise((resolve) => { entered = resolve; }) : Promise.resolve();
    },
  }) };
  ui.evaluate('previewWindow.kind="video"; previewWindow.frame=createSandboxFrame({kind:"video",mime:"video/mp4",data:""}, "clip.mp4"); void setPrivateVideoFullscreen(true)');
  await settle();
  assert.deepEqual(changes, [true]);
  ui.evaluate("clearPrivatePreview()");
  entered();
  await ui.evaluate("previewFullscreen.task");
  assert.deepEqual(changes, [true, false]);
  assert.equal(ui.evaluate("previewWindow.frame"), null);
  assert.equal(ui.evaluate("previewFullscreen.active"), false);
});

test("fullscreen rejects unrelated frames and restores its button after a native failure", async () => {
  const ui = fixture();
  let requests = 0;
  ui.context.window.__TAURI__.window = { getCurrentWindow: () => ({
    isFullscreen: async () => false,
    setFullscreen: async () => { requests++; throw new Error("Fullscreen refused"); },
  }) };
  ui.evaluate('previewWindow.kind="video"; previewWindow.frame=createSandboxFrame({kind:"video",mime:"video/mp4",data:""}, "clip.mp4")');
  ui.evaluate('handlePrivatePreviewMessage({source:{},origin:"null",data:{channel:"fileencrypt-preview",type:"fullscreen",value:true}})');
  await ui.evaluate("previewFullscreen.task");
  assert.equal(requests, 0);
  await ui.evaluate("setPrivateVideoFullscreen(true)");
  const reply = ui.evaluate("previewWindow.frame.contentWindow.messages.at(-1)");
  assert.equal(requests, 1);
  assert.equal(reply.value, false);
  assert.equal(reply.error, true);
  const viewer = viewerFixture("video", { readyState: 4 });
  viewer.elements.get("video-focus").handlers.get("click")();
  viewer.handlers.get("message")({ source: viewer.parent, data: reply });
  assert.equal(viewer.elements.get("video-focus").attributes["aria-label"], "Enter fullscreen");
  assert.equal(viewer.elements.get("player").classList.classes.has("is-fullscreen"), false);
  assert.equal(viewer.elements.get("player-state").textContent, "Could not change fullscreen. Try again.");
});

test("video controls hide after playback inactivity and pointer movement restores them", () => {
  const viewer = viewerFixture("video", { readyState: 4 });
  const player = viewer.elements.get("player");
  const idle = () => player.classList.classes.has("is-idle");
  viewer.flush();
  assert.equal(idle(), false, "paused controls stay visible");
  viewer.elements.get("player-play").handlers.get("click")();
  viewer.mediaHandlers.get("timeupdate")();
  viewer.flush();
  assert.equal(idle(), true, "media progress must not reset the inactivity timer");
  player.handlers.get("pointermove")();
  assert.equal(idle(), false);
  viewer.flush();
  assert.equal(idle(), true);
  viewer.elements.get("player-play").handlers.get("click")();
  viewer.flush();
  assert.equal(idle(), false);
});

test("video controls remain visible during hover, seeking, buffering, and pointer holds", () => {
  const viewer = viewerFixture("video", { readyState: 4 });
  const player = viewer.elements.get("player");
  const dock = viewer.elements.get("video-dock");
  const seek = viewer.elements.get("player-seek");
  const idle = () => player.classList.classes.has("is-idle");
  viewer.elements.get("player-play").handlers.get("click")();
  dock.handlers.get("pointerenter")();
  viewer.flush();
  assert.equal(idle(), false);
  dock.handlers.get("pointerleave")();
  viewer.flush();
  assert.equal(idle(), true);
  player.handlers.get("pointerdown")({ pointerType: "mouse" });
  viewer.flush();
  assert.equal(idle(), false);
  viewer.handlers.get("pointerup")();
  seek.handlers.get("pointerdown")();
  viewer.flush();
  assert.equal(idle(), false, "do not hide a scrubber while it is held");
  seek.handlers.get("pointercancel")();
  viewer.flush();
  assert.equal(idle(), true);
  viewer.mediaHandlers.get("waiting")();
  viewer.flush();
  assert.equal(idle(), false);
  viewer.mediaHandlers.get("playing")();
  viewer.flush();
  assert.equal(idle(), true);
  viewer.media.ended = true;
  viewer.mediaHandlers.get("ended")();
  viewer.flush();
  assert.equal(idle(), false);
});

test("keyboard focus keeps video controls visible and touch reveals without pausing", () => {
  const viewer = viewerFixture("video", { readyState: 4 });
  const player = viewer.elements.get("player");
  const dock = viewer.elements.get("video-dock");
  const play = viewer.elements.get("player-play");
  dock.children = [play];
  play.handlers.get("click")();
  viewer.flush();
  assert.equal(player.classList.classes.has("is-idle"), true);
  viewer.context.document.activeElement = play;
  viewer.handlers.get("keydown")({ key: "Tab", preventDefault() {} });
  dock.handlers.get("focusin")();
  viewer.flush();
  assert.equal(player.classList.classes.has("is-idle"), false);
  viewer.context.document.activeElement = null;
  dock.handlers.get("focusout")({ relatedTarget: null });
  viewer.flush();
  assert.equal(player.classList.classes.has("is-idle"), true);
  player.handlers.get("pointerdown")({ pointerType: "touch" });
  viewer.handlers.get("pointerup")();
  viewer.mediaHandlers.get("click")({ detail: 1 });
  assert.equal(player.classList.classes.has("is-idle"), false);
  viewer.flush();
  assert.equal(viewer.media.paused, false, "first touch reveals hidden controls");
  player.handlers.get("pointerdown")({ pointerType: "touch" });
  viewer.handlers.get("pointerup")();
  viewer.mediaHandlers.get("click")({ detail: 1 });
  viewer.handlers.get("pagehide")();
  assert.equal(viewer.timers.size, 0, "closing cancels both inactivity and surface-click timers");
});

test("video shortcut help belongs to the preview header and Escape dismisses it first", async () => {
  const ui = fixture();
  await ui.evaluate("initPrivatePreview({ inline: true })");
  ui.evaluate('previewWindow.closed=false; updatePrivatePreviewToolbar({item:{name:"clip.mp4",kind:"video"}})');
  const help = ui.refs.get("preview-video-help");
  assert.equal(help.hidden, false);
  help.open = true;
  ui.documentHandlers.get("keydown")({ key: "Escape", preventDefault() {}, stopPropagation() {} });
  assert.equal(help.open, false);
  assert.equal(ui.evaluate("previewWindow.closed"), false);
  assert.equal(ui.context.document.activeElement, ui.refs.get("preview-video-shortcuts"));
  help.open = true;
  ui.evaluate('updatePrivatePreviewToolbar({item:{name:"song.mp3",kind:"audio"}})');
  assert.equal(help.hidden, true);
  assert.equal(help.open, false);
});

test("audio player seeks, changes volume, and toggles playback from its controls", () => {
  const viewer = viewerFixture("audio");
  const play = viewer.elements.get("player-play");
  const seek = viewer.elements.get("player-seek");
  const rate = viewer.elements.get("player-rate");
  const volume = viewer.elements.get("player-volume");
  const player = viewer.elements.get("player");
  assert.equal(viewer.elements.get("player-duration").textContent, "3:00");
  assert.equal(viewer.elements.get("player-buffer").style.width, "25%");
  assert.equal(viewer.stageHandlers.has("gesturestart"), false);
  play.handlers.get("click")();
  assert.equal(viewer.media.paused, false);
  assert.equal(play.attributes["aria-label"], "Pause");
  assert.equal(player.classList.classes.has("is-playing"), true);
  viewer.elements.get("player-forward").handlers.get("click")();
  assert.equal(viewer.media.currentTime, 10);
  viewer.elements.get("player-back").handlers.get("click")();
  assert.equal(viewer.media.currentTime, 0);
  seek.value = "500";
  seek.handlers.get("input")();
  assert.equal(viewer.media.currentTime, 90);
  assert.equal(viewer.elements.get("player-current").textContent, "1:30");
  volume.value = "40";
  volume.handlers.get("input")();
  assert.equal(viewer.media.volume, 0.4);
  viewer.elements.get("player-mute").handlers.get("click")();
  assert.equal(viewer.media.muted, true);
  assert.equal("hidden" in viewer.elements.get("player-volume-on").attributes, true);
  rate.handlers.get("click")();
  assert.equal(viewer.media.playbackRate, 1.25);
  assert.equal(rate.textContent, "1.25×");
  let prevented = 0;
  const key = (value, target) => viewer.handlers.get("keydown")({ key: value, target, preventDefault() { prevented++; } });
  key("ArrowRight");
  assert.equal(viewer.media.currentTime, 95);
  key(" ", { tagName: "BUTTON" });
  assert.equal(viewer.media.paused, false);
  key(" ");
  assert.equal(viewer.media.paused, true);
  key("ArrowLeft", { tagName: "INPUT" });
  assert.equal(viewer.media.currentTime, 95);
  assert.equal(prevented, 2);
  viewer.media.ended = true;
  viewer.media.paused = true;
  play.handlers.get("click")();
  assert.equal(viewer.media.currentTime, 0);
  assert.equal(viewer.media.paused, false);
});

test("image viewer uses the trusted gesture script without same-origin or network access", () => {
  const ui = fixture();
  ui.context.content = { kind: "image", mime: "image/png", data: "cHJpdmF0ZQ==" };
  const frame = ui.evaluate('createSandboxFrame(content, "photo.png")');
  assert.equal(frame.attributes.get("sandbox"), "allow-scripts");
  assert.equal(frame.attributes.get("referrerpolicy"), "no-referrer");
  assert.match(frame.srcdoc, /<body data-kind="image">/);
  assert.match(frame.srcdoc, /tabindex="0" aria-label="Image preview\. Pinch to zoom; scroll to pan\."/);
  assert.equal((frame.srcdoc.match(/data:image\/png;base64,/g) || []).length, 1);
  assert.doesNotMatch(frame.srcdoc, /\son\w+=|allow-same-origin|unsafe-inline/);
  assert.equal(ui.context.content.data, "");
  ui.context.content = { kind: "video", mime: "video/mp4", data: "cHJpdmF0ZQ==" };
  assert.doesNotMatch(ui.evaluate("sandboxDocument(content)"), /<select|<main id="preview-stage"/);
});

test("key loss discards the entire image viewer including its zoom controls", async () => {
  let available = true;
  const content = { kind: "image", mime: "image/png", data: "cHJpdmF0ZQ==" };
  const ui = fixture(async (command) => {
    if (command === "sandbox_preview_info") return { sessionId: "1", item: { id: 0, name: "photo.png" } };
    if (command === "read_sandbox_preview") return content;
    if (command === "check_sandbox_preview" && !available) throw new Error("Key file unavailable");
  }, "sandbox-preview");
  await ui.evaluate("initPrivatePreview()");
  assert.match(ui.refs.get("preview-content").children[0].srcdoc, /<main id="preview-stage"/);
  assert.equal(content.data, "");
  available = false;
  await ui.fireTimer();
  assert.equal(ui.evaluate("previewWindow.closed"), true);
  assert.equal(ui.refs.get("preview-content").children.length, 0);
  assert.equal(ui.refs.get("preview-content").hidden, true);
  assert.equal(ui.refs.get("preview-image-toolbar").hidden, true);
  assert.equal(ui.refs.get("preview-image-name").textContent, "");
  assert.equal(ui.evaluate("previewWindow.scale"), null);
  assert.equal(ui.timers.size, 0);
});

function viewerControl() {
  const handlers = new Map();
  return {
    classList: { classes: new Set(), toggle(name, on) { this.classes[on ? "add" : "delete"](name); }, add(name) { this.classes.add(name); }, remove(name) { this.classes.delete(name); } },
    style: {}, hidden: false, disabled: false, textContent: "", value: "0", attributes: {}, handlers,
    setAttribute(name, value) { this.attributes[name] = value; },
    toggleAttribute(name, force) { if (force) this.attributes[name] = ""; else delete this.attributes[name]; },
    addEventListener(name, action) { handlers.set(name, action); },
    contains(target) { return this === target || (this.children || []).some((child) => child.contains?.(target)); },
  };
}

function viewerFixture(kind = "image", environment = {}) {
  const sent = [], handlers = new Map(), mediaHandlers = new Map(), stageHandlers = new Map(), elements = new Map(), timers = new Map();
  let nextTimer = 0;
  const setTimeout = (callback) => { const id = ++nextTimer; timers.set(id, callback); return id; };
  const clearTimeout = (id) => { timers.delete(id); };
  const flush = () => {
    const pending = [...timers];
    timers.clear();
    for (const [, callback] of pending) callback();
  };
  const parent = { postMessage(data) { sent.push(data); } };
  const stage = { clientWidth: 640, clientHeight: 480, scrollLeft: 0, scrollTop: 0,
    addEventListener(name, action, options) { stageHandlers.set(name, { action, options }); },
    getBoundingClientRect() { return { left: 0, top: 0 }; },
  };
  const media = { naturalWidth: 800, naturalHeight: 400, complete: true, readyState: environment.readyState ?? (kind === "audio" ? 4 : 1), style: {},
    videoWidth: environment.videoWidth || 0, videoHeight: environment.videoHeight || 0,
    paused: true, ended: false, currentTime: 0, duration: 180, volume: 1, muted: false, playbackRate: 1,
    buffered: { length: 1, end() { return 45; } },
    play() { this.paused = false; this.ended = false; return Promise.resolve(); },
    pause() { this.paused = true; },
    addEventListener(name, action) {
      const previous = mediaHandlers.get(name);
      mediaHandlers.set(name, previous ? (...args) => { previous(...args); action(...args); } : action);
    },
    getBoundingClientRect() { return { left: 24 - stage.scrollLeft, top: 24 - stage.scrollTop }; },
    ...environment.media,
  };
  const context = vm.createContext({ parent, setTimeout, clearTimeout, window: { addEventListener(name, action) { handlers.set(name, action); }, setTimeout, clearTimeout, ...environment.window },
    document: { body: { dataset: { kind }, style: {} }, documentElement: { dataset: {} }, getElementById(id) {
      if (id === "preview-media") return media;
      if (id === "preview-stage") return stage;
      if (!elements.has(id)) {
        const control = viewerControl();
        control.focus = () => { context.document.activeElement = control; };
        if (id === "player-wave") control.children = environment.bars || [];
        elements.set(id, control);
      }
      return elements.get(id);
    }, addEventListener(name, action) { handlers.set(name, action); }, ...environment.document },
    ResizeObserver: class { observe() {} },
  });
  const source = fs.readFileSync(new URL("../src/sandbox-viewer.js", import.meta.url), "utf8");
  const script = vm.runInNewContext(source + "; SANDBOX_VIEWER_SCRIPT");
  vm.runInContext(script, context);
  return { sent, parent, handlers, media, mediaHandlers, stageHandlers, elements, context, timers, flush };
}

function pictureInPictureFixture(environment = {}) {
  let requests = 0, exits = 0;
  const viewer = viewerFixture("video", { readyState: 4, videoWidth: 1920, ...environment,
    document: { pictureInPictureEnabled: true, pictureInPictureElement: null,
      exitPictureInPicture() {
        exits++;
        this.pictureInPictureElement = null;
        viewer.mediaHandlers.get("leavepictureinpicture")();
        return Promise.resolve();
      }, ...environment.document },
    media: { requestPictureInPicture() {
      requests++;
      viewer.context.document.pictureInPictureElement = viewer.media;
      viewer.mediaHandlers.get("enterpictureinpicture")();
      return Promise.resolve();
    }, ...environment.media },
  });
  return { ...viewer, requests: () => requests, exits: () => exits };
}

function audioVisualizerFixture(reducedMotion = false) {
  const frames = new Map(), connections = [], motion = { matches: reducedMotion, addEventListener(name, action) { this.changed = action; } };
  const bars = Array.from({ length: 56 }, (_, index) => {
    const bar = viewerControl();
    bar.attributes.x = String(index * 6 + 1);
    return bar;
  });
  let nextFrame = 0, contexts = 0, closed = false, disconnected = false, signal = 0, lastSignal = 0;
  const analyser = { fftSize: 4096, frequencyBinCount: 2048,
    getByteFrequencyData(data) { data.fill(0); data[5] = signal; data[1000] = lastSignal; },
    disconnect() { disconnected = true; },
  };
  const viewer = viewerFixture("audio", { bars, window: {
    matchMedia() { return motion; },
    requestAnimationFrame(callback) { frames.set(++nextFrame, callback); return nextFrame; },
    cancelAnimationFrame(id) { frames.delete(id); },
    AudioContext: class {
      constructor() { contexts++; this.state = "running"; this.sampleRate = 44100; this.destination = {}; }
      createAnalyser() { return analyser; }
      createMediaElementSource(media) { assert.equal(media, viewer.media); return { connect(node) { connections.push(node); }, disconnect() { disconnected = true; } }; }
      close() { closed = true; return Promise.resolve(); }
    },
  } });
  return { ...viewer, bars, frames, connections, motion,
    contexts: () => contexts, closed: () => closed, disconnected: () => disconnected,
    signal(value, last = 0) { signal = value; lastSignal = last; },
    tick() { const [id, callback] = frames.entries().next().value; frames.delete(id); callback(); },
  };
}

test("audio visualizer pulses stationary frequency bars without mirroring and is zero when inactive", () => {
  const viewer = audioVisualizerFixture();
  const play = viewer.elements.get("player-play");
  assert.equal(viewer.contexts(), 0, "opening a preview must not start the audio engine");
  assert.ok(viewer.bars.every((bar) => Number(bar.attributes.height) === 0));
  play.handlers.get("click")();
  assert.equal(viewer.contexts(), 1);
  assert.equal(viewer.connections.length, 2, "playback and analysis have separate connections");
  viewer.tick();
  assert.ok(viewer.bars.every((bar) => Number(bar.attributes.height) === 0), "silence must not produce artificial pulses");
  viewer.signal(255);
  for (let index = 0; index < 12; index++) viewer.tick();
  const lowBars = viewer.bars.map((bar, index) => Number(bar.attributes.height) > 0 ? index : -1).filter((index) => index >= 0);
  assert.equal(lowBars.length, 1, "a frequency must feed one distinct bar");
  assert.ok(lowBars[0] < 28, "bass stays on the left");
  assert.ok(Number(viewer.bars[lowBars[0]].attributes.height) > 30);
  assert.equal(Number(viewer.bars[55 - lowBars[0]].attributes.height), 0, "the opposite half must not reflect the signal");
  assert.ok(viewer.bars.every((bar, index) => bar.attributes.x === String(index * 6 + 1)), "bars never travel sideways");
  assert.ok(viewer.bars.every((bar) => Math.abs(Number(bar.attributes.y) + Number(bar.attributes.height) / 2 - 56) < 0.02));
  viewer.signal(0, 255);
  for (let index = 0; index < 40; index++) viewer.tick();
  const highBars = viewer.bars.map((bar, index) => Number(bar.attributes.height) > 0 ? index : -1).filter((index) => index >= 0);
  assert.equal(highBars.length, 1);
  assert.ok(highBars[0] >= 28, "treble stays on the right");
  viewer.signal(0);
  for (let index = 0; index < 40; index++) viewer.tick();
  assert.ok(viewer.bars.every((bar) => Number(bar.attributes.height) === 0));
  viewer.signal(255, 64);
  viewer.tick();
  viewer.elements.get("player-mute").handlers.get("click")();
  assert.equal(viewer.frames.size, 0);
  assert.ok(viewer.bars.every((bar) => Number(bar.attributes.height) === 0));
  assert.equal(viewer.elements.get("player-state").textContent, "Muted");
  viewer.elements.get("player-mute").handlers.get("click")();
  viewer.tick();
  assert.ok(viewer.bars.some((bar) => Number(bar.attributes.height) > 0));
  play.handlers.get("click")();
  assert.equal(viewer.frames.size, 0);
  assert.ok(viewer.bars.every((bar) => Number(bar.attributes.height) === 0));
  play.handlers.get("click")();
  assert.equal(viewer.contexts(), 1, "resuming must reuse the media source");
  assert.equal(viewer.frames.size, 1);
});

test("audio play, pause, replay, and mute icons change their actual SVG attributes", () => {
  const viewer = viewerFixture("audio");
  const play = viewer.elements.get("player-play");
  const playIcon = viewer.elements.get("player-play-icon");
  const pauseIcon = viewer.elements.get("player-pause-icon");
  const label = viewer.elements.get("player-play-label");
  assert.equal("hidden" in playIcon.attributes, false);
  assert.equal("hidden" in pauseIcon.attributes, true);
  assert.equal(label.textContent, "Play");
  play.handlers.get("click")();
  assert.equal("hidden" in playIcon.attributes, true);
  assert.equal("hidden" in pauseIcon.attributes, false);
  assert.equal(label.textContent, "Pause");
  assert.equal(play.attributes.title, "Pause (Space)");
  viewer.elements.get("player-mute").handlers.get("click")();
  assert.equal("hidden" in viewer.elements.get("player-volume-on").attributes, true);
  assert.equal("hidden" in viewer.elements.get("player-volume-off").attributes, false);
  assert.equal(viewer.elements.get("player-mute").attributes.title, "Unmute (M)");
  play.handlers.get("click")();
  assert.equal(label.textContent, "Play");
  assert.equal(viewer.elements.get("player-state").textContent, "Paused");
  viewer.media.ended = true;
  viewer.mediaHandlers.get("ended")();
  assert.equal(label.textContent, "Replay");
  assert.equal("hidden" in pauseIcon.attributes, true);
});

test("audio buffering and seeking stop the waveform until playback resumes", () => {
  const viewer = audioVisualizerFixture();
  viewer.elements.get("player-play").handlers.get("click")();
  viewer.signal(255);
  viewer.tick();
  viewer.mediaHandlers.get("waiting")();
  assert.equal(viewer.elements.get("player-state").textContent, "Buffering…");
  assert.equal(viewer.elements.get("player-play-label").textContent, "Pause", "buffering playback must still be cancellable");
  assert.equal(viewer.frames.size, 0);
  assert.ok(viewer.bars.every((bar) => Number(bar.attributes.height) === 0));
  viewer.mediaHandlers.get("timeupdate")();
  assert.equal(viewer.frames.size, 0);
  viewer.mediaHandlers.get("playing")();
  assert.equal(viewer.frames.size, 1);
  viewer.tick();
  viewer.media.seeking = true;
  viewer.mediaHandlers.get("seeking")();
  assert.equal(viewer.frames.size, 0);
  assert.ok(viewer.bars.every((bar) => Number(bar.attributes.height) === 0));
  viewer.media.seeking = false;
  viewer.mediaHandlers.get("seeked")();
  assert.equal(viewer.frames.size, 1);
  viewer.media.ended = true;
  viewer.mediaHandlers.get("ended")();
  assert.equal(viewer.frames.size, 0);
  assert.ok(viewer.bars.every((bar) => Number(bar.attributes.height) === 0));
});

test("cancelled seek gestures release scrubbing and skip controls reflect timeline boundaries", () => {
  const viewer = viewerFixture("audio");
  const seek = viewer.elements.get("player-seek");
  const back = viewer.elements.get("player-back");
  const forward = viewer.elements.get("player-forward");
  assert.equal(back.disabled, true);
  assert.equal(forward.disabled, false);
  seek.handlers.get("pointerdown")();
  seek.value = "500";
  seek.handlers.get("input")();
  seek.handlers.get("pointercancel")();
  viewer.media.currentTime = 100;
  viewer.mediaHandlers.get("timeupdate")();
  assert.equal(viewer.elements.get("player-current").textContent, "1:40");
  assert.equal(back.disabled, false);
  viewer.media.currentTime = 180;
  viewer.mediaHandlers.get("timeupdate")();
  assert.equal(forward.disabled, true);
});

test("rejected playback restores the play control and clears the waveform", async () => {
  const viewer = audioVisualizerFixture();
  viewer.media.play = function () { this.paused = false; return Promise.reject(new Error("Playback denied")); };
  viewer.elements.get("player-play").handlers.get("click")();
  await settle();
  assert.equal(viewer.media.paused, true);
  assert.equal(viewer.elements.get("player-play-label").textContent, "Play");
  assert.equal(viewer.elements.get("player-state").textContent, "Could not start playback. Try again.");
  assert.equal(viewer.frames.size, 0);
  assert.ok(viewer.bars.every((bar) => Number(bar.attributes.height) === 0));
});

test("audio visualizer respects reduced motion, stops when hidden, and releases resources on close", () => {
  const viewer = audioVisualizerFixture(true);
  viewer.elements.get("player-play").handlers.get("click")();
  assert.equal(viewer.media.paused, false);
  assert.equal(viewer.contexts(), 0);
  assert.equal(viewer.frames.size, 0);
  viewer.motion.matches = false;
  viewer.motion.changed();
  assert.equal(viewer.frames.size, 1);
  viewer.context.document.hidden = true;
  viewer.handlers.get("visibilitychange")();
  assert.equal(viewer.frames.size, 0);
  assert.equal(viewer.media.paused, false);
  viewer.context.document.hidden = false;
  viewer.handlers.get("visibilitychange")();
  assert.equal(viewer.frames.size, 1);
  viewer.handlers.get("pagehide")();
  assert.equal(viewer.frames.size, 0);
  assert.equal(viewer.media.paused, true);
  assert.equal(viewer.closed(), true);
  assert.equal(viewer.disconnected(), true);
  viewer.motion.changed();
  assert.equal(viewer.frames.size, 0);
});

test("audio preview uses the selected app theme without adding unchecked attributes", () => {
  const ui = fixture();
  ui.context.document.documentElement = { dataset: { theme: "dark" } };
  ui.context.content = { kind: "audio", mime: "audio/wav", data: "cHJpdmF0ZQ==" };
  assert.match(ui.evaluate("sandboxDocument(content)"), /<html data-theme="dark">/);
  ui.context.document.documentElement.dataset.theme = 'dark" onload="alert(1)';
  ui.context.content = { kind: "audio", mime: "audio/wav", data: "cHJpdmF0ZQ==" };
  assert.doesNotMatch(ui.evaluate("sandboxDocument(content)"), /onload=|<html data-theme=/);
});

test("video zoom changes only the picture and preserves playback and controls", () => {
  const viewer = viewerFixture("video", { readyState: 4, videoWidth: 1920 });
  const key = (value) => viewer.handlers.get("keydown")({ key: value, ctrlKey: true, target: { tagName: "INPUT" }, preventDefault() {} });
  key("+");
  assert.equal(viewer.media.style.transform, "scale(1.25)");
  viewer.handlers.get("wheel")({ ctrlKey: true, deltaY: -100, preventDefault() {} });
  assert.ok(parseFloat(viewer.media.style.transform.slice(6)) > 1.25);
  const send = (data) => viewer.handlers.get("message")({ source: viewer.parent, data: { channel: "fileencrypt-preview", ...data } });
  send({ type: "size", value: 2 });
  send({ type: "zoom", factor: 100 });
  assert.equal(viewer.media.style.transform, "scale(4)");
  assert.equal(viewer.context.document.body.style.zoom, undefined);
  assert.equal(viewer.sent.some(({ type }) => type === "size"), false);
  key("0");
  assert.equal(viewer.media.style.transform, "");
});

test("video zoom keeps the point under the pointer fixed and never reveals empty edges", () => {
  const viewer = viewerFixture("video", { readyState: 4, videoWidth: 1920 });
  viewer.context.document.getElementById("video-screen").getBoundingClientRect = () => ({ left: 10, top: 20, width: 640, height: 360 });
  const wheel = (x, y, deltaY = -50) => viewer.handlers.get("wheel")({ ctrlKey: true, deltaY, deltaMode: 0, clientX: x, clientY: y, preventDefault() {} });
  const placement = () => {
    const match = /^(?:translate\((\S+)px, (\S+)px\) )?scale\((\S+)\)$/.exec(viewer.media.style.transform);
    assert.ok(match, viewer.media.style.transform);
    return { x: Number(match[1] ?? 0), y: Number(match[2] ?? 0), scale: Number(match[3]) };
  };
  // A screen point maps to centre + offset + scale * (its unzoomed offset from centre).
  const shown = ({ x, y, scale }, from) => [330 + x + scale * (from[0] - 330), 200 + y + scale * (from[1] - 200)];
  wheel(490, 110);
  let place = placement();
  assert.ok(place.scale > 1);
  assert.deepEqual(shown(place, [490, 110]).map(Math.round), [490, 110]);
  // A second zoom at another point keeps the picture content under that point.
  const before = place;
  const content = [(400 - 330 - before.x) / before.scale + 330, (250 - 200 - before.y) / before.scale + 200];
  wheel(400, 250);
  place = placement();
  assert.deepEqual(shown(place, content).map((value) => Math.round(value * 1000) / 1000), [400, 250]);
  // Zooming at a corner stops at the screen edge instead of exposing the background.
  for (let i = 0; i < 10; i++) wheel(10, 20, 30);
  for (let i = 0; i < 3; i++) wheel(10, 20);
  place = placement();
  assert.ok(Math.abs(place.x) <= (place.scale - 1) * 320 + 1e-9);
  assert.ok(Math.abs(place.y) <= (place.scale - 1) * 180 + 1e-9);
  assert.deepEqual(shown(place, [10, 20]).map(Math.round), [10, 20]);
  // Native pinches anchor at the last pointer position inside the frame.
  const send = (data) => viewer.handlers.get("message")({ source: viewer.parent, data: { channel: "fileencrypt-preview", type: "zoom", ...data } });
  send({ value: "fit" });
  assert.equal(viewer.media.style.transform, "");
  viewer.handlers.get("pointermove")({ clientX: 170, clientY: 290 });
  send({ factor: 2, anchor: "pointer" });
  assert.deepEqual(shown(placement(), [170, 290]), [170, 290]);
  send({ value: "fit" });
  viewer.handlers.get("pointerout")({ relatedTarget: null });
  send({ factor: 2, anchor: "pointer" });
  assert.equal(viewer.media.style.transform, "scale(2)");
});

test("pinch zoom changes image scale, clamps extreme gestures, and preserves normal scrolling", () => {
  const viewer = viewerFixture();
  const wheel = viewer.stageHandlers.get("wheel");
  assert.equal(wheel.options.passive, false);
  assert.equal(viewer.sent.at(-1).type, "ready");
  const before = Number.parseFloat(viewer.media.style.width);
  let prevented = 0;
  wheel.action({ ctrlKey: false, deltaY: -30, deltaMode: 0, preventDefault() { prevented++; } });
  assert.equal(Number.parseFloat(viewer.media.style.width), before);
  assert.equal(prevented, 0);
  wheel.action({ ctrlKey: true, deltaY: -30, deltaMode: 0, clientX: 200, clientY: 180, preventDefault() { prevented++; } });
  assert.ok(Number.parseFloat(viewer.media.style.width) > before);
  assert.equal(prevented, 1);
  assert.equal(viewer.sent.at(-1).fit, false);
  for (let i = 0; i < 20; i++) wheel.action({ ctrlKey: true, deltaY: -1000, deltaMode: 0, clientX: 200, clientY: 180, preventDefault() {} });
  assert.equal(viewer.sent.at(-1).scale, 4);
  viewer.mediaHandlers.get("error")();
  wheel.action({ ctrlKey: true, deltaY: -30, preventDefault() { prevented++; } });
  assert.equal(prevented, 2);
  assert.equal(viewer.sent.at(-1).type, "error");
  assert.equal(viewerFixture("video").stageHandlers.has("wheel"), false);
  assert.equal(viewerFixture("audio").stageHandlers.has("gesturestart"), false);
});

test("native pinch factors compose with frame zoom without waiting for parent reports", () => {
  const viewer = viewerFixture();
  const message = (data) => viewer.handlers.get("message")({ source: viewer.parent, data: { channel: "fileencrypt-preview", type: "zoom", ...data } });
  message({ value: 1 });
  message({ factor: 1.5 });
  message({ factor: 1.5 });
  assert.equal(viewer.sent.at(-1).scale, 2.25);
  viewer.stageHandlers.get("wheel").action({ ctrlKey: true, deltaY: 30, deltaMode: 0, clientX: 200, clientY: 180, preventDefault() {} });
  const wheelScale = viewer.sent.at(-1).scale;
  message({ factor: 0.8 });
  assert.equal(viewer.sent.at(-1).scale, wheelScale * 0.8);
  message({ factor: 5 });
  assert.equal(viewer.sent.at(-1).scale, 4);
  const count = viewer.sent.length;
  for (const factor of [0, -1, Infinity, NaN, "2"]) message({ factor });
  assert.equal(viewer.sent.length, count);
});

test("touchpad zoom is blocked before opening any preview and ordinary scrolling is preserved", () => {
  const ui = fixture();
  const wheel = ui.windowHandlers.get("wheel");
  let prevented = 0;
  wheel({ ctrlKey: true, deltaY: -30, preventDefault() { prevented++; } });
  wheel({ ctrlKey: false, deltaY: -30, preventDefault() { prevented++; } });
  assert.equal(prevented, 1);
  assert.equal(ui.evaluate("previewWindow.scale"), null);
  assert.equal(ui.refs.has("preview-content"), false);
});

test("image selection is cleared on entry and clicking, and Ctrl or Cmd A cannot select the image", () => {
  let cleared = 0;
  const selection = { rangeCount: 1, removeAllRanges() { this.rangeCount = 0; cleared++; } };
  const viewer = viewerFixture("image", { window: { getSelection() { return selection; } } });
  assert.equal(cleared, 1);
  selection.rangeCount = 1;
  viewer.handlers.get("pointerdown")();
  assert.equal(selection.rangeCount, 0);
  for (const modifier of ["ctrlKey", "metaKey"]) {
    selection.rangeCount = 1;
    let prevented = false;
    viewer.handlers.get("keydown")({ key: "a", [modifier]: true, preventDefault() { prevented = true; } });
    assert.equal(prevented, true);
    assert.equal(selection.rangeCount, 0);
  }
  selection.rangeCount = 1;
  viewer.handlers.get("selectionchange")();
  assert.equal(selection.rangeCount, 0);
  const before = cleared;
  viewer.handlers.get("selectionchange")();
  assert.equal(cleared, before, "An empty selection must not trigger a clearing loop");
  let blocked = 0;
  viewer.handlers.get("selectstart")({ preventDefault() { blocked++; } });
  viewer.mediaHandlers.get("dragstart")({ preventDefault() { blocked++; } });
  assert.equal(blocked, 2);
});

test("image selection prevention leaves text preview selection available", () => {
  let prevented = false, cleared = false;
  const viewer = viewerFixture("text", { window: { getSelection() { return { rangeCount: 1, removeAllRanges() { cleared = true; } }; } } });
  viewer.handlers.get("keydown")({ key: "a", ctrlKey: true, preventDefault() { prevented = true; } });
  assert.equal(prevented, false);
  assert.equal(cleared, false);
  assert.equal(viewer.handlers.has("selectstart"), false);
});

test("Ctrl zoom shortcuts change the image instead of the webview page", () => {
  const viewer = viewerFixture();
  let prevented = 0;
  const key = (value) => viewer.handlers.get("keydown")({ key: value, ctrlKey: true, preventDefault() { prevented++; } });
  key("+");
  assert.equal(viewer.sent.at(-1).fit, false);
  const enlarged = viewer.sent.at(-1).scale;
  key("-");
  assert.ok(viewer.sent.at(-1).scale < enlarged);
  key("0");
  assert.equal(viewer.sent.at(-1).fit, true);
  assert.equal(prevented, 3);
  key("ArrowRight");
  assert.equal(viewer.sent.at(-1).type, "navigate");
  assert.equal(viewer.sent.at(-1).direction, 1);
});

test("Ctrl arrows switch files from image and media content without changing playback or editing fields", () => {
  for (const kind of ["image", "audio", "video", "text"]) {
    const viewer = viewerFixture(kind);
    const key = viewer.handlers.get("keydown");
    for (const [value, direction] of [["ArrowLeft", -1], ["ArrowRight", 1]]) {
      let prevented = false;
      key({ key: value, ctrlKey: true, preventDefault() { prevented = true; } });
      assert.equal(prevented, true);
      assert.equal(viewer.sent.at(-1).type, "navigate");
      assert.equal(viewer.sent.at(-1).direction, direction);
    }
    const count = viewer.sent.length;
    key({ key: "ArrowLeft", ctrlKey: true, target: { tagName: "INPUT" }, preventDefault() { assert.fail("Field editing must be preserved"); } });
    key({ key: "ArrowRight", ctrlKey: true, target: { isContentEditable: true }, preventDefault() { assert.fail("Field editing must be preserved"); } });
    assert.equal(viewer.sent.length, count);
  }
});

test("preview header separates PDF page arrows from file shortcuts and advertises the file keys", async () => {
  const ui = fixture();
  await ui.evaluate("initPrivatePreview({inline:true})");
  ui.context.fileSwitches = [];
  ui.context.pageControls = [];
  ui.evaluate('previewWindow.closed=false; previewWindow.kind="pdf"; navigatePrivatePreview=(direction)=>fileSwitches.push(direction); sendPrivatePdfControl=(action, detail)=>pageControls.push({action,...detail})');
  const key = ui.documentHandlers.get("keydown");
  key({ key: "ArrowRight", preventDefault() {} });
  assert.equal(ui.context.pageControls.at(-1).action, "page");
  assert.equal(ui.context.pageControls.at(-1).direction, 1);
  assert.equal(ui.context.fileSwitches.length, 0);
  key({ key: "ArrowLeft", ctrlKey: true, preventDefault() {} });
  assert.deepEqual(ui.context.fileSwitches, [-1]);
  assert.equal(ui.context.pageControls.length, 1);
  key({ key: "ArrowRight", ctrlKey: true, target: { tagName: "INPUT" }, preventDefault() { assert.fail("Field editing must be preserved"); } });
  assert.equal(ui.context.fileSwitches.length, 1);
  assert.match(ui.refs.get("preview-next-image").title, /Ctrl\+Right/);
  assert.equal(ui.refs.get("preview-next-image").attributes.get("aria-keyshortcuts"), "Control+ArrowRight");
});

test("hidden retained media pauses without losing playback position or automatically resuming", () => {
  for (const kind of ["audio", "video"]) {
    const viewer = viewerFixture(kind);
    viewer.media.currentTime = 42;
    viewer.media.paused = false;
    const message = { data: { channel: "fileencrypt-preview", type: "visibility", visible: false } };
    viewer.handlers.get("message")({ ...message, source: {} });
    assert.equal(viewer.media.paused, false);
    viewer.handlers.get("message")({ ...message, source: viewer.parent });
    assert.equal(viewer.media.paused, true);
    assert.equal(viewer.media.currentTime, 42);
    viewer.handlers.get("message")({ source: viewer.parent, data: { ...message.data, visible: true } });
    assert.equal(viewer.media.paused, true);
    assert.equal(viewer.media.currentTime, 42);
  }
});

test("viewer forwards Escape and media errors, and rejects zoom messages from other windows", () => {
  const viewer = viewerFixture();
  const message = { data: { channel: "fileencrypt-preview", type: "zoom", value: 2 } };
  const before = viewer.media.style.width;
  viewer.handlers.get("message")({ ...message, source: {} });
  assert.equal(viewer.media.style.width, before);
  viewer.handlers.get("message")({ ...message, source: viewer.parent });
  assert.equal(viewer.media.style.width, "1600px");
  viewer.handlers.get("keydown")({ key: "Escape", preventDefault() {} });
  assert.equal(viewer.sent.at(-1).type, "close");
  const video = viewerFixture("video");
  video.mediaHandlers.get("error")();
  assert.equal(video.sent.at(-1).type, "error");
  video.handlers.get("keydown")({ key: "Escape", preventDefault() {} });
  assert.equal(video.sent.at(-1).type, "close");
});

test("image navigation reuses the window and clears the previous image before loading the next", async () => {
  const calls = [];
  let current = 0;
  const info = () => ({ sessionId: "1", item: { id: current, name: `photo-${current}.png`, kind: "image" },
    navigation: { previous: current > 0, next: current < 1, index: current + 1, total: 2 } });
  const ui = fixture(async (command, args) => {
    calls.push(command);
    if (command === "sandbox_preview_info") return info();
    if (command === "navigate_sandbox_preview") { current += args.direction; return info(); }
    if (command === "read_sandbox_preview") return { kind: "image", mime: "image/png", data: "cHJpdmF0ZQ==" };
  }, "sandbox-preview");
  await ui.evaluate("initPrivatePreview()");
  const first = ui.refs.get("preview-content").children[0];
  assert.equal(ui.refs.get("preview-previous-image").disabled, true);
  const moving = ui.evaluate("navigatePrivatePreview(1)");
  assert.equal(ui.refs.get("preview-content").children.length, 0);
  await moving;
  assert.notEqual(ui.refs.get("preview-content").children[0], first);
  assert.equal(ui.refs.get("preview-image-position").textContent, "2 / 2");
  assert.equal(ui.refs.get("preview-next-image").disabled, true);
  assert.equal(ui.refs.get("preview-previous-image").disabled, false);
  assert.ok(calls.includes("cancel_sandbox_preview_read"));
  assert.ok(!calls.includes("open_sandbox_preview"));
  assert.ok(!calls.includes("set_inline_preview_pinch"));
});

test("only the active opaque frame can report decoder failures or request closing", async () => {
  const ui = fixture(async (command) => {
    if (command === "sandbox_preview_info") return { sessionId: "1", item: { id: 0, name: "photo.png", kind: "image" } };
    if (command === "read_sandbox_preview") return { kind: "image", mime: "image/png", data: "cHJpdmF0ZQ==" };
  }, "sandbox-preview");
  await ui.evaluate("initPrivatePreview()");
  const frame = ui.refs.get("preview-content").children[0];
  ui.context.activeFrame = frame;
  ui.evaluate('handlePrivatePreviewMessage({source:{},origin:"null",data:{channel:"fileencrypt-preview",type:"close"}})');
  ui.evaluate('handlePrivatePreviewMessage({source:activeFrame.contentWindow,origin:"https://example.com",data:{channel:"fileencrypt-preview",type:"close"}})');
  assert.equal(ui.evaluate("previewWindow.closed"), false);
  ui.evaluate('handlePrivatePreviewMessage({source:activeFrame.contentWindow,origin:"null",data:{channel:"fileencrypt-preview",type:"error",kind:"image"}})');
  await settle();
  assert.equal(ui.refs.get("preview-content").children.length, 0);
  assert.match(ui.refs.get("preview-message-detail").textContent, /damaged/);
  ui.evaluate('handlePrivatePreviewMessage({source:activeFrame.contentWindow,origin:"null",data:{channel:"fileencrypt-preview",type:"close"}})');
  assert.equal(ui.evaluate("previewWindow.closed"), false);
});

test("a missing decoder response times out without revealing the frame", async () => {
  const ui = fixture(async (command) => {
    if (command === "sandbox_preview_info") return { sessionId: "1", item: { id: 0, name: "photo.png", kind: "image" } };
    if (command === "read_sandbox_preview") return { kind: "image", mime: "image/png", data: "cHJpdmF0ZQ==" };
  }, "sandbox-preview", false, false);
  const loading = ui.evaluate("loadPrivatePreview()");
  await settle();
  assert.equal(ui.refs.get("preview-content").attributes.get("aria-hidden"), "true");
  assert.equal(ui.refs.get("preview-content").attributes.has("inert"), true);
  const timer = [...ui.timers.values()].find((timer) => timer.delay === 15000);
  assert.ok(timer);
  timer.callback();
  await loading;
  assert.equal(ui.refs.get("preview-content").children.length, 0);
  assert.equal(ui.refs.get("preview-content").attributes.has("inert"), false);
  assert.match(ui.refs.get("preview-message-detail").textContent, /decoded in time/);
});

test("decoded previews stay inaccessible until the final key-access check completes", async () => {
  let finishCheck, freshChecks = 0;
  const ui = fixture(async (command, args) => {
    if (command === "sandbox_preview_info") return { sessionId: "1", item: { id: 0, name: "report.txt", kind: "text" } };
    if (command === "read_sandbox_preview") return textPreview("private text");
    if (command === "check_sandbox_preview" && args?.fresh && ++freshChecks === 2) return new Promise((resolve) => { finishCheck = resolve; });
  }, "sandbox-preview");
  const opening = ui.evaluate("loadPrivatePreview()");
  await settle();
  const content = ui.refs.get("preview-content");
  assert.equal(typeof finishCheck, "function");
  assert.equal(content.attributes.has("inert"), true);
  assert.equal(content.attributes.get("aria-hidden"), "true");
  assert.equal(ui.refs.get("preview-message").hidden, false);
  finishCheck();
  await opening;
  assert.equal(content.attributes.has("inert"), false);
  assert.equal(content.attributes.has("aria-hidden"), false);
  assert.equal(ui.refs.get("preview-message").hidden, true);
});

test("a stalled PDF read times out, cancels the read and clears late plaintext", async () => {
  let finishRead;
  const calls = [];
  const ui = fixture(async (command) => {
    calls.push(command);
    if (command === "sandbox_preview_info") return { sessionId: "1", item: { id: 0, name: "report.pdf", kind: "pdf" } };
    if (command === "read_sandbox_preview") return new Promise((resolve) => { finishRead = resolve; });
  }, "sandbox-preview");
  const opening = ui.evaluate("loadPrivatePreview()");
  await settle();
  assert.equal(ui.refs.get("preview-message-title").textContent, "Reading your PDF");
  ui.fireDelay(30000);
  await opening;
  assert.match(ui.refs.get("preview-message-detail").textContent, /PDF data could not be read in time/);
  assert.ok(calls.filter((command) => command === "cancel_sandbox_preview_read").length >= 2);
  const content = { kind: "pdf", mime: "application/pdf", data: "JVBERi0xLjc=" };
  finishRead(content);
  await settle();
  assert.equal(content.data, "");
  assert.equal(ui.refs.get("preview-content").children.length, 0);
});

test("PDF progress identifies a rendering stall while rejecting unrelated frames", async () => {
  const ui = fixture(async (command) => {
    if (command === "sandbox_preview_info") return { sessionId: "1", item: { id: 0, name: "report.pdf", kind: "pdf" } };
    if (command === "read_sandbox_preview") return { kind: "pdf", mime: "application/pdf", data: "JVBERi0xLjc=" };
  }, "sandbox-preview", false, false);
  ui.context.AbortController = AbortController;
  ui.context.fetch = async () => ({ ok: true, async json() { return { script: "", hash: ui.evaluate("SANDBOX_PDF_SCRIPT_HASH") }; } });
  const opening = ui.evaluate("loadPrivatePreview()");
  await settle();
  ui.context.activeFrame = ui.refs.get("preview-content").children[0];
  ui.evaluate('handlePrivatePreviewMessage({source:{},origin:"null",data:{channel:"fileencrypt-preview",type:"progress",kind:"pdf",phase:"document"}})');
  assert.equal(ui.evaluate("previewWindow.pdfPhase"), null);
  ui.evaluate('handlePrivatePreviewMessage({source:activeFrame.contentWindow,origin:"null",data:{channel:"fileencrypt-preview",type:"progress",kind:"pdf",phase:"render"}})');
  assert.equal(ui.refs.get("preview-message-title").textContent, "Rendering the first page");
  ui.fireDelay(45000);
  await opening;
  assert.match(ui.refs.get("preview-message-detail").textContent, /first PDF page could not be rendered in time/);
});

test("PDF viewer asset requests are aborted on timeout and can be retried", async () => {
  const ui = fixture();
  ui.context.AbortController = AbortController;
  let requestSignal;
  ui.context.fetch = async (_, { signal }) => new Promise((_, reject) => {
    requestSignal = signal;
    signal.addEventListener("abort", () => reject(Object.assign(new Error("aborted"), { name: "AbortError" })));
  });
  const loading = ui.evaluate("loadSandboxPdfAssets()");
  ui.fireDelay(10000);
  await assert.rejects(loading, /PDF viewer could not be loaded in time/);
  assert.equal(requestSignal.aborted, true);
  assert.equal(ui.evaluate("sandboxPdfAssetsPromise"), null);
  ui.context.fetch = async () => ({ ok: true, async json() { return { script: "", hash: ui.evaluate("SANDBOX_PDF_SCRIPT_HASH") }; } });
  assert.equal((await ui.evaluate("loadSandboxPdfAssets()")).hash, ui.evaluate("SANDBOX_PDF_SCRIPT_HASH"));
});

test("PDF header controls sync only with the active frame and send commands into it", async () => {
  const ui = fixture(async (command) => {
    if (command === "sandbox_preview_info") return { sessionId: "1", item: { id: 0, name: "report.pdf", kind: "pdf" } };
    if (command === "read_sandbox_preview") return { kind: "pdf", mime: "application/pdf", data: "JVBERi0xLjc=" };
  }, "sandbox-preview");
  ui.context.AbortController = AbortController;
  ui.context.fetch = async () => ({ ok: true, async json() { return { script: "", hash: ui.evaluate("SANDBOX_PDF_SCRIPT_HASH") }; } });
  await ui.evaluate("initPrivatePreview()");
  const frame = ui.refs.get("preview-content").children[0];
  ui.context.activeFrame = frame;
  assert.equal(ui.refs.get("preview-pdf-toolbar").hidden, false);
  assert.equal(ui.refs.get("preview-image-toolbar").hidden, true);
  assert.equal(ui.refs.get("preview-pdf-next").disabled, true);
  ui.evaluate('handlePrivatePreviewMessage({source:{},origin:"null",data:{channel:"fileencrypt-preview",type:"pdf-state",kind:"pdf",page:1,pages:3,scale:1,mode:"page"}})');
  assert.equal(ui.evaluate("previewWindow.pdfState"), null);
  ui.evaluate('handlePrivatePreviewMessage({source:activeFrame.contentWindow,origin:"null",data:{channel:"fileencrypt-preview",type:"pdf-state",kind:"pdf",page:1,pages:Infinity,scale:1,mode:"page"}})');
  assert.equal(ui.evaluate("previewWindow.pdfState"), null);
  ui.evaluate('handlePrivatePreviewMessage({source:activeFrame.contentWindow,origin:"null",data:{channel:"fileencrypt-preview",type:"pdf-state",kind:"pdf",page:1,pages:3,scale:1,mode:"page"}})');
  assert.equal(ui.refs.get("preview-pdf-total").textContent, "/ 3");
  assert.equal(ui.refs.get("preview-pdf-previous").disabled, true);
  assert.equal(ui.refs.get("preview-pdf-next").disabled, false);
  ui.refs.get("preview-pdf-next").handlers.get("click")();
  assert.equal(frame.contentWindow.messages.at(-1).action, "page");
  assert.equal(frame.contentWindow.messages.at(-1).direction, 1);
  ui.refs.get("preview-pdf-zoom").handlers.get("change")({ target: { value: "width" } });
  assert.equal(frame.contentWindow.messages.at(-1).value, "width");
  ui.refs.get("preview-pdf-rotate").handlers.get("click")();
  assert.equal(frame.contentWindow.messages.at(-1).action, "rotate");
  ui.evaluate('handlePrivatePreviewMessage({source:activeFrame.contentWindow,origin:"null",data:{channel:"fileencrypt-preview",type:"pdf-state",kind:"pdf",page:3,pages:3,scale:4,mode:"custom"}})');
  assert.equal(ui.refs.get("preview-pdf-next").disabled, true);
  assert.equal(ui.refs.get("preview-pdf-zoom-in").disabled, true);
  assert.equal(ui.refs.get("preview-pdf-zoom-custom").textContent, "400%");
  await ui.evaluate("closePrivatePreview()");
  assert.equal(ui.refs.get("preview-pdf-toolbar").hidden, true);
  assert.equal(ui.evaluate("previewWindow.pdfState"), null);
});

test("unsupported previews show format guidance without offering an ineffective retry", async () => {
  const ui = fixture(async (command) => {
    if (command === "sandbox_preview_info") return { sessionId: "1", item: { id: 0, name: "report.docx", kind: "unsupported" } };
    if (command === "read_sandbox_preview") throw "This file type has no in-app preview. The sandbox supports UTF-8 text, images, audio, video, and PDF; Office files are not supported.";
  }, "sandbox-preview");
  await ui.evaluate("initPrivatePreview()");
  assert.equal(ui.refs.get("preview-message").attributes.get("data-state"), "unsupported");
  assert.equal(ui.refs.get("preview-message-title").textContent, "No preview for this file");
  assert.equal(ui.refs.get("preview-supported-formats").hidden, false);
  assert.equal(ui.refs.get("retry-private-preview").hidden, true);
  assert.equal(ui.refs.get("preview-content").children.length, 0);
});

test("retrying a failed preview reloads its file instead of treating the click as navigation", async () => {
  let fail = true;
  const calls = [];
  const ui = fixture(async (command) => {
    calls.push(command);
    if (command === "sandbox_preview_info") return { sessionId: "1", item: { id: 0, name: "photo.png", kind: "image" } };
    if (command === "read_sandbox_preview") {
      if (fail) throw new Error("Image unavailable");
      return { kind: "image", mime: "image/png", data: "cHJpdmF0ZQ==" };
    }
  }, "sandbox-preview");
  await ui.evaluate("initPrivatePreview()");
  assert.equal(ui.refs.get("retry-private-preview").hidden, false);
  assert.equal(ui.refs.get("retry-private-preview").disabled, false);
  fail = false;
  await ui.refs.get("retry-private-preview").handlers.get("click")({ type: "click" });
  assert.equal(ui.refs.get("preview-content").children.length, 1);
  assert.equal(ui.refs.get("preview-message").hidden, true);
  assert.ok(!calls.includes("navigate_sandbox_preview"));
});

test("loss of key-file access clears already displayed plaintext despite a cached key", async () => {
  let available = true;
  const ui = fixture(async (command) => {
    if (command === "sandbox_preview_info") return { sessionId: "1", item: { id: 0, name: "private.txt" } };
    if (command === "read_sandbox_preview") return textPreview();
    if (command === "check_sandbox_preview" && !available) throw new Error("Key file unavailable");
  }, "sandbox-preview");
  await ui.evaluate("initPrivatePreview()");
  assert.equal(ui.refs.get("preview-content").children.length, 1);
  available = false;
  await ui.fireTimer();
  assert.equal(ui.evaluate("previewWindow.closed"), true);
  assert.equal(ui.refs.get("preview-content").children.length, 0);
  assert.equal(ui.evaluate("document.title"), "Private preview - FileEncrypt");
  assert.equal(ui.timers.size, 0);
});

test("a stalled key check locks after its deadline and cannot revive the preview", async () => {
  let finish;
  const ui = fixture((command) => command === "check_sandbox_preview" ? new Promise((resolve) => { finish = resolve; }) : Promise.resolve(), "sandbox-preview");
  ui.evaluate('previewWindow.sessionId="1"; previewElement("preview-content").append(document.createElement("iframe")); schedulePrivatePreviewCheck()');
  const check = ui.fireTimer();
  assert.equal(ui.timers.values().next().value.delay, 1500);
  ui.fireTimer();
  await check;
  assert.equal(ui.evaluate("previewWindow.closed"), true);
  assert.equal(ui.refs.get("preview-content").children.length, 0);
  finish();
  await Promise.resolve();
  assert.equal(ui.timers.size, 0);
});

test("a delayed plaintext response cannot repopulate a closed or locked sandbox", async () => {
  let finish;
  const content = textPreview();
  const ui = fixture((command) => {
    if (command === "sandbox_preview_info") return Promise.resolve({ sessionId: "1", item: { id: 0, name: "private.txt" } });
    return command === "read_sandbox_preview" ? new Promise((resolve) => { finish = resolve; }) : Promise.resolve();
  }, "sandbox-preview");
  const viewing = ui.evaluate('loadPrivatePreview()');
  await settle();
  ui.evaluate("closePrivatePreview()");
  finish(content);
  await viewing;
  assert.equal(ui.refs.get("preview-content").children.length, 0);
  assert.equal(content.data, "");
  assert.equal(ui.evaluate("previewWindow.closed"), true);
});

test("a catalogue that arrives after closing is revoked without revealing file names", async () => {
  let finish;
  const closed = [];
  const ui = fixture((command, args) => {
    if (command === "open_sandbox") return new Promise((resolve) => { finish = resolve; });
    if (command === "close_sandbox") closed.push(args.sessionId);
    return Promise.resolve();
  });
  readySandbox(ui);
  const opening = ui.evaluate("openSandbox()");
  ui.evaluate("resetSandbox()");
  finish({ sessionId: "late", items: [{ id: 0, name: "private.txt" }], warnings: [] });
  await opening;
  assert.deepEqual(closed, ["late"]);
  assert.equal(ui.refs.get("sandbox-list").children.length, 0);
  assert.equal(ui.evaluate("state.busy"), false);
});

function explorerFixture(items) {
  const ui = fixture(async () => {});
  ui.context.catalogItems = items;
  ui.evaluate('sandbox.items=catalogItems; sandbox.sessionId="explorer"; indexSandboxFiles(); renderSandboxExplorer()');
  return ui;
}

test("file lists, picker, and sandbox share type icons without changing preview formats", async () => {
  const files = [
    { name: "script.PY", kind: "text", icon: "code" },
    { name: "data.csv", kind: "text", icon: "spreadsheet" },
    { name: "budget.xlsx", kind: "unsupported", icon: "spreadsheet" },
    { name: "report.pdf", kind: "pdf", icon: "text" },
    { name: "letter.docx", kind: "unsupported", icon: "text" },
    { name: "logo.svg", kind: "text", icon: "image" },
    { name: "opaque.fenc", kind: "unsupported", icon: "encryptedFile" },
    { name: "unknown.custom", kind: "unsupported", icon: "file" },
    { name: "extensionless", kind: "image", icon: "file" },
  ];
  const ui = fixture(async (command) => command === "browse_file_picker"
    ? pickerDirectory("C:/vault", files.map(({ name }) => pickerEntry(`C:/vault/${name}`))) : undefined);
  ui.context.paths = files.map(({ name }) => `C:/vault/${name}`);
  ui.evaluate('addSelectedFiles(paths); filePicker.init(); filePicker.open()');
  await settle();
  ui.context.catalogItems = files.map(({ name, kind }, id) => ({ id, name, kind }));
  ui.evaluate('sandbox.items=catalogItems; sandbox.sessionId="explorer"; indexSandboxFiles(); renderSandboxExplorer()');
  for (const [index, file] of files.entries()) {
    const expected = ui.evaluate(`EXPLORER_ICONS.${file.icon}`);
    assert.equal(ui.refs.get("file-list").children[index].children[0].children[2].innerHTML, expected);
    assert.equal(pickerButton(ui, `C:/vault/${file.name}`).children[0].innerHTML, expected);
    const row = ui.refs.get("sandbox-list").children.find((row) => row.children[0].sandboxItemId === index);
    assert.equal(row.children[0].children[0].innerHTML, expected);
    ui.context.propertyEntry = ui.evaluate(`sandbox.entries.find((entry) => entry.id === ${index})`);
    ui.evaluate('showSandboxProperties(propertyEntry)');
    assert.equal(ui.refs.get("sandbox-property-icon").children[0].innerHTML, expected);
    ui.refs.get("sandbox-properties").close();
    assert.equal(ui.evaluate(`sandbox.entries.find((entry) => entry.id === ${index}).kind`), file.kind);
  }
  ui.refs.get("picker-cancel").handlers.get("click")();
});

test("picker replaces decrypted code icons with locked files when the key is lost", async () => {
  let finishNames;
  const path = "C:/vault/opaque.fenc";
  const ui = fixture(async (command) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", [pickerEntry(path)]);
    if (command === "read_file_picker_names") return new Promise((resolve) => { finishNames = resolve; });
  });
  ui.evaluate('state.keyLoaded=true; state.keyFingerprint="1234"; state.keyRevision=1; filePicker.init(); filePicker.open()');
  await settle();
  const row = pickerButton(ui, path);
  const glyph = row.children[0];
  assert.equal(glyph.innerHTML, ui.evaluate('EXPLORER_ICONS.encryptedFile'));
  finishNames([{ input: path, originalName: "private.py" }]);
  await settle();
  assert.equal(pickerButton(ui, path).children[0].innerHTML, ui.evaluate('EXPLORER_ICONS.code'));
  assert.equal(pickerButton(ui, path).children[1].title, "private.py");
  assert.equal(pickerButton(ui, path).children[3].textContent, "PY file");
  ui.evaluate('applyStatus({keyLoaded:false,startupKeyUnavailable:true,fingerprint:null,keyRevision:2},false)');
  assert.equal(pickerButton(ui, path).children[0].innerHTML, ui.evaluate('EXPLORER_ICONS.encryptedFile'));
  assert.equal(pickerButton(ui, path).children[1].textContent, "opaque.fenc");
  assert.equal(pickerButton(ui, path).children[1].title, "opaque.fenc");
  assert.equal(pickerButton(ui, path).children[3].textContent, "Encrypted file");
  ui.refs.get("picker-cancel").handlers.get("click")();
});

test("explorer groups paths into folders and opens the correct file when names repeat", () => {
  const ui = explorerFixture([
    { id: 0, name: "Projects/April/report.txt", kind: "text" },
    { id: 1, name: "Projects\\May\\report.txt", kind: "text" },
    { id: 2, name: "Photos/spring.jpg", kind: "image" },
    { id: 3, name: "readme.md", kind: "text" },
  ]);
  assert.equal(ui.refs.get("sandbox-list").children.length, 3);
  assert.equal(ui.evaluate('sandbox.folders.get("Projects").count'), 2);
  assert.equal(ui.refs.get("sandbox-total").textContent, "4");
  ui.evaluate('navigateSandbox("Projects/May")');
  const file = ui.refs.get("sandbox-list").children[0].children[0];
  assert.equal(file.sandboxItemId, 1);
  assert.equal(file.children[1].textContent, "report.txt");
  assert.equal(ui.refs.get("sandbox-location-name").textContent, "May");
  const crumbs = ui.refs.get("sandbox-breadcrumbs").children.filter((e) => e.handlers.has("click"));
  assert.deepEqual(crumbs.map((e) => e.textContent), ["Sandbox", "Projects", "May"]);
  crumbs[1].handlers.get("click")();
  assert.equal(ui.evaluate("sandbox.folder"), "Projects");
  assert.equal(ui.refs.get("sandbox-list").children.length, 2);
});

test("explorer history supports back, forward, and branching from an earlier folder", () => {
  const ui = explorerFixture([
    { id: 0, name: "A/file.txt", kind: "text" },
    { id: 1, name: "B/photo.png", kind: "image" },
  ]);
  ui.evaluate('navigateSandbox("A"); navigateSandbox("B"); stepSandboxHistory(-1)');
  assert.equal(ui.evaluate("sandbox.folder"), "A");
  assert.equal(ui.refs.get("sandbox-forward").disabled, false);
  ui.evaluate("stepSandboxHistory(1)");
  assert.equal(ui.evaluate("sandbox.folder"), "B");
  ui.evaluate('stepSandboxHistory(-1); navigateSandbox("", "image")');
  assert.equal(ui.refs.get("sandbox-forward").disabled, true);
  assert.equal(ui.evaluate("sandbox.category"), "image");
  ui.evaluate("stepSandboxHistory(-1)");
  assert.equal(ui.evaluate("sandbox.folder"), "A");
});

test("explorer search spans nested folders and respects the selected file type", () => {
  const ui = explorerFixture([
    { id: 0, name: "Photos/Holidays/sunset.png", kind: "image" },
    { id: 1, name: "Photos/Holidays/sunset-notes.md", kind: "text" },
    { id: 2, name: "Projects/report.txt", kind: "text" },
  ]);
  ui.evaluate('navigateSandbox("Projects"); sandbox.query="SUNSET"; renderSandboxExplorer()');
  assert.equal(ui.refs.get("sandbox-list").children.length, 2);
  assert.equal(ui.refs.get("sandbox-list").children[0].children[0].children[2].textContent, "MD file · Photos/Holidays");
  ui.evaluate('navigateSandbox("", "image"); sandbox.query="sunset"; renderSandboxExplorer()');
  assert.equal(ui.refs.get("sandbox-list").children.length, 1);
  assert.equal(ui.refs.get("sandbox-list").children[0].children[0].sandboxItemId, 0);
  ui.evaluate('sandbox.query="no match"; renderSandboxExplorer()');
  assert.equal(ui.refs.get("sandbox-list").children.length, 0);
  assert.equal(ui.refs.get("sandbox-browser-empty").hidden, false);
  assert.equal(ui.refs.get("sandbox-clear-search").hidden, false);
});

test("explorer sorts naturally with folders first and retains selection across views", () => {
  const ui = explorerFixture([
    { id: 0, name: "file10.txt", kind: "text" },
    { id: 1, name: "file2.txt", kind: "text" },
    { id: 2, name: "Folder/file.txt", kind: "text" },
    { id: 3, name: "photo.png", kind: "image" },
  ]);
  const labels = () => ui.refs.get("sandbox-list").children.map((row) => row.children[0].children[1].textContent);
  assert.deepEqual(labels(), ["Folder", "file2.txt", "file10.txt", "photo.png"]);
  ui.evaluate('sandbox.sort="name-desc"; renderSandboxExplorer()');
  assert.deepEqual(labels(), ["Folder", "photo.png", "file10.txt", "file2.txt"]);
  ui.evaluate('selectSandboxEntry(sandbox.entries[1]); sandbox.view="details"; sandbox.sort="type"; renderSandboxExplorer()');
  assert.equal(ui.refs.get("sandbox-list").className, "explorer-details");
  assert.equal(ui.refs.get("sandbox-list-heading").hidden, false);
  const selected = ui.refs.get("sandbox-list").children.map((row) => row.children[0]).find((b) => b.sandboxItemId === 1);
  assert.equal(selected.attributes.get("aria-pressed"), "true");
  assert.equal(ui.refs.get("sandbox-details").attributes.get("aria-pressed"), "true");
  assert.deepEqual(labels(), ["Folder", "photo.png", "file2.txt", "file10.txt"]);
});

test("explorer caches sorts across searches and discards cached names when locked", () => {
  const ui = explorerFixture([{id:0,name:"Folder/file10.txt",kind:"text"},{id:1,name:"Folder/file2.txt",kind:"text"}]);
  ui.evaluate('sandbox.query="file"; renderSandboxExplorer()');
  const first = ui.evaluate("sandbox.sortedEntries.items");
  ui.evaluate('sandbox.query="2"; renderSandboxExplorer()');
  assert.equal(ui.evaluate("sandbox.sortedEntries.items"), first);
  assert.equal(ui.refs.get("sandbox-list").children[0].children[0].sandboxItemId, 1);
  ui.evaluate("resetSandbox()");
  assert.equal(ui.evaluate("sandbox.sortedEntries"), null);
  assert.equal(ui.evaluate("sandbox.visibleEntries.items.length"), 0);
  assert.equal(ui.evaluate("sandbox.rootLinks.length"), 0);
  ui.evaluate('sandbox.items=[{id:9,name:"public.txt",kind:"text"}]; indexSandboxFiles(); sandbox.query="file"; renderSandboxExplorer()');
  assert.equal(ui.refs.get("sandbox-list").children.length, 0);
});

test("search input is debounced and closing the sandbox cancels pending search rendering", async () => {
  const ui = fixture(async (command) => command === "get_status" ? savedKeyStatus : undefined);
  await ui.evaluate("init()");
  ui.evaluate('sandbox.items=[{id:0,name:"private.txt",kind:"text"}]; sandbox.sessionId="1"; indexSandboxFiles(); renderSandboxExplorer()');
  const search = ui.refs.get("sandbox-search");
  search.value = "private";
  search.handlers.get("input")();
  search.value = "other";
  search.handlers.get("input")();
  assert.equal([...ui.timers.values()].filter((timer) => timer.delay === 120).length, 1);
  assert.equal(ui.evaluate("sandbox.query"), "");
  await ui.fireTimer();
  assert.equal(ui.evaluate("sandbox.query"), "other");
  assert.equal(ui.refs.get("sandbox-list").children.length, 0);
  search.value = "private";
  search.handlers.get("input")();
  ui.evaluate("resetSandbox()");
  assert.equal(ui.timers.size, 0);
  assert.equal(ui.refs.get("sandbox-list").children.length, 0);
});

test("explorer bounds large catalogues and resets pagination when changing folders", () => {
  const ui = explorerFixture(Array.from({ length: 10000 }, (_, id) => ({ id, name: `Folder/file${id}.txt`, kind: "text" })));
  assert.equal(ui.refs.get("sandbox-list").children.length, 1);
  ui.evaluate('navigateSandbox("Folder")');
  assert.equal(ui.refs.get("sandbox-list").children.length, 48);
  ui.refs.get("sandbox-pages").children[2].handlers.get("click")();
  assert.equal(ui.refs.get("sandbox-list").children[0].children[0].sandboxItemId, 48);
  ui.evaluate('navigateSandbox(); navigateSandbox("Folder")');
  assert.equal(ui.refs.get("sandbox-list").children[0].children[0].sandboxItemId, 0);
  assert.ok(ui.refs.get("sandbox-folders").children.length <= 9);
});

test("locking clears explorer names, paths, search, history, properties, and context menu", () => {
  const ui = explorerFixture([{ id: 0, name: "Private/Secret/report.txt", kind: "text" }]);
  ui.evaluate('sandbox.paths=["C:/encrypted.fenc"]; sandbox.fingerprint="1234"; navigateSandbox("Private/Secret"); sandbox.query="Secret"; selectSandboxEntry(sandbox.entries[0]); showSandboxProperties(sandbox.entries[0]); renderSandboxExplorer(); lockSandbox()');
  assert.equal(ui.evaluate("sandbox.folders.size"), 0);
  assert.equal(ui.evaluate("sandbox.entries.length"), 0);
  assert.equal(ui.evaluate("sandbox.query"), "");
  assert.equal(ui.evaluate("sandbox.history.length"), 1);
  assert.equal(ui.evaluate("sandbox.selectedKey"), null);
  assert.equal(ui.refs.get("sandbox-property-name").textContent, "");
  assert.equal(ui.refs.get("sandbox-property-location").textContent, "");
  assert.equal(ui.refs.get("sandbox-property-icon").children.length, 0);
  assert.equal(ui.refs.get("sandbox-properties").open, false);
  assert.equal(ui.refs.get("sandbox-context-menu").hidden, true);
  assert.equal(ui.refs.get("sandbox-folders").children.length, 0);
  assert.equal(ui.refs.get("sandbox-search").value, "");
  assert.equal(ui.refs.get("sandbox-key-state").textContent, "Viewer locked");
  assert.doesNotMatch(ui.evaluate("JSON.stringify(sandbox.recovery)"), /Private|Secret|report/);
  ui.evaluate("resetSandbox()");
});

test("closing the explorer cannot revive a late preview-window response", async () => {
  let finish;
  const ui = fixture((command) => command === "open_sandbox_preview" ? new Promise((resolve) => { finish = resolve; }) : Promise.resolve());
  ui.evaluate('sandbox.sessionId="explorer"; sandbox.items=[{id:0,name:"A/notes.txt",kind:"text"},{id:1,name:"B/notes.txt",kind:"text"}]; indexSandboxFiles(); navigateSandbox("A")');
  const viewing = ui.evaluate("viewSandboxFile(sandbox.entries[0], true)");
  ui.evaluate('resetSandbox()');
  assert.equal(ui.evaluate("sandbox.currentItemId"), null);
  finish();
  await viewing;
  assert.equal(ui.evaluate("sandbox.openedItemId"), null);
  assert.equal(ui.refs.has("sandbox-preview"), false);
  assert.equal(ui.evaluate("sandbox.loading"), false);
  ui.evaluate("resetSandbox()");
});

test("inline image preview enables trackpad pinch only while that image is visible", async () => {
  const pinch = [];
  let image = false;
  const ui = fixture(async (command, args) => {
    if (command === "set_inline_preview_pinch") pinch.push(args);
    if (command === "open_inline_sandbox_preview") {
      image = args.itemId === 0;
      return { sessionId: "1", item: { id: args.itemId, name: image ? "photo.png" : "notes.txt", kind: image ? "image" : "text" }, navigation: { index: 1, total: 1 } };
    }
    if (command === "read_sandbox_preview") return image
      ? { kind: "image", mime: "image/png", data: "cHJpdmF0ZQ==" }
      : { kind: "text", mime: "text/plain", data: "aGVsbG8=" };
  });
  ui.evaluate('sandbox.sessionId="1"; sandbox.items=[{id:0,name:"photo.png",kind:"image"},{id:1,name:"notes.txt",kind:"text"}]; indexSandboxFiles(); renderSandboxExplorer()');
  const initialRequest = ui.evaluate("previewWindow.pinchRequest");
  assert.equal(initialRequest, 0, "Request numbering starts within the backend session");
  await ui.evaluate("viewSandboxFile(sandbox.items[0])");
  assert.deepEqual(pinch.map((args) => args.enabled), [true]);
  const frame = ui.refs.get("preview-content").children[0];
  const pinchEvent = ui.events.get("sandbox-preview-pinch");
  await pinchEvent({ payload: 2 });
  assert.equal(frame.contentWindow.messages.at(-1).type, "zoom");
  assert.equal(frame.contentWindow.messages.at(-1).factor, 2);
  assert.equal(frame.contentWindow.messages.at(-1).anchor, "pointer");
  await pinchEvent({ payload: 1.5 });
  assert.equal(frame.contentWindow.messages.at(-1).factor, 1.5);
  const zoomMessages = frame.contentWindow.messages.filter((message) => message.type === "zoom").length;
  await pinchEvent({ payload: 1 });
  assert.equal(frame.contentWindow.messages.filter((message) => message.type === "zoom").length, zoomMessages);
  await ui.refs.get("preview-close").handlers.get("click")();
  assert.equal(ui.evaluate("previewWindow.retained"), true);
  let prevented = false;
  ui.windowHandlers.get("wheel")({ ctrlKey: true, deltaY: -30, preventDefault() { prevented = true; } });
  assert.equal(prevented, true, "Browser zoom must be blocked outside a sandbox preview");
  await pinchEvent({ payload: 1.5 });
  assert.equal(frame.contentWindow.messages.filter((message) => message.type === "zoom").length, zoomMessages);
  assert.deepEqual(pinch.map((args) => args.enabled), [true, false]);
  await ui.evaluate("viewSandboxFile(sandbox.items[0])");
  assert.deepEqual(pinch.map((args) => args.enabled), [true, false, true]);
  await ui.evaluate("viewSandboxFile(sandbox.items[1])");
  assert.deepEqual(pinch.map((args) => args.enabled), [true, false, true, false]);
  assert.deepEqual(pinch.map((args) => args.request), [1, 2, 3, 4].map((value) => initialRequest + value));
  assert.deepEqual(pinch.map((args) => args.generation), [1, 1, 1, 1]);
  const textFrame = ui.refs.get("preview-content").children[0];
  const before = textFrame.contentWindow.messages.length;
  await pinchEvent({ payload: 1.5 });
  assert.equal(textFrame.contentWindow.messages.length, before);
  ui.evaluate("resetSandbox()");
});

test("inline pinch stays disabled until decoding completes and after a preview error", async () => {
  const pinch = [];
  const ui = fixture(async (command, args) => {
    if (command === "set_inline_preview_pinch") pinch.push(args.enabled);
    if (command === "open_inline_sandbox_preview") return { sessionId: "1", item: { id: 0, name: "photo.png", kind: "image" } };
    if (command === "read_sandbox_preview") return { kind: "image", mime: "image/png", data: "cHJpdmF0ZQ==" };
  }, "main", false, false);
  ui.evaluate('sandbox.sessionId="1"; sandbox.items=[{id:0,name:"photo.png",kind:"image"}]; indexSandboxFiles()');
  const opening = ui.evaluate("viewSandboxFile(sandbox.items[0])");
  await settle();
  assert.deepEqual(pinch, []);
  ui.context.activeFrame = ui.refs.get("preview-content").children[0];
  ui.evaluate('handlePrivatePreviewMessage({source:activeFrame.contentWindow,origin:"null",data:{channel:"fileencrypt-preview",type:"ready",kind:"image"}})');
  await opening;
  assert.deepEqual(pinch, [true]);
  await ui.evaluate('showPrivatePreviewError("This image could not be displayed.")');
  assert.deepEqual(pinch, [true, false]);
  ui.evaluate("resetSandbox()");
});

test("single click selects without reading plaintext and double click opens the preview popup", async () => {
  const calls = [];
  const ui = fixture(async (command, args) => {
    calls.push({ command, args });
    if (command === "open_inline_sandbox_preview") return { sessionId: "explorer", item: { id: 7, name: "notes.txt", kind: "text" }, navigation: { index: 1, total: 1 } };
    if (command === "read_sandbox_preview") return textPreview("private contents");
  });
  ui.evaluate('sandbox.sessionId="explorer"; sandbox.items=[{id:7,name:"notes.txt",kind:"text"}]; indexSandboxFiles(); renderSandboxExplorer()');
  const file = ui.refs.get("sandbox-list").children[0].children[0];
  file.handlers.get("click")();
  assert.equal(file.attributes.get("aria-pressed"), "true");
  assert.equal(ui.evaluate("sandbox.selectedKey"), "file:7");
  assert.equal(calls.length, 0);
  await file.handlers.get("dblclick")();
  assert.equal(calls[0].command, "open_inline_sandbox_preview");
  assert.equal(calls[0].args.itemId, 7);
  assert.equal(JSON.stringify(calls[0].args.navigationIds), "[7]");
  assert.ok(!calls.some(({ command }) => command === "open_sandbox_preview"));
  assert.equal(ui.refs.get("sandbox-inline-preview").open, true);
  assert.equal(ui.evaluate('$("sandbox-layout").hidden'), undefined);
  const frame = ui.refs.get("preview-content").children[0];
  assert.equal(frame.attributes.get("sandbox"), "allow-scripts");
  assert.match(frame.srcdoc, /private contents/);
  assert.equal(ui.refs.get("preview-image-name").textContent, "notes.txt");
  ui.evaluate("resetSandbox()");
});

test("the preview X restores explorer state and retains the loaded frame without closing FileEncrypt", async () => {
  const { ui, calls } = await recoveryFixture(false);
  await ui.refs.get("preview-close").handlers.get("click")();
  ui.evaluate('sandbox.sort="name-desc"; sandbox.query="second"; $("sandbox-search").value="second"; renderSandboxExplorer()');
  const rows = ui.refs.get("sandbox-list").children;
  const selected = rows[0].children[0];
  selected.focus();
  ui.refs.get("sandbox-file-scroll").scrollTop = 175;
  ui.refs.get("sandbox-file-scroll").scrollLeft = 9;
  await ui.evaluate("viewSandboxFile(sandbox.entries[1])");
  const frame = ui.refs.get("preview-content").children[0];
  assert.equal(ui.refs.get("sandbox-dialog").open, true);
  assert.equal(ui.refs.get("sandbox-inline-preview").open, true);
  assert.equal(ui.refs.get("sandbox-list").children, rows);
  assert.equal(ui.refs.get("preview-navigation").hidden, false);
  assert.equal(ui.refs.get("preview-next-image").disabled, true);
  ui.refs.get("sandbox-file-scroll").scrollTop = 0;
  await ui.refs.get("preview-close").handlers.get("click")();
  assert.equal(ui.refs.get("sandbox-inline-preview").open, false);
  assert.equal(ui.refs.get("sandbox-dialog").open, true);
  assert.equal(ui.evaluate("sandbox.sessionId"), "1");
  assert.equal(ui.evaluate("sandbox.query"), "second");
  assert.equal(ui.evaluate("sandbox.sort"), "name-desc");
  assert.equal(ui.evaluate("sandbox.selectedKey"), "file:1");
  assert.equal(ui.refs.get("sandbox-file-scroll").scrollTop, 175);
  assert.equal(ui.refs.get("sandbox-file-scroll").scrollLeft, 9);
  assert.equal(ui.context.document.activeElement, selected);
  assert.notEqual(frame.srcdoc, "");
  assert.equal(ui.refs.get("preview-content").children[0], frame);
  assert.equal(ui.evaluate("previewWindow.retained"), true);
  assert.equal(frame.contentWindow.messages.at(-1).type, "visibility");
  assert.equal(frame.contentWindow.messages.at(-1).visible, false);
  assert.ok(!calls.some(({ command }) => command === "close_sandbox_preview"));
  assert.ok(!calls.some(({ command }) => command === "open_sandbox_preview"));
  ui.evaluate("resetSandbox()");
});

test("reopening the retained file refreshes navigation without rereading or replacing the frame", async () => {
  const { ui, calls } = await recoveryFixture(false);
  const frame = ui.refs.get("preview-content").children[0];
  const reads = calls.filter(({ command }) => command === "read_sandbox_preview").length;
  await ui.refs.get("preview-close").handlers.get("click")();
  ui.evaluate('sandbox.sort="name-desc"; renderSandboxExplorer()');
  await ui.evaluate("viewSandboxFile(sandbox.items[1])");
  assert.equal(ui.refs.get("sandbox-inline-preview").open, true);
  assert.equal(ui.refs.get("preview-content").children[0], frame);
  assert.equal(calls.filter(({ command }) => command === "read_sandbox_preview").length, reads);
  assert.equal(calls.filter(({ command }) => command === "open_inline_sandbox_preview").length, 2);
  assert.equal(JSON.stringify(calls.filter(({ command }) => command === "open_inline_sandbox_preview").at(-1).args.navigationIds), "[1,0]");
  assert.equal(frame.contentWindow.messages.at(-1).visible, true);
  assert.equal(ui.evaluate("previewWindow.retained"), false);
  await ui.refs.get("preview-close").handlers.get("click")();
  await ui.evaluate("viewSandboxFile(sandbox.items[0])");
  assert.equal(frame.srcdoc, "");
  const replacement = ui.refs.get("preview-content").children[0];
  assert.notEqual(replacement, frame);
  assert.equal(calls.filter(({ command }) => command === "read_sandbox_preview").length, reads + 1);
  await ui.refs.get("preview-close").handlers.get("click")();
  await ui.evaluate("viewSandboxFile(sandbox.items[1])");
  assert.equal(replacement.srcdoc, "");
  assert.notEqual(ui.refs.get("preview-content").children[0], frame);
  assert.equal(calls.filter(({ command }) => command === "read_sandbox_preview").length, reads + 2);
  ui.evaluate("resetSandbox()");
});

test("retained PDF reopens on the same page and zoom without loading its document again", async () => {
  let reads = 0;
  const ui = fixture(async (command, args) => {
    if (command === "open_inline_sandbox_preview") return { sessionId: args.sessionId, item: { id: 0, name: "report.pdf", kind: "pdf" } };
    if (command === "read_sandbox_preview") { reads++; return { kind: "pdf", mime: "application/pdf", data: "JVBERi0xLjc=" }; }
  });
  ui.context.AbortController = AbortController;
  ui.context.fetch = async () => ({ ok: true, async json() { return { script: "", hash: ui.evaluate("SANDBOX_PDF_SCRIPT_HASH") }; } });
  ui.evaluate('sandbox.sessionId="1"; sandbox.items=[{id:0,name:"report.pdf",kind:"pdf"}]; indexSandboxFiles(); renderSandboxExplorer()');
  await ui.evaluate("viewSandboxFile(sandbox.items[0])");
  const frame = ui.refs.get("preview-content").children[0];
  ui.evaluate('receivePrivatePdfState({page:7,pages:17,scale:1.5,mode:"custom"})');
  await ui.refs.get("preview-close").handlers.get("click")();
  await ui.evaluate("viewSandboxFile(sandbox.items[0])");
  assert.equal(reads, 1);
  assert.equal(ui.refs.get("preview-content").children[0], frame);
  assert.equal(ui.refs.get("preview-pdf-page").value, "7");
  assert.equal(ui.refs.get("preview-pdf-zoom-custom").textContent, "150%");
  ui.evaluate("resetSandbox()");
  assert.equal(frame.srcdoc, "");
});

test("key loss discards a retained hidden preview without reopening the dismissed file", async () => {
  const { ui, change } = await recoveryFixture(false);
  const frame = ui.refs.get("preview-content").children[0];
  await ui.refs.get("preview-close").handlers.get("click")();
  change({ ...disconnectedKeyStatus, keyRevision: 2 });
  assert.equal(frame.srcdoc, "");
  assert.equal(ui.evaluate("previewWindow.retained"), false);
  assert.equal(ui.refs.get("preview-content").children.length, 0);
  change({ ...savedKeyStatus, keyRevision: 3 });
  await settle();
  assert.equal(ui.refs.get("sandbox-inline-preview").open, false);
  ui.evaluate("resetSandbox()");
});

test("reopening still requires fresh backend access and a refusal discards the retained frame", async () => {
  let authorized = true;
  const ui = fixture(async (command, args) => {
    if (command === "open_inline_sandbox_preview") {
      if (!authorized) throw new Error("Sandbox locked. Key file unavailable.");
      return { sessionId: args.sessionId, item: { id: 0, name: "notes.txt", kind: "text" } };
    }
    if (command === "read_sandbox_preview") return textPreview();
  });
  ui.evaluate('sandbox.sessionId="1"; sandbox.items=[{id:0,name:"notes.txt",kind:"text"}]; indexSandboxFiles(); renderSandboxExplorer()');
  await ui.evaluate("viewSandboxFile(sandbox.items[0])");
  const frame = ui.refs.get("preview-content").children[0];
  await ui.refs.get("preview-close").handlers.get("click")();
  authorized = false;
  await ui.evaluate("viewSandboxFile(sandbox.items[0])");
  assert.equal(frame.srcdoc, "");
  assert.equal(ui.refs.get("sandbox-inline-preview").open, false);
  assert.equal(ui.evaluate("previewWindow.retained"), false);
  assert.equal(ui.evaluate("sandbox.sessionId"), null);
});

test("a retained preview remains monitored and is discarded when its access check fails", async () => {
  let available = true;
  const ui = fixture(async (command, args) => {
    if (command === "open_inline_sandbox_preview") return { sessionId: args.sessionId, item: { id: 0, name: "notes.txt", kind: "text" } };
    if (command === "read_sandbox_preview") return textPreview();
    if (command === "check_sandbox_preview" && !available) throw new Error("Sandbox locked.");
  });
  ui.evaluate('sandbox.sessionId="1"; sandbox.items=[{id:0,name:"notes.txt",kind:"text"}]; indexSandboxFiles(); renderSandboxExplorer()');
  await ui.evaluate("viewSandboxFile(sandbox.items[0])");
  const frame = ui.refs.get("preview-content").children[0];
  await ui.refs.get("preview-close").handlers.get("click")();
  available = false;
  await ui.fireDelay(500);
  assert.equal(frame.srcdoc, "");
  assert.equal(ui.evaluate("previewWindow.retained"), false);
  assert.equal(ui.evaluate("sandbox.sessionId"), null);
});

test("a hidden frame reporting a decode error is discarded instead of reused", async () => {
  const { ui } = await recoveryFixture(false);
  const frame = ui.refs.get("preview-content").children[0];
  await ui.refs.get("preview-close").handlers.get("click")();
  ui.context.hiddenFrame = frame;
  ui.evaluate('handlePrivatePreviewMessage({source:hiddenFrame.contentWindow,origin:"null",data:{channel:"fileencrypt-preview",type:"error",kind:"text"}})');
  assert.equal(frame.srcdoc, "");
  assert.equal(ui.evaluate("previewWindow.retained"), false);
  assert.equal(ui.refs.get("sandbox-inline-preview").open, false);
  ui.evaluate("resetSandbox()");
});

test("Escape dismisses only the preview and a late plaintext read cannot revive it", async () => {
  let finish;
  const ui = fixture(async (command, args) => {
    if (command === "open_inline_sandbox_preview") return { sessionId: args.sessionId, item: { id: 0, name: "notes.txt", kind: "text" } };
    if (command === "read_sandbox_preview") return new Promise((resolve) => { finish = resolve; });
  });
  ui.evaluate('sandbox.sessionId="1"; sandbox.items=[{id:0,name:"notes.txt",kind:"text"}]; indexSandboxFiles(); renderSandboxExplorer(); $("sandbox-dialog").showModal()');
  const viewing = ui.evaluate("viewSandboxFile(sandbox.entries[0])");
  await settle();
  assert.equal(ui.refs.get("sandbox-inline-preview").open, true);
  let prevented = false;
  ui.refs.get("sandbox-inline-preview").handlers.get("cancel")({ preventDefault() { prevented = true; } });
  assert.equal(prevented, true);
  assert.equal(ui.refs.get("sandbox-inline-preview").open, false);
  assert.equal(ui.refs.get("sandbox-dialog").open, true);
  finish(textPreview("late private contents"));
  await viewing;
  assert.equal(ui.refs.get("preview-content").children.length, 0);
  assert.equal(ui.evaluate("previewWindow.closed"), true);
  assert.equal(ui.evaluate("sandbox.openedItemId"), null);
  ui.evaluate("resetSandbox()");
});

test("inline navigation follows the sorted filtered view for text and media files", async () => {
  let current = 1;
  const items = [{ id: 0, name: "outside.txt", kind: "text" }, { id: 1, name: "Docs/z.txt", kind: "text" }, { id: 2, name: "Docs/a.mp4", kind: "video" }];
  const order = [1, 2];
  const info = () => ({ sessionId: "1", item: items[current], navigation: { previous: current === 2, next: current === 1, index: order.indexOf(current) + 1, total: 2 } });
  const calls = [];
  const ui = fixture(async (command, args) => {
    calls.push({ command, args });
    if (command === "open_inline_sandbox_preview") return info();
    if (command === "navigate_sandbox_preview") { current = order[order.indexOf(current) + args.direction]; return info(); }
    if (command === "read_sandbox_preview") return current === 1 ? textPreview("private text") : { kind: "video", mime: "video/mp4", data: "cHJpdmF0ZQ==" };
  });
  ui.context.items = items;
  ui.evaluate('sandbox.sessionId="1"; sandbox.items=items; indexSandboxFiles(); sandbox.sort="name-desc"; navigateSandbox("Docs")');
  await ui.evaluate("viewSandboxFile(sandbox.entries[1])");
  assert.equal(JSON.stringify(calls.find(({ command }) => command === "open_inline_sandbox_preview").args.navigationIds), "[1,2]");
  const first = ui.refs.get("preview-content").children[0];
  await ui.refs.get("preview-next-image").handlers.get("click")();
  assert.equal(first.srcdoc, "");
  assert.equal(ui.evaluate("previewWindow.kind"), "video");
  assert.equal(ui.refs.get("preview-image-name").textContent, "a.mp4");
  assert.equal(ui.refs.get("preview-image-position").textContent, "2 / 2");
  assert.equal(ui.refs.get("preview-next-image").disabled, true);
  assert.equal(ui.evaluate("sandbox.openedItemId"), 2);
  assert.ok(!calls.some(({ command }) => command === "open_sandbox_preview"));
  ui.evaluate("resetSandbox()");
});

test("key loss clears the preview popup and recovery opens a fresh popup", async () => {
  const { ui, calls, change } = await recoveryFixture(false);
  const oldFrame = ui.refs.get("preview-content").children[0];
  change({ ...disconnectedKeyStatus, keyRevision: 2 });
  assert.equal(oldFrame.srcdoc, "");
  assert.equal(ui.refs.get("sandbox-inline-preview").open, false);
  assert.equal(ui.evaluate("sandbox.sessionId"), null);
  assert.doesNotMatch(ui.evaluate("JSON.stringify(sandbox.recovery)"), /second\.txt|preview 1/);
  change({ ...savedKeyStatus, keyRevision: 3 });
  await settle();
  assert.equal(ui.refs.get("sandbox-inline-preview").open, true);
  assert.equal(ui.evaluate("sandbox.sessionId"), "2");
  assert.equal(ui.evaluate("sandbox.openedItemId"), 1);
  assert.equal(calls.filter(({ command }) => command === "open_inline_sandbox_preview").length, 2);
  assert.ok(!calls.some(({ command }) => command === "open_sandbox_preview"));
  ui.evaluate("resetSandbox()");
});

test("a queued inline close event cannot dismiss a newly opened preview", async () => {
  const { ui } = await recoveryFixture(false);
  await ui.refs.get("preview-close").handlers.get("click")();
  await ui.evaluate("viewSandboxFile(sandbox.entries[0])");
  ui.events.get("sandbox-preview-closed")({ payload: { sessionId: "1", itemId: 1, inline: true } });
  assert.equal(ui.refs.get("sandbox-inline-preview").open, true);
  assert.equal(ui.evaluate("sandbox.openedItemId"), 0);
  assert.equal(ui.refs.get("preview-content").children.length, 1);
  ui.evaluate("resetSandbox()");
});

test("Open in new window remains an explicit file-menu action", async () => {
  const calls = [];
  const ui = fixture(async (command, args) => { calls.push({ command, args }); });
  ui.evaluate('sandbox.sessionId="1"; sandbox.items=[{id:0,name:"notes.txt",kind:"text"}]; indexSandboxFiles(); renderSandboxExplorer()');
  const file = ui.refs.get("sandbox-list").children[0].children[0];
  file.handlers.get("contextmenu")({ preventDefault() {}, clientX: 30, clientY: 30 });
  ui.refs.get("sandbox-context-menu").children[1].handlers.get("click")();
  await settle();
  assert.equal(calls[0].command, "open_sandbox_preview");
  assert.equal(calls[0].args.itemId, 0);
  assert.ok(!calls.some(({ command }) => command === "open_inline_sandbox_preview"));
  assert.equal(ui.evaluate("sandbox.openedInNewWindow"), true);
  ui.evaluate("resetSandbox()");
});

test("folder cards require double click while navigation shortcuts remain single click", () => {
  const ui = explorerFixture([{ id: 0, name: "Documents/notes.txt", kind: "text" }]);
  const folder = ui.refs.get("sandbox-list").children[0].children[0];
  folder.handlers.get("click")();
  assert.equal(ui.evaluate("sandbox.folder"), "");
  assert.equal(folder.attributes.get("aria-pressed"), "true");
  folder.handlers.get("dblclick")();
  assert.equal(ui.evaluate("sandbox.folder"), "Documents");
  ui.refs.get("sandbox-categories").children[0].handlers.get("click")();
  assert.equal(ui.evaluate("sandbox.category"), "text");
});

test("rebuilt file and navigation icons contain inline Lucide paths without external references", () => {
  const ui = explorerFixture([{ id: 0, name: "notes.txt", kind: "text" }]);
  for (let index = 0; index < 3; index++) {
    ui.evaluate('navigateSandbox("", "text"); renderSandboxExplorer()');
    const icon = ui.refs.get("sandbox-categories").children[0].children[0].innerHTML;
    assert.match(icon, /<svg[^>]*>[\s\S]*<path/);
    assert.doesNotMatch(icon, /<use|href=/);
    assert.equal(ui.refs.get("sandbox-list").children[0].children[0].children[0].innerHTML, icon);
  }
});

test("right click selects a file and offers working open, containing-folder, and properties options", () => {
  const ui = explorerFixture([{ id: 0, name: "Documents/notes.txt", kind: "text" }]);
  ui.evaluate('navigateSandbox("", "text")');
  const file = ui.refs.get("sandbox-list").children[0].children[0];
  let prevented = false;
  file.handlers.get("contextmenu")({ preventDefault() { prevented = true; }, clientX: 1090, clientY: 770 });
  assert.equal(prevented, true);
  assert.equal(file.attributes.get("aria-pressed"), "true");
  const menu = ui.refs.get("sandbox-context-menu");
  assert.equal(menu.hidden, false);
  assert.deepEqual(menu.children.map((b) => b.children[1].textContent), ["Open preview", "Open in new window", "Show containing folder", "Properties"]);
  assert.equal(menu.style.left, "872px");
  assert.equal(menu.style.top, "652px");
  menu.children[3].handlers.get("click")();
  assert.equal(menu.hidden, true);
  assert.equal(ui.refs.get("sandbox-properties").open, true);
  assert.equal(ui.refs.get("sandbox-property-name").textContent, "notes.txt");
  ui.refs.get("sandbox-properties").close();
  file.handlers.get("contextmenu")({ preventDefault() {}, clientX: 50, clientY: 50 });
  menu.children[2].handlers.get("click")();
  assert.equal(ui.evaluate("sandbox.folder"), "Documents");
  assert.equal(ui.evaluate("sandbox.selectedKey"), "file:0");
});

test("closing a native preview prevents it from reopening during later key recovery", async () => {
  const { ui, change, calls } = await recoveryFixture();
  ui.events.get("sandbox-preview-closed")({ payload: { sessionId: "1", itemId: 1 } });
  assert.equal(ui.evaluate("sandbox.openedItemId"), null);
  change({ ...disconnectedKeyStatus, keyRevision: 2 });
  change({ ...savedKeyStatus, keyRevision: 3 });
  await settle();
  assert.equal(calls.filter(({ command }) => command === "open_sandbox_preview").length, 1);
  ui.evaluate("resetSandbox()");
});

test("key loss events clear a native preview immediately instead of waiting for polling", async () => {
  const calls = [];
  const ui = fixture(async (command, args) => {
    calls.push({ command, args });
    if (command === "sandbox_preview_info") return { sessionId: "1", item: { id: 0, name: "Secret/report.txt", kind: "text" } };
    if (command === "read_sandbox_preview") return textPreview();
  }, "sandbox-preview");
  await ui.evaluate("initPrivatePreview()");
  assert.equal(ui.refs.get("preview-content").children.length, 1);
  ui.events.get("key-status-changed")({ payload: { sandboxAvailable: false } });
  assert.equal(ui.refs.get("preview-content").children.length, 0);
  assert.equal(ui.evaluate("document.title"), "Private preview - FileEncrypt");
  assert.equal(ui.evaluate("previewWindow.closed"), true);
  assert.equal(ui.timers.size, 0);
  const closed = calls.find(({ command }) => command === "close_sandbox_preview");
  assert.equal(closed.args.locked, true);
});

test("key protection clears entered secrets and waits for recovery-code acknowledgement before saving", async () => {
  const calls = [];
  const ui = fixture(async (command, args) => {
    calls.push({ command, args: { ...args } });
    if (command === "get_status") return savedKeyStatus;
    if (command === "prepare_key_protection") return { token: "setup-1", recoveryCode: "FE-R1-example", keyPath: savedKeyStatus.keyPath };
    if (command === "commit_key_protection") return { ...savedKeyStatus, keyRevision: 1 };
  });
  await ui.evaluate("init()");
  ui.evaluate("openKeyOptions()");
  ui.evaluate('document.getElementById("key-passphrase").value="current reference"');
  ui.refs.get("new-key-passphrase").value = "a long new reference";
  ui.refs.get("confirm-key-passphrase").value = "a long new reference";
  await ui.evaluate("prepareKeyProtection()");
  const prepared = calls.find(({ command }) => command === "prepare_key_protection");
  assert.equal(prepared.args.passphrase, "current reference");
  assert.equal(prepared.args.newPassphrase, "a long new reference");
  assert.equal(prepared.args.recoveryCode, null);
  for (const id of ["key-passphrase", "new-key-passphrase", "confirm-key-passphrase"]) assert.equal(ui.refs.get(id).value, "");
  assert.equal(ui.refs.get("new-recovery-code").value, "FE-R1-example");
  assert.equal(ui.refs.get("commit-key-protection").disabled, true);
  await ui.evaluate("commitKeyProtection()");
  assert.equal(calls.some(({ command }) => command === "commit_key_protection"), false);
  ui.refs.get("recovery-code-saved").checked = true;
  ui.refs.get("recovery-code-saved").handlers.get("change")();
  assert.equal(ui.refs.get("commit-key-protection").disabled, false);
  await ui.evaluate("commitKeyProtection()");
  assert.equal(ui.refs.get("new-recovery-code").value, "");
  assert.equal(ui.refs.get("access-recovery-result").hidden, true);
  assert.equal(ui.evaluate("keyProtection.token"), null);
  assert.equal(calls.find(({ command }) => command === "commit_key_protection").args.recoverySaved, true);
});

test("Key options preserves the closing panel while clearing secrets and cancelling setup immediately", async () => {
  for (const reopen of [false, true]) {
    const calls = [];
    const ui = fixture(async (command, args) => {
      calls.push({ command, args });
      if (command === "get_status") return savedKeyStatus;
    });
    await ui.evaluate("init()");
    ui.evaluate('openKeyOptions(); keyProtection.token="staged"; $("access-recovery-result").hidden=false; $("key-protection-status").textContent="Save your recovery code"');
    for (const id of ["key-text", "key-passphrase", "new-key-passphrase", "confirm-key-passphrase", "key-recovery-code", "new-recovery-code"]) ui.evaluate(`$("${id}")`).value = "secret";
    let finish;
    const finished = new Promise((resolve) => { finish = resolve; });
    const dialog = ui.refs.get("key-dialog");
    dialog.getAnimations = () => [{ transitionProperty: "transform", finished }];
    if (reopen) dialog.close = function () { this.open = false; };
    ui.refs.get("close-key-options").handlers.get("click")();
    assert.equal(ui.evaluate("keyProtection.token"), null);
    assert.equal(calls.find(({ command }) => command === "cancel_key_protection").args.token, "staged");
    for (const id of ["key-text", "key-passphrase", "new-key-passphrase", "confirm-key-passphrase", "key-recovery-code", "new-recovery-code"]) assert.equal(ui.refs.get(id).value, "");
    assert.equal(ui.refs.get("access-recovery-result").hidden, false);
    assert.equal(ui.refs.get("key-protection-status").textContent, "Save your recovery code");
    if (reopen) {
      ui.evaluate('openKeyOptions(); $("access-recovery-result").hidden=false; $("key-protection-status").textContent="New setup"');
      dialog.handlers.get("close")();
    }
    finish();
    await settle();
    assert.equal(ui.refs.get("access-recovery-result").hidden, !reopen);
    assert.equal(ui.refs.get("key-protection-status").textContent, reopen ? "New setup" : "");
  }
});

test("closing Key options cancels a prepared setup and clears its recovery code", async () => {
  const calls = [];
  const ui = fixture(async (command, args) => {
    calls.push({ command, args });
    if (command === "get_status") return savedKeyStatus;
    if (command === "prepare_key_protection") return { token: "cancel-me", recoveryCode: "FE-R1-example" };
  });
  await ui.evaluate("init()");
  ui.evaluate("openKeyOptions()");
  ui.refs.get("new-key-passphrase").value = "a long new reference";
  ui.refs.get("confirm-key-passphrase").value = "a long new reference";
  await ui.evaluate("prepareKeyProtection()");
  ui.refs.get("key-dialog").close();
  assert.equal(ui.refs.get("new-recovery-code").value, "");
  assert.equal(ui.evaluate("keyProtection.token"), null);
  assert.equal(calls.find(({ command }) => command === "cancel_key_protection").args.token, "cancel-me");
});

test("late protection setup cannot reveal a recovery code after closing its dialog", async () => {
  let finish;
  const calls = [];
  const ui = fixture(async (command, args) => {
    calls.push({ command, args });
    if (command === "get_status") return savedKeyStatus;
    if (command === "prepare_key_protection") return new Promise((resolve) => { finish = resolve; });
  });
  await ui.evaluate("init()");
  ui.evaluate("openKeyOptions()");
  ui.refs.get("new-key-passphrase").value = "a long new reference";
  ui.refs.get("confirm-key-passphrase").value = "a long new reference";
  const pending = ui.evaluate("prepareKeyProtection()");
  ui.refs.get("key-dialog").close();
  finish({ token: "late-setup", recoveryCode: "FE-R1-example" });
  await pending;
  assert.equal(ui.refs.get("new-recovery-code").value, "");
  assert.equal(ui.evaluate("keyProtection.token"), null);
  assert.equal(calls.find(({ command }) => command === "cancel_key_protection").args.token, "late-setup");
});

test("recovery submits the saved code and new reference while leaving emergency lock active", async () => {
  const calls = [];
  const locked = { ...savedKeyStatus, keyLoaded: false, emergencyLocked: true, keyRevision: 1 };
  const ui = fixture(async (command, args) => {
    calls.push({ command, args: { ...args } });
    if (command === "get_status") return locked;
    if (command === "prepare_key_protection") return { token: "recovery", recoveryCode: "FE-R1-replacement" };
    if (command === "commit_key_protection") return { ...locked, keyRevision: 2 };
  });
  await ui.evaluate("init()");
  ui.refs.get("choose-recovery-key").handlers.get("click")();
  ui.evaluate("openKeyOptions()");
  ui.refs.get("new-key-passphrase").value = "a long new reference";
  ui.refs.get("confirm-key-passphrase").value = "a long new reference";
  ui.refs.get("key-recovery-code").value = "FE-R1-saved";
  await ui.evaluate("prepareKeyProtection(true)");
  assert.equal(ui.refs.get("key-recovery-code").value, "");
  assert.equal(calls.find(({ command }) => command === "prepare_key_protection").args.recoveryCode, "FE-R1-saved");
  ui.refs.get("recovery-code-saved").checked = true;
  await ui.evaluate("commitKeyProtection()");
  assert.equal(ui.evaluate("state.emergencyLocked"), true);
  assert.equal(ui.evaluate("state.keyLoaded"), false);
  assert.match(ui.refs.get("key-protection-status").textContent, /unlock shortcut/);
});

test("routine status updates do not erase a reference being entered during emergency lock", async () => {
  const locked = { ...savedKeyStatus, keyLoaded: false, emergencyLocked: true, keyRevision: 1 };
  const ui = fixture(async (command) => command === "get_status" ? locked : undefined);
  await ui.evaluate("init()");
  ui.refs.get("key-passphrase").value = "typing my reference";
  ui.events.get("key-status-changed")({ payload: locked });
  assert.equal(ui.refs.get("key-passphrase").value, "typing my reference");
  ui.events.get("key-status-changed")({ payload: { ...locked, keyRevision: 2 } });
  assert.equal(ui.refs.get("key-passphrase").value, "");
});

test("failed protection publication preserves the displayed recovery code", async () => {
  const ui = fixture(async (command) => {
    if (command === "get_status") return savedKeyStatus;
    if (command === "prepare_key_protection") return { token: "uncertain", recoveryCode: "FE-R1-keep-this" };
    if (command === "commit_key_protection") throw "Key publication could not be verified. Keep the recovery code.";
  });
  await ui.evaluate("init()");
  ui.evaluate("openKeyOptions()");
  ui.refs.get("new-key-passphrase").value = "a long new reference";
  ui.refs.get("confirm-key-passphrase").value = "a long new reference";
  await ui.evaluate("prepareKeyProtection()");
  ui.refs.get("recovery-code-saved").checked = true;
  await ui.evaluate("commitKeyProtection()");
  assert.equal(ui.refs.get("new-recovery-code").value, "FE-R1-keep-this");
  assert.equal(ui.refs.get("access-recovery-result").hidden, false);
});

test("first launch requires a reference and saved recovery code before opening the workspace", async () => {
  const calls = [];
  const firstLaunch = { keyLoaded: false, keyPath: null, accessSetupRequired: true, accessSetupKeyPath: "C:/profile/workspace.key", keyRevision: 0 };
  const completed = { ...savedKeyStatus, keyPath: firstLaunch.accessSetupKeyPath, accessSetupRequired: false, keyRevision: 1 };
  const ui = fixture(async (command, args) => {
    calls.push({ command, args: { ...args } });
    if (command === "get_status") return firstLaunch;
    if (command === "prepare_first_run") return { token: "first-run", recoveryCode: "FE-R1-first", keyPath: firstLaunch.accessSetupKeyPath };
    if (command === "commit_key_protection") return completed;
  });
  await ui.evaluate("init()");
  assert.equal(ui.refs.get("key-dialog").open, true);
  assert.equal(ui.refs.get("key-dialog-heading").textContent, "Create your password");
  assert.equal(ui.refs.get("new-reference-label").textContent, "Password");
  assert.equal(ui.refs.get("confirm-reference-label").textContent, "Confirm password");
  assert.equal(ui.refs.get("current-reference-field").hidden, true);
  assert.equal(ui.refs.get("key-location-field").hidden, true);
  assert.equal(ui.refs.get("new-key-passphrase"), ui.evaluate("document.activeElement"));
  assert.equal(ui.refs.get("key-path").value, firstLaunch.accessSetupKeyPath);
  assert.equal(ui.refs.get("close-key-options").hidden, true);
  assert.equal(ui.refs.get("prepare-key-protection").disabled, false);
  assert.equal(ui.evaluate("selectionBlocked()"), true);
  let prevented = false;
  ui.refs.get("key-dialog").handlers.get("cancel")({ preventDefault() { prevented = true; } });
  assert.equal(prevented, true);
  ui.refs.get("key-dialog").close();
  assert.equal(ui.refs.get("key-dialog").open, true);
  ui.refs.get("new-key-passphrase").value = "first long reference";
  ui.refs.get("confirm-key-passphrase").value = "first long reference";
  await ui.evaluate("prepareKeyProtection()");
  assert.equal(ui.refs.get("key-dialog-heading").textContent, "Save your recovery code");
  assert.equal(ui.refs.get("access-fields").hidden, true);
  assert.equal(calls.find(({ command }) => command === "prepare_first_run").args.path, firstLaunch.accessSetupKeyPath);
  assert.equal(ui.refs.get("new-key-passphrase").value, "");
  await ui.evaluate("commitKeyProtection()");
  assert.equal(calls.some(({ command }) => command === "commit_key_protection"), false);
  ui.refs.get("recovery-code-saved").checked = true;
  await ui.evaluate("commitKeyProtection()");
  assert.equal(calls.find(({ command }) => command === "commit_key_protection").args.activationCode, "FE-R1-first");
  assert.equal(ui.evaluate("state.accessSetupRequired"), false);
  assert.equal(ui.evaluate("state.keyLoaded"), true);
  assert.equal(ui.refs.get("key-dialog").open, false);
  assert.equal(ui.refs.get("new-recovery-code").value, "");
});

test("slow password preparation shows activity and rejects duplicate submissions", async () => {
  let finish;
  let preparations = 0;
  const firstLaunch = { keyLoaded: false, accessSetupRequired: true, accessSetupKeyPath: "C:/profile/workspace.key", keyRevision: 0 };
  const ui = fixture(async (command) => {
    if (command === "get_status") return firstLaunch;
    if (command === "prepare_first_run") {
      preparations++;
      return new Promise((resolve) => { finish = resolve; });
    }
  });
  await ui.evaluate("init()");
  ui.refs.get("new-key-passphrase").value = "first long password";
  ui.refs.get("confirm-key-passphrase").value = "first long password";
  const pending = ui.evaluate("prepareKeyProtection()");
  assert.equal(ui.refs.get("key-protection-loading").hidden, false);
  assert.equal(ui.refs.get("key-protection-loading-title").textContent, "Preparing emergency access…");
  assert.equal(ui.refs.get("access-fields").hidden, true);
  assert.equal(ui.refs.get("prepare-key-protection").disabled, true);
  ui.events.get("key-status-changed")({ payload: firstLaunch });
  assert.equal(ui.refs.get("key-protection-loading").hidden, false);
  await ui.evaluate("prepareKeyProtection()");
  assert.equal(preparations, 1);
  finish({ token: "slow-setup", recoveryCode: "FE-R1-example" });
  await pending;
  assert.equal(ui.refs.get("key-protection-loading").hidden, true);
  assert.equal(ui.refs.get("access-recovery-result").hidden, false);
  assert.equal(ui.refs.get("new-recovery-code").value, "FE-R1-example");
});

test("password preparation failure removes activity and allows a retry", async () => {
  let fail;
  const firstLaunch = { keyLoaded: false, accessSetupRequired: true, accessSetupKeyPath: "C:/profile/workspace.key", keyRevision: 0 };
  const ui = fixture(async (command) => {
    if (command === "get_status") return firstLaunch;
    if (command === "prepare_first_run") return new Promise((resolve, reject) => { fail = reject; });
  });
  await ui.evaluate("init()");
  ui.refs.get("new-key-passphrase").value = "first long password";
  ui.refs.get("confirm-key-passphrase").value = "first long password";
  const pending = ui.evaluate("prepareKeyProtection()");
  fail("The selected key file is unavailable.");
  await pending;
  assert.equal(ui.refs.get("key-protection-loading").hidden, true);
  assert.equal(ui.refs.get("access-fields").hidden, false);
  assert.equal(ui.refs.get("prepare-key-protection").disabled, false);
  assert.equal(ui.refs.get("new-key-passphrase").disabled, false);
  assert.match(ui.refs.get("key-dialog-alert").textContent, /unavailable/);
  assert.equal(ui.evaluate("state.busy"), false);
});

test("slow or failed setup saving keeps the recovery code and prevents duplicate writes", async () => {
  let fail;
  let commits = 0;
  const ui = fixture(async (command) => {
    if (command === "get_status") return savedKeyStatus;
    if (command === "prepare_key_protection") return { token: "saving", recoveryCode: "FE-R1-keep-this" };
    if (command === "commit_key_protection") {
      commits++;
      return new Promise((resolve, reject) => { fail = reject; });
    }
  });
  await ui.evaluate("init()");
  ui.evaluate("openKeyOptions()");
  ui.refs.get("new-key-passphrase").value = "a long new reference";
  ui.refs.get("confirm-key-passphrase").value = "a long new reference";
  await ui.evaluate("prepareKeyProtection()");
  ui.refs.get("recovery-code-saved").checked = true;
  const pending = ui.evaluate("commitKeyProtection()");
  assert.equal(ui.refs.get("key-protection-loading").hidden, false);
  assert.equal(ui.refs.get("key-protection-loading-title").textContent, "Saving emergency access…");
  assert.equal(ui.refs.get("commit-key-protection").disabled, true);
  assert.equal(ui.refs.get("cancel-key-protection").disabled, true);
  assert.equal(ui.refs.get("recovery-code-saved").disabled, true);
  assert.equal(ui.refs.get("new-recovery-code").value, "FE-R1-keep-this");
  await ui.evaluate("commitKeyProtection()");
  assert.equal(commits, 1);
  fail("Key publication could not be verified. Keep the recovery code.");
  await pending;
  assert.equal(ui.refs.get("key-protection-loading").hidden, true);
  assert.equal(ui.refs.get("new-recovery-code").value, "FE-R1-keep-this");
  assert.equal(ui.refs.get("cancel-key-protection").disabled, false);
  assert.equal(ui.refs.get("recovery-code-saved").disabled, false);
});

test("existing dev users are prompted while completed profiles do not repeat first-launch setup", async () => {
  const existing = { ...savedKeyStatus, accessSetupRequired: true, accessSetupKeyPath: savedKeyStatus.keyPath };
  const ui = fixture(async (command) => command === "get_status" ? existing : undefined);
  await ui.evaluate("init()");
  assert.equal(ui.refs.get("key-dialog").open, true);
  assert.equal(ui.refs.get("key-path").readOnly, true);
  assert.equal(ui.refs.get("set-path").disabled, true);
  const completed = fixture(async (command) => command === "get_status" ? { ...savedKeyStatus, accessSetupRequired: false } : undefined);
  await completed.evaluate("init()");
  assert.notEqual(completed.refs.get("key-dialog").open, true);
  assert.equal(completed.evaluate("state.accessSetupRequired"), false);
});

test("routine first-launch status checks preserve the reference and chosen location", async () => {
  const firstLaunch = { keyLoaded: false, accessSetupRequired: true, accessSetupKeyPath: "C:/profile/workspace.key", keyRevision: 0 };
  const ui = fixture(async (command) => command === "get_status" ? firstLaunch : undefined);
  await ui.evaluate("init()");
  ui.refs.get("new-key-passphrase").value = "my first reference";
  ui.refs.get("first-run-key-path").value = "D:/my-key.key";
  ui.events.get("key-status-changed")({ payload: firstLaunch });
  assert.equal(ui.refs.get("new-key-passphrase").value, "my first reference");
  assert.equal(ui.refs.get("first-run-key-path").value, "D:/my-key.key");
});

test("setup file warnings explain preserved state without clearing edits or staged recovery", async () => {
  const firstLaunch = { ...savedKeyStatus, accessSetupRequired: true, accessSetupDisposition: "required", accessSetupWarning: "The existing setup marker could not be read. It has been preserved." };
  const ui = fixture(async (command) => {
    if (command === "get_status") return firstLaunch;
    if (command === "prepare_first_run") return { token: "warning-setup", recoveryCode: "FE-R1-preserve-this" };
  });
  await ui.evaluate("init()");
  assert.equal(ui.refs.get("access-setup-warning").hidden, false);
  assert.equal(ui.refs.get("access-setup-warning").textContent, firstLaunch.accessSetupWarning);
  ui.refs.get("key-passphrase").value = "current emergency password";
  ui.refs.get("new-key-passphrase").value = ui.refs.get("confirm-key-passphrase").value = "new emergency password";
  ui.refs.get("first-run-key-path").value = "D:/chosen-key.key";
  ui.events.get("key-status-changed")({ payload: { ...firstLaunch, accessSetupWarning: "The saved verifier is corrupt and has been preserved." } });
  assert.equal(ui.refs.get("key-passphrase").value, "current emergency password");
  assert.equal(ui.refs.get("new-key-passphrase").value, "new emergency password");
  assert.equal(ui.refs.get("confirm-key-passphrase").value, "new emergency password");
  assert.equal(ui.refs.get("first-run-key-path").value, "D:/chosen-key.key");
  await ui.evaluate("prepareKeyProtection()");
  ui.refs.get("recovery-code-saved").checked = true;
  ui.events.get("key-status-changed")({ payload: { ...firstLaunch, accessSetupDisposition: "partlyCommitted" } });
  assert.equal(ui.refs.get("new-recovery-code").value, "FE-R1-preserve-this");
  assert.equal(ui.refs.get("recovery-code-saved").checked, true);
  assert.match(ui.refs.get("key-protection-status").textContent, /partly saved/);
  ui.events.get("key-status-changed")({ payload: { ...firstLaunch, accessSetupWarning: null } });
  assert.equal(ui.refs.get("access-setup-warning").hidden, true);
  assert.equal(ui.refs.get("access-setup-warning").textContent, "");
  assert.equal(ui.refs.get("new-recovery-code").value, "FE-R1-preserve-this");
});

test("legacy setup exposes the current credential and allows a distinct new password", async () => {
  const firstLaunch = { ...savedKeyStatus, accessSetupRequired: true, accessSetupRequiresCurrentReference: true };
  const ui = fixture(async (command) => command === "get_status" ? firstLaunch : undefined);
  await ui.evaluate("init()");
  assert.equal(ui.refs.get("current-reference-field").hidden, false);
  assert.match(ui.refs.get("new-reference-hint").textContent, /current password above/);
  assert.equal(ui.refs.get("new-reference-label").textContent, "New password");
  assert.equal(ui.refs.get("key-location-field").hidden, true);
  assert.equal(ui.refs.get("first-run-location").hidden, true);
  assert.equal(ui.refs.get("key-dialog-heading").textContent, "Update emergency access");
});

test("recovery-only legacy setup guides entry of a new password and the saved code", async () => {
  let prepared;
  const legacy = { ...savedKeyStatus, keyLoaded: false, accessSetupRequired: true, accessSetupRequiresCurrentReference: true };
  const ui = fixture(async (command, args) => {
    if (command === "get_status") return legacy;
    if (command === "prepare_first_run") { prepared = { ...args }; return { token: "recovered-migration", recoveryCode: "FE-R1-replacement", migrationBackupPath: "D:/original-key-backup.key" }; }
  });
  await ui.evaluate("init()");
  ui.refs.get("access-recovery").open = true;
  ui.refs.get("access-recovery").handlers.get("toggle")();
  assert.equal(ui.refs.get("new-reference-label").textContent, "New password");
  assert.equal(ui.refs.get("prepare-key-protection").hidden, true);
  assert.equal(ui.refs.get("recover-key-protection").textContent, "Set new emergency password");
  assert.equal(ui.refs.get("confirm-reference-label").textContent, "Confirm new password");
  ui.refs.get("new-key-passphrase").value = "a new emergency password";
  ui.refs.get("confirm-key-passphrase").value = "a new emergency password";
  ui.refs.get("key-recovery-code").value = "FE-R1-previous";
  await ui.evaluate("prepareKeyProtection(true)");
  assert.equal(prepared.passphrase, "");
  assert.equal(prepared.newPassphrase, "a new emergency password");
  assert.equal(prepared.recoveryCode, "FE-R1-previous");
  assert.match(ui.refs.get("key-protection-status").textContent, /exact backup at D:\/original-key-backup.key/);
  assert.equal(ui.refs.get("key-dialog-heading").textContent, "Save your recovery code");
});

test("recovery validation identifies missing new-password fields without losing the saved code", async () => {
  const calls = [];
  const legacy = { ...savedKeyStatus, keyLoaded: false, accessSetupRequired: true, accessSetupRequiresCurrentReference: true };
  const ui = fixture(async (command, args) => {
    if (command === "get_status") return legacy;
    if (command === "prepare_first_run") { calls.push({ ...args }); return { token: "recovered", recoveryCode: "FE-R1-replacement" }; }
  });
  await ui.evaluate("init()");
  ui.refs.get("access-recovery").open = true;
  ui.refs.get("access-recovery").handlers.get("toggle")();
  assert.equal(ui.refs.get("key-recovery-code"), ui.evaluate("document.activeElement"));
  assert.equal(ui.refs.get("key-dialog-alert").hidden, true);
  await ui.refs.get("recover-key-protection").handlers.get("click")();
  assert.equal(ui.refs.get("key-dialog-alert").textContent, "Enter your saved recovery code.");
  ui.refs.get("key-recovery-code").value = "FE-R1-saved";
  await ui.refs.get("recover-key-protection").handlers.get("click")();
  assert.match(ui.refs.get("key-dialog-alert").textContent, /Choose a new emergency password/);
  assert.equal(ui.refs.get("new-key-passphrase"), ui.evaluate("document.activeElement"));
  assert.equal(ui.refs.get("key-recovery-code").value, "FE-R1-saved");
  ui.refs.get("new-key-passphrase").value = "my new emergency password";
  await ui.refs.get("recover-key-protection").handlers.get("click")();
  assert.equal(ui.refs.get("key-dialog-alert").textContent, "Enter the same new password in Confirm new password.");
  assert.equal(ui.refs.get("confirm-key-passphrase"), ui.evaluate("document.activeElement"));
  assert.equal(ui.refs.get("new-key-passphrase").value, "my new emergency password");
  assert.equal(ui.refs.get("key-recovery-code").value, "FE-R1-saved");
  assert.equal(calls.length, 0);
  ui.refs.get("confirm-key-passphrase").value = "my new emergency password";
  await ui.refs.get("recover-key-protection").handlers.get("click")();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].passphrase, "");
  assert.equal(calls[0].recoveryCode, "FE-R1-saved");
  assert.equal(ui.refs.get("new-recovery-code").value, "FE-R1-replacement");
});

test("ordinary key actions never use the emergency reference to protect or load a file key", async () => {
  const calls = [];
  const ui = fixture(async (command, args) => {
    calls.push({ command, args });
    if (command === "get_status" || ["generate_key", "load_key", "browse_key"].includes(command)) return savedKeyStatus;
  });
  await ui.evaluate("init()");
  for (const [button, command] of [["generate", "generate_key"], ["load", "load_key"], ["browse-load", "browse_key"]]) {
    ui.evaluate("openKeyOptions()");
    ui.refs.get("key-passphrase").value = "my emergency password";
    ui.refs.get(button).handlers.get("click")();
    await settle();
    assert.equal(calls.find((call) => call.command === command).args?.passphrase, undefined);
  }
});

test("a protected backup prompts for its own passphrase and retries the chosen path", async () => {
  const calls = [];
  const backup = "C:/vault/protected.key";
  const ui = fixture(async (command, args) => {
    if (command === "get_status") return savedKeyStatus;
    if (command === "restore_selected_files") return { paths: [], roots: {} };
    if (command === "browse_key") return { passphrasePath: backup };
    if (command === "load_key") {
      calls.push({ ...args });
      if (!args.passphrase) return { passphrasePath: backup };
      if (args.passphrase !== "backup-credential") throw new Error("Incorrect key file passphrase");
      return { ...savedKeyStatus, keyPath: backup };
    }
  });
  await ui.evaluate("init()");
  await ui.refs.get("browse-load").handlers.get("click")();
  assert.equal(ui.refs.get("key-dialog").open, true);
  assert.equal(ui.refs.get("key-path").value, backup);
  assert.equal(ui.refs.get("key-file-passphrase-field").hidden, false);
  const field = ui.refs.get("key-file-passphrase");
  field.value = "mistyped";
  await ui.refs.get("load").handlers.get("click")();
  assert.equal(field.value, "");
  assert.equal(ui.refs.get("key-file-passphrase-field").hidden, false);
  field.value = "backup-credential";
  await ui.refs.get("load").handlers.get("click")();
  assert.deepEqual(calls, [
    { path: backup, passphrase: "mistyped" },
    { path: backup, passphrase: "backup-credential" },
  ]);
  assert.equal(ui.refs.get("key-file-passphrase-field").hidden, true);
  assert.equal(field.value, "");
});

test("legacy recovery while locked uses first setup without a second password", async () => {
  let prepared;
  const locked = { ...savedKeyStatus, keyLoaded: false, emergencyLocked: true, accessSetupRequired: true, accessSetupRequiresCurrentReference: true };
  const ui = fixture(async (command, args) => {
    if (command === "get_status") return locked;
    if (command === "prepare_first_run") { prepared = { ...args }; return { token: "migration", recoveryCode: "replacement" }; }
  });
  await ui.evaluate("init()");
  ui.evaluate("openKeyOptions()");
  ui.refs.get("new-key-passphrase").value = "a new emergency password";
  ui.refs.get("confirm-key-passphrase").value = "a new emergency password";
  ui.refs.get("key-recovery-code").value = "FE-R1-legacy-code";
  await ui.evaluate("prepareKeyProtection(true)");
  assert.equal(prepared.path, savedKeyStatus.keyPath);
  assert.equal(prepared.passphrase, "");
  assert.equal(prepared.recoveryCode, "FE-R1-legacy-code");
  assert.equal(ui.evaluate("state.emergencyLocked"), true);
});

test("a password mismatch keeps first-launch input available to correct without submitting", async () => {
  const calls = [];
  const firstLaunch = { keyLoaded: false, accessSetupRequired: true, accessSetupKeyPath: "C:/profile/workspace.key" };
  const ui = fixture(async (command) => { calls.push(command); if (command === "get_status") return firstLaunch; });
  await ui.evaluate("init()");
  ui.refs.get("new-key-passphrase").value = "first long password";
  ui.refs.get("confirm-key-passphrase").value = "different password";
  await ui.evaluate("prepareKeyProtection()");
  assert.equal(calls.includes("prepare_first_run"), false);
  assert.equal(ui.refs.get("new-key-passphrase").value, "first long password");
  assert.equal(ui.refs.get("confirm-key-passphrase").value, "different password");
  assert.match(ui.refs.get("key-dialog-alert").textContent, /matching passwords/);
  assert.equal(ui.refs.get("key-dialog").open, true);
});

test("manually closing a preview does not request key recovery", async () => {
  const calls = [];
  const ui = fixture(async (command, args) => {
    calls.push({ command, args });
    if (command === "sandbox_preview_info") return { sessionId: "1", item: { id: 0, name: "report.txt", kind: "text" } };
    if (command === "read_sandbox_preview") return textPreview();
  }, "sandbox-preview");
  await ui.evaluate("initPrivatePreview()");
  await ui.evaluate("closePrivatePreview()");
  const closed = calls.find(({ command }) => command === "close_sandbox_preview");
  assert.equal(closed.args.locked, false);
  assert.equal(ui.refs.get("preview-content").children.length, 0);
  assert.equal(ui.timers.size, 0);
});

test("selection identity merges Windows aliases while preserving distinct Unix case", async () => {
  const requests = [];
  const ui = fixture(async (command, args) => {
    if (command === "verify_selected_files") { requests.push([...args.paths]); return args.paths.map((input) => ({ input, state: "verified" })); }
  }, "main", true);
  ui.context.aliases = ["C:\\Vault\\SECRET.fenc", "c:/vault/secret.fenc", "\\\\?\\C:\\VAULT\\secret.fenc", "\\\\Server\\Share\\one.txt", "\\\\?\\UNC\\server\\share\\ONE.txt", "/tmp/A.txt", "/tmp/a.txt"];
  ui.evaluate('state.keyLoaded=true; fileVerification.ready=true; addSelectedFiles({paths:aliases,roots:{[aliases[1]]:"c:/vault"}})');
  await settle();
  assert.equal(ui.evaluate("state.files.length"), 4);
  assert.equal(ui.evaluate('state.folderRoots.get(aliases[0])'), "c:/vault");
  const rendered = ui.count();
  ui.evaluate('addSelectedFiles([aliases[1],aliases[2]])');
  await settle();
  assert.equal(requests.length, 1, "Duplicate additions retain authenticated and in-flight results");
  assert.equal(ui.count(), rendered);
  fileRemove(ui.refs.get("file-list").children[0]).handlers.get("click")();
  assert.equal(ui.evaluate('state.fileSet.has(pathIdentity(aliases[2]))'), false);
});

test("complete rotation selects and persists outputs while keeping plaintext out of rotation", async () => {
  const saves = [];
  let rotated;
  const ui = fixture(async (command, args) => {
    if (command === "get_status") return { ...savedKeyStatus, keyRevision: 1 };
    if (command === "restore_selected_files") return { paths: [], roots: {} };
    if (command === "remember_selected_files") saves.push(JSON.parse(JSON.stringify(args.selection)));
    if (command === "rotate_key") {
      rotated = [...args.paths];
      return { results: [{ input: "c:/old/ONE.fenc", output: "D:/new/one.fenc", ok: true }, { input: "C:/old/two.fenc", output: "D:/new/two.fenc", ok: true }], status: { ...savedKeyStatus, keyRevision: 2, fingerprint: "new-key" } };
    }
  });
  await ui.evaluate("init()");
  ui.evaluate('addSelectedFiles({paths:["C:/old/one.fenc","C:/old/two.fenc","C:/old/plain.txt"],roots:{"C:/old/one.fenc":"C:/old"}})');
  await ui.refs.get("rotate-key").handlers.get("click")();
  await ui.evaluate("flushSelectedFiles()");
  assert.deepEqual(rotated, ["C:/old/one.fenc", "C:/old/two.fenc"]);
  assert.deepEqual(JSON.parse(ui.evaluate("JSON.stringify(state.files)")).sort(), ["C:/old/plain.txt", "D:/new/one.fenc", "D:/new/two.fenc"]);
  assert.equal(ui.evaluate("state.folderRoots.size"), 0);
  assert.deepEqual(saves.at(-1).paths.sort(), ["C:/old/plain.txt", "D:/new/one.fenc", "D:/new/two.fenc"]);
  assert.deepEqual(saves.at(-1).roots, {});
});

test("cancelled or unactivated rotation keeps old-key inputs even if every returned output succeeded", async () => {
  for (const notice of ["Rotation was incomplete.", "The new key could not be activated."]) {
    const ui = fixture(async (command) => {
      if (command === "get_status") return savedKeyStatus;
      if (command === "restore_selected_files") return { paths: [], roots: {} };
      if (command === "rotate_key") return { results: [{ input: "C:/first.fenc", output: "D:/new/first.fenc", ok: true }], status: savedKeyStatus, notice };
    });
    await ui.evaluate("init()");
    ui.evaluate('addSelectedFiles(["C:/first.fenc","C:/second.fenc"])');
    await ui.refs.get("rotate-key").handlers.get("click")();
    assert.equal(ui.evaluate("JSON.stringify(state.files)"), '["C:/first.fenc","C:/second.fenc"]');
  }
});

test("main selection classifies ordinary and unavailable ZIPs without treating them as damaged ciphertext", async () => {
  let available = false;
  const checks = [];
  const ui = fixture(async (command, args) => {
    if (command === "get_status") return savedKeyStatus;
    if (command === "restore_selected_files") return { paths: [], roots: {} };
    if (command === "classify_file_picker_archives") return args.paths.map((input) => ({ input, state: input.includes("ordinary") ? "unrecognized" : available ? "recognized" : "unavailable", error: available ? null : "Device unavailable" }));
    if (command === "verify_selected_files") { checks.push([...args.paths]); return args.paths.map((input) => ({ input, state: "verified" })); }
  }, "main", true, true, true);
  await ui.evaluate("init()");
  ui.evaluate('addSelectedFiles(["C:/ordinary.zip"])');
  await settle();
  assert.equal(checks.length, 0);
  assert.equal(ui.refs.get("encrypt").textContent, "Encrypt file");
  assert.match(ui.refs.get("action-hint").textContent, /1 file ready to encrypt/);
  ui.evaluate('addSelectedFiles(["C:/bundle.zip"])');
  await settle();
  assert.equal(checks.length, 0);
  assert.match(ui.refs.get("action-hint").textContent, /could not be inspected/);
  assert.doesNotMatch(ui.refs.get("action-hint").textContent, /failed verification/);
  available = true;
  const retry = ui.evaluate('fileVerification.labels.get("C:/bundle.zip").retryCheck');
  assert.equal(retry.hidden, false);
  retry.handlers.get("click")();
  await settle();
  assert.deepEqual(checks, [["C:/bundle.zip"]]);
  assert.match(ui.refs.get("action-hint").textContent, /1 file verified/);
});

test("unavailable archives remain visible in the encrypted picker and refresh retries them", async () => {
  let available = false;
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", [pickerEntry("C:/vault/bundle.zip")]);
    if (command === "classify_file_picker_archives") return args.paths.map((input) => ({ input, state: available ? "recognized" : "unavailable", error: available ? null : "Sharing violation" }));
  });
  ui.evaluate('filePicker.init(); filePicker.open("files")');
  await settle();
  ui.refs.get("picker-encrypted-only").checked = true;
  ui.refs.get("picker-encrypted-only").handlers.get("change")();
  await settle();
  assert.match(pickerButton(ui, "C:/vault/bundle.zip").title, /Sharing violation/);
  assert.match(pickerButton(ui, "C:/vault/bundle.zip").children[2].textContent, /Refresh to retry/);
  available = true;
  await ui.refs.get("picker-refresh").handlers.get("click")();
  await settle();
  assert.equal(pickerButton(ui, "C:/vault/bundle.zip").children[3].textContent, "Encrypted ZIP");
});

test("failed selection persistence stays dirty and retries with a fresh revision", async () => {
  const revisions = [];
  const ui = fixture(async (command, args) => {
    if (command === "remember_selected_files") { revisions.push(args.revision); if (revisions.length === 1) throw new Error("Disk full"); }
  });
  ui.evaluate('addSelectedFiles(["C:/one.txt"])');
  const first = await ui.evaluate("flushSelectedFiles()");
  assert.equal(first.ok, false);
  assert.equal(ui.evaluate("savedSelection.dirty"), true);
  assert.equal(ui.timers.size, 0, "Do not loop automatically against an unavailable destination");
  const second = await ui.evaluate("flushSelectedFiles()");
  assert.equal(second.ok, true);
  assert.ok(revisions[1] > revisions[0]);
  assert.equal(ui.evaluate("savedSelection.dirty"), false);
});

test("selection saves after a frontend reload stay newer than earlier saves", async () => {
  const saves = [];
  let generation = 0;
  const invoke = async (command, { generation: page, revision, selection } = {}) => {
    if (command !== "remember_selected_files") return;
    if (page !== generation) throw new Error("The file selection session has changed.");
    saves.push([page, revision, [...selection.paths]]);
  };
  const before = fixture(invoke);
  before.context.testBeginSelectionSession = () => ++generation;
  before.evaluate('addSelectedFiles(["C:/one.txt"]); addSelectedFiles(["C:/two.txt"])');
  assert.equal((await before.evaluate("flushSelectedFiles()")).ok, true);

  const reloaded = fixture(invoke);
  reloaded.context.testBeginSelectionSession = () => ++generation;
  await reloaded.evaluate("init()");
  reloaded.evaluate('addSelectedFiles(["C:/new.txt"])');
  assert.equal((await reloaded.evaluate("flushSelectedFiles()")).ok, true);

  before.evaluate('addSelectedFiles(["C:/late.txt"])');
  assert.equal((await before.evaluate("flushSelectedFiles()")).ok, false);
  assert.deepEqual(saves, [[1, 2, ["C:/one.txt", "C:/two.txt"]], [2, 1, ["C:/new.txt"]]]);
});

test("close-time save failure preserves the window, and retry waits for worker cleanup", async () => {
  let closing, finishCleanup, failSave = true;
  let destroyed = false, prepares = 0;
  const ui = fixture(async (command) => {
    if (command === "get_status") return savedKeyStatus;
    if (command === "restore_selected_files") return { paths: [], roots: {} };
    if (command === "remember_selected_files" && failSave) throw new Error("Permission denied");
    if (command === "prepare_shutdown") { prepares++; return new Promise((resolve) => { finishCleanup = resolve; }); }
  });
  ui.context.currentWindow = { async onCloseRequested(callback) { closing = callback; }, async destroy() { destroyed = true; } };
  ui.evaluate('window.__TAURI__.window={getCurrentWindow:()=>currentWindow}');
  await ui.evaluate("init()");
  ui.evaluate('addSelectedFiles(["C:/one.txt"])');
  await closing({ preventDefault() {} });
  assert.equal(destroyed, false);
  assert.equal(prepares, 0);
  assert.equal(ui.refs.get("selection-save-dialog").open, true);
  failSave = false;
  const retrying = ui.refs.get("retry-selection-save").handlers.get("click")();
  await settle();
  assert.equal(prepares, 1);
  assert.equal(destroyed, false);
  assert.equal(ui.refs.get("add-files").disabled, true);
  finishCleanup();
  await retrying;
  assert.equal(destroyed, true);
});

test("keyboard removal keeps focus on an adjacent file across page boundaries", () => {
  const ui = fixture();
  ui.evaluate('addSelectedFiles(Array.from({length:101},(_,i)=>`C:/file-${i}.txt`))');
  ui.refs.get("file-pages").children[2].handlers.get("click")();
  const remove = fileRemove(ui.refs.get("file-list").children[0]);
  remove.focus(); remove.handlers.get("click")();
  assert.equal(ui.evaluate("document.activeElement.selectionPath"), "c:/file-99.txt");
  assert.equal(ui.evaluate('pagedLists.get("file-list").page'), 0);
  ui.evaluate('state.files=[state.files[0]]; state.fileSet=new Set(state.files.map(pathIdentity)); renderFiles()');
  const last = fileRemove(ui.refs.get("file-list").children[0]);
  last.focus(); last.handlers.get("click")();
  assert.equal(ui.evaluate("document.activeElement === document.getElementById('add-files')"), true);
});

test("new reports reset pagination and page changes reset inner scroll", () => {
  const ui = fixture();
  ui.evaluate('renderResults(Array.from({length:150},(_,i)=>({input:String(i),ok:true,message:"Done"})))');
  ui.refs.get("results").scrollTop = 900;
  ui.refs.get("result-pages").children[2].handlers.get("click")();
  assert.equal(ui.refs.get("results").scrollTop, 0);
  ui.evaluate('renderResults(Array.from({length:130},(_,i)=>({input:"new-"+i,ok:true,message:"Done"})))');
  assert.equal(ui.evaluate('pagedLists.get("results").page'), 0);
});

test("show containing folder reveals a later-page item by identity", () => {
  const ui = explorerFixture(Array.from({ length: 103 }, (_, id) => ({ id, name: `Folder/file-${String(id).padStart(3,"0")}.txt`, kind: "text" })));
  ui.evaluate('revealSandboxEntry(sandbox.entries.find((entry)=>entry.id===102))');
  assert.equal(ui.evaluate('pagedLists.get("sandbox-list").page'), 2);
  assert.equal(ui.evaluate("document.activeElement.sandboxItemId"), 102);
  assert.equal(ui.evaluate("sandbox.currentItemId"), 102);
});

test("non-image enlargement and theme messages preserve the active opaque frame", async () => {
  const ui = fixture(async (command) => {
    if (command === "sandbox_preview_info") return { sessionId: "1", item: { id: 0, name: "report.txt", kind: "text" } };
    if (command === "read_sandbox_preview") return textPreview();
  }, "sandbox-preview");
  await ui.evaluate("initPrivatePreview()");
  const frame = ui.refs.get("preview-content").children[0];
  ui.evaluate("resizePrivatePreview(2)");
  assert.equal(frame.contentWindow.messages.at(-1).type, "size");
  assert.equal(frame.contentWindow.messages.at(-1).value, 2);
  ui.evaluate('document.documentElement.dataset.theme="dark"; syncPrivatePreviewTheme()');
  assert.equal(frame.contentWindow.messages.at(-1).theme, "dark");
  assert.equal(ui.refs.get("preview-content").children[0], frame);
  const count = frame.contentWindow.messages.length;
  ui.evaluate('document.documentElement.dataset.theme="hostile"; syncPrivatePreviewTheme(); resizePrivatePreview(9)');
  assert.equal(frame.contentWindow.messages.length, count);
  ui.context.activeFrame = frame;
  ui.evaluate('handlePrivatePreviewMessage({source:activeFrame.contentWindow,origin:"null",data:{channel:"fileencrypt-preview",type:"size",value:1.25}})');
  assert.equal(ui.evaluate("previewWindow.controlSize"), 1.25);
  ui.documentHandlers.get("keydown")({ key: "0", ctrlKey: true, preventDefault() {} });
  assert.equal(ui.evaluate("previewWindow.controlSize"), 1);
});

test("automatic verification defers oversized work without repeated background retries", async () => {
  let calls = 0;
  const ui = fixture(async (command, args) => {
    if (command === "verify_selected_files") { calls++; return args.paths.map((input) => ({ input, state: "deferred", message: "Open file actions and choose Finish check." })); }
  }, "main", true);
  ui.evaluate('state.keyLoaded=true; fileVerification.ready=true; addSelectedFiles(["C:/large.fenc"])');
  await settle();
  ui.evaluate("startAutomaticVerification()");
  await settle();
  assert.equal(calls, 1);
  assert.match(ui.refs.get("action-hint").textContent, /automatic verification budget/);
  assert.match(ui.refs.get("file-list").children[0].children[0].children[0].children[0].className, /is-deferred/);
});

test("a deferred file can finish its check from its menu without checking unrelated files or deleting originals", async () => {
  const requests = [];
  const ui = fixture(async (command, args) => {
    if (command === "preview_job") {
      requests.push(JSON.parse(JSON.stringify(args.request)));
      return { canRun: true, items: [{ input: "C:/large.fenc", output: "Verification only" }], warnings: [], totalBytes: 300000000 };
    }
  });
  ui.evaluate('state.keyLoaded=true; addSelectedFiles(["C:/large.fenc","C:/other.fenc"]); fileVerification.entries.set("C:/large.fenc",{state:"deferred"}); fileVerification.entries.set("C:/other.fenc",{state:"verified"}); updateFileVerification("C:/large.fenc"); updateFileVerification("C:/other.fenc"); $("review-first").checked=true; $("overwrite").checked=true; $("remove-original").checked=true');
  const retry = ui.evaluate('fileVerification.labels.get("C:/large.fenc").retryCheck');
  assert.equal(retry.hidden, false);
  assert.equal(retry.children[1].textContent, "Finish check");
  assert.equal(ui.evaluate('fileVerification.labels.get("C:/other.fenc").retryCheck.hidden'), true);
  await retry.handlers.get("click")();
  assert.equal(requests.length, 1);
  assert.deepEqual(requests[0].paths, ["C:/large.fenc"]);
  assert.equal(requests[0].operation, "verify");
  assert.equal(requests[0].overwrite, false);
  assert.equal(requests[0].removeOriginal, false);
  ui.evaluate('state.fileSet.delete(pathIdentity("C:/large.fenc"))');
  await retry.handlers.get("click")();
  assert.equal(requests.length, 1);
});

test("a failed file retries its automatic check from the menu and hides the retry after success", async () => {
  const requests = [];
  const ui = fixture(async (command, args) => {
    if (command === "verify_selected_files") {
      requests.push([...args.paths]);
      return args.paths.map(input => ({ input, state: "verified", complete: true }));
    }
  }, "main", true);
  ui.evaluate('state.keyLoaded=true; addSelectedFiles(["C:/retry.fenc","C:/other.fenc"]); fileVerification.entries.set("C:/retry.fenc",{state:"failed"}); fileVerification.entries.set("C:/other.fenc",{state:"verified"}); updateFileVerification("C:/retry.fenc"); updateFileVerification("C:/other.fenc"); fileVerification.ready=true');
  const retry = ui.evaluate('fileVerification.labels.get("C:/retry.fenc").retryCheck');
  assert.equal(retry.hidden, false);
  assert.equal(retry.children[1].textContent, "Retry check");
  await retry.handlers.get("click")();
  await settle();
  assert.deepEqual(requests, [["C:/retry.fenc"]]);
  assert.equal(retry.hidden, true);
});

test("update installation uses the displayed version and cancellation ends before installation", async () => {
  let finishInstall, installedArgs, cancels = 0;
  const ui = fixture(async (command, args) => {
    if (command === "get_status") return { ...savedKeyStatus, updatesConfigured: true };
    if (command === "restore_selected_files") return { paths: [], roots: {} };
    if (command === "check_for_updates") return { version: "2.0.0" };
    if (command === "install_update") { installedArgs = args; return new Promise((resolve) => { finishInstall = resolve; }); }
    if (command === "cancel_update") cancels++;
  });
  await ui.evaluate("init()");
  await ui.refs.get("check-update").handlers.get("click")();
  const installation = ui.refs.get("install-update").handlers.get("click")();
  await settle();
  assert.equal(installedArgs.expectedVersion, "2.0.0");
  ui.events.get("update-progress")({ payload: { stage: "downloading", downloaded: 50, total: 100 } });
  assert.match(ui.refs.get("update-status").textContent, /50%/);
  assert.equal(ui.refs.get("cancel-update").hidden, false);
  await ui.refs.get("cancel-update").handlers.get("click")();
  assert.equal(cancels, 1);
  ui.events.get("update-progress")({ payload: { stage: "preparing" } });
  assert.match(ui.refs.get("update-status").textContent, /waiting for file cleanup/);
  assert.equal(ui.refs.get("cancel-update").hidden, true);
  ui.events.get("update-progress")({ payload: { stage: "installing" } });
  assert.equal(ui.refs.get("update-status").textContent, "Installing update…");
  assert.equal(ui.refs.get("cancel-update").hidden, true);
  await ui.refs.get("cancel-update").handlers.get("click")();
  assert.equal(cancels, 1);
  finishInstall("Installed");
  await installation;
  assert.equal(ui.refs.get("check-update").disabled, false);
});

test("an update can be downloaded for later without installing or clearing the key", async () => {
  const commands = [];
  const ui = fixture(async (command, args) => {
    commands.push({ command, args });
    if (command === "get_status") return { ...savedKeyStatus, updatesConfigured: true };
    if (command === "restore_selected_files") return { paths: [], roots: {} };
    if (command === "check_for_updates") return { version: "2.0.0", downloaded: false };
    if (command === "download_update") return { version: "2.0.0", downloaded: true };
  });
  await ui.evaluate("init()");
  await ui.refs.get("check-update").handlers.get("click")();
  assert.equal(ui.refs.get("download-update").hidden, false);
  await ui.refs.get("download-update").handlers.get("click")();
  assert.equal(commands.find(({ command }) => command === "download_update").args.expectedVersion, "2.0.0");
  assert.equal(commands.some(({ command }) => command === "install_update" || command === "prepare_shutdown"), false);
  assert.equal(ui.evaluate("state.keyLoaded"), true);
  assert.equal(ui.refs.get("download-update").hidden, true);
  assert.equal(ui.refs.get("install-update").textContent, "Install downloaded update");
  assert.match(ui.refs.get("update-status").textContent, /even offline/);
});

test("a cached update is offered after launch and installs without checking the network", async () => {
  const commands = [];
  const ui = fixture(async (command, args) => {
    commands.push({ command, args });
    if (command === "get_status") return { ...savedKeyStatus, updatesConfigured: true };
    if (command === "restore_selected_files") return { paths: [], roots: {} };
    if (command === "get_downloaded_update") return { version: "2.0.0", downloaded: true, notes: "Saved notes" };
    if (command === "check_for_updates" || command === "download_update") throw new Error("Offline");
    if (command === "install_update") return "Installed version 2.0.0. Restart FileEncrypt to use it.";
  });
  await ui.evaluate("init()");
  assert.equal(ui.refs.get("install-update").hidden, false);
  assert.match(ui.refs.get("update-status").textContent, /Saved notes/);
  await ui.refs.get("install-update").handlers.get("click")();
  assert.equal(commands.find(({ command }) => command === "install_update").args.expectedVersion, "2.0.0");
  assert.equal(commands.some(({ command }) => command === "check_for_updates" || command === "download_update"), false);
  assert.equal(ui.refs.get("install-update").hidden, true);
});

test("update installation waits for pending selection saving and stops if saving fails", async () => {
  for (const fail of [false, true]) {
    let finishSave, installs = 0;
    const ui = fixture(async (command) => {
      if (command === "get_status") return { ...savedKeyStatus, updatesConfigured: true };
      if (command === "restore_selected_files") return { paths: [], roots: {} };
      if (command === "get_downloaded_update") return { version: "2.0.0", downloaded: true };
      if (command === "remember_selected_files") return new Promise((resolve, reject) => {
        finishSave = () => fail ? reject(new Error("Storage unavailable")) : resolve();
      });
      if (command === "install_update") { installs++; return "Installed"; }
    });
    await ui.evaluate("init()");
    ui.evaluate('savedSelection.dirty=true; savedSelection.revision++; state.files=["C:/pending.fenc"]');
    const installing = ui.refs.get("install-update").handlers.get("click")();
    await settle();
    assert.equal(installs, 0, "the installer must wait for selection persistence");
    assert.equal(ui.refs.get("install-update").disabled, true);
    finishSave();
    await installing;
    assert.equal(installs, fail ? 0 : 1);
    assert.equal(ui.evaluate("state.busy"), false);
    if (fail) assert.equal(ui.refs.get("install-update").textContent, "Install downloaded update");
  }
});

test("a failed update check reports the error inside Settings", async () => {
  const ui = fixture(async (command) => {
    if (command === "get_status") return { ...savedKeyStatus, updatesConfigured: true };
    if (command === "check_for_updates") throw new Error("Connection timed out.");
  });
  await ui.evaluate("init()");
  ui.refs.get("open-settings").handlers.get("click")();
  await ui.refs.get("check-update").handlers.get("click")();
  assert.equal(ui.refs.get("settings-dialog").open, true);
  assert.equal(ui.refs.get("update-status").textContent, "Connection timed out.");
});

test("a failed installer retains a downloaded update for retry", async () => {
  const ui = fixture(async (command) => {
    if (command === "get_status") return { ...savedKeyStatus, updatesConfigured: true };
    if (command === "restore_selected_files") return { paths: [], roots: {} };
    if (command === "get_downloaded_update") return { version: "2.0.0", downloaded: true };
    if (command === "install_update") throw new Error("Access denied");
  });
  await ui.evaluate("init()");
  await ui.refs.get("install-update").handlers.get("click")();
  assert.equal(ui.refs.get("install-update").disabled, false);
  assert.equal(ui.refs.get("install-update").textContent, "Install downloaded update");
  assert.equal(ui.refs.get("download-update").hidden, true);
  assert.equal(ui.refs.get("cancel-update").hidden, true);
});

test("platform deletion policy is visible and removes ineffective deletion requests", async () => {
  let request;
  const ui = fixture(async (command, args) => {
    if (command === "get_status") return { ...savedKeyStatus, originalDeletionSupported: false };
    if (command === "restore_selected_files") return { paths: [], roots: {} };
    if (command === "preview_job") { request = args.request; return { canRun: false, items: [], warnings: [], totalBytes: 0 }; }
  });
  await ui.evaluate("init()");
  ui.evaluate('addSelectedFiles(["C:/one.txt"]); document.getElementById("remove-original").checked=true');
  await ui.evaluate('prepareJob("encrypt")');
  assert.equal(request.removeOriginal, false);
  assert.equal(ui.refs.get("remove-original").disabled, true);
  assert.match(ui.refs.get("original-deletion-hint").textContent, /Originals are retained/);
});

test("selection changes adapt actions without a task selector or losing output preferences", async () => {
  const ui = fixture();
  ui.evaluate('state.keyLoaded=true; state.sandboxAvailable=true; $("output-dir").value="C:/output"; $("zip").checked=true; addSelectedFiles(["C:/notes.txt"])');
  assert.equal(ui.refs.get("encrypt").hidden, false);
  assert.equal(ui.refs.get("view-sandbox").hidden, true);
  assert.equal(ui.refs.get("decrypt").hidden, true);
  assert.equal(ui.refs.get("compression-option").hidden, false);
  ui.evaluate('replaceEncryptedInputs([{input:"C:/notes.txt",output:"C:/notes.fenc",ok:true}])');
  await settle();
  assert.equal(ui.refs.get("encrypt").hidden, true);
  assert.equal(ui.refs.get("view-sandbox").hidden, false);
  assert.equal(ui.refs.get("decrypt").hidden, false);
  assert.equal(ui.refs.get("bundle-options").hidden, true);
  assert.equal(ui.refs.get("output-dir").value, "C:/output");
  assert.equal(ui.refs.get("zip").checked, true);
  assert.match(ui.refs.get("output-hint").textContent, /Viewing does not save/);
  ui.evaluate('addSelectedFiles(["C:/another.txt"])');
  assert.equal(ui.refs.get("encrypt").hidden, false);
  assert.equal(ui.refs.get("view-sandbox").hidden, false);
  assert.equal(ui.refs.get("bundle-options").hidden, false);
  const html = fs.readFileSync(new URL("../src/index.html", import.meta.url), "utf8");
  assert.doesNotMatch(html, /task-selector|id="task-(encrypt|view|decrypt)"/);
});

test("mixed decryption only submits encrypted files and omits hidden ZIP options", async () => {
  let request;
  const ui = fixture(async (command, args) => {
    if (command === "preview_job") { request = args.request; return { canRun: false, items: [], warnings: [], totalBytes: 0 }; }
  });
  ui.evaluate('state.keyLoaded=true; addSelectedFiles(["C:/plain.txt","C:/private.fenc"]); $("zip").checked=true; $("compress").checked=true');
  await ui.evaluate('prepareJob("decrypt")');
  assert.deepEqual([...request.paths], ["C:/private.fenc"]);
  assert.equal(request.zip, false);
  assert.equal(request.compress, false);
});

test("file sizes load only visible pages and stale results cannot populate a removed file", async () => {
  const requests = [];
  const ui = fixture((command, args) => {
    if (command === "get_selected_file_metadata") return new Promise((resolve) => requests.push({ paths: [...args.paths], resolve }));
  });
  ui.evaluate('selectionMetadata.ready=true; addSelectedFiles(Array.from({length:230},(_,index)=>`C:/file-${index}.txt`))');
  assert.equal(requests.length, 1);
  assert.equal(requests[0].paths.length, 100);
  const removed = fileRemove(ui.refs.get("file-list").children[0]);
  removed.handlers.get("click")();
  requests[0].resolve(requests[0].paths.map((input) => ({ input, bytes: 2048 })));
  await settle();
  assert.equal(ui.evaluate('selectionMetadata.entries.has("C:/file-0.txt")'), false);
  requests[1].resolve(requests[1].paths.map((input) => ({ input, bytes: 4096 })));
  await settle();
  assert.match(fileDetail(ui.refs.get("file-list").children[0]).textContent, /TXT file · 2.0 KB/);
  ui.refs.get("file-pages").children[2].handlers.get("click")();
  assert.equal(requests[2].paths.length, 100);
  assert.ok(requests[2].paths.every((path) => !requests[0].paths.includes(path)));
  requests[2].resolve(requests[2].paths.map((input) => ({ input, error: "Device unavailable" })));
  await settle();
  assert.match(fileDetail(ui.refs.get("file-list").children[0]).textContent, /Size unavailable/);
});

test("archive contents list every file, filter from the search box, and ignore results after key loss", async () => {
  const previews = [];
  const ui = fixture(async (command) => {
    if (command === "get_status") return savedKeyStatus;
    if (command === "restore_selected_files") return { paths: [], roots: {} };
    if (command === "preview_job") return new Promise((resolve) => previews.push(resolve));
  });
  ui.context.savedKeyStatus = savedKeyStatus;
  await ui.evaluate("init()");
  ui.evaluate('addSelectedFiles(["C:/bundle.zip"])');
  await settle();
  ui.evaluate('fileVerification.entries.set("C:/bundle.zip",{state:"verified",entryCount:120,complete:true}); updateFileVerification("C:/bundle.zip")');
  const labels = ui.evaluate('fileVerification.labels.get("C:/bundle.zip")');
  labels.menuButton.handlers.get("click")();
  assert.equal(labels.panel.hidden, false);
  assert.equal(labels.viewContents.hidden, false);
  assert.equal(ui.evaluate("document.activeElement"), labels.viewContents);
  const remove = labels.panel.children.at(-1);
  labels.panel.handlers.get("keydown")({ key: "ArrowDown", preventDefault() {} });
  assert.equal(ui.evaluate("document.activeElement"), remove);
  labels.panel.handlers.get("keydown")({ key: "Home", preventDefault() {} });
  assert.equal(ui.evaluate("document.activeElement"), labels.viewContents);
  labels.panel.handlers.get("keydown")({ key: "Escape", preventDefault() {}, stopPropagation() {} });
  assert.equal(labels.panel.hidden, true);
  assert.equal(ui.evaluate("document.activeElement"), labels.menuButton);
  labels.menuButton.handlers.get("click")();
  assert.equal(previews.length, 0);
  const loading = labels.viewContents.handlers.get("click")();
  assert.equal(ui.refs.get("archive-contents-dialog").open, true);
  assert.equal(labels.panel.hidden, true);
  assert.equal(ui.refs.get("archive-contents-pages").hidden, true);
  await settle();
  previews[0]({ items: Array.from({ length: 120 }, (_, index) => ({ output: `C:/Folder/private-${index}.txt`, bytes: 1 })) });
  await loading;
  const list = ui.refs.get("archive-contents-list");
  const pages = ui.refs.get("archive-contents-pages");
  assert.equal(list.children.length, 100);
  assert.equal(list.children[0].textContent, "Folder/private-0.txt · 1 B");
  assert.equal(ui.refs.get("archive-contents-summary").textContent, "120 files");
  assert.equal(pages.hidden, false);
  assert.match(pages.children[1].textContent, /Page 1 of 2/);
  pages.children[2].handlers.get("click")();
  assert.equal(list.children.length, 20);
  assert.equal(list.children[19].textContent, "Folder/private-119.txt · 1 B");
  const search = ui.refs.get("archive-contents-search");
  search.value = "PRIVATE-7.TXT";
  search.handlers.get("input")();
  assert.equal(list.children.length, 1);
  assert.equal(list.children[0].textContent, "Folder/private-7.txt · 1 B");
  assert.equal(ui.refs.get("archive-contents-summary").textContent, "1 of 120 files");
  search.value = "missing";
  search.handlers.get("input")();
  assert.equal(list.children.length, 0);
  assert.equal(ui.refs.get("archive-contents-summary").textContent, "No matching files");
  search.value = "";
  search.handlers.get("input")();
  assert.equal(list.children.length, 100);
  assert.match(pages.children[1].textContent, /Page 1 of 2/);
  ui.evaluate('applyStatus({...savedKeyStatus,keyLoaded:false,startupKeyUnavailable:true,keyRevision:1},false)');
  assert.equal(ui.refs.get("archive-contents-dialog").open, false);
  assert.equal(list.children.length, 0);
  assert.equal(pages.hidden, true);
  assert.equal(labels.viewContents.hidden, true);
  ui.evaluate('applyStatus({...savedKeyStatus,keyRevision:2},false)');
  await settle();
  ui.evaluate('fileVerification.entries.set("C:/bundle.zip",{state:"verified",entryCount:120,complete:true}); updateFileVerification("C:/bundle.zip")');
  const delayed = labels.viewContents.handlers.get("click")();
  await settle();
  ui.evaluate('applyStatus({...savedKeyStatus,keyLoaded:false,startupKeyUnavailable:true,keyRevision:3},false)');
  previews[1]({ items: [{ output: "C:/private-late.txt", bytes: 1 }] });
  await delayed;
  assert.equal(list.children.length, 0);
  assert.equal(ui.refs.get("archive-contents-dialog").open, false);
  assert.equal(labels.viewContents.hidden, true);
});

test("archive dismissal preserves its list, ignores old close events, and clears on key loss", async () => {
  for (const next of ["finish", "reopen", "key-loss"]) {
    const ui = fixture(async (command) => {
      if (command === "get_status") return savedKeyStatus;
      if (command === "preview_job") return { items: [{ output: "C:/private.txt", bytes: 1 }] };
    });
    await ui.evaluate("init()");
    ui.evaluate('addSelectedFiles(["C:/bundle.zip"])');
    await settle();
    ui.evaluate('fileVerification.entries.set("C:/bundle.zip",{state:"verified",entryCount:1,complete:true}); updateFileVerification("C:/bundle.zip")');
    await ui.evaluate('openArchiveContents("C:/bundle.zip", fileVerification.labels.get("C:/bundle.zip"))');
    const dialog = ui.refs.get("archive-contents-dialog"), list = ui.refs.get("archive-contents-list");
    const rows = list.children;
    let finish;
    const finished = new Promise((resolve) => { finish = resolve; });
    dialog.getAnimations = () => [{ transitionProperty: "opacity", finished }];
    dialog.close = function () { this.open = false; };
    ui.refs.get("close-archive-contents").handlers.get("click")();
    assert.equal(ui.evaluate("archiveContentsRequest"), null);
    assert.equal(dialog.open, false);
    assert.equal(list.children, rows);
    let reopenedRows;
    if (next === "reopen") {
      await ui.evaluate('openArchiveContents("C:/bundle.zip", fileVerification.labels.get("C:/bundle.zip"))');
      reopenedRows = list.children;
    } else if (next === "key-loss") {
      ui.context.disconnected = { ...savedKeyStatus, keyLoaded: false, startupKeyUnavailable: true, keyRevision: 1 };
      ui.evaluate("applyStatus(disconnected,false)");
      assert.equal(list.children.length, 0);
    }
    dialog.handlers.get("close")();
    finish();
    await settle();
    assert.equal(dialog.open, next === "reopen");
    if (next === "reopen") assert.equal(list.children, reopenedRows);
    else assert.equal(list.children.length, 0);
  }
});

test("deletion warnings stay visible and Settings updates live", async () => {
  const ui = fixture(async (command) => {
    if (command === "get_status") return savedKeyStatus;
    if (command === "restore_selected_files") return { paths: [], roots: {} };
  });
  await ui.evaluate("init()");
  ui.evaluate('$("remove-original").checked=true; renderControls()');
  assert.equal(ui.refs.get("deletion-warning").hidden, false);
  assert.match(ui.refs.get("advanced-state").textContent, /Deletion on/);
  ui.refs.get("open-settings").handlers.get("click")();
  assert.equal(ui.refs.get("settings-dialog").open, true);
  assert.match(ui.refs.get("update-status").textContent, /not configured/);
  ui.refs.get("close-settings").handlers.get("click")();
  assert.equal(ui.refs.get("settings-dialog").open, false);
  assert.equal(ui.evaluate('document.activeElement === $("open-settings")'), true);
});

test("light warning text meets the small-text contrast threshold", () => {
  const css = fs.readFileSync(new URL("../src/styles.css", import.meta.url), "utf8");
  const warning = css.match(/--warning:\s*(#[\da-f]{6})/i)[1];
  const luminance = (hex) => hex.slice(1).match(/../g).map((value) => parseInt(value,16)/255)
    .map((value) => value <= .04045 ? value/12.92 : ((value+.055)/1.055)**2.4)
    .reduce((total, value, index) => total + value * [.2126,.7152,.0722][index], 0);
  for (const background of ["#ffffff", "#f8f9fa"]) assert.ok((luminance(background)+.05)/(luminance(warning)+.05) >= 4.5);
  const borders = [...css.matchAll(/--control-line:\s*(#[\da-f]{6})/gi)].map((match) => match[1]);
  for (const background of ["#ffffff", "#f8f9fa"]) assert.ok((luminance(background)+.05)/(luminance(borders[0])+.05) >= 3);
  for (const background of ["#1c1e21", "#202326"]) assert.ok((luminance(borders[1])+.05)/(luminance(background)+.05) >= 3);
});

test("private viewer validates theme and sizing messages without resetting playback", () => {
  for (const kind of ["text", "image", "audio", "video"]) {
    const viewer = viewerFixture(kind);
    viewer.media.currentTime = 37;
    const message = (data, source = viewer.parent) => viewer.handlers.get("message")({ source, data: { channel: "fileencrypt-preview", ...data } });
    message({ type: "theme", theme: "dark" });
    assert.equal(vm.runInContext("document.documentElement.dataset.theme", viewer.context), "dark");
    message({ type: "theme", theme: "light" });
    assert.equal(vm.runInContext("document.documentElement.dataset.theme", viewer.context), "light");
    message({ type: "theme", theme: "invalid" });
    message({ type: "theme", theme: "dark" }, {});
    assert.equal(vm.runInContext("document.documentElement.dataset.theme", viewer.context), "light");
    if (kind !== "image" && kind !== "video") {
      message({ type: "size", value: 2 });
      assert.equal(vm.runInContext("document.body.style.zoom", viewer.context), "2");
      message({ type: "size", value: 8 });
      assert.equal(vm.runInContext("document.body.style.zoom", viewer.context), "2");
      viewer.handlers.get("keydown")({ key: "0", ctrlKey: true, preventDefault() {} });
      assert.equal(viewer.sent.at(-1).type, "size");
      assert.equal(viewer.sent.at(-1).value, 1);
    }
    assert.equal(viewer.media.currentTime, 37);
  }
});

test("picker metadata batches update rows without remounting the unchanged viewport", async () => {
  let finishFolders;
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", Array.from({ length: 400 }, (_, id) => pickerEntry(`C:/vault/folder-${id}`, { folder: true })));
    if (command === "classify_file_picker_folders") {
      if (!finishFolders) return new Promise((resolve) => { finishFolders = () => resolve(args.paths.map((input) => ({ input, containsEncrypted: true }))); });
      return args.paths.map((input) => ({ input, containsEncrypted: true }));
    }
  });
  ui.evaluate('filePicker.init(); filePicker.open("files")');
  setPickerEncryptedOnly(ui, true);
  await settle();
  const before = ui.count();
  const button = ui.refs.get("picker-list").children[0].children[0];
  finishFolders();
  await settle();
  assert.equal(ui.count(), before);
  assert.equal(ui.refs.get("picker-list").children[0].children[0], button);
  assert.match(ui.refs.get("picker-status").textContent, /400\/400/);
});

test("picker search coalesces input in one frame and cancels it on navigation and close", async () => {
  const ui = fixture(async (command, args) => command === "browse_file_picker"
    ? pickerDirectory(args.path || "C:/vault", [pickerEntry(`${args.path || "C:/vault"}/one.txt`), pickerEntry(`${args.path || "C:/vault"}/two.txt`)]) : undefined);
  ui.evaluate('filePicker.init(); filePicker.open("files")');
  await settle();
  const search = ui.refs.get("picker-search");
  for (const query of ["one", "two"]) { search.value = query; search.handlers.get("input")(); }
  assert.equal(ui.frames.size, 1);
  assert.equal(ui.refs.get("picker-item-count").textContent, "2 items");
  assert.equal(ui.timers.size, 0);
  ui.fireFrame();
  assert.equal(ui.refs.get("picker-item-count").textContent, "1 item");
  assert.ok(pickerButton(ui, "C:/vault/two.txt"));
  search.value = "old query"; search.handlers.get("input")();
  ui.refs.get("picker-path").value = "D:/other";
  await ui.refs.get("picker-go").handlers.get("click")();
  assert.equal(ui.frames.size, 0);
  ui.fireFrame();
  assert.equal(search.value, "");
  assert.equal(ui.refs.get("picker-item-count").textContent, "2 items");
  search.handlers.get("input")();
  ui.refs.get("picker-cancel").handlers.get("click")();
  assert.equal(ui.frames.size, 0);
});

test("watched picker directories and names survive navigation and reopening but names clear on key changes", async () => {
  let browses = 0, names = 0;
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") { browses++; const path = args.path || "C:/vault"; return { ...pickerDirectory(path, [pickerEntry(`${path}/opaque.fenc`)]), cacheable: true }; }
    if (command === "read_file_picker_names") { names++; return args.paths.map((input) => ({ input, originalName: `private-${args.keyRevision}.txt` })); }
  });
  ui.evaluate('filePicker.init(); state.keyLoaded=true; state.keyRevision=1; filePicker.open("files")');
  await settle();
  for (const path of ["D:/other", "C:/vault"]) {
    ui.refs.get("picker-path").value = path;
    await ui.refs.get("picker-go").handlers.get("click")();
    await settle();
  }
  assert.equal(browses, 2); assert.equal(names, 2);
  ui.refs.get("picker-cancel").handlers.get("click")();
  ui.evaluate('filePicker.open("files")'); await settle();
  assert.equal(browses, 2); assert.equal(names, 2);
  assert.equal(pickerButton(ui, "C:/vault/opaque.fenc").children[1].textContent, "private-1.txt");
  ui.refs.get("picker-cancel").handlers.get("click")();
  ui.evaluate('state.keyLoaded=false; filePicker.applyStatus(); filePicker.open("files")'); await settle();
  assert.equal(pickerButton(ui, "C:/vault/opaque.fenc").children[1].textContent, "opaque.fenc");
  ui.refs.get("picker-cancel").handlers.get("click")();
  ui.evaluate('state.keyLoaded=true; state.keyRevision=2; filePicker.applyStatus(); filePicker.open("files")'); await settle();
  assert.equal(browses, 2); assert.equal(names, 3);
  assert.equal(pickerButton(ui, "C:/vault/opaque.fenc").children[1].textContent, "private-2.txt");
  ui.refs.get("picker-cancel").handlers.get("click")();
});

test("closed picker caches invalidate on file edits, ancestor changes, resets, and emergency lock", async () => {
  for (const change of [{ paths: ["c:/VAULT/one.fenc"] }, { paths: ["C:/vault"] }, { reset: true }, { lock: true }]) {
    let browses = 0, names = 0;
    const ui = fixture(async (command, args) => {
      if (command === "browse_file_picker") { browses++; return { ...pickerDirectory("C:/vault", [pickerEntry("C:/vault/one.fenc")]), cacheable: true }; }
      if (command === "read_file_picker_names") return args.paths.map((input) => ({ input, originalName: `version-${++names}.txt` }));
    });
    ui.evaluate('filePicker.init(); state.keyLoaded=true; state.keyRevision=1; filePicker.open("files")'); await settle();
    ui.refs.get("picker-cancel").handlers.get("click")();
    ui.evaluate('filePicker.applyChanges({paths:["C:/vault-other/one.fenc"]}); filePicker.open("files")'); await settle();
    assert.equal(browses, 1, "A prefix sibling must not invalidate the cached directory");
    ui.refs.get("picker-cancel").handlers.get("click")();
    if (change.lock) ui.evaluate('state.emergencyLocked=true; filePicker.applyStatus(); state.emergencyLocked=false; filePicker.applyStatus()');
    else { ui.context.change = change; ui.evaluate('filePicker.applyChanges(change)'); }
    ui.evaluate('filePicker.open("files")'); await settle();
    assert.equal(browses, 2); assert.equal(names, 2);
    assert.equal(pickerButton(ui, "C:/vault/one.fenc").children[1].textContent, "version-2.txt");
    ui.refs.get("picker-cancel").handlers.get("click")();
  }
});

test("picker caches expire, bypass unmonitored folders, and always honor manual refresh", async () => {
  for (const cacheable of [true, false]) {
    let browses = 0, refreshes = 0, now = 1000;
    const ui = fixture(async (command) => {
      if (command === "browse_file_picker") { browses++; return { ...pickerDirectory("C:/vault", []), cacheable }; }
      if (command === "refresh_file_picker_index") refreshes++;
    });
    ui.context.Date = class extends Date { static now() { return now; } };
    ui.evaluate('filePicker.init(); filePicker.open("files")'); await settle();
    ui.refs.get("picker-cancel").handlers.get("click")();
    ui.evaluate('filePicker.open("files")'); await settle();
    assert.equal(browses, cacheable ? 1 : 2);
    await ui.refs.get("picker-refresh").handlers.get("click")(); await settle();
    assert.equal(refreshes, 1); assert.equal(browses, cacheable ? 2 : 3);
    ui.refs.get("picker-cancel").handlers.get("click")();
    now += 31000;
    ui.evaluate('filePicker.open("files")'); await settle();
    assert.equal(browses, cacheable ? 3 : 4);
    ui.refs.get("picker-cancel").handlers.get("click")();
  }
});

test("late names cannot fill a cached directory after the picker has closed and reopened", async () => {
  const requests = [];
  let browses = 0;
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") { browses++; return { ...pickerDirectory("C:/vault", [pickerEntry("C:/vault/opaque.fenc")]), cacheable: true }; }
    if (command === "read_file_picker_names") return new Promise((resolve) => requests.push({ args, resolve }));
  });
  ui.evaluate('filePicker.init(); state.keyLoaded=true; filePicker.open("files")'); await settle();
  ui.refs.get("picker-cancel").handlers.get("click")();
  ui.evaluate('filePicker.open("files")'); await settle();
  assert.equal(browses, 1); assert.equal(requests.length, 2);
  requests[0].resolve([{ input: "C:/vault/opaque.fenc", originalName: "stale.txt" }]); await settle();
  assert.equal(pickerButton(ui, "C:/vault/opaque.fenc").children[1].textContent, "opaque.fenc");
  requests[1].resolve([{ input: "C:/vault/opaque.fenc", originalName: "current.txt" }]); await settle();
  assert.equal(pickerButton(ui, "C:/vault/opaque.fenc").children[1].textContent, "current.txt");
  ui.refs.get("picker-cancel").handlers.get("click")();
});

test("picker name batches prioritize the viewport again after scrolling", async () => {
  const requests = [];
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", Array.from({ length: 100 }, (_, index) => pickerEntry(`C:/vault/file-${String(index).padStart(3, "0")}.fenc`)));
    if (command === "read_file_picker_names") return new Promise((resolve) => requests.push({ args, resolve }));
  });
  ui.evaluate('filePicker.init(); state.keyLoaded=true; filePicker.open("files")'); await settle();
  assert.equal(requests[0].args.paths[0], "C:/vault/file-000.fenc");
  const scroll = ui.refs.get("picker-scroll");
  scroll.scrollTop = 60 * 56; scroll.handlers.get("scroll")();
  requests[0].resolve(requests[0].args.paths.map((input) => ({ input, originalName: input.split("/").at(-1) }))); await settle();
  assert.deepEqual([...requests[1].args.paths].slice(0, 16), Array.from({ length: 16 }, (_, index) => `C:/vault/file-${String(index + 56).padStart(3, "0")}.fenc`));
  ui.refs.get("picker-cancel").handlers.get("click")();
});

test("ordinary picker browsing defers recursive folders and offscreen ZIPs until needed", async () => {
  const archives = [], folders = [];
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", [pickerEntry("C:/vault/folder", { folder: true }),
      ...Array.from({ length: 40 }, (_, index) => pickerEntry(`C:/vault/a-${index}.txt`)), pickerEntry("C:/vault/z-one.zip"), pickerEntry("C:/vault/z-two.zip")]);
    if (command === "classify_file_picker_archives") { archives.push([...args.paths]); return args.paths.map((input) => ({ input, encrypted: false })); }
    if (command === "classify_file_picker_folders") { folders.push([...args.paths]); return args.paths.map((input) => ({ input, containsEncrypted: false })); }
  });
  ui.evaluate('filePicker.init(); filePicker.open("files")'); await settle();
  assert.equal(archives.length, 0); assert.equal(folders.length, 0);
  assert.equal(ui.refs.get("picker-index-spinner").hidden, true);
  const scroll = ui.refs.get("picker-scroll");
  scroll.scrollTop = 40 * 56; scroll.handlers.get("scroll")(); await settle();
  assert.deepEqual(archives, [["C:/vault/z-one.zip", "C:/vault/z-two.zip"]]);
  assert.equal(folders.length, 0);
  setPickerEncryptedOnly(ui, true); await settle();
  assert.deepEqual(folders, [["C:/vault/folder"]]);
  assert.equal(ui.refs.get("picker-list").children.length, 0);
  ui.refs.get("picker-cancel").handlers.get("click")();
});

test("search still discovers original names inside ZIPs initially outside the viewport", async () => {
  const archives = [];
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", [
      ...Array.from({ length: 40 }, (_, index) => pickerEntry(`C:/vault/a-${index}.txt`)), pickerEntry("C:/vault/z-opaque.zip")]);
    if (command === "classify_file_picker_archives") { archives.push([...args.paths]); return args.paths.map((input) => ({ input, encrypted: true })); }
    if (command === "read_file_picker_names") return args.paths.map((input) => ({ input, originalName: "Private notes.zip" }));
  });
  ui.evaluate('filePicker.init(); state.keyLoaded=true; filePicker.open("files")'); await settle();
  assert.equal(archives.length, 0);
  const search = ui.refs.get("picker-search");
  search.value = "Private"; search.handlers.get("input")(); ui.fireFrame(); await settle();
  assert.deepEqual(archives, [["C:/vault/z-opaque.zip"]]);
  assert.equal(ui.refs.get("picker-item-count").textContent, "1 item");
  assert.equal(pickerButton(ui, "C:/vault/z-opaque.zip").children[1].textContent, "Private notes.zip");
  ui.refs.get("picker-cancel").handlers.get("click")();
});

test("a late startup browse cannot replace the cache populated by manual refresh", async () => {
  let browses = 0, finishStartup;
  const ui = fixture(async (command) => {
    if (command !== "browse_file_picker") return;
    browses++;
    if (browses === 1) return new Promise((resolve) => { finishStartup = resolve; });
    return { ...pickerDirectory("C:/vault", [pickerEntry(`C:/vault/${browses === 2 ? "before" : "after"}.txt`)]), cacheable: true };
  });
  ui.evaluate('filePicker.init(); filePicker.startWarmup(); filePicker.open("files")'); await settle();
  await ui.refs.get("picker-refresh").handlers.get("click")(); await settle();
  finishStartup({ ...pickerDirectory("C:/vault", [pickerEntry("C:/vault/stale.txt")]), cacheable: true }); await settle();
  ui.refs.get("picker-cancel").handlers.get("click")();
  ui.evaluate('filePicker.open("files")'); await settle();
  assert.equal(browses, 3);
  assert.ok(pickerButton(ui, "C:/vault/after.txt"));
  assert.equal(pickerButton(ui, "C:/vault/stale.txt"), undefined);
  ui.refs.get("picker-cancel").handlers.get("click")();
});

test("a deep change while closed invalidates cached folder presence without rereading its parent", async () => {
  let browses = 0, scans = 0;
  const ui = fixture(async (command, args) => {
    if (command === "browse_file_picker") { browses++; return { ...pickerDirectory("C:/vault", [pickerEntry("C:/vault/sub", { folder: true })]), cacheable: true }; }
    if (command === "classify_file_picker_folders") { scans++; return args.paths.map((input) => ({ input, containsEncrypted: scans > 1 })); }
  });
  ui.evaluate('filePicker.init(); filePicker.open("files")');
  setPickerEncryptedOnly(ui, true); await settle();
  assert.equal(ui.refs.get("picker-list").children.length, 0);
  ui.refs.get("picker-cancel").handlers.get("click")();
  ui.evaluate('filePicker.applyChanges({folders:["c:/VAULT/sub"],paths:["C:/vault/sub/deep/new.fenc"]}); filePicker.open("files")'); await settle();
  assert.equal(browses, 1); assert.equal(scans, 2);
  assert.ok(pickerButton(ui, "C:/vault/sub"));
  ui.refs.get("picker-cancel").handlers.get("click")();
});

test("changed selected files invalidate verification while unrelated files keep their results", async () => {
  const calls = [];
  const ui = fixture(async (command, args) => {
    if (command === "verify_selected_files") { calls.push([...args.paths]); return args.paths.map((input) => ({ input, state: "verified" })); }
  }, "main", true);
  ui.evaluate('state.keyLoaded=true; fileVerification.ready=true; addSelectedFiles(["C:/Folder/one.fenc","C:/Else/two.fenc"])');
  await settle();
  ui.evaluate('invalidateSelectedFiles({paths:["c:\\\\folder"]})');
  await settle();
  assert.deepEqual(calls.at(-1), ["C:/Folder/one.fenc"]);
  assert.equal(ui.evaluate('fileVerification.entries.get("C:/Else/two.fenc").state'), "verified");
});

test("prepared setup expiry clears the staged code while partial commits retain retry state", async () => {
  for (const disposition of ["prepared", "partlyCommitted"]) {
    const initial = { ...savedKeyStatus, accessSetupRequired: true, accessSetupDisposition: disposition };
    const ui = fixture(async (command) => {
      if (command === "get_status") return initial;
      if (command === "prepare_first_run") return { token: "staged", recoveryCode: "FE-R1-code", expiresInSeconds: 600 };
    });
    await ui.evaluate("init()");
    ui.refs.get("new-key-passphrase").value = ui.refs.get("confirm-key-passphrase").value = "new long password";
    await ui.evaluate("prepareKeyProtection()");
    assert.match(ui.refs.get("key-protection-status").textContent, /within 10 minutes/);
    ui.fireDelay(600000);
    assert.equal(ui.evaluate("keyProtection.token"), disposition === "prepared" ? null : "staged");
    assert.equal(ui.refs.get("new-recovery-code").value, disposition === "prepared" ? "" : "FE-R1-code");
  }
});

test("restart recovery can finish an already saved setup journal without an expired token", async () => {
  let args;
  const ui = fixture(async (command, value) => {
    if (command === "get_status") return { ...savedKeyStatus, accessSetupRequired: true, accessSetupDisposition: "partlyCommitted" };
    if (command === "commit_key_protection") { args = value; return { ...savedKeyStatus, accessSetupRequired: false, accessSetupDisposition: "complete" }; }
  });
  await ui.evaluate("init()");
  assert.equal(ui.refs.get("retry-saved-setup").hidden, false);
  await ui.refs.get("retry-saved-setup").handlers.get("click")();
  assert.equal(args.token, "");
  assert.equal(args.recoverySaved, true);
  assert.equal(ui.evaluate("state.accessSetupRequired"), false);
});

test("a failed archive classification finishes indexing and keeps the archive selectable", async () => {
  const ui = fixture(async (command) => {
    if (command === "browse_file_picker") return pickerDirectory("C:/vault", [
      pickerEntry("C:/vault/bundle.zip"), pickerEntry("C:/vault/notes.txt"),
    ]);
    if (command === "classify_file_picker_archives") throw new Error("Archive service unavailable");
  });
  ui.evaluate("filePicker.init()");
  const picking = ui.evaluate('filePicker.open("files")');
  await settle();
  const zip = pickerButton(ui, "C:/vault/bundle.zip");
  assert.match(zip.children[2].textContent, /Archive unavailable/);
  assert.match(ui.refs.get("picker-status").textContent, /2\/2/);
  assert.match(ui.refs.get("picker-status").textContent, /could not be checked/);
  assert.equal(ui.refs.get("picker-index-spinner").hidden, true);
  setPickerEncryptedOnly(ui, true);
  assert.ok(pickerButton(ui, "C:/vault/bundle.zip"));
  assert.equal(pickerButton(ui, "C:/vault/notes.txt"), undefined);
  ui.refs.get("picker-cancel").handlers.get("click")();
  await picking;
});

test("a typed output folder is saved on commit and a rejected path is restored", async () => {
  let outputDir = "D:/Saved";
  const calls = [];
  const ui = fixture(async (command, args) => {
    if (command === "get_status") return { ...savedKeyStatus, outputDir, message: "Key loaded." };
    if (command === "restore_selected_files") return { paths: [], roots: {} };
    if (command === "set_output_dir") {
      calls.push(args.path);
      if (/\.[^/\\]+$/.test(args.path)) throw `${args.path} is a file. Choose a folder.`;
      outputDir = args.path;
      return { ...savedKeyStatus, outputDir, message: "Key loaded." };
    }
  });
  await ui.evaluate("init()");
  const field = ui.refs.get("output-dir");
  assert.equal(field.value, "D:/Saved");
  field.value = "E:/Chosen";
  await field.handlers.get("change")();
  assert.deepEqual(calls, ["E:/Chosen"]);
  assert.equal(field.value, "E:/Chosen");
  field.value = "E:/notes.txt";
  await field.handlers.get("change")();
  assert.deepEqual(calls, ["E:/Chosen", "E:/notes.txt"]);
  assert.equal(field.value, "E:/Chosen");
  assert.match(ui.refs.get("alert").textContent, /Choose a folder/);
});

test("choosing an output folder surfaces save failure while keeping the usable selection", async () => {
  let chosen = false;
  const warning = "Output folder is usable for this session, but could not be saved for next launch: Disk full";
  const ui = fixture(async (command) => {
    if (command === "get_status") return { ...savedKeyStatus, message: "Key loaded.", preferenceSaveWarning: chosen ? warning : null };
    if (command === "restore_selected_files") return { paths: [], roots: {} };
    if (command === "pick_output_dir") { chosen = true; return "D:/Outputs"; }
  });
  await ui.evaluate("init()");
  await ui.refs.get("choose-output").handlers.get("click")();
  await settle();
  assert.equal(ui.refs.get("output-dir").value, "D:/Outputs");
  assert.equal(ui.refs.get("alert").textContent, warning);
});

test("the file menu closes on page scroll and focus loss while other dialogs stay open", () => {
  const ui = fixture();
  const scrollport = { handlers: new Map(), addEventListener(name, callback) { this.handlers.set(name, callback); } };
  ui.context.document.scrollingElement = scrollport;
  ui.evaluate('addSelectedFiles(["C:/notes.txt"])');
  const row = ui.refs.get("file-list").children[0];
  const button = fileMenuButton(row);
  const panel = filePanel(row);
  const openMenu = () => button.handlers.get("click")({ stopPropagation() {} });
  openMenu();
  assert.equal(panel.hidden, false);
  scrollport.handlers.get("scroll")();
  assert.equal(panel.hidden, true);
  assert.equal(ui.context.document.activeElement, button);
  openMenu();
  ui.documentHandlers.get("focusout")({ relatedTarget: ui.refs.get("add-files") });
  assert.equal(panel.hidden, true);
  assert.equal(ui.context.document.activeElement, button);
  openMenu();
  panel.handlers.get("keydown")({ key: "Escape", preventDefault() {}, stopPropagation() {} });
  assert.equal(panel.hidden, true);
  assert.equal(ui.context.document.activeElement, button);
  const dialogs = ["settings-dialog", "sandbox-dialog", "archive-contents-dialog"].map((id) => ui.evaluate(`$("${id}")`));
  for (const dialog of dialogs) dialog.open = true;
  openMenu();
  scrollport.handlers.get("scroll")();
  assert.equal(panel.hidden, true);
  openMenu();
  ui.documentHandlers.get("focusout")({ relatedTarget: null });
  assert.equal(panel.hidden, true);
  for (const dialog of dialogs) assert.equal(dialog.open, true);
  dialogs[0].open = false;
  assert.equal(dialogs[1].open, true);
  assert.equal(dialogs[2].open, true);
});

test("drag highlight stays off while selection is blocked and a drop is ignored", async () => {
  const dropped = [];
  const classes = [];
  const ui = fixture(async (command, args) => {
    if (command === "get_status") return savedKeyStatus;
    if (command === "restore_selected_files") return { paths: [], roots: {} };
    if (command === "browse_file_picker") return pickerDirectory("C:/", []);
    if (command === "expand_dropped_paths") { dropped.push([...args.paths]); return { paths: args.paths, roots: {} }; }
  });
  let onDrag;
  ui.context.window.__TAURI__.webview = { getCurrentWebview() { return { onDragDropEvent(callback) { onDrag = callback; return Promise.resolve(); } }; } };
  ui.context.document.body = {
    classList: { toggle(name, force) { classes.push([name, force]); } },
    addEventListener() {},
  };
  await ui.evaluate("init()");
  ui.evaluate("state.busy = true; state.keyLoaded = true");
  onDrag({ payload: { type: "enter", paths: ["C:/secret.txt"] } });
  assert.deepEqual(classes.at(-1), ["drag-over", false]);
  onDrag({ payload: { type: "drop", paths: ["C:/secret.txt"] } });
  await settle();
  assert.equal(dropped.length, 0);
  ui.evaluate("state.busy = false");
  onDrag({ payload: { type: "enter", paths: ["C:/notes.txt"] } });
  assert.deepEqual(classes.at(-1), ["drag-over", true]);
  onDrag({ payload: { type: "drop", paths: ["C:/notes.txt"] } });
  await settle();
  assert.deepEqual(dropped, [["C:/notes.txt"]]);
  assert.deepEqual(classes.at(-1), ["drag-over", false]);
});
