import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import vm from "node:vm";
import { inspectHtml } from "../scripts/check-html.mjs";

const read = (file) => readFileSync(new URL(`../${file}`, import.meta.url), "utf8");
const settle = async () => { for (let i = 0; i < 30; i++) await Promise.resolve(); };
const assets = JSON.parse(read("src/sandbox-pdf-assets.generated.json"));

test("PDF srcdoc keeps document bytes inert and permits only the bundled renderer", () => {
  const context = vm.createContext({ document: { documentElement: { dataset: { theme: "dark" } } } });
  for (const file of ["sandbox-hashes.generated.js", "sandbox-content.js"]) vm.runInContext(read(`src/${file}`), context);
  context.assets = assets;
  context.content = { kind: "pdf", mime: "application/pdf", data: "JVBERi0xLjc=" };
  const html = vm.runInContext('sandboxDocument(content, "<img onerror=bad()>.pdf", true, assets)', context);
  const { ids, nodes } = inspectHtml(html);
  assert.equal(context.content.data, "");
  assert.ok(ids.has("pdf-stage") && ids.has("pdf-paper") && ids.has("pdf-password-form"));
  assert.ok(!nodes.some((node) => node.tagName === "header" || node.tagName === "footer"));
  assert.equal(ids.has("pdf-page"), false);
  assert.equal(nodes.filter((node) => node.tagName === "script").length, 1);
  assert.ok(html.includes("&lt;img onerror=bad()&gt;.pdf"));
  assert.match(html, /default-src 'none'/);
  assert.match(html, /worker-src 'none'; font-src blob:/);
  assert.doesNotMatch(html.slice(0, html.indexOf("<style>")), /https:|unsafe-inline|'unsafe-eval'|allow-same-origin/);
  assert.equal(assets.hash, "sha256-" + createHash("sha256").update(assets.script).digest("base64"));
  assert.ok(!assets.script.includes("\r"), "Inline script hashes must survive HTML newline normalization");
  const config = JSON.parse(read("src-tauri/tauri.windows.conf.json"));
  assert.ok(config.app.security.csp.includes(`'${assets.hash}'`));
  assert.ok(config.app.security.csp.includes("worker-src 'none'"));
  const syntax = spawnSync(process.execPath, ["--input-type=module", "--check"], { input: assets.script, encoding: "utf8" });
  assert.equal(syntax.status, 0, syntax.stderr);
  context.content = { kind: "pdf", mime: "text/html", data: "JVBERi0xLjc=" };
  assert.throws(() => vm.runInContext("sandboxDocument(content, '', false, assets)", context), /Unsupported/);
});

test("PDF.js renders graphics and text through its preloaded local processor without a worker URL", async () => {
  const pdfjs = await import("pdfjs-dist/legacy/build/pdf.mjs");
  const processor = await import("pdfjs-dist/legacy/build/pdf.worker.mjs");
  assert.equal(globalThis.pdfjsWorker.WorkerMessageHandler, processor.WorkerMessageHandler);
  const originalWorkerSource = pdfjs.GlobalWorkerOptions.workerSrc;
  pdfjs.GlobalWorkerOptions.workerSrc = "";
  const { createCanvas } = await import("@napi-rs/canvas");
  const stream = "q 1 0 0 rg 10 10 50 50 re f Q BT /F1 12 Tf 20 150 Td (Private PDF) Tj ET";
  const objects = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 300] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
    `<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`,
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
  ];
  let source = "%PDF-1.7\n";
  const offsets = [0];
  for (const [index, object] of objects.entries()) {
    offsets.push(source.length);
    source += `${index + 1} 0 obj\n${object}\nendobj\n`;
  }
  const xref = source.length;
  source += `xref\n0 6\n0000000000 65535 f \n${offsets.slice(1).map((offset) => `${String(offset).padStart(10, "0")} 00000 n \n`).join("")}trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF`;
  const task = pdfjs.getDocument({ data: new Uint8Array(Buffer.from(source)), useWorkerFetch: false, useSystemFonts: false,
    BinaryDataFactory: class {
      async fetch({ kind, filename }) {
        const folder = { standardFontDataUrl: "standard_fonts", cMapUrl: "cmaps", wasmUrl: "wasm" }[kind];
        assert.ok(folder);
        return new Uint8Array(readFileSync(new URL(`../node_modules/pdfjs-dist/${folder}/${filename}`, import.meta.url)));
      }
    }, verbosity: 0 });
  try {
    const pdf = await task.promise;
    const page = await pdf.getPage(1);
    const viewport = page.getViewport({ scale: 1 });
    const canvas = createCanvas(viewport.width, viewport.height);
    await page.render({ canvasContext: canvas.getContext("2d"), viewport }).promise;
    assert.deepEqual([...canvas.getContext("2d").getImageData(20, 280, 1, 1).data], [255, 0, 0, 255]);
    const text = await page.getTextContent();
    assert.equal(text.items.map(({ str }) => str).join(""), "Private PDF");
  } finally {
    await task.destroy();
    pdfjs.GlobalWorkerOptions.workerSrc = originalWorkerSource;
  }
});

function viewerFixture({ password = false, delayed = false, processor = true } = {}) {
  const elements = new Map(), windowEvents = new Map(), documentEvents = new Map(), sent = [], renders = [], pages = [];
  const element = (id) => {
    if (!elements.has(id)) elements.set(id, { value: "", style: {}, hidden: false, handlers: new Map(), attributes: new Map(), children: [],
      clientWidth: 848, clientHeight: 648, textContent: id === "pdf-data" ? "JVBERi0xLjc=" : "",
      addEventListener(type, handler) { this.handlers.set(type, handler); },
      setAttribute(name, value) { this.attributes.set(name, value); },
      replaceChildren(...children) { this.children = children; }, get firstElementChild() { return this.children[0]; },
      getContext() { return {}; }, remove() { this.removed = true; }, focus() { this.focused = true; },
    });
    return elements.get(id);
  };
  let resolveDocument, rejectDocument, destroyed = false, disconnected = false, workerAttempts = 0;
  const task = { promise: new Promise((resolve, reject) => { resolveDocument = resolve; rejectDocument = reject; }),
    async destroy() { destroyed = true; } };
  const pdf = { numPages: 3, async getPage(number) {
    const page = { number, rotate: 0, cleaned: false, cleanup() { this.cleaned = true; },
      getViewport({ scale, rotation }) { return { width: (rotation % 180 ? 600 : 400) * scale, height: (rotation % 180 ? 400 : 600) * scale }; },
      async getTextContent() { return { items: [{ str: `Page ${number} text` }] }; },
      render(options) {
        let resolve, reject;
        const render = { number, options, promise: new Promise((done, fail) => { resolve = done; reject = fail; }),
          finish: () => resolve(), cancel() { this.cancelled = true; reject(Object.assign(new Error("cancelled"), { name: "RenderingCancelledException" })); } };
        renders.push(render);
        if (!delayed) resolve();
        return render;
      },
    };
    pages.push(page);
    return page;
  } };
  let documentOptions;
  const pdfjs = { GlobalWorkerOptions: {}, AnnotationMode: { ENABLE: 1 }, PasswordResponses: { INCORRECT_PASSWORD: 2 },
    getDocument(options) { documentOptions = options; return task; } };
  const parent = { postMessage(data) { sent.push(data); } };
  const context = vm.createContext({ parent, atob, Uint8Array, setTimeout, clearTimeout,
    pdfjsWorker: processor ? { WorkerMessageHandler: {} } : undefined,
    Worker: class {
      constructor() {
        workerAttempts++;
        throw new Error("Worker startup is unavailable in this opaque frame");
      }
    },
    ResizeObserver: class { observe() {} disconnect() { disconnected = true; } },
    document: { getElementById: element, createElement: () => element(`canvas-${elements.size}`), documentElement: { dataset: {}, style: {} },
      addEventListener(type, callback) { documentEvents.set(type, callback); } },
    window: { devicePixelRatio: 3, addEventListener(type, callback) { windowEvents.set(type, callback); } },
  });
  vm.runInContext(read("src/sandbox-pdf-viewer.js"), context);
  context.pdfjs = pdfjs;
  const opening = vm.runInContext("startSandboxPdf(pdfjs, {})", context);
  if (!password) resolveDocument(pdf);
  return { elements, element, renders, pages, sent, task, pdf, opening, documentEvents, windowEvents, parent,
    resolve: () => resolveDocument(pdf), reject: () => rejectDocument(new Error("Invalid PDF")),
    options: () => documentOptions,
    workerAttempts: () => workerAttempts, cleanup: () => ({ destroyed, disconnected }),
    control(action, detail = {}, source = parent) {
      windowEvents.get("message")({ source, data: { channel: "fileencrypt-preview", type: "pdf-control", action, ...detail } });
    },
    state: () => sent.filter(({ type }) => type === "pdf-state").at(-1),
    key(key, tagName = "DIV", modifiers = {}) { let prevented = false; documentEvents.get("keydown")({ key, target: { tagName }, ...modifiers, preventDefault() { prevented = true; } }); return prevented; },
  };
}

test("PDF navigation clamps pages, fits rotated pages and bounds high-DPI backing memory", async () => {
  const ui = viewerFixture();
  await ui.opening; await settle();
  assert.ok(ui.sent.some(({ type }) => type === "ready"));
  assert.equal(ui.state().page, 1);
  assert.equal(ui.element("pdf-text").textContent, "Page 1 text");
  ui.key("End"); await settle();
  assert.equal(ui.renders.at(-1).number, 3);
  assert.equal(ui.state().page, 3);
  ui.control("page", { value: -10 }); await settle();
  assert.equal(ui.renders.at(-1).number, 1);
  assert.equal(ui.key("ArrowRight", "INPUT"), false);
  ui.control("rotate"); await settle();
  assert.ok(ui.renders.at(-1).options.viewport.width > ui.renders.at(-1).options.viewport.height);
  for (let i = 0; i < 12; i++) ui.control("zoom", { direction: 1 });
  await settle();
  const canvas = ui.element("pdf-paper").firstElementChild;
  assert.ok(canvas.width * canvas.height <= 12000000);
  assert.ok(canvas.width <= 8192 && canvas.height <= 8192);
  assert.equal(ui.state().scale, 4);
  assert.equal(ui.options().useWorkerFetch, false);
  assert.equal(ui.options().enableXfa, false);
  assert.equal(ui.workerAttempts(), 0);
});

test("PDF zoom out shrinks pages fitted below 25 percent", async () => {
  const ui = viewerFixture();
  ui.element("pdf-stage").clientWidth = 90;
  ui.element("pdf-stage").clientHeight = 90;
  await ui.opening;
  await settle();
  const fitted = ui.state().scale;
  assert.ok(fitted < 0.25);
  ui.key("-");
  await settle();
  assert.ok(ui.state().scale < fitted);
});

test("PDF arrows turn pages while Ctrl arrows request file switching and preserve field navigation", async () => {
  const ui = viewerFixture();
  await ui.opening; await settle();
  ui.key("ArrowRight"); await settle();
  assert.equal(ui.state().page, 2);
  for (const [key, direction] of [["ArrowLeft", -1], ["ArrowRight", 1]]) {
    assert.equal(ui.key(key, "DIV", { ctrlKey: true }), true);
    assert.equal(ui.sent.at(-1).type, "navigate");
    assert.equal(ui.sent.at(-1).direction, direction);
    assert.equal(ui.state().page, 2);
  }
  const count = ui.sent.length;
  assert.equal(ui.key("ArrowLeft", "INPUT", { ctrlKey: true }), false);
  assert.equal(ui.key("ArrowRight", "DIV", { ctrlKey: true, shiftKey: true }), false);
  assert.equal(ui.sent.length, count);
  ui.windowEvents.get("pagehide")();
});

test("rapid page changes cancel stale renders and closing erases the canvas and processor", async () => {
  const ui = viewerFixture({ delayed: true });
  await ui.opening; await settle();
  ui.control("page", { direction: 1 }); ui.control("page", { direction: 1 }); await settle();
  assert.equal(ui.renders[0].cancelled, true);
  assert.equal(ui.renders.at(-1).number, 3);
  ui.renders.at(-1).finish(); await settle();
  assert.equal(ui.element("pdf-text").textContent, "Page 3 text");
  assert.ok(ui.pages[0].cleaned);
  const canvas = ui.element("pdf-paper").firstElementChild;
  ui.windowEvents.get("pagehide")(); await settle();
  assert.deepEqual(ui.cleanup(), { destroyed: true, disconnected: true });
  assert.equal(canvas.width, 0);
  assert.equal(ui.element("pdf-paper").children.length, 0);
  assert.equal(ui.element("pdf-text").textContent, "");
});

test("suspending a retained PDF preserves its document and restores its page and custom zoom", async () => {
  const ui = viewerFixture();
  await ui.opening; await settle();
  ui.control("page", { value: 2 });
  ui.control("zoom", { value: 1.5 });
  await settle();
  const count = ui.renders.length;
  const visibility = (visible) => ui.windowEvents.get("message")({ source: ui.parent, data: { channel: "fileencrypt-preview", type: "visibility", visible } });
  visibility(false);
  ui.control("zoom", { value: 1.5 });
  await settle();
  assert.equal(ui.renders.length, count);
  assert.equal(ui.cleanup().destroyed, false);
  visibility(true);
  await settle();
  assert.equal(ui.renders.at(-1).number, 2);
  assert.equal(ui.state().scale, 1.5);
  assert.equal(ui.state().mode, "custom");
  assert.equal(ui.cleanup().destroyed, false);
  ui.windowEvents.get("pagehide")();
});

test("PDF header commands accept only the parent and valid page or zoom values", async () => {
  const ui = viewerFixture();
  await ui.opening; await settle();
  const before = ui.renders.length;
  ui.control("page", { value: 2 }, {});
  ui.control("page", { value: Infinity });
  ui.control("zoom", { value: 100 });
  ui.control("zoom", { value: "javascript:alert(1)" });
  await settle();
  assert.equal(ui.renders.length, before);
  assert.equal(ui.state().page, 1);
  ui.control("page", { value: 2 }); await settle();
  assert.equal(ui.state().page, 2);
  ui.control("zoom", { value: "width" }); await settle();
  assert.equal(ui.state().mode, "width");
  assert.equal(ui.state().scale, 2);
  ui.windowEvents.get("pagehide")();
});

test("password requests reveal the form, clear submitted secrets and allow retry", async () => {
  const ui = viewerFixture({ password: true });
  const passwords = [];
  ui.task.onPassword((value) => passwords.push(value), 1);
  assert.equal(ui.element("pdf-password-form").hidden, false);
  assert.equal(ui.element("pdf-password").focused, true);
  assert.ok(ui.sent.some(({ type }) => type === "ready"));
  ui.element("pdf-password").value = "secret";
  ui.element("pdf-password-form").handlers.get("submit")({ preventDefault() {} });
  assert.deepEqual(passwords, ["secret"]);
  assert.equal(ui.element("pdf-password").value, "");
  ui.task.onPassword(() => {}, 2);
  assert.match(ui.element("pdf-password-error").textContent, /Incorrect password/);
  assert.equal(ui.element("pdf-unlock").disabled, false);
  ui.resolve(); await ui.opening; await settle();
  assert.equal(ui.element("pdf-password-form").hidden, true);
  assert.equal(ui.sent.filter(({ type }) => type === "ready").length, 1);
});

test("invalid PDFs report failure to the host and ignore forged theme messages", async () => {
  const ui = viewerFixture({ password: true });
  ui.windowEvents.get("message")({ source: {}, data: { channel: "fileencrypt-preview", type: "theme", theme: "dark" } });
  ui.reject(); await ui.opening;
  assert.equal(ui.sent.at(-1).type, "error");
  assert.equal(ui.sent.at(-1).phase, "document");
  assert.equal(ui.sent.at(-1).reason, "Invalid PDF");
  ui.windowEvents.get("pagehide")();
});

test("a missing bundled processor reports the startup cause instead of attempting an external worker", async () => {
  const ui = viewerFixture({ processor: false });
  await ui.opening;
  assert.equal(ui.sent.at(-1).type, "error");
  assert.equal(ui.sent.at(-1).reason, "The bundled PDF processor is unavailable.");
  assert.equal(ui.workerAttempts(), 0);
  ui.windowEvents.get("pagehide")();
});
