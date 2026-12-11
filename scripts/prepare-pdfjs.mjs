import { readFileSync, readdirSync, writeFileSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";

// Keep PDF.js and its worker at the same pinned version. All rendering resources
// travel inside the opaque preview; the document cannot request external URLs.
export function preparePdfjs(root = new URL("../", import.meta.url)) {
  const read = (path) => readFileSync(new URL(path, root), "utf8");
  const binary = {};
  const licenses = [read("node_modules/pdfjs-dist/LICENSE")];
  for (const [kind, directory, extension] of [
    ["cMapUrl", "cmaps", ".bcmap"], ["standardFontDataUrl", "standard_fonts", null], ["wasmUrl", "wasm", ".wasm"],
  ]) {
    binary[kind] = {};
    for (const name of readdirSync(new URL(`node_modules/pdfjs-dist/${directory}/`, root)).sort()) {
      const path = `node_modules/pdfjs-dist/${directory}/${name}`;
      if (name.startsWith("LICENSE")) { licenses.push(`${directory}/${name}\n${read(path)}`); continue; }
      // QuickJS is for PDF scripting, which this read-only viewer never enables.
      if (name.startsWith("quickjs") || (extension && !name.endsWith(extension))) continue;
      binary[kind][name] = readFileSync(new URL(path, root)).toString("base64");
    }
  }
  const inlineJson = (value) => JSON.stringify(value).replace(/</g, "\\u003c");
  // Chromium/WebView2 cannot reliably start a worker from an opaque srcdoc.
  // Preload PDF.js's worker implementation in a separate lexical scope. Its
  // supported loopback transport then keeps parsing inside the isolated frame
  // without fetching, importing, or granting a same-origin worker access.
  const workerModule = read("node_modules/pdfjs-dist/legacy/build/pdf.worker.mjs");
  const workerExport = /^export \{ WorkerMessageHandler \};$/m;
  if (!workerExport.test(workerModule)) throw new Error("Unsupported PDF.js worker exports.");
  const workerScript = workerModule.replace(workerExport, "").replace(/\/\/# sourceMappingURL=.*$/m, "");
  const script = (read("node_modules/pdfjs-dist/legacy/build/pdf.mjs").replace(/\/\/# sourceMappingURL=.*$/m, "")
    + `\n(() => {\n${workerScript}\n})();\n`
    + "\n" + read("src/sandbox-pdf-viewer.js")
    + `\nstartSandboxPdf(globalThis.pdfjsLib, ${inlineJson(binary)});\n`).replace(/\r\n?/g, "\n");
  if (/<\/script/i.test(script)) throw new Error("PDF.js contains an unsafe inline script terminator.");
  const hash = `sha256-${createHash("sha256").update(script).digest("base64")}`;
  for (const [path, content] of [
    ["src/sandbox-pdf-assets.generated.json", JSON.stringify({ script, hash })],
    ["src/pdfjs.LICENSE.generated.txt", licenses.join("\n\n").replace(/\r\n?/g, "\n")],
  ]) {
    const target = new URL(path, root);
    if (!existsSync(target) || readFileSync(target, "utf8") !== content) writeFileSync(target, content);
  }
  return hash;
}
