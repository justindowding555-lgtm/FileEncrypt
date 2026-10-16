import test from "node:test";
import assert from "node:assert/strict";
import { inspectHtml, checkPage } from "../scripts/check-html.mjs";

test("the shipped pages resolve selectors, resources, and accessible references", () => {
  checkPage("index.html", [["main.js", "$"], ["file-picker.js", "$", "picker-"], ["sandbox-preview.js", "previewElement"]]);
  checkPage("sandbox-preview.html", [["sandbox-preview.js", "previewElement"]], ["sandbox-inline-preview"]);
});
test("markup checking rejects duplicate IDs and broken accessible references", () => {
  assert.throws(() => inspectHtml('<p id="same"></p><p id="same"></p>'), /Duplicate/);
  assert.throws(() => inspectHtml('<button aria-labelledby="absent"></button>'), /missing/);
  assert.throws(() => inspectHtml('<input id="unnamed">'), /accessible name/);
  assert.throws(() => inspectHtml('<dialog id="unnamed"></dialog>'), /accessible name/);
});

test("the preview is a separate dialog with an icon close control", async () => {
  const { readFileSync } = await import("node:fs");
  const { ids } = inspectHtml(readFileSync(new URL("../src/index.html", import.meta.url), "utf8"));
  const preview = ids.get("sandbox-inline-preview");
  const sandbox = ids.get("sandbox-dialog");
  assert.equal(preview.tagName, "dialog");
  assert.equal(preview.parentNode, sandbox.parentNode);
  assert.ok(preview.attrs.find(({ name, value }) => name === "class" && value.includes("key-dialog")));
  assert.equal(ids.has("preview-back"), false);
  assert.equal(ids.get("preview-close").childNodes.some((node) => node.tagName === "svg"), true);
});
