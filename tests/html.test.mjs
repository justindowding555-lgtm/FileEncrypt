import test from "node:test";
import assert from "node:assert/strict";
import { inspectHtml, checkPage } from "../scripts/check-html.mjs";

test("the shipped pages resolve selectors, resources, and accessible references", () => {
  checkPage("index.html", [["main.js", "$"], ["file-picker.js", "$", "picker-"]]);
  checkPage("sandbox-preview.html", [["sandbox-preview.js", "previewElement"]]);
});
test("markup checking rejects duplicate IDs and broken accessible references", () => {
  assert.throws(() => inspectHtml('<p id="same"></p><p id="same"></p>'), /Duplicate/);
  assert.throws(() => inspectHtml('<button aria-labelledby="absent"></button>'), /missing/);
  assert.throws(() => inspectHtml('<input id="unnamed">'), /accessible name/);
  assert.throws(() => inspectHtml('<dialog id="unnamed"></dialog>'), /accessible name/);
});
