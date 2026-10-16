import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parse } from "parse5";

const root = fileURLToPath(new URL("../src/", import.meta.url));
const read = (name) => readFileSync(resolve(root, name), "utf8");
const attributes = (node) => Object.fromEntries((node.attrs ?? []).map(({ name, value }) => [name, value]));
const textOf = (node) => node.value ?? (node.childNodes ?? []).map(textOf).join("");

export function inspectHtml(html) {
  const nodes = [], ids = new Map();
  function visit(node) {
    if (node.tagName) {
      nodes.push(node);
      const attr = attributes(node);
      if (attr.id) {
        assert.ok(!ids.has(attr.id), `Duplicate HTML id: ${attr.id}`);
        ids.set(attr.id, node);
      }
    }
    for (const child of node.childNodes ?? []) visit(child);
  }
  visit(parse(html));
  const labels = new Set(nodes.filter((node) => node.tagName === "label" && textOf(node).trim())
    .map((node) => attributes(node).for).filter(Boolean));
  function hasName(node) {
    const attr = attributes(node);
    let parent = node.parentNode;
    while (parent) {
      if (parent.tagName === "label" && textOf(parent).trim()) return true;
      parent = parent.parentNode;
    }
    return Boolean(attr["aria-label"]?.trim() || attr["aria-labelledby"]?.trim()
      || labels.has(attr.id) || (node.tagName === "button" && textOf(node).trim()));
  }
  for (const node of nodes) {
    const attr = attributes(node);
    for (const name of ["for", "aria-labelledby", "aria-describedby", "aria-controls"]) {
      for (const id of (attr[name] ?? "").trim().split(/\s+/).filter(Boolean)) {
        assert.ok(ids.has(id), `${node.tagName} ${attr.id ?? ""}: ${name} references missing ${id}`);
      }
    }
    if (["select", "textarea", "button", "progress"].includes(node.tagName)
      || (node.tagName === "input" && attr.type !== "hidden")) {
      assert.ok(hasName(node), `${node.tagName} ${attr.id ?? ""} has no explicit accessible name`);
    }
    if (node.tagName === "dialog") assert.ok(hasName(node), `Dialog ${attr.id} has no accessible name`);
    if (attr.role === "tab") {
      assert.equal(node.tagName, "button", `Tab ${attr.id} must support native keyboard activation`);
      assert.ok(["true", "false"].includes(attr["aria-selected"]), `Tab ${attr.id} needs aria-selected`);
      assert.equal(attributes(ids.get(attr["aria-controls"])).role, "tabpanel", `Tab ${attr.id} controls no tabpanel`);
    }
  }
  return { nodes, ids };
}

export function checkPage(filename, sourceFiles, aliases = []) {
  const { nodes, ids } = inspectHtml(read(filename));
  let selectors = 0;
  for (const [sourceFile, helper, prefix = ""] of sourceFiles) {
    const source = read(sourceFile);
    const escaped = helper.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const pattern = new RegExp(`(?:${escaped}|document\\.getElementById)\\(\\s*["']([^"']+)["']\\s*\\)`, "g");
    for (const match of source.matchAll(pattern)) {
      const id = match[0].startsWith("document.") ? match[1] : prefix + match[1];
      // This single option is created by the preview script before use.
      const dynamic = id === "preview-zoom-custom" && source.includes('custom.id = "preview-zoom-custom"');
      assert.ok(ids.has(id) || dynamic || aliases.includes(id), `${sourceFile} targets missing #${id} in ${filename}`);
      selectors++;
    }
  }
  for (const node of nodes) {
    const attr = attributes(node);
    const resource = node.tagName === "script" ? attr.src : node.tagName === "link" ? attr.href : null;
    if (resource && !/^[a-z]+:|^\/\//i.test(resource)) {
      assert.ok(existsSync(resolve(dirname(resolve(root, filename)), resource.replace(/^\//, ""))), `Missing resource ${resource}`);
    }
  }
  return { page: filename, ids: ids.size, selectors };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  console.log(JSON.stringify([
    checkPage("index.html", [["main.js", "$"], ["file-picker.js", "$", "picker-"], ["sandbox-preview.js", "previewElement"]]),
    checkPage("sandbox-preview.html", [["sandbox-preview.js", "previewElement"]], ["sandbox-inline-preview"]),
  ], null, 2));
}
