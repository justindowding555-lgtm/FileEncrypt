import { execFileSync } from "node:child_process";
import { copyFileSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, extname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { transformSync } from "esbuild";
import { minify } from "html-minifier-terser";

const root = new URL("../", import.meta.url);

export async function stageFrontend(projectRoot = root) {
  const dist = fileURLToPath(new URL("dist/", projectRoot));
  mkdirSync(dist, { recursive: true });
  const directory = mkdtempSync(join(dist, "frontend-"));
  const cleanup = () => rmSync(directory, { recursive: true, force: true, maxRetries: 3 });

  try {
    const assets = join(directory, "assets");
    const cwd = fileURLToPath(projectRoot);
    // Use the same tracked inputs as release provenance, plus files generated
    // by buildSandboxCsp before the wrapper starts Tauri.
    const tracked = execFileSync("git", ["ls-files", "-z", "--", "src/"], { cwd, encoding: "utf8" });
    const inputs = new Set(tracked.split("\0").filter(Boolean));
    if (!inputs.has("src/index.html")) throw new Error("Build from a Git checkout containing src/index.html.");
    inputs.add("src/sandbox-hashes.generated.js");
    inputs.add("src/sandbox-pdf-assets.generated.json");
    for (const input of inputs) {
      // Package the installed PDF.js notices under the usual filename.
      const sourceName = input === "src/pdfjs.LICENSE.txt" ? "src/pdfjs.LICENSE.generated.txt" : input;
      const sourcePath = join(cwd, sourceName);
      const path = join(assets, input.slice("src/".length));
      if (!lstatSync(sourcePath).isFile()) throw new Error("Expected a regular frontend asset: " + input);
      mkdirSync(dirname(path), { recursive: true });
      const extension = extname(input);
      if (![".html", ".css", ".js"].includes(extension)) {
        copyFileSync(sourcePath, path);
        continue;
      }
      const source = readFileSync(sourcePath, "utf8");
      // Without a new module format, esbuild keeps the classic-script globals.
      const output = extension === ".html"
        ? await minify(source, {
          caseSensitive: true,
          collapseWhitespace: true,
          conservativeCollapse: true,
          removeComments: true,
        })
        : transformSync(source, {
          loader: extension.slice(1),
          minify: true,
          legalComments: "inline",
          sourcefile: relative(assets, path),
        }).code;
      writeFileSync(path, output);
    }

    const tauriDir = fileURLToPath(new URL("src-tauri/", projectRoot));
    const frontendDist = relative(tauriDir, assets).split(sep).join("/");
    const config = join(directory, "tauri.frontend.conf.json");
    // The wrapper has already generated the sandbox assets and their CSP hashes.
    writeFileSync(config, JSON.stringify({ build: { frontendDist, beforeBuildCommand: null } }));
    return { config, cleanup };
  } catch (error) {
    cleanup();
    throw error;
  }
}
