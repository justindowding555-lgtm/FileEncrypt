import js from "@eslint/js";
import globals from "globals";

export default [
  { ignores: ["node_modules/**", "src-tauri/target/**", "fuzz/target/**", "src/explorer-icons.js", "src/sandbox-hashes.generated.js"] },
  { ...js.configs.recommended, files: ["src/**/*.js", "scripts/**/*.mjs", "tests/**/*.mjs", "eslint.config.mjs"],
    // Browser entry points intentionally expose declarations to other scripts.
    rules: { ...js.configs.recommended.rules, "no-unused-vars": "off" } },
  { files: ["src/**/*.js"], languageOptions: { globals: { ...globals.browser,
    createFilePicker: "readonly", pathIdentity: "readonly", fileIconKind: "readonly", EXPLORER_ICONS: "readonly", SANDBOX_VIEWER_SCRIPT: "readonly",
    SANDBOX_VIEWER_SCRIPT_HASH: "readonly", SANDBOX_STYLE_HASH: "readonly", SANDBOX_STYLE: "readonly",
    SANDBOX_PDF_SCRIPT_HASH: "readonly", loadSandboxPdfAssets: "readonly",
    SANDBOX_IMAGE_ZOOMS: "readonly", createSandboxFrame: "readonly", sandboxDocument: "readonly",
    initPrivatePreview: "readonly", openInlinePrivatePreview: "readonly", closePrivatePreview: "readonly",
    discardInlinePrivatePreview: "readonly", previewWindow: "readonly" } } },
  { files: ["scripts/**/*.mjs", "tests/**/*.mjs", "eslint.config.mjs"], languageOptions: { globals: globals.node } },
];
