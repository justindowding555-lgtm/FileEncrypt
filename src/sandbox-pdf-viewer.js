// Appended to the locally bundled PDF.js module by scripts/prepare-pdfjs.mjs.
// This code runs only inside an opaque, allow-scripts preview frame.
async function startSandboxPdf(pdfjs, binaries) {
  "use strict";
  const channel = "fileencrypt-preview";
  const send = (type, detail = {}) => parent.postMessage({ channel, type, kind: "pdf", ...detail }, "*");
  const $ = (id) => document.getElementById(id);
  const stage = $("pdf-stage"), paper = $("pdf-paper"), state = $("pdf-state");
  let disposed = false, suspended = false, announced = false, pdf = null, task = null;
  let pageNumber = 1, rotation = 0, scale = 1, zoomMode = "page", generation = 0, renderTask = null;
  let queue = Promise.resolve(), resizeTimer;
  const announce = () => { if (!announced && !disposed) { announced = true; send("ready"); } };
  const fail = (error, phase) => {
    if (disposed) return;
    const reason = String(error?.message || "The document processor could not start.").slice(0, 500);
    send("error", { phase, reason });
  };
  const decode = (value) => Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
  function controls() {
    send("pdf-state", { page: pageNumber, pages: pdf?.numPages || 0, scale, mode: zoomMode });
  }
  function render(resetScroll = false) {
    if (!pdf || disposed || suspended || !stage.clientWidth || !stage.clientHeight) return;
    const current = ++generation;
    renderTask?.cancel();
    queue = queue.catch(() => {}).then(async () => {
      if (disposed || current !== generation) return;
      if (!announced) send("progress", { phase: "render" });
      state.textContent = "Rendering page…";
      stage.setAttribute("aria-busy", "true");
      const page = await pdf.getPage(pageNumber);
      let canvas;
      try {
        if (disposed || current !== generation) return;
        const base = page.getViewport({ scale: 1, rotation: (page.rotate + rotation) % 360 });
        if (![base.width, base.height].every((value) => Number.isFinite(value) && value > 0)) throw new Error("Invalid page size");
        if (zoomMode === "page" || zoomMode === "width") {
          const width = Math.max(1, stage.clientWidth - 48) / base.width;
          scale = zoomMode === "width" ? width : Math.min(width, Math.max(1, stage.clientHeight - 48) / base.height);
          scale = Math.min(4, Math.max(0.01, scale));
        }
        const viewport = page.getViewport({ scale, rotation: (page.rotate + rotation) % 360 });
        // Bound both dimensions and backing pixels, including high-DPI displays.
        const density = Math.min(window.devicePixelRatio || 1, 2, 8192 / viewport.width, 8192 / viewport.height,
          Math.sqrt(12000000 / (viewport.width * viewport.height)));
        canvas = document.createElement("canvas");
        canvas.width = Math.max(1, Math.floor(viewport.width * density));
        canvas.height = Math.max(1, Math.floor(viewport.height * density));
        canvas.style.width = `${viewport.width}px`;
        canvas.style.height = `${viewport.height}px`;
        canvas.setAttribute("role", "img");
        canvas.setAttribute("aria-label", `Page ${pageNumber} of ${pdf.numPages}`);
        canvas.setAttribute("aria-describedby", "pdf-text");
        renderTask = page.render({ canvasContext: canvas.getContext("2d", { alpha: false }), viewport,
          transform: density === 1 ? null : [density, 0, 0, density, 0, 0],
          annotationMode: pdfjs.AnnotationMode.ENABLE });
        await renderTask.promise;
        renderTask = null;
        if (disposed || current !== generation) { canvas.width = canvas.height = 0; return; }
        const old = paper.firstElementChild;
        paper.replaceChildren(canvas);
        if (old) old.width = old.height = 0;
        if (resetScroll) { stage.scrollTop = 0; stage.scrollLeft = 0; }
        $("pdf-text").textContent = "";
        state.textContent = `Page ${pageNumber} of ${pdf.numPages}`;
        stage.setAttribute("aria-busy", "false");
        controls();
        announce();
        // Expose page text to assistive technology without active PDF links/forms.
        const text = await page.getTextContent().catch(() => ({ items: [] }));
        if (!disposed && current === generation) $("pdf-text").textContent = text.items.map((item) => item.str || "").join(" ").slice(0, 200000);
      } finally {
        if (canvas && paper.firstElementChild !== canvas) canvas.width = canvas.height = 0;
        page.cleanup();
      }
    }).catch((error) => {
      if (disposed || current !== generation || error?.name === "RenderingCancelledException") return;
      stage.setAttribute("aria-busy", "false");
      fail(error, "render");
    });
  }
  function navigate(value) {
    if (!pdf || !Number.isFinite(value)) return;
    const next = Math.max(1, Math.min(pdf.numPages, Math.trunc(value)));
    if (next === pageNumber) { controls(); return; }
    pageNumber = next;
    controls();
    render(true);
  }
  function zoom(direction) {
    if (!pdf) return;
    scale = Math.max(0.25, Math.min(4, scale * (direction > 0 ? 1.25 : 0.8)));
    zoomMode = "custom";
    controls();
    render();
  }
  document.addEventListener("keydown", (event) => {
    const field = ["INPUT", "SELECT", "TEXTAREA"].includes(event.target?.tagName);
    if (event.key === "Escape") { event.preventDefault(); send("close"); return; }
    if (!field && !event.target?.isContentEditable && event.ctrlKey && !event.altKey && !event.metaKey && !event.shiftKey && ["ArrowLeft", "ArrowRight"].includes(event.key)) {
      event.preventDefault();
      send("navigate", { direction: event.key === "ArrowRight" ? 1 : -1 });
      return;
    }
    if (field || event.altKey || ((event.ctrlKey || event.metaKey) && !["+", "=", "-", "0"].includes(event.key))) return;
    if (["ArrowLeft", "PageUp"].includes(event.key)) { event.preventDefault(); navigate(pageNumber - 1); }
    else if (["ArrowRight", "PageDown"].includes(event.key)) { event.preventDefault(); navigate(pageNumber + 1); }
    else if (event.key === "Home") { event.preventDefault(); navigate(1); }
    else if (event.key === "End") { event.preventDefault(); navigate(pdf?.numPages); }
    else if (["+", "=", "-"].includes(event.key)) { event.preventDefault(); zoom(event.key === "-" ? -1 : 1); }
    else if (event.key === "0") { event.preventDefault(); zoomMode = "page"; render(); }
    else if (event.key.toLowerCase() === "r") { event.preventDefault(); rotation = (rotation + 90) % 360; render(true); }
  }, true);
  window.addEventListener("wheel", (event) => {
    if (!event.ctrlKey) return;
    event.preventDefault();
    zoom(event.deltaY > 0 ? -1 : 1);
  }, { passive: false });
  window.addEventListener("message", (event) => {
    if (event.source !== parent || event.data?.channel !== channel) return;
    const data = event.data;
    if (data.type === "visibility" && typeof data.visible === "boolean") {
      suspended = !data.visible;
      clearTimeout(resizeTimer);
      if (!suspended) render();
    }
    if (data.type === "pdf-control" && pdf) {
      if (data.action === "page") {
        if (data.direction === -1 || data.direction === 1) navigate(pageNumber + data.direction);
        else if (Number.isFinite(data.value)) navigate(data.value);
      } else if (data.action === "zoom") {
        if (data.direction === -1 || data.direction === 1) zoom(data.direction);
        else if (data.value === "page" || data.value === "width") { zoomMode = data.value; render(); }
        else if (Number.isFinite(data.value) && data.value >= 0.25 && data.value <= 4) { zoomMode = "custom"; scale = data.value; render(); }
      } else if (data.action === "rotate") { rotation = (rotation + 90) % 360; render(true); }
    }
    if (data.type === "theme" && ["light", "dark"].includes(data.theme)) document.documentElement.dataset.theme = data.theme;
    if (data.type === "size" && Number.isFinite(data.value) && data.value >= 1 && data.value <= 2) {
      document.documentElement.style.fontSize = `${14 * data.value}px`;
    }
  });
  document.addEventListener("contextmenu", (event) => event.preventDefault());
  const observer = new ResizeObserver(() => {
    clearTimeout(resizeTimer);
    if (!suspended && zoomMode !== "custom") resizeTimer = setTimeout(() => render(), 100);
  });
  observer.observe(stage);
  window.addEventListener("pagehide", () => {
    disposed = true;
    ++generation;
    clearTimeout(resizeTimer);
    observer.disconnect();
    renderTask?.cancel();
    void task?.destroy().catch(() => {});
    const canvas = paper.firstElementChild;
    if (canvas) canvas.width = canvas.height = 0;
    paper.replaceChildren();
    $("pdf-text").textContent = "";
    $("pdf-password").value = "";
  });
  controls();
  const phase = "document";
  try {
    send("progress", { phase });
    if (!globalThis.pdfjsWorker?.WorkerMessageHandler) throw new Error("The bundled PDF processor is unavailable.");
    const dataElement = $("pdf-data");
    const bytes = decode(dataElement.textContent);
    dataElement.remove();
    task = pdfjs.getDocument({ data: bytes, useWorkerFetch: false,
      BinaryDataFactory: class {
        async fetch({ kind, filename }) {
          const encoded = binaries[kind]?.[filename];
          if (!encoded) throw new Error("Missing bundled PDF resource");
          return decode(encoded);
        }
      },
      enableXfa: false, isEvalSupported: false, useSystemFonts: false, isImageDecoderSupported: false,
      maxImageSize: 16000000, canvasMaxAreaInBytes: 48000000, verbosity: 0 });
    let submitPassword = null;
    const form = $("pdf-password-form");
    task.onPassword = (update, reason) => {
      if (disposed) return;
      submitPassword = update;
      form.hidden = false;
      stage.setAttribute("aria-busy", "false");
      $("pdf-password-error").textContent = reason === pdfjs.PasswordResponses.INCORRECT_PASSWORD ? "Incorrect password. Try again." : "Enter the password to view this PDF.";
      $("pdf-unlock").disabled = false;
      state.textContent = "Password required";
      announce();
      $("pdf-password").focus();
    };
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      if (!submitPassword || disposed) return;
      const password = $("pdf-password").value;
      $("pdf-password").value = "";
      $("pdf-unlock").disabled = true;
      state.textContent = "Opening PDF…";
      const update = submitPassword;
      submitPassword = null;
      update(password);
    });
    pdf = await task.promise;
    if (disposed) return;
    form.hidden = true;
    controls();
    render(true);
  } catch (error) { fail(error, phase); }
}
