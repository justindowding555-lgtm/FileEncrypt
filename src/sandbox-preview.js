const previewWindow = { generation: 0, sessionId: null, timer: null, closed: false, loading: false, frame: null, decoded: null, info: null, kind: null, scale: null, controlSize: 1, pdfPhase: null, pdfState: null,
  inline: false, initialized: false, retained: false, pinchEnabled: false, pinchSession: null, pinchRequest: 0, onClose: null, onNavigate: null, closing: null };
const previewElement = (id) => document.getElementById(id);
const previewInvoke = (command, args) => window.__TAURI__.core.invoke(command, args);
const previewFullscreen = { task: Promise.resolve(), active: false, previous: false, native: null };

function updatePrivateVideoFullscreen(active, error = false) {
  const visible = active && !previewWindow.closed && previewWindow.kind === "video" && Boolean(previewWindow.frame);
  previewElement("preview-content").classList.toggle("is-video-fullscreen", visible);
  if (previewWindow.kind === "video") {
    previewWindow.frame?.contentWindow?.postMessage({ channel: "fileencrypt-preview", type: "fullscreen", value: visible, error }, "*");
  }
}

function setPrivateVideoFullscreen(active) {
  const frame = previewWindow.frame;
  const generation = previewWindow.generation;
  // Serialize native changes so a late enter cannot win over Escape or closing.
  previewFullscreen.task = previewFullscreen.task.then(async () => {
    if (active && (previewWindow.closed || previewWindow.kind !== "video" || previewWindow.frame !== frame || previewWindow.generation !== generation)) return;
    if (active !== previewFullscreen.active) {
      if (active) {
        const native = window.__TAURI__?.window?.getCurrentWindow?.();
        if (!native?.setFullscreen) throw new Error("Native fullscreen is unavailable.");
        const previous = await native.isFullscreen();
        if (previewWindow.closed || previewWindow.frame !== frame || previewWindow.generation !== generation) return;
        await native.setFullscreen(true);
        previewFullscreen.native = native;
        previewFullscreen.previous = previous;
        previewFullscreen.active = true;
        if (previewWindow.closed || previewWindow.frame !== frame || previewWindow.generation !== generation) {
          await native.setFullscreen(previous);
          previewFullscreen.active = false;
          previewFullscreen.native = null;
          return;
        }
      } else {
        await previewFullscreen.native.setFullscreen(previewFullscreen.previous);
        previewFullscreen.active = false;
        previewFullscreen.native = null;
      }
    }
    updatePrivateVideoFullscreen(previewFullscreen.active);
  }).catch(() => updatePrivateVideoFullscreen(previewFullscreen.active, true));
  return previewFullscreen.task;
}

function setPrivatePreviewMessage(state, title, detail = "") {
  const message = previewElement("preview-message");
  message.hidden = false;
  message.setAttribute("data-state", state);
  previewElement("preview-state-icon").innerHTML = state === "loading" ? "" : EXPLORER_ICONS[state === "locked" ? "lock" : "fileAlert"];
  previewElement("preview-message-title").textContent = title;
  previewElement("preview-message-detail").textContent = detail;
  previewElement("retry-private-preview").hidden = state !== "error";
  previewElement("retry-private-preview").disabled = previewWindow.loading;
  previewElement("preview-supported-formats").hidden = state !== "unsupported";
}

function previewDeadline(promise) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Key-file access could not be confirmed.")), 1500);
    promise.then((value) => { clearTimeout(timer); resolve(value); }, (error) => { clearTimeout(timer); reject(error); });
  });
}

function clearPrivatePreview(keepNavigation = false) {
  void setPrivateVideoFullscreen(false);
  updatePrivateVideoFullscreen(false);
  previewWindow.retained = false;
  window.getSelection?.()?.removeAllRanges();
  previewWindow.generation++;
  clearTimeout(previewWindow.timer);
  previewWindow.timer = null;
  if (previewWindow.decoded) {
    clearTimeout(previewWindow.decoded.timer);
    previewWindow.decoded.reject(new Error("Preview cancelled."));
    previewWindow.decoded = null;
  }
  if (previewWindow.frame) previewWindow.frame.srcdoc = "";
  previewWindow.frame = null;
  previewWindow.scale = null;
  previewWindow.pdfPhase = null;
  previewWindow.pdfState = null;
  previewElement("preview-video-help").open = false;
  previewElement("preview-video-help").hidden = true;
  updatePrivatePdfControls();
  previewElement("preview-content").replaceChildren();
  previewElement("preview-content").hidden = true;
  previewElement("preview-content").classList.remove("is-preparing");
  previewElement("preview-content").removeAttribute("aria-hidden");
  previewElement("preview-content").removeAttribute("inert");
  if (!keepNavigation) {
    previewWindow.info = null;
    previewWindow.kind = null;
    previewElement("preview-image-toolbar").hidden = true;
    previewElement("preview-pdf-toolbar").hidden = true;
    previewElement("preview-image-name").textContent = "";
    previewElement("preview-image-position").textContent = "";
    previewElement("preview-previous-image").disabled = true;
    previewElement("preview-next-image").disabled = true;
  }
  document.title = previewWindow.inline ? "FileEncrypt" : "Private preview - FileEncrypt";
  syncInlinePreviewPinch();
}

function inlinePinchSession() {
  previewWindow.pinchSession ??= Promise.resolve().then(() => previewInvoke("begin_inline_pinch_session")).catch((error) => {
    previewWindow.pinchSession = null;
    throw error;
  });
  return previewWindow.pinchSession;
}

function syncInlinePreviewPinch() {
  // Gate the native fallback without changing WebView2 settings: those only
  // take effect after navigation. Loading, hidden and failed previews cannot zoom.
  if (!previewWindow.inline) return;
  const enabled = Boolean(!previewWindow.closed && !previewWindow.loading && previewWindow.frame
    && previewElement("preview-message").hidden && previewCanZoom());
  if (previewWindow.pinchEnabled === enabled) return;
  previewWindow.pinchEnabled = enabled;
  const request = ++previewWindow.pinchRequest;
  void inlinePinchSession().then((generation) => previewInvoke("set_inline_preview_pinch", { enabled, generation, request })).catch(() => {
    if (request === previewWindow.pinchRequest) previewWindow.pinchEnabled = false;
  });
}

function closePrivatePreview(locked = false) {
  if (previewWindow.closed && !(locked && previewWindow.retained)) return;
  void setPrivateVideoFullscreen(false);
  updatePrivateVideoFullscreen(false);
  const retain = !locked && previewWindow.inline && !previewWindow.loading && !previewWindow.decoded
    && previewWindow.frame && previewElement("preview-message").hidden
    && (previewWindow.kind !== "pdf" || previewWindow.pdfState?.pages > 0);
  previewWindow.closed = true;
  previewWindow.loading = false;
  syncInlinePreviewPinch();
  if (retain) {
    previewWindow.retained = true;
    previewWindow.frame.contentWindow.postMessage({ channel: "fileencrypt-preview", type: "visibility", visible: false }, "*");
    document.title = "FileEncrypt";
    previewWindow.onClose?.(false);
    schedulePrivatePreviewCheck();
    return;
  }
  clearPrivatePreview();
  previewWindow.sessionId = null;
  if (previewWindow.inline) previewWindow.onClose?.(locked);
  if (!previewWindow.inline) setPrivatePreviewMessage("locked", "Preview locked", "The saved key or sandbox is no longer available.");
  const closing = Promise.resolve(previewInvoke("close_sandbox_preview", { locked })).catch(() => {});
  previewWindow.closing = closing;
  return closing;
}

function discardInlinePrivatePreview() {
  if (!previewWindow.inline) return;
  previewWindow.closed = true;
  previewWindow.loading = false;
  previewWindow.sessionId = null;
  clearPrivatePreview();
  syncInlinePreviewPinch();
}

async function openInlinePrivatePreview(info, callbacks) {
  const generation = previewWindow.generation;
  await initPrivatePreview({ inline: true, ...callbacks });
  if (generation !== previewWindow.generation) return;
  const reuse = previewWindow.retained && previewWindow.frame && previewWindow.info?.sessionId === info.sessionId
    && previewWindow.info.item.id === info.item.id;
  previewWindow.closed = false;
  previewWindow.sessionId = info.sessionId;
  if (reuse) {
    previewWindow.retained = false;
    updatePrivatePreviewToolbar(info, previewWindow.kind);
    document.title = `${info.item.name.split(/[\\/]/).pop()} - FileEncrypt`;
    syncPrivatePreviewTheme();
    previewWindow.frame.contentWindow.postMessage({ channel: "fileencrypt-preview", type: "visibility", visible: true }, "*");
    previewWindow.onNavigate?.(info);
    schedulePrivatePreviewCheck();
    return;
  }
  return loadPrivatePreview(0, info);
}

function schedulePrivatePreviewCheck() {
  clearTimeout(previewWindow.timer);
  if ((previewWindow.closed && !previewWindow.retained) || !previewWindow.sessionId) return;
  const generation = previewWindow.generation;
  previewWindow.timer = setTimeout(async () => {
    try {
      await previewDeadline(previewInvoke("check_sandbox_preview"));
      if (generation === previewWindow.generation) schedulePrivatePreviewCheck();
    } catch {
      if (generation === previewWindow.generation) closePrivatePreview(true);
    }
  }, 500);
}

function updatePrivatePreviewToolbar(info, kind = info.item.kind) {
  previewWindow.info = info;
  previewWindow.kind = kind;
  const navigation = info.navigation || {};
  previewElement("preview-image-toolbar").hidden = kind !== "image";
  previewElement("preview-pdf-toolbar").hidden = kind !== "pdf";
  const videoHelp = previewElement("preview-video-help");
  videoHelp.hidden = kind !== "video";
  if (kind !== "video") videoHelp.open = false;
  updatePrivatePdfControls();
  previewElement("preview-navigation").hidden = !previewWindow.inline && kind !== "image";
  previewElement("preview-previous-image").disabled = previewWindow.loading || !navigation.previous;
  previewElement("preview-next-image").disabled = previewWindow.loading || !navigation.next;
  previewElement("preview-image-position").textContent = navigation.total ? `${navigation.index} / ${navigation.total}` : "";
  previewElement("preview-image-name").textContent = info.item.name.split(/[\\/]/).pop();
  previewElement("preview-image-zoom").disabled = previewWindow.loading;
  syncInlinePreviewPinch();
  previewElement("preview-zoom-in").disabled = previewWindow.loading || previewWindow.scale >= 4;
  previewElement("preview-zoom-out").disabled = previewWindow.loading || (previewWindow.scale !== null && previewWindow.scale <= 0.05);
}

function previewCanZoom() {
  return previewWindow.kind === "image" || previewWindow.kind === "video";
}

function sendPrivatePreviewZoom(detail) {
  if (previewWindow.closed || previewWindow.loading || !previewCanZoom()) return;
  previewWindow.frame?.contentWindow?.postMessage({ channel: "fileencrypt-preview", type: "zoom", ...detail }, "*");
}

function zoomSandboxPreviewBy(factor, anchor) {
  if (!Number.isFinite(factor) || factor <= 0) return;
  // The frame owns the current scale. Relative commands cannot overwrite a
  // newer wheel update while its zoom report is still crossing the frame boundary.
  sendPrivatePreviewZoom(anchor ? { factor, anchor } : { factor });
}

function applySandboxPreviewPinch(factor) {
  if (previewWindow.closed || previewWindow.loading || !previewCanZoom()) return;
  if (!Number.isFinite(factor) || factor < 0.2 || factor > 5 || Math.abs(factor - 1) < 0.001) return;
  zoomSandboxPreviewBy(factor, "pointer");
}

// Register before the first preview opens so enabling WebView2's input support
// cannot enable browser zoom elsewhere in the app. Frame events stay isolated.
window.addEventListener("wheel", (event) => {
  if (!event.ctrlKey) return;
  event.preventDefault();
  if (previewWindow.closed || previewWindow.loading || !previewWindow.frame) return;
  if (previewWindow.kind === "pdf") sendPrivatePdfControl("zoom", { direction: event.deltaY > 0 ? -1 : 1 });
  else if (previewCanZoom()) {
    const unit = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? 800 : 1;
    const delta = Math.max(-100, Math.min(100, event.deltaY * unit));
    zoomSandboxPreviewBy(Math.exp(-delta * 0.01));
  }
  else resizePrivatePreview(Math.max(1, Math.min(2, previewWindow.controlSize + (event.deltaY > 0 ? -0.25 : 0.25))));
}, { capture: true, passive: false });

function updatePrivatePdfControls() {
  const state = previewWindow.pdfState;
  const enabled = !previewWindow.closed && !previewWindow.loading && previewWindow.kind === "pdf" && state?.pages > 0;
  previewElement("preview-pdf-page").value = String(state?.page || 1);
  previewElement("preview-pdf-page").max = String(state?.pages || 1);
  previewElement("preview-pdf-total").textContent = `/ ${state?.pages || "—"}`;
  previewElement("preview-pdf-previous").disabled = !enabled || state.page <= 1;
  previewElement("preview-pdf-next").disabled = !enabled || state.page >= state.pages;
  for (const id of ["preview-pdf-page", "preview-pdf-zoom", "preview-pdf-rotate"]) previewElement(id).disabled = !enabled;
  previewElement("preview-pdf-zoom-out").disabled = !enabled || state.scale <= 0.01;
  previewElement("preview-pdf-zoom-in").disabled = !enabled || state.scale >= 4;
  if (state) {
    previewElement("preview-pdf-zoom-custom").hidden = state.mode !== "custom";
    previewElement("preview-pdf-zoom-custom").textContent = `${Math.round(state.scale * 100)}%`;
    previewElement("preview-pdf-zoom").value = state.mode;
  } else previewElement("preview-pdf-zoom").value = "page";
}

function receivePrivatePdfState(data) {
  if (!Number.isSafeInteger(data.pages) || data.pages < 0 || data.pages > 1000000
      || !Number.isSafeInteger(data.page) || data.page < 1 || data.page > Math.max(1, data.pages)
      || !Number.isFinite(data.scale) || data.scale <= 0 || data.scale > 4
      || !["page", "width", "custom"].includes(data.mode)) return;
  previewWindow.pdfState = { page: data.page, pages: data.pages, scale: data.scale, mode: data.mode };
  updatePrivatePdfControls();
}

function sendPrivatePdfControl(action, detail = {}) {
  if (previewWindow.closed || previewWindow.loading || previewWindow.kind !== "pdf" || !previewWindow.pdfState?.pages) return;
  previewWindow.frame?.contentWindow?.postMessage({ channel: "fileencrypt-preview", type: "pdf-control", action, ...detail }, "*");
}

function resizePrivatePreview(value) {
  if (!Number.isFinite(value) || value < 1 || value > 2 || previewWindow.closed) return;
  previewWindow.controlSize = value;
  (previewWindow.inline ? previewElement("sandbox-inline-preview") : document.documentElement).style.fontSize = `${14 * value}px`;
  if (!previewCanZoom()) previewWindow.frame?.contentWindow?.postMessage({ channel: "fileencrypt-preview", type: "size", value }, "*");
}

function syncPrivatePreviewTheme() {
  const theme = document.documentElement.dataset.theme;
  if (theme !== "light" && theme !== "dark") return;
  previewWindow.frame?.contentWindow?.postMessage({ channel: "fileencrypt-preview", type: "theme", theme }, "*");
}

function updatePrivatePreviewZoom(scale, fit) {
  if (!Number.isFinite(scale) || scale <= 0 || scale > 4 || typeof fit !== "boolean") return;
  const select = previewElement("preview-image-zoom");
  previewWindow.scale = scale;
  const custom = previewElement("preview-zoom-custom");
  const preset = SANDBOX_IMAGE_ZOOMS.find((zoom) => Math.abs(scale - zoom / 100) < 0.00001);
  custom.hidden = fit || Boolean(preset);
  custom.value = String(scale);
  custom.textContent = `${Math.round(scale * 100)}%`;
  select.value = fit ? "fit" : preset ? String(preset / 100) : String(scale);
  previewElement("preview-zoom-out").disabled = previewWindow.loading || scale <= 0.05;
  previewElement("preview-zoom-in").disabled = previewWindow.loading || scale >= 4;
}

function waitForPrivatePreviewDecode(generation) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      const pdfMessages = {
        document: "The PDF could not be opened in time. Close and reopen the preview, or try another document.",
        render: "The first PDF page could not be rendered in time. Close and reopen the preview, or try another document.",
      };
      reject(new Error(previewWindow.kind === "pdf"
        ? pdfMessages[previewWindow.pdfPhase] || "The PDF viewer did not start in time. Close and reopen the preview."
        : "This file could not be decoded in time. Try again or open another file."));
    }, previewWindow.kind === "pdf" ? 45000 : 15000);
    previewWindow.decoded = { generation, resolve, reject, timer };
  });
}

function readPrivatePreviewContent(kind) {
  const reading = Promise.resolve(previewInvoke("read_sandbox_preview"));
  if (kind !== "pdf") return reading;
  return new Promise((resolve, reject) => {
    let expired = false;
    const timer = setTimeout(() => {
      expired = true;
      reject(new Error("The PDF data could not be read in time. Close and reopen the preview."));
    }, 30000);
    reading.then((content) => {
      clearTimeout(timer);
      if (expired) { if (content) content.data = ""; }
      else resolve(content);
    }, (error) => { clearTimeout(timer); if (!expired) reject(error); });
  });
}

async function showPrivatePreviewError(message) {
  clearPrivatePreview(true);
  const generation = previewWindow.generation;
  previewWindow.loading = true;
  const unsupported = message.startsWith("This file type has no in-app preview.");
  setPrivatePreviewMessage(unsupported ? "unsupported" : "error",
    unsupported ? "No preview for this file" : "Preview unavailable",
    unsupported ? "This format can’t be previewed in FileEncrypt; Office files aren’t supported." : message);
  schedulePrivatePreviewCheck();
  await previewInvoke("cancel_sandbox_preview_read").catch(() => {});
  if (previewWindow.closed || generation !== previewWindow.generation) return;
  previewWindow.loading = false;
  previewElement("retry-private-preview").disabled = false;
  if (previewWindow.info) updatePrivatePreviewToolbar(previewWindow.info, previewWindow.kind);
  for (const id of ["preview-image-zoom", "preview-zoom-in", "preview-zoom-out"]) previewElement(id).disabled = true;
}

function handlePrivatePreviewMessage(event) {
  if ((previewWindow.closed && !previewWindow.retained) || !event.source || event.source !== previewWindow.frame?.contentWindow || event.origin !== "null" || event.data?.channel !== "fileencrypt-preview") return;
  const data = event.data;
  if (previewWindow.retained) {
    if (data.type === "error" && data.kind === previewWindow.kind) {
      discardInlinePrivatePreview();
      previewWindow.closing = Promise.resolve(previewInvoke("close_sandbox_preview", { locked: false })).catch(() => {});
    }
    return;
  }
  if (data.type === "ready" && data.kind === previewWindow.kind) previewWindow.decoded?.resolve();
  else if (data.type === "pdf-state" && data.kind === "pdf" && previewWindow.kind === "pdf") receivePrivatePdfState(data);
  else if (data.type === "progress" && data.kind === "pdf" && previewWindow.kind === "pdf" && previewWindow.loading) {
    const titles = { document: "Opening PDF document", render: "Rendering the first page" };
    if (!Object.hasOwn(titles, data.phase)) return;
    previewWindow.pdfPhase = data.phase;
    setPrivatePreviewMessage("loading", titles[data.phase]);
  }
  else if (data.type === "error" && data.kind === previewWindow.kind) {
    if (data.kind === "pdf") console.error("PDF preview failed", {
      phase: typeof data.phase === "string" ? data.phase.slice(0, 40) : "unknown",
      reason: typeof data.reason === "string" ? data.reason.slice(0, 500) : "No diagnostic was provided.",
    });
    const message = data.kind === "image" ? "This image is damaged or cannot be displayed. Try another image."
      : data.kind === "pdf" ? "This PDF could not be opened. Try again or choose another document."
      : "This media file is damaged or its codec is not supported by the system viewer.";
    if (previewWindow.decoded) previewWindow.decoded.reject(new Error(message));
    else void showPrivatePreviewError(message);
  } else if (data.type === "close") closePrivatePreview();
  else if (data.type === "fullscreen" && previewWindow.kind === "video" && typeof data.value === "boolean") void setPrivateVideoFullscreen(data.value);
  else if (data.type === "navigate" && (data.direction === -1 || data.direction === 1)) navigatePrivatePreview(data.direction);
  else if (data.type === "zoom" && previewWindow.kind === "image") {
    updatePrivatePreviewZoom(data.scale, data.fit);
  }
  else if (data.type === "size" && !previewCanZoom()) resizePrivatePreview(data.value);
}

function navigatePrivatePreview(direction) {
  if (direction !== -1 && direction !== 1) return;
  if (previewWindow.closed || previewWindow.loading || (!previewWindow.inline && previewWindow.kind !== "image")) return;
  if (!(direction === -1 ? previewWindow.info?.navigation?.previous : previewWindow.info?.navigation?.next)) return;
  return loadPrivatePreview(direction);
}

async function loadPrivatePreview(direction = 0, initialInfo = null) {
  if (previewWindow.closed || previewWindow.loading) return;
  previewWindow.loading = true;
  clearPrivatePreview(Boolean(direction));
  const generation = previewWindow.generation;
  setPrivatePreviewMessage("loading", "Preparing your file");
  let content;
  try {
    await previewInvoke("cancel_sandbox_preview_read");
    if (previewWindow.closed || generation !== previewWindow.generation) return;
    const info = initialInfo || await previewDeadline(previewInvoke(direction ? "navigate_sandbox_preview" : "sandbox_preview_info", direction ? { direction } : undefined));
    if (previewWindow.closed || generation !== previewWindow.generation) return;
    previewWindow.sessionId = info.sessionId;
    schedulePrivatePreviewCheck();
    document.title = `${info.item.name.split(/[\\/]/).pop()} - FileEncrypt`;
    updatePrivatePreviewToolbar(info);
    previewWindow.onNavigate?.(info);
    if (info.item.kind === "pdf") setPrivatePreviewMessage("loading", "Reading your PDF");
    content = await readPrivatePreviewContent(info.item.kind);
    if (previewWindow.closed || generation !== previewWindow.generation) return;
    await previewDeadline(previewInvoke("check_sandbox_preview", { fresh: true }));
    if (previewWindow.closed || generation !== previewWindow.generation) return;
    updatePrivatePreviewToolbar(info, content.kind);
    if (content.kind === "pdf") setPrivatePreviewMessage("loading", "Loading PDF viewer");
    const pdfAssets = content.kind === "pdf" ? await loadSandboxPdfAssets() : null;
    if (previewWindow.closed || generation !== previewWindow.generation) return;
    const frame = createSandboxFrame(content, info.item.name, previewWindow.inline, pdfAssets);
    if (content.kind === "pdf") setPrivatePreviewMessage("loading", "Starting PDF viewer");
    previewWindow.frame = frame;
    const decoded = waitForPrivatePreviewDecode(generation);
    // Let the frame load at its actual viewport size underneath the spinner.
    previewElement("preview-content").replaceChildren(frame);
    previewElement("preview-content").setAttribute("aria-hidden", "true");
    previewElement("preview-content").setAttribute("inert", "");
    previewElement("preview-content").classList.add("is-preparing");
    previewElement("preview-content").hidden = false;
    await decoded;
    if (previewWindow.closed || generation !== previewWindow.generation) return;
    clearTimeout(previewWindow.decoded.timer);
    previewWindow.decoded = null;
    resizePrivatePreview(previewCanZoom() ? 1 : previewWindow.controlSize);
    syncPrivatePreviewTheme();
    await previewDeadline(previewInvoke("check_sandbox_preview", { fresh: true }));
    if (previewWindow.closed || generation !== previewWindow.generation) return;
    previewElement("preview-content").removeAttribute("aria-hidden");
    previewElement("preview-content").removeAttribute("inert");
    previewElement("preview-content").classList.remove("is-preparing");
    previewElement("preview-message").hidden = true;
  } catch (error) {
    if (previewWindow.closed || generation !== previewWindow.generation) return;
    const message = typeof error === "string" ? error : String(error?.message || "Unable to open this preview.");
    if (message.startsWith("Sandbox locked") || /Key-file access/.test(message)) closePrivatePreview(true);
    else {
      await showPrivatePreviewError(message);
    }
  } finally {
    if (content) content.data = "";
    if (generation === previewWindow.generation) {
      previewWindow.loading = false;
      if (previewWindow.info) updatePrivatePreviewToolbar(previewWindow.info, previewWindow.kind);
    }
  }
}

async function initPrivatePreview({ inline = false, onClose = null, onNavigate = null } = {}) {
  previewWindow.inline = inline;
  previewWindow.onClose = onClose;
  previewWindow.onNavigate = onNavigate;
  if (previewWindow.initialized) return;
  previewWindow.initialized = true;
  previewElement("preview-close").addEventListener("click", () => closePrivatePreview());
  document.addEventListener("pointerdown", (event) => {
    const help = previewElement("preview-video-help");
    if (help.open && !help.contains(event.target)) help.open = false;
  });
  window.addEventListener("blur", () => { previewElement("preview-video-help").open = false; });
  if (inline) {
    void inlinePinchSession().catch(() => {});
    previewWindow.closed = true;
    previewElement("sandbox-inline-preview").addEventListener("cancel", (event) => {
      event.preventDefault();
      closePrivatePreview();
    });
    previewElement("sandbox-inline-preview").addEventListener("close", () => {
      if (!previewElement("sandbox-inline-preview").open && !previewWindow.closed) closePrivatePreview();
    });
  }
  for (const [id, label, key] of [["preview-previous-image", "Previous file", "ArrowLeft"], ["preview-next-image", "Next file", "ArrowRight"]]) {
    previewElement(id).setAttribute("aria-label", label);
    previewElement(id).setAttribute("aria-keyshortcuts", `Control+${key}`);
    previewElement(id).title = `${label} (Ctrl+${key === "ArrowLeft" ? "Left" : "Right"} arrow)`;
  }
  const options = ["fit", ...SANDBOX_IMAGE_ZOOMS.map((zoom) => String(zoom / 100))].map((value) => {
    const option = document.createElement("option");
    option.value = value;
    option.textContent = value === "fit" ? "Fit to window" : `${Math.round(Number(value) * 100)}%`;
    return option;
  });
  const custom = document.createElement("option");
  custom.id = "preview-zoom-custom";
  custom.hidden = true;
  previewElement("preview-image-zoom").replaceChildren(...options, custom);
  previewElement("preview-image-zoom").addEventListener("change", (event) => sendPrivatePreviewZoom({ value: event.target.value === "fit" ? "fit" : Number(event.target.value) }));
  previewElement("preview-zoom-in").addEventListener("click", () => sendPrivatePreviewZoom({ direction: 1 }));
  previewElement("preview-zoom-out").addEventListener("click", () => sendPrivatePreviewZoom({ direction: -1 }));
  previewElement("preview-previous-image").addEventListener("click", () => navigatePrivatePreview(-1));
  previewElement("preview-next-image").addEventListener("click", () => navigatePrivatePreview(1));
  previewElement("preview-pdf-previous").addEventListener("click", () => sendPrivatePdfControl("page", { direction: -1 }));
  previewElement("preview-pdf-next").addEventListener("click", () => sendPrivatePdfControl("page", { direction: 1 }));
  previewElement("preview-pdf-page").addEventListener("change", (event) => {
    const value = Number(event.target.value);
    if (event.target.value.trim() && Number.isFinite(value)) sendPrivatePdfControl("page", { value: Math.trunc(value) });
    else updatePrivatePdfControls();
  });
  previewElement("preview-pdf-zoom-out").addEventListener("click", () => sendPrivatePdfControl("zoom", { direction: -1 }));
  previewElement("preview-pdf-zoom-in").addEventListener("click", () => sendPrivatePdfControl("zoom", { direction: 1 }));
  previewElement("preview-pdf-zoom").addEventListener("change", (event) => {
    const value = event.target.value;
    if (value === "page" || value === "width") sendPrivatePdfControl("zoom", { value });
    else if (Number.isFinite(Number(value))) sendPrivatePdfControl("zoom", { value: Number(value) });
  });
  previewElement("preview-pdf-rotate").addEventListener("click", () => sendPrivatePdfControl("rotate"));
  window.addEventListener("message", handlePrivatePreviewMessage);
  window.addEventListener("fileencrypt-theme-changed", syncPrivatePreviewTheme);
  document.addEventListener("contextmenu", (event) => {
    if (!previewWindow.closed && previewWindow.kind === "image") event.preventDefault();
  }, true);
  previewElement("retry-private-preview").addEventListener("click", () => loadPrivatePreview());
  await window.__TAURI__.event.listen("sandbox-preview-pinch", ({ payload }) => applySandboxPreviewPinch(payload));
  if (!inline) window.addEventListener("pagehide", () => { clearPrivatePreview(); void previewInvoke("cancel_sandbox_preview_read").catch(() => {}); });
  document.addEventListener("keydown", (event) => {
    if (previewWindow.closed) return;
    if (event.key === "Escape" && previewElement("preview-video-help").open) {
      event.preventDefault();
      event.stopPropagation();
      previewElement("preview-video-help").open = false;
      previewElement("preview-video-shortcuts").focus();
      return;
    }
    if (event.key === "Escape" && previewFullscreen.active) {
      event.preventDefault();
      event.stopPropagation();
      void setPrivateVideoFullscreen(false);
      return;
    }
    if (event.ctrlKey && !event.altKey && !event.metaKey && !event.shiftKey && ["ArrowLeft", "ArrowRight"].includes(event.key)
        && !["INPUT", "SELECT", "TEXTAREA"].includes(event.target?.tagName) && !event.target?.isContentEditable) {
      event.preventDefault();
      navigatePrivatePreview(event.key === "ArrowRight" ? 1 : -1);
      return;
    }
    if (previewWindow.kind === "image" && !event.altKey && (event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "a") {
      event.preventDefault();
      window.getSelection?.()?.removeAllRanges();
    }
    else if (event.key === "Escape" || previewWindow.inline && event.altKey && event.key === "ArrowLeft") {
      event.preventDefault();
      event.stopPropagation();
      closePrivatePreview();
    }
    else if (!event.altKey && (event.ctrlKey || event.metaKey) && ["+", "=", "-", "0"].includes(event.key)) {
      event.preventDefault();
      if (previewWindow.kind === "pdf") sendPrivatePdfControl("zoom", event.key === "0" ? { value: "page" } : { direction: event.key === "-" ? -1 : 1 });
      else if (!previewCanZoom()) resizePrivatePreview(event.key === "0" ? 1 : Math.max(1, Math.min(2, previewWindow.controlSize + (event.key === "-" ? -0.25 : 0.25))));
      else if (event.key === "0") sendPrivatePreviewZoom({ value: "fit" });
      else sendPrivatePreviewZoom({ direction: event.key === "-" ? -1 : 1 });
    }
    else if (!event.altKey && !event.ctrlKey && !event.metaKey && !["SELECT", "INPUT", "TEXTAREA"].includes(event.target?.tagName)) {
      if (previewWindow.kind === "pdf") {
        if (["ArrowLeft", "ArrowRight", "PageUp", "PageDown", "Home", "End", "+", "=", "-", "0", "r", "R"].includes(event.key)) {
          event.preventDefault();
          if (["ArrowLeft", "ArrowRight", "PageUp", "PageDown"].includes(event.key)) sendPrivatePdfControl("page", { direction: ["ArrowRight", "PageDown"].includes(event.key) ? 1 : -1 });
          else if (event.key === "Home" || event.key === "End") sendPrivatePdfControl("page", { value: event.key === "Home" ? 1 : previewWindow.pdfState?.pages });
          else if (event.key.toLowerCase() === "r") sendPrivatePdfControl("rotate");
          else sendPrivatePdfControl("zoom", event.key === "0" ? { value: "page" } : { direction: event.key === "-" ? -1 : 1 });
        }
      } else if (previewWindow.kind === "video" && ["+", "=", "-", "0"].includes(event.key)) {
        event.preventDefault();
        sendPrivatePreviewZoom(event.key === "0" ? { value: "fit" } : { direction: event.key === "-" ? -1 : 1 });
      } else if (event.key === "ArrowLeft" || event.key === "ArrowRight") navigatePrivatePreview(event.key === "ArrowRight" ? 1 : -1);
    }
  }, true);
  if (inline) return;
  await window.__TAURI__.event.listen("sandbox-locked", ({ payload }) => {
    if (!previewWindow.sessionId || payload === previewWindow.sessionId) closePrivatePreview(true);
  });
  await window.__TAURI__.event.listen("key-status-changed", ({ payload }) => {
    if (!payload.sandboxAvailable) closePrivatePreview(true);
  });
  await loadPrivatePreview();
}
