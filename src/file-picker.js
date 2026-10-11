// The filesystem picker shares the sandbox's explorer components, without previews.
function createFilePicker({ invoke, getState, isBlocked, icon, baseName, document }) {
  const $ = (id) => document.getElementById(`picker-${id}`);
  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
  const picker = { active: false, mode: "files", path: "", parent: null, lastPath: null,
    entries: [], locations: [], selected: new Map(), folder: null, history: [], historyIndex: -1,
    generation: 0, nameGeneration: 0, folderGeneration: 0, archiveGeneration: 0, loading: false, refreshing: false, navigationFailed: false, reading: false, checkingFolders: false, accepting: false,
    query: "", encryptedOnly: false, sort: "name", view: "details", error: "", rows: new Map(), resolve: null };
  let keyRevision = null, keyLoaded = false, keyFingerprint = null;
  const virtual = { entries: [], start: -1, end: -1, columns: 1, stride: 56, width: 0 };
  let changeTimer = null;
  const pendingChanges = { directory: false, reset: false };
  const pathKey = (path) => {
    const normalized = String(path || "").replace(/^\\\\\?\\UNC\\/i, "//").replace(/^\\\\\?\\/, "").replace(/\\/g, "/").replace(/\/$/, "");
    return /^[a-z]:|^\/\//i.test(normalized) ? normalized.toLowerCase() : normalized;
  };
  const clearChanges = () => {
    if (changeTimer !== null) clearTimeout(changeTimer);
    changeTimer = null;
    pendingChanges.directory = pendingChanges.reset = false;
  };
  const parentOf = (path) => {
    if (!path) return null;
    const index = Math.max(path.lastIndexOf("/"), path.lastIndexOf("\\"));
    return index < 0 ? null : index === 2 && path[1] === ":" ? path.slice(0, 3) : path.slice(0, index) || "/";
  };
  const nameOf = (entry) => entry.originalName || entry.name;
  const encrypted = (entry) => entry.encrypted || entry.encryptedArchive;
  const typeOf = (entry) => entry.folder ? "Folder" : entry.encryptedArchive ? "Encrypted ZIP" : entry.encrypted ? "Encrypted file" : entry.archive ? "ZIP archive" : "File";
  const chosen = (entry) => entry.folder ? picker.folder === entry.path : picker.selected.has(entry.path);

  function clear() {
    clearChanges();
    picker.active = false;
    picker.generation++;
    picker.nameGeneration++;
    picker.folderGeneration++;
    picker.archiveGeneration++;
    picker.entries = [];
    picker.locations = [];
    picker.selected.clear();
    picker.folder = null;
    picker.rows.clear();
    virtual.entries = [];
    virtual.start = virtual.end = -1;
    picker.history = [];
    picker.query = "";
    picker.error = "";
    picker.reading = picker.checkingFolders = picker.loading = picker.refreshing = picker.accepting = false;
    $("list").replaceChildren();
    $("list").style.height = "0px";
    $("scroll").scrollTop = 0;
    $("locations").replaceChildren();
    $("search").value = $("path").value = "";
    $("status").textContent = $("location-name").textContent = "";
  }

  function finish(selection = { paths: [], roots: {} }) {
    if (!picker.active) return;
    const resolve = picker.resolve;
    picker.resolve = null;
    clear();
    if ($("dialog").open) $("dialog").close();
    resolve?.(selection);
  }

  function updateRow(entry, button) {
    button.classList.toggle("is-encrypted", Boolean(encrypted(entry)));
    button.children[1].textContent = nameOf(entry);
    button.children[2].textContent = entry.originalName ? entry.name
      : entry.nameError ? "Name unavailable with this key" : entry.folder ? entry.folderError ? "Could not fully check this folder"
        : picker.encryptedOnly && entry.containsEncrypted === undefined ? "Checking for encrypted files…" : "Double-click to browse"
        : entry.encrypted ? "Encrypted filename" : entry.archive ? "Select the archive to view its contents" : entry.name;
    button.children[3].textContent = typeOf(entry);
    button.title = `${nameOf(entry)}\n${entry.path}${entry.nameError || entry.folderError ? `\n${entry.nameError || entry.folderError}` : ""}`;
    button.classList.toggle("is-selected", chosen(entry));
    button.setAttribute("aria-pressed", String(chosen(entry)));
    button.disabled = picker.accepting || !entry.selectable || (picker.mode === "folder" && !entry.folder);
  }

  function renderStatus() {
    const state = getState();
    $("key-state").textContent = state.keyLoaded ? "Key loaded" : "Names locked";
    $("status").textContent = picker.error || (picker.loading ? "Loading folder…"
      : picker.accepting ? "Adding selection…" : picker.refreshing ? "Refreshing folder…" : picker.checkingFolders ? "Checking folders for encrypted files…"
        : picker.reading ? "Reading encrypted filenames…"
          : picker.encryptedOnly && picker.entries.some((entry) => entry.folderError) ? "Folders that could not be fully checked stay visible."
        : state.keyLoaded ? "Original names are shown when this key can read them."
          : "Load a key first to see original encrypted filenames.");
    const count = picker.selected.size;
    $("selection").textContent = picker.mode === "folder" ? `Folder: ${baseName(picker.folder || picker.path) || "Choose a folder"}`
      : `${count} ${count === 1 ? "file" : "files"} selected`;
    $("accept").textContent = picker.mode === "folder" ? "Add folder" : `Add ${count === 1 ? "file" : "files"}`;
    $("accept").disabled = picker.loading || picker.accepting || (picker.mode === "files" ? !count : !picker.path || picker.navigationFailed);
    $("clear").disabled = picker.accepting || (!count && !picker.folder);
    $("system").disabled = picker.accepting;
    $("go").disabled = picker.accepting;
    $("refresh").disabled = picker.accepting || picker.loading || picker.refreshing || !picker.path;
    $("back").disabled = picker.accepting || picker.historyIndex <= 0;
    $("forward").disabled = picker.accepting || picker.historyIndex >= picker.history.length - 1;
    $("up").disabled = picker.accepting || !picker.parent;
  }

  function render(resetScroll = false) {
    if (resetScroll) $("scroll").scrollTop = 0;
    const query = picker.query.trim().toLocaleLowerCase();
    const entries = picker.entries.filter((entry) => (!picker.encryptedOnly || (entry.folder
      ? entry.selectable && entry.containsEncrypted !== false : encrypted(entry)))
      && (!query || `${nameOf(entry)} ${entry.name}`.toLocaleLowerCase().includes(query)));
    entries.sort((a, b) => Number(b.folder) - Number(a.folder)
      || (picker.sort === "type" ? collator.compare(typeOf(a), typeOf(b)) : 0)
      || collator.compare(nameOf(a), nameOf(b)) * (picker.sort === "name-desc" ? -1 : 1));
    $("list").className = picker.view === "grid" ? "explorer-grid" : "explorer-details";
    $("list-heading").hidden = picker.view !== "details";
    for (const view of ["grid", "details"]) {
      $(view).classList.toggle("is-active", picker.view === view);
      $(view).setAttribute("aria-pressed", String(picker.view === view));
    }
    $("location-name").textContent = picker.query ? "Search results" : baseName(picker.path) || picker.path || "Choose files";
    $("item-count").textContent = `${entries.length} ${entries.length === 1 ? "item" : "items"}`;
    virtual.entries = entries;
    drawWindow(true);
    $("empty").hidden = entries.length > 0 || picker.loading;
    $("empty-message").textContent = picker.query ? "Try an original name or an encrypted filename."
      : picker.error ? "Enter another folder path or use the system picker." : "Choose another folder or change the filter.";
    renderStatus();
  }

  // Only viewport rows and a small buffer exist in the DOM. Selection and
  // authenticated names belong to entries, so scrolling never loses them.
  function drawWindow(force = false) {
    const list = $("list"), scroll = $("scroll");
    const css = document.defaultView?.getComputedStyle(list);
    const metric = (name, fallback) => Number(css?.getPropertyValue(name)) || fallback;
    const gap = metric("--picker-row-gap", picker.view === "grid" ? 8 : 3);
    const height = metric("--picker-row-height", picker.view === "grid" ? 148 : 53);
    const width = list.clientWidth || 800;
    const columns = picker.view === "grid" ? Math.max(1, Math.floor((width + gap) / (metric("--picker-column-min", 112) + gap))) : 1;
    const stride = height + gap;
    const rowCount = Math.ceil(virtual.entries.length / columns);
    const scrollCss = document.defaultView?.getComputedStyle(scroll);
    const viewport = Math.max(1, (scroll.clientHeight || 400)
      - (parseFloat(scrollCss?.paddingTop) || 0) - (parseFloat(scrollCss?.paddingBottom) || 0));
    const totalHeight = Math.max(0, rowCount * stride - gap);
    list.style.height = `${totalHeight}px`;
    scroll.scrollTop = Math.min(scroll.scrollTop || 0, Math.max(0, totalHeight - viewport));
    const start = Math.max(0, Math.floor(scroll.scrollTop / stride) - 4) * columns;
    const end = Math.min(virtual.entries.length, (Math.ceil((scroll.scrollTop + viewport) / stride) + 4) * columns);
    if (!force && start === virtual.start && end === virtual.end && width === virtual.width && columns === virtual.columns) return;
    Object.assign(virtual, { start, end, width, columns, stride });
    const focused = document.activeElement?.pickerPath;
    const fragment = document.createDocumentFragment();
    picker.rows.clear();
    for (let index = start; index < end; index++) {
      const entry = virtual.entries[index];
      const row = document.createElement("li");
      row.style.top = `${Math.floor(index / columns) * stride}px`;
      row.style.left = `${index % columns * (width + gap) / columns}px`;
      row.style.width = `${(width - (columns - 1) * gap) / columns}px`;
      row.setAttribute("aria-setsize", String(virtual.entries.length));
      row.setAttribute("aria-posinset", String(index + 1));
      const button = document.createElement("button");
      button.type = "button";
      button.className = `sandbox-file picker-file${encrypted(entry) ? " is-encrypted" : ""}`;
      button.pickerPath = entry.path;
      const label = document.createElement("span");
      label.className = "explorer-file-label";
      const detail = document.createElement("span");
      detail.className = "explorer-file-detail";
      const type = document.createElement("span");
      type.className = "explorer-file-type";
      type.textContent = typeOf(entry);
      button.append(icon(entry.folder ? "folder" : encrypted(entry) ? "lock" : "unsupported"), label, detail, type);
      picker.rows.set(entry.path, button);
      updateRow(entry, button);
      button.addEventListener("click", () => {
        if (button.disabled) return;
        if (entry.folder) picker.folder = entry.path;
        else if (picker.selected.has(entry.path)) picker.selected.delete(entry.path);
        else picker.selected.set(entry.path, entry.path);
        for (const item of picker.entries) { const row = picker.rows.get(item.path); if (row) updateRow(item, row); }
        renderStatus();
      });
      const open = () => {
        if (button.disabled) return;
        if (entry.folder) navigate(entry.path);
        else { picker.selected.set(entry.path, entry.path); accept(); }
      };
      button.addEventListener("dblclick", open);
      button.addEventListener("keydown", (event) => {
        if (event.key === "Enter") { event.preventDefault(); open(); }
        const target = { ArrowDown: index + columns, ArrowUp: index - columns,
          ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: virtual.entries.length - 1 }[event.key];
        if (target === undefined || target < 0 || target >= virtual.entries.length) return;
        event.preventDefault();
        const top = Math.floor(target / columns) * stride;
        if (top < scroll.scrollTop) scroll.scrollTop = top;
        else if (top + height > scroll.scrollTop + viewport) scroll.scrollTop = top + height - viewport;
        drawWindow();
        picker.rows.get(virtual.entries[target].path)?.focus();
      });
      row.append(button);
      fragment.append(row);
    }
    list.replaceChildren(fragment);
    if (focused) (picker.rows.get(focused) || scroll).focus({ preventScroll: true });
  }

  async function classifyArchives() {
    const generation = picker.generation;
    const epoch = ++picker.archiveGeneration;
    const archives = picker.entries.filter((entry) => entry.archive && entry.selectable && entry.encryptedArchive === undefined);
    try {
      for (let offset = 0; offset < archives.length; offset += 32) {
        if (!picker.active || generation !== picker.generation || epoch !== picker.archiveGeneration) return;
        const batch = archives.slice(offset, offset + 32);
        const results = await invoke("classify_file_picker_archives", { paths: batch.map((entry) => entry.path) });
        if (!picker.active || generation !== picker.generation || epoch !== picker.archiveGeneration) return;
        for (const entry of batch) entry.encryptedArchive = results.find((result) => result.input === entry.path)?.encrypted === true;
        render();
      }
    } catch (error) {
      if (picker.active && generation === picker.generation && epoch === picker.archiveGeneration) { picker.error = String(error); renderStatus(); }
    }
  }

  async function checkFolders() {
    if (!picker.active || !picker.encryptedOnly || picker.loading || picker.accepting) return;
    const generation = picker.generation;
    const epoch = ++picker.folderGeneration;
    const folders = picker.entries.filter((entry) => entry.folder && entry.selectable && entry.containsEncrypted === undefined);
    const current = () => picker.active && picker.encryptedOnly
      && generation === picker.generation && epoch === picker.folderGeneration;
    picker.checkingFolders = folders.length > 0;
    renderStatus();
    try {
      for (let offset = 0; offset < folders.length; offset += 4) {
        if (!current()) return;
        const batch = folders.slice(offset, offset + 4);
        const results = await invoke("classify_file_picker_folders", { paths: batch.map((entry) => entry.path) });
        if (!current()) return;
        for (const entry of batch) {
          const result = results.find((result) => result.input === entry.path);
          entry.containsEncrypted = typeof result?.containsEncrypted === "boolean" ? result.containsEncrypted : null;
          entry.folderError = result?.error || (entry.containsEncrypted === null ? "This folder could not be fully checked." : null);
          if (entry.containsEncrypted === false && picker.folder === entry.path) picker.folder = null;
        }
        render();
      }
    } catch (error) {
      if (current()) for (const entry of folders) {
        if (entry.containsEncrypted === undefined) { entry.containsEncrypted = null; entry.folderError = String(error); }
      }
    } finally {
      if (current()) { picker.checkingFolders = false; render(); }
    }
  }

  async function readNames() {
    const state = getState();
    if (!picker.active || !state.keyLoaded || picker.loading) return;
    const generation = picker.generation;
    const epoch = ++picker.nameGeneration;
    const revision = state.keyRevision;
    const entries = picker.entries.filter((entry) => entry.encrypted && entry.selectable && !entry.originalName && !entry.nameError);
    picker.reading = entries.length > 0;
    renderStatus();
    try {
      for (let offset = 0; offset < entries.length; offset += 32) {
        if (!picker.active || generation !== picker.generation || epoch !== picker.nameGeneration || !getState().keyLoaded) return;
        const batch = entries.slice(offset, offset + 32);
        const results = await invoke("read_file_picker_names", { paths: batch.map((entry) => entry.path), keyRevision: revision });
        if (!picker.active || generation !== picker.generation || epoch !== picker.nameGeneration
          || revision !== getState().keyRevision || !getState().keyLoaded) return;
        for (const entry of batch) {
          const result = results.find((result) => result.input === entry.path);
          entry.originalName = result?.originalName || null;
          entry.nameError = result?.error || null;
          const row = picker.rows.get(entry.path);
          if (row) updateRow(entry, row);
        }
        if (picker.query) render();
      }
    } catch (error) {
      if (picker.active && generation === picker.generation && epoch === picker.nameGeneration) picker.error = String(error);
    } finally {
      if (picker.active && generation === picker.generation && epoch === picker.nameGeneration) {
        picker.reading = false;
        render();
      }
    }
  }

  async function navigate(path, record = true) {
    if (!picker.active || picker.accepting) return null;
    clearChanges();
    const generation = ++picker.generation;
    picker.nameGeneration++;
    picker.folderGeneration++;
    picker.archiveGeneration++;
    picker.loading = true;
    picker.refreshing = false;
    picker.navigationFailed = false;
    picker.reading = picker.checkingFolders = false;
    picker.error = "";
    picker.entries = [];
    picker.folder = null;
    picker.query = $("search").value = "";
    render(true);
    try {
      const directory = await invoke("browse_file_picker", { path: path || null });
      if (!picker.active || generation !== picker.generation) return null;
      picker.path = picker.lastPath = directory.path;
      picker.parent = directory.parent;
      picker.entries = directory.entries;
      picker.locations = directory.locations || [];
      $("path").value = picker.path;
      if (record) {
        picker.history = picker.history.slice(0, picker.historyIndex + 1);
        if (picker.history.at(-1) !== picker.path) picker.history.push(picker.path);
        picker.historyIndex = picker.history.length - 1;
      }
      $("locations").replaceChildren();
      for (const location of picker.locations) {
        if (location.label === "Home") continue;
        const button = document.createElement("button");
        button.type = "button";
        button.className = "explorer-sidebar-button";
        const label = document.createElement("span");
        label.textContent = location.label;
        button.title = location.path;
        button.append(icon(location.label.startsWith("Drive") ? "folder" : "home"), label);
        button.addEventListener("click", () => navigate(location.path));
        $("locations").append(button);
      }
      picker.loading = false;
      render(true);
      readNames();
      classifyArchives();
      checkFolders();
      return true;
    } catch (error) {
      if (!picker.active || generation !== picker.generation) return null;
      picker.loading = false;
      picker.navigationFailed = true;
      picker.error = String(error);
      render();
      return false;
    }
  }

  function invalidateEntry(entry) {
    delete entry.containsEncrypted;
    delete entry.folderError;
    delete entry.originalName;
    delete entry.nameError;
    delete entry.encryptedArchive;
  }

  async function refreshDirectory(force = false) {
    if (!picker.active || picker.loading || picker.accepting || picker.refreshing || !picker.path) return;
    const generation = picker.generation;
    const path = picker.path;
    picker.refreshing = true;
    picker.error = "";
    if (force) {
      picker.nameGeneration++;
      picker.folderGeneration++;
      picker.archiveGeneration++;
      picker.reading = picker.checkingFolders = false;
      for (const entry of picker.entries) invalidateEntry(entry);
    }
    render();
    try {
      if (force) await invoke("refresh_file_picker_index", { path });
      if (!picker.active || generation !== picker.generation) return;
      const directory = await invoke("browse_file_picker", { path });
      if (!picker.active || generation !== picker.generation) return;
      const previous = new Map(picker.entries.map((entry) => [entry.path, entry]));
      picker.entries = directory.entries.map((entry) => {
        const old = previous.get(entry.path);
        if (old && old.folder === entry.folder && old.encrypted === entry.encrypted && old.archive === entry.archive && old.selectable === entry.selectable) {
          for (const field of ["containsEncrypted", "folderError", "originalName", "nameError", "encryptedArchive"]) {
            if (old[field] !== undefined) entry[field] = old[field];
          }
        }
        return entry;
      });
      if (picker.folder && !picker.entries.some((entry) => entry.path === picker.folder && entry.folder && entry.selectable)) picker.folder = null;
      picker.navigationFailed = false;
      render();
      readNames();
      classifyArchives();
      checkFolders();
    } catch (error) {
      if (picker.active && generation === picker.generation) {
        picker.entries = [];
        picker.folder = null;
        picker.navigationFailed = true;
        picker.error = String(error);
        render();
      }
    } finally {
      if (picker.active && generation === picker.generation) { picker.refreshing = false; renderStatus(); }
    }
  }

  function applyChanges({ folders = [], paths = [], reset = false } = {}) {
    if (!picker.active || picker.loading || !picker.path) return;
    const folderKeys = new Set(folders.map(pathKey));
    const changedKeys = paths.map(pathKey);
    const currentPath = pathKey(picker.path);
    const listingChanged = reset || changedKeys.some((path) => path === currentPath || pathKey(parentOf(path)) === currentPath);
    let changed = listingChanged;
    for (const entry of picker.entries) {
      if (reset || folderKeys.has(pathKey(entry.path)) || changedKeys.includes(pathKey(entry.path))) {
        invalidateEntry(entry);
        changed = true;
      }
    }
    if (!changed) return;
    // Cancel old metadata responses before they can restore stale names or a
    // cached negative result. Coalesce bursts without restarting the timer.
    picker.nameGeneration++;
    picker.folderGeneration++;
    picker.archiveGeneration++;
    picker.reading = picker.checkingFolders = false;
    pendingChanges.directory ||= listingChanged;
    pendingChanges.reset ||= reset;
    render();
    const flush = async () => {
      changeTimer = null;
      if (!picker.active) return;
      if (picker.refreshing || picker.accepting) { changeTimer = setTimeout(flush, 200); return; }
      const directory = pendingChanges.directory;
      const force = pendingChanges.reset;
      pendingChanges.directory = pendingChanges.reset = false;
      if (directory) await refreshDirectory(force);
      else { readNames(); classifyArchives(); checkFolders(); }
    };
    if (changeTimer === null) changeTimer = setTimeout(flush, 200);
  }

  async function accept(system = false) {
    if (!picker.active || (!system && picker.loading) || picker.accepting || isBlocked()) return;
    if (!system && picker.mode === "folder" && picker.navigationFailed) return;
    const paths = picker.mode === "folder" ? [picker.folder || picker.path] : [...picker.selected.keys()];
    if (!system && !paths.filter(Boolean).length) return;
    if (system) {
      picker.generation++;
      picker.nameGeneration++;
      picker.folderGeneration++;
      picker.archiveGeneration++;
      picker.reading = picker.checkingFolders = picker.loading = false;
    }
    picker.accepting = true;
    picker.error = "";
    const generation = picker.generation;
    let cancelled = false;
    render();
    try {
      const selection = await invoke(system ? picker.mode === "folder" ? "pick_input_folder" : "pick_input_files" : "expand_dropped_paths",
        system ? undefined : { paths });
      if (!picker.active || generation !== picker.generation) return;
      if (!system || (Array.isArray(selection) ? selection.length : selection.paths.length)) finish(selection);
      else cancelled = true;
    } catch (error) {
      if (picker.active && generation === picker.generation) picker.error = String(error);
    } finally {
      if (picker.active && generation === picker.generation) {
        picker.accepting = false;
        if (cancelled) navigate(picker.path || null, picker.historyIndex < 0);
        else render();
      }
    }
  }

  function applyStatus() {
    const state = getState();
    if (keyRevision === state.keyRevision && keyLoaded === state.keyLoaded && keyFingerprint === state.keyFingerprint) return;
    keyRevision = state.keyRevision;
    keyLoaded = state.keyLoaded;
    keyFingerprint = state.keyFingerprint;
    if (!picker.active) return;
    picker.nameGeneration++;
    picker.reading = false;
    picker.error = "";
    for (const entry of picker.entries) { delete entry.originalName; delete entry.nameError; }
    render();
    readNames();
  }

  function open(mode) {
    if (picker.active) return Promise.resolve({ paths: [], roots: {} });
    picker.active = true;
    picker.mode = mode;
    picker.path = "";
    picker.parent = null;
    picker.historyIndex = -1;
    const state = getState();
    keyRevision = state.keyRevision;
    keyLoaded = state.keyLoaded;
    keyFingerprint = state.keyFingerprint;
    $("heading").textContent = mode === "folder" ? "Choose a folder" : "Choose files";
    $("description").textContent = mode === "folder" ? "Browse a folder, then add its files and subfolders."
      : "Select files by their original names. Double-click folders to browse.";
    $("dialog").showModal();
    const result = new Promise((resolve) => { picker.resolve = resolve; });
    const initial = picker.lastPath || parentOf(state.files[0]) || parentOf(state.keyPath);
    navigate(initial).then((success) => { if (success === false && initial && picker.active) navigate(null); });
    return result;
  }

  function init() {
    $("close").addEventListener("click", () => finish());
    $("cancel").addEventListener("click", () => finish());
    $("dialog").addEventListener("cancel", (event) => { event.preventDefault(); finish(); });
    $("dialog").addEventListener("close", () => finish());
    $("accept").addEventListener("click", () => accept());
    $("system").addEventListener("click", () => accept(true));
    $("refresh").addEventListener("click", () => refreshDirectory(true));
    $("home").addEventListener("click", () => navigate(null));
    $("up").addEventListener("click", () => { if (picker.parent) navigate(picker.parent); });
    for (const [id, delta] of [["back", -1], ["forward", 1]]) {
      $(id).addEventListener("click", async () => {
        const index = picker.historyIndex + delta;
        if (index >= 0 && index < picker.history.length && await navigate(picker.history[index], false)) {
          picker.historyIndex = index;
          renderStatus();
        }
      });
    }
    $("go").addEventListener("click", () => navigate($("path").value.trim()));
    $("path").addEventListener("keydown", (event) => { if (event.key === "Enter") { event.preventDefault(); navigate($("path").value.trim()); } });
    $("search").addEventListener("input", () => {
      picker.query = $("search").value;
      render(true);
    });
    $("encrypted-only").addEventListener("change", () => {
      picker.encryptedOnly = $("encrypted-only").checked;
      picker.folderGeneration++;
      picker.checkingFolders = false;
      for (const entry of picker.entries) { delete entry.containsEncrypted; delete entry.folderError; }
      render(true);
      checkFolders();
    });
    $("sort").addEventListener("change", () => { picker.sort = $("sort").value; render(true); });
    for (const view of ["grid", "details"]) $(view).addEventListener("click", () => { picker.view = view; render(true); });
    $("scroll").addEventListener("scroll", () => { if (picker.active) drawWindow(); }, { passive: true });
    if (document.defaultView?.ResizeObserver) new document.defaultView.ResizeObserver(() => {
      if (picker.active) drawWindow(true);
    }).observe($("scroll"));
    $("clear").addEventListener("click", () => { picker.selected.clear(); picker.folder = null; render(); });
    $("dialog").addEventListener("keydown", (event) => {
      if (!event.altKey) return;
      const id = { ArrowLeft: "back", ArrowRight: "forward", ArrowUp: "up" }[event.key];
      if (id && !$(id).disabled) { event.preventDefault(); $(id).click(); }
    });
  }
  return { open, init, applyStatus, applyChanges };
}
