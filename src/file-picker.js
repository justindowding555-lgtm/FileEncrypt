// Windows aliases share identity; Unix paths preserve case and backslashes.
function pathIdentity(path) {
  const value = String(path || "");
  if (!/^(?:[a-z]:[\\/]|\\\\|\/\/)/i.test(value)) return value === "/" ? value : value.replace(/\/$/, "");
  const normalized = value.replace(/^\\\\\?\\UNC\\/i, "//").replace(/^\\\\\?\\/, "").replace(/\\/g, "/");
  return normalized.replace(/\/$/, "").toLowerCase();
}

// The filesystem picker shares the sandbox's explorer components, without previews.
function createFilePicker({ invoke, getState, isBlocked, icon, baseName, document }) {
  const $ = (id) => document.getElementById(`picker-${id}`);
  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
  const selectionLimit = 10000;
  const picker = { active: false, path: "", parent: null, lastPath: null,
    entries: [], entryPaths: new Map(), locations: [], selected: new Map(), selectedFolders: new Set(), history: [], historyIndex: -1,
    generation: 0, nameGeneration: 0, folderGeneration: 0, archiveGeneration: 0, loading: false, refreshing: false, navigationFailed: false, reading: false, checkingFolders: false, classifyingArchives: false, accepting: false,
    query: "", encryptedOnly: false, sort: "name", view: "details", error: "", selectionMessage: "", anchor: null, rows: new Map(), resolve: null };
  let keyRevision = null, keyLoaded = false, keyFingerprint = null, namesBlocked = false;
  const directories = new Map();
  const cacheLifetime = 30000, cachedEntryLimit = 20000, cachedDirectoryLimit = 24;
  let cachedEntries = 0, cacheEpoch = 0, homePath = null;
  const requestFrame = (callback) => document.defaultView?.requestAnimationFrame
    ? document.defaultView.requestAnimationFrame(callback) : setTimeout(callback, 16);
  const cancelFrame = (id) => document.defaultView?.cancelAnimationFrame
    ? document.defaultView.cancelAnimationFrame(id) : clearTimeout(id);
  let closingPresentation = null, hiddenClosures = 0;
  const warmup = { started: false, running: false, done: false, folders: null, processed: 0, activity: 0,
    request: 0, requestOffset: 0, progress: 0, incomplete: 0 };
  const headerProgress = { signature: "", dismissed: false, timer: null };
  let indexingPaused = false;
  const virtual = { entries: [], start: -1, end: -1, columns: 1, stride: 56, width: 0 };
  const pendingChanges = { metadata: false, directory: false, reset: false };
  const pathKey = pathIdentity;
  let addedFiles = new Set(), addedFolders = new Set();
  const alreadyAdded = (entry) => (entry.folder ? addedFolders : addedFiles).has(pathKey(entry.path));
  const catalog = { revision: 0, sorted: null, visible: null };
  const completedEntries = new Set();
  const issueEntries = new Set();
  let indexedTotal = 0;
  const updateCompletion = (entry) => {
    const checked = entry.folder ? !picker.encryptedOnly || entry.containsEncrypted !== undefined
      : entry.archive ? entry.encryptedArchive !== undefined && (!entry.encryptedArchive || !getState().keyLoaded
        || entry.originalName !== undefined || entry.nameError !== undefined)
        : entry.encrypted && getState().keyLoaded ? entry.originalName !== undefined || entry.nameError !== undefined : true;
    if (entry.selectable && checked) completedEntries.add(pathKey(entry.path));
    else completedEntries.delete(pathKey(entry.path));
    if (entry.folderError || entry.archiveError) issueEntries.add(pathKey(entry.path));
    else issueEntries.delete(pathKey(entry.path));
  };
  let renderTimer = null, searchTimer = null;
  const invalidateCatalog = () => { catalog.revision++; catalog.sorted = catalog.visible = null; };
  const clearChanges = () => {
    pendingChanges.metadata = pendingChanges.directory = pendingChanges.reset = false;
  };
  const setEntries = (entries) => {
    picker.entries = entries;
    picker.entryPaths = new Map(entries.map((entry) => [pathKey(entry.path), entry]));
    indexedTotal = entries.filter((entry) => entry.selectable).length;
    completedEntries.clear();
    issueEntries.clear();
    entries.forEach(updateCompletion);
    invalidateCatalog();
  };
  const within = (child, parent) => child === parent || child.startsWith(parent.endsWith("/") ? parent : `${parent}/`);
  const parentOf = (path) => {
    if (!path) return null;
    const index = Math.max(path.lastIndexOf("/"), path.lastIndexOf("\\"));
    return index < 0 ? null : index === 2 && path[1] === ":" ? path.slice(0, 3) : path.slice(0, index) || "/";
  };
  const nameOf = (entry) => entry.originalName || entry.name;
  const encrypted = (entry) => entry.encrypted || entry.encryptedArchive;
  const iconKindOf = (entry) => entry.folder ? "folder" : encrypted(entry) && !entry.originalName
    ? entry.archive ? "archive" : "encryptedFile" : fileIconKind(nameOf(entry));
  const typeOf = (entry) => {
    if (entry.folder) return "Folder";
    if (entry.encryptedArchive) return "Encrypted ZIP";
    if (entry.encrypted && !entry.originalName) return "Encrypted file";
    if (entry.archive) return "ZIP archive";
    const extension = nameOf(entry).match(/\.([^.]+)$/)?.[1];
    return extension ? `${extension.toUpperCase()} file` : "File";
  };
  const selectedParent = (entry) => {
    if (!picker.selectedFolders.size) return null;
    const path = pathKey(entry.path);
    for (let end = path.lastIndexOf("/"); end >= 0; end = end ? path.lastIndexOf("/", end - 1) : -1) {
      const key = path.slice(0, end) || "/";
      if (key !== path && picker.selectedFolders.has(key)) return picker.selected.get(key);
    }
    return null;
  };
  const chosen = (entry) => picker.selected.has(pathKey(entry.path));
  const initialPath = () => picker.lastPath || parentOf(getState().files[0]) || parentOf(getState().keyPath);
  const busyIndexing = () => Boolean(getState().busy || getState().jobRunning);
  const selectionBlocked = () => !picker.active || picker.loading || picker.refreshing || picker.accepting || isBlocked();

  function forgetDirectory(key) {
    const cached = directories.get(key);
    if (cached) { cachedEntries -= cached.directory.entries.length; directories.delete(key); }
  }

  function cacheDirectory(directory, epoch) {
    if (!directory?.path || epoch !== cacheEpoch) return;
    const key = pathKey(directory.path);
    forgetDirectory(key);
    if (!directory.cacheable || getState().emergencyLocked || getState().keyDisconnected) return;
    directories.set(key, { directory, checked: Date.now() });
    cachedEntries += directory.entries.length;
    while (directories.size > cachedDirectoryLimit || cachedEntries > cachedEntryLimit) forgetDirectory(directories.keys().next().value);
  }

  async function browseDirectory(path, fresh = false) {
    const key = pathKey(path || homePath);
    if (fresh) forgetDirectory(key);
    const cached = directories.get(key);
    if (cached && Date.now() - cached.checked < cacheLifetime) {
      directories.delete(key); directories.set(key, cached);
      // Unavailable headers are retried on the next visit, rather than cached.
      for (const entry of cached.directory.entries) {
        if (entry.nameError) { delete entry.originalName; delete entry.nameError; }
        if (entry.archiveError) { delete entry.encryptedArchive; delete entry.archiveError; }
        if (entry.folderError) { delete entry.containsEncrypted; delete entry.folderError; }
      }
      return cached.directory;
    }
    const epoch = cacheEpoch;
    const directory = await invoke("browse_file_picker", { path: path || null });
    if (!path && directory?.path) homePath = directory.path;
    cacheDirectory(directory, epoch);
    return directory;
  }

  function invalidateDirectories({ paths = [], folders = [], reset = false }) {
    cacheEpoch++;
    if (reset) { directories.clear(); cachedEntries = 0; return; }
    const changed = paths.map(pathKey), affected = new Set(folders.map(pathKey));
    for (const [key, cached] of directories) {
      if (changed.some((path) => within(key, path) || pathKey(parentOf(path)) === key)) forgetDirectory(key);
      else for (const entry of cached.directory.entries) {
        if (affected.has(pathKey(entry.path))) { delete entry.containsEncrypted; delete entry.folderError; }
      }
    }
  }

  function pendingEntries(predicate, all = true) {
    const visible = virtual.entries.slice(virtual.start, virtual.end).filter(predicate);
    if (!all) return visible;
    const paths = new Set(visible.map((entry) => entry.path));
    return visible.concat(picker.entries.filter((entry) => !paths.has(entry.path) && predicate(entry)));
  }

  function startMetadata() {
    if (!picker.active || picker.loading || picker.refreshing || picker.accepting || pendingChanges.directory || busyIndexing()) return;
    readNames(); classifyArchives(); checkFolders();
  }

  function canSelect(entry) {
    return entry.selectable && (!picker.encryptedOnly || !entry.archive || entry.encryptedArchive === true);
  }

  function selectEntries(entries) {
    if (selectionBlocked()) return;
    const identities = new Set(getState().files.map(pathKey));
    for (const key of picker.selected.keys()) identities.add(key);
    let limited = false;
    for (const entry of entries) {
      if (!canSelect(entry) || alreadyAdded(entry) || selectedParent(entry)) continue;
      const key = pathKey(entry.path);
      const descendants = entry.folder ? [...picker.selected.keys()].filter((path) => path !== key && within(path, key)) : [];
      if (!identities.has(key) && identities.size - descendants.length >= selectionLimit) { limited = true; continue; }
      for (const path of descendants) { deselect(path); identities.delete(path); }
      identities.add(key);
      if (!picker.selected.has(key)) picker.selected.set(key, entry.path);
      if (entry.folder) picker.selectedFolders.add(key);
    }
    picker.selectionMessage = limited ? "Selection is limited to 10,000 files in total. Clear selected files to make room." : "";
  }

  function deselect(key) {
    picker.selected.delete(key);
    picker.selectedFolders.delete(key);
  }

  function applySelection() {
    const state = getState();
    addedFiles = new Set(state.files.map(pathKey));
    addedFolders = new Set([...(state.folderRoots?.values() || [])].map(pathKey));
    if (!picker.active) return;
    for (const key of picker.selected.keys()) {
      if ((picker.selectedFolders.has(key) ? addedFolders : addedFiles).has(key)) deselect(key);
    }
    setEntries(picker.entries);
    render();
  }

  function selectRange(entry) {
    const end = virtual.entries.findIndex((item) => pathKey(item.path) === pathKey(entry.path));
    const start = virtual.entries.findIndex((item) => pathKey(item.path) === picker.anchor);
    selectEntries(start < 0 || end < 0 ? [entry] : virtual.entries.slice(Math.min(start, end), Math.max(start, end) + 1));
    if (start < 0) picker.anchor = pathKey(entry.path);
  }

  function toggleSelection(entry, event = {}) {
    if (selectionBlocked() || !canSelect(entry) || alreadyAdded(entry) || selectedParent(entry)) return;
    if (event.shiftKey) selectRange(entry);
    else {
      picker.anchor = pathKey(entry.path);
      if (picker.selected.has(picker.anchor)) { deselect(picker.anchor); picker.selectionMessage = ""; }
      else selectEntries([entry]);
    }
    renderSelection();
  }

  function renderSelection() {
    for (const entry of virtual.entries.slice(virtual.start, virtual.end)) {
      const row = picker.rows.get(entry.path); if (row) updateRow(entry, row);
    }
    renderStatus();
  }

  function renderIndexProgress() {
    const element = document.getElementById("indexing-progress");
    element.hidden = picker.active || headerProgress.dismissed || !warmup.started || warmup.done && !warmup.folders?.length;
    if (picker.active) return;
    const total = warmup.folders?.length || 0;
    const finished = warmup.progress;
    const paused = busyIndexing() && finished < total;
    const signature = `${finished}/${total}:${paused}:${warmup.started}:${warmup.done}:${warmup.incomplete}`;
    if (signature === headerProgress.signature) return;
    headerProgress.signature = signature;
    const progress = document.getElementById("indexing-progress-bar");
    const complete = warmup.done && warmup.folders !== null && finished === total && !warmup.incomplete;
    const incompleteFolders = warmup.incomplete + (warmup.done ? total - finished : 0);
    const incomplete = warmup.done && incompleteFolders > 0;
    if (complete && headerProgress.timer === null && !headerProgress.dismissed) {
      headerProgress.timer = setTimeout(() => {
        headerProgress.dismissed = true;
        headerProgress.timer = null;
        element.hidden = true;
      }, 2500);
    }
    element.classList.toggle("is-complete", complete);
    progress.hidden = complete || incomplete;
    const description = complete ? "Indexing complete" : total ? `${finished} of ${total} items checked${paused ? "; paused during file processing" : ""}${incompleteFolders ? `; ${incompleteFolders} ${incompleteFolders === 1 ? "folder" : "folders"} could not be fully checked. Browse them to retry.` : ""}`
      : warmup.done ? "No startup folders to index" : warmup.started ? "Preparing indexing" : "Waiting to index";
    progress.setAttribute("aria-valuemax", String(total || 1));
    progress.setAttribute("aria-valuenow", String(finished));
    progress.setAttribute("aria-valuetext", description);
    element.title = complete ? description : `Indexing: ${description}`;
    document.getElementById("indexing-progress-fill").style.width = `${total ? 100 * finished / total : 0}%`;
    const count = document.getElementById("indexing-progress-count");
    count.textContent = complete ? "Indexing complete" : incomplete ? `Indexing finished (${incompleteFolders} incomplete)` : `${finished} / ${total}`;
    count.setAttribute("aria-hidden", String(!complete && !incomplete));
  }

  function applyWarmupProgress(payload) {
    if (!warmup.running || payload?.requestId !== warmup.request) return;
    const remaining = warmup.folders.length - warmup.requestOffset;
    const processed = Math.max(0, Math.min(remaining, Number(payload.processed) || 0));
    warmup.progress = Math.max(warmup.progress, warmup.requestOffset + processed);
    renderIndexProgress();
  }

  function startWarmup() {
    warmup.started = true;
    renderIndexProgress();
    resumeWarmup();
  }

  async function resumeWarmup() {
    if (!warmup.started || warmup.running || warmup.done || picker.active || busyIndexing()) return;
    warmup.running = true;
    const activity = warmup.activity;
    let paused = false;
    try {
      if (warmup.folders === null) {
        const initial = initialPath() || null;
        let directory;
        try { directory = await browseDirectory(initial); }
        catch (error) {
          if (!initial) throw error;
          if (picker.active || busyIndexing()) { paused = true; return; }
          directory = await browseDirectory(null);
        }
        warmup.folders = directory.entries.filter((entry) => entry.folder && entry.selectable).slice(0, 16).map((entry) => entry.path);
      }
      if (picker.active || busyIndexing()) { paused = true; return; }
      const paths = warmup.folders.slice(warmup.processed);
      if (!paths.length) { warmup.done = true; return; }
      const requestId = ++warmup.request;
      warmup.requestOffset = warmup.processed;
      warmup.progress = warmup.processed;
      renderIndexProgress();
      const result = await invoke("warm_file_picker_folders", { paths, requestId });
      const processed = Math.max(0, Math.min(paths.length, Number(result.processed) || 0));
      warmup.processed += processed;
      warmup.incomplete += Math.max(0, Math.min(processed, Number(result.incomplete) || 0));
      warmup.progress = warmup.processed;
      paused = result.paused;
      // The worker continues after the short startup budget. Only a foreground
      // interruption leaves folders to resume; failures stay visibly incomplete.
      warmup.done = !paused || warmup.processed >= warmup.folders.length;
    } catch {
      warmup.done = true; // Unavailable startup folders must not block launch.
    } finally {
      warmup.running = false;
      renderIndexProgress();
      if (paused && activity !== warmup.activity) resumeWarmup();
    }
  }

  function applyActivity() {
    warmup.activity++;
    const paused = busyIndexing();
    if (picker.active && paused !== indexingPaused) {
      indexingPaused = paused;
      if (paused) {
        picker.folderGeneration++;
        picker.checkingFolders = false;
      } else startMetadata();
      renderSelection();
    }
    resumeWarmup();
    renderIndexProgress();
  }

  function clearPresentation() {
    closingPresentation = null;
    $("index-spinner").hidden = true;
    $("list").replaceChildren();
    $("list").style.height = "0px";
    $("scroll").scrollTop = 0;
    $("locations").replaceChildren();
    $("search").value = $("path").value = "";
    $("status").textContent = $("location-name").textContent = "";
  }

  function clear({ preservePresentation = false } = {}) {
    clearTimeout(renderTimer); cancelFrame(searchTimer);
    renderTimer = searchTimer = null;
    clearChanges();
    picker.active = false;
    picker.generation++;
    picker.nameGeneration++;
    picker.folderGeneration++;
    picker.archiveGeneration++;
    setEntries([]);
    picker.locations = [];
    picker.selected.clear();
    picker.selectedFolders.clear();
    picker.anchor = null;
    picker.selectionMessage = "";
    picker.rows.clear();
    virtual.entries = [];
    virtual.start = virtual.end = -1;
    picker.history = [];
    picker.query = "";
    picker.error = "";
    picker.reading = picker.checkingFolders = picker.classifyingArchives = picker.loading = picker.refreshing = picker.accepting = false;
    if (!preservePresentation) clearPresentation();
    renderIndexProgress();
  }

  function finish(selection = { paths: [], roots: {} }) {
    if (!picker.active) return;
    const resolve = picker.resolve;
    picker.resolve = null;
    picker.active = false;
    const dialog = $("dialog");
    if (dialog.open) {
      // Consume the queued native event even if the picker reopens first.
      hiddenClosures++;
      dialog.close();
    }
    const animations = dialog.getAnimations?.().filter((animation) =>
      ["opacity", "transform", "display", "overlay"].includes(animation.transitionProperty)) || [];
    const state = getState();
    const preservePresentation = animations.length > 0 && !state.emergencyLocked && !state.keyDisconnected;
    // Invalidate pending work immediately; keep only the inert exit presentation.
    clear({ preservePresentation });
    if (preservePresentation) {
      const presentation = {};
      closingPresentation = presentation;
      Promise.allSettled(animations.map((animation) => animation.finished)).then(() => {
        if (closingPresentation === presentation) clearPresentation();
      });
    }
    resolve?.(selection);
    resumeWarmup();
  }

  function updateRow(entry, button) {
    const iconKind = iconKindOf(entry);
    if (button.pickerIconKind !== iconKind) {
      icon(iconKind, { target: button.children[0] });
      button.pickerIconKind = iconKind;
    }
    const parent = selectedParent(entry), added = alreadyAdded(entry);
    const blocked = selectionBlocked() || !canSelect(entry) || added || Boolean(parent);
    const checked = chosen(entry) && !blocked;
    const reason = added ? "Already added" : parent ? `Included with ${baseName(parent)}` : !entry.selectable ? "Unavailable" : "";
    button.classList.toggle("is-encrypted", Boolean(encrypted(entry)));
    button.children[1].textContent = nameOf(entry);
    button.children[1].title = nameOf(entry);
    button.children[2].textContent = reason || (entry.originalName ? ""
      : entry.nameError ? "Name unavailable with this key" : entry.folder ? entry.folderError ? "Could not fully check this folder"
        : picker.encryptedOnly && entry.containsEncrypted === undefined ? "Checking for encrypted files…" : "Includes files and subfolders"
        : entry.encrypted ? "Encrypted filename" : entry.archiveError ? "Archive unavailable. Refresh to retry."
          : entry.archive ? entry.encryptedArchive ? "Encrypted ZIP contents"
            : picker.encryptedOnly ? "Checking whether this ZIP is encrypted…" : "ZIP archive" : typeOf(entry));
    button.children[2].hidden = Boolean(entry.originalName) && !reason;
    button.children[3].textContent = typeOf(entry);
    button.title = `${nameOf(entry)}\n${entry.path}${entry.nameError || entry.folderError || entry.archiveError ? `\n${entry.nameError || entry.folderError || entry.archiveError}` : ""}${reason ? `\n${reason}` : entry.folder ? "\nOpen folder. Use its checkbox to include the folder." : ""}`;
    button.classList.toggle("is-selected", checked);
    if (!entry.folder) button.setAttribute("aria-pressed", String(checked));
    button.setAttribute("aria-label", reason ? `${nameOf(entry)}: ${reason}` : entry.folder ? `Open folder ${nameOf(entry)}` : `${checked ? "Deselect" : "Select"} ${nameOf(entry)}`);
    button.disabled = blocked;
    const checkbox = button.pickerCheckbox;
    checkbox.checked = checked;
    checkbox.disabled = blocked;
    checkbox.setAttribute("aria-label", reason ? `${nameOf(entry)}: ${reason}`
      : `${checked ? "Deselect" : "Select"} ${entry.folder ? "folder " : ""}${nameOf(entry)}${entry.folder ? " and its subfolders" : ""}`);
    button.pickerSelectionLabel.title = reason || (entry.folder ? "Include this folder, its files, and subfolders" : "Include this file");
    if (entry.folder) button.children[4].hidden = blocked;
  }

  function renderStatus() {
    const state = getState();
    $("key-state").textContent = state.keyLoaded ? "Key loaded" : "Names locked";
    $("key-indicator").classList.toggle("is-connected", Boolean(state.keyLoaded));
    const total = indexedTotal, finished = completedEntries.size;
    const progress = `(${finished}/${total}) finished indexing`;
    renderIndexProgress();
    const paused = busyIndexing();
    const indexing = picker.reading || picker.checkingFolders || picker.classifyingArchives;
    $("index-spinner").hidden = Boolean(picker.error || picker.loading || picker.accepting || picker.refreshing || paused || !indexing || finished === total);
    $("status").textContent = picker.error || (picker.loading ? "Loading folder…"
      : picker.accepting ? "Adding selection…" : picker.refreshing ? "Refreshing folder…"
        : `${progress}${paused && finished < total ? " · Paused during file processing."
          : issueEntries.size ? " · Some items could not be checked. Refresh to retry."
            : !indexing && finished < total ? " · Remaining checks run when needed."
              : !state.keyLoaded ? " · Names are locked." : ""}${picker.selectionMessage ? ` · ${picker.selectionMessage}` : ""}`);
    const count = picker.selected.size, folders = picker.selectedFolders.size, files = count - folders;
    const fileCount = `${files} ${files === 1 ? "file" : "files"}`, folderCount = `${folders} ${folders === 1 ? "folder" : "folders"}`;
    $("selection").textContent = `${files && folders ? `${fileCount} and ${folderCount}` : folders ? folderCount : files ? fileCount : "0 items"} selected`;
    $("accept").textContent = !count || files && folders ? "Add selection" : folders ? `Add ${folders === 1 ? "folder" : "folders"}` : `Add ${files === 1 ? "file" : "files"}`;
    $("accept").disabled = selectionBlocked() || !count;
    $("clear").disabled = selectionBlocked() || !count;
    $("select-visible").disabled = selectionBlocked() || !catalog.visible?.entries.some((entry) => canSelect(entry) && !alreadyAdded(entry) && !selectedParent(entry));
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
    if (!catalog.sorted || catalog.sorted.sort !== picker.sort) {
      const entries = [...picker.entries];
      entries.sort((a, b) => Number(b.folder) - Number(a.folder)
        || (picker.sort === "type" ? collator.compare(typeOf(a), typeOf(b)) : 0)
        || collator.compare(nameOf(a), nameOf(b)) * (picker.sort === "name-desc" ? -1 : 1));
      catalog.sorted = { sort: picker.sort, entries };
      catalog.visible = null;
    }
    const signature = `${query}:${picker.encryptedOnly}`;
    if (!catalog.visible || catalog.visible.signature !== signature) {
      const entries = catalog.sorted.entries.filter((entry) => (!picker.encryptedOnly || (entry.folder
      ? entry.selectable && entry.containsEncrypted !== false : entry.selectable && (encrypted(entry) || entry.archive && entry.encryptedArchive !== false)))
      && (!query || `${nameOf(entry)} ${entry.name}`.toLocaleLowerCase().includes(query)));
      catalog.visible = { signature, entries };
    }
    const entries = catalog.visible.entries;
    $("list").className = picker.view === "grid" ? "explorer-grid" : "explorer-details";
    $("list-heading").hidden = picker.view !== "details";
    for (const view of ["grid", "details"]) {
      $(view).classList.toggle("is-active", picker.view === view);
      $(view).setAttribute("aria-pressed", String(picker.view === view));
    }
    $("location-name").textContent = picker.query ? "Search results" : baseName(picker.path) || picker.path || "Choose files or folders";
    $("item-count").textContent = `${entries.length} ${entries.length === 1 ? "item" : "items"}`;
    const changed = virtual.entries !== entries;
    virtual.entries = entries;
    drawWindow(changed || resetScroll);
    if (!changed && !resetScroll) for (const entry of entries.slice(virtual.start, virtual.end)) {
      const row = picker.rows.get(entry.path); if (row) updateRow(entry, row);
    }
    $("empty").hidden = entries.length > 0 || picker.loading;
    $("empty-message").textContent = picker.query ? "Try an original name or an encrypted filename."
      : picker.error ? "Enter another folder path or use the system picker." : "Choose another folder or change the filter.";
    renderStatus();
    startMetadata();
  }

  function scheduleRender(orderChanged = false, filterChanged = false) {
    if (orderChanged) invalidateCatalog();
    else if (filterChanged) catalog.visible = null;
    if (renderTimer !== null) return;
    renderTimer = setTimeout(() => { renderTimer = null; if (picker.active) render(); }, 16);
  }

  // Only viewport rows and a small buffer exist in the DOM. Selection and
  // authenticated names belong to entries, so scrolling never loses them.
  function drawWindow(force = false) {
    const list = $("list"), scroll = $("scroll");
    const css = document.defaultView?.getComputedStyle(list);
    const metric = (name, fallback) => Number(css?.getPropertyValue(name)) || fallback;
    const gap = metric("--picker-row-gap", picker.view === "grid" ? 10 : 3);
    const height = metric("--picker-row-height", picker.view === "grid" ? 80 : 53);
    const width = list.clientWidth || 800;
    const columns = picker.view === "grid" ? Math.max(1, Math.floor((width + gap) / (metric("--picker-column-min", 260) + gap))) : 1;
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
    const selectionFocused = Boolean(document.activeElement?.pickerSelectionControl);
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
      button.className = `sandbox-file picker-file${entry.folder ? " is-folder" : ""}${encrypted(entry) ? " is-encrypted" : ""}`;
      button.pickerPath = entry.path;
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.className = "picker-checkbox";
      checkbox.pickerPath = entry.path;
      checkbox.pickerSelectionControl = true;
      const selectionLabel = document.createElement("label");
      selectionLabel.className = "picker-checkbox-target";
      selectionLabel.append(checkbox);
      button.pickerCheckbox = checkbox;
      button.pickerSelectionLabel = selectionLabel;
      const label = document.createElement("span");
      label.className = "explorer-file-label";
      const detail = document.createElement("span");
      detail.className = "explorer-file-detail";
      const type = document.createElement("span");
      type.className = "explorer-file-type";
      type.textContent = typeOf(entry);
      button.pickerIconKind = iconKindOf(entry);
      button.append(icon(button.pickerIconKind), label, detail, type);
      if (entry.folder) {
        const openHint = document.createElement("span");
        openHint.className = "picker-open";
        openHint.append(icon("chevron"));
        openHint.setAttribute("aria-hidden", "true");
        button.append(openHint);
      }
      picker.rows.set(entry.path, button);
      updateRow(entry, button);
      button.addEventListener("click", (event = {}) => {
        if (button.disabled || selectionBlocked()) return;
        if (entry.folder) navigate(entry.path);
        else toggleSelection(entry, event);
      });
      checkbox.addEventListener("click", (event = {}) => {
        if (!checkbox.disabled) toggleSelection(entry, event);
      });
      const rowDisabled = (row) => {
        const entry = virtual.entries[row];
        return !entry || selectionBlocked() || !entry.selectable || alreadyAdded(entry)
          || Boolean(selectedParent(entry));
      };
      const handleKey = (event, selectionControl) => {
        let target;
        if (event.key === "Home" || event.key === "End") {
          const direction = event.key === "Home" ? 1 : -1;
          target = event.key === "Home" ? 0 : virtual.entries.length - 1;
          while (target >= 0 && target < virtual.entries.length && rowDisabled(target)) target += direction;
        } else {
          const step = { ArrowDown: columns, ArrowUp: -columns, ArrowRight: 1, ArrowLeft: -1 }[event.key];
          if (!step) return;
          target = index + step;
          while (target >= 0 && target < virtual.entries.length && rowDisabled(target)) target += step;
        }
        if (target < 0 || target >= virtual.entries.length || rowDisabled(target)) return;
        event.preventDefault();
        const top = Math.floor(target / columns) * stride;
        if (top < scroll.scrollTop) scroll.scrollTop = top;
        else if (top + height > scroll.scrollTop + viewport) scroll.scrollTop = top + height - viewport;
        drawWindow();
        if (event.shiftKey) {
          if (!picker.anchor) picker.anchor = pathKey(entry.path);
          selectRange(virtual.entries[target]);
          renderSelection();
        }
        const targetButton = picker.rows.get(virtual.entries[target].path);
        (selectionControl ? targetButton?.pickerCheckbox : targetButton)?.focus();
      };
      button.addEventListener("keydown", (event) => handleKey(event, false));
      checkbox.addEventListener("keydown", (event) => handleKey(event, true));
      row.append(button, selectionLabel);
      fragment.append(row);
    }
    list.replaceChildren(fragment);
    if (focused) {
      const current = picker.rows.get(focused);
      if (current) (selectionFocused ? current.pickerCheckbox : current).focus({ preventScroll: true });
      else {
        const previous = virtual.entries.findIndex((entry) => entry.path === focused);
        const direction = previous < start ? 1 : -1;
        let cursor = previous < start ? start : end - 1;
        let landed = null;
        while (cursor >= start && cursor < end) {
          const button = picker.rows.get(virtual.entries[cursor].path);
          const target = selectionFocused ? button?.pickerCheckbox : button;
          if (target && !target.disabled) { landed = target; break; }
          cursor += direction;
        }
        (landed || scroll).focus({ preventScroll: true });
      }
    }
  }

  async function classifyArchives() {
    if (!picker.active || picker.loading || picker.refreshing || picker.accepting || picker.classifyingArchives || busyIndexing()) return;
    const generation = picker.generation;
    const epoch = ++picker.archiveGeneration;
    const pending = () => pendingEntries((entry) => entry.archive && entry.selectable && entry.encryptedArchive === undefined,
      Boolean(picker.encryptedOnly || picker.query.trim() || picker.sort === "type"));
    let batch = pending().slice(0, 32);
    if (!batch.length) return;
    picker.classifyingArchives = true;
    renderStatus();
    try {
      while (batch.length) {
        if (!picker.active || generation !== picker.generation || epoch !== picker.archiveGeneration) return;
        const results = await invoke("classify_file_picker_archives", { paths: batch.map((entry) => entry.path) });
        if (!picker.active || generation !== picker.generation || epoch !== picker.archiveGeneration) return;
        for (const entry of batch) {
          const result = results.find((result) => pathKey(result.input) === pathKey(entry.path));
          const state = result?.state || (typeof result?.encrypted === "boolean" ? result.encrypted ? "recognized" : "unrecognized" : "unavailable");
          entry.encryptedArchive = state === "unavailable" ? null : state === "recognized";
          entry.archiveError = state === "unavailable" ? result?.error || "The archive could not be inspected." : null;
          if (!canSelect(entry)) deselect(pathKey(entry.path));
          updateCompletion(entry);
        }
        scheduleRender(picker.sort === "type", picker.encryptedOnly && batch.some((entry) => entry.encryptedArchive === false));
        readNames();
        batch = pending().slice(0, 32);
      }
    } catch (error) {
      // Match folder checks: a failed batch is an unavailable result, not a
      // permanent "still indexing" state and not a reason to hide the archive.
      if (!(picker.active && generation === picker.generation && epoch === picker.archiveGeneration)) return;
      for (const entry of batch) {
        if (entry.encryptedArchive !== undefined) continue;
        entry.encryptedArchive = null;
        entry.archiveError = String(error);
        updateCompletion(entry);
      }
      scheduleRender(picker.sort === "type", picker.encryptedOnly);
    } finally {
      if (picker.active && generation === picker.generation && epoch === picker.archiveGeneration) {
        picker.classifyingArchives = false;
        scheduleRender();
      }
    }
  }

  async function checkFolders() {
    if (!picker.active || !picker.encryptedOnly || picker.loading || picker.refreshing || picker.accepting || picker.checkingFolders || busyIndexing()) return;
    const generation = picker.generation;
    const epoch = ++picker.folderGeneration;
    const pending = () => pendingEntries((entry) => entry.folder && entry.selectable && entry.containsEncrypted === undefined);
    const folders = pending();
    if (!folders.length) return;
    const current = () => picker.active
      && picker.encryptedOnly && generation === picker.generation && epoch === picker.folderGeneration;
    picker.checkingFolders = folders.length > 0;
    renderStatus();
    try {
      for (let batch = pending().slice(0, 4); batch.length; batch = pending().slice(0, 4)) {
        if (!current()) return;
        const results = await invoke("classify_file_picker_folders", { paths: batch.map((entry) => entry.path) });
        if (!current()) return;
        for (const entry of batch) {
          const result = results.find((result) => result.input === entry.path);
          entry.containsEncrypted = typeof result?.containsEncrypted === "boolean" ? result.containsEncrypted : null;
          entry.folderError = result?.error || (entry.containsEncrypted === null ? "This folder could not be fully checked." : null);
          updateCompletion(entry);
          if (picker.encryptedOnly && entry.containsEncrypted === false) deselect(pathKey(entry.path));
        }
        scheduleRender(false, picker.encryptedOnly && batch.some((entry) => entry.containsEncrypted === false));
      }
    } catch (error) {
      if (current()) for (const entry of folders) {
        if (entry.containsEncrypted === undefined) { entry.containsEncrypted = null; entry.folderError = String(error); updateCompletion(entry); }
      }
    } finally {
      if (current()) { picker.checkingFolders = false; scheduleRender(); }
    }
  }

  async function readNames() {
    const state = getState();
    if (!picker.active || !state.keyLoaded || state.emergencyLocked || state.keyDisconnected || picker.loading || picker.refreshing || picker.accepting || picker.reading || busyIndexing()) return;
    const generation = picker.generation;
    const epoch = ++picker.nameGeneration;
    const revision = state.keyRevision;
    const pending = () => pendingEntries((entry) => encrypted(entry) && entry.selectable
      && entry.originalName === undefined && entry.nameError === undefined);
    const entries = pending();
    if (!entries.length) return;
    picker.reading = entries.length > 0;
    renderStatus();
    try {
      for (let batch = pending().slice(0, 32); batch.length; batch = pending().slice(0, 32)) {
        if (!picker.active || generation !== picker.generation || epoch !== picker.nameGeneration || !getState().keyLoaded) return;
        const results = await invoke("read_file_picker_names", { paths: batch.map((entry) => entry.path), keyRevision: revision });
        if (!picker.active || generation !== picker.generation || epoch !== picker.nameGeneration
          || revision !== getState().keyRevision || !getState().keyLoaded) return;
        for (const entry of batch) {
          const result = results.find((result) => result.input === entry.path);
          entry.originalName = result?.originalName || null;
          entry.nameError = result?.error || null;
          updateCompletion(entry);
          const row = picker.rows.get(entry.path);
          if (row) updateRow(entry, row);
        }
        scheduleRender(true);
      }
    } catch (error) {
      if (picker.active && generation === picker.generation && epoch === picker.nameGeneration) {
        for (const entry of entries) {
          if (entry.originalName === undefined && entry.nameError === undefined) { entry.nameError = String(error); updateCompletion(entry); }
        }
        picker.error = String(error);
      }
    } finally {
      if (picker.active && generation === picker.generation && epoch === picker.nameGeneration) {
        picker.reading = false;
        scheduleRender(true);
        readNames();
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
    cancelFrame(searchTimer); searchTimer = null;
    picker.loading = true;
    picker.refreshing = false;
    picker.navigationFailed = false;
    picker.reading = picker.checkingFolders = picker.classifyingArchives = false;
    picker.error = "";
    setEntries([]);
    picker.anchor = null;
    picker.selectionMessage = "";
    picker.query = $("search").value = "";
    render(true);
    try {
      const directory = await browseDirectory(path);
      if (!picker.active || generation !== picker.generation) return null;
      picker.path = picker.lastPath = directory.path;
      picker.parent = directory.parent;
      setEntries(directory.entries);
      picker.locations = directory.locations || [];
      $("path").value = picker.path;
      if (record) {
        picker.history = picker.history.slice(0, picker.historyIndex + 1);
        if (picker.history.at(-1) !== picker.path) picker.history.push(picker.path);
        picker.historyIndex = picker.history.length - 1;
      }
      $("locations").replaceChildren();
      const currentLocation = picker.locations.filter((location) => location.label !== "Home"
        && within(pathKey(picker.path), pathKey(location.path)))
        .sort((a, b) => b.path.length - a.path.length)[0];
      for (const location of picker.locations) {
        if (location.label === "Home") continue;
        const button = document.createElement("button");
        button.type = "button";
        button.className = "explorer-sidebar-button";
        if (location === currentLocation) { button.classList.add("is-active"); button.setAttribute("aria-current", "location"); }
        const label = document.createElement("span");
        label.textContent = location.label;
        button.title = location.path;
        const locationIcon = location.label === "Downloads" ? "download" : location.label === "Desktop" ? "desktop"
          : location.label.startsWith("Drive") ? "drive" : "folder";
        button.append(icon(locationIcon), label);
        button.addEventListener("click", () => navigate(location.path));
        $("locations").append(button);
      }
      picker.loading = false;
      render(true);
      if (pendingChanges.directory) flushChanges();
      else { readNames(); classifyArchives(); checkFolders(); }
      return true;
    } catch (error) {
      if (!picker.active || generation !== picker.generation) return null;
      picker.loading = false;
      picker.navigationFailed = true;
      picker.error = String(error);
      render();
      flushChanges();
      return false;
    }
  }

  function invalidateEntry(entry) {
    delete entry.containsEncrypted;
    delete entry.folderError;
    delete entry.originalName;
    delete entry.nameError;
    delete entry.encryptedArchive;
    delete entry.archiveError;
    updateCompletion(entry);
    invalidateCatalog();
  }

  async function refreshDirectory(force = false) {
    if (!picker.active || picker.loading || picker.accepting || picker.refreshing || !picker.path) return;
    const generation = picker.generation;
    const path = picker.path;
    cacheEpoch++;
    forgetDirectory(pathKey(path));
    picker.refreshing = true;
    picker.error = "";
    picker.nameGeneration++;
    picker.folderGeneration++;
    picker.archiveGeneration++;
    picker.reading = picker.checkingFolders = picker.classifyingArchives = false;
    if (force) {
      for (const entry of picker.entries) invalidateEntry(entry);
    }
    render();
    try {
      if (force) await invoke("refresh_file_picker_index", { path });
      if (!picker.active || generation !== picker.generation) return;
      const epoch = cacheEpoch;
      const directory = await invoke("browse_file_picker", { path });
      if (!picker.active || generation !== picker.generation) return;
      const previous = picker.entryPaths;
      setEntries(directory.entries.map((entry) => {
        const old = previous.get(pathKey(entry.path));
        if (old && old.folder === entry.folder && old.encrypted === entry.encrypted && old.archive === entry.archive && old.selectable === entry.selectable) {
          for (const field of ["containsEncrypted", "folderError", "originalName", "nameError", "encryptedArchive", "archiveError"]) {
            if (old[field] !== undefined) entry[field] = old[field];
          }
        }
        return entry;
      }));
      cacheDirectory(directory, epoch);
      for (const [key, old] of previous) {
        const entry = picker.entryPaths.get(key);
        if (!entry?.selectable || entry.folder !== old.folder) deselect(key);
      }
      picker.navigationFailed = false;
      render();
      pendingChanges.metadata = true;
    } catch (error) {
      if (picker.active && generation === picker.generation) {
        setEntries([]);
        picker.navigationFailed = true;
        picker.error = String(error);
        render();
      }
    } finally {
      if (picker.active && generation === picker.generation) {
        picker.refreshing = false;
        renderSelection();
        flushChanges();
      }
    }
  }

  function flushChanges() {
    if (!picker.active || picker.loading || picker.refreshing || picker.accepting) return;
    const { metadata, directory, reset } = pendingChanges;
    clearChanges();
    // The backend already applies the one batching window. Only wait for
    // in-flight work to finish; never start another frontend timer.
    if (directory) refreshDirectory(reset);
    else if (metadata) { readNames(); classifyArchives(); checkFolders(); }
  }

  function applyChanges({ folders = [], paths = [], reset = false } = {}) {
    invalidateDirectories({ folders, paths, reset });
    if (!picker.active) return;
    if (picker.loading) {
      // A batch can arrive after browse has read its directory but before the
      // reply reaches us. Reread once loading completes rather than lose it.
      pendingChanges.directory = true;
      pendingChanges.reset ||= reset;
      return;
    }
    if (!picker.path) return;
    const changedKeys = paths.map(pathKey);
    const currentPath = pathKey(picker.path);
    const listingChanged = reset || changedKeys.some((path) => within(currentPath, path) || pathKey(parentOf(path)) === currentPath);
    let changed = listingChanged;
    const affected = reset ? picker.entries : new Set([...folders.map(pathKey), ...changedKeys]
      .map((key) => picker.entryPaths.get(key)).filter(Boolean));
    for (const entry of affected) {
      invalidateEntry(entry);
      changed = true;
    }
    if (!changed) return;
    // Cancel old metadata responses before they can restore stale names or a
    // cached negative result, including batches received during a refresh.
    picker.nameGeneration++;
    picker.folderGeneration++;
    picker.archiveGeneration++;
    picker.reading = picker.checkingFolders = picker.classifyingArchives = false;
    pendingChanges.directory ||= listingChanged;
    pendingChanges.metadata = true;
    pendingChanges.reset ||= reset;
    render();
    flushChanges();
  }

  async function accept(system = false) {
    if (!picker.active || (!system && picker.loading) || picker.accepting || isBlocked()) return;
    const paths = [...picker.selected.values()];
    if (!system && !paths.filter(Boolean).length) return;
    if (system) {
      picker.generation++;
      picker.nameGeneration++;
      picker.folderGeneration++;
      picker.archiveGeneration++;
      picker.reading = picker.checkingFolders = picker.classifyingArchives = picker.loading = picker.refreshing = false;
    }
    picker.accepting = true;
    picker.error = "";
    const generation = picker.generation;
    let cancelled = false;
    render();
    try {
      const selection = await invoke(system ? "pick_input_files" : "expand_dropped_paths",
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
        else { render(); flushChanges(); }
      }
    }
  }

  function applyStatus() {
    const state = getState();
    const blocked = Boolean(state.emergencyLocked || state.keyDisconnected);
    if (closingPresentation && (state.emergencyLocked || state.keyDisconnected
        || keyRevision !== state.keyRevision || keyLoaded !== state.keyLoaded || keyFingerprint !== state.keyFingerprint)) clearPresentation();
    if (keyRevision === state.keyRevision && keyLoaded === state.keyLoaded && keyFingerprint === state.keyFingerprint && namesBlocked === blocked) return;
    for (const cached of directories.values()) for (const entry of cached.directory.entries) { delete entry.originalName; delete entry.nameError; }
    namesBlocked = blocked;
    if (blocked) { directories.clear(); cachedEntries = 0; cacheEpoch++; }
    keyRevision = state.keyRevision;
    keyLoaded = state.keyLoaded;
    keyFingerprint = state.keyFingerprint;
    if (!picker.active) return;
    picker.nameGeneration++;
    picker.reading = false;
    picker.error = "";
    for (const entry of picker.entries) { delete entry.originalName; delete entry.nameError; updateCompletion(entry); }
    invalidateCatalog();
    render();
    readNames();
  }

  function open() {
    if (picker.active) return Promise.resolve({ paths: [], roots: {} });
    applyStatus();
    applySelection();
    clearPresentation();
    picker.active = true;
    renderIndexProgress();
    picker.path = "";
    picker.parent = null;
    picker.historyIndex = -1;
    const state = getState();
    indexingPaused = busyIndexing();
    keyRevision = state.keyRevision;
    keyLoaded = state.keyLoaded;
    keyFingerprint = state.keyFingerprint;
    $("heading").textContent = "Choose files or folders";
    $("description").textContent = "Select files, ZIPs, or entire folders. Click a folder name to browse.";
    $("dialog").showModal();
    const result = new Promise((resolve) => { picker.resolve = resolve; });
    const initial = initialPath();
    navigate(initial).then((success) => { if (success === false && initial && picker.active) navigate(null); });
    return result;
  }

  function init() {
    document.getElementById("indexing-progress-icon").replaceChildren(icon("indexing"));
    renderIndexProgress();
    $("close").addEventListener("click", () => finish());
    $("cancel").addEventListener("click", () => finish());
    $("dialog").addEventListener("cancel", (event) => { event.preventDefault(); finish(); });
    $("dialog").addEventListener("close", () => {
      if (hiddenClosures) { hiddenClosures--; return; }
      finish();
    });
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
      if (searchTimer !== null) return;
      searchTimer = requestFrame(() => {
        searchTimer = null;
        if (picker.active) { picker.query = $("search").value; render(true); }
      });
    });
    $("encrypted-only").addEventListener("change", () => {
      picker.encryptedOnly = $("encrypted-only").checked;
      if (!picker.encryptedOnly) { picker.folderGeneration++; picker.checkingFolders = false; }
      if (picker.encryptedOnly) {
        for (const entry of picker.entries) {
          if (!canSelect(entry) || entry.folder && entry.containsEncrypted === false) deselect(pathKey(entry.path));
        }
        // Finish an ongoing browse pass without duplicating its requests.
        // Completed results are revalidated on enabling the filter so native
        // expiry and missed-event recovery still apply.
        if (!picker.checkingFolders) for (const entry of picker.entries) { delete entry.containsEncrypted; delete entry.folderError; updateCompletion(entry); }
      }
      picker.entries.forEach(updateCompletion);
      render(true);
      checkFolders();
    });
    $("sort").addEventListener("change", () => { picker.sort = $("sort").value; render(true); });
    for (const view of ["grid", "details"]) $(view).addEventListener("click", () => { picker.view = view; render(true); });
    $("scroll").addEventListener("scroll", () => { if (picker.active) { drawWindow(); startMetadata(); } }, { passive: true });
    $("scroll").addEventListener("keydown", (event) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "a") {
        event.preventDefault(); selectEntries(virtual.entries); renderSelection();
      }
    });
    if (document.defaultView?.ResizeObserver) new document.defaultView.ResizeObserver(() => {
      if (picker.active) { drawWindow(true); startMetadata(); }
    }).observe($("scroll"));
    $("select-visible").addEventListener("click", () => { selectEntries(virtual.entries); renderSelection(); });
    $("clear").addEventListener("click", () => {
      if (selectionBlocked()) return;
      picker.selected.clear(); picker.selectedFolders.clear(); picker.anchor = null; picker.selectionMessage = ""; renderSelection();
    });
    $("dialog").addEventListener("keydown", (event) => {
      if (!event.altKey) return;
      const id = { ArrowLeft: "back", ArrowRight: "forward", ArrowUp: "up" }[event.key];
      if (id && !$(id).disabled) { event.preventDefault(); $(id).click(); }
    });
  }
  return { open, init, applyStatus, applySelection, applyChanges, startWarmup, applyActivity, applyWarmupProgress };
}
