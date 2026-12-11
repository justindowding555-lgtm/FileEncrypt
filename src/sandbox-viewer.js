// Only this application-authored script runs in the opaque preview frame.
// scripts/build-csp.mjs hashes it for Tauri and the preview CSP.
const SANDBOX_VIEWER_SCRIPT = String.raw`(() => {
  "use strict";
  const channel = "fileencrypt-preview";
  const kind = document.body.dataset.kind;
  const media = document.getElementById("preview-media");
  const stage = document.getElementById("preview-stage");
  let ready = false, failed = false, suspended = false, fit = true, scale = 1, gestureScale = null, controlSize = 1;
  let videoScale = 1, videoX = 0, videoY = 0, pointer = null;
  const send = (type, detail = {}) => parent.postMessage({ channel, type, ...detail }, "*");
  function clearImageSelection() {
    if (kind !== "image") return;
    const selection = window.getSelection?.();
    if (selection?.rangeCount) selection.removeAllRanges();
  }
  const fail = () => { if (!failed) { failed = true; send("error", { kind }); } };
  const fitScale = () => Math.min(1, Math.max(1, stage.clientWidth - 48) / media.naturalWidth, Math.max(1, stage.clientHeight - 48) / media.naturalHeight);
  function zoom(value, point) {
    if (kind !== "image" || !ready || failed) return;
    const bounds = stage.getBoundingClientRect();
    const x = point?.x ?? bounds.left + stage.clientWidth / 2;
    const y = point?.y ?? bounds.top + stage.clientHeight / 2;
    const before = media.getBoundingClientRect();
    const imageX = (x - before.left) / scale;
    const imageY = (y - before.top) / scale;
    fit = value === "fit";
    scale = fit ? fitScale() : Math.max(Math.min(0.05, fitScale()), Math.min(4, value));
    media.style.width = (media.naturalWidth * scale) + "px";
    media.style.height = (media.naturalHeight * scale) + "px";
    if (fit) { stage.scrollLeft = 0; stage.scrollTop = 0; }
    else {
      const after = media.getBoundingClientRect();
      stage.scrollLeft += after.left + imageX * scale - x;
      stage.scrollTop += after.top + imageY * scale - y;
    }
    send("zoom", { scale, fit });
  }
  const videoBox = () => document.getElementById("video-screen")?.getBoundingClientRect?.() ?? null;
  function placeVideo(box = videoBox()) {
    const maxX = box ? (videoScale - 1) * box.width / 2 : 0;
    const maxY = box ? (videoScale - 1) * box.height / 2 : 0;
    videoX = Math.max(-maxX, Math.min(maxX, videoX)) || 0;
    videoY = Math.max(-maxY, Math.min(maxY, videoY)) || 0;
    const shift = videoX || videoY ? "translate(" + videoX + "px, " + videoY + "px) " : "";
    media.style.transform = videoScale === 1 ? "" : shift + "scale(" + videoScale + ")";
  }
  function zoomVideo({ value, direction, factor }, point) {
    if (!ready || failed || suspended) return;
    let next;
    if (value === "fit") next = 1;
    else if (Number.isFinite(factor) && factor > 0) next = Math.max(1, Math.min(4, videoScale * factor));
    else if (direction === -1 || direction === 1) next = Math.max(1, Math.min(4, videoScale * (direction === 1 ? 1.25 : 0.8)));
    else return;
    const box = videoBox();
    const anchored = box && Number.isFinite(point?.x) && Number.isFinite(point?.y);
    const x = anchored ? point.x - box.left - box.width / 2 : 0;
    const y = anchored ? point.y - box.top - box.height / 2 : 0;
    const ratio = next / videoScale;
    videoX = x - (x - videoX) * ratio;
    videoY = y - (y - videoY) * ratio;
    videoScale = next;
    placeVideo(box);
  }
  function loaded() {
    if (ready || failed) return;
    if (kind === "image" && (!media.naturalWidth || media.naturalWidth > 16384 || media.naturalHeight > 16384 || media.naturalWidth * media.naturalHeight > 40000000)) { fail(); return; }
    ready = true;
    if (kind === "image") { zoom("fit"); media.style.visibility = "visible"; }
    send("ready", { kind });
  }
  window.addEventListener("message", (event) => {
    if (event.source !== parent || event.data?.channel !== channel) return;
    const data = event.data;
    if (data.type === "visibility" && typeof data.visible === "boolean") {
      suspended = !data.visible;
      if (suspended && (kind === "audio" || kind === "video")) media.pause();
      else if (!suspended && kind === "image" && fit && ready) zoom("fit");
      if (kind === "video") {
        const keys = document.getElementById("player")?.mediaKeys;
        if (suspended) keys?.suspend?.();
        else keys?.syncPictureInPicture?.();
      }
    }
    if (data.type === "theme" && (data.theme === "light" || data.theme === "dark")) document.documentElement.dataset.theme = data.theme;
    if (data.type === "fullscreen" && kind === "video" && typeof data.value === "boolean") {
      document.getElementById("player")?.mediaKeys?.syncFullscreen(data.value, data.error === true);
    }
    if (data.type === "size" && kind !== "image" && kind !== "video" && Number.isFinite(data.value) && data.value >= 1 && data.value <= 2) {
      controlSize = data.value;
      document.body.style.zoom = String(controlSize);
      // Enlarged controls must remain reachable even in fixed-height players.
      document.body.style.overflow = controlSize > 1 ? "auto" : "";
    }
    const anchor = data.anchor === "pointer" ? pointer : null;
    if (data.type === "zoom" && kind === "video") zoomVideo(data, anchor);
    if (data.type === "zoom" && kind === "image") {
      if (data.value === "fit") zoom("fit");
      else if (Number.isFinite(data.value)) zoom(data.value);
      else if (Number.isFinite(data.factor) && data.factor > 0) zoom(scale * data.factor, anchor);
      else if (data.direction === -1 || data.direction === 1) zoom(scale * (data.direction === 1 ? 1.25 : 0.8));
    }
  });
  function formatClock(seconds) {
    if (!Number.isFinite(seconds) || seconds < 0) return "0:00";
    const whole = Math.floor(seconds);
    const hours = Math.floor(whole / 3600);
    const minutes = Math.floor((whole % 3600) / 60);
    const secs = String(whole % 60).padStart(2, "0");
    return hours ? hours + ":" + String(minutes).padStart(2, "0") + ":" + secs : minutes + ":" + secs;
  }
  function bindAudioVisualizer() {
    const wave = document.getElementById("player-wave");
    const bars = Array.from(wave?.children || []);
    const motion = window.matchMedia?.("(prefers-reduced-motion: reduce)");
    const levels = new Float32Array(bars.length);
    let context = null, analyser = null, source = null, bins = null, bands = [];
    let frame = null, unavailable = false, disposed = false, active = false;
    const canAnimate = () => active && !disposed && !motion?.matches && !document.hidden && !media.paused && !media.ended && !media.muted && media.volume > 0 && media.readyState >= 2 && !media.seeking && !failed;
    function rest() {
      bars.forEach((bar) => {
        bar.setAttribute("height", "0");
        bar.setAttribute("y", "56");
      });
      levels.fill(0);
      bins?.fill(0);
    }
    function stop() {
      active = false;
      if (frame !== null) window.cancelAnimationFrame(frame);
      frame = null;
      rest();
    }
    function draw() {
      frame = null;
      if (!canAnimate() || context.state !== "running") { stop(); return; }
      analyser.getByteFrequencyData(bins);
      bars.forEach((bar, index) => {
        // Give each stationary bar a distinct band, from bass to treble.
        // Smooth vertical movement without shifting or reflecting the bars.
        const band = bands[index];
        let peak = 0;
        for (let bin = band.start; bin < band.end; bin++) peak = Math.max(peak, bins[bin]);
        const target = Math.pow(peak / 255, 1.4) * 104;
        levels[index] += (target - levels[index]) * (target > levels[index] ? 0.45 : 0.18);
        if (levels[index] < 0.2) levels[index] = 0;
        const height = levels[index];
        bar.setAttribute("height", height.toFixed(2));
        bar.setAttribute("y", (56 - height / 2).toFixed(2));
      });
      frame = window.requestAnimationFrame(draw);
    }
    function start() {
      active = true;
      if (!bars.length || !canAnimate() || unavailable || frame !== null) return;
      if (!context) {
        const AudioContext = window.AudioContext || window.webkitAudioContext;
        if (!AudioContext) { unavailable = true; return; }
        try {
          // Created on Play, inside the user gesture. Keep playback connected
          // directly to the output; the analyser is a separate read-only branch.
          context = new AudioContext();
          analyser = context.createAnalyser();
          analyser.fftSize = 4096;
          analyser.minDecibels = -85;
          analyser.maxDecibels = -20;
          analyser.smoothingTimeConstant = 0.5;
          bins = new Uint8Array(analyser.frequencyBinCount);
          const count = bars.length;
          const last = Math.min(bins.length, Math.ceil(Math.min(16000, context.sampleRate / 2) * analyser.fftSize / context.sampleRate));
          const first = Math.min(last - count, Math.max(1, Math.floor(40 * analyser.fftSize / context.sampleRate)));
          let cursor = first;
          bands = Array.from({ length: count }, (_, index) => {
            const end = Math.min(last - (count - index - 1), Math.max(cursor + 1, Math.ceil(first * (last / first) ** ((index + 1) / count))));
            const band = { start: cursor, end };
            cursor = end;
            return band;
          });
          source = context.createMediaElementSource(media);
          source.connect(context.destination);
          source.connect(analyser);
        } catch {
          unavailable = true;
          if (!source && context) { void context.close().catch(() => {}); context = null; }
          return;
        }
      }
      if (context.state === "running") frame = window.requestAnimationFrame(draw);
      else void context.resume().then(() => {
        if (canAnimate() && frame === null) frame = window.requestAnimationFrame(draw);
      }).catch(() => { media.pause(); stop(); });
    }
    function refresh() {
      const wasActive = active;
      stop();
      if (wasActive) start();
    }
    motion?.addEventListener("change", refresh);
    document.addEventListener("visibilitychange", refresh);
    media.addEventListener("error", stop);
    window.addEventListener("pagehide", () => {
      disposed = true;
      stop();
      media.pause();
      source?.disconnect();
      analyser?.disconnect();
      if (context) void context.close().catch(() => {});
      bins?.fill(0);
    });
    return { start, stop };
  }
  function bindMediaPlayer() {
    const player = document.getElementById("player");
    const current = document.getElementById("player-current");
    const durationLabel = document.getElementById("player-duration");
    const buffer = document.getElementById("player-buffer");
    const fill = document.getElementById("player-fill");
    const seek = document.getElementById("player-seek");
    const playButton = document.getElementById("player-play");
    const playIcon = document.getElementById("player-play-icon");
    const pauseIcon = document.getElementById("player-pause-icon");
    const playLabel = document.getElementById("player-play-label");
    const back = document.getElementById("player-back");
    const forward = document.getElementById("player-forward");
    const mute = document.getElementById("player-mute");
    const volumeOn = document.getElementById("player-volume-on");
    const volumeOff = document.getElementById("player-volume-off");
    const volume = document.getElementById("player-volume");
    const level = document.getElementById("player-level");
    const rate = document.getElementById("player-rate");
    const status = document.getElementById("player-state");
    if (!player || !seek || !playButton || !volume) return;
    const visualizer = kind === "audio" ? bindAudioVisualizer() : { start() {}, stop() {} };
    const overlay = kind === "video" ? document.getElementById("video-overlay-play") : null;
    const overlayLabel = kind === "video" ? document.getElementById("video-overlay-label") : null;
    const spinner = kind === "video" ? document.getElementById("video-waiting") : null;
    const resolution = kind === "video" ? document.getElementById("video-resolution") : null;
    const rates = [1, 1.25, 1.5, 2, 0.75];
    let scrubbing = false, remembered = 1, waiting = false, started = false, playbackError = false, playbackRequest = 0;
    let syncVideoControls = () => {}, syncVideoPictureInPicture = () => {};
    const span = () => Number.isFinite(media.duration) && media.duration > 0 ? media.duration : 0;
    const bufferedRatio = () => {
      if (!span() || !media.buffered || !media.buffered.length) return 0;
      let end = 0;
      for (let index = 0; index < media.buffered.length; index++) end = Math.max(end, media.buffered.end(index));
      return Math.min(1, end / span());
    };
    function syncPlayback() {
      const active = media.paused === false && !media.ended;
      const playing = active && !waiting && !media.seeking && media.readyState >= 2;
      player.classList.toggle("is-playing", playing);
      playIcon.toggleAttribute("hidden", active);
      pauseIcon.toggleAttribute("hidden", !active);
      const action = active ? "Pause" : media.ended ? "Replay" : "Play";
      playLabel.textContent = action;
      playButton.setAttribute("aria-label", action);
      playButton.setAttribute("title", action + " (Space)");
      playButton.setAttribute("aria-pressed", active ? "true" : "false");
      if (overlay) {
        player.classList.toggle("has-playback-error", playbackError);
        overlay.hidden = active;
        const caption = playbackError ? "Try playback again" : media.ended ? "Replay video" : started || media.currentTime > 0 ? "Resume video" : "Play video";
        overlayLabel.textContent = caption;
        overlay.setAttribute("aria-label", caption);
        overlay.setAttribute("title", caption + " (Space)");
        spinner.hidden = !active || playing;
        syncVideoControls();
      }
      const message = playbackError ? "Could not start playback. Try again." : media.ended ? "Playback finished" : active ? (!playing ? "Buffering…" : media.muted || !media.volume ? "Muted" : "Playing") : started || media.currentTime > 0 ? "Paused" : "Ready to play";
      if (status && status.textContent !== message) status.textContent = message;
      if (playing && !media.muted && media.volume > 0) visualizer.start();
      else visualizer.stop();
    }
    function syncVolume() {
      const silent = Boolean(media.muted) || !media.volume;
      const shown = silent ? 0 : media.volume;
      if (document.activeElement !== volume) volume.value = String(Math.round(shown * 100));
      level.style.width = (shown * 100) + "%";
      volumeOn.toggleAttribute("hidden", silent);
      volumeOff.toggleAttribute("hidden", !silent);
      mute.setAttribute("aria-label", silent ? "Unmute" : "Mute");
      mute.setAttribute("title", (silent ? "Unmute" : "Mute") + " (M)");
      mute.setAttribute("aria-pressed", silent ? "true" : "false");
      volume.setAttribute("aria-valuetext", Math.round(shown * 100) + "%");
    }
    function paint(time) {
      const shown = Number.isFinite(time) ? time : (media.currentTime || 0);
      const length = span();
      const ratio = length ? Math.min(1, Math.max(0, shown / length)) : 0;
      current.textContent = formatClock(shown);
      durationLabel.textContent = length ? formatClock(length) : "0:00";
      fill.style.width = (ratio * 100) + "%";
      buffer.style.width = (bufferedRatio() * 100) + "%";
      if (!scrubbing) seek.value = String(Math.round(ratio * 1000));
      seek.disabled = !length;
      back.disabled = !length || shown <= 0;
      forward.disabled = !length || shown >= length;
      seek.setAttribute("aria-valuetext", formatClock(shown) + (length ? " of " + formatClock(length) : ""));
      const speed = (Number(media.playbackRate) || 1) + "×";
      rate.textContent = speed;
      rate.setAttribute("aria-label", "Playback speed " + speed);
      rate.setAttribute("title", "Playback speed " + speed + ". Click to change.");
      if (resolution && media.videoWidth > 0 && media.videoHeight > 0) {
        resolution.textContent = media.videoWidth + " × " + media.videoHeight;
        resolution.hidden = false;
      }
      syncPlayback();
      syncVolume();
      syncVideoPictureInPicture();
    }
    function seekTo(ratio) {
      const length = span();
      const time = length ? Math.min(length, Math.max(0, ratio * length)) : 0;
      if (length) media.currentTime = time;
      paint(time);
    }
    function skip(delta) {
      seekTo(span() ? ((media.currentTime || 0) + delta) / span() : 0);
    }
    function setVolume(value) {
      const next = Math.round(Math.min(1, Math.max(0, value)) * 100) / 100;
      if (next > 0) remembered = next;
      media.volume = next;
      media.muted = next === 0;
      syncVolume();
      syncPlayback();
    }
    function toggleMute() {
      if (media.muted || !media.volume) {
        media.muted = false;
        media.volume = remembered || 1;
      } else {
        remembered = media.volume;
        media.muted = true;
      }
      syncVolume();
      syncPlayback();
    }
    function togglePlayback() {
      const request = ++playbackRequest;
      playbackError = false;
      if (!media.paused && !media.ended) { media.pause(); waiting = false; syncPlayback(); return; }
      if (media.ended) media.currentTime = 0;
      started = true;
      waiting = false;
      const pending = media.play();
      syncPlayback();
      if (pending && typeof pending.catch === "function") pending.catch(() => {
        if (request !== playbackRequest) return;
        media.pause();
        playbackError = true;
        paint();
      });
    }
    playButton.addEventListener("click", togglePlayback);
    back.addEventListener("click", () => skip(-10));
    forward.addEventListener("click", () => skip(10));
    mute.addEventListener("click", toggleMute);
    rate.addEventListener("click", () => {
      const currentRate = Number(media.playbackRate) || 1;
      const index = rates.findIndex((item) => Math.abs(item - currentRate) < 0.001);
      const next = rates[(index + 1) % rates.length];
      media.playbackRate = next;
      paint();
    });
    seek.addEventListener("pointerdown", () => { scrubbing = true; });
    seek.addEventListener("input", () => { scrubbing = true; seekTo(Number(seek.value) / 1000); });
    for (const eventName of ["change", "pointerup", "pointercancel", "blur"]) {
      seek.addEventListener(eventName, () => { scrubbing = false; paint(); });
    }
    volume.addEventListener("input", () => setVolume(Number(volume.value) / 100));
    for (const eventName of ["loadedmetadata", "emptied", "play", "playing", "waiting", "pause", "ended", "seeking", "seeked", "durationchange", "timeupdate", "progress", "volumechange", "ratechange"]) {
      media.addEventListener(eventName, () => {
        if (eventName === "waiting") waiting = true;
        else if (["playing", "pause", "ended"].includes(eventName)) waiting = false;
        if (eventName === "play") started = true;
        if (eventName !== "timeupdate" || !scrubbing) paint();
      });
    }
    player.mediaKeys = { skip, setVolume, togglePlayback, toggleMute };
    if (kind === "video") {
      const focus = document.getElementById("video-focus");
      const fill = document.getElementById("video-fit");
      const screen = document.getElementById("video-screen");
      const dock = document.getElementById("video-dock");
      const pip = document.getElementById("video-pip");
      const settings = document.getElementById("video-settings");
      const settingsToggle = document.getElementById("video-settings-toggle");
      const settingsPanel = document.getElementById("video-settings-panel");
      let idleTimer = null, idle = false, disposed = false, pointerOnControls = false, pointerHeld = false;
      let keyboardModality = true, keyboardFocus = false, revealOnly = false;
      let settingsOpen = false, pictureInPictureBusy = false, pictureInPictureRequest = 0;
      settingsPanel.hidden = true;
      new ResizeObserver(() => { if (videoScale > 1) placeVideo(); }).observe(screen);
      const canHideControls = () => !disposed && !suspended && !document.hidden && !media.paused && !media.ended
        && !waiting && !media.seeking && media.readyState >= 2 && !scrubbing && !pointerOnControls && !pointerHeld && !keyboardFocus
        && !settingsOpen && !pictureInPictureBusy;
      function clearIdleTimer() { clearTimeout(idleTimer); idleTimer = null; }
      syncVideoControls = () => {
        if (!canHideControls()) {
          clearIdleTimer();
          idle = false;
          player.classList.remove("is-idle");
        } else if (idleTimer === null && !idle) {
          idleTimer = setTimeout(() => {
            idleTimer = null;
            if (!canHideControls()) return;
            idle = true;
            player.classList.add("is-idle");
          }, 2600);
        }
      };
      function revealControls(keyboard = false) {
        if (disposed) return;
        if (keyboard) {
          keyboardModality = true;
          keyboardFocus = dock.contains(document.activeElement);
        }
        clearIdleTimer();
        idle = false;
        player.classList.remove("is-idle");
        syncVideoControls();
      }
      player.mediaKeys.revealControls = revealControls;
      player.addEventListener("pointermove", () => revealControls());
      player.addEventListener("focusin", () => revealControls());
      player.addEventListener("pointerdown", (event) => {
        revealOnly = idle && event.pointerType === "touch";
        keyboardModality = false;
        keyboardFocus = false;
        pointerHeld = true;
        revealControls();
      });
      for (const name of ["pointerup", "pointercancel"]) {
        window.addEventListener(name, () => { pointerHeld = false; revealControls(); });
      }
      window.addEventListener("blur", () => {
        pointerHeld = false;
        pointerOnControls = false;
        keyboardFocus = false;
        syncVideoControls();
      });
      window.addEventListener("focus", () => revealControls(keyboardModality));
      dock.addEventListener("pointerenter", () => { pointerOnControls = true; revealControls(); });
      dock.addEventListener("pointerleave", () => { pointerOnControls = false; revealControls(); });
      dock.addEventListener("focusin", () => { keyboardFocus = keyboardModality; revealControls(); });
      dock.addEventListener("focusout", (event) => {
        keyboardFocus = keyboardModality && dock.contains(event.relatedTarget);
        revealControls();
      });
      document.addEventListener("visibilitychange", syncVideoControls);
      let fullscreen = false, requestedFullscreen = false, filled = false;
      player.mediaKeys.syncFullscreen = (value, error) => {
        fullscreen = value;
        requestedFullscreen = value;
        player.classList.toggle("is-fullscreen", fullscreen);
        focus.setAttribute("aria-pressed", fullscreen ? "true" : "false");
        focus.setAttribute("aria-label", fullscreen ? "Exit fullscreen" : "Enter fullscreen");
        focus.setAttribute("title", (fullscreen ? "Exit fullscreen" : "Enter fullscreen") + " (F)");
        document.getElementById("video-fullscreen-enter").toggleAttribute("hidden", fullscreen);
        document.getElementById("video-fullscreen-exit").toggleAttribute("hidden", !fullscreen);
        if (error && status) status.textContent = "Could not change fullscreen. Try again.";
        revealControls();
      };
      function requestFullscreen(value) {
        requestedFullscreen = value;
        if (value) void exitPictureInPicture();
        send("fullscreen", { value });
        revealControls();
      }
      player.mediaKeys.toggleFullscreen = () => requestFullscreen(!requestedFullscreen);
      player.mediaKeys.leaveFullscreen = () => { if (!fullscreen && !requestedFullscreen) return false; requestFullscreen(false); return true; };
      focus.addEventListener("click", player.mediaKeys.toggleFullscreen);
      function setSettingsOpen(value, restoreFocus = false) {
        settingsOpen = value;
        settingsPanel.hidden = !value;
        settingsToggle.setAttribute("aria-expanded", value ? "true" : "false");
        if (value) fill.focus();
        else if (restoreFocus) settingsToggle.focus();
        revealControls();
      }
      player.mediaKeys.closeSettings = () => {
        if (!settingsOpen) return false;
        setSettingsOpen(false, true);
        return true;
      };
      settingsToggle.addEventListener("click", () => setSettingsOpen(!settingsOpen));
      document.addEventListener("pointerdown", (event) => {
        if (settingsOpen && !settings.contains(event.target)) setSettingsOpen(false);
      }, true);
      document.addEventListener("focusin", (event) => {
        if (settingsOpen && !settings.contains(event.target)) setSettingsOpen(false);
      });
      fill.addEventListener("click", () => {
        filled = !filled;
        screen.classList.toggle("is-fill", filled);
        fill.setAttribute("aria-pressed", filled ? "true" : "false");
      });
      const supportsPictureInPicture = Boolean(document.pictureInPictureEnabled
        && typeof media.requestPictureInPicture === "function" && typeof document.exitPictureInPicture === "function");
      syncVideoPictureInPicture = () => {
        const active = document.pictureInPictureElement === media;
        pip.hidden = !supportsPictureInPicture;
        pip.disabled = !supportsPictureInPicture || pictureInPictureBusy || disposed || suspended || (!active && (failed || media.readyState < 1
          || !media.videoWidth || Boolean(media.error) || Boolean(media.disablePictureInPicture)));
        pip.setAttribute("aria-pressed", active ? "true" : "false");
        pip.setAttribute("aria-label", active ? "Exit picture-in-picture" : "Enter picture-in-picture");
        pip.setAttribute("title", active ? "Exit Picture-in-Picture" : "Picture-in-Picture");
      };
      player.mediaKeys.syncPictureInPicture = syncVideoPictureInPicture;
      async function exitPictureInPicture() {
        if (document.pictureInPictureElement !== media) return;
        try { await document.exitPictureInPicture(); } catch {
          if (document.pictureInPictureElement === media) {
            // The parent discards hidden previews on error rather than retaining
            // a private frame whose floating window could not be closed.
            media.pause();
            fail();
          }
        }
        syncVideoPictureInPicture();
      }
      pip.addEventListener("click", async () => {
        if (pip.hidden || pip.disabled) return;
        const request = ++pictureInPictureRequest;
        pictureInPictureBusy = true;
        syncVideoPictureInPicture();
        revealControls();
        try {
          if (document.pictureInPictureElement === media) await document.exitPictureInPicture();
          else {
            // Request directly in the click handler to preserve user activation.
            await media.requestPictureInPicture();
            if (disposed || suspended || request !== pictureInPictureRequest) await exitPictureInPicture();
          }
        } catch {
          if (!disposed && !suspended && request === pictureInPictureRequest && status) status.textContent = "Could not change picture-in-picture. Try again.";
        } finally {
          pictureInPictureBusy = false;
          syncVideoPictureInPicture();
          revealControls();
        }
      });
      media.addEventListener("enterpictureinpicture", () => {
        if (disposed || suspended) { media.pause(); void exitPictureInPicture(); }
        else if (fullscreen || requestedFullscreen) requestFullscreen(false);
        syncVideoPictureInPicture();
        revealControls();
      });
      media.addEventListener("leavepictureinpicture", () => {
        syncVideoPictureInPicture();
        revealControls();
      });
      let surfaceClick = null;
      player.mediaKeys.suspend = () => {
        pictureInPictureRequest++;
        playbackRequest++;
        clearTimeout(surfaceClick);
        surfaceClick = null;
        setSettingsOpen(false);
        void exitPictureInPicture();
        syncVideoPictureInPicture();
      };
      const scheduleSurfaceToggle = (event) => {
        if (revealOnly) { revealOnly = false; return; }
        if ((event?.detail || 1) > 1) return;
        clearTimeout(surfaceClick);
        surfaceClick = setTimeout(() => { surfaceClick = null; togglePlayback(); }, 250);
      };
      const fullscreenFromDoubleClick = (event) => {
        event?.preventDefault?.();
        clearTimeout(surfaceClick);
        surfaceClick = null;
        player.mediaKeys.toggleFullscreen();
      };
      overlay.addEventListener("click", scheduleSurfaceToggle);
      media.addEventListener("click", scheduleSurfaceToggle);
      screen.addEventListener("dblclick", fullscreenFromDoubleClick);
      window.addEventListener("pagehide", () => {
        disposed = true;
        clearIdleTimer();
        player.mediaKeys.suspend();
        media.pause();
      });
    }
    paint();
  }
  document.addEventListener("keydown", (event) => {
    if (kind === "video") document.getElementById("player")?.mediaKeys?.revealControls(true);
    if (event.ctrlKey && !event.altKey && !event.metaKey && !event.shiftKey && ["ArrowLeft", "ArrowRight"].includes(event.key)
        && !["INPUT", "SELECT", "TEXTAREA"].includes(event.target?.tagName) && !event.target?.isContentEditable) {
      event.preventDefault();
      send("navigate", { direction: event.key === "ArrowRight" ? 1 : -1 });
      return;
    }
    if (kind === "image" && !event.altKey && (event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "a") {
      event.preventDefault();
      clearImageSelection();
      return;
    }
    const editing = ["INPUT", "SELECT", "TEXTAREA"].includes(event.target?.tagName) || event.target?.isContentEditable;
    if (kind === "video" && !event.altKey && ["+", "=", "-", "0"].includes(event.key)
        && (event.ctrlKey || event.metaKey || !editing)) {
      event.preventDefault();
      zoomVideo(event.key === "0" ? { value: "fit" } : { direction: event.key === "-" ? -1 : 1 });
      return;
    }
    if (kind !== "image" && kind !== "video" && !event.altKey && (event.ctrlKey || event.metaKey) && ["+", "=", "-", "0"].includes(event.key)) {
      event.preventDefault();
      send("size", { value: event.key === "0" ? 1 : Math.max(1, Math.min(2, controlSize + (event.key === "-" ? -0.25 : 0.25))) });
      return;
    }
    if (event.key === "Escape") {
      event.preventDefault();
      if (kind === "video" && document.getElementById("player")?.mediaKeys?.closeSettings()) return;
      if (kind === "video" && document.getElementById("player")?.mediaKeys?.leaveFullscreen()) return;
      send("close");
    }
    else if (kind === "image" && !event.altKey) {
      if (!event.ctrlKey && !event.metaKey && fit && (event.key === "ArrowLeft" || event.key === "ArrowRight")) {
        event.preventDefault(); send("navigate", { direction: event.key === "ArrowRight" ? 1 : -1 });
      } else if (event.key === "+" || event.key === "=") { event.preventDefault(); zoom(scale * 1.25); }
      else if (event.key === "-") { event.preventDefault(); zoom(scale * 0.8); }
      else if (event.key === "0") { event.preventDefault(); zoom("fit"); }
    } else if ((kind === "audio" || kind === "video") && !event.altKey && !event.ctrlKey && !event.metaKey) {
      const field = event.target?.tagName === "INPUT";
      const keys = document.getElementById("player")?.mediaKeys;
      if (!keys) return;
      if (event.key === " " && event.target?.tagName !== "BUTTON") { event.preventDefault(); keys.togglePlayback(); }
      else if (!field && event.key === "ArrowLeft") { event.preventDefault(); keys.skip(-5); }
      else if (!field && event.key === "ArrowRight") { event.preventDefault(); keys.skip(5); }
      else if (!field && event.key === "ArrowUp") { event.preventDefault(); keys.setVolume((media.muted ? 0 : media.volume) + 0.05); }
      else if (!field && event.key === "ArrowDown") { event.preventDefault(); keys.setVolume((media.muted ? 0 : media.volume) - 0.05); }
      else if (!field && (event.key === "m" || event.key === "M")) { event.preventDefault(); keys.toggleMute(); }
      else if (!field && kind === "video") {
        if (event.key === "k" || event.key === "K") { event.preventDefault(); keys.togglePlayback(); }
        else if (event.key === "j" || event.key === "J") { event.preventDefault(); keys.skip(-10); }
        else if (event.key === "l" || event.key === "L") { event.preventDefault(); keys.skip(10); }
        else if (event.key === "f" || event.key === "F") { event.preventDefault(); keys.toggleFullscreen(); }
      }
    }
  }, true);
  if (kind !== "image") window.addEventListener("wheel", (event) => {
    if (!event.ctrlKey) return;
    event.preventDefault();
    if (kind === "video") {
      const unit = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? stage.clientHeight : 1;
      const delta = Math.max(-100, Math.min(100, event.deltaY * unit));
      zoomVideo({ factor: Math.exp(-delta * 0.01) }, { x: event.clientX, y: event.clientY });
    } else send("size", { value: Math.max(1, Math.min(2, controlSize + (event.deltaY > 0 ? -0.25 : 0.25))) });
  }, { passive: false });
  if (kind === "image" || kind === "video") {
    window.addEventListener("pointermove", (event) => { pointer = { x: event.clientX, y: event.clientY }; }, { passive: true });
    window.addEventListener("pointerout", (event) => { if (!event.relatedTarget) pointer = null; });
  }
  if (media) {
    media.addEventListener("error", fail);
    if (kind === "image") {
      clearImageSelection();
      document.addEventListener("selectionchange", clearImageSelection);
      document.addEventListener("pointerdown", clearImageSelection, true);
      document.addEventListener("selectstart", (event) => { event.preventDefault(); clearImageSelection(); }, true);
      media.addEventListener("dragstart", (event) => event.preventDefault());
      // Context-menu events stay inside this opaque frame, including menus
      // opened with the keyboard. Suppress the browser's image actions here.
      document.addEventListener("contextmenu", (event) => event.preventDefault(), true);
      media.addEventListener("load", loaded);
      if (media.complete) loaded();
      // WebView2 must have native pinch enabled to deliver trackpad gestures.
      // Cancel its Ctrl+wheel default so only the image, not the page, zooms.
      stage.addEventListener("wheel", (event) => {
        if (!event.ctrlKey) return;
        event.preventDefault();
        if (!ready || failed) return;
        const unit = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? stage.clientHeight : 1;
        const delta = Math.max(-100, Math.min(100, event.deltaY * unit));
        zoom(scale * Math.exp(-delta * 0.01), { x: event.clientX, y: event.clientY });
      }, { passive: false });
      stage.addEventListener("gesturestart", (event) => { event.preventDefault(); gestureScale = scale; }, { passive: false });
      stage.addEventListener("gesturechange", (event) => {
        event.preventDefault();
        if (gestureScale !== null && Number.isFinite(event.scale)) zoom(gestureScale * event.scale, { x: event.clientX, y: event.clientY });
      }, { passive: false });
      stage.addEventListener("gestureend", (event) => { event.preventDefault(); gestureScale = null; }, { passive: false });
      new ResizeObserver(() => { if (!suspended && fit && ready && stage.clientWidth && stage.clientHeight) zoom("fit"); }).observe(stage);
    } else {
      if (kind === "audio" || kind === "video") bindMediaPlayer();
      media.addEventListener("loadedmetadata", loaded);
      if (media.error) fail();
      else if (media.readyState >= 1) loaded();
    }
  } else loaded();
})();`;
