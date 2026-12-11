(() => {
  const storageKey = "fileencrypt.theme";
  const systemTheme = window.matchMedia("(prefers-color-scheme: dark)");
  const validTheme = (value) => value === "light" || value === "dark";
  let preference = null;
  let nativeTheme = null;

  try {
    const saved = window.localStorage.getItem(storageKey);
    if (validTheme(saved)) preference = saved;
  } catch {
    // The toggle still works if storage is unavailable.
  }

  function syncWindowTheme(theme) {
    const currentWindow = window.__TAURI__?.window?.getCurrentWindow?.();
    if (!currentWindow || nativeTheme === theme) return;
    nativeTheme = theme;
    currentWindow.setTheme(theme).catch((error) => {
      nativeTheme = null;
      console.warn("Could not update the native window theme.", error);
    });
  }

  function applyTheme() {
    const theme = preference || (systemTheme.matches ? "dark" : "light");
    document.documentElement.dataset.theme = theme;
    window.dispatchEvent(new CustomEvent("fileencrypt-theme-changed", { detail: { theme } }));
    syncWindowTheme(theme);
    syncChoices();
  }

  // Appearance follows the system unless Settings names Light or Dark.
  function syncChoices() {
    const choice = preference || "system";
    for (const button of themeChoices()) button.setAttribute("aria-pressed", String(button.dataset.themeChoice === choice));
  }

  function themeChoices() {
    return document.querySelectorAll ? [...document.querySelectorAll("[data-theme-choice]")] : [];
  }

  // Apply the saved preference before the stylesheet loads to avoid a flash.
  applyTheme();

  // Cross-fade later light/dark changes instead of jumping in brightness.
  // Fading the whole window as one image keeps gradients, shadows, and colors
  // in step; easing them per element left gradients to snap ahead of the rest.
  // Without view transitions the theme switches at once.
  function changeTheme() {
    if (typeof document.startViewTransition !== "function" || document.visibilityState === "hidden") {
      applyTheme();
      return;
    }
    document.startViewTransition(applyTheme);
  }

  function initChoices() {
    for (const button of themeChoices()) button.addEventListener("click", () => {
      const choice = button.dataset.themeChoice;
      preference = validTheme(choice) ? choice : null;
      // The control answers the click at once; the window follows in the fade.
      syncChoices();
      changeTheme();
      try {
        if (preference) window.localStorage.setItem(storageKey, preference);
        else window.localStorage.removeItem(storageKey);
      } catch {
        // Keep the selected appearance for this window even if it cannot be saved.
      }
    });
    applyTheme();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initChoices);
  else initChoices();

  systemTheme.addEventListener("change", () => {
    if (!preference) changeTheme();
  });
  window.addEventListener("storage", (event) => {
    if (event.key !== storageKey && event.key !== null) return;
    preference = validTheme(event.newValue) ? event.newValue : null;
    changeTheme();
  });
})();
