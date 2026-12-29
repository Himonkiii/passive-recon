/*
 * Dark <-> Light Theme System for PassiveRecon
 * Zero flash on load (templates run inline pre-paint script setting data-theme).
 * Applies temporary 220ms theme-transitioning class so scrolling stays zero-cost.
 */
(() => {
  "use strict";

  const STORAGE_KEY = "passiverecon-theme";
  let transitionTimer = 0;

  function get() {
    const attr = document.documentElement.dataset.theme;
    if (attr === "light" || attr === "dark") return attr;
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved === "light" || saved === "dark") return saved;
    } catch {}
    return "dark";
  }

  function syncBorderGlow(theme) {
    const cards = document.querySelectorAll(".border-glow-card");
    const isLight = theme === "light";
    cards.forEach((card) => {
      card.classList.toggle("border-glow-card--light", isLight);
      card.style.removeProperty("--card-bg");
    });
  }

  function syncClickSpark(theme) {
    if (window.ClickSpark && typeof window.ClickSpark.configure === "function") {
      window.ClickSpark.configure({
        sparkColor:
          theme === "light"
            ? ["#2563eb", "#0f172a", "#60a5fa"]
            : ["#60a5fa", "#e5e7eb", "#93c5fd"],
      });
    }
  }

  function apply(nextTheme, { animate = true, persist = true } = {}) {
    const theme = nextTheme === "light" ? "light" : "dark";
    const root = document.documentElement;

    if (animate) {
      root.classList.add("theme-transitioning");
      clearTimeout(transitionTimer);
      transitionTimer = window.setTimeout(() => {
        root.classList.remove("theme-transitioning");
      }, 260);
    }

    root.dataset.theme = theme;
    root.style.colorScheme = theme;

    if (persist) {
      try {
        window.localStorage.setItem(STORAGE_KEY, theme);
      } catch {}
    }

    syncBorderGlow(theme);
    syncClickSpark(theme);

    window.dispatchEvent(new CustomEvent("themechange", { detail: { theme } }));
    return theme;
  }

  function toggle() {
    return apply(get() === "dark" ? "light" : "dark");
  }

  // Ensure initial sync on DOM ready
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => {
      const t = get();
      syncBorderGlow(t);
      syncClickSpark(t);
    });
  } else {
    const t = get();
    syncBorderGlow(t);
    syncClickSpark(t);
  }

  window.Theme = { get, apply, toggle, STORAGE_KEY };
})();
