/*
 * Shared vanilla JS motion helpers:
 * - Spotlight Card pointer tracking
 * - Glass Header scroll-depth border transition
 * - decryptText (textContent only, keeps aria-label)
 * - animateCount (easeOutExpo in rAF)
 * - Custom dark confirmDialog & toast notifications
 */
(() => {
  "use strict";

  const DECRYPT_GLYPHS = "01ABCDEF#$%/_-.";
  const reducedQuery = window.matchMedia("(prefers-reduced-motion: reduce)");
  const prefersReduced = () => reducedQuery.matches;

  const decryptFrames = new WeakMap();
  const countFrames = new WeakMap();

  function cancelFrame(map, node) {
    if (!node) return;
    const id = map.get(node);
    if (id !== undefined) {
      cancelAnimationFrame(id);
      map.delete(node);
    }
  }

  function decryptText(node, finalText, { duration = 420 } = {}) {
    if (!node) return;
    const target = String(finalText ?? "");
    cancelFrame(decryptFrames, node);
    node.setAttribute("aria-label", target);

    if (prefersReduced() || !target.length || duration <= 0) {
      node.textContent = target;
      return;
    }

    const startTime = performance.now();
    let lastTick = 0;
    const len = target.length;

    const frame = (now) => {
      const progress = Math.min(1, (now - startTime) / duration);
      const settled = Math.floor(progress * len);

      if (progress >= 1) {
        node.textContent = target;
        decryptFrames.delete(node);
        return;
      }

      if (now - lastTick >= 28 || settled === 0) {
        lastTick = now;
        let out = "";
        for (let i = 0; i < len; i += 1) {
          const ch = target[i];
          if (i < settled || ch === " " || ch === "." || ch === "\u2022") {
            out += ch;
          } else {
            out += DECRYPT_GLYPHS[(Math.random() * DECRYPT_GLYPHS.length) | 0];
          }
        }
        node.textContent = out;
      }

      decryptFrames.set(node, requestAnimationFrame(frame));
    };

    decryptFrames.set(node, requestAnimationFrame(frame));
  }

  function animateCount(node, value, { duration = 650, suffix = "" } = {}) {
    if (!node) return;
    cancelFrame(countFrames, node);

    const numeric = Number(value);
    if (!Number.isFinite(numeric)) {
      node.textContent = `${value ?? "—"}${suffix}`;
      return;
    }

    const finalNum = Math.round(numeric);
    if (prefersReduced() || duration <= 0) {
      node.textContent = `${finalNum}${suffix}`;
      return;
    }

    const startTime = performance.now();
    const frame = (now) => {
      const progress = Math.min(1, (now - startTime) / duration);
      const eased = progress === 1 ? 1 : 1 - Math.pow(2, -10 * progress);
      const curr = Math.round(finalNum * eased);
      node.textContent = `${curr}${suffix}`;

      if (progress < 1) {
        countFrames.set(node, requestAnimationFrame(frame));
      } else {
        node.textContent = `${finalNum}${suffix}`;
        countFrames.delete(node);
      }
    };

    node.textContent = `0${suffix}`;
    countFrames.set(node, requestAnimationFrame(frame));
  }

  function initSpotlightCards() {
    if (prefersReduced()) return;

    let px = -9999;
    let py = -9999;
    let scheduled = false;
    const bleed = 120;

    const update = () => {
      scheduled = false;
      if (window.__isScrolling) return;
      const cards = document.querySelectorAll(".spotlight-card");
      for (let i = 0; i < cards.length; i += 1) {
        const card = cards[i];
        const rect = card.getBoundingClientRect();
        if (
          px >= rect.left - bleed &&
          px <= rect.right + bleed &&
          py >= rect.top - bleed &&
          py <= rect.bottom + bleed
        ) {
          card.style.setProperty("--mx", `${px - rect.left}px`);
          card.style.setProperty("--my", `${py - rect.top}px`);
        } else {
          card.style.setProperty("--mx", "-9999px");
          card.style.setProperty("--my", "-9999px");
        }
      }
    };

    window.addEventListener(
      "pointermove",
      (evt) => {
        if (evt.pointerType === "touch") return;
        px = evt.clientX;
        py = evt.clientY;
        if (!scheduled) {
          scheduled = true;
          requestAnimationFrame(update);
        }
      },
      { passive: true }
    );

    const reset = () => {
      document.querySelectorAll(".spotlight-card").forEach((c) => {
        c.style.setProperty("--mx", "-9999px");
        c.style.setProperty("--my", "-9999px");
      });
    };
    document.documentElement.addEventListener("pointerleave", reset);
    window.addEventListener("blur", reset);
  }

  function initHeaderScrollDepth() {
    const header = document.querySelector(".glass-header");
    if (!header) return;
    const sync = () => {
      header.classList.toggle("is-scrolled", window.scrollY > 12);
    };
    sync();
    window.addEventListener("scroll", sync, { passive: true });
  }

  let toastStack = null;
  function showToast(message, tone = "neutral") {
    if (!toastStack || !document.body.contains(toastStack)) {
      toastStack = document.createElement("div");
      toastStack.className = "toast-stack";
      toastStack.setAttribute("role", "status");
      toastStack.setAttribute("aria-live", "polite");
      document.body.appendChild(toastStack);
    }

    const item = document.createElement("div");
    item.className = `toast-item tone-${tone}`;
    item.textContent = String(message ?? "");
    toastStack.appendChild(item);

    requestAnimationFrame(() => item.classList.add("show"));

    setTimeout(() => {
      item.classList.remove("show");
      setTimeout(() => item.remove(), 260);
    }, 3200);
  }

  function confirmDialog({
    title = "Confirm delete",
    message = "This action cannot be undone.",
    confirmText = "Delete",
    cancelText = "Cancel",
  } = {}) {
    return new Promise((resolve) => {
      const backdrop = document.createElement("div");
      backdrop.className = "modal-backdrop";
      backdrop.setAttribute("role", "dialog");
      backdrop.setAttribute("aria-modal", "true");

      const panel = document.createElement("div");
      panel.className = "modal-panel";

      const h = document.createElement("h3");
      h.className = "text-[16px] font-semibold text-[#f3f4f6]";
      h.textContent = title;

      const p = document.createElement("p");
      p.className = "mt-2 text-[14px] leading-relaxed text-[#8b919a]";
      p.textContent = message;

      const actions = document.createElement("div");
      actions.className = "mt-5 flex items-center justify-end gap-2.5";

      const cancelBtn = document.createElement("button");
      cancelBtn.type = "button";
      cancelBtn.className = "btn-secondary px-3.5 py-2 text-[13px]";
      cancelBtn.textContent = cancelText;

      const confirmBtn = document.createElement("button");
      confirmBtn.type = "button";
      confirmBtn.className = "btn-danger px-4 py-2 text-[13px]";
      confirmBtn.textContent = confirmText;

      actions.appendChild(cancelBtn);
      actions.appendChild(confirmBtn);
      panel.appendChild(h);
      panel.appendChild(p);
      panel.appendChild(actions);
      backdrop.appendChild(panel);
      document.body.appendChild(backdrop);

      let settled = false;
      const cleanup = (result) => {
        if (settled) return;
        settled = true;
        document.removeEventListener("keydown", onKey);
        if (window.SmoothScroll && typeof window.SmoothScroll.start === "function") {
          window.SmoothScroll.start();
        }
        backdrop.classList.remove("open");
        setTimeout(() => backdrop.remove(), 200);
        resolve(result);
      };

      const onKey = (evt) => {
        if (evt.key === "Escape") cleanup(false);
      };

      if (window.SmoothScroll && typeof window.SmoothScroll.stop === "function") {
        window.SmoothScroll.stop();
      }
      document.addEventListener("keydown", onKey);
      cancelBtn.addEventListener("click", () => cleanup(false));
      confirmBtn.addEventListener("click", (evt) => {
        if (window.ClickSpark && typeof window.ClickSpark.spark === "function") {
          const rect = confirmBtn.getBoundingClientRect();
          window.ClickSpark.spark(
            evt.clientX || rect.left + rect.width / 2,
            evt.clientY || rect.top + rect.height / 2,
            { sparkColor: ["#f87171", "#9ca3af"], shape: "line", sparkCount: 7, sparkRadius: 22 }
          );
        }
        cleanup(true);
      });
      backdrop.addEventListener("click", (evt) => {
        if (evt.target === backdrop) cleanup(false);
      });

      requestAnimationFrame(() => {
        backdrop.classList.add("open");
        confirmBtn.focus();
      });
    });
  }

  window.Motion = {
    decryptText,
    animateCount,
    initSpotlightCards,
    initHeaderScrollDepth,
    showToast,
    confirmDialog,
    prefersReduced,
  };

  document.addEventListener("DOMContentLoaded", () => {
    initSpotlightCards();
    initHeaderScrollDepth();
  });
})();
