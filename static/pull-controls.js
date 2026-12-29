/*
 * Single Top-Right Control: Cat/Dog Meme Rope
 * Pulling / clicking / Enter / Space does all 3 in one smooth action:
 *  1. Toggles Dark <-> Soft Light theme (persisted to localStorage)
 *  2. Randomizes the dangling rope meme charm (strictly different from current)
 *  3. Launches the full-screen Meme Burst + centered "Light Mode" / "Dark Mode" label
 */
(() => {
  "use strict";

  const reducedQuery = window.matchMedia("(prefers-reduced-motion: reduce)");

  function createSpring(el) {
    let y = 0;
    let vy = 0;
    let angle = 0;
    let va = 0;
    let raf = 0;
    let lastTs = 0;

    function applyTransform() {
      el.style.transform = `translate3d(0, ${y.toFixed(2)}px, 0) rotate(${angle.toFixed(2)}deg)`;
    }

    function step(ts) {
      if (!lastTs) lastTs = ts;
      const dt = Math.min((ts - lastTs) / 1000, 0.04);
      lastTs = ts;

      const k = 280;
      const c = 21;
      vy += (-k * y - c * vy) * dt;
      y += vy * dt;

      const ka = 210;
      const ca = 14;
      va += (-ka * angle - ca * va) * dt;
      angle += va * dt;

      applyTransform();

      if (Math.abs(y) < 0.25 && Math.abs(vy) < 2 && Math.abs(angle) < 0.15 && Math.abs(va) < 1) {
        y = 0;
        vy = 0;
        angle = 0;
        va = 0;
        applyTransform();
        raf = 0;
        lastTs = 0;
        return;
      }
      raf = window.requestAnimationFrame(step);
    }

    return {
      set(nextY, nextAngle = 0) {
        if (raf) {
          window.cancelAnimationFrame(raf);
          raf = 0;
          lastTs = 0;
        }
        y = nextY;
        angle = nextAngle;
        vy = 0;
        va = 0;
        applyTransform();
      },
      snapBack(initialVelY = 0) {
        if (reducedQuery.matches) {
          this.set(0, 0);
          return;
        }
        vy = initialVelY;
        if (!raf) {
          lastTs = 0;
          raf = window.requestAnimationFrame(step);
        }
      },
    };
  }

  function pickDifferentRandom(urls, currentUrl) {
    if (!Array.isArray(urls) || urls.length === 0) return "";
    if (urls.length === 1) return urls[0];
    const candidates = urls.filter((u) => u !== currentUrl);
    if (candidates.length === 0) return urls[0];
    return candidates[Math.floor(Math.random() * candidates.length)];
  }

  function wirePullGesture(btn, options) {
    const {
      resistance = 0.68,
      maxPull = 96,
      armAt = 48,
      autoPullPeak = 52,
      onArmChange,
      onTrigger,
    } = options;

    const spring = createSpring(btn);
    let dragging = false;
    let pointerId = null;
    let startX = 0;
    let startY = 0;
    let maxDy = 0;
    let currentPull = 0;
    let armed = false;
    let autoBusy = false;

    function setArmed(next) {
      if (armed === next) return;
      armed = next;
      btn.classList.toggle("is-armed", armed);
      if (onArmChange) onArmChange(armed);
    }

    function runAutoPull() {
      if (autoBusy) return;
      autoBusy = true;
      if (reducedQuery.matches) {
        onTrigger(btn);
        autoBusy = false;
        return;
      }
      setArmed(true);
      spring.set(autoPullPeak, -2.5);
      window.setTimeout(() => {
        onTrigger(btn);
        setArmed(false);
        spring.snapBack(-150);
        autoBusy = false;
      }, 100);
    }

    btn.addEventListener("pointerdown", (evt) => {
      if (evt.pointerType === "mouse" && evt.button !== 0) return;
      evt.preventDefault();
      evt.stopPropagation();
      dragging = true;
      pointerId = evt.pointerId;
      startX = evt.clientX;
      startY = evt.clientY;
      maxDy = 0;
      currentPull = 0;
      btn.classList.add("is-dragging");
      try {
        btn.setPointerCapture(pointerId);
      } catch {}
    });

    btn.addEventListener("pointermove", (evt) => {
      if (!dragging || evt.pointerId !== pointerId) return;
      const dy = Math.max(0, evt.clientY - startY);
      const dx = evt.clientX - startX;
      maxDy = Math.max(maxDy, dy);
      currentPull = Math.min(maxPull, dy * resistance);
      const sway = Math.max(-14, Math.min(14, -dx * 0.14));
      spring.set(currentPull, sway);
      setArmed(currentPull >= armAt);
    });

    function finishDrag(evt, cancelled) {
      if (!dragging || (evt && evt.pointerId !== pointerId)) return;
      dragging = false;
      btn.classList.remove("is-dragging");
      try {
        if (pointerId !== null) btn.releasePointerCapture(pointerId);
      } catch {}
      pointerId = null;

      if (cancelled) {
        setArmed(false);
        spring.snapBack();
        return;
      }

      if (maxDy < 8) {
        runAutoPull();
        return;
      }

      const shouldFire = armed;
      setArmed(false);
      spring.snapBack(-130);
      if (shouldFire) {
        onTrigger(btn);
      }
    }

    btn.addEventListener("pointerup", (evt) => finishDrag(evt, false));
    btn.addEventListener("pointercancel", (evt) => finishDrag(evt, true));

    btn.addEventListener("keydown", (evt) => {
      if (evt.key === "Enter" || evt.key === " ") {
        evt.preventDefault();
        runAutoPull();
      }
    });
  }

  function mountMemeRope(dock) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.id = "meme-rope-btn";
    btn.className = "pull-control meme-rope-btn";

    const cord = document.createElement("div");
    cord.className = "meme-rope-cord";

    const ring = document.createElement("div");
    ring.className = "meme-rope-ring";

    const charm = document.createElement("div");
    charm.className = "meme-rope-charm pull-focus-ring";

    const img = document.createElement("img");
    img.alt = "Meme rope pull charm";
    img.decoding = "async";
    img.draggable = false;
    charm.appendChild(img);

    const pill = document.createElement("span");
    pill.className = "meme-rope-pill";
    pill.textContent = "LET GO!";

    btn.appendChild(cord);
    btn.appendChild(ring);
    btn.appendChild(charm);
    btn.appendChild(pill);
    dock.appendChild(btn);

    let allUrls = [];
    let currentCharmUrl = "";
    let previewUrl = "";

    function syncTooltip() {
      const theme = window.Theme ? window.Theme.get() : "dark";
      const text =
        theme === "light"
          ? "Pull for Dark Mode + memes"
          : "Pull for Light Mode + memes";
      btn.title = text;
      btn.setAttribute("aria-label", text);
    }

    function applyMemeData(data) {
      allUrls = Array.isArray(data?.images) ? data.images : [];
      const map = data?.by_name || {};
      if (!currentCharmUrl) {
        currentCharmUrl = map.polite || allUrls[0] || "";
        if (currentCharmUrl) img.src = currentCharmUrl;
      }
      previewUrl = map.goofy || map.sus || pickDifferentRandom(allUrls, currentCharmUrl);
    }

    syncTooltip();
    window.addEventListener("themechange", syncTooltip);

    const loader =
      window.MemeBurst && typeof window.MemeBurst.load === "function"
        ? window.MemeBurst.load()
        : fetch("/api/memes").then((r) => (r.ok ? r.json() : { images: [], by_name: {} }));
    loader.then(applyMemeData).catch(() => {});

    wirePullGesture(btn, {
      resistance: 0.68,
      maxPull: 96,
      armAt: 48,
      autoPullPeak: 52,
      onArmChange(armed) {
        if (armed && previewUrl) {
          img.src = previewUrl;
        } else if (!armed && currentCharmUrl) {
          img.src = currentCharmUrl;
        }
      },
      onTrigger() {
        // 1. Toggle Dark <-> Soft Light Mode immediately
        const nextTheme = window.Theme ? window.Theme.toggle() : "dark";
        const modeLabel = nextTheme === "light" ? "Light Mode" : "Dark Mode";

        // 2. Randomize hanging rope meme to a strictly different image
        if (allUrls.length > 0) {
          const nextUrl = pickDifferentRandom(allUrls, currentCharmUrl);
          currentCharmUrl = nextUrl;
          previewUrl = pickDifferentRandom(allUrls, currentCharmUrl);
          img.src = currentCharmUrl;
        }

        // 3. Launch full-screen meme burst + centered mode text
        if (window.MemeBurst && typeof window.MemeBurst.launch === "function") {
          window.MemeBurst.launch({ modeLabel, theme: nextTheme });
        }
      },
    });
  }

  function init() {
    if (document.getElementById("pull-controls-dock")) return;
    const dock = document.createElement("div");
    dock.id = "pull-controls-dock";
    dock.className = "pull-controls-dock";
    document.body.appendChild(dock);
    mountMemeRope(dock);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
