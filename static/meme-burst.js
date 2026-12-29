/*
 * Full-Screen Rocket / Firework Meme Burst + Centered "Light Mode" / "Dark Mode" Banner
 * Pure DOM + single rAF physics loop (translate3d/rotate/scale/opacity only).
 * Shared /api/memes loader & preloader.
 */
(() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const MAX_FLYING = 56;
  const reducedQuery = window.matchMedia("(prefers-reduced-motion: reduce)");

  let loadPromise = null;
  let memeData = { images: [], by_name: {} };
  let overlayEl = null;
  let particles = [];
  let rafId = 0;
  let lastTs = 0;
  let modeBannerEl = null;
  let modeBannerTimers = [];

  function ensureOverlay() {
    if (overlayEl && overlayEl.isConnected) return overlayEl;
    overlayEl = document.createElement("div");
    overlayEl.id = "meme-burst-overlay";
    overlayEl.setAttribute("aria-hidden", "true");
    overlayEl.style.position = "fixed";
    overlayEl.style.inset = "0";
    overlayEl.style.pointerEvents = "none";
    overlayEl.style.overflow = "hidden";
    overlayEl.style.zIndex = "80";
    document.body.appendChild(overlayEl);
    return overlayEl;
  }

  function shuffle(arr) {
    const out = arr.slice();
    for (let i = out.length - 1; i > 0; i -= 1) {
      const j = Math.floor(Math.random() * (i + 1));
      const tmp = out[i];
      out[i] = out[j];
      out[j] = tmp;
    }
    return out;
  }

  function preloadImages(urls) {
    urls.forEach((url) => {
      const img = new Image();
      img.decoding = "async";
      img.src = url;
    });
  }

  let preloadScheduled = false;

  function scheduleDeferredPreload(urls) {
    if (preloadScheduled || !urls.length) return;
    preloadScheduled = true;
    const run = () => {
      if (typeof window.requestIdleCallback === "function") {
        window.requestIdleCallback(() => preloadImages(urls), { timeout: 1200 });
      } else {
        window.setTimeout(() => preloadImages(urls), 600);
      }
    };
    if (document.readyState === "complete") {
      run();
    } else {
      window.addEventListener("load", run, { once: true });
    }
  }

  function load() {
    if (loadPromise) return loadPromise;
    loadPromise = fetch("/api/memes", { cache: "no-store" })
      .then((res) => (res.ok ? res.json() : { images: [], by_name: {} }))
      .then((data) => {
        const images = Array.isArray(data?.images)
          ? data.images.filter((u) => typeof u === "string" && u.startsWith("/static/memes/"))
          : [];
        const byName = {};
        if (data?.by_name && typeof data.by_name === "object") {
          for (const [k, v] of Object.entries(data.by_name)) {
            if (typeof v === "string" && v.startsWith("/static/memes/")) {
              byName[String(k).toLowerCase()] = v;
            }
          }
        }
        memeData = { images, by_name: byName };
        // Defer full 10-image preload until after window load so first paint stays instant
        scheduleDeferredPreload(images);
        return memeData;
      })
      .catch(() => {
        loadPromise = null;
        return memeData;
      });
    return loadPromise;
  }

  function getCached() {
    return memeData;
  }

  function makeModeIcon(isLight) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", "22");
    svg.setAttribute("height", "22");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");

    if (isLight) {
      const circle = document.createElementNS(SVG_NS, "circle");
      circle.setAttribute("cx", "12");
      circle.setAttribute("cy", "12");
      circle.setAttribute("r", "4");
      svg.appendChild(circle);
      const rays = document.createElementNS(SVG_NS, "path");
      rays.setAttribute(
        "d",
        "M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32l1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41m11.32-11.32l1.41-1.41"
      );
      svg.appendChild(rays);
    } else {
      const moon = document.createElementNS(SVG_NS, "path");
      moon.setAttribute("d", "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z");
      svg.appendChild(moon);
    }
    return svg;
  }

  function clearModeBanner() {
    modeBannerTimers.forEach((id) => window.clearTimeout(id));
    modeBannerTimers = [];
    if (modeBannerEl && modeBannerEl.parentNode) {
      modeBannerEl.parentNode.removeChild(modeBannerEl);
    }
    modeBannerEl = null;
  }

  function showModeBanner(label, theme) {
    if (!label) return;
    clearModeBanner();

    const isLight = theme === "light";
    const banner = document.createElement("div");
    banner.id = "meme-mode-banner";
    banner.setAttribute("aria-hidden", "true");
    banner.style.position = "fixed";
    banner.style.left = "50%";
    banner.style.top = "50%";
    banner.style.zIndex = "85";
    banner.style.pointerEvents = "none";
    banner.style.display = "inline-flex";
    banner.style.alignItems = "center";
    banner.style.gap = "12px";
    banner.style.padding = "14px 26px";
    banner.style.borderRadius = "9999px";
    banner.style.fontFamily = '"Inter", -apple-system, BlinkMacSystemFont, sans-serif';
    banner.style.fontSize = "clamp(20px, 2.6vw, 30px)";
    banner.style.fontWeight = "600";
    banner.style.letterSpacing = "-0.03em";
    banner.style.whiteSpace = "nowrap";
    banner.style.backdropFilter = "blur(16px) saturate(140%)";
    banner.style.webkitBackdropFilter = "blur(16px) saturate(140%)";
    banner.style.background = isLight
      ? "rgba(241, 243, 246, 0.88)"
      : "rgba(18, 20, 23, 0.86)";
    banner.style.color = isLight ? "#14171f" : "#f3f4f6";
    banner.style.border = isLight
      ? "1px solid rgba(15, 23, 42, 0.14)"
      : "1px solid rgba(255, 255, 255, 0.14)";
    banner.style.boxShadow = isLight
      ? "0 20px 50px -12px rgba(15, 23, 42, 0.25)"
      : "0 20px 54px -10px rgba(0, 0, 0, 0.72)";
    banner.style.opacity = "0";
    banner.style.transform = "translate(-50%, -50%) scale(0.92)";
    banner.style.transition =
      "opacity 220ms cubic-bezier(0.16, 1, 0.3, 1), transform 220ms cubic-bezier(0.16, 1, 0.3, 1)";
    banner.style.willChange = "transform, opacity";

    const iconWrap = document.createElement("span");
    iconWrap.style.display = "inline-flex";
    iconWrap.style.color = isLight ? "#2563eb" : "#60a5fa";
    iconWrap.appendChild(makeModeIcon(isLight));

    const textNode = document.createElement("span");
    textNode.textContent = label;

    banner.appendChild(iconWrap);
    banner.appendChild(textNode);
    document.body.appendChild(banner);
    modeBannerEl = banner;

    // Fade in right at burst (0 -> 220ms)
    window.requestAnimationFrame(() => {
      if (modeBannerEl !== banner) return;
      banner.style.opacity = "1";
      banner.style.transform = "translate(-50%, -50%) scale(1)";
    });

    // Hold cleanly, then fade out (1450ms -> 1850ms) JUST before meme cards finish fading (2100-2500ms)
    modeBannerTimers.push(
      window.setTimeout(() => {
        if (modeBannerEl !== banner) return;
        banner.style.transition =
          "opacity 400ms cubic-bezier(0.22, 1, 0.36, 1), transform 400ms cubic-bezier(0.22, 1, 0.36, 1)";
        banner.style.opacity = "0";
        banner.style.transform = "translate(-50%, -50%) scale(0.96)";
      }, 1450)
    );
    modeBannerTimers.push(
      window.setTimeout(() => {
        if (modeBannerEl === banner) clearModeBanner();
      }, 1900)
    );
  }

  function popInScale(ageMs) {
    if (ageMs >= 220) return 1;
    const t = ageMs / 220;
    if (t < 0.65) {
      const p = t / 0.65;
      const eased = 1 - Math.pow(1 - p, 3);
      return 0.16 + (1.16 - 0.16) * eased;
    }
    const p = (t - 0.65) / 0.35;
    return 1.16 + (1.0 - 1.16) * (p * p * (3 - 2 * p));
  }

  function removeParticle(p) {
    if (p.el && p.el.parentNode) p.el.parentNode.removeChild(p.el);
  }

  function enforceCap(incoming) {
    while (particles.length + incoming > MAX_FLYING && particles.length > 0) {
      const oldest = particles.shift();
      removeParticle(oldest);
    }
  }

  function tick(ts) {
    if (!lastTs) lastTs = ts;
    const dt = Math.min((ts - lastTs) / 1000, 0.05);
    const frameFactor = Math.max(0.5, dt * 60);
    lastTs = ts;

    const alive = [];
    for (let i = 0; i < particles.length; i += 1) {
      const p = particles[i];
      p.ageMs += dt * 1000;

      if (p.ageMs >= p.fadeStartMs + p.fadeDurMs) {
        removeParticle(p);
        continue;
      }

      const drag = Math.pow(p.dragPerFrame, frameFactor);
      p.vx *= drag;
      p.vy *= drag;
      p.vy += p.gravity * dt;
      p.x += p.vx * dt;
      p.y += p.vy * dt;
      p.rot += p.rotSpeed * dt;

      const scale = popInScale(p.ageMs);
      let opacity = 1;
      if (p.ageMs > p.fadeStartMs) {
        const fp = (p.ageMs - p.fadeStartMs) / p.fadeDurMs;
        opacity = Math.max(0, 1 - fp * fp);
      }

      p.el.style.transform = `translate3d(${(p.x - p.half).toFixed(1)}px, ${(p.y - p.half).toFixed(1)}px, 0) rotate(${p.rot.toFixed(1)}deg) scale(${scale.toFixed(3)})`;
      p.el.style.opacity = opacity.toFixed(3);
      alive.push(p);
    }

    particles = alive;
    if (particles.length > 0) {
      rafId = window.requestAnimationFrame(tick);
    } else {
      rafId = 0;
      lastTs = 0;
    }
  }

  function createSticker(url, size, cx, cy, isLight) {
    const img = document.createElement("img");
    img.src = url;
    img.alt = "";
    img.decoding = "async";
    img.draggable = false;
    img.style.position = "absolute";
    img.style.top = "0";
    img.style.left = "0";
    img.style.width = `${size}px`;
    img.style.height = `${size}px`;
    img.style.objectFit = "cover";
    img.style.borderRadius = "16px";
    img.style.border = isLight
      ? "2px solid rgba(15, 23, 42, 0.16)"
      : "2px solid rgba(255, 255, 255, 0.88)";
    img.style.background = isLight ? "#dfe4ec" : "#181b20";
    img.style.boxShadow = isLight
      ? "0 14px 30px -10px rgba(15, 23, 42, 0.32)"
      : "0 14px 36px -8px rgba(0, 0, 0, 0.72)";
    img.style.willChange = "transform, opacity";
    img.style.transform = `translate3d(${cx - size / 2}px, ${cy - size / 2}px, 0) scale(0.16)`;
    img.style.opacity = "0";
    return img;
  }

  function spawnShockwave(host, cx, cy, isLight) {
    const ring = document.createElement("div");
    ring.style.position = "absolute";
    ring.style.left = `${cx}px`;
    ring.style.top = `${cy}px`;
    ring.style.width = "40px";
    ring.style.height = "40px";
    ring.style.borderRadius = "9999px";
    ring.style.border = isLight
      ? "2px solid rgba(37, 99, 235, 0.65)"
      : "2px solid rgba(147, 197, 253, 0.85)";
    ring.style.transform = "translate(-50%, -50%) scale(0.4)";
    ring.style.opacity = "0.9";
    ring.style.willChange = "transform, opacity";
    host.appendChild(ring);

    if (typeof ring.animate === "function") {
      const anim = ring.animate(
        [
          { transform: "translate(-50%, -50%) scale(0.4)", opacity: 0.9 },
          { transform: "translate(-50%, -50%) scale(12)", opacity: 0 },
        ],
        { duration: 540, easing: "cubic-bezier(0.16, 1, 0.3, 1)", fill: "forwards" }
      );
      anim.onfinish = () => ring.remove();
    } else {
      window.setTimeout(() => ring.remove(), 560);
    }
  }

  function fireSparksAtCenter(cx, cy, isLight) {
    if (!window.ClickSpark || typeof window.ClickSpark.spark !== "function") return;
    window.ClickSpark.spark(cx, cy, {
      shape: "star",
      sparkCount: 16,
      sparkRadius: 90,
      sparkSize: 13,
      duration: 760,
      gravity: 0.45,
      glow: 0.38,
      ring: true,
      sparkColor: isLight
        ? ["#2563eb", "#f59e0b", "#10b981", "#14171f"]
        : ["#60a5fa", "#fbbf24", "#34d399", "#f8fafc"],
    });
    window.ClickSpark.spark(cx, cy, {
      shape: "streak",
      sparkCount: 16,
      sparkRadius: 90,
      sparkSize: 18,
      duration: 620,
      gravity: 0.45,
      glow: 0.32,
      ring: false,
      sparkColor: isLight
        ? ["#3b82f6", "#ef4444", "#f59e0b"]
        : ["#93c5fd", "#f472b6", "#fde68a"],
    });
  }

  // Generate 28 evenly distributed target points across ALL quadrants and edges (5vw..95vw, 6vh..92vh)
  function buildViewportTargets(count, vw, vh) {
    const cols = 7;
    const rows = 4;
    const cells = [];
    for (let r = 0; r < rows; r += 1) {
      for (let c = 0; c < cols; c += 1) {
        const minX = vw * (0.05 + (c / cols) * 0.9);
        const maxX = vw * (0.05 + ((c + 1) / cols) * 0.9);
        const minY = vh * (0.06 + (r / rows) * 0.86);
        const maxY = vh * (0.06 + ((r + 1) / rows) * 0.86);
        const tx = minX + Math.random() * (maxX - minX);
        const ty = minY + Math.random() * (maxY - minY);
        cells.push({ tx, ty });
      }
    }
    const shuffled = shuffle(cells);
    while (shuffled.length < count) {
      shuffled.push({
        tx: vw * (0.05 + Math.random() * 0.9),
        ty: vh * (0.06 + Math.random() * 0.86),
      });
    }
    return shuffled.slice(0, count);
  }

  function spawnExplosion(urls, opts = {}) {
    const host = ensureOverlay();
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const cx = vw * 0.5;
    const cy = vh * 0.48;
    const theme = opts.theme || document.documentElement.dataset.theme || "dark";
    const isLight = theme === "light";

    if (opts.modeLabel) {
      showModeBanner(opts.modeLabel, theme);
    }

    if (reducedQuery.matches) {
      const sample = shuffle(urls).slice(0, 6);
      sample.forEach((url, idx) => {
        const col = idx % 3;
        const row = Math.floor(idx / 3);
        const x = cx + (col - 1) * 140;
        const y = cy + (row - 0.5) * 180;
        const img = createSticker(url, 86, x, y, isLight);
        img.style.transition = "opacity 240ms ease, transform 240ms cubic-bezier(0.16, 1, 0.3, 1)";
        host.appendChild(img);
        window.requestAnimationFrame(() => {
          img.style.opacity = "1";
          img.style.transform = `translate3d(${x - 43}px, ${y - 43}px, 0) scale(1)`;
        });
        window.setTimeout(() => {
          img.style.opacity = "0";
          window.setTimeout(() => img.remove(), 280);
        }, 1900);
      });
      return;
    }

    spawnShockwave(host, cx, cy, isLight);
    fireSparksAtCenter(cx, cy, isLight);

    // 28 cards cycling cleanly across all 10 cat & dog images, covering the full viewport
    const targetCount = 28;
    const pool = [];
    while (pool.length < targetCount) {
      pool.push(...shuffle(urls));
    }
    const chosen = pool.slice(0, targetCount);
    const targets = buildViewportTargets(targetCount, vw, vh);

    enforceCap(chosen.length);

    for (let i = 0; i < chosen.length; i += 1) {
      const size = Math.round(78 + Math.random() * 34);
      const { tx, ty } = targets[i];
      // With drag ~0.95/frame (k ≈ 3.08/s) and gravity 360 px/s^2, compute launch velocity to reach target zone cleanly
      const dragPerFrame = 0.94 + Math.random() * 0.02;
      const k = -60 * Math.log(dragPerFrame);
      const gravity = 360;
      const travelSec = 0.95 + Math.random() * 0.25;
      const dx = tx - cx;
      const dy = ty - cy;
      // Avoid clustering right behind the center mode banner
      const minRad = Math.min(vw, vh) * 0.16;
      const dist = Math.hypot(dx, dy);
      let adjDx = dx;
      let adjDy = dy;
      if (dist < minRad && dist > 1) {
        adjDx = (dx / dist) * minRad * 1.35;
        adjDy = (dy / dist) * minRad * 1.35;
      }

      const vx = adjDx * (k / (1 - Math.exp(-k * travelSec)));
      const vy = (adjDy - 0.5 * gravity * travelSec * travelSec * 0.35) * (k / (1 - Math.exp(-k * travelSec)));

      const el = createSticker(chosen[i], size, cx, cy, isLight);
      host.appendChild(el);

      particles.push({
        el,
        x: cx,
        y: cy,
        half: size / 2,
        vx,
        vy,
        dragPerFrame,
        gravity,
        rot: (Math.random() - 0.5) * 26,
        rotSpeed: Math.random() * 240 - 120,
        ageMs: 0,
        fadeStartMs: 1850 + Math.random() * 260,
        fadeDurMs: 360 + Math.random() * 140,
      });
    }

    if (!rafId) {
      lastTs = 0;
      rafId = window.requestAnimationFrame(tick);
    }
  }

  function launchRocket(urls, opts = {}) {
    if (reducedQuery.matches) {
      spawnExplosion(urls, opts);
      return;
    }

    const theme = opts.theme || document.documentElement.dataset.theme || "dark";
    const isLight = theme === "light";
    const host = ensureOverlay();
    const startX = window.innerWidth * 0.5;
    const startY = window.innerHeight * 0.96;
    const endY = window.innerHeight * 0.48;
    const travel = startY - endY;

    const rocket = document.createElement("div");
    rocket.style.position = "absolute";
    rocket.style.left = `${startX}px`;
    rocket.style.top = `${endY}px`;
    rocket.style.width = "4px";
    rocket.style.height = "68px";
    rocket.style.borderRadius = "9999px";
    rocket.style.marginLeft = "-2px";
    rocket.style.background = isLight
      ? "linear-gradient(to bottom, #14171f 0%, #2563eb 35%, rgba(37, 99, 235, 0) 100%)"
      : "linear-gradient(to bottom, #ffffff 0%, #60a5fa 35%, rgba(96, 165, 250, 0) 100%)";
    rocket.style.boxShadow = isLight
      ? "0 0 12px rgba(37, 99, 235, 0.55)"
      : "0 0 16px rgba(147, 197, 253, 0.85)";
    rocket.style.willChange = "transform, opacity";
    host.appendChild(rocket);

    const trailTimer = window.setInterval(() => {
      if (!rocket.isConnected || !window.ClickSpark?.spark) return;
      const rect = rocket.getBoundingClientRect();
      window.ClickSpark.spark(startX + (Math.random() - 0.5) * 6, rect.top + 8, {
        shape: "dot",
        sparkCount: 4,
        sparkRadius: 14,
        sparkSize: 5,
        duration: 240,
        glow: 0.25,
        ring: false,
        sparkColor: isLight ? ["#2563eb", "#f59e0b"] : ["#fde68a", "#60a5fa"],
      });
    }, 65);

    if (typeof rocket.animate === "function") {
      const anim = rocket.animate(
        [
          { transform: `translate3d(0, ${travel}px, 0) scaleY(1.2)`, opacity: 1 },
          { transform: "translate3d(0, 0, 0) scaleY(0.75)", opacity: 0.95 },
        ],
        { duration: 240, easing: "cubic-bezier(0.22, 0.61, 0.36, 1)", fill: "forwards" }
      );
      anim.onfinish = () => {
        clearInterval(trailTimer);
        rocket.remove();
        spawnExplosion(urls, opts);
      };
    } else {
      window.setTimeout(() => {
        clearInterval(trailTimer);
        rocket.remove();
        spawnExplosion(urls, opts);
      }, 240);
    }
  }

  async function launch(opts = {}) {
    const data = memeData.images.length ? memeData : await load();
    if (!data.images.length) {
      if (opts.modeLabel) {
        showModeBanner(opts.modeLabel, opts.theme || document.documentElement.dataset.theme || "dark");
      }
      return;
    }
    launchRocket(data.images, opts);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => {
      load();
    });
  } else {
    load();
  }

  window.MemeBurst = { load, getCached, launch };
})();
