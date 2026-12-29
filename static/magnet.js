/*
 * Faithful vanilla JS port of React Bits <Magnet />
 * Features: shared registry & pointer field, reach(), arbitrate() (exclusive nearest pull),
 * attach() (mouse-only pointermove, scroll, pointerleave, blur), smoothstep(),
 * 120Hz spring physics (stiffness: 170, damping: 16, mass: 1), axis, maxOffset, tilt, scale,
 * data-magnet-active toggling, and prefers-reduced-motion bypass.
 */
(() => {
  "use strict";

  const SUB_DT = 1 / 120;
  const reducedQuery = window.matchMedia("(prefers-reduced-motion: reduce)");

  const registry = new Set();
  const field = { x: -9999, y: -9999, active: false };
  let attached = false;
  let rafId = 0;
  let lastTime = 0;
  let accumulator = 0;

  function smoothstep(edge0, edge1, x) {
    const denom = edge1 - edge0 || 1;
    const t = Math.max(0, Math.min(1, (x - edge0) / denom));
    return t * t * (3 - 2 * t);
  }

  function parseBool(val, fallback) {
    if (val === undefined || val === null || val === "") return fallback;
    return String(val).toLowerCase() !== "false";
  }

  function parseNum(val, fallback) {
    if (val === undefined || val === null || val === "") return fallback;
    const n = Number(val);
    return Number.isFinite(n) ? n : fallback;
  }

  function restingRect(entry) {
    const r = entry.host.getBoundingClientRect();
    return {
      left: r.left,
      top: r.top,
      right: r.right,
      bottom: r.bottom,
      width: r.width,
      height: r.height,
      cx: r.left + r.width / 2,
      cy: r.top + r.height / 2,
    };
  }

  function reach(entry, x, y) {
    const r = restingRect(entry);
    const dx = Math.max(r.left - x, 0, x - r.right);
    const dy = Math.max(r.top - y, 0, y - r.bottom);
    const edgeDist = Math.hypot(dx, dy);
    const centerDist = Math.hypot(x - r.cx, y - r.cy);
    return {
      rect: r,
      edgeDist,
      centerDist,
      inside: edgeDist <= entry.padding,
    };
  }

  function arbitrate() {
    if (!field.active || reducedQuery.matches) {
      for (const entry of registry) {
        entry.pulled = false;
        entry.targetX = 0;
        entry.targetY = 0;
        entry.targetRx = 0;
        entry.targetRy = 0;
        entry.targetScale = 1;
      }
      return;
    }

    let bestExclusive = null;
    let bestCenterDist = Infinity;
    const measurements = new Map();

    for (const entry of registry) {
      if (!document.body.contains(entry.host)) continue;
      const m = reach(entry, field.x, field.y);
      measurements.set(entry, m);
      if (m.inside && entry.exclusive && m.centerDist < bestCenterDist) {
        bestCenterDist = m.centerDist;
        bestExclusive = entry;
      }
    }

    for (const entry of registry) {
      const m = measurements.get(entry);
      const isWinner =
        m && m.inside && (!entry.exclusive || entry === bestExclusive);

      if (!isWinner) {
        entry.pulled = false;
        entry.targetX = 0;
        entry.targetY = 0;
        entry.targetRx = 0;
        entry.targetRy = 0;
        entry.targetScale = 1;
        continue;
      }

      const factor = smoothstep(entry.padding, 0, m.edgeDist);
      const rawDx = ((field.x - m.rect.cx) / Math.max(1, entry.strength)) * factor;
      const rawDy = ((field.y - m.rect.cy) / Math.max(1, entry.strength)) * factor;

      let tx = entry.axis === "y" ? 0 : rawDx;
      let ty = entry.axis === "x" ? 0 : rawDy;

      if (entry.maxOffset !== null && entry.maxOffset > 0) {
        const mag = Math.hypot(tx, ty);
        if (mag > entry.maxOffset) {
          const cap = entry.maxOffset / mag;
          tx *= cap;
          ty *= cap;
        }
      }

      let rx = 0;
      let ry = 0;
      if (entry.tilt > 0) {
        const normX = Math.max(-1, Math.min(1, (field.x - m.rect.cx) / Math.max(24, m.rect.width / 2)));
        const normY = Math.max(-1, Math.min(1, (field.y - m.rect.cy) / Math.max(24, m.rect.height / 2)));
        rx = -normY * entry.tilt * factor;
        ry = normX * entry.tilt * factor;
      }

      entry.pulled = true;
      entry.targetX = tx;
      entry.targetY = ty;
      entry.targetRx = rx;
      entry.targetRy = ry;
      entry.targetScale = 1 + (entry.scale - 1) * factor;
    }
  }

  function applyTransform(entry) {
    const { x, y, rx, ry, s } = entry;
    const isAtRest =
      Math.abs(x) < 0.05 &&
      Math.abs(y) < 0.05 &&
      Math.abs(rx) < 0.05 &&
      Math.abs(ry) < 0.05 &&
      Math.abs(s - 1) < 0.001;

    if (entry.pulled) {
      entry.host.setAttribute("data-magnet-active", "true");
    } else {
      entry.host.removeAttribute("data-magnet-active");
    }

    if (isAtRest && !entry.pulled) {
      entry.inner.style.transform = "";
      return;
    }

    const parts = [`translate3d(${x.toFixed(2)}px, ${y.toFixed(2)}px, 0)`];
    if (entry.tilt > 0) {
      parts.push(`perspective(500px) rotateX(${rx.toFixed(2)}deg) rotateY(${ry.toFixed(2)}deg)`);
    }
    if (Math.abs(s - 1) >= 0.001) {
      parts.push(`scale(${s.toFixed(4)})`);
    }
    entry.inner.style.transform = parts.join(" ");
  }

  function stepSpring(now) {
    if (!lastTime) lastTime = now;
    const frameDt = Math.min(0.05, Math.max(0, (now - lastTime) / 1000));
    lastTime = now;
    accumulator += frameDt;

    while (accumulator >= SUB_DT) {
      for (const entry of registry) {
        const invM = 1 / Math.max(0.1, entry.mass);
        const k = entry.stiffness;
        const c = entry.damping;

        const ax = (-k * (entry.x - entry.targetX) - c * entry.vx) * invM;
        const ay = (-k * (entry.y - entry.targetY) - c * entry.vy) * invM;
        const arx = (-k * (entry.rx - entry.targetRx) - c * entry.vrx) * invM;
        const ary = (-k * (entry.ry - entry.targetRy) - c * entry.vry) * invM;
        const as = (-k * (entry.s - entry.targetScale) - c * entry.vs) * invM;

        entry.vx += ax * SUB_DT;
        entry.vy += ay * SUB_DT;
        entry.vrx += arx * SUB_DT;
        entry.vry += ary * SUB_DT;
        entry.vs += as * SUB_DT;

        entry.x += entry.vx * SUB_DT;
        entry.y += entry.vy * SUB_DT;
        entry.rx += entry.vrx * SUB_DT;
        entry.ry += entry.vry * SUB_DT;
        entry.s += entry.vs * SUB_DT;
      }
      accumulator -= SUB_DT;
    }

    let anyMoving = false;
    for (const entry of registry) {
      const settled =
        Math.abs(entry.x - entry.targetX) < 0.05 &&
        Math.abs(entry.y - entry.targetY) < 0.05 &&
        Math.abs(entry.vx) < 0.08 &&
        Math.abs(entry.vy) < 0.08 &&
        Math.abs(entry.rx - entry.targetRx) < 0.05 &&
        Math.abs(entry.ry - entry.targetRy) < 0.05 &&
        Math.abs(entry.s - entry.targetScale) < 0.001;

      if (settled) {
        entry.x = entry.targetX;
        entry.y = entry.targetY;
        entry.rx = entry.targetRx;
        entry.ry = entry.targetRy;
        entry.s = entry.targetScale;
        entry.vx = entry.vy = entry.vrx = entry.vry = entry.vs = 0;
      } else {
        anyMoving = true;
      }
      applyTransform(entry);
    }

    if (anyMoving) {
      rafId = requestAnimationFrame(stepSpring);
    } else {
      rafId = 0;
      lastTime = 0;
      accumulator = 0;
    }
  }

  function kick() {
    if (reducedQuery.matches) return;
    if (!rafId && registry.size > 0) {
      lastTime = 0;
      accumulator = 0;
      rafId = requestAnimationFrame(stepSpring);
    }
  }

  function onPointerMove(evt) {
    if (evt.pointerType === "touch") return;
    field.x = evt.clientX;
    field.y = evt.clientY;
    field.active = true;
    if (window.__isScrolling) return;
    arbitrate();
    kick();
  }

  function releaseAll() {
    let changed = false;
    for (const entry of registry) {
      if (entry.pulled || entry.targetX !== 0 || entry.targetY !== 0 || entry.targetScale !== 1) {
        entry.pulled = false;
        entry.targetX = 0;
        entry.targetY = 0;
        entry.targetRx = 0;
        entry.targetRy = 0;
        entry.targetScale = 1;
        changed = true;
      }
    }
    if (changed) kick();
  }

  function onScrollRelease() {
    // Never run synchronous getBoundingClientRect() while scrolling
    releaseAll();
  }

  function onScrollIdle() {
    if (!field.active) return;
    arbitrate();
    kick();
  }

  function onLeave() {
    field.active = false;
    field.x = -9999;
    field.y = -9999;
    arbitrate();
    kick();
  }

  function attach() {
    if (attached) return;
    attached = true;
    window.addEventListener("pointermove", onPointerMove, { passive: true });
    window.addEventListener("scroll", onScrollRelease, { passive: true });
    window.addEventListener("smoothscroll:idle", onScrollIdle);
    document.documentElement.addEventListener("pointerleave", onLeave, { passive: true });
    window.addEventListener("blur", onLeave);
  }

  function detach() {
    if (!attached) return;
    attached = false;
    window.removeEventListener("pointermove", onPointerMove);
    window.removeEventListener("scroll", onScrollRelease);
    window.removeEventListener("smoothscroll:idle", onScrollIdle);
    document.documentElement.removeEventListener("pointerleave", onLeave);
    window.removeEventListener("blur", onLeave);
  }

  function ensureInner(host) {
    const existing = host.querySelector(":scope > .magnet-inner");
    if (existing) return existing;

    const inner = document.createElement("span");
    inner.className = "magnet-inner";
    inner.style.display = "inline-flex";
    inner.style.alignItems = "center";
    inner.style.justifyContent = "center";
    inner.style.willChange = "transform";

    while (host.firstChild) {
      inner.appendChild(host.firstChild);
    }
    host.appendChild(inner);
    return inner;
  }

  function registerElement(host) {
    if (host.dataset.magnetInit === "true") return;
    host.dataset.magnetInit = "true";

    const ds = host.dataset;
    const inner = ensureInner(host);
    const maxOffsetRaw = ds.magnetMaxOffset;
    const maxOffset =
      maxOffsetRaw !== undefined && maxOffsetRaw !== "" && Number.isFinite(Number(maxOffsetRaw))
        ? Number(maxOffsetRaw)
        : null;

    const entry = {
      host,
      inner,
      padding: parseNum(ds.magnetPadding, 80),
      strength: parseNum(ds.magnetStrength, 2.5),
      maxOffset,
      exclusive: parseBool(ds.magnetExclusive, true),
      axis: ds.magnetAxis === "x" || ds.magnetAxis === "y" ? ds.magnetAxis : "both",
      tilt: parseNum(ds.magnetTilt, 0),
      scale: parseNum(ds.magnetScale, 1),
      stiffness: parseNum(ds.magnetStiffness, 170),
      damping: parseNum(ds.magnetDamping, 16),
      mass: parseNum(ds.magnetMass, 1),
      pulled: false,
      x: 0,
      y: 0,
      rx: 0,
      ry: 0,
      s: 1,
      vx: 0,
      vy: 0,
      vrx: 0,
      vry: 0,
      vs: 0,
      targetX: 0,
      targetY: 0,
      targetRx: 0,
      targetRy: 0,
      targetScale: 1,
    };

    registry.add(entry);
    attach();
  }

  function init(root = document) {
    if (!root || typeof root.querySelectorAll !== "function") return;
    if (root.matches && root.matches("[data-magnet]")) {
      registerElement(root);
    }
    root.querySelectorAll("[data-magnet]").forEach(registerElement);
  }

  function refresh() {
    for (const entry of registry) {
      if (!document.body.contains(entry.host)) {
        registry.delete(entry);
      }
    }
    init(document);
    arbitrate();
    kick();
  }

  function destroy() {
    if (rafId) {
      cancelAnimationFrame(rafId);
      rafId = 0;
    }
    for (const entry of registry) {
      entry.host.removeAttribute("data-magnet-active");
      entry.host.removeAttribute("data-magnet-init");
      entry.inner.style.transform = "";
    }
    registry.clear();
    detach();
  }

  window.Magnet = { init, refresh, destroy };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => init(document));
  } else {
    init(document);
  }
})();
