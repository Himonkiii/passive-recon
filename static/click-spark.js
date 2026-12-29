/*
 * Faithful vanilla JS + Canvas 2D port of React Bits <ClickSpark />
 * Zero dependencies. Removes burst canvases immediately upon completion
 * and stops requestAnimationFrame when idle.
 */
(() => {
  "use strict";

  const MAX_BURSTS = 32;
  const GRAVITY = 500;
  const REDUCED_MS = 320;
  const DEDUPE_MS = 700;
  const DEDUPE_PX = 12;

  const EASINGS = {
    linear: (t) => t,
    "ease-in": (t) => t * t,
    "ease-out": (t) => t * (2 - t),
    "ease-in-out": (t) => (t < 0.5 ? 2 * t * t : -1 + (4 - 2 * t) * t),
    spring: (t) => 1 + 2.4 * Math.pow(t - 1, 3) + 1.4 * Math.pow(t - 1, 2),
  };

  const SHAPES = new Set(["line", "streak", "dot", "star"]);

  const DEFAULTS = {
    sparkColor: ["#60a5fa", "#e5e7eb", "#93c5fd"],
    shape: "line",
    sparkCount: 8,
    sparkSize: 12,
    sparkRadius: 26,
    sparkWidth: 1.6,
    duration: 460,
    easing: "ease-out",
    randomness: 0.22,
    gravity: 0,
    glow: 0.22,
    ring: false,
  };

  const clamp = (v, min, max) => Math.max(min, Math.min(max, v));
  const smoothstep = (edge0, edge1, x) => {
    const t = clamp((x - edge0) / (edge1 - edge0 || 1), 0, 1);
    return t * t * (3 - 2 * t);
  };

  function toColors(input) {
    if (Array.isArray(input) && input.length > 0) return input;
    if (typeof input === "string" && input.trim()) return [input.trim()];
    return ["#60a5fa"];
  }

  function channels(color) {
    const s = String(color || "").trim();
    if (s.startsWith("#")) {
      const hex = s.slice(1);
      if (hex.length === 3) {
        return [
          parseInt(hex[0] + hex[0], 16),
          parseInt(hex[1] + hex[1], 16),
          parseInt(hex[2] + hex[2], 16),
        ];
      }
      if (hex.length >= 6) {
        return [
          parseInt(hex.slice(0, 2), 16),
          parseInt(hex.slice(2, 4), 16),
          parseInt(hex.slice(4, 6), 16),
        ];
      }
    }
    const rgbMatch = s.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/i);
    if (rgbMatch) {
      return [Number(rgbMatch[1]), Number(rgbMatch[2]), Number(rgbMatch[3])];
    }
    return [96, 165, 250];
  }

  function rgba(rgb, alpha) {
    return `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, ${clamp(alpha, 0, 1).toFixed(3)})`;
  }

  function drop(t, gravityFactor) {
    return 0.5 * GRAVITY * gravityFactor * t * t;
  }

  function position(origin, angle, dist, tSec, gravityFactor) {
    return {
      x: origin.x + Math.cos(angle) * dist,
      y: origin.y + Math.sin(angle) * dist + drop(tSec, gravityFactor),
    };
  }

  function starPath(ctx, cx, cy, radius) {
    const pinch = radius * 0.16;
    ctx.beginPath();
    ctx.moveTo(cx, cy - radius);
    ctx.quadraticCurveTo(cx + pinch, cy - pinch, cx + radius, cy);
    ctx.quadraticCurveTo(cx + pinch, cy + pinch, cx, cy + radius);
    ctx.quadraticCurveTo(cx - pinch, cy + pinch, cx - radius, cy);
    ctx.quadraticCurveTo(cx - pinch, cy - pinch, cx, cy - radius);
    ctx.closePath();
  }

  function drawRing(ctx, origin, radius, alpha, rgb, width) {
    if (alpha <= 0.01 || radius <= 0.5) return;
    ctx.save();
    ctx.beginPath();
    ctx.arc(origin.x, origin.y, radius, 0, Math.PI * 2);
    ctx.strokeStyle = rgba(rgb, alpha * 0.55);
    ctx.lineWidth = Math.max(0.8, width);
    ctx.stroke();
    ctx.restore();
  }

  function drawSpark(ctx, p, opts) {
    const { x, y, angle, length, width, alpha, rgb, shape, glow, tailX, tailY } = p;
    if (alpha <= 0.01) return;

    ctx.save();
    ctx.globalCompositeOperation = "lighter";

    if (glow > 0) {
      const haloRadius = Math.max(4, length * 0.9);
      const grad = ctx.createRadialGradient(x, y, 0, x, y, haloRadius);
      grad.addColorStop(0, rgba(rgb, alpha * glow * 0.7));
      grad.addColorStop(1, rgba(rgb, 0));
      ctx.fillStyle = grad;
      ctx.beginPath();
      ctx.arc(x, y, haloRadius, 0, Math.PI * 2);
      ctx.fill();
    }

    if (shape === "dot") {
      ctx.beginPath();
      ctx.arc(x, y, Math.max(1.2, width * 1.4), 0, Math.PI * 2);
      ctx.fillStyle = rgba(rgb, alpha);
      ctx.fill();
    } else if (shape === "star") {
      ctx.translate(x, y);
      ctx.rotate(angle);
      starPath(ctx, 0, 0, Math.max(2, length * 0.65));
      ctx.fillStyle = rgba(rgb, alpha);
      ctx.fill();
    } else if (shape === "streak") {
      const grad = ctx.createLinearGradient(tailX, tailY, x, y);
      grad.addColorStop(0, rgba(rgb, 0));
      grad.addColorStop(1, rgba(rgb, alpha));
      ctx.beginPath();
      ctx.moveTo(tailX, tailY);
      ctx.lineTo(x, y);
      ctx.strokeStyle = grad;
      ctx.lineWidth = Math.max(1, width);
      ctx.lineCap = "round";
      ctx.stroke();
    } else {
      // "line"
      const x1 = x - Math.cos(angle) * length;
      const y1 = y - Math.sin(angle) * length;
      ctx.beginPath();
      ctx.moveTo(x1, y1);
      ctx.lineTo(x, y);
      ctx.strokeStyle = rgba(rgb, alpha);
      ctx.lineWidth = Math.max(1, width);
      ctx.lineCap = "round";
      ctx.stroke();
    }

    ctx.restore();
    void opts;
  }

  let initialized = false;
  let config = { ...DEFAULTS };
  let overlayEl = null;
  let rafId = 0;
  let bursts = [];
  let lastPress = { time: 0, x: -9999, y: -9999 };
  const reducedQuery = window.matchMedia("(prefers-reduced-motion: reduce)");

  function ensureOverlay() {
    if (overlayEl && document.body.contains(overlayEl)) return overlayEl;
    overlayEl = document.createElement("div");
    overlayEl.id = "click-spark-overlay";
    overlayEl.setAttribute("aria-hidden", "true");
    overlayEl.style.position = "fixed";
    overlayEl.style.inset = "0";
    overlayEl.style.pointerEvents = "none";
    overlayEl.style.zIndex = "60";
    overlayEl.style.overflow = "hidden";
    document.body.appendChild(overlayEl);
    return overlayEl;
  }

  function removeBurst(burst) {
    if (burst.canvas && burst.canvas.parentNode) {
      burst.canvas.parentNode.removeChild(burst.canvas);
    }
  }

  function createBurst(x, y, overrides = {}) {
    const opts = { ...config, ...overrides };
    const reduced = reducedQuery.matches;
    const shape = SHAPES.has(opts.shape) ? opts.shape : "line";
    const colors = toColors(opts.sparkColor).map(channels);
    const count = clamp(Math.round(opts.sparkCount || 8), 2, 32);
    const duration = reduced ? REDUCED_MS : clamp(opts.duration || 460, 120, 2000);
    const radius = reduced ? (opts.sparkRadius || 26) * 0.45 : (opts.sparkRadius || 26);
    const size = reduced ? (opts.sparkSize || 12) * 0.65 : (opts.sparkSize || 12);
    const randomness = reduced ? 0 : clamp(opts.randomness ?? 0.22, 0, 1);
    const easeFn = EASINGS[opts.easing] || EASINGS["ease-out"];
    const dpr = Math.min(window.devicePixelRatio || 1, 2);

    const pad = Math.ceil(radius + size + 36);
    const boxSize = pad * 2;
    const canvas = document.createElement("canvas");
    canvas.width = Math.round(boxSize * dpr);
    canvas.height = Math.round(boxSize * dpr);
    canvas.style.position = "fixed";
    canvas.style.left = `${Math.round(x - pad)}px`;
    canvas.style.top = `${Math.round(y - pad)}px`;
    canvas.style.width = `${boxSize}px`;
    canvas.style.height = `${boxSize}px`;
    canvas.style.pointerEvents = "none";

    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const origin = { x: pad, y: pad };
    const sparks = [];
    for (let i = 0; i < count; i += 1) {
      const baseAngle = (Math.PI * 2 * i) / count;
      const jitterAngle = (Math.random() - 0.5) * randomness * (Math.PI * 2 / count);
      const speedMul = 1 + (Math.random() - 0.5) * randomness * 0.9;
      const sizeMul = 1 + (Math.random() - 0.5) * randomness * 0.7;
      sparks.push({
        angle: baseAngle + jitterAngle,
        radius: radius * speedMul,
        size: size * sizeMul,
        rgb: colors[i % colors.length],
        width: (opts.sparkWidth || 1.6) * (0.85 + Math.random() * 0.3),
      });
    }

    ensureOverlay().appendChild(canvas);

    if (bursts.length >= MAX_BURSTS) {
      const oldest = bursts.shift();
      if (oldest) removeBurst(oldest);
    }

    bursts.push({
      canvas,
      ctx,
      boxSize,
      origin,
      sparks,
      shape,
      duration,
      easeFn,
      gravity: reduced ? 0 : (opts.gravity || 0),
      glow: reduced ? 0 : clamp(opts.glow ?? 0.22, 0, 1),
      ring: Boolean(opts.ring) && !reduced,
      ringRgb: colors[0],
      ringRadius: radius * 0.92,
      startTime: performance.now(),
    });

    if (!rafId) {
      rafId = requestAnimationFrame(tick);
    }
  }

  function tick(now) {
    const alive = [];

    for (let i = 0; i < bursts.length; i += 1) {
      const b = bursts[i];
      const elapsed = now - b.startTime;
      const rawT = clamp(elapsed / b.duration, 0, 1);

      if (rawT >= 1) {
        removeBurst(b);
        continue;
      }

      const ctx = b.ctx;
      ctx.clearRect(0, 0, b.boxSize, b.boxSize);

      const eased = clamp(b.easeFn(rawT), 0, 1.35);
      const fadeOut = 1 - smoothstep(0.32, 1, rawT);
      const tSec = elapsed / 1000;

      if (b.ring) {
        const ringT = clamp(rawT * 1.15, 0, 1);
        const ringEase = EASINGS["ease-out"](ringT);
        drawRing(ctx, b.origin, b.ringRadius * ringEase, 1 - ringT, b.ringRgb, 1.35);
      }

      for (let j = 0; j < b.sparks.length; j += 1) {
        const sp = b.sparks[j];
        const dist = sp.radius * eased;
        const head = position(b.origin, sp.angle, dist, tSec, b.gravity);
        const tailDist = Math.max(0, dist - sp.size * (1.25 - rawT * 0.5));
        const tail = position(b.origin, sp.angle, tailDist, Math.max(0, tSec - 0.03), b.gravity);
        const length = Math.max(1.5, sp.size * (1 - rawT * 0.65));

        drawSpark(
          ctx,
          {
            x: head.x,
            y: head.y,
            tailX: tail.x,
            tailY: tail.y,
            angle: sp.angle,
            length,
            width: sp.width * (1 - rawT * 0.35),
            alpha: fadeOut,
            rgb: sp.rgb,
            shape: b.shape,
            glow: b.glow,
          },
          b
        );
      }

      alive.push(b);
    }

    bursts = alive;
    if (bursts.length > 0) {
      rafId = requestAnimationFrame(tick);
    } else {
      rafId = 0;
    }
  }

  function isDuplicate(x, y) {
    const now = performance.now();
    const dt = now - lastPress.time;
    const dist = Math.hypot(x - lastPress.x, y - lastPress.y);
    if (dt < DEDUPE_MS && dist < DEDUPE_PX) {
      return true;
    }
    lastPress = { time: now, x, y };
    return false;
  }

  function shouldSkipTarget(target) {
    if (!target || typeof target.closest !== "function") return false;
    return Boolean(target.closest("input[type='text'], input[type='search'], input[type='url'], input[type='email'], input:not([type]), textarea"));
  }

  function handlePointerDown(evt) {
    if (evt.pointerType === "mouse" && evt.button !== 0) return;
    if (shouldSkipTarget(evt.target)) return;
    if (isDuplicate(evt.clientX, evt.clientY)) return;
    createBurst(evt.clientX, evt.clientY);
  }

  function handleClick(evt) {
    if (shouldSkipTarget(evt.target)) return;
    // Keyboard activations (detail === 0) center on target element
    if (evt.detail === 0 && evt.target && typeof evt.target.getBoundingClientRect === "function") {
      const rect = evt.target.getBoundingClientRect();
      const cx = rect.left + rect.width / 2;
      const cy = rect.top + rect.height / 2;
      if (isDuplicate(cx, cy)) return;
      createBurst(cx, cy);
      return;
    }
    if (!isDuplicate(evt.clientX, evt.clientY)) {
      createBurst(evt.clientX, evt.clientY);
    }
  }

  window.ClickSpark = {
    init(options = {}) {
      config = { ...DEFAULTS, ...options };
      if (initialized) return;
      initialized = true;
      ensureOverlay();
      document.addEventListener("pointerdown", handlePointerDown, { passive: true });
      document.addEventListener("click", handleClick, { passive: true });
    },
    configure(options = {}) {
      config = { ...config, ...options };
    },
    spark(x, y, overrides = {}) {
      if (!Number.isFinite(x) || !Number.isFinite(y)) return;
      createBurst(x, y, overrides);
    },
  };
})();
