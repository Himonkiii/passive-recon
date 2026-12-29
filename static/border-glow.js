/*
 * Faithful vanilla JS port of React Bits <BorderGlow />
 * Helpers: parseHSL, buildGlowVars, buildGradientVars, getEdgeProximity, getCursorAngle, animateValue.
 */
(() => {
  "use strict";

  const GRADIENT_POSITIONS = ["80% 55%", "69% 34%", "8% 6%"];
  const GRADIENT_KEYS = ["--gradient-one", "--gradient-two", "--gradient-three"];
  const reducedQuery = window.matchMedia("(prefers-reduced-motion: reduce)");

  const PRESETS = {
    default: {
      backgroundColor: "#121417",
      colors: ["#60a5fa", "#38bdf8", "#818cf8"],
      glowColor: "213 94 68",
      borderRadius: 20,
      glowRadius: 34,
      glowIntensity: 0.72,
      edgeSensitivity: 30,
      coneSpread: 25,
      fillOpacity: 0.24,
      animated: false,
    },
    alert: {
      backgroundColor: "#121417",
      colors: ["#f59e0b", "#f87171", "#fbbf24"],
      glowColor: "34 95 62",
      borderRadius: 20,
      glowRadius: 36,
      glowIntensity: 0.85,
      edgeSensitivity: 26,
      coneSpread: 28,
      fillOpacity: 0.26,
      animated: true,
    },
  };

  function parseHSL(hslStr) {
    const match = String(hslStr || "213 94 68").match(/([\d.]+)\s*([\d.]+)%?\s*([\d.]+)%?/);
    if (!match) return { h: 213, s: 94, l: 68 };
    return { h: parseFloat(match[1]), s: parseFloat(match[2]), l: parseFloat(match[3]) };
  }

  function buildGlowVars(glowColor, intensity) {
    const { h, s, l } = parseHSL(glowColor);
    const base = `${h}deg ${s}% ${l}%`;
    const opacities = [100, 60, 50, 40, 30, 20, 10];
    const keys = ["", "-60", "-50", "-40", "-30", "-20", "-10"];
    const vars = {};
    for (let i = 0; i < opacities.length; i += 1) {
      vars[`--glow-color${keys[i]}`] = `hsl(${base} / ${Math.min(opacities[i] * intensity, 100)}%)`;
    }
    return vars;
  }

  function buildGradientVars(colors) {
    const vars = {};
    for (let i = 0; i < 3; i += 1) {
      const c = colors[i] || colors[colors.length - 1] || "#60a5fa";
      vars[GRADIENT_KEYS[i]] = `radial-gradient(at ${GRADIENT_POSITIONS[i]}, ${c} 0px, transparent 50%)`;
    }
    vars["--gradient-base"] = `linear-gradient(${colors[0] || "#60a5fa"} 0 100%)`;
    return vars;
  }

  function getEdgeProximity(rect, x, y) {
    const cx = rect.width / 2;
    const cy = rect.height / 2;
    const dx = x - cx;
    const dy = y - cy;
    let kx = Infinity;
    let ky = Infinity;
    if (dx !== 0) kx = cx / Math.abs(dx);
    if (dy !== 0) ky = cy / Math.abs(dy);
    return Math.min(Math.max(1 / Math.min(kx, ky), 0), 1) * 100;
  }

  function getCursorAngle(rect, x, y) {
    const cx = rect.width / 2;
    const cy = rect.height / 2;
    const dx = x - cx;
    const dy = y - cy;
    if (dx === 0 && dy === 0) return 0;
    const radians = Math.atan2(dy, dx);
    let degrees = radians * (180 / Math.PI) + 90;
    if (degrees < 0) degrees += 360;
    return degrees;
  }

  function animateValue({ start = 0, end = 100, duration = 1000, delay = 0, ease = (t) => 1 - Math.pow(1 - t, 3), onUpdate, onEnd }) {
    const t0 = performance.now() + delay;
    function tick() {
      const now = performance.now();
      if (now < t0) {
        requestAnimationFrame(tick);
        return;
      }
      const p = Math.min((now - t0) / duration, 1);
      onUpdate(start + (end - start) * ease(p));
      if (p < 1) {
        requestAnimationFrame(tick);
      } else if (onEnd) {
        onEnd();
      }
    }
    requestAnimationFrame(tick);
  }

  function runSweepAnimation(card) {
    if (reducedQuery.matches) return;
    card.classList.add("sweep-active");
    card.style.setProperty("--cursor-angle", "110deg");

    animateValue({
      duration: 500,
      onUpdate: (v) => card.style.setProperty("--edge-proximity", String(v)),
    });
    animateValue({
      duration: 1500,
      onUpdate: (v) => card.style.setProperty("--cursor-angle", `${110 + (v / 100) * 355}deg`),
    });
    animateValue({
      delay: 1400,
      duration: 1200,
      start: 100,
      end: 0,
      onUpdate: (v) => card.style.setProperty("--edge-proximity", String(v)),
      onEnd: () => card.classList.remove("sweep-active"),
    });
  }

  function enhanceCard(card) {
    if (card.dataset.bgInit === "true") return;
    card.dataset.bgInit = "true";

    const presetName = card.dataset.borderGlowPreset === "alert" ? "alert" : "default";
    const preset = PRESETS[presetName];

    card.classList.add("border-glow-card");
    card.classList.toggle(
      "border-glow-card--light",
      document.documentElement.dataset.theme === "light"
    );
    // Do NOT set inline --card-bg so CSS theme rules own the background on frame 0
    card.style.removeProperty("--card-bg");
    card.style.setProperty("--border-radius", `${preset.borderRadius}px`);
    card.style.setProperty("--glow-padding", `${preset.glowRadius}px`);
    card.style.setProperty("--edge-sensitivity", String(preset.edgeSensitivity));
    card.style.setProperty("--cone-spread", String(preset.coneSpread));
    card.style.setProperty("--fill-opacity", String(preset.fillOpacity));

    const glowVars = buildGlowVars(preset.glowColor, preset.glowIntensity);
    const gradVars = buildGradientVars(preset.colors);
    Object.entries(glowVars).forEach(([k, v]) => card.style.setProperty(k, v));
    Object.entries(gradVars).forEach(([k, v]) => card.style.setProperty(k, v));

    if (!card.querySelector(":scope > .edge-light")) {
      const edgeLight = document.createElement("span");
      edgeLight.className = "edge-light";
      edgeLight.setAttribute("aria-hidden", "true");
      card.insertBefore(edgeLight, card.firstChild);
    }

    const onMove = (evt) => {
      if (evt.pointerType === "touch") return;
      const rect = card.getBoundingClientRect();
      const x = evt.clientX - rect.left;
      const y = evt.clientY - rect.top;
      const proximity = getEdgeProximity(rect, x, y);
      const angle = getCursorAngle(rect, x, y);
      card.style.setProperty("--edge-proximity", proximity.toFixed(2));
      card.style.setProperty("--cursor-angle", `${angle.toFixed(2)}deg`);
    };

    card.addEventListener("pointermove", onMove, { passive: true });

    const shouldAnimate =
      card.dataset.borderGlowAnimated === "true" || (preset.animated && card.dataset.borderGlowAnimated !== "false");
    if (shouldAnimate) {
      runSweepAnimation(card);
    }
  }

  function init(root = document) {
    const cards = Array.from(root.querySelectorAll("[data-border-glow]"));
    cards.forEach(enhanceCard);
  }

  window.BorderGlow = { init, triggerSweep: runSweepAnimation };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => init(document));
  } else {
    init(document);
  }
})();
