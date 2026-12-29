/*
 * Faithful vanilla JS port of React Bits <ActivityRibbon />
 * Monotonic cubic Hermite curve (viewBox="0 0 1000 100"), clipped active gradient,
 * spring-physics rolling digit readout with velocity blur, % delta badge (graceful prev === 0),
 * pointer capture scrubbing, keyboard slider, and ResizeObserver label collision hiding.
 */
(() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const reducedQuery = window.matchMedia("(prefers-reduced-motion: reduce)");

  function svgEl(tag, attrs = {}) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  /**
   * Monotonic cubic Hermite spline (Fritsch-Carlson) inside viewBox 1000 x 100.
   */
  function trace(data, rounded = true) {
    if (!data || data.length === 0) return { line: "", area: "", pts: [] };
    const values = data.map((d) => Number(d.value) || 0);
    const minVal = Math.min(...values);
    const maxVal = Math.max(...values);
    const range = maxVal - minVal;

    const pts = data.map((d, i) => {
      const x = data.length === 1 ? 500 : (i / (data.length - 1)) * 1000;
      const norm = range === 0 ? 0.5 : (values[i] - minVal) / range;
      const y = 84 - norm * 68;
      return { x, y };
    });

    if (pts.length === 1) {
      const line = `M 0 ${pts[0].y.toFixed(2)} L 1000 ${pts[0].y.toFixed(2)}`;
      return { line, area: `${line} L 1000 100 L 0 100 Z`, pts };
    }

    if (!rounded || pts.length === 2) {
      const line = pts.map((p, i) => `${i === 0 ? "M" : "L"} ${p.x.toFixed(2)} ${p.y.toFixed(2)}`).join(" ");
      return { line, area: `${line} L 1000 100 L 0 100 Z`, pts };
    }

    const n = pts.length;
    const dx = [];
    const dy = [];
    const m = [];
    for (let i = 0; i < n - 1; i += 1) {
      dx.push(pts[i + 1].x - pts[i].x);
      dy.push(pts[i + 1].y - pts[i].y);
      m.push(dy[i] / (dx[i] || 1));
    }

    const tangents = new Array(n).fill(0);
    tangents[0] = m[0];
    tangents[n - 1] = m[n - 2];
    for (let i = 1; i < n - 1; i += 1) {
      if (m[i - 1] * m[i] <= 0) {
        tangents[i] = 0;
      } else {
        tangents[i] = (m[i - 1] + m[i]) / 2;
      }
    }

    // Clamp tangents for monotonicity
    for (let i = 0; i < n - 1; i += 1) {
      if (Math.abs(m[i]) < 1e-6) {
        tangents[i] = 0;
        tangents[i + 1] = 0;
      } else {
        const a = tangents[i] / m[i];
        const b = tangents[i + 1] / m[i];
        const s = Math.hypot(a, b);
        if (s > 3) {
          const tau = 3 / s;
          tangents[i] = tau * a * m[i];
          tangents[i + 1] = tau * b * m[i];
        }
      }
    }

    let line = `M ${pts[0].x.toFixed(2)} ${pts[0].y.toFixed(2)}`;
    for (let i = 0; i < n - 1; i += 1) {
      const h = dx[i] / 3;
      const cx1 = pts[i].x + h;
      const cy1 = pts[i].y + tangents[i] * h;
      const cx2 = pts[i + 1].x - h;
      const cy2 = pts[i + 1].y - tangents[i + 1] * h;
      line += ` C ${cx1.toFixed(2)} ${cy1.toFixed(2)}, ${cx2.toFixed(2)} ${cy2.toFixed(2)}, ${pts[i + 1].x.toFixed(2)} ${pts[i + 1].y.toFixed(2)}`;
    }

    return { line, area: `${line} L 1000 100 L 0 100 Z`, pts };
  }

  /**
   * Spring-physics rolling digit Readout with velocity blur.
   */
  function createReadout(parent) {
    const wrap = document.createElement("div");
    wrap.className = "ar-readout";
    const digitsBox = document.createElement("span");
    digitsBox.style.display = "inline-flex";
    const unitEl = document.createElement("span");
    unitEl.className = "ar-unit";
    wrap.appendChild(digitsBox);
    wrap.appendChild(unitEl);
    parent.appendChild(wrap);

    let currValue = 0;
    let velocity = 0;
    let targetValue = 0;
    let unitText = "";
    let rafId = 0;
    let lastTime = 0;

    function renderDigits(displayNum, blurPx, dirOffset) {
      const str = String(Math.round(displayNum));
      clearNode(digitsBox);
      for (const ch of str) {
        if (/\d/.test(ch)) {
          const slot = document.createElement("span");
          slot.className = "ar-digit-slot";
          const glyph = document.createElement("span");
          glyph.className = "ar-digit-glyph";
          glyph.textContent = ch;
          if (!reducedQuery.matches && (Math.abs(dirOffset) > 0.2 || blurPx > 0.05)) {
            glyph.style.transform = `translate3d(0, ${dirOffset.toFixed(2)}px, 0)`;
            glyph.style.filter = blurPx > 0.05 ? `blur(${blurPx.toFixed(2)}px)` : "";
          }
          slot.appendChild(glyph);
          digitsBox.appendChild(slot);
        } else {
          const span = document.createElement("span");
          span.textContent = ch;
          digitsBox.appendChild(span);
        }
      }
      unitEl.textContent = unitText;
    }

    function step(now) {
      if (!lastTime) lastTime = now;
      const dt = Math.min(0.05, Math.max(0.001, (now - lastTime) / 1000));
      lastTime = now;

      const k = 190;
      const c = 22;
      const acc = -k * (currValue - targetValue) - c * velocity;
      velocity += acc * dt;
      currValue += velocity * dt;

      const blurPx = Math.min(1.05, Math.abs(velocity) * 0.072);
      const dirOffset = Math.max(-5, Math.min(5, -velocity * 0.14));

      if (Math.abs(currValue - targetValue) < 0.05 && Math.abs(velocity) < 0.08) {
        currValue = targetValue;
        velocity = 0;
        renderDigits(targetValue, 0, 0);
        rafId = 0;
        lastTime = 0;
        return;
      }

      renderDigits(currValue, blurPx, dirOffset);
      rafId = requestAnimationFrame(step);
    }

    return {
      set(val, unit = "") {
        targetValue = Number(val) || 0;
        unitText = unit;
        if (reducedQuery.matches) {
          currValue = targetValue;
          velocity = 0;
          renderDigits(targetValue, 0, 0);
          return;
        }
        if (!rafId) {
          lastTime = 0;
          rafId = requestAnimationFrame(step);
        }
      },
      destroy() {
        if (rafId) cancelAnimationFrame(rafId);
      },
    };
  }

  let clipSeq = 0;

  function mount(container, options = {}) {
    if (!container) return null;

    let label = options.label || "Metric";
    let unit = options.unit || "";
    let data = Array.isArray(options.data) ? options.data : [];
    const height = options.height || 150;
    const color = options.color || "#60a5fa";
    const onChange = typeof options.onChange === "function" ? options.onChange : null;
    const onSelect = typeof options.onSelect === "function" ? options.onSelect : null;

    clearNode(container);
    clipSeq += 1;
    const clipId = `ar-clip-${clipSeq}`;
    const gradId = `ar-grad-${clipSeq}`;

    const root = document.createElement("div");
    root.className = "activity-ribbon";
    root.style.setProperty("--ac-accent", color);
    root.style.setProperty("--ac-height", `${height}px`);
    root.setAttribute("role", "slider");
    root.setAttribute("tabindex", "0");
    root.setAttribute("aria-label", label);

    // Header
    const header = document.createElement("div");
    header.className = "ar-header";

    const left = document.createElement("div");
    left.className = "ar-meta-left";
    const titleEl = document.createElement("div");
    titleEl.className = "ar-title";
    titleEl.textContent = label;
    const readoutRow = document.createElement("div");
    readoutRow.className = "ar-readout-row";
    const readout = createReadout(readoutRow);
    const deltaEl = document.createElement("span");
    deltaEl.className = "ar-delta";
    readoutRow.appendChild(deltaEl);
    left.appendChild(titleEl);
    left.appendChild(readoutRow);

    const right = document.createElement("div");
    right.className = "ar-meta-right";
    const activeLabelEl = document.createElement("div");
    activeLabelEl.className = "ar-active-label";
    right.appendChild(activeLabelEl);

    header.appendChild(left);
    header.appendChild(right);

    // Stage + SVG
    const stage = document.createElement("div");
    stage.className = "ar-stage";

    const svg = svgEl("svg", {
      viewBox: "0 0 1000 100",
      preserveAspectRatio: "none",
      class: "ar-svg",
    });

    const defs = svgEl("defs");
    const grad = svgEl("linearGradient", { id: gradId, x1: "0", y1: "0", x2: "0", y2: "1" });
    grad.appendChild(svgEl("stop", { offset: "0%", "stop-color": color, "stop-opacity": "0.28" }));
    grad.appendChild(svgEl("stop", { offset: "100%", "stop-color": color, "stop-opacity": "0.0" }));
    defs.appendChild(grad);

    const clip = svgEl("clipPath", { id: clipId });
    const clipRect = svgEl("rect", { x: "0", y: "0", width: "1000", height: "100" });
    clip.appendChild(clipRect);
    defs.appendChild(clip);
    svg.appendChild(defs);

    const mutedPath = svgEl("path", {
      fill: "none",
      stroke: "rgba(139, 145, 154, 0.3)",
      "stroke-width": "1.6",
      "vector-effect": "non-scaling-stroke",
    });
    svg.appendChild(mutedPath);

    const activeGroup = svgEl("g", { "clip-path": `url(#${clipId})` });
    const activeArea = svgEl("path", { fill: `url(#${gradId})` });
    const activeLine = svgEl("path", {
      fill: "none",
      stroke: color,
      "stroke-width": "2.2",
      "vector-effect": "non-scaling-stroke",
    });
    activeGroup.appendChild(activeArea);
    activeGroup.appendChild(activeLine);
    svg.appendChild(activeGroup);

    const guideLine = document.createElement("div");
    guideLine.className = "ar-guide-line";
    const marker = document.createElement("div");
    marker.className = "ar-marker";

    stage.appendChild(svg);
    stage.appendChild(guideLine);
    stage.appendChild(marker);

    // Tick labels
    const labelsWrap = document.createElement("div");
    labelsWrap.className = "ar-labels";

    root.appendChild(header);
    root.appendChild(stage);
    root.appendChild(labelsWrap);
    container.appendChild(root);

    let pts = [];
    let tickEls = [];
    let activeIdx = Math.max(0, data.length - 1);
    let animX = 1000;
    let animY = 50;
    let targetX = 1000;
    let targetY = 50;
    let posRaf = 0;

    function layoutLabels() {
      const stageW = labelsWrap.getBoundingClientRect().width;
      if (stageW <= 0 || tickEls.length === 0) return;
      let lastRight = -Infinity;
      tickEls.forEach((tk, i) => {
        const isFirst = i === 0;
        const isLast = i === tickEls.length - 1;
        const isActive = i === activeIdx;
        const x = data.length === 1 ? stageW / 2 : (i / (data.length - 1)) * stageW;
        const half = Math.max(24, tk.offsetWidth / 2);
        const leftEdge = isFirst ? 0 : isLast ? stageW - tk.offsetWidth : x - half;
        const rightEdge = leftEdge + tk.offsetWidth;

        const show = isFirst || isLast || isActive || leftEdge > lastRight + 10;
        tk.style.opacity = show ? "1" : "0";
        tk.classList.toggle("is-active", isActive);
        if (show) lastRight = rightEdge;
      });
    }

    function applyPos() {
      const pctX = (animX / 1000) * 100;
      const pctY = animY;
      root.style.setProperty("--ac-x", `${pctX.toFixed(3)}%`);
      root.style.setProperty("--ac-y", `${pctY.toFixed(3)}%`);
      clipRect.setAttribute("width", animX.toFixed(2));
    }

    function stepPos() {
      const dx = targetX - animX;
      const dy = targetY - animY;
      if (reducedQuery.matches || (Math.abs(dx) < 0.6 && Math.abs(dy) < 0.25)) {
        animX = targetX;
        animY = targetY;
        applyPos();
        posRaf = 0;
        return;
      }
      animX += dx * 0.24;
      animY += dy * 0.24;
      applyPos();
      posRaf = requestAnimationFrame(stepPos);
    }

    function updateMeta() {
      if (data.length === 0) {
        readout.set(0, unit);
        deltaEl.textContent = "No data";
        deltaEl.removeAttribute("data-up");
        activeLabelEl.textContent = "—";
        return;
      }

      const item = data[activeIdx];
      const curr = Number(item.value) || 0;
      readout.set(curr, unit);
      activeLabelEl.textContent = item.label || "";
      root.setAttribute("aria-valuemin", "0");
      root.setAttribute("aria-valuemax", String(Math.max(0, data.length - 1)));
      root.setAttribute("aria-valuenow", String(activeIdx));
      root.setAttribute("aria-valuetext", `${item.label}: ${curr} ${unit}`.trim());

      if (activeIdx === 0) {
        deltaEl.textContent = "Baseline";
        deltaEl.removeAttribute("data-up");
      } else {
        const prev = Number(data[activeIdx - 1].value) || 0;
        const diff = curr - prev;
        if (prev === 0) {
          if (diff === 0) {
            deltaEl.textContent = "No change";
            deltaEl.removeAttribute("data-up");
          } else {
            deltaEl.textContent = `${diff > 0 ? "+" : ""}${diff}`;
            deltaEl.dataset.up = diff > 0 ? "true" : "false";
          }
        } else {
          const pct = Math.round((diff / Math.abs(prev)) * 100);
          if (pct === 0 && diff === 0) {
            deltaEl.textContent = "0%";
            deltaEl.removeAttribute("data-up");
          } else {
            deltaEl.textContent = `${diff > 0 ? "+" : ""}${pct}%`;
            deltaEl.dataset.up = diff > 0 ? "true" : "false";
          }
        }
      }

      if (onChange) onChange(item, activeIdx);
    }

    function setActive(idx) {
      if (data.length === 0) return;
      const clamped = Math.max(0, Math.min(data.length - 1, idx));
      activeIdx = clamped;
      const pt = pts[clamped] || { x: 1000, y: 50 };
      targetX = pt.x;
      targetY = pt.y;
      if (!posRaf) posRaf = requestAnimationFrame(stepPos);
      updateMeta();
      layoutLabels();
    }

    function drawSeries() {
      const result = trace(data, true);
      pts = result.pts;
      mutedPath.setAttribute("d", result.line);
      activeLine.setAttribute("d", result.line);
      activeArea.setAttribute("d", result.area);

      clearNode(labelsWrap);
      tickEls = data.map((d, i) => {
        const span = document.createElement("span");
        span.className = "ar-tick";
        if (i === 0) span.classList.add("is-first");
        if (i === data.length - 1) span.classList.add("is-last");
        span.style.left = data.length === 1 ? "50%" : `${(i / (data.length - 1)) * 100}%`;
        span.textContent = d.shortLabel || d.label || "";
        labelsWrap.appendChild(span);
        return span;
      });

      activeIdx = Math.max(0, data.length - 1);
      const pt = pts[activeIdx] || { x: 500, y: 50 };
      animX = targetX = pt.x;
      animY = targetY = pt.y;
      applyPos();
      updateMeta();
      requestAnimationFrame(layoutLabels);
    }

    function indexFromClientX(clientX) {
      if (data.length <= 1) return 0;
      const rect = stage.getBoundingClientRect();
      if (rect.width <= 0) return activeIdx;
      const ratio = Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
      return Math.round(ratio * (data.length - 1));
    }

    let dragging = false;
    const onPointerDown = (evt) => {
      if (data.length === 0) return;
      dragging = true;
      try {
        stage.setPointerCapture(evt.pointerId);
      } catch {
        // ignore
      }
      setActive(indexFromClientX(evt.clientX));
    };
    const onPointerMove = (evt) => {
      if (data.length === 0) return;
      if (dragging || evt.pointerType === "mouse") {
        setActive(indexFromClientX(evt.clientX));
      }
    };
    const onPointerUp = (evt) => {
      dragging = false;
      try {
        stage.releasePointerCapture(evt.pointerId);
      } catch {
        // ignore
      }
    };
    const onDoubleClick = () => {
      if (onSelect && data[activeIdx]) onSelect(data[activeIdx], activeIdx);
    };
    const onKeyDown = (evt) => {
      if (data.length === 0) return;
      if (evt.key === "ArrowLeft" || evt.key === "ArrowDown") {
        evt.preventDefault();
        setActive(activeIdx - 1);
      } else if (evt.key === "ArrowRight" || evt.key === "ArrowUp") {
        evt.preventDefault();
        setActive(activeIdx + 1);
      } else if (evt.key === "PageDown") {
        evt.preventDefault();
        setActive(activeIdx - 5);
      } else if (evt.key === "PageUp") {
        evt.preventDefault();
        setActive(activeIdx + 5);
      } else if (evt.key === "Home") {
        evt.preventDefault();
        setActive(0);
      } else if (evt.key === "End") {
        evt.preventDefault();
        setActive(data.length - 1);
      } else if (evt.key === "Enter" && onSelect && data[activeIdx]) {
        evt.preventDefault();
        onSelect(data[activeIdx], activeIdx);
      }
    };

    stage.addEventListener("pointerdown", onPointerDown);
    stage.addEventListener("pointermove", onPointerMove);
    stage.addEventListener("pointerup", onPointerUp);
    stage.addEventListener("pointercancel", onPointerUp);
    stage.addEventListener("dblclick", onDoubleClick);
    root.addEventListener("keydown", onKeyDown);

    let ro = null;
    if (typeof ResizeObserver !== "undefined") {
      ro = new ResizeObserver(() => layoutLabels());
      ro.observe(labelsWrap);
    }

    drawSeries();

    return {
      update({ label: nextLabel, unit: nextUnit, data: nextData }) {
        if (nextLabel !== undefined) {
          label = nextLabel;
          titleEl.textContent = label;
          root.setAttribute("aria-label", label);
        }
        if (nextUnit !== undefined) unit = nextUnit;
        if (Array.isArray(nextData)) data = nextData;
        drawSeries();
      },
      destroy() {
        if (posRaf) cancelAnimationFrame(posRaf);
        readout.destroy();
        if (ro) ro.disconnect();
        stage.removeEventListener("pointerdown", onPointerDown);
        stage.removeEventListener("pointermove", onPointerMove);
        stage.removeEventListener("pointerup", onPointerUp);
        stage.removeEventListener("pointercancel", onPointerUp);
        stage.removeEventListener("dblclick", onDoubleClick);
        root.removeEventListener("keydown", onKeyDown);
        clearNode(container);
      },
    };
  }

  window.ActivityRibbon = { mount };
})();
