/*
 * Vanilla JS + WebGL2 adaptation of React Bits <LiquidDrag />
 * Adapted for full-bleed square meme transitions:
 *  - Offscreen square canvas with true object-cover center-crop
 *  - Liquid glass edge curvature, chromatic RGB dispersion, horizontal parallax & traveling gleam
 *  - Idle-zero rAF (halts immediately once drag or tween settles)
 *  - touch-action: pan-y pinch-zoom for zero vertical scroll interference
 *  - HTML <img> fallback for non-WebGL2 or prefers-reduced-motion
 */
(() => {
  "use strict";

  const VERTEX_SRC = `#version 300 es
precision highp float;
in vec2 aPos;
out vec2 vUv;
void main() {
  vUv = aPos * 0.5 + 0.5;
  gl_Position = vec4(aPos, 0.0, 1.0);
}`;

  const FRAGMENT_SRC = `#version 300 es
precision highp float;

in vec2 vUv;
out vec4 fragColor;

uniform sampler2D uTexA;
uniform sampler2D uTexB;
uniform float uProgress;
uniform float uDir;
uniform float uDistortion;
uniform float uDispersion;
uniform float uShine;
uniform float uAspect;
uniform float uTime;

vec2 clampUv(vec2 uv) {
  return clamp(uv, 0.002, 0.998);
}

// Sample texture with subtle horizontal parallax and RGB chromatic split
vec3 sampleSlide(sampler2D tex, vec2 uv, float parallaxShift, float splitAmount) {
  vec2 base = vec2(uv.x + parallaxShift, uv.y);
  vec2 rUv = clampUv(base + vec2(splitAmount, 0.0));
  vec2 gUv = clampUv(base);
  vec2 bUv = clampUv(base - vec2(splitAmount, 0.0));
  float r = texture(tex, rUv).r;
  float g = texture(tex, gUv).g;
  float b = texture(tex, bUv).b;
  return vec3(r, g, b);
}

void main() {
  float p = clamp(uProgress, 0.0, 1.0);
  // Smooth bell curve peaking at mid-transition
  float wave = sin(p * 3.14159265);
  float distAmt = wave * uDistortion;

  vec2 uv = vec2(vUv.x, 1.0 - vUv.y);
  float dir = uDir >= 0.0 ? 1.0 : -1.0;

  // Vertical-to-horizontal curved liquid glass edge
  float centerY = uv.y - 0.5;
  float bulge = cos(centerY * 3.14159265) * 0.085 * distAmt;
  float ripple = sin(uv.y * 12.0 + uTime * 2.2) * 0.012 * distAmt;

  // Transition seam sweeps across the frame in drag direction
  float seamPos = dir > 0.0 ? mix(1.12, -0.12, p) : mix(-0.12, 1.12, p);
  float signedDist = (uv.x - seamPos) * dir + bulge + ripple;

  // Liquid glass band around the seam
  float bandWidth = max(0.06, 0.24 * wave + 0.04);
  float edge = smoothstep(-bandWidth, bandWidth, signedDist);
  float band = 1.0 - smoothstep(0.0, bandWidth * 1.15, abs(signedDist));

  // Lens refraction pull near the glass seam
  float lens = band * distAmt * 0.14;
  vec2 refractedUv = uv + vec2(-dir * lens * sign(signedDist + 0.0001), centerY * band * 0.055 * distAmt);

  // Subtle horizontal parallax (offset * 0.16)
  float parallaxA = -dir * p * 0.16;
  float parallaxB = dir * (1.0 - p) * 0.16;

  // Chromatic dispersion strongest right inside the refractive seam
  float split = (band * 0.018 + wave * 0.004) * uDispersion;

  vec3 colA = sampleSlide(uTexA, refractedUv, parallaxA, split);
  vec3 colB = sampleSlide(uTexB, refractedUv, parallaxB, split);

  vec3 color = mix(colA, colB, edge);

  // Traveling specular glass gleam along the liquid edge
  float gleamPos = signedDist - dir * 0.018 * wave;
  float gleam = exp(-pow(gleamPos / (0.045 + 0.04 * wave), 2.0));
  float highlight = (gleam * 0.26 + band * 0.11) * wave * uShine;
  vec3 gleamTint = mix(vec3(0.86, 0.93, 1.0), vec3(1.0), 0.55);
  color += gleamTint * highlight;

  // Subtle darkening right at the opposite fold for tactile glass depth
  float fold = exp(-pow((signedDist + dir * 0.045) / 0.08, 2.0)) * 0.09 * wave;
  color *= (1.0 - fold);

  fragColor = vec4(clamp(color, 0.0, 1.0), 1.0);
}`;

  const reducedQuery = window.matchMedia("(prefers-reduced-motion: reduce)");

  function clamp(v, min, max) {
    return Math.max(min, Math.min(max, v));
  }

  function easeOutCubic(t) {
    return 1 - Math.pow(1 - t, 3);
  }

  function easeInOutCubic(t) {
    return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;
  }

  function compileShader(gl, type, source, label) {
    const shader = gl.createShader(type);
    if (!shader) {
      console.error(`[LiquidDrag] Failed to allocate ${label} shader`);
      return null;
    }
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
      console.error(`[LiquidDrag] ${label} shader compile error:`, gl.getShaderInfoLog(shader));
      gl.deleteShader(shader);
      return null;
    }
    return shader;
  }

  function createProgram(gl) {
    const vs = compileShader(gl, gl.VERTEX_SHADER, VERTEX_SRC, "vertex");
    const fs = compileShader(gl, gl.FRAGMENT_SHADER, FRAGMENT_SRC, "fragment");
    if (!vs || !fs) return null;

    const program = gl.createProgram();
    gl.attachShader(program, vs);
    gl.attachShader(program, fs);
    gl.linkProgram(program);
    gl.deleteShader(vs);
    gl.deleteShader(fs);

    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
      console.error("[LiquidDrag] Program link error:", gl.getProgramInfoLog(program));
      gl.deleteProgram(program);
      return null;
    }
    return program;
  }

  // Render any loaded image onto a square canvas using true object-cover center-crop
  function renderCoverSquare(imgEl, sidePx) {
    const side = Math.round(clamp(sidePx, 640, 1024));
    const off = document.createElement("canvas");
    off.width = side;
    off.height = side;
    const ctx = off.getContext("2d");
    if (!ctx) return off;

    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = "high";

    const nw = imgEl.naturalWidth || side;
    const nh = imgEl.naturalHeight || side;
    const scale = Math.max(side / nw, side / nh);
    const dw = nw * scale;
    const dh = nh * scale;
    const dx = (side - dw) * 0.5;
    const dy = (side - dh) * 0.5;

    ctx.drawImage(imgEl, dx, dy, dw, dh);
    return off;
  }

  function mount(container, options = {}) {
    if (!container) return null;

    const items = Array.isArray(options.items) ? options.items.slice() : [];
    const opts = {
      distortion: typeof options.distortion === "number" ? options.distortion : 0.9,
      dispersion: typeof options.dispersion === "number" ? options.dispersion : 0.85,
      shine: typeof options.shine === "number" ? options.shine : 0.75,
      duration: typeof options.duration === "number" ? options.duration : 0.75,
      dragSensitivity: typeof options.dragSensitivity === "number" ? options.dragSensitivity : 1.15,
      maxDpr: typeof options.maxDpr === "number" ? options.maxDpr : 1.5,
      loop: options.loop !== false,
      onIndexChange: typeof options.onIndexChange === "function" ? options.onIndexChange : null,
      onClickSpark: typeof options.onClickSpark === "function" ? options.onClickSpark : null,
    };

    const count = items.length;
    if (count === 0) return { go() {}, goTo() {}, destroy() {} };

    function wrapIndex(idx) {
      if (!opts.loop) return clamp(idx, 0, count - 1);
      return ((idx % count) + count) % count;
    }

    function shortestStep(from, to) {
      if (from === to) return 0;
      if (!opts.loop) return to > from ? 1 : -1;
      const forward = (to - from + count) % count;
      const backward = (from - to + count) % count;
      return forward <= backward ? 1 : -1;
    }

    // Build minimal DOM structure inside container
    while (container.firstChild) container.removeChild(container.firstChild);
    container.classList.add("liquid-drag");
    container.setAttribute("tabindex", "0");
    container.setAttribute("role", "region");
    container.setAttribute("aria-roledescription", "carousel");

    const fallbackImg = document.createElement("img");
    fallbackImg.className = "liquid-drag__fallback";
    fallbackImg.alt = items[0]?.alt || "Recon companion meme";
    fallbackImg.decoding = "async";
    fallbackImg.draggable = false;
    container.appendChild(fallbackImg);

    const loadingEl = document.createElement("div");
    loadingEl.className = "liquid-drag__loading";
    loadingEl.textContent = "Loading…";
    container.appendChild(loadingEl);

    let currentIndex = wrapIndex(typeof options.initialIndex === "number" ? options.initialIndex : 0);
    let activeTargetIndex = currentIndex;
    let gl = null;
    let canvas = null;
    let program = null;
    let uniforms = null;
    let vao = null;
    let vbo = null;
    let textures = new Array(count).fill(null);
    let imageEls = new Array(count).fill(null);
    const decodedByUrl = new Map();
    const loadingPromises = new Map();
    let activeToken = 0;
    let destroyed = false;
    let useWebGL = false;

    // Transition & animation state
    let frame = 0;
    let fromIdx = currentIndex;
    let toIdx = currentIndex;
    let progress = 0;
    let dir = 1;
    let animActive = false;
    let animStartTs = 0;
    let animDurationMs = opts.duration * 1000;
    let animFromProgress = 0;
    let animToProgress = 1;
    let animFinishCommit = false;
    let transitionTime = 0;

    // Pointer drag state
    let dragging = false;
    let pointerId = null;
    let startX = 0;
    let startY = 0;
    let lastX = 0;
    let lastTs = 0;
    let velocityX = 0;
    let movedMax = 0;
    let lockedHorizontal = false;
    let dragPendingIdx = null;

    function notifyIndex(idx) {
      if (opts.onIndexChange) opts.onIndexChange(idx);
    }

    function hideLoading() {
      loadingEl.classList.add("is-hidden");
    }

    function showFallback(idx) {
      const item = items[idx];
      if (!item?.url) return;
      fallbackImg.alt = item.alt || "Recon companion meme";
      const reveal = () => {
        hideLoading();
        fallbackImg.classList.remove("is-hidden");
      };
      if (fallbackImg.getAttribute("src") === item.url && fallbackImg.complete && fallbackImg.naturalWidth > 0) {
        reveal();
        return;
      }
      fallbackImg.onload = reveal;
      fallbackImg.src = item.url;
      if (fallbackImg.complete && fallbackImg.naturalWidth > 0) reveal();
    }

    // Attempt WebGL2 initialization unless reduced motion is preferred
    if (!reducedQuery.matches) {
      canvas = document.createElement("canvas");
      canvas.className = "liquid-drag__canvas";
      canvas.setAttribute("aria-hidden", "true");
      try {
        gl = canvas.getContext("webgl2", {
          alpha: false,
          antialias: true,
          powerPreference: "low-power",
          preserveDrawingBuffer: false,
        });
      } catch {
        gl = null;
      }

      if (gl) {
        program = createProgram(gl);
        if (program) {
          useWebGL = true;
          container.insertBefore(canvas, fallbackImg);

          gl.useProgram(program);
          vao = gl.createVertexArray();
          gl.bindVertexArray(vao);
          vbo = gl.createBuffer();
          gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
          gl.bufferData(
            gl.ARRAY_BUFFER,
            new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]),
            gl.STATIC_DRAW
          );
          const posLoc = gl.getAttribLocation(program, "aPos");
          gl.enableVertexAttribArray(posLoc);
          gl.vertexAttribPointer(posLoc, 2, gl.FLOAT, false, 0, 0);

          uniforms = {
            texA: gl.getUniformLocation(program, "uTexA"),
            texB: gl.getUniformLocation(program, "uTexB"),
            progress: gl.getUniformLocation(program, "uProgress"),
            dir: gl.getUniformLocation(program, "uDir"),
            distortion: gl.getUniformLocation(program, "uDistortion"),
            dispersion: gl.getUniformLocation(program, "uDispersion"),
            shine: gl.getUniformLocation(program, "uShine"),
            aspect: gl.getUniformLocation(program, "uAspect"),
            time: gl.getUniformLocation(program, "uTime"),
          };

          gl.uniform1i(uniforms.texA, 0);
          gl.uniform1i(uniforms.texB, 1);
        }
      }
    }

    function sizeCanvas() {
      if (!useWebGL || !canvas || !gl) return;
      const rect = container.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, opts.maxDpr);
      const w = Math.max(1, Math.round(rect.width * dpr));
      const h = Math.max(1, Math.round(rect.height * dpr));
      if (canvas.width !== w || canvas.height !== h) {
        canvas.width = w;
        canvas.height = h;
      }
      gl.viewport(0, 0, canvas.width, canvas.height);
    }

    function uploadTexture(index, imgEl) {
      if (!useWebGL || !gl || destroyed) return null;
      const side = clamp((canvas.width || 512) * 1.25, 640, 1024);
      const squareCanvas = renderCoverSquare(imgEl, side);

      const tex = gl.createTexture();
      gl.bindTexture(gl.TEXTURE_2D, tex);
      gl.pixelStorei(gl.UNPACK_ALIGNMENT, 1);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, squareCanvas);
      gl.generateMipmap(gl.TEXTURE_2D);
      textures[index] = tex;
      return tex;
    }

    function load(index) {
      const idx = wrapIndex(index);
      if (useWebGL && textures[idx]) return Promise.resolve(textures[idx]);
      if (!useWebGL && imageEls[idx]) return Promise.resolve(imageEls[idx]);

      const url = items[idx]?.url;
      if (!url) return Promise.resolve(null);

      // Reuse already-decoded Image object if cached by URL
      if (decodedByUrl.has(url)) {
        const cachedImg = decodedByUrl.get(url);
        imageEls[idx] = cachedImg;
        if (useWebGL && !textures[idx]) {
          uploadTexture(idx, cachedImg);
        }
        return Promise.resolve(useWebGL ? textures[idx] : cachedImg);
      }

      // Share the in-flight promise so concurrent callers NEVER get premature null
      if (loadingPromises.has(idx)) {
        return loadingPromises.get(idx);
      }

      const promise = new Promise((resolve) => {
        const img = new Image();
        img.decoding = "async";
        let settled = false;

        const finishSuccess = () => {
          if (settled) return;
          settled = true;
          loadingPromises.delete(idx);
          if (destroyed) return resolve(null);
          decodedByUrl.set(url, img);
          imageEls[idx] = img;
          if (useWebGL) {
            if (!textures[idx]) uploadTexture(idx, img);
            if (idx === currentIndex || idx === fromIdx || idx === toIdx) {
              hideLoading();
              fallbackImg.classList.add("is-hidden");
              render();
            }
            resolve(textures[idx]);
          } else {
            if (idx === currentIndex) {
              showFallback(idx);
            }
            resolve(img);
          }
        };

        img.onload = () => {
          if (typeof img.decode === "function") {
            img.decode().catch(() => {}).finally(finishSuccess);
          } else {
            finishSuccess();
          }
        };

        img.onerror = () => {
          if (settled) return;
          settled = true;
          loadingPromises.delete(idx);
          resolve(null);
        };

        img.src = url;
        if (img.complete && img.naturalWidth > 0) {
          if (typeof img.decode === "function") {
            img.decode().catch(() => {}).finally(finishSuccess);
          } else {
            finishSuccess();
          }
        }
      });

      loadingPromises.set(idx, promise);
      return promise;
    }

    function preloadAll() {
      // Load current + immediate neighbors first, then all remaining PNGs immediately in background
      load(currentIndex);
      if (count > 1) load(wrapIndex(currentIndex + 1));
      if (count > 2) load(wrapIndex(currentIndex - 1));
      for (let i = 0; i < count; i += 1) {
        if (i !== currentIndex) load(i);
      }
    }

    function render() {
      if (!useWebGL || !gl || !program || destroyed) return;
      const texA = textures[fromIdx] || textures[currentIndex];
      const texB = textures[toIdx] || texA;
      if (!texA || !texB) return;

      gl.useProgram(program);
      gl.bindVertexArray(vao);

      gl.activeTexture(gl.TEXTURE0);
      gl.bindTexture(gl.TEXTURE_2D, texA);
      gl.activeTexture(gl.TEXTURE1);
      gl.bindTexture(gl.TEXTURE_2D, texB);

      const aspect = canvas.height ? canvas.width / canvas.height : 1;
      gl.uniform1f(uniforms.progress, clamp(progress, 0, 1));
      gl.uniform1f(uniforms.dir, dir);
      gl.uniform1f(uniforms.distortion, opts.distortion);
      gl.uniform1f(uniforms.dispersion, opts.dispersion);
      gl.uniform1f(uniforms.shine, opts.shine);
      gl.uniform1f(uniforms.aspect, aspect);
      gl.uniform1f(uniforms.time, transitionTime);

      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
    }

    function stopRaf() {
      if (frame) {
        window.cancelAnimationFrame(frame);
        frame = 0;
      }
    }

    function tick(ts) {
      if (destroyed) {
        stopRaf();
        return;
      }
      if (animActive) {
        if (!animStartTs) animStartTs = ts;
        const elapsed = ts - animStartTs;
        const rawT = clamp(elapsed / Math.max(80, animDurationMs), 0, 1);
        const eased = animFromProgress === 0 ? easeInOutCubic(rawT) : easeOutCubic(rawT);
        progress = animFromProgress + (animToProgress - animFromProgress) * eased;
        transitionTime = elapsed / 1000;
        render();

        if (rawT >= 1) {
          animActive = false;
          if (animFinishCommit) {
            currentIndex = toIdx;
            fromIdx = toIdx;
            progress = 0;
            dragPendingIdx = null;
          } else {
            toIdx = fromIdx;
            progress = 0;
            dragPendingIdx = null;
          }
          render();
          // Keep neighbors warm in case a texture was still missing
          if (count > 1) load(wrapIndex(currentIndex + 1));
          if (count > 2) load(wrapIndex(currentIndex - 1));
          // Halt rAF completely when settled — zero idle GPU cost while scrolling
          frame = 0;
          return;
        }
        frame = window.requestAnimationFrame(tick);
        return;
      }
      frame = 0;
    }

    function ensureRaf() {
      if (!frame && !destroyed) {
        frame = window.requestAnimationFrame(tick);
      }
    }

    function startTween(targetFrom, targetTo, direction, startP, endP, commit, durMs, silent = false) {
      fromIdx = targetFrom;
      toIdx = targetTo;
      dir = direction;
      animFromProgress = startP;
      animToProgress = endP;
      animFinishCommit = commit;
      animDurationMs = durMs;
      animStartTs = 0;
      animActive = true;
      activeTargetIndex = commit ? targetTo : targetFrom;
      if (commit && !silent) notifyIndex(targetTo);
      ensureRaf();
    }

    function goTo(targetIndex, forcedDir = null, goOpts = {}) {
      const target = wrapIndex(targetIndex);
      const silent = Boolean(goOpts && goOpts.silent);
      if (target === currentIndex && !animActive && !dragging) {
        return;
      }
      if (target === activeTargetIndex && animActive && animFinishCommit) {
        return;
      }

      const token = ++activeToken;
      activeTargetIndex = target;

      if (!useWebGL || reducedQuery.matches) {
        const commitFallback = () => {
          if (destroyed || token !== activeToken) return;
          currentIndex = target;
          fromIdx = target;
          toIdx = target;
          progress = 0;
          showFallback(target);
          if (!silent) notifyIndex(target);
        };
        if (imageEls[target]) {
          commitFallback();
        } else {
          if (!silent) notifyIndex(target);
          load(target).then(commitFallback);
        }
        return;
      }

      const direction = forcedDir !== null ? forcedDir : shortestStep(currentIndex, target);
      if (textures[target]) {
        const startIdx = animActive ? (progress > 0.5 && textures[toIdx] ? toIdx : fromIdx) : currentIndex;
        startTween(startIdx, target, direction, 0, 1, true, opts.duration * 1000, silent);
        return;
      }

      // Target still loading: notify UI immediately so text feels responsive, then swap texture strictly once decoded if token still matches
      if (!silent) notifyIndex(target);
      load(target).then((tex) => {
        if (destroyed || token !== activeToken || !tex) return;
        const startIdx = animActive ? (progress > 0.5 && textures[toIdx] ? toIdx : fromIdx) : currentIndex;
        startTween(startIdx, target, direction, 0, 1, true, opts.duration * 1000, true);
      });
    }

    function go(step) {
      const s = step >= 0 ? 1 : -1;
      const target = wrapIndex(activeTargetIndex + s);
      if (target === activeTargetIndex && !opts.loop) return;
      goTo(target, s);
    }

    // Pointer drag/swipe + click handling
    function onPointerDown(evt) {
      if (evt.pointerType === "mouse" && evt.button !== 0) return;
      if (count <= 1) return;

      dragging = true;
      pointerId = evt.pointerId;
      startX = evt.clientX;
      startY = evt.clientY;
      lastX = evt.clientX;
      lastTs = performance.now();
      velocityX = 0;
      movedMax = 0;
      lockedHorizontal = false;
      dragPendingIdx = null;
      animActive = false;
      container.classList.add("is-dragging");
      try {
        container.setPointerCapture(pointerId);
      } catch {}
    }

    function onPointerMove(evt) {
      if (!dragging || evt.pointerId !== pointerId) return;
      const dx = evt.clientX - startX;
      const dy = evt.clientY - startY;
      const dist = Math.hypot(dx, dy);
      movedMax = Math.max(movedMax, dist);

      if (!lockedHorizontal) {
        if (dist < 6) return;
        // Let vertical gestures pass through cleanly to page scroll
        if (Math.abs(dy) > Math.abs(dx) * 1.15) {
          dragging = false;
          container.classList.remove("is-dragging");
          try {
            container.releasePointerCapture(pointerId);
          } catch {}
          pointerId = null;
          return;
        }
        lockedHorizontal = true;
      }

      const now = performance.now();
      const dt = Math.max(1, now - lastTs);
      velocityX = (evt.clientX - lastX) / dt;
      lastX = evt.clientX;
      lastTs = now;

      if (!useWebGL || reducedQuery.matches) return;

      const width = Math.max(180, container.clientWidth || 320);
      const nextDir = dx < 0 ? 1 : -1;
      const candidateIdx = wrapIndex(currentIndex + nextDir);
      if (candidateIdx === currentIndex && !opts.loop) return;

      if (dragPendingIdx !== candidateIdx) {
        dragPendingIdx = candidateIdx;
        fromIdx = currentIndex;
        toIdx = candidateIdx;
        dir = nextDir;
        load(candidateIdx);
      }

      progress = clamp((Math.abs(dx) * opts.dragSensitivity) / width, 0, 0.99);
      transitionTime = progress * 0.8;
      render();
    }

    function onPointerUp(evt, cancelled = false) {
      if (!dragging || (evt && evt.pointerId !== pointerId)) return;
      dragging = false;
      container.classList.remove("is-dragging");
      try {
        if (pointerId !== null) container.releasePointerCapture(pointerId);
      } catch {}
      pointerId = null;

      if (cancelled) {
        if (dragPendingIdx !== null && useWebGL) {
          startTween(fromIdx, toIdx, dir, progress, 0, false, 280);
        }
        return;
      }

      // Quick click / tap (< 6px movement) advances to next meme + spark
      if (movedMax < 6) {
        if (opts.onClickSpark && evt) {
          opts.onClickSpark(evt.clientX, evt.clientY);
        }
        go(1);
        return;
      }

      if (!useWebGL || reducedQuery.matches) {
        const dx = (evt?.clientX ?? startX) - startX;
        if (Math.abs(dx) > 42) go(dx < 0 ? 1 : -1);
        return;
      }

      if (dragPendingIdx === null) return;

      const shouldCommit = progress > 0.24 || Math.abs(velocityX) > 0.42;
      if (shouldCommit) {
        const target = toIdx;
        const startFrom = fromIdx;
        const startDir = dir;
        const startP = progress;
        const remDur = Math.max(220, (1 - startP) * opts.duration * 680);
        if (textures[target]) {
          activeToken += 1;
          startTween(startFrom, target, startDir, startP, 1, true, remDur);
        } else {
          const token = ++activeToken;
          activeTargetIndex = target;
          notifyIndex(target);
          load(target).then((tex) => {
            if (destroyed || token !== activeToken || !tex) return;
            startTween(startFrom, target, startDir, startP, 1, true, remDur, true);
          });
        }
      } else {
        activeToken += 1;
        const remDur = Math.max(180, progress * 420);
        startTween(fromIdx, toIdx, dir, progress, 0, false, remDur);
      }
    }

    function onKeyDown(evt) {
      if (evt.key === "ArrowRight") {
        evt.preventDefault();
        go(1);
      } else if (evt.key === "ArrowLeft") {
        evt.preventDefault();
        go(-1);
      } else if (evt.key === "Enter" || evt.key === " ") {
        evt.preventDefault();
        if (opts.onClickSpark) {
          const r = container.getBoundingClientRect();
          opts.onClickSpark(r.left + r.width / 2, r.top + r.height / 2);
        }
        go(1);
      }
    }

    container.addEventListener("pointerdown", onPointerDown);
    container.addEventListener("pointermove", onPointerMove);
    container.addEventListener("pointerup", (e) => onPointerUp(e, false));
    container.addEventListener("pointercancel", (e) => onPointerUp(e, true));
    container.addEventListener("keydown", onKeyDown);

    // ResizeObserver for crisp DPR sizing
    let resizeObs = null;
    if (useWebGL) {
      sizeCanvas();
      if (typeof ResizeObserver === "function") {
        resizeObs = new ResizeObserver(() => {
          sizeCanvas();
          render();
        });
        resizeObs.observe(container);
      }
    }

    // Show initial fallback immediately and preload/decode ALL memes in background right away
    showFallback(currentIndex);
    preloadAll();

    function destroy() {
      destroyed = true;
      stopRaf();
      if (resizeObs) resizeObs.disconnect();
      container.removeEventListener("pointerdown", onPointerDown);
      container.removeEventListener("pointermove", onPointerMove);
      container.removeEventListener("keydown", onKeyDown);
      if (useWebGL && gl) {
        textures.forEach((tex) => {
          if (tex) gl.deleteTexture(tex);
        });
        if (vbo) gl.deleteBuffer(vbo);
        if (vao) gl.deleteVertexArray(vao);
        if (program) gl.deleteProgram(program);
      }
      textures = [];
      imageEls = [];
    }

    return { go, goTo, destroy };
  }

  window.LiquidDrag = { mount };
})();
