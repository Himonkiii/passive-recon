/*
 * Faithful 1:1 vanilla JS + GSAP (ScrollTrigger) port of React Bits <ScrollReveal />
 * Safe DOM construction (createElement + textContent only; never innerHTML).
 * Exact helpers: SCRUB_SPAN = 0.5, RISE_MASK, clampToScroll(), clamp01, smooth, easeOut, easeBack, glowAt, paintPiece().
 * Text remains completely visible at normal opacity if GSAP/ScrollTrigger fail to load.
 */
(() => {
  "use strict";

  const SCRUB_SPAN = 0.5;
  const RISE_MASK = "inset(-1em -1em -0.15em -1em)";

  const clamp01 = (v) => (v < 0 ? 0 : v > 1 ? 1 : v);
  const clampToScroll = (marker) => {
    const raw = String(marker || "bottom bottom").trim();
    if (/^clamp\(/i.test(raw)) return raw;
    return `clamp(${raw})`;
  };
  const smooth = (t) => {
    const p = clamp01(t);
    return p * p * (3 - 2 * p);
  };
  const easeOut = (t) => {
    const p = clamp01(t);
    return 1 - Math.pow(1 - p, 3);
  };
  const easeBack = (t) => {
    const p = clamp01(t);
    const c1 = 1.70158;
    const c3 = c1 + 1;
    return 1 + c3 * Math.pow(p - 1, 3) + c1 * Math.pow(p - 1, 2);
  };
  const glowAt = (t) => Math.sin(clamp01(t) * Math.PI);

  function paintPiece(piece, t, look) {
    const p = clamp01(t);
    const s = smooth(p);
    const e = easeOut(p);

    const baseOpacity = Number.isFinite(look.baseOpacity) ? look.baseOpacity : 0.1;
    const opacity = baseOpacity + (1 - baseOpacity) * s;
    piece.style.opacity = opacity.toFixed(4);

    if (look.enableBlur && look.blurStrength > 0 && p < 0.98) {
      const blur = look.blurStrength * (1 - s);
      piece.style.filter = blur > 0.08 ? `blur(${blur.toFixed(2)}px)` : "";
    } else if (piece.style.filter) {
      piece.style.filter = "";
    }

    const offset = Number.isFinite(look.baseOffset) ? look.baseOffset : 0;
    switch (look.effect) {
      case "rise": {
        const y = (1 - e) * (offset || 22);
        piece.style.transform = y > 0.05 ? `translate3d(0, ${y.toFixed(2)}px, 0)` : "";
        break;
      }
      case "flip": {
        const deg = (1 - e) * -78;
        const y = (1 - e) * (offset || 8);
        piece.style.transform =
          p >= 0.999
            ? ""
            : `perspective(600px) rotateX(${deg.toFixed(2)}deg) translate3d(0, ${y.toFixed(2)}px, 0)`;
        break;
      }
      case "scale": {
        const sc = 0.78 + 0.22 * easeBack(p);
        const y = (1 - e) * offset;
        piece.style.transform =
          p >= 0.999
            ? ""
            : `translate3d(0, ${y.toFixed(2)}px, 0) scale(${sc.toFixed(4)})`;
        break;
      }
      case "fade":
      default: {
        const y = (1 - e) * offset;
        piece.style.transform = Math.abs(y) > 0.05 ? `translate3d(0, ${y.toFixed(2)}px, 0)` : "";
        break;
      }
    }

    if (look.highlightColor) {
      const pct = Math.round(glowAt(p) * 85);
      piece.style.color =
        pct > 1
          ? `color-mix(in srgb, ${look.highlightColor} ${pct}%, currentColor)`
          : "";
    } else {
      piece.style.color = "";
    }
  }

  function resetPieceStyles(piece) {
    piece.style.opacity = "";
    piece.style.filter = "";
    piece.style.transform = "";
    piece.style.color = "";
    if (piece.parentElement) {
      piece.parentElement.style.clipPath = "";
    }
  }

  function parseBool(value, fallback) {
    if (value === undefined || value === null || value === "") return fallback;
    return String(value).toLowerCase() !== "false";
  }

  function parseNum(value, fallback) {
    if (value === undefined || value === null || value === "") return fallback;
    const n = Number(value);
    return Number.isFinite(n) ? n : fallback;
  }

  function readOptions(el) {
    const ds = el.dataset;
    return {
      mode: ds.srMode === "enter" ? "enter" : "scrub",
      split: ds.srSplit === "chars" || ds.srSplit === "lines" ? ds.srSplit : "words",
      effect:
        ds.srEffect === "rise" || ds.srEffect === "flip" || ds.srEffect === "scale"
          ? ds.srEffect
          : "fade",
      stagger: parseNum(ds.srStagger, 0.05),
      duration: parseNum(ds.srDuration, 0.8),
      smoothing: parseNum(ds.srSmoothing, 0),
      baseOpacity: parseNum(ds.srBaseOpacity, 0.1),
      baseRotation: parseNum(ds.srBaseRotation, 3),
      baseOffset: parseNum(ds.srBaseOffset, 0),
      enableBlur: parseBool(ds.srBlur, true),
      blurStrength: parseNum(ds.srBlurStrength, 4),
      highlightColor: ds.srHighlight ? String(ds.srHighlight).trim() : "",
      rotationEnd: ds.srRotationEnd || "bottom bottom",
      wordEnd: ds.srWordEnd || "bottom bottom",
    };
  }

  function clearChildren(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function groupIntoLines(container, wordPieces, opts) {
    if (wordPieces.length === 0) return [];
    const groups = [];
    let currentTop = null;
    let currentWords = [];

    for (const piece of wordPieces) {
      const top = Math.round(piece.parentElement.offsetTop);
      if (currentTop === null || Math.abs(top - currentTop) <= 4) {
        currentTop = top;
        currentWords.push(piece.textContent);
      } else {
        groups.push(currentWords.join(" "));
        currentTop = top;
        currentWords = [piece.textContent];
      }
    }
    if (currentWords.length > 0) groups.push(currentWords.join(" "));

    clearChildren(container);
    const linePieces = [];
    for (const lineText of groups) {
      const lineWrap = document.createElement("span");
      lineWrap.className = "scroll-reveal-line";
      if (opts.effect === "rise") lineWrap.style.clipPath = RISE_MASK;
      const piece = document.createElement("span");
      piece.className = "scroll-reveal-piece";
      piece.textContent = lineText;
      lineWrap.appendChild(piece);
      container.appendChild(lineWrap);
      linePieces.push(piece);
    }
    return linePieces;
  }

  function buildSplit(container, rawText, opts) {
    clearChildren(container);
    const pieces = [];
    const tokens = rawText.split(/(\s+)/);

    if (opts.split === "chars") {
      for (const token of tokens) {
        if (!token) continue;
        if (/^\s+$/.test(token)) {
          container.appendChild(document.createTextNode(" "));
          continue;
        }
        const wordSpan = document.createElement("span");
        wordSpan.className = "scroll-reveal-word";
        if (opts.effect === "rise") wordSpan.style.clipPath = RISE_MASK;
        for (const ch of token) {
          const piece = document.createElement("span");
          piece.className = "scroll-reveal-piece";
          piece.textContent = ch;
          wordSpan.appendChild(piece);
          pieces.push(piece);
        }
        container.appendChild(wordSpan);
      }
      return pieces;
    }

    for (const token of tokens) {
      if (!token) continue;
      if (/^\s+$/.test(token)) {
        container.appendChild(document.createTextNode(" "));
        continue;
      }
      const wordWrap = document.createElement("span");
      wordWrap.className = "scroll-reveal-word";
      if (opts.effect === "rise") wordWrap.style.clipPath = RISE_MASK;

      const piece = document.createElement("span");
      piece.className = "scroll-reveal-piece";
      piece.textContent = token;
      wordWrap.appendChild(piece);
      container.appendChild(wordWrap);
      pieces.push(piece);
    }

    if (opts.split === "lines") {
      return groupIntoLines(container, pieces, opts);
    }

    return pieces;
  }

  let matchMediaCtx = null;

  function ensureRegistered() {
    if (typeof window.gsap === "undefined" || typeof window.ScrollTrigger === "undefined") {
      return false;
    }
    window.gsap.registerPlugin(window.ScrollTrigger);
    return true;
  }

  function setupElement(el, gsap, ScrollTrigger) {
    if (el.dataset.srInitialized === "true") return () => {};

    const rawText = (el.textContent || "").replace(/\s+/g, " ").trim();
    if (!rawText) return () => {};

    const opts = readOptions(el);
    el.dataset.srInitialized = "true";
    el.classList.add("scroll-reveal");
    el.setAttribute("aria-label", rawText);

    const textWrap = document.createElement("span");
    textWrap.className = "scroll-reveal-text";
    textWrap.setAttribute("aria-hidden", "true");

    clearChildren(el);
    el.appendChild(textWrap);

    const look = {
      effect: opts.effect,
      baseOpacity: opts.baseOpacity,
      enableBlur: opts.enableBlur,
      blurStrength: opts.blurStrength,
      baseOffset: opts.baseOffset,
      highlightColor: opts.highlightColor,
    };

    let pieces = buildSplit(textWrap, rawText, opts);
    let activeTriggers = [];
    let activeTweens = [];

    const clearAnimations = () => {
      for (const st of activeTriggers) st.kill();
      for (const tw of activeTweens) tw.kill();
      activeTriggers = [];
      activeTweens = [];
    };

    const bindAnimations = () => {
      clearAnimations();
      const count = pieces.length;
      if (count === 0) return;

      for (let i = 0; i < count; i += 1) {
        paintPiece(pieces[i], 0, look);
      }

      if (opts.mode === "scrub") {
        const clampedRotEnd = clampToScroll(opts.rotationEnd);
        const clampedWordEnd = clampToScroll(opts.wordEnd);

        const scrubSetting =
          window.__lenis || opts.smoothing <= 0 ? true : opts.smoothing;

        if (opts.baseRotation !== 0) {
          gsap.set(el, { transformOrigin: "0% 50%", rotate: opts.baseRotation });
          const rotTween = gsap.to(el, {
            rotate: 0,
            ease: "none",
            scrollTrigger: {
              trigger: el,
              start: "top 92%",
              end: clampedRotEnd,
              scrub: scrubSetting,
            },
          });
          activeTweens.push(rotTween);
          if (rotTween.scrollTrigger) activeTriggers.push(rotTween.scrollTrigger);
        }

        const proxy = { progress: 0 };
        const renderProgress = () => {
          const prog = clamp01(proxy.progress);
          for (let i = 0; i < count; i += 1) {
            const start = count === 1 ? 0 : (i / count) * (1 - SCRUB_SPAN);
            const t = clamp01((prog - start) / SCRUB_SPAN);
            paintPiece(pieces[i], t, look);
          }
        };

        renderProgress();
        const st = ScrollTrigger.create({
          trigger: el,
          start: "top 92%",
          end: clampedWordEnd,
          scrub: scrubSetting,
          onUpdate: (self) => {
            proxy.progress = self.progress;
            renderProgress();
          },
          onRefresh: (self) => {
            proxy.progress = self.progress;
            renderProgress();
          },
        });
        activeTriggers.push(st);
      } else {
        if (opts.baseRotation !== 0) {
          gsap.set(el, { transformOrigin: "0% 50%", rotate: opts.baseRotation });
        }

        const playEnter = () => {
          if (opts.baseRotation !== 0) {
            const rotTw = gsap.to(el, {
              rotate: 0,
              duration: opts.duration,
              ease: "power3.out",
            });
            activeTweens.push(rotTw);
          }

          pieces.forEach((piece, idx) => {
            const state = { t: 0 };
            const tw = gsap.to(state, {
              t: 1,
              duration: opts.duration,
              delay: idx * opts.stagger,
              ease: "power2.out",
              onUpdate: () => paintPiece(piece, state.t, look),
              onComplete: () => {
                paintPiece(piece, 1, look);
                piece.style.willChange = "auto";
                piece.style.filter = "";
                if (piece.parentElement && opts.effect === "rise") {
                  piece.parentElement.style.clipPath = "";
                }
              },
            });
            activeTweens.push(tw);
          });
        };

        const rect = el.getBoundingClientRect();
        if (rect.top < window.innerHeight * 0.96 && rect.bottom > 0) {
          playEnter();
        } else {
          const st = ScrollTrigger.create({
            trigger: el,
            start: "top 92%",
            once: true,
            onEnter: playEnter,
          });
          activeTriggers.push(st);
        }
      }
    };

    bindAnimations();

    let ro = null;
    if (opts.split === "lines" && typeof ResizeObserver !== "undefined") {
      let lastWidth = Math.round(el.getBoundingClientRect().width);
      let resizeRaf = 0;
      ro = new ResizeObserver((entries) => {
        const nextWidth = Math.round(entries[0]?.contentRect?.width || 0);
        if (!nextWidth || Math.abs(nextWidth - lastWidth) < 4) return;
        lastWidth = nextWidth;
        if (resizeRaf) cancelAnimationFrame(resizeRaf);
        resizeRaf = requestAnimationFrame(() => {
          pieces = buildSplit(textWrap, rawText, opts);
          bindAnimations();
          ScrollTrigger.refresh();
        });
      });
      ro.observe(el);
    }

    // Cleanup restores inline styles cleanly when matchMedia reverts
    return () => {
      clearAnimations();
      if (ro) ro.disconnect();
      pieces.forEach(resetPieceStyles);
      el.style.transform = "";
      el.style.rotate = "";
      el.style.transformOrigin = "";
      el.dataset.srInitialized = "false";
    };
  }

  window.initScrollReveal = function initScrollReveal(root = document) {
    if (!ensureRegistered()) return;

    const gsap = window.gsap;
    const ScrollTrigger = window.ScrollTrigger;
    const targets = [];
    if (root.matches && root.matches("[data-scroll-reveal]")) {
      targets.push(root);
    }
    if (typeof root.querySelectorAll === "function") {
      targets.push(...root.querySelectorAll("[data-scroll-reveal]"));
    }
    if (targets.length === 0) return;

    if (!matchMediaCtx) {
      matchMediaCtx = gsap.matchMedia();
    }

    matchMediaCtx.add("(prefers-reduced-motion: no-preference)", () => {
      const cleanups = targets.map((el) => setupElement(el, gsap, ScrollTrigger));
      return () => {
        cleanups.forEach((fn) => fn());
      };
    });
  };

  window.refreshScrollReveal = function refreshScrollReveal() {
    if (typeof window.ScrollTrigger !== "undefined") {
      window.ScrollTrigger.refresh();
    }
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => window.initScrollReveal(document));
  } else {
    window.initScrollReveal(document);
  }
})();
