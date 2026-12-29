/*
 * Snappy Lenis v1 smooth scrolling synced with GSAP + ScrollTrigger.
 * Exposes window.__isScrolling (cleared 140ms after scroll settles) so hover physics
 * engines can skip expensive DOM reads during active scrolling.
 */
(() => {
  "use strict";

  const reducedQuery = window.matchMedia("(prefers-reduced-motion: reduce)");

  window.__isScrolling = false;
  let scrollIdleTimer = 0;

  function markScrolling() {
    window.__isScrolling = true;
    if (scrollIdleTimer) clearTimeout(scrollIdleTimer);
    scrollIdleTimer = setTimeout(() => {
      scrollIdleTimer = 0;
      window.__isScrolling = false;
      window.dispatchEvent(new Event("smoothscroll:idle"));
    }, 140);
  }

  function initSmoothScroll() {
    // Always track native wheel/scroll idle state even if Lenis is skipped
    window.addEventListener("scroll", markScrolling, { passive: true });

    if (reducedQuery.matches || typeof window.Lenis === "undefined") {
      return null;
    }

    const lenis = new window.Lenis({
      lerp: 0.14,
      smoothWheel: true,
      wheelMultiplier: 1.1,
      touchMultiplier: 1.5,
    });

    window.__lenis = lenis;
    document.documentElement.classList.add("lenis", "lenis-active");

    lenis.on("scroll", () => {
      markScrolling();
      if (typeof window.ScrollTrigger !== "undefined") {
        window.ScrollTrigger.update();
      }
    });

    if (typeof window.gsap !== "undefined" && typeof window.ScrollTrigger !== "undefined") {
      window.gsap.registerPlugin(window.ScrollTrigger);
      window.gsap.ticker.add((time) => {
        lenis.raf(time * 1000);
      });
      window.gsap.ticker.lagSmoothing(0);
      requestAnimationFrame(() => window.ScrollTrigger.refresh());
    } else {
      const raf = (time) => {
        lenis.raf(time);
        requestAnimationFrame(raf);
      };
      requestAnimationFrame(raf);
    }

    document.addEventListener("click", (evt) => {
      const link = evt.target && typeof evt.target.closest === "function"
        ? evt.target.closest('a[href^="#"], a[href^="/#"]')
        : null;
      if (!link) return;
      const href = link.getAttribute("href") || "";
      const hashIdx = href.indexOf("#");
      if (hashIdx === -1) return;
      const pathPart = href.slice(0, hashIdx);
      if (pathPart && pathPart !== window.location.pathname) return;
      const hash = href.slice(hashIdx);
      if (hash.length <= 1) return;
      const target = document.querySelector(hash);
      if (!target) return;

      evt.preventDefault();
      lenis.scrollTo(target, { offset: -88, duration: 0.85 });
    });

    return lenis;
  }

  window.SmoothScroll = {
    stop() {
      if (window.__lenis && typeof window.__lenis.stop === "function") {
        window.__lenis.stop();
      }
    },
    start() {
      if (window.__lenis && typeof window.__lenis.start === "function") {
        window.__lenis.start();
      }
    },
    scrollTo(target, opts = {}) {
      if (window.__lenis && typeof window.__lenis.scrollTo === "function") {
        window.__lenis.scrollTo(target, { offset: -88, duration: 0.85, ...opts });
      } else if (target && typeof target.scrollIntoView === "function") {
        target.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    },
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initSmoothScroll);
  } else {
    initSmoothScroll();
  }
})();
