/*
 * Faithful vanilla JS port of React Bits <CardNav />
 * Spring physics: k = 160 * speed^2, zeta = open ? 1 - 0.68 * bounce : 1, 240Hz sub-steps.
 * Pure DOM API (createElement/createElementNS + textContent; zero innerHTML).
 */
(() => {
  "use strict";

  const SUB_DT = 1 / 240;
  const SVG_NS = "http://www.w3.org/2000/svg";
  const reducedQuery = window.matchMedia("(prefers-reduced-motion: reduce)");

  function createArrowIcon() {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");

    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("d", "M7 17L17 7M9 7h8v8");
    svg.appendChild(path);
    return svg;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function mount(hostEl, options = {}) {
    if (!hostEl) return null;

    const opts = {
      brandText: options.brandText || "PassiveRecon",
      brandHref: options.brandHref || "/",
      ctaLabel: options.ctaLabel || "Check Website",
      ctaHref: options.ctaHref || null,
      onCtaClick: typeof options.onCtaClick === "function" ? options.onCtaClick : null,
      cards: Array.isArray(options.cards) ? options.cards : [],
      cardEffect: ["rise", "unfold", "fade"].includes(options.cardEffect) ? options.cardEffect : "rise",
      accentColor: options.accentColor || "#60a5fa",
      maxWidth: options.maxWidth || 1280,
      speed: options.speed || 1,
      bounce: typeof options.bounce === "number" ? options.bounce : 0.25,
      narrowWidth: options.narrowWidth || 560,
    };

    hostEl.classList.add("card-nav-sticky-host");
    clearNode(hostEl);

    const wrap = document.createElement("div");
    wrap.className = "card-nav-wrap";
    wrap.style.setProperty("--cn-max-width", `${opts.maxWidth}px`);
    wrap.style.setProperty("--cn-accent", opts.accentColor);

    const nav = document.createElement("nav");
    nav.className = "card-nav";
    nav.setAttribute("data-effect", opts.cardEffect);
    nav.setAttribute("aria-label", "Primary navigation");
    if (!reducedQuery.matches) {
      nav.classList.add("cn-intro");
    }

    // Top Bar
    const topBar = document.createElement("div");
    topBar.className = "cn-top-bar";

    const menuBtn = document.createElement("button");
    menuBtn.type = "button";
    menuBtn.className = "cn-menu-btn";
    menuBtn.setAttribute("aria-expanded", "false");
    menuBtn.setAttribute("aria-label", "Toggle navigation menu");

    const burger = document.createElement("span");
    burger.className = "cn-burger";
    burger.setAttribute("aria-hidden", "true");
    burger.appendChild(document.createElement("span"));
    burger.appendChild(document.createElement("span"));

    const wordRoll = document.createElement("span");
    wordRoll.className = "cn-word-roll";
    wordRoll.setAttribute("aria-hidden", "true");
    const wordMenu = document.createElement("span");
    wordMenu.className = "cn-word-menu";
    wordMenu.textContent = "Menu";
    const wordClose = document.createElement("span");
    wordClose.className = "cn-word-close";
    wordClose.textContent = "Close";
    wordRoll.appendChild(wordMenu);
    wordRoll.appendChild(wordClose);

    menuBtn.appendChild(burger);
    menuBtn.appendChild(wordRoll);

    const brand = document.createElement("a");
    brand.className = "cn-brand";
    brand.href = opts.brandHref;
    const brandLabel = document.createElement("span");
    brandLabel.textContent = opts.brandText;
    brand.appendChild(brandLabel);

    let cta;
    if (opts.ctaHref) {
      cta = document.createElement("a");
      cta.href = opts.ctaHref;
    } else {
      cta = document.createElement("button");
      cta.type = "button";
    }
    cta.className = "cn-cta glare-hover";
    cta.textContent = opts.ctaLabel;
    if (opts.onCtaClick) {
      cta.addEventListener("click", (evt) => {
        close();
        opts.onCtaClick(evt);
      });
    }

    const ctaMagnet = document.createElement("span");
    ctaMagnet.style.justifySelf = "end";
    ctaMagnet.style.display = "inline-flex";
    ctaMagnet.setAttribute("data-magnet", "");
    ctaMagnet.setAttribute("data-magnet-padding", "56");
    ctaMagnet.setAttribute("data-magnet-strength", "3");
    ctaMagnet.setAttribute("data-magnet-max-offset", "10");
    ctaMagnet.setAttribute("data-magnet-exclusive", "true");
    ctaMagnet.appendChild(cta);

    topBar.appendChild(menuBtn);
    topBar.appendChild(brand);
    topBar.appendChild(ctaMagnet);

    // Tray & Cards
    const tray = document.createElement("div");
    tray.className = "cn-tray";
    tray.setAttribute("aria-hidden", "true");

    const trayInner = document.createElement("div");
    trayInner.className = "cn-tray-inner";

    function buildCards(cardsData) {
      clearNode(trayInner);
      cardsData.forEach((card, idx) => {
        const cardEl = document.createElement("div");
        cardEl.className = "cn-card";
        cardEl.style.setProperty("--cn-delay", `${idx * 45}ms`);

        const title = document.createElement("div");
        title.className = "cn-card-label";
        title.textContent = card.label || "";
        cardEl.appendChild(title);

        const linksWrap = document.createElement("div");
        linksWrap.className = "cn-links";

        (card.links || []).forEach((lnk) => {
          const a = document.createElement("a");
          a.className = "cn-link";
          a.href = lnk.href || "#";
          if (lnk.id) a.id = lnk.id;
          if (lnk.ariaLabel) a.setAttribute("aria-label", lnk.ariaLabel);
          if (lnk.download) a.setAttribute("download", "");
          if (lnk.external || /^https?:\/\//i.test(String(lnk.href || ""))) {
            a.target = "_blank";
            a.rel = "noopener noreferrer";
          }

          const span = document.createElement("span");
          span.textContent = lnk.label || "";
          const swap = document.createElement("span");
          swap.className = "cn-arrow-swap";
          swap.appendChild(createArrowIcon());
          swap.appendChild(createArrowIcon());

          a.appendChild(span);
          a.appendChild(swap);

          a.addEventListener("click", () => {
            if (typeof lnk.onClick === "function") lnk.onClick();
            close();
          });
          linksWrap.appendChild(a);
        });

        cardEl.appendChild(linksWrap);
        trayInner.appendChild(cardEl);
      });
    }

    buildCards(opts.cards);
    tray.appendChild(trayInner);
    nav.appendChild(topBar);
    nav.appendChild(tray);
    wrap.appendChild(nav);
    hostEl.appendChild(wrap);

    // Spring height physics state
    let isOpen = false;
    let currentH = 0;
    let velocity = 0;
    let targetH = 0;
    let rafId = 0;
    let lastTime = 0;
    let accumulator = 0;

    function measureTarget() {
      return isOpen ? trayInner.scrollHeight : 0;
    }

    function stepPhysics(now) {
      if (!lastTime) lastTime = now;
      const frameDt = Math.min(0.05, Math.max(0, (now - lastTime) / 1000));
      lastTime = now;
      accumulator += frameDt;

      const k = 160 * opts.speed * opts.speed;
      const zeta = isOpen ? Math.max(0.2, 1 - 0.68 * opts.bounce) : 1;
      const c = 2 * Math.sqrt(k) * zeta;

      while (accumulator >= SUB_DT) {
        const force = -k * (currentH - targetH) - c * velocity;
        velocity += force * SUB_DT;
        currentH += velocity * SUB_DT;
        accumulator -= SUB_DT;
      }

      const clampedH = Math.max(0, currentH);
      tray.style.height = `${clampedH.toFixed(2)}px`;

      if (Math.abs(currentH - targetH) < 0.25 && Math.abs(velocity) < 0.5) {
        currentH = targetH;
        velocity = 0;
        tray.style.height = isOpen ? `${targetH}px` : "0px";
        rafId = 0;
        lastTime = 0;
        accumulator = 0;
        return;
      }

      rafId = requestAnimationFrame(stepPhysics);
    }

    function startSpring() {
      targetH = measureTarget();
      if (reducedQuery.matches) {
        currentH = targetH;
        velocity = 0;
        tray.style.height = `${targetH}px`;
        return;
      }
      if (!rafId) {
        lastTime = 0;
        accumulator = 0;
        rafId = requestAnimationFrame(stepPhysics);
      }
    }

    function open() {
      if (isOpen) return;
      isOpen = true;
      nav.classList.add("is-open");
      menuBtn.setAttribute("aria-expanded", "true");
      tray.setAttribute("aria-hidden", "false");
      startSpring();
    }

    function close() {
      if (!isOpen) return;
      isOpen = false;
      nav.classList.remove("is-open");
      menuBtn.setAttribute("aria-expanded", "false");
      tray.setAttribute("aria-hidden", "true");
      startSpring();
    }

    function toggle() {
      if (isOpen) close();
      else open();
    }

    const onMenuClick = (evt) => {
      evt.stopPropagation();
      toggle();
    };
    const onDocClick = (evt) => {
      if (isOpen && !wrap.contains(evt.target)) close();
    };
    const onKeyDown = (evt) => {
      if (evt.key === "Escape" && isOpen) {
        close();
        menuBtn.focus();
      }
    };

    menuBtn.addEventListener("click", onMenuClick);
    document.addEventListener("click", onDocClick);
    document.addEventListener("keydown", onKeyDown);

    // Narrow mode ResizeObserver (< 560px)
    let ro = null;
    if (typeof ResizeObserver !== "undefined") {
      ro = new ResizeObserver((entries) => {
        const w = entries[0]?.contentRect?.width || wrap.getBoundingClientRect().width;
        nav.classList.toggle("is-narrow", w < opts.narrowWidth);
        if (isOpen) startSpring();
      });
      ro.observe(wrap);
    }

    return {
      open,
      close,
      toggle,
      updateCards(nextCards) {
        buildCards(nextCards);
        if (isOpen) startSpring();
      },
      destroy() {
        if (rafId) cancelAnimationFrame(rafId);
        if (ro) ro.disconnect();
        menuBtn.removeEventListener("click", onMenuClick);
        document.removeEventListener("click", onDocClick);
        document.removeEventListener("keydown", onKeyDown);
        clearNode(hostEl);
      },
    };
  }

  window.CardNav = { mount };
})();
