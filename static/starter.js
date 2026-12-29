(() => {
  "use strict";

  const state = {
    scans: [],
    selectedIds: new Set(),
  };

  const el = (id) => document.getElementById(id);

  function escapeHtml(value) {
    return String(value ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function formatRelative(iso) {
    if (!iso) return "—";
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return String(iso);
    const sec = Math.round((Date.now() - date.getTime()) / 1000);
    if (sec < 10) return "just now";
    if (sec < 60) return `${sec}s ago`;
    const min = Math.round(sec / 60);
    if (min < 60) return `${min}m ago`;
    const hr = Math.round(min / 60);
    if (hr < 24) return `${hr}h ago`;
    const days = Math.round(hr / 24);
    if (days < 30) return `${days}d ago`;
    return date.toISOString().slice(0, 10);
  }

  function formatUtcTitle(iso) {
    if (!iso) return "";
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return String(iso);
    return date.toISOString().replace("T", " ").slice(0, 19) + " UTC";
  }

  function normalizeDomainInput(raw) {
    let val = String(raw || "").trim().toLowerCase();
    val = val.replace(/^https?:\/\//, "").split(/[/?#]/)[0];
    if (val.endsWith(".")) val = val.slice(0, -1);
    return val;
  }

  function showError(msg) {
    const err = el("starter-error");
    err.textContent = msg;
    err.classList.remove("hidden");
  }

  function clearError() {
    const err = el("starter-error");
    err.textContent = "";
    err.classList.add("hidden");
  }

  function sparkFromEl(target, overrides) {
    if (!window.ClickSpark || typeof window.ClickSpark.spark !== "function" || !target) return;
    const rect = target.getBoundingClientRect();
    window.ClickSpark.spark(rect.left + rect.width / 2, rect.top + rect.height / 2, overrides);
  }

  function goToReport(domain, force, triggerEl = null, activeScan = false) {
    const cleaned = normalizeDomainInput(domain);
    if (!cleaned || !cleaned.includes(".") || /\s/.test(cleaned)) {
      showError("Please enter a valid domain name like nmap.org or python.org.");
      el("starter-domain").focus();
      return;
    }
    clearError();
    if (reconController && typeof reconController.setSubmitted === "function") {
      reconController.setSubmitted();
    }
    if (triggerEl) {
      sparkFromEl(triggerEl, { shape: "streak", ring: true, sparkCount: 10, sparkRadius: 34 });
    }
    const params = new URLSearchParams({ domain: cleaned });
    if (force) params.set("force", "true");
    if (activeScan) params.set("active", "true");
    // Reset single-use checkbox immediately before leaving Page 1
    const activeBoxEl = el("starter-active-scan");
    if (activeBoxEl) activeBoxEl.checked = false;
    // Brief pause so the click spark + locked-in meme register visually before navigation
    setTimeout(() => {
      window.location.href = `/report?${params.toString()}`;
    }, 180);
  }

  // ---------- Recon Companion Card (State-Reactive + Click-to-Cycle) ----------
  const RECON_MEMES = [
    { key: "polite", label: "MOOD // PASSIVE", caption: "Politely reading public records." },
    { key: "stare", label: "MOOD // WATCHING", caption: "Staring directly at your DNS records." },
    { key: "sus", label: "MOOD // AUTHORIZED?", caption: "Active port scan? You have permission, right?" },
    { key: "point", label: "MOOD // LOCKED IN", caption: "Hey—you left port 22 open." },
    { key: "goofy", label: "MOOD // WAIT A SEC", caption: "Wait, is that an exposed staging server?" },
    { key: "milk-cat", label: "MOOD // OVERWHELMED", caption: "Drowning in 185 unverified Shodan CVEs." },
    { key: "stoic-dog", label: "MOOD // JUDGING", caption: "Calmly judging missing DMARC records." },
    { key: "smug-corgi", label: "MOOD // RESPECT", caption: "6/6 security headers? Respect." },
    { key: "grin-dog", label: "MOOD // CLEAN", caption: "Fresh scan returned zero exposed ports." },
    { key: "propeller-dog", label: "MOOD // VIBING", caption: "Just here for passive OSINT vibes." },
  ];

  let reconController = null;

  function initReconCompanion(input, activeBox) {
    const host = el("recon-liquid-host");
    const moodLabel = el("recon-mood-label");
    const captionEl = el("recon-caption");
    const indexBadge = el("recon-index-badge");
    if (!host || !moodLabel || !captionEl) return null;

    let liquidCtrl = null;
    let isFocused = false;
    let isSubmitted = false;

    function padIndex(i) {
      return `${String(i + 1).padStart(2, "0")}/${String(RECON_MEMES.length).padStart(2, "0")}`;
    }

    function updateMeta(index, _moodTone, labelText, captionText) {
      moodLabel.textContent = labelText;
      captionEl.textContent = captionText;
      captionEl.setAttribute("title", captionText);
      if (indexBadge) indexBadge.textContent = padIndex(index);
    }

    function indexForKey(key) {
      const idx = RECON_MEMES.findIndex((m) => m.key === key);
      return idx >= 0 ? idx : 0;
    }

    function applyReactiveState() {
      if (isSubmitted) {
        const idx = indexForKey("point");
        updateMeta(idx, "locked", "MOOD // LOCKED IN", "Checking what they left exposed!");
        if (liquidCtrl) liquidCtrl.goTo(idx, null, { silent: true });
        return;
      }
      if (activeBox && activeBox.checked) {
        const idx = indexForKey("sus");
        updateMeta(
          idx,
          "authorized",
          "MOOD // AUTHORIZED?",
          "Active port scan? You have permission, right?"
        );
        if (liquidCtrl) liquidCtrl.goTo(idx, null, { silent: true });
        return;
      }
      if (isFocused) {
        const idx = indexForKey("stare");
        const raw = (input?.value || "").trim();
        const cap = raw
          ? `Watching ${raw.slice(0, 32)} very closely...`
          : "Typing a domain? I'm watching.";
        updateMeta(idx, "watching", "MOOD // WATCHING", cap);
        if (liquidCtrl) liquidCtrl.goTo(idx, null, { silent: true });
        return;
      }
      const idx = indexForKey("polite");
      updateMeta(idx, "passive", "MOOD // PASSIVE", "Politely reading public records.");
      if (liquidCtrl) liquidCtrl.goTo(idx, null, { silent: true });
    }

    if (input) {
      input.addEventListener("focus", () => {
        isFocused = true;
        isSubmitted = false;
        applyReactiveState();
      });
      input.addEventListener("blur", () => {
        isFocused = false;
        if (!isSubmitted) applyReactiveState();
      });
      input.addEventListener("input", () => {
        isFocused = true;
        isSubmitted = false;
        applyReactiveState();
      });
    }

    if (activeBox) {
      activeBox.addEventListener("change", () => {
        isSubmitted = false;
        applyReactiveState();
      });
    }

    const loader =
      window.MemeBurst && typeof window.MemeBurst.load === "function"
        ? window.MemeBurst.load()
        : fetch("/api/memes", { cache: "no-store" }).then((r) =>
            r.ok ? r.json() : { images: [], by_name: {} }
          );

    loader
      .then((data) => {
        const byName = data?.by_name || {};
        const fallbackList = Array.isArray(data?.images) ? data.images : [];
        const items = RECON_MEMES.map((m, idx) => ({
          key: m.key,
          url: byName[m.key] || fallbackList[idx] || fallbackList[0] || "",
          alt: `Recon companion: ${m.caption}`,
        })).filter((it) => Boolean(it.url));

        if (!items.length) {
          host.textContent = "Recon companion offline";
          return;
        }

        if (window.LiquidDrag && typeof window.LiquidDrag.mount === "function") {
          liquidCtrl = window.LiquidDrag.mount(host, {
            items,
            initialIndex: 0,
            distortion: 0.9,
            dispersion: 0.85,
            shine: 0.75,
            duration: 0.75,
            dragSensitivity: 1.15,
            maxDpr: 1.5,
            loop: true,
            onIndexChange(index) {
              const entry = RECON_MEMES[index] || RECON_MEMES[0];
              updateMeta(index, index === 0 ? "passive" : "cycle", entry.label, entry.caption);
            },
            onClickSpark(x, y) {
              window.ClickSpark?.spark?.(x, y, {
                shape: "star",
                sparkCount: 8,
                sparkRadius: 28,
              });
            },
          });
        }
      })
      .catch(() => {
        host.textContent = "Recon companion offline";
      });

    return {
      setSubmitted() {
        isSubmitted = true;
        applyReactiveState();
      },
      refresh: applyReactiveState,
    };
  }

  function statusBadge(status) {
    const s = String(status || "").toLowerCase();
    if (s === "ok") return `<span class="status-pill status-good">Complete</span>`;
    if (s === "partial") return `<span class="status-pill status-warn">Partial</span>`;
    return `<span class="status-pill status-risk">Limited</span>`;
  }

  function summarizeRow(summary) {
    const s = summary || {};
    const parts = [];
    if (typeof s.subdomain_count === "number") {
      parts.push(`${s.subdomain_count} subdomain${s.subdomain_count === 1 ? "" : "s"}`);
    }
    if (typeof s.open_port_count === "number") {
      parts.push(`${s.open_port_count} port${s.open_port_count === 1 ? "" : "s"}`);
    }
    if (typeof s.security_headers_present === "number") {
      parts.push(`${s.security_headers_present}/${s.security_headers_total ?? 6} headers`);
    }
    return parts.join(" · ") || "Saved snapshot";
  }

  function updateCountLabel() {
    const countEl = el("recent-count");
    const total = state.scans.length;
    if (total === 0) {
      countEl.textContent = "0 saved";
      return;
    }
    if (window.Motion && typeof window.Motion.animateCount === "function") {
      window.Motion.animateCount(countEl, total, { duration: 550, suffix: total === 1 ? " saved check" : " saved checks" });
    } else {
      countEl.textContent = `${total} saved check${total === 1 ? "" : "s"}`;
    }
  }

  function syncSelectionUI() {
    const selectAll = el("select-all-checkbox");
    const total = state.scans.length;
    const selected = state.selectedIds.size;

    selectAll.disabled = total === 0;
    selectAll.checked = total > 0 && selected === total;
    selectAll.indeterminate = selected > 0 && selected < total;

    const bar = el("bulk-bar");
    el("bulk-count").textContent = `${selected} selected`;
    bar.classList.toggle("visible", selected > 0);
  }

  function renderEmptyState() {
    el("recent-tbody").innerHTML = `
      <tr class="fade-in">
        <td colspan="6" class="px-4 py-12 text-center text-[#8b919a]">
          No saved checks yet. Enter a website above to run your first check.
        </td>
      </tr>
    `;
    updateCountLabel();
    syncSelectionUI();
    if (typeof window.refreshScrollReveal === "function") {
      window.refreshScrollReveal();
    }
  }

  function renderRows() {
    const tbody = el("recent-tbody");
    if (state.scans.length === 0) {
      renderEmptyState();
      return;
    }

    // Count occurrences per domain so we offer "Delete all" when duplicates exist
    const domainCounts = new Map();
    for (const item of state.scans) {
      domainCounts.set(item.domain, (domainCounts.get(item.domain) || 0) + 1);
    }

    tbody.innerHTML = state.scans
      .map((item) => {
        const checked = state.selectedIds.has(item.id) ? "checked" : "";
        const changeDot = item.has_changes
          ? `<span title="Changes detected since previous check" class="ml-2 inline-block w-1.5 h-1.5 rounded-full bg-[#fbbf24]"></span>`
          : "";
        const dupCount = domainCounts.get(item.domain) || 0;
        const delAllBtn =
          dupCount > 1
            ? `<button
                 type="button"
                 data-delete-domain="${escapeHtml(item.domain)}"
                 data-domain-count="${dupCount}"
                 title="Delete all ${dupCount} scans for ${escapeHtml(item.domain)}"
                 class="rounded-md px-2 py-1 text-[11px] text-[#8b919a] hover:text-[#f87171] hover:bg-[#1f2329] transition-colors cursor-pointer"
               >Delete all</button>`
            : "";

        return `
          <tr class="hover:bg-[#171a1f] transition-colors" data-scan-id="${escapeHtml(item.id)}">
            <td class="px-4 py-3.5">
              <input
                type="checkbox"
                data-row-check="${escapeHtml(item.id)}"
                aria-label="Select scan #${escapeHtml(item.id)} for ${escapeHtml(item.domain)}"
                class="h-3.5 w-3.5 rounded border-[#2f333a] bg-[#0b0c0e] accent-[#60a5fa] cursor-pointer align-middle"
                ${checked}
              />
            </td>
            <td class="px-4 py-3.5 font-mono text-[#f3f4f6] whitespace-nowrap">
              <a href="/report/${encodeURIComponent(item.id)}" class="hover:text-[#60a5fa] transition-colors">${escapeHtml(item.domain)}</a>
              <span class="ml-1.5 text-[11px] text-[#646a73]">#${escapeHtml(item.id)}</span>${changeDot}
            </td>
            <td class="px-4 py-3.5 text-[#8b919a]">
              ${escapeHtml(summarizeRow(item.summary))}
            </td>
            <td class="px-4 py-3.5 whitespace-nowrap">
              ${statusBadge(item.overall_status)}
            </td>
            <td class="px-4 py-3.5 text-[#8b919a] whitespace-nowrap" title="${escapeHtml(formatUtcTitle(item.scanned_at))}">
              ${escapeHtml(formatRelative(item.scanned_at))}
            </td>
            <td class="px-4 py-3.5 text-right whitespace-nowrap">
              <div class="inline-flex items-center gap-1.5">
                <a href="/report/${encodeURIComponent(item.id)}" class="rounded-md px-2.5 py-1 text-[12px] text-[#c7ccd4] hover:text-[#f3f4f6] hover:bg-[#1f2329] transition-colors">Open</a>
                ${delAllBtn}
                <button
                  type="button"
                  data-delete-id="${escapeHtml(item.id)}"
                  data-delete-label="${escapeHtml(item.domain)}"
                  aria-label="Delete scan #${escapeHtml(item.id)}"
                  title="Delete scan #${escapeHtml(item.id)}"
                  class="rounded-md p-1.5 text-[#646a73] hover:text-[#f87171] hover:bg-[#1f2329] transition-colors cursor-pointer"
                >
                  <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" stroke-width="1.8" viewBox="0 0 24 24">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M3 6h18M8 6V4a1 1 0 011-1h6a1 1 0 011 1v2m3 0v14a2 2 0 01-2 2H7a2 2 0 01-2-2V6h14zM10 11v6M14 11v6" />
                  </svg>
                </button>
              </div>
            </td>
          </tr>
        `;
      })
      .join("");

    // Bind row checkboxes
    tbody.querySelectorAll("[data-row-check]").forEach((cb) => {
      cb.addEventListener("change", () => {
        const id = Number(cb.dataset.rowCheck);
        if (cb.checked) state.selectedIds.add(id);
        else state.selectedIds.delete(id);
        syncSelectionUI();
      });
    });

    // Bind single row delete
    tbody.querySelectorAll("[data-delete-id]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = Number(btn.dataset.deleteId);
        const domain = btn.dataset.deleteLabel;
        const ok = await window.Motion.confirmDialog({
          title: `Delete scan #${id}?`,
          message: `Remove the saved scan #${id} for ${domain} from local history? This cannot be undone.`,
          confirmText: "Delete",
        });
        if (!ok) return;
        await deleteSingleScan(id, domain);
      });
    });

    // Bind delete all for domain
    tbody.querySelectorAll("[data-delete-domain]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const domain = btn.dataset.deleteDomain;
        const count = Number(btn.dataset.domainCount || 0);
        const ok = await window.Motion.confirmDialog({
          title: `Delete all scans for ${domain}?`,
          message: `This will permanently delete all saved checks (${count} visible here) for ${domain} from local history.`,
          confirmText: "Delete all",
        });
        if (!ok) return;
        await deleteAllForDomain(domain);
      });
    });

    updateCountLabel();
    syncSelectionUI();
    if (typeof window.refreshScrollReveal === "function") {
      window.refreshScrollReveal();
    }
    animateRecentRowsIn();
  }

  let rowsAnimatedOnce = false;
  function animateRecentRowsIn() {
    if (rowsAnimatedOnce) return;
    if (typeof window.gsap === "undefined" || typeof window.ScrollTrigger === "undefined") return;
    const rows = el("recent-tbody").querySelectorAll("tr[data-scan-id]");
    if (!rows.length) return;
    rowsAnimatedOnce = true;

    const mm = window.gsap.matchMedia();
    mm.add("(prefers-reduced-motion: no-preference)", () => {
      window.gsap.from(rows, {
        y: 14,
        opacity: 0,
        duration: 0.55,
        stagger: 0.045,
        ease: "power3.out",
        clearProps: "transform,opacity",
        scrollTrigger: {
          trigger: "#recent-card",
          start: "top 90%",
          once: true,
        },
      });
    });
  }

  function animateAndRemoveIds(idsToRemove) {
    const idSet = new Set(idsToRemove);
    const rows = Array.from(el("recent-tbody").querySelectorAll("tr[data-scan-id]")).filter((tr) =>
      idSet.has(Number(tr.dataset.scanId))
    );
    rows.forEach((tr) => tr.classList.add("row-removing"));

    setTimeout(() => {
      state.scans = state.scans.filter((s) => !idSet.has(s.id));
      for (const id of idSet) state.selectedIds.delete(id);
      renderRows();
    }, 250);
  }

  async function deleteSingleScan(scanId, domain) {
    try {
      const resp = await fetch(`/api/scans/${encodeURIComponent(scanId)}`, { method: "DELETE" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      animateAndRemoveIds([scanId]);
      window.Motion.showToast(`Deleted scan #${scanId} (${domain})`, "good");
    } catch {
      window.Motion.showToast(`Could not delete scan #${scanId}`, "danger");
    }
  }

  async function deleteBulkSelected() {
    const ids = Array.from(state.selectedIds);
    if (ids.length === 0) return;

    const ok = await window.Motion.confirmDialog({
      title: `Delete ${ids.length} selected scan${ids.length === 1 ? "" : "s"}?`,
      message: "The selected snapshots will be permanently removed from local SQLite history.",
      confirmText: `Delete ${ids.length}`,
    });
    if (!ok) return;

    try {
      const resp = await fetch("/api/scans/bulk-delete", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scan_ids: ids }),
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const payload = await resp.json();
      const deletedIds = Array.isArray(payload.deleted_ids) ? payload.deleted_ids : ids;
      animateAndRemoveIds(deletedIds);
      window.Motion.showToast(
        `Deleted ${payload.deleted_count ?? deletedIds.length} scan${deletedIds.length === 1 ? "" : "s"}`,
        "good"
      );
    } catch {
      window.Motion.showToast("Could not delete selected scans", "danger");
    }
  }

  async function deleteAllForDomain(domain) {
    try {
      const resp = await fetch(`/api/history?domain=${encodeURIComponent(domain)}`, {
        method: "DELETE",
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const payload = await resp.json();
      const matchingIds = state.scans.filter((s) => s.domain === domain).map((s) => s.id);
      animateAndRemoveIds(matchingIds);
      window.Motion.showToast(
        `Deleted ${payload.deleted_count} scan${payload.deleted_count === 1 ? "" : "s"} for ${domain}`,
        "good"
      );
    } catch {
      window.Motion.showToast(`Could not delete history for ${domain}`, "danger");
    }
  }

  async function loadRecentChecks() {
    try {
      const resp = await fetch("/api/history?limit=50");
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const payload = await resp.json();
      state.scans = Array.isArray(payload.scans) ? payload.scans : [];
      renderRows();
    } catch {
      el("recent-tbody").innerHTML = `
        <tr>
          <td colspan="6" class="px-4 py-10 text-center text-[#8b919a]">
            Could not load recent checks right now. You can still run a new check above.
          </td>
        </tr>
      `;
    } finally {
      if (typeof window.refreshScrollReveal === "function") {
        window.refreshScrollReveal();
      }
    }
  }

  function initSectionReveals() {
    if (typeof window.gsap === "undefined" || typeof window.ScrollTrigger === "undefined") {
      return;
    }
    const gsap = window.gsap;
    gsap.registerPlugin(window.ScrollTrigger);

    const mm = gsap.matchMedia();
    mm.add("(prefers-reduced-motion: no-preference)", () => {
      // Subtle Hero Depth Parallax
      const heroContent = el("hero-content");
      if (heroContent) {
        gsap.to(heroContent, {
          y: -28,
          opacity: 0.35,
          ease: "none",
          scrollTrigger: {
            trigger: "#hero-section",
            start: "top top",
            end: "bottom top",
            scrub: true,
          },
        });
      }

      const recentCard = el("recent-card");
      if (recentCard) {
        gsap.from(recentCard, {
          y: 24,
          opacity: 0,
          duration: 0.75,
          ease: "power3.out",
          clearProps: "transform,opacity",
          scrollTrigger: {
            trigger: recentCard,
            start: "top 92%",
            once: true,
          },
        });
      }
    });
  }

  // ---------- High-Craft Live Report Console (Page 1 Feature Section) ----------
  const SVG_NS = "http://www.w3.org/2000/svg";

  function makeNode(tag, className = "", text = null) {
    const n = document.createElement(tag);
    if (className) n.className = className;
    if (text !== null) n.textContent = text;
    return n;
  }

  function makeSvgIcon(pathD, size = 15) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", String(size));
    svg.setAttribute("height", String(size));
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.8");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    const p = document.createElementNS(SVG_NS, "path");
    p.setAttribute("d", pathD);
    svg.appendChild(p);
    return svg;
  }

  const CHECKS_DATA = [
    {
      num: "01",
      title: "Plain-English Reports",
      desc: "Translates raw DNS, RDAP, headers, and Shodan data into a clear brief.",
      icon: "M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8zM14 2v6h6M8 13h8M8 17h5",
      consoleTitle: "passiverecon :: brief.md",
      modePill: "PASSIVE · 0 PACKETS SENT",
      footLeft: "Target: scanme.nmap.org · 6 collectors · 0 API keys",
      footRight: "Format: Markdown / PDF / JSON",
      sampleText: [
        "[WARN] DMARC record missing on scanme.nmap.org — email spoofing possible",
        "[PASS] SPF policy enforced (~all) via authoritative DNS TXT",
        "[INFO] RDAP: Dynadot Inc · expires 2032-01-18 (1,845d remaining)",
        "[NOTE] 138 Shodan CVE leads are version-inferred — verify backports",
      ].join("\n"),
      render(body) {
        const rows = [
          { tag: "[WARN]", cls: "checks-tag-warn", lead: "DMARC record missing on ", hl: "scanme.nmap.org", tail: " — email spoofing possible" },
          { tag: "[PASS]", cls: "checks-tag-pass", lead: "SPF policy enforced (", hl: "~all", tail: ") via authoritative DNS TXT" },
          { tag: "[INFO]", cls: "checks-tag-info", lead: "RDAP: ", hl: "Dynadot Inc", tail: " · expires 2032-01-18 (1,845d remaining)" },
          { tag: "[NOTE]", cls: "checks-tag", lead: "138 Shodan CVE leads are ", hl: "version-inferred", tail: " — verify distro backports" },
        ];
        rows.forEach((r) => {
          const line = makeNode("div", "checks-line");
          line.appendChild(makeNode("span", `checks-tag ${r.cls}`, r.tag));
          const txt = makeNode("span", "text-[12px]");
          txt.appendChild(document.createTextNode(r.lead));
          txt.appendChild(makeNode("span", "cap-token-hl", r.hl));
          txt.appendChild(document.createTextNode(r.tail));
          line.appendChild(txt);
          body.appendChild(line);
        });
      },
    },
    {
      num: "02",
      title: "Exposed Ports & Bugs",
      desc: "Surfaces internet-facing services and version-inferred CVE leads.",
      icon: "M4 17l6-6-6-6M12 19h8",
      consoleTitle: "shodan :: internetdb",
      modePill: "45.33.32.156 · CACHED",
      footLeft: "Source: Shodan InternetDB (passive) + optional live TCP check",
      footRight: "Always verify patch backports",
      sampleText: [
        "22/tcp   ssh         Shodan cached",
        "80/tcp   http        Shodan cached",
        "443/tcp  https       Live verified",
        "9929/tcp nping-echo  Shodan cached",
        "CPE: cpe:/a:apache:http_server:2.4.6",
        "Lead: CVE-2023-25690 (verify distro backports before patching)",
      ].join("\n"),
      render(body) {
        const grid = makeNode("div", "cap-port-grid");
        [
          ["22/tcp", "ssh", "Shodan cached", "checks-tag-info"],
          ["80/tcp", "http", "Shodan cached", "checks-tag-info"],
          ["443/tcp", "https", "Live verified", "checks-tag-pass"],
          ["9929/tcp", "nping-echo", "Shodan cached", "checks-tag-info"],
        ].forEach(([port, svc, state, cls]) => {
          const card = makeNode("div", "cap-port-card");
          const top = makeNode("div", "cap-port-top");
          top.appendChild(makeNode("span", "font-semibold text-[12.5px]", port));
          top.appendChild(makeNode("span", `checks-tag ${cls}`, svc));
          card.appendChild(top);
          card.appendChild(makeNode("span", "text-[11px] text-[#8b919a]", state));
          grid.appendChild(card);
        });
        body.appendChild(grid);

        const callout = makeNode("div", "cap-callout");
        const cHead = makeNode("div", "flex flex-wrap items-center justify-between gap-2");
        cHead.appendChild(makeNode("span", "text-[11px] font-semibold uppercase tracking-wider text-[#fbbf24]", "Version-Inferred CVE Lead"));
        cHead.appendChild(makeNode("span", "checks-tag checks-tag-warn", "CVE-2023-25690"));
        callout.appendChild(cHead);
        callout.appendChild(makeNode("code", "text-[12px] text-[#f3f4f6]", "cpe:/a:apache:http_server:2.4.6"));
        callout.appendChild(makeNode("span", "text-[11.5px] text-[#8b919a]", "Mapped from public version banners — distro packages often backport security fixes without bumping the banner version."));
        body.appendChild(callout);
      },
    },
    {
      num: "03",
      title: "Change Tracking",
      desc: "Snapshots scans locally so added/removed hosts and ports stand out.",
      icon: "M16 3h5v5M4 20L21 3M21 16v5h-5M15 15l6 6M4 4l5 5",
      consoleTitle: "sqlite :: diff #31 -> #32",
      modePill: "3 CHANGES DETECTED",
      footLeft: "Stored locally in osint.db · WAL mode",
      footRight: "10m cache · force refresh supported",
      sampleText: [
        "@@ scanme.nmap.org (2026-12-22 -> 2026-12-29) @@",
        "+ api.target.tld        (new subdomain · crt.sh)",
        "- staging.target.tld    (removed since 2026-12-22)",
        "~ Strict-Transport-Security: missing -> max-age=31536000",
      ].join("\n"),
      render(body) {
        [
          { ln: "10", cls: "", text: "@@ target.tld · 2026-12-22 -> 2026-12-29 @@" },
          { ln: "11", cls: "is-add", text: "+ api.target.tld        (new subdomain · crt.sh)" },
          { ln: "12", cls: "is-rem", text: "- staging.target.tld    (removed since 2026-12-22)" },
          { ln: "13", cls: "is-chg", text: "~ Strict-Transport-Security: missing -> max-age=31536000" },
          { ln: "14", cls: "", text: "  rdap.registrar: Dynadot Inc (unchanged)" },
        ].forEach((d) => {
          const line = makeNode("div", `cap-diff-line ${d.cls}`);
          line.appendChild(makeNode("span", "cap-diff-ln", d.ln));
          line.appendChild(makeNode("span", "", d.text));
          body.appendChild(line);
        });
      },
    },
    {
      num: "04",
      title: "Passive Recon Pipeline",
      desc: "Runs keyless public collectors concurrently without touching private hosts.",
      icon: "M22 12h-4l-3 9L9 3l-3 9H2",
      consoleTitle: "asyncio.gather() :: waterfall",
      modePill: "5 COLLECTORS · OK",
      footLeft: "Wall-clock total: 1.24s (concurrent)",
      footRight: "Isolated error boundaries",
      sampleText: [
        "dns_records    34ms   OK",
        "http_headers  162ms   OK",
        "rdap_lookup   198ms   OK",
        "internetdb     88ms   OK (3 ports)",
        "crt_sh        1.24s   OK (12 subdomains)",
      ].join("\n"),
      render(body) {
        const table = makeNode("table", "checks-table");
        const thead = makeNode("thead");
        const htr = makeNode("tr");
        ["Collector", "Timeline", "Latency", "Status"].forEach((h) => htr.appendChild(makeNode("th", "", h)));
        thead.appendChild(htr);
        table.appendChild(thead);
        const tbody = makeNode("tbody");
        [
          ["dns_records", 6, "34ms", "OK", "checks-tag-pass"],
          ["internetdb", 12, "88ms", "3 ports", "checks-tag-info"],
          ["http_headers", 18, "162ms", "OK", "checks-tag-pass"],
          ["rdap_lookup", 22, "198ms", "OK", "checks-tag-pass"],
          ["crt_sh", 100, "1.24s", "12 subs", "checks-tag-info"],
        ].forEach(([col, pct, ms, status, cls]) => {
          const tr = makeNode("tr");
          tr.appendChild(makeNode("td", "font-medium", col));
          const barTd = makeNode("td", "");
          barTd.style.width = "36%";
          const track = makeNode("div", "cap-bar-track");
          const fill = makeNode("div", "cap-bar-fill");
          fill.style.width = `${pct}%`;
          track.appendChild(fill);
          barTd.appendChild(track);
          tr.appendChild(barTd);
          tr.appendChild(makeNode("td", "text-[#8b919a] tabular-nums", ms));
          const stTd = makeNode("td");
          stTd.appendChild(makeNode("span", `checks-tag ${cls}`, status));
          tr.appendChild(stTd);
          tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        body.appendChild(table);
      },
    },
    {
      num: "05",
      title: "Public Intel Sources",
      desc: "Aggregates DNS, RDAP, crt.sh (with HackerTarget fallback), and Shodan InternetDB.",
      icon: "M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5",
      consoleTitle: "sources :: keyless matrix",
      modePill: "0 API KEYS REQUIRED",
      footLeft: "Graceful fallback if upstream rate-limits",
      footRight: "Strict read-only queries",
      sampleText: [
        "DNS              | A, AAAA, MX, TXT, _dmarc   | Keyless",
        "RDAP             | registrar, expiry, NS      | Apex retry",
        "crt.sh           | SAN subdomains, issuers    | Keyless",
        "HackerTarget     | hostsearch CSV             | Auto-fallback",
        "Shodan IDB       | ports, CPEs, tags, CVEs    | Keyless",
        "HTTP GET         | 6 headers, server banner   | Keyless",
      ].join("\n"),
      render(body) {
        const table = makeNode("table", "checks-table");
        const thead = makeNode("thead");
        const htr = makeNode("tr");
        ["Source", "Data Extracted", "Fallback / Auth"].forEach((h) => htr.appendChild(makeNode("th", "", h)));
        thead.appendChild(htr);
        table.appendChild(thead);
        const tbody = makeNode("tbody");
        [
          ["DNS", "A · AAAA · MX · TXT · _dmarc", "Keyless", "checks-tag-pass"],
          ["RDAP", "registrar · expiry · ns1..ns5", "Apex retry", "checks-tag-info"],
          ["crt.sh", "SAN subdomains · top issuers", "Keyless", "checks-tag-pass"],
          ["HackerTarget", "hostsearch CSV subdomains", "Auto-fallback", "checks-tag-warn"],
          ["Shodan IDB", "ports · CPEs · tags · CVEs", "Keyless", "checks-tag-pass"],
          ["HTTP GET", "6 security headers · server", "Keyless", "checks-tag-pass"],
        ].forEach(([src, ex, auth, cls]) => {
          const tr = makeNode("tr");
          tr.appendChild(makeNode("td", "font-medium", src));
          tr.appendChild(makeNode("td", "text-[#8b919a]", ex));
          const td = makeNode("td");
          td.appendChild(makeNode("span", `checks-tag ${cls}`, auth));
          tr.appendChild(td);
          tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        body.appendChild(table);
      },
    },
    {
      num: "06",
      title: "Browser & Email Safety",
      desc: "Audits 6 HTTP security headers plus SPF and DMARC spoofing rules.",
      icon: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z",
      consoleTitle: "audit :: headers_mail",
      modePill: "4 / 6 ENFORCED",
      footLeft: "Checked directly against live response headers & TXT",
      footRight: "Copyable Nginx / vercel.json fixes on report",
      sampleText: [
        "SPF                      v=spf1 include:... ~all           PASS",
        "DMARC                    no _dmarc TXT record              MISSING",
        "Strict-Transport-Sec     max-age=31536000; includeSub...   PASS",
        "Content-Security-Policy  not sent on response              MISSING",
        "X-Frame-Options          DENY                              PASS",
        "X-Content-Type-Options   nosniff                           PASS",
      ].join("\n"),
      render(body) {
        const scoreRow = makeNode("div", "cap-score-row");
        scoreRow.appendChild(makeNode("span", "text-[11.5px] font-medium", "Audit Score"));
        const track = makeNode("div", "cap-score-track");
        const fill = makeNode("div", "cap-score-fill");
        fill.style.width = "66.6%";
        track.appendChild(fill);
        scoreRow.appendChild(track);
        scoreRow.appendChild(makeNode("span", "text-[12px] font-semibold text-[#34d399]", "4 / 6 enforced"));
        body.appendChild(scoreRow);

        const table = makeNode("table", "checks-table");
        const thead = makeNode("thead");
        const htr = makeNode("tr");
        ["Control", "Observed Value", "Status"].forEach((h) => htr.appendChild(makeNode("th", "", h)));
        thead.appendChild(htr);
        table.appendChild(thead);
        const tbody = makeNode("tbody");
        [
          ["SPF", "v=spf1 include:... ~all", "PASS", "checks-tag-pass"],
          ["DMARC", "no _dmarc TXT record", "MISSING", "checks-tag-miss"],
          ["HSTS", "max-age=31536000; includeSubDomains", "PASS", "checks-tag-pass"],
          ["CSP", "not sent on response", "MISSING", "checks-tag-miss"],
          ["X-Frame-Options", "DENY", "PASS", "checks-tag-pass"],
          ["X-Content-Type-Options", "nosniff", "PASS", "checks-tag-pass"],
        ].forEach(([ctrl, detail, status, cls]) => {
          const tr = makeNode("tr");
          tr.appendChild(makeNode("td", "font-medium", ctrl));
          tr.appendChild(makeNode("td", "text-[#8b919a]", detail));
          const td = makeNode("td");
          td.appendChild(makeNode("span", `checks-tag ${cls}`, status));
          tr.appendChild(td);
          tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        body.appendChild(table);
      },
    },
  ];

  function copyConsoleSample(text, btn) {
    const mark = () => {
      btn.textContent = "Copied";
      btn.classList.add("is-copied");
      sparkFromEl(btn, { shape: "dot", sparkColor: ["#34d399", "#e5e7eb"], sparkCount: 6, sparkRadius: 18 });
      clearTimeout(btn._t);
      btn._t = setTimeout(() => {
        btn.textContent = "Copy sample";
        btn.classList.remove("is-copied");
      }, 1500);
    };
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(text).then(mark).catch(() => {});
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        mark();
      } catch {}
      document.body.removeChild(ta);
    }
  }

  function initChecksSplit() {
    const host = el("checks-split-host");
    if (!host) return;
    while (host.firstChild) host.removeChild(host.firstChild);

    const grid = makeNode("div", "cap-split");
    const listWrap = makeNode("div", "cap-index");
    listWrap.setAttribute("role", "tablist");
    listWrap.setAttribute("aria-label", "Checks performed");

    const consoleEl = makeNode("div", "cap-console");
    consoleEl.setAttribute("role", "tabpanel");

    const bar = makeNode("div", "cap-console-bar");
    const barLeft = makeNode("div", "cap-console-left");
    const dots = makeNode("span", "cap-dots");
    dots.appendChild(document.createElement("span"));
    dots.appendChild(document.createElement("span"));
    dots.appendChild(document.createElement("span"));
    const titleEl = makeNode("span", "cap-console-title", "");
    barLeft.appendChild(dots);
    barLeft.appendChild(titleEl);

    const barRight = makeNode("div", "cap-console-right");
    const modePill = makeNode("span", "cap-mode-pill", "");
    const copyBtn = makeNode("button", "cap-copy-btn", "Copy sample");
    copyBtn.type = "button";
    barRight.appendChild(modePill);
    barRight.appendChild(copyBtn);

    bar.appendChild(barLeft);
    bar.appendChild(barRight);

    const body = makeNode("div", "cap-console-body");
    const foot = makeNode("div", "cap-console-foot");
    const footLeft = makeNode("span", "", "");
    const footRight = makeNode("span", "", "");
    foot.appendChild(footLeft);
    foot.appendChild(footRight);

    consoleEl.appendChild(bar);
    consoleEl.appendChild(body);
    consoleEl.appendChild(foot);

    let activeIdx = 0;
    const buttons = [];

    copyBtn.addEventListener("click", () => {
      copyConsoleSample(CHECKS_DATA[activeIdx].sampleText, copyBtn);
    });

    function select(idx) {
      const item = CHECKS_DATA[idx];
      if (!item) return;
      activeIdx = idx;
      buttons.forEach((b, i) => {
        const isAct = i === idx;
        b.classList.toggle("is-active", isAct);
        b.setAttribute("aria-selected", isAct ? "true" : "false");
        b.setAttribute("tabindex", isAct ? "0" : "-1");
      });
      titleEl.textContent = item.consoleTitle;
      modePill.textContent = item.modePill;
      footLeft.textContent = item.footLeft;
      footRight.textContent = item.footRight;
      while (body.firstChild) body.removeChild(body.firstChild);
      item.render(body);
    }

    CHECKS_DATA.forEach((item, idx) => {
      const btn = makeNode("button", "cap-row");
      btn.type = "button";
      btn.setAttribute("role", "tab");

      const iconBox = makeNode("span", "cap-row-icon");
      iconBox.appendChild(makeSvgIcon(item.icon, 15));

      const copy = makeNode("span", "cap-row-copy");
      const head = makeNode("span", "cap-row-head");
      head.appendChild(makeNode("span", "cap-row-num", item.num));
      head.appendChild(makeNode("span", "cap-row-title", item.title));
      copy.appendChild(head);
      copy.appendChild(makeNode("span", "cap-row-desc", item.desc));

      const chev = makeNode("span", "cap-row-chev");
      chev.appendChild(makeSvgIcon("M9 18l6-6-6-6", 14));

      btn.appendChild(iconBox);
      btn.appendChild(copy);
      btn.appendChild(chev);

      btn.addEventListener("click", () => select(idx));
      btn.addEventListener("keydown", (evt) => {
        if (evt.key === "ArrowDown" || evt.key === "ArrowRight") {
          evt.preventDefault();
          const next = (idx + 1) % CHECKS_DATA.length;
          select(next);
          buttons[next].focus();
        } else if (evt.key === "ArrowUp" || evt.key === "ArrowLeft") {
          evt.preventDefault();
          const prev = (idx - 1 + CHECKS_DATA.length) % CHECKS_DATA.length;
          select(prev);
          buttons[prev].focus();
        }
      });

      buttons.push(btn);
      listWrap.appendChild(btn);
    });

    grid.appendChild(listWrap);
    grid.appendChild(consoleEl);
    host.appendChild(grid);
    select(0);
  }

  // ---------- Single-Use Funny Meme Gate for Active Port Scan ----------
  function initActiveScanGate(activeBox) {
    const modal = el("active-auth-modal");
    const panel = el("active-auth-panel");
    const authForm = el("active-auth-form");
    const authInput = el("active-auth-input");
    const authErr = el("active-auth-error");
    const cancelBtn = el("active-auth-cancel");
    const submitBtn = el("active-auth-submit");
    const imgPrimary = el("auth-meme-primary");
    const imgSecondary = el("auth-meme-secondary");
    if (!activeBox || !modal || !authForm || !authInput) return;

    // Reset checkbox if page restored from bfcache
    activeBox.checked = false;
    window.addEventListener("pageshow", () => {
      activeBox.checked = false;
    });

    let memeMap = {};
    let fallbackMemes = [];
    const wrongKeys = ["stare", "milk-cat", "goofy"];
    let wrongIdx = 0;

    function pickMeme(key, fallbackIdx = 0) {
      return memeMap[key] || fallbackMemes[fallbackIdx] || fallbackMemes[0] || "";
    }

    function setModalMemes(primaryKey, secondaryKey) {
      const u1 = pickMeme(primaryKey, 0);
      const u2 = pickMeme(secondaryKey, 1);
      if (imgPrimary && u1) imgPrimary.src = u1;
      if (imgSecondary && u2) imgSecondary.src = u2;
    }

    const memeLoader =
      window.MemeBurst && typeof window.MemeBurst.load === "function"
        ? window.MemeBurst.load()
        : fetch("/api/memes", { cache: "no-store" }).then((r) =>
            r.ok ? r.json() : { images: [], by_name: {} }
          );
    memeLoader
      .then((d) => {
        memeMap = d?.by_name || {};
        fallbackMemes = Array.isArray(d?.images) ? d.images : [];
        setModalMemes("sus", "point");
      })
      .catch(() => {});

    function showAuthError(msg) {
      authErr.textContent = msg;
      authErr.classList.remove("hidden");
    }

    function clearAuthError() {
      authErr.textContent = "";
      authErr.classList.add("hidden");
    }

    function shakePanel() {
      if (!panel) return;
      panel.classList.remove("is-shaking");
      void panel.offsetWidth;
      panel.classList.add("is-shaking");
    }

    function openModal() {
      clearAuthError();
      authInput.value = "";
      setModalMemes("sus", "point");
      modal.classList.remove("hidden");
      window.SmoothScroll?.stop?.();
      setTimeout(() => authInput.focus(), 40);
    }

    function closeModal() {
      modal.classList.add("hidden");
      window.SmoothScroll?.start?.();
    }

    // ALWAYS prompt for key every time the checkbox is turned ON; revoke on uncheck
    activeBox.addEventListener("click", (evt) => {
      if (activeBox.checked) {
        evt.preventDefault();
        activeBox.checked = false;
        openModal();
      } else {
        fetch("/api/active-scan/lock", {
          method: "POST",
          credentials: "same-origin",
        }).catch(() => {});
      }
    });

    cancelBtn?.addEventListener("click", closeModal);
    modal.addEventListener("click", (evt) => {
      if (evt.target === modal) closeModal();
    });
    document.addEventListener("keydown", (evt) => {
      if (evt.key === "Escape" && !modal.classList.contains("hidden")) {
        closeModal();
      }
    });

    authForm.addEventListener("submit", async (evt) => {
      evt.preventDefault();
      const key = authInput.value;
      if (!key) {
        showAuthError("Type the key first—I can’t read minds.");
        shakePanel();
        return;
      }
      clearAuthError();
      submitBtn.disabled = true;
      submitBtn.textContent = "Checking…";

      try {
        const res = await fetch("/api/active-scan/unlock", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          credentials: "same-origin",
          body: JSON.stringify({ key }),
        });
        const data = await res.json().catch(() => ({}));

        if (res.ok && data.unlocked) {
          closeModal();
          activeBox.checked = true;
          activeBox.dispatchEvent(new Event("change"));
          sparkFromEl(activeBox, {
            shape: "star",
            sparkCount: 10,
            sparkRadius: 30,
            sparkColor: ["#fbbf24", "#34d399", "#f3f4f6"],
          });
          return;
        }

        const swapKey = wrongKeys[wrongIdx % wrongKeys.length];
        wrongIdx += 1;
        setModalMemes(swapKey, "sus");
        shakePanel();
        if (res.status === 429) {
          showAuthError(data.detail || "Easy there—take a 60s breather and try again.");
        } else {
          showAuthError("Nice try. Not the key.");
        }
        authInput.select();
      } catch {
        showAuthError("Could not reach server. Try again.");
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = "Unlock";
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    if (window.ClickSpark && typeof window.ClickSpark.init === "function") {
      window.ClickSpark.init();
    }

    if (window.CardNav && typeof window.CardNav.mount === "function") {
      window.CardNav.mount(el("card-nav-host"), {
        brandText: "PassiveRecon",
        brandHref: "/",
        ctaLabel: "Check Website",
        cardEffect: "rise",
        accentColor: "#60a5fa",
        maxWidth: 1280,
        onCtaClick: () => {
          const formWrap = el("target-form");
          const inputEl = el("starter-domain");
          if (window.SmoothScroll && formWrap) {
            window.SmoothScroll.scrollTo(formWrap, { offset: -120, duration: 0.9 });
          } else if (formWrap) {
            formWrap.scrollIntoView({ behavior: "smooth", block: "center" });
          }
          if (inputEl) setTimeout(() => inputEl.focus(), 260);
        },
        cards: [
          {
            label: "Check",
            links: [
              { label: "New Website Check", href: "/#target-form" },
              { label: "Quick try: nmap.org", href: "/report?domain=nmap.org" },
              { label: "Quick try: python.org", href: "/report?domain=python.org" },
              { label: "Quick try: example.com", href: "/report?domain=example.com" },
            ],
          },
          {
            label: "History",
            links: [
              { label: "Recent Scans", href: "/#recent-checks" },
              { label: "What Gets Checked", href: "/#checks-bento" },
            ],
          },
          {
            label: "Learn",
            links: [
              { label: "Passive Recon Note", href: "/#disclaimer" },
              { label: "by himonkiii", href: "https://github.com/Himonkiii", external: true },
            ],
          },
        ],
      });
    }

    initChecksSplit();

    if (window.Magnet && typeof window.Magnet.refresh === "function") {
      window.Magnet.refresh();
    }

    const form = el("starter-form");
    const input = el("starter-domain");
    const forceBox = el("starter-force");
    const activeBox = el("starter-active-scan");
    const submitBtn = el("starter-submit");

    reconController = initReconCompanion(input, activeBox);
    initActiveScanGate(activeBox);

    form.addEventListener("submit", (evt) => {
      evt.preventDefault();
      goToReport(input.value, forceBox.checked, submitBtn, Boolean(activeBox?.checked));
    });

    input.addEventListener("input", clearError);

    document.querySelectorAll("[data-sample]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const sample = btn.dataset.sample;
        input.value = sample;
        goToReport(sample, forceBox.checked, btn, Boolean(activeBox?.checked));
      });
    });

    el("select-all-checkbox").addEventListener("change", (evt) => {
      if (evt.target.checked) {
        state.scans.forEach((s) => state.selectedIds.add(s.id));
      } else {
        state.selectedIds.clear();
      }
      renderRows();
    });

    el("bulk-delete-btn").addEventListener("click", deleteBulkSelected);
    el("bulk-clear-btn").addEventListener("click", () => {
      state.selectedIds.clear();
      renderRows();
    });

    initSectionReveals();
    loadRecentChecks();
  });
})();
