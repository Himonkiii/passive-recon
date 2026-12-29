(() => {
  "use strict";

  const PORT_MEANINGS = {
    21: "FTP — file transfer (unencrypted)",
    22: "SSH — remote server login",
    23: "Telnet — legacy remote login (unencrypted)",
    25: "SMTP — email delivery",
    53: "DNS — domain name lookups",
    80: "HTTP — standard web traffic (unencrypted)",
    110: "POP3 — email retrieval",
    123: "NTP — clock & time sync",
    143: "IMAP — email mailbox access",
    443: "HTTPS — encrypted web traffic",
    465: "SMTPS — encrypted email sending",
    587: "SMTP — mail submission",
    993: "IMAPS — encrypted email access",
    995: "POP3S — encrypted email retrieval",
    3306: "MySQL — database server",
    3389: "RDP — Windows remote desktop",
    5432: "PostgreSQL — database server",
    6379: "Redis — in-memory data store",
    8080: "HTTP-Alt — alternate web server",
    8443: "HTTPS-Alt — alternate encrypted web",
    9929: "Nping Echo — Nmap testing service",
    31337: "Custom/test TCP service",
  };

  const DNS_EXPLANATIONS = {
    A: "IPv4 address where the website lives.",
    AAAA: "IPv6 address (newer internet addressing).",
    MX: "Mail servers responsible for receiving email.",
    NS: "Nameservers that answer DNS lookups for this domain.",
    TXT: "Text records used for verification and SPF email rules.",
    _dmarc: "Email policy telling inboxes how to handle fake senders.",
  };

  const HEADER_EXPLANATIONS = {
    "Strict-Transport-Security": "Tells browsers to always use encrypted HTTPS instead of plain HTTP.",
    "Content-Security-Policy": "Restricts which scripts and resources can load to reduce injected script attacks.",
    "X-Frame-Options": "Prevents other sites from embedding this page inside hidden frames (clickjacking).",
    "X-Content-Type-Options": "Stops browsers from guessing file types in ways that can trigger unsafe scripts.",
    "Referrer-Policy": "Controls how much page address info is shared when clicking external links.",
    "Permissions-Policy": "Limits browser features like camera, microphone, or location access.",
  };

  const PROGRESS_STEPS = [
    "Checking public address & mail rules (DNS, SPF, DMARC)",
    "Reading domain registration info (RDAP)",
    "Checking browser security protections (HTTP Headers)",
    "Looking up public subdomains & certificates (crt.sh / fallback)",
    "Checking public port & vulnerability records (Shodan InternetDB)",
    "Checking hosting, live TLS certificate & public site files",
  ];

  const state = {
    scan: null,
    origin: "saved",
    activeTab: "overview",
    domainScanCount: 1,
    historyScans: [],
    activeMetric: "subdomains",
    ribbonCtrl: null,
    trendChart: null,
    portsChart: null,
    progressTimer: null,
    navCtrl: null,
  };

  function buildNavCards(scanId = null) {
    const learnLinks = [
      { label: "Passive Recon Note", href: "/#disclaimer" },
      { label: "by himonkiii", href: "https://github.com/Himonkiii", external: true },
    ];
    if (scanId) {
      learnLinks.push(
        { label: "Export Markdown", href: `/api/scans/${encodeURIComponent(scanId)}/export?format=markdown`, download: true },
        { label: "Export JSON", href: `/api/scans/${encodeURIComponent(scanId)}/export?format=json`, download: true }
      );
    }
    return [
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
        label: "Learn & Tools",
        links: learnLinks,
      },
    ];
  }

  const el = (id) => document.getElementById(id);

  function escapeHtml(value) {
    return String(value ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function safeExternalUrl(raw) {
    if (!raw || typeof raw !== "string") return null;
    try {
      const parsed = new URL(raw);
      if (parsed.protocol === "https:" || parsed.protocol === "http:") return parsed.href;
    } catch {
      return null;
    }
    return null;
  }

  function sparkFromEl(target, overrides) {
    if (!window.ClickSpark || typeof window.ClickSpark.spark !== "function" || !target) return;
    const rect = target.getBoundingClientRect();
    window.ClickSpark.spark(rect.left + rect.width / 2, rect.top + rect.height / 2, overrides);
  }

  function formatUtc(iso) {
    if (!iso) return "N/A";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
  }

  function formatDateOnly(iso) {
    if (!iso) return "N/A";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toISOString().slice(0, 10);
  }

  function formatRelative(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "";
    const sec = Math.round((Date.now() - d.getTime()) / 1000);
    if (sec < 10) return "just now";
    if (sec < 60) return `${sec}s ago`;
    const min = Math.round(sec / 60);
    if (min < 60) return `${min}m ago`;
    const hr = Math.round(min / 60);
    if (hr < 24) return `${hr}h ago`;
    const days = Math.round(hr / 24);
    return `${days}d ago`;
  }

  function calmUpstreamError(sourceName, rawError) {
    const raw = String(rawError || "").toLowerCase();
    if (sourceName === "crtsh") {
      if (raw.includes("502") || raw.includes("503") || raw.includes("504") || raw.includes("429") || raw.includes("timed out")) {
        return "Certificate logs were temporarily busy, so we couldn’t pull issuer history this time.";
      }
      return "Certificate transparency logs didn’t respond as expected right now.";
    }
    if (sourceName === "http") {
      if (raw.includes("timed out")) {
        return "The site didn’t respond to our polite homepage check in time, so security headers couldn’t be read.";
      }
      return "We couldn’t reach the site’s homepage to inspect browser security headers.";
    }
    if (sourceName === "rdap") {
      if (raw.includes("not found") || raw.includes("404")) {
        return "No public registration record was returned for this domain.";
      }
      if (raw.includes("429") || raw.includes("timed out")) {
        return "The public domain registry was temporarily busy or slow to respond.";
      }
      return "Public domain registration info wasn’t available for this lookup.";
    }
    if (sourceName === "wayback") {
      return "The Internet Archive was slow to respond, so historical URLs were skipped this time.";
    }
    if (sourceName === "urlscan") {
      return "urlscan.io wasn’t available right now, so public scan history was skipped.";
    }
    return "This public data source was temporarily unavailable.";
  }

  function pill(tone, text) {
    const cls =
      tone === "good"
        ? "status-good"
        : tone === "warn"
        ? "status-warn"
        : tone === "risk"
        ? "status-risk"
        : "status-neutral";
    return `<span class="status-pill ${cls}">${escapeHtml(text)}</span>`;
  }

  function showError(message) {
    stopProgress();
    el("progress-view").classList.add("hidden");
    el("report-content").classList.add("hidden");
    el("report-error-text").textContent = message;
    el("report-error").classList.remove("hidden");
    el("header-domain").textContent = "Check unavailable";
  }

  // ---------- Live Scan Progress View ----------

  function renderProgressView(domain) {
    el("report-error").classList.add("hidden");
    el("report-content").classList.add("hidden");
    el("progress-view").classList.remove("hidden");
    el("progress-domain").textContent = domain;
    el("header-domain").textContent = domain;

    const list = el("progress-steps");
    list.innerHTML = PROGRESS_STEPS.map(
      (label, idx) => `
        <li data-step-idx="${idx}" class="py-3.5 flex items-center gap-3 text-[14px]">
          <span class="step-icon w-5 h-5 flex items-center justify-center shrink-0"></span>
          <span class="step-text">${escapeHtml(label)}</span>
        </li>
      `
    ).join("");

    let activeIdx = 0;
    const paint = () => {
      list.querySelectorAll("li").forEach((li, idx) => {
        const icon = li.querySelector(".step-icon");
        const txt = li.querySelector(".step-text");
        if (idx < activeIdx) {
          icon.innerHTML = `<svg class="w-4 h-4 text-[#34d399]" fill="none" stroke="currentColor" stroke-width="2.2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/></svg>`;
          txt.className = "step-text text-[#c7ccd4]";
        } else if (idx === activeIdx) {
          icon.innerHTML = `<span class="spinner"></span>`;
          txt.className = "step-text text-[#f3f4f6] font-medium";
          if (window.Motion && typeof window.Motion.decryptText === "function") {
            window.Motion.decryptText(txt, PROGRESS_STEPS[idx], { duration: 420 });
          }
        } else {
          icon.innerHTML = `<span class="w-2 h-2 rounded-full bg-[#2f333a]"></span>`;
          txt.className = "step-text text-[#646a73]";
        }
      });
    };

    paint();
    clearInterval(state.progressTimer);
    state.progressTimer = setInterval(() => {
      if (activeIdx < PROGRESS_STEPS.length - 1) {
        activeIdx += 1;
        paint();
      }
    }, 1800);
  }

  function stopProgress() {
    clearInterval(state.progressTimer);
    state.progressTimer = null;
  }

  // ---------- Tab Indicator ----------

  function updateTabIndicator(tabName = state.activeTab) {
    const indicator = el("report-tab-indicator");
    const btn = document.querySelector(`#report-tabs .tab-item[data-tab="${tabName}"]`);
    if (!indicator || !btn || btn.classList.contains("hidden")) return;
    indicator.style.transform = `translateX(${btn.offsetLeft}px)`;
    indicator.style.width = `${btn.offsetWidth}px`;
  }

  // ---------- Plain-English Summary Generator ----------

  function buildHumanSummarySentences(scan) {
    const summary = scan.summary || {};
    const rdap = scan.rdap || {};
    const dns = scan.dns_headers?.dns || {};
    const http = scan.dns_headers?.http_headers || {};
    const crtsh = scan.crtsh || {};
    const shodan = scan.shodan_idb || {};
    const wi = scan.web_intel || null;

    const sentences = [];

    const regParts = [];
    if (rdap.status === "ok" && rdap.registrar) {
      const apexNote =
        rdap.queried_domain && rdap.queried_domain !== scan.domain
          ? ` (via parent domain ${rdap.queried_domain})`
          : "";
      regParts.push(`Registered through ${rdap.registrar}${apexNote}`);
    } else if (rdap.status !== "ok") {
      regParts.push("Public registration details weren’t available for this check");
    }

    const firstGeo = wi?.ip_geo?.results?.find((g) => g.status === "ok");
    if (firstGeo) {
      const hostName = firstGeo.isp || firstGeo.org;
      const loc = [firstGeo.city, firstGeo.country].filter(Boolean).join(", ");
      if (hostName && loc) regParts.push(`and hosted with ${hostName} in ${loc}`);
      else if (hostName) regParts.push(`and hosted with ${hostName}`);
    }
    if (regParts.length > 0) sentences.push(`${regParts.join(" ")}.`);

    const subCount = summary.subdomain_count ?? 0;
    const portCount = summary.open_port_count ?? 0;
    const subSourceNote =
      crtsh.source === "hackertarget_fallback"
        ? " (pulled from backup public records because certificate logs were busy)"
        : "";
    if (crtsh.status === "error") {
      sentences.push(
        `Certificate logs were temporarily busy, so subdomains couldn’t be listed this time; Shodan shows ${portCount} public open port${portCount === 1 ? "" : "s"}.`
      );
    } else {
      sentences.push(
        `We found ${subCount} public subdomain${subCount === 1 ? "" : "s"}${subSourceNote} and ${portCount} internet-facing port${portCount === 1 ? "" : "s"} in Shodan’s public records.`
      );
    }

    const spf = Boolean(dns.email_security?.spf_present);
    const dmarc = Boolean(dns.email_security?.dmarc_present);
    if (spf && dmarc) {
      sentences.push("Email spoofing protections (both SPF and DMARC) are turned on.");
    } else if (spf && !dmarc) {
      sentences.push("Allowed mail servers are listed (SPF), but there is no DMARC policy yet to tell inboxes how to handle fake senders.");
    } else if (!spf && dmarc) {
      sentences.push("A DMARC policy is published, though no SPF sender list was found on the root domain.");
    } else {
      sentences.push("No SPF or DMARC email spoofing rules were found, which can make it easier for scammers to imitate this domain.");
    }

    if (http.status === "ok") {
      const present = http.present_count ?? 0;
      const total = http.total_headers ?? 6;
      if (present === total) {
        sentences.push(`All ${total} standard browser safety headers are turned on.`);
      } else {
        sentences.push(
          `${present} of ${total} common browser safety headers are enabled, leaving ${total - present} worth considering.`
        );
      }
    } else {
      sentences.push("The site’s homepage didn’t respond in time, so browser safety headers weren’t checked.");
    }

    const cveCount = summary.cve_count ?? 0;
    if (cveCount > 0) {
      sentences.push(
        `Shodan lists ${cveCount} potential vulnerability lead${cveCount === 1 ? "" : "s"} matched from public software versions—these are leads to double-check, as hosts often apply security patches without changing version numbers.`
      );
    } else if (shodan.status === "ok") {
      sentences.push("Shodan didn’t link any known vulnerability leads to the resolved IP addresses.");
    }

    const ps = scan.port_scan;
    if (ps && ps.status === "ok") {
      const liveNums = Array.isArray(ps.open_port_numbers) ? ps.open_port_numbers : [];
      sentences.push(
        `An opt-in live TCP connect check scanned ${ps.ports_scanned ?? 0} ports on ${ps.target_ip || "the primary IP"} and found ${liveNums.length} open right now.`
      );
    }

    return sentences;
  }

  // ---------- Trend Line Chart with Vertical Crosshair ----------

  const verticalCrosshairPlugin = {
    id: "trendCrosshair",
    afterDatasetsDraw(chart) {
      const { ctx, chartArea, tooltip } = chart;
      if (!tooltip || !tooltip._active || tooltip._active.length === 0 || !chartArea) return;
      const x = tooltip._active[0].element.x;
      ctx.save();
      ctx.beginPath();
      ctx.setLineDash([3, 3]);
      ctx.moveTo(x, chartArea.top);
      ctx.lineTo(x, chartArea.bottom);
      ctx.lineWidth = 1;
      ctx.strokeStyle = "rgba(96, 165, 250, 0.45)";
      ctx.stroke();
      ctx.restore();
    },
  };

  // ---------- Render Report ----------

  function renderReport(scan, previousSummary = null) {
    stopProgress();
    state.scan = scan;

    el("progress-view").classList.add("hidden");
    el("report-error").classList.add("hidden");
    el("report-content").classList.remove("hidden");

    // Ensure BorderGlow cards match current theme immediately before paint
    const isLightNow = document.documentElement.dataset.theme === "light";
    if (window.BorderGlow && typeof window.BorderGlow.init === "function") {
      window.BorderGlow.init(el("report-content"));
    }
    document.querySelectorAll(".border-glow-card").forEach((card) => {
      card.classList.toggle("border-glow-card--light", isLightNow);
      card.style.removeProperty("--card-bg");
    });

    const summary = scan.summary || {};
    const domain = scan.domain || "";
    const scanId = scan.scan_id;
    const overallStatus = scan.overall_status ?? summary.overall_status ?? "partial";
    const scannedAt = scan.scanned_at ?? summary.scanned_at ?? "";

    document.title = `${domain} — PassiveRecon Report`;
    el("header-domain").textContent = domain;
    const titleEl = el("report-domain-title");
    if (window.Motion && typeof window.Motion.decryptText === "function") {
      window.Motion.decryptText(titleEl, domain, { duration: 420 });
    } else {
      titleEl.textContent = domain;
    }

    el("report-scan-ref").textContent = scanId ? `Report #${scanId}` : "";

    const originBadge = el("header-origin-badge");
    originBadge.classList.remove("hidden");
    if (state.origin === "cached") {
      originBadge.textContent = "Cached (last 10m)";
      originBadge.className = "status-pill status-neutral text-[11px]";
    } else if (state.origin === "live") {
      originBadge.textContent = "Fresh scan";
      originBadge.className = "status-pill status-good text-[11px]";
    } else {
      originBadge.textContent = "Saved snapshot";
      originBadge.className = "status-pill status-neutral text-[11px]";
    }

    const overallEl = el("report-overall-pill");
    if (overallStatus === "ok") {
      overallEl.className = "status-pill status-good";
      overallEl.textContent = "All checks complete";
    } else if (overallStatus === "partial") {
      overallEl.className = "status-pill status-warn";
      overallEl.textContent = "Partial results";
    } else {
      overallEl.className = "status-pill status-risk";
      overallEl.textContent = "Limited results";
    }

    const dur = typeof summary.duration_ms === "number" ? ` · took ${(summary.duration_ms / 1000).toFixed(1)}s` : "";
    el("report-meta-line").textContent = `Checked ${formatUtc(scannedAt)} (${formatRelative(scannedAt)})${dur}`;
    el("recheck-fresh-link").setAttribute("href", `/report?domain=${encodeURIComponent(domain)}&force=true`);

    if (scanId) {
      el("export-toggle").disabled = false;
      el("delete-toggle").disabled = false;
      el("export-md").setAttribute("href", `/api/scans/${encodeURIComponent(scanId)}/export?format=markdown`);
      el("export-json").setAttribute("href", `/api/scans/${encodeURIComponent(scanId)}/export?format=json`);
      el("delete-domain-label").textContent = `Delete all scans for ${domain}`;
      if (state.navCtrl && typeof state.navCtrl.updateCards === "function") {
        state.navCtrl.updateCards(buildNavCards(scanId));
      }
    }

    // Subtle celebration spark when a live scan finishes
    if (state.origin === "live") {
      requestAnimationFrame(() => {
        sparkFromEl(titleEl, { shape: "streak", ring: true, sparkCount: 10, sparkRadius: 34 });
      });
    }

    el("human-summary").innerHTML = buildHumanSummarySentences(scan)
      .map((s) => `<p>${escapeHtml(s)}</p>`)
      .join("");

    renderDiffSection(scan, previousSummary);
    renderFindingsGrid(scan);
    renderTrendSection(domain);

    const hasWebIntel = Boolean(scan.web_intel && typeof scan.web_intel === "object");
    el("tab-btn-web-intel").classList.toggle("hidden", !hasWebIntel);

    renderOverviewTab(scan);
    renderSubdomainsTab(scan);
    renderPortsTab(scan);
    renderDnsHeadersTab(scan);
    renderDomainInfoTab(scan);
    if (hasWebIntel) {
      renderWebIntelTab(scan);
    } else if (state.activeTab === "web-intel") {
      switchTab("overview");
    }

    requestAnimationFrame(() => {
      updateTabIndicator(state.activeTab);
      initReportScrollReveals();
      if (typeof window.refreshScrollReveal === "function") window.refreshScrollReveal();
    });

    if (scanId && window.location.pathname === "/report") {
      window.history.replaceState({}, "", `/report/${encodeURIComponent(scanId)}`);
    }
  }

  function renderDiffSection(scan, previousSummary) {
    const diff = scan.diff || {};
    const section = el("diff-section");
    if (!diff.has_changes) {
      section.classList.add("hidden");
      return;
    }

    section.classList.remove("hidden");
    if (window.BorderGlow && typeof window.BorderGlow.triggerSweep === "function") {
      window.BorderGlow.triggerSweep(section);
    }
    el("diff-prev-label").textContent = diff.previous_scan_id
      ? `Compared with report #${diff.previous_scan_id} (${formatUtc(diff.previous_scanned_at)})`
      : "";

    const sourceNote = el("diff-source-note");
    const currSrc = scan.crtsh?.source ?? scan.summary?.subdomain_source ?? null;
    const prevSrc = previousSummary?.subdomain_source ?? null;
    if (prevSrc && currSrc && prevSrc !== currSrc) {
      sourceNote.textContent = `Heads up: subdomain records came from "${currSrc}" this time (previous check used "${prevSrc}"), which often explains sudden subdomain count differences.`;
      sourceNote.classList.remove("hidden");
    } else {
      sourceNote.classList.add("hidden");
    }

    const lines = [];
    const summarizeDelta = (items, verb, noun) => {
      if (!Array.isArray(items) || items.length === 0) return;
      const preview = items.slice(0, 6).map((v) => `<span class="font-mono text-[#f3f4f6]">${escapeHtml(v)}</span>`).join(", ");
      const extra = items.length > 6 ? ` <span class="text-[#8b919a]">and ${items.length - 6} more</span>` : "";
      lines.push(`<li><strong class="text-[#f3f4f6] font-medium">${verb} ${items.length} ${noun}:</strong> ${preview}${extra}</li>`);
    };

    summarizeDelta(diff.new_subdomains, "Added", "subdomain" + ((diff.new_subdomains || []).length === 1 ? "" : "s"));
    summarizeDelta(diff.removed_subdomains, "No longer listed", "subdomain" + ((diff.removed_subdomains || []).length === 1 ? "" : "s"));
    summarizeDelta(diff.new_ports, "Newly seen", "port" + ((diff.new_ports || []).length === 1 ? "" : "s"));
    summarizeDelta(diff.removed_ports, "No longer listed", "port" + ((diff.removed_ports || []).length === 1 ? "" : "s"));
    summarizeDelta(diff.new_vulns, "Newly linked", "vulnerability lead" + ((diff.new_vulns || []).length === 1 ? "" : "s"));
    summarizeDelta(diff.removed_vulns, "Cleared", "vulnerability lead" + ((diff.removed_vulns || []).length === 1 ? "" : "s"));

    if (diff.header_score_changed) {
      const hc = diff.header_score_changed;
      lines.push(
        `<li><strong class="text-[#f3f4f6] font-medium">Browser safety headers changed:</strong> moved from <span class="font-mono">${escapeHtml(hc.old)}/${escapeHtml(hc.total)}</span> to <span class="font-mono">${escapeHtml(hc.new)}/${escapeHtml(hc.total)}</span>.</li>`
      );
    }

    el("diff-list").innerHTML = lines.join("");
  }

  function renderFindingsGrid(scan) {
    const s = scan.summary || {};
    const dns = scan.dns_headers?.dns || {};
    const http = scan.dns_headers?.http_headers || {};
    const rdap = scan.rdap || {};
    const crtsh = scan.crtsh || {};
    const shodan = scan.shodan_idb || {};

    const spf = Boolean(dns.email_security?.spf_present);
    const dmarc = Boolean(dns.email_security?.dmarc_present);
    const emailTone = spf && dmarc ? "good" : spf || dmarc ? "warn" : "risk";
    const emailStatus = spf && dmarc ? "Good" : spf || dmarc ? "Needs attention" : "At risk";
    const emailValue = `${spf ? "SPF on" : "No SPF"} · ${dmarc ? "DMARC on" : "No DMARC"}`;
    const emailMeaning =
      spf && dmarc
        ? "Inboxes have rules to spot spoofed senders."
        : spf && !dmarc
        ? "Mail servers are listed, but there’s no rule telling inboxes how to handle fake senders."
        : !spf && dmarc
        ? "A policy exists, but authorized sending servers aren’t listed."
        : "No email anti-spoofing rules were published on this domain.";

    const hdrPresent = http.present_count ?? 0;
    const hdrTotal = http.total_headers ?? 6;
    const hdrTone = http.status !== "ok" ? "neutral" : hdrPresent >= 5 ? "good" : hdrPresent >= 2 ? "warn" : "risk";
    const hdrStatus = http.status !== "ok" ? "Unavailable" : hdrPresent >= 5 ? "Good" : hdrPresent >= 2 ? "Review" : "Needs attention";
    const hdrMeaning =
      http.status !== "ok"
        ? "We couldn’t reach the homepage to read browser rules."
        : hdrPresent === hdrTotal
        ? "All common browser safety rules are turned on."
        : `${hdrTotal - hdrPresent} common browser safety rule${hdrTotal - hdrPresent === 1 ? " isn’t" : "s aren’t"} turned on yet.`;

    const subCount = s.subdomain_count ?? 0;
    const subTone = crtsh.status === "error" ? "neutral" : subCount > 20 ? "warn" : "good";
    const subStatus = crtsh.status === "error" ? "Unavailable" : subCount > 20 ? "Review" : "Good";
    const subMeaning =
      crtsh.status === "error"
        ? "Certificate logs were busy during this check."
        : crtsh.source === "hackertarget_fallback"
        ? "Loaded from backup public records instead of certificate logs."
        : subCount === 0
        ? "No extra public subdomains were found in certificate logs."
        : "Other public addresses under this domain—worth checking none are forgotten.";

    const portCount = s.open_port_count ?? 0;
    const portTone = shodan.status === "error" ? "neutral" : portCount > 4 ? "warn" : "good";
    const portStatus = shodan.status === "error" ? "Unavailable" : portCount > 4 ? "Review" : "Good";
    const portMeaning =
      shodan.status === "error"
        ? "Public port records weren’t available right now."
        : portCount === 0
        ? "No open ports appear in Shodan’s public database."
        : "Services facing the public internet according to Shodan’s records.";

    const cveCount = s.cve_count ?? 0;
    const cveTone = shodan.status === "error" ? "neutral" : cveCount > 0 ? "warn" : "good";
    const cveStatus = shodan.status === "error" ? "Unavailable" : cveCount > 0 ? "Review" : "Good";
    const cveMeaning =
      cveCount > 0
        ? "Matched from public version info—may already be patched by the host."
        : shodan.status === "error"
        ? "Couldn’t look up public vulnerability records this time."
        : "No version-based vulnerability leads reported by Shodan.";

    let regDays = null;
    if (rdap.expiration_date) {
      const exp = new Date(rdap.expiration_date);
      if (!Number.isNaN(exp.getTime())) regDays = Math.floor((exp.getTime() - Date.now()) / 86400000);
    }
    const regTone = rdap.status !== "ok" ? "neutral" : regDays !== null && regDays < 30 ? "risk" : regDays !== null && regDays < 90 ? "warn" : "good";
    const regStatus = rdap.status !== "ok" ? "Unavailable" : regDays !== null && regDays < 30 ? "Needs attention" : regDays !== null && regDays < 90 ? "Review" : "Good";
    const regValue = rdap.status === "ok" && rdap.expiration_date ? `Exp. ${formatDateOnly(rdap.expiration_date)}` : "—";
    const regMeaning =
      rdap.status !== "ok"
        ? "Public registry details weren’t available for this domain."
        : regDays !== null
        ? regDays < 0
          ? "This registration appears expired."
          : `Valid for about ${regDays} more days (${rdap.registrar || "registrar listed"}).`
        : `Registered via ${rdap.registrar || "a public registrar"}.`;

    const cards = [
      { key: "email", title: "Email Protection", tone: emailTone, status: emailStatus, value: emailValue, meaning: emailMeaning },
      { key: "headers", title: "Browser Safety Rules", tone: hdrTone, status: hdrStatus, count: http.status === "ok" ? hdrPresent : null, suffix: ` of ${hdrTotal}`, value: "Unreachable", meaning: hdrMeaning },
      { key: "subs", title: "Public Subdomains", tone: subTone, status: subStatus, count: crtsh.status === "error" ? null : subCount, suffix: "", value: "—", meaning: subMeaning },
      { key: "ports", title: "Exposed Ports", tone: portTone, status: portStatus, count: shodan.status === "error" ? null : portCount, suffix: "", value: "—", meaning: portMeaning },
      { key: "cves", title: "Vulnerability Leads", tone: cveTone, status: cveStatus, count: shodan.status === "error" ? null : cveCount, suffix: "", value: "—", meaning: cveMeaning },
      { key: "reg", title: "Domain Registration", tone: regTone, status: regStatus, value: regValue, meaning: regMeaning },
    ];

    const grid = el("findings-grid");
    grid.innerHTML = cards
      .map(
        (c) => `
          <div class="surface spotlight-card p-4 flex flex-col justify-between gap-2.5">
            <div class="flex items-center justify-between gap-2">
              <span class="text-[13px] font-medium text-[#8b919a]">${escapeHtml(c.title)}</span>
              ${pill(c.tone, c.status)}
            </div>
            <div class="font-mono text-[20px] font-medium text-[#f3f4f6] tabular-nums" data-finding-val="${c.key}">${escapeHtml(c.count !== undefined && c.count !== null ? `${c.count}${c.suffix || ""}` : c.value)}</div>
            <p class="text-[12.5px] leading-relaxed text-[#8b919a] border-t border-[#23262b] pt-2.5">
              <span class="text-[#c7ccd4] font-medium">What this means:</span> ${escapeHtml(c.meaning)}
            </p>
          </div>
        `
      )
      .join("");

    if (window.Motion && typeof window.Motion.animateCount === "function") {
      for (const c of cards) {
        if (c.count !== undefined && c.count !== null) {
          const valEl = grid.querySelector(`[data-finding-val="${c.key}"]`);
          window.Motion.animateCount(valEl, c.count, { duration: 650, suffix: c.suffix || "" });
        }
      }
    }
  }

  const RIBBON_METRICS = {
    subdomains: {
      label: "Public Subdomains",
      unit: "subdomains",
      color: "#60a5fa",
      extract: (s) => Number(s.summary?.subdomain_count ?? 0),
    },
    ports: {
      label: "Exposed Ports",
      unit: "ports",
      color: "#38bdf8",
      extract: (s) => Number(s.summary?.open_port_count ?? 0),
    },
    cves: {
      label: "Vulnerability Leads",
      unit: "CVEs",
      color: "#f59e0b",
      extract: (s) => Number(s.summary?.cve_count ?? 0),
    },
    headers: {
      label: "Browser Safety Headers",
      unit: "/ 6 headers",
      color: "#34d399",
      extract: (s) => Number(s.summary?.security_headers_present ?? 0),
    },
  };

  function buildRibbonSeries(scans, metricKey) {
    const spec = RIBBON_METRICS[metricKey] || RIBBON_METRICS.subdomains;
    const data = scans.map((s) => ({
      label: `${formatUtc(s.scanned_at)} · #${s.id}`,
      shortLabel: `${formatDateOnly(s.scanned_at).slice(5)} #${s.id}`,
      value: spec.extract(s),
      scan_id: s.id,
      status: s.overall_status,
    }));
    return { spec, data };
  }

  function updateRibbonMeta(item) {
    const metaEl = el("ribbon-active-meta");
    const openEl = el("ribbon-open-scan");
    if (!item || !item.scan_id) {
      metaEl.textContent = "";
      openEl.classList.add("hidden");
      return;
    }
    metaEl.textContent = `Scan #${item.scan_id} · ${item.status || "saved"} · ${item.label.split(" · ")[0]}`;
    openEl.textContent = `Open Scan #${item.scan_id} →`;
    openEl.setAttribute("href", `/report/${encodeURIComponent(item.scan_id)}`);
    openEl.classList.remove("hidden");
  }

  function paintRibbonMetricButtons() {
    document.querySelectorAll("#ribbon-metrics button[data-metric]").forEach((btn) => {
      const active = btn.dataset.metric === state.activeMetric;
      btn.className = active
        ? "rounded-md px-2.5 py-1 text-[12px] font-medium bg-[#1f242c] text-[#f3f4f6] cursor-pointer transition-colors"
        : "rounded-md px-2.5 py-1 text-[12px] font-medium text-[#8b919a] hover:text-[#f3f4f6] cursor-pointer transition-colors";
    });
  }

  function renderRibbonMetric(metricKey) {
    state.activeMetric = metricKey;
    paintRibbonMetricButtons();
    const { spec, data } = buildRibbonSeries(state.historyScans, metricKey);
    if (!window.ActivityRibbon || typeof window.ActivityRibbon.mount !== "function") return;

    if (!state.ribbonCtrl) {
      state.ribbonCtrl = window.ActivityRibbon.mount(el("activity-ribbon-host"), {
        label: spec.label,
        unit: spec.unit,
        data,
        height: 150,
        color: spec.color,
        onChange: (item) => updateRibbonMeta(item),
        onSelect: (item) => {
          if (item?.scan_id) window.location.href = `/report/${encodeURIComponent(item.scan_id)}`;
        },
      });
    } else {
      state.ribbonCtrl.update({ label: spec.label, unit: spec.unit, data });
    }
  }

  async function renderTrendSection(domain) {
    if (state.ribbonCtrl) {
      state.ribbonCtrl.destroy();
      state.ribbonCtrl = null;
    }

    const empty = el("trend-empty");
    const countEl = el("trend-count");

    try {
      const resp = await fetch(`/api/history?domain=${encodeURIComponent(domain)}&limit=30`);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const payload = await resp.json();
      const scans = Array.isArray(payload.scans) ? [...payload.scans].reverse() : [];
      state.historyScans = scans;
      state.domainScanCount = scans.length;

      countEl.textContent = `${scans.length} saved check${scans.length === 1 ? "" : "s"}`;
      el("delete-domain-btn").classList.toggle("hidden", scans.length < 1);
      el("delete-domain-label").textContent =
        scans.length > 1 ? `Delete all ${scans.length} scans for ${domain}` : `Delete all scans for ${domain}`;

      empty.classList.toggle("hidden", scans.length >= 2);
      renderRibbonMetric(state.activeMetric);
    } catch {
      empty.textContent = "Change history isn’t available right now.";
      empty.classList.remove("hidden");
    }
  }

  // ---------- Tabs ----------

  const RISKY_PORT_LABELS = {
    21: "FTP",
    23: "Telnet",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
  };

  const HEADER_RECOMMENDED_VALUES = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  };

  function copySnippetText(text, btn) {
    const markCopied = () => {
      const orig = btn.dataset.origLabel || "Copy";
      btn.textContent = "Copied";
      btn.classList.add("is-copied");
      sparkFromEl(btn, { shape: "dot", sparkColor: ["#34d399", "#e5e7eb"], sparkCount: 6, sparkRadius: 18 });
      clearTimeout(btn._copyTimer);
      btn._copyTimer = setTimeout(() => {
        btn.textContent = orig;
        btn.classList.remove("is-copied");
      }, 1600);
    };

    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(text).then(markCopied).catch(() => {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        try {
          document.execCommand("copy");
          markCopied();
        } catch {}
        document.body.removeChild(ta);
      });
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        markCopied();
      } catch {}
      document.body.removeChild(ta);
    }
  }

  function makeFixCard(title, badgeText, noteText) {
    const card = document.createElement("div");
    card.className = "rounded-lg border border-[#23262b] bg-[#0f1114] p-4 space-y-2.5 fix-card";

    const head = document.createElement("div");
    head.className = "flex flex-wrap items-center justify-between gap-2";

    const titleEl = document.createElement("h4");
    titleEl.className = "text-[13px] font-semibold text-[#f3f4f6]";
    titleEl.textContent = title;
    head.appendChild(titleEl);

    if (badgeText) {
      const badge = document.createElement("span");
      badge.className = "status-pill status-warn text-[11px]";
      badge.textContent = badgeText;
      head.appendChild(badge);
    }

    card.appendChild(head);

    if (noteText) {
      const note = document.createElement("p");
      note.className = "text-[12px] leading-relaxed text-[#8b919a]";
      note.textContent = noteText;
      card.appendChild(note);
    }

    return card;
  }

  function makeCodeBlock(getTextFn) {
    const wrap = document.createElement("div");
    wrap.className = "relative rounded-md border border-[#23262b] bg-[#0b0c0e]";

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "fix-copy-btn print-hide";
    copyBtn.dataset.origLabel = "Copy";
    copyBtn.textContent = "Copy";
    copyBtn.addEventListener("click", () => copySnippetText(getTextFn(), copyBtn));

    const pre = document.createElement("pre");
    pre.className = "overflow-x-auto p-3 pr-20 font-mono text-[12px] leading-relaxed text-[#d1d5db] whitespace-pre";
    const code = document.createElement("code");
    code.textContent = getTextFn();
    pre.appendChild(code);

    wrap.appendChild(copyBtn);
    wrap.appendChild(pre);
    return { wrap, code };
  }

  function buildSuggestedFixesElement(scan) {
    const domain = String(scan.domain || "example.com").trim() || "example.com";
    const dns = scan.dns_headers?.dns || {};
    const http = scan.dns_headers?.http_headers || {};
    const shodanResults = Array.isArray(scan.shodan_idb?.results) ? scan.shodan_idb.results : [];
    const livePorts = Array.isArray(scan.port_scan?.open_port_numbers) ? scan.port_scan.open_port_numbers : [];

    const cards = [];

    // 1. Missing HTTP Security Headers (only headers actually missing)
    const rawMissing = Array.isArray(http.missing_headers) ? http.missing_headers : [];
    const missingHeaders = rawMissing.filter((h) => Object.prototype.hasOwnProperty.call(HEADER_RECOMMENDED_VALUES, h));
    if (missingHeaders.length > 0 && http.status === "ok") {
      const nginxSnippet = missingHeaders
        .map((h) => `add_header ${h} "${HEADER_RECOMMENDED_VALUES[h]}" always;`)
        .join("\n");

      const vercelHeaders = missingHeaders.map((h) => ({
        key: h,
        value: HEADER_RECOMMENDED_VALUES[h],
      }));
      const vercelSnippet = JSON.stringify(
        {
          headers: [
            {
              source: "/(.*)",
              headers: vercelHeaders,
            },
          ],
        },
        null,
        2
      );

      let format = "nginx";
      const card = makeFixCard(
        "Missing HTTP Security Headers",
        `${missingHeaders.length} missing`,
        "Only the headers missing from this site are included below. Test Content-Security-Policy in report-only mode first if your site loads third-party scripts."
      );

      const toggleRow = document.createElement("div");
      toggleRow.className = "inline-flex items-center gap-1 rounded-md border border-[#23262b] bg-[#121417] p-0.5 print-hide";

      const btnNginx = document.createElement("button");
      btnNginx.type = "button";
      btnNginx.className = "fix-format-btn is-active";
      btnNginx.textContent = "Nginx";

      const btnVercel = document.createElement("button");
      btnVercel.type = "button";
      btnVercel.className = "fix-format-btn";
      btnVercel.textContent = "vercel.json";

      toggleRow.appendChild(btnNginx);
      toggleRow.appendChild(btnVercel);
      card.appendChild(toggleRow);

      const getCurrentSnippet = () => (format === "nginx" ? nginxSnippet : vercelSnippet);
      const { wrap, code } = makeCodeBlock(getCurrentSnippet);
      card.appendChild(wrap);

      const setFormat = (next) => {
        format = next;
        btnNginx.classList.toggle("is-active", next === "nginx");
        btnVercel.classList.toggle("is-active", next === "vercel");
        code.textContent = getCurrentSnippet();
      };
      btnNginx.addEventListener("click", () => setFormat("nginx"));
      btnVercel.addEventListener("click", () => setFormat("vercel"));

      cards.push(card);
    }

    // 2. Missing DMARC
    if (!dns.email_security?.dmarc_present) {
      const recordHost = `_dmarc.${domain}`;
      const recordValue = `v=DMARC1; p=none; rua=mailto:security@${domain}`;
      const card = makeFixCard(
        `Missing DMARC Record (${recordHost})`,
        "Email spoofing",
        "Add this TXT record in your DNS manager. Using p=none monitors reports first without blocking or disrupting legitimate email delivery."
      );
      const { wrap } = makeCodeBlock(() => `${recordHost}  TXT  "${recordValue}"`);
      card.appendChild(wrap);
      cards.push(card);
    }

    // 3. Missing SPF
    if (!dns.email_security?.spf_present) {
      const card = makeFixCard(
        "Missing SPF Record",
        "Email authentication",
        "Publish a v=spf1 TXT record on your root domain using the exact include statement from your real mail provider (for example Google Workspace or Microsoft 365). Avoid guessing IPs—if this domain never sends email, publish v=spf1 -all."
      );
      cards.push(card);
    }

    // 4. Risky Open Ports (from live TCP scan or Shodan InternetDB)
    const exposedPorts = new Set();
    livePorts.forEach((p) => {
      if (Object.prototype.hasOwnProperty.call(RISKY_PORT_LABELS, p)) exposedPorts.add(Number(p));
    });
    shodanResults.forEach((host) => {
      const ports = Array.isArray(host?.ports) ? host.ports : [];
      ports.forEach((p) => {
        if (Object.prototype.hasOwnProperty.call(RISKY_PORT_LABELS, p)) exposedPorts.add(Number(p));
      });
    });

    if (exposedPorts.size > 0) {
      const sortedRisky = Array.from(exposedPorts).sort((a, b) => a - b);
      const card = makeFixCard(
        "Risky Administrative or Database Ports Exposed",
        `${sortedRisky.length} flagged`,
        "Publicly reachable database or remote-admin services expand your attack surface and attract automated brute-force traffic."
      );
      const list = document.createElement("ul");
      list.className = "space-y-1.5 text-[12px] text-[#d1d5db]";
      sortedRisky.forEach((port) => {
        const li = document.createElement("li");
        li.className = "flex items-start gap-2";
        const dot = document.createElement("span");
        dot.className = "mt-1.5 w-1.5 h-1.5 rounded-full shrink-0 bg-[#f87171]";
        const msg = document.createElement("span");
        msg.textContent = `Restrict port ${port} (${RISKY_PORT_LABELS[port]}) to VPN/allowlisted IPs rather than exposing it publicly.`;
        li.appendChild(dot);
        li.appendChild(msg);
        list.appendChild(li);
      });
      card.appendChild(list);
      cards.push(card);
    }

    if (cards.length === 0) return null;

    const details = document.createElement("details");
    details.open = true;
    details.className = "suggested-fixes mt-8 pt-6 border-t border-[#23262b]";

    const summary = document.createElement("summary");
    summary.className = "suggested-fixes-summary cursor-pointer select-none flex items-center justify-between gap-3";

    const sumLeft = document.createElement("div");
    sumLeft.className = "flex items-center gap-2.5";
    const sumTitle = document.createElement("h3");
    sumTitle.className = "text-[15px] font-semibold text-[#f3f4f6]";
    sumTitle.textContent = "Suggested Fixes";
    const sumCount = document.createElement("span");
    sumCount.className = "font-mono text-[11px] px-2 py-0.5 rounded-full border border-[#23262b] bg-[#16191e] text-[#8b919a]";
    sumCount.textContent = `${cards.length}`;
    sumLeft.appendChild(sumTitle);
    sumLeft.appendChild(sumCount);

    const chevron = document.createElement("span");
    chevron.className = "suggested-fixes-chevron text-[12px] text-[#8b919a] print-hide";
    chevron.textContent = "Toggle";

    summary.appendChild(sumLeft);
    summary.appendChild(chevron);
    details.appendChild(summary);

    const body = document.createElement("div");
    body.className = "mt-4 grid grid-cols-1 xl:grid-cols-2 gap-4";
    cards.forEach((c) => body.appendChild(c));
    details.appendChild(body);

    return details;
  }

  function renderOverviewTab(scan) {
    const dns = scan.dns_headers?.dns || {};
    const http = scan.dns_headers?.http_headers || {};
    const rdap = scan.rdap || {};
    const shodan = scan.shodan_idb || {};
    const wi = scan.web_intel || null;

    const solid = [];
    const tighten = [];

    if (dns.email_security?.spf_present) {
      solid.push("SPF record is published to list authorized email servers.");
    } else {
      tighten.push("Add an SPF record so inboxes know which servers can legitimately send email for this domain.");
    }

    if (dns.email_security?.dmarc_present) {
      solid.push("DMARC policy is published to guide inboxes on spoofed email.");
    } else {
      tighten.push("Publish a _dmarc TXT record (even starting with p=none for monitoring) to reduce email spoofing.");
    }

    if (http.status === "ok") {
      if (http.scheme_used === "https") solid.push("Website responds over encrypted HTTPS.");
      else tighten.push("Website responded over unencrypted HTTP rather than HTTPS.");

      const missing = Array.isArray(http.missing_headers) ? http.missing_headers : [];
      if (missing.length === 0) solid.push("All 6 common browser safety headers are configured.");
      else tighten.push(`Consider enabling the missing browser safety header${missing.length === 1 ? "" : "s"}: ${missing.join(", ")}.`);

      if (http.server && /\d/.test(http.server)) {
        tighten.push(`The Server header reveals a specific version (${http.server}). Hiding exact version numbers reduces guesswork.`);
      }
    }

    if (rdap.status === "ok" && rdap.expiration_date) {
      const days = Math.floor((new Date(rdap.expiration_date).getTime() - Date.now()) / 86400000);
      if (days > 90) solid.push(`Domain registration is valid for about ${days} more days.`);
      else if (days >= 0) tighten.push(`Domain registration expires in ${days} days—confirm auto-renewal is on.`);
    }

    const cveCount = scan.summary?.cve_count ?? 0;
    if (cveCount > 0) {
      tighten.push(`Review the ${cveCount} Shodan vulnerability lead${cveCount === 1 ? "" : "s"} against your actual server patch level (OS packages often backport fixes).`);
    } else if (shodan.status === "ok") {
      solid.push("No public vulnerability leads were matched by Shodan.");
    }

    if (wi?.tls?.status === "ok") {
      const d = wi.tls.days_until_expiry;
      if (typeof d === "number" && d > 30) solid.push(`Live TLS certificate (${wi.tls.tls_version || "HTTPS"}) is valid for ${d} more days.`);
      else if (typeof d === "number") tighten.push(`Live TLS certificate expires in ${d} days—check automatic renewal.`);
    }

    if (wi?.surface?.security_txt?.present) {
      solid.push("security.txt is published so researchers know how to report issues responsibly.");
    } else if (wi?.surface) {
      tighten.push("Optional: publish /.well-known/security.txt with a security contact address.");
    }

    if (wi?.surface?.cookie_issues_count > 0) {
      tighten.push(`${wi.surface.cookie_issues_count} homepage cookie${wi.surface.cookie_issues_count === 1 ? " is" : "s are"} missing recommended HttpOnly, Secure, or SameSite flags.`);
    }

    const listBlock = (items, tone) =>
      items.length
        ? `<ul class="space-y-2.5 text-[14px] leading-relaxed text-[#d1d5db]">
             ${items
               .map(
                 (t) => `<li class="flex items-start gap-2.5">
                           <span class="mt-2 w-1.5 h-1.5 rounded-full shrink-0 ${tone === "good" ? "bg-[#34d399]" : "bg-[#fbbf24]"}"></span>
                           <span>${escapeHtml(t)}</span>
                         </li>`
               )
               .join("")}
           </ul>`
        : `<p class="text-[13px] text-[#646a73]">Nothing to note here.</p>`;

    el("panel-overview").innerHTML = `
      <div class="grid grid-cols-1 xl:grid-cols-2 gap-8">
        <div>
          <h3 class="text-[15px] font-semibold text-[#f3f4f6] mb-3">What looks solid</h3>
          ${listBlock(solid, "good")}
        </div>
        <div class="xl:border-l xl:border-[#23262b] xl:pl-8">
          <h3 class="text-[15px] font-semibold text-[#f3f4f6] mb-3">Worth tightening up</h3>
          ${listBlock(tighten, "warn")}
        </div>
      </div>
    `;

    const fixesEl = buildSuggestedFixesElement(scan);
    if (fixesEl) {
      el("panel-overview").appendChild(fixesEl);
    }
  }

  function renderSubdomainsTab(scan) {
    const crtsh = scan.crtsh || {};
    const subs = Array.isArray(crtsh.subdomains) ? crtsh.subdomains : [];
    const panel = el("panel-subdomains");

    let sourceNotice = "";
    if (crtsh.status === "error") {
      sourceNotice = `<div class="rounded-lg border border-[#23262b] bg-[#0f1114] px-4 py-3 text-[13px] text-[#c7ccd4]">${escapeHtml(calmUpstreamError("crtsh", crtsh.error))}</div>`;
    } else if (crtsh.source === "hackertarget_fallback") {
      sourceNotice = `<div class="rounded-lg border border-[#23262b] bg-[#0f1114] px-4 py-3 text-[13px] text-[#c7ccd4]">Certificate logs were temporarily busy, so these subdomains came from HackerTarget’s public passive records instead.</div>`;
    }

    panel.innerHTML = `
      <div class="space-y-4">
        <p class="text-[13px] text-[#8b919a] max-w-[75ch]">
          Subdomains are separate addresses under the same domain (like <span class="font-mono text-[#c7ccd4]">mail.</span> or <span class="font-mono text-[#c7ccd4]">staging.</span>). Forgotten or old subdomains are a common blind spot because they often run older software than the main site.
        </p>
        ${sourceNotice}
        <div class="flex flex-wrap items-center justify-between gap-2.5">
          <input
            id="sub-filter"
            type="text"
            placeholder="Filter subdomains…"
            class="focus-ring h-9 w-full sm:w-80 rounded-md border border-[#23262b] bg-[#0b0c0e] px-3 font-mono text-[12px] text-[#f3f4f6] placeholder-[#646a73]"
          />
          <div class="flex items-center gap-2.5">
            <span id="sub-count" class="font-mono text-[12px] text-[#8b919a]">${subs.length}</span>
            <span class="inline-flex" data-magnet data-magnet-padding="52" data-magnet-strength="3" data-magnet-max-offset="9" data-magnet-scale="1.02" data-magnet-exclusive="true">
              <button id="sub-copy-btn" type="button" class="btn-secondary glare-hover h-9 px-3 text-[12px]" ${subs.length === 0 ? "disabled" : ""}>Copy All</button>
            </span>
          </div>
        </div>
        <div id="sub-grid" class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4 gap-2"></div>
      </div>
    `;

    const draw = () => {
      const q = (el("sub-filter").value || "").trim().toLowerCase();
      const filtered = q ? subs.filter((s) => s.toLowerCase().includes(q)) : subs;
      el("sub-count").textContent = q ? `${filtered.length} of ${subs.length}` : `${subs.length} found`;
      el("sub-grid").innerHTML = filtered.length
        ? filtered
            .map(
              (s) => `<div class="rounded-md border border-[#23262b] bg-[#0b0c0e] px-3 py-2 font-mono text-[12px] text-[#e5e7eb] truncate" title="${escapeHtml(s)}">${escapeHtml(s)}</div>`
            )
            .join("")
        : `<div class="col-span-full py-8 text-center text-[13px] text-[#646a73]">${subs.length === 0 ? "No public subdomains listed for this check." : "No subdomains match your filter."}</div>`;
    };

    el("sub-filter").addEventListener("input", draw);
    el("sub-copy-btn").addEventListener("click", async (evt) => {
      const q = (el("sub-filter").value || "").trim().toLowerCase();
      const list = q ? subs.filter((s) => s.toLowerCase().includes(q)) : subs;
      if (!list.length) return;
      const btn = el("sub-copy-btn");
      try {
        await navigator.clipboard.writeText(list.join("\n"));
      } catch {
        const ta = document.createElement("textarea");
        ta.value = list.join("\n");
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        document.body.removeChild(ta);
      }
      sparkFromEl(btn, { shape: "dot", sparkColor: ["#34d399", "#e5e7eb"], sparkCount: 8, sparkRadius: 24 });
      btn.textContent = "Copied";
      window.Motion?.showToast(`Copied ${list.length} subdomain${list.length === 1 ? "" : "s"}`, "good");
      setTimeout(() => {
        btn.textContent = "Copy All";
      }, 1500);
      void evt;
    });

    draw();
    if (window.Magnet && typeof window.Magnet.refresh === "function") {
      window.Magnet.refresh();
    }
  }

  function renderPortsTab(scan) {
    if (state.portsChart) {
      state.portsChart.destroy();
      state.portsChart = null;
    }

    const shodan = scan.shodan_idb || {};
    const results = Array.isArray(shodan.results) ? shodan.results : [];
    const panel = el("panel-ports");
    const portScan = scan.port_scan || null;

    // Build opt-in Live TCP Connect Scan section (shown above Shodan records)
    let liveScanBlock = "";
    if (portScan && portScan.status === "ok") {
      const openItems = Array.isArray(portScan.open_ports) ? portScan.open_ports : [];
      const comp = portScan.comparison_with_shodan || {};
      const chipList = (nums, tone) =>
        Array.isArray(nums) && nums.length
          ? nums.map((n) => pill(tone, String(n))).join(" ")
          : `<span class="text-[12px] text-[#646a73]">None</span>`;

      const openRows = openItems.length
        ? `<div class="overflow-x-auto rounded-md border border-[#23262b]">
             <table class="w-full text-left border-collapse text-[12px]">
               <thead>
                 <tr class="border-b border-[#23262b] bg-[#0f1114] text-[#646a73]">
                   <th class="px-3 py-2 font-medium">Port</th>
                   <th class="px-3 py-2 font-medium">Service</th>
                   <th class="px-3 py-2 font-medium">Latency</th>
                   <th class="px-3 py-2 font-medium">Banner</th>
                 </tr>
               </thead>
               <tbody class="divide-y divide-[#23262b]">
                 ${openItems
                   .map(
                     (item) => `
                       <tr>
                         <td class="px-3 py-2 font-mono font-medium text-[#f3f4f6]">${escapeHtml(item.port)}</td>
                         <td class="px-3 py-2 text-[#c7ccd4]">${escapeHtml(item.service)} <span class="text-[#646a73]">— ${escapeHtml(item.meaning || "")}</span></td>
                         <td class="px-3 py-2 font-mono text-[#8b919a] whitespace-nowrap">${escapeHtml(item.latency_ms)} ms</td>
                         <td class="px-3 py-2 font-mono text-[11px] text-[#93c5fd] break-all">${item.banner ? escapeHtml(item.banner) : `<span class="text-[#646a73]">—</span>`}</td>
                       </tr>
                     `
                   )
                   .join("")}
               </tbody>
             </table>
           </div>`
        : `<p class="text-[13px] text-[#8b919a]">No open ports answered TCP connect on the ${escapeHtml(portScan.ports_scanned ?? 0)} checked ports.</p>`;

      liveScanBlock = `
        <div class="surface-subtle spotlight-card p-5 space-y-4">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex items-center gap-2.5">
              <h3 class="text-[15px] font-semibold text-[#f3f4f6]">Live TCP connect scan</h3>
              ${pill("good", `${openItems.length} open`)}
            </div>
            <span class="font-mono text-[12px] text-[#8b919a]">
              ${escapeHtml(portScan.target_ip || "")} · ${escapeHtml(portScan.ports_scanned ?? 0)} ports · ${escapeHtml(portScan.duration_ms ?? 0)} ms
            </span>
          </div>
          ${openRows}
          <div class="grid grid-cols-1 md:grid-cols-3 gap-3 pt-2 border-t border-[#23262b] text-[12px]">
            <div class="space-y-1">
              <div class="text-[#8b919a]">Confirmed by both</div>
              <div class="flex flex-wrap gap-1">${chipList(comp.both, "good")}</div>
            </div>
            <div class="space-y-1">
              <div class="text-[#8b919a]">Live only (new vs Shodan)</div>
              <div class="flex flex-wrap gap-1">${chipList(comp.live_only, "warn")}</div>
            </div>
            <div class="space-y-1">
              <div class="text-[#8b919a]">Shodan only (not reachable now)</div>
              <div class="flex flex-wrap gap-1">${chipList(comp.shodan_only, "neutral")}</div>
            </div>
          </div>
        </div>
      `;
    } else if (portScan && portScan.status === "error") {
      liveScanBlock = `<div class="surface-subtle p-4 text-[13px] text-[#f87171]">${escapeHtml(portScan.error || "Active port scan failed.")}</div>`;
    } else {
      const blockedNote =
        portScan && portScan.error && String(portScan.error).toLowerCase().includes("blocked")
          ? `<div class="text-[12px] text-[#fbbf24] mt-1">${escapeHtml(portScan.error)}</div>`
          : "";
      liveScanBlock = `
        <div class="surface-subtle p-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <div class="text-[13px] font-medium text-[#f3f4f6]">Opt-in live TCP connect check</div>
            <div class="text-[12px] text-[#8b919a]">This snapshot is passive-only. Run a polite 28-port TCP connect scan to verify live ports and compare against Shodan.</div>
            ${blockedNote}
          </div>
          <button id="run-active-port-scan-btn" type="button" class="btn-secondary glare-hover px-3.5 py-1.5 text-[12px] whitespace-nowrap">
            Run Active Port Scan
          </button>
        </div>
      `;
    }

    if (results.length === 0) {
      panel.innerHTML = `<div class="space-y-4">${liveScanBlock}<p class="text-[13px] text-[#8b919a] py-2">${
        shodan.status === "skipped"
          ? "No public IPv4 address was resolved to look up in Shodan InternetDB."
          : "No public port or vulnerability records were returned for this domain."
      }</p></div>`;
      bindActivePortScanButton(scan);
      return;
    }

    const portCounts = new Map();
    for (const host of results) {
      for (const p of host.ports || []) {
        portCounts.set(p, (portCounts.get(p) || 0) + 1);
      }
    }
    const portEntries = [...portCounts.entries()].sort((a, b) => a[0] - b[0]);

    const chartBlock =
      portEntries.length > 0 && typeof Chart !== "undefined"
        ? `
          <div class="surface-subtle p-4">
            <div class="text-[12px] font-medium text-[#8b919a] mb-2">Open port breakdown across checked IPs</div>
            <div class="relative h-40">
              <canvas id="ports-breakdown-chart"></canvas>
            </div>
          </div>
        `
        : "";

    const hostCards = results
      .map((host, idx) => {
        const ports = Array.isArray(host.ports) ? host.ports : [];
        const vulns = Array.isArray(host.vulns) ? host.vulns : [];
        const cpes = Array.isArray(host.cpes) ? host.cpes : [];
        const hostnames = Array.isArray(host.hostnames) ? host.hostnames : [];

        if (host.status === "not_found") {
          return `
            <div class="surface-subtle spotlight-card p-4 flex items-center justify-between gap-2">
              <span class="font-mono text-[14px] text-[#f3f4f6]">${escapeHtml(host.ip)}</span>
              <span class="text-[13px] text-[#8b919a]">No public Shodan record indexed for this address.</span>
            </div>
          `;
        }
        if (host.error) {
          return `
            <div class="surface-subtle spotlight-card p-4 flex items-center justify-between gap-2">
              <span class="font-mono text-[14px] text-[#f3f4f6]">${escapeHtml(host.ip)}</span>
              <span class="text-[13px] text-[#8b919a]">Temporarily unavailable from Shodan InternetDB.</span>
            </div>
          `;
        }

        const portList = ports.length
          ? `<ul class="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
               ${ports
                 .map((p) => {
                   const meaning = PORT_MEANINGS[p] || "Open TCP/UDP service";
                   return `<li class="flex items-baseline gap-2.5 text-[13px] rounded border border-[#23262b] bg-[#0b0c0e] px-3 py-1.5">
                             <span class="font-mono text-[#f3f4f6] font-medium w-14 shrink-0">${escapeHtml(p)}</span>
                             <span class="text-[#8b919a] truncate" title="${escapeHtml(meaning)}">${escapeHtml(meaning)}</span>
                           </li>`;
                 })
                 .join("")}
             </ul>`
          : `<p class="text-[13px] text-[#646a73]">No open ports listed.</p>`;

        const cveSection =
          vulns.length > 0
            ? `
              <div class="pt-4 border-t border-[#23262b] space-y-2.5">
                <div class="flex flex-wrap items-center justify-between gap-2">
                  <span class="text-[13px] font-medium text-[#f3f4f6]">Vulnerability leads (${vulns.length})</span>
                  <div class="flex items-center gap-2">
                    <input type="text" data-cve-filter="${idx}" placeholder="Filter (e.g. 2024)" class="focus-ring h-8 w-40 rounded-md border border-[#23262b] bg-[#0b0c0e] px-2.5 font-mono text-[12px] text-[#f3f4f6] placeholder-[#646a73]" />
                    ${vulns.length > 12 ? `<button type="button" data-cve-btn="${idx}" class="btn-secondary h-8 px-2.5 text-[12px]">Show all</button>` : ""}
                  </div>
                </div>
                <div class="flex flex-wrap gap-1.5" data-cve-head="${idx}"></div>
                <div class="cve-extra" data-cve-extra="${idx}">
                  <div class="cve-extra-inner"><div class="flex flex-wrap gap-1.5 pt-1.5" data-cve-tail="${idx}"></div></div>
                </div>
                <p class="text-[12px] text-[#646a73]" data-cve-note="${idx}"></p>
              </div>
            `
            : `<div class="pt-3 border-t border-[#23262b] text-[13px] text-[#34d399]">No vulnerability leads linked to this IP address.</div>`;

        return `
          <div class="surface-subtle spotlight-card p-5 space-y-4">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="font-mono text-[15px] font-semibold text-[#f3f4f6]">${escapeHtml(host.ip)}</div>
              ${hostnames.length ? `<div class="font-mono text-[12px] text-[#8b919a]">${escapeHtml(hostnames.join(", "))}</div>` : ""}
            </div>
            <div>
              <div class="text-[12px] text-[#8b919a] mb-2">Open ports &amp; what they’re usually for</div>
              ${portList}
            </div>
            ${
              cpes.length
                ? `<div>
                     <div class="text-[12px] text-[#8b919a] mb-1.5">Detected software fingerprints (CPEs)</div>
                     <div class="flex flex-wrap gap-1.5">${cpes.map((c) => `<span class="rounded border border-[#23262b] bg-[#0b0c0e] px-2 py-0.5 font-mono text-[11px] text-[#c7ccd4]">${escapeHtml(c)}</span>`).join("")}</div>
                   </div>`
                : ""
            }
            ${cveSection}
          </div>
        `;
      })
      .join("");

    panel.innerHTML = `
      <div class="space-y-4">
        ${liveScanBlock}
        <p class="text-[13px] text-[#8b919a] max-w-[85ch]">
          These come passively from Shodan’s public database—we never scan ports unless you opt in above. <strong class="text-[#c7ccd4] font-medium">Important note:</strong> Linux distributions and hosting providers often apply security patches without changing the advertised software version number, so CVE matches here are leads to verify rather than confirmed vulnerabilities.
        </p>
        ${chartBlock}
        <div class="grid grid-cols-1 ${results.length > 1 ? "xl:grid-cols-2" : ""} gap-4">${hostCards}</div>
      </div>
    `;
    bindActivePortScanButton(scan);

    if (portEntries.length > 0 && typeof Chart !== "undefined" && el("ports-breakdown-chart")) {
      const isLight = document.documentElement.dataset.theme === "light";
      state.portsChart = new Chart(el("ports-breakdown-chart"), {
        type: "bar",
        data: {
          labels: portEntries.map(([p]) => (PORT_MEANINGS[p] ? `${p} (${PORT_MEANINGS[p].split("—")[0].trim()})` : `Port ${p}`)),
          datasets: [
            {
              label: "Hosts exposing port",
              data: portEntries.map(([, c]) => c),
              backgroundColor: isLight ? "rgba(37, 99, 235, 0.72)" : "rgba(96, 165, 250, 0.7)",
              borderRadius: 4,
              barThickness: 18,
            },
          ],
        },
        options: {
          indexAxis: "y",
          responsive: true,
          maintainAspectRatio: false,
          animation: window.Motion?.prefersReduced()
            ? { duration: 0 }
            : { duration: 700, easing: "easeOutQuart" },
          plugins: { legend: { display: false } },
          scales: {
            x: {
              beginAtZero: true,
              ticks: { color: isLight ? "#5c6370" : "#646a73", precision: 0 },
              grid: { color: isLight ? "#e5e7eb" : "#1c1f24" },
            },
            y: {
              ticks: {
                color: isLight ? "#1f2937" : "#c7ccd4",
                font: { family: "JetBrains Mono, monospace", size: 11 },
              },
              grid: { display: false },
            },
          },
        },
      });
    }

    results.forEach((host, idx) => {
      const vulns = Array.isArray(host.vulns) ? host.vulns : [];
      if (!vulns.length) return;
      const headEl = panel.querySelector(`[data-cve-head="${idx}"]`);
      const tailEl = panel.querySelector(`[data-cve-tail="${idx}"]`);
      const extraEl = panel.querySelector(`[data-cve-extra="${idx}"]`);
      const noteEl = panel.querySelector(`[data-cve-note="${idx}"]`);
      const filterEl = panel.querySelector(`[data-cve-filter="${idx}"]`);
      const btnEl = panel.querySelector(`[data-cve-btn="${idx}"]`);
      let open = false;

      const badge = (v) => `<span class="rounded border border-[#2f333a] bg-[#0b0c0e] px-2 py-0.5 font-mono text-[11px] text-[#e5e7eb]">${escapeHtml(v)}</span>`;

      const paint = () => {
        const q = (filterEl?.value || "").trim().toLowerCase();
        const filtered = q ? vulns.filter((v) => v.toLowerCase().includes(q)) : vulns;
        if (q) {
          headEl.innerHTML = filtered.length ? filtered.map(badge).join("") : `<span class="text-[12px] text-[#646a73]">No CVEs match "${escapeHtml(q)}".</span>`;
          tailEl.innerHTML = "";
          extraEl.classList.remove("open");
          noteEl.textContent = `${filtered.length} matching CVE${filtered.length === 1 ? "" : "s"}`;
          if (btnEl) btnEl.classList.add("hidden");
        } else {
          const head = filtered.slice(0, 12);
          const tail = filtered.slice(12);
          headEl.innerHTML = head.map(badge).join("");
          tailEl.innerHTML = tail.map(badge).join("");
          extraEl.classList.toggle("open", open && tail.length > 0);
          noteEl.textContent = !open && tail.length > 0 ? `${tail.length} more hidden` : "";
          if (btnEl) {
            btnEl.classList.remove("hidden");
            btnEl.textContent = open ? "Collapse" : `Show all ${vulns.length}`;
          }
        }
      };

      filterEl?.addEventListener("input", paint);
      btnEl?.addEventListener("click", () => {
        open = !open;
        paint();
      });
      paint();
    });
  }

  function renderDnsHeadersTab(scan) {
    const dns = scan.dns_headers?.dns || {};
    const records = dns.records || {};
    const http = scan.dns_headers?.http_headers || {};
    const secHeaders = http.security_headers || {};

    const order = ["A", "AAAA", "MX", "NS", "TXT", "_dmarc"];
    const dnsRows = order
      .map((rtype) => {
        const items = Array.isArray(records[rtype]) ? records[rtype] : [];
        let vals = `<span class="text-[#646a73] italic">None listed</span>`;
        if (items.length > 0) {
          if (rtype === "MX") {
            vals = items
              .map((m) => `<div class="font-mono text-[12px] text-[#e5e7eb]"><span class="text-[#646a73] mr-2">${escapeHtml(m.preference)}</span>${escapeHtml(m.exchange)}</div>`)
              .join("");
          } else {
            vals = items.map((v) => `<div class="font-mono text-[12px] text-[#e5e7eb] break-all">${escapeHtml(v)}</div>`).join("");
          }
        }
        return `
          <tr class="border-t border-[#23262b]">
            <td class="px-4 py-3 align-top w-24 font-mono text-[12px] font-medium text-[#60a5fa]">${escapeHtml(rtype)}</td>
            <td class="px-4 py-3 align-top space-y-1">
              ${vals}
              <div class="text-[12px] text-[#646a73] pt-0.5">${escapeHtml(DNS_EXPLANATIONS[rtype] || "")}</div>
            </td>
          </tr>
        `;
      })
      .join("");

    const headerRows = Object.entries(secHeaders)
      .map(([name, info]) => {
        const present = Boolean(info && info.present);
        const val = info && info.value ? String(info.value) : "";
        return `
          <div class="border-t border-[#23262b] py-3.5 first:border-t-0 flex flex-col gap-1">
            <div class="flex items-center justify-between gap-3">
              <span class="font-mono text-[13px] text-[#f3f4f6]">${escapeHtml(name)}</span>
              ${present ? pill("good", "On") : pill("risk", "Missing")}
            </div>
            <p class="text-[12.5px] text-[#8b919a]">${escapeHtml(HEADER_EXPLANATIONS[name] || "")}</p>
            ${val ? `<div class="font-mono text-[11px] text-[#c7ccd4] break-all pt-0.5">${escapeHtml(val)}</div>` : ""}
          </div>
        `;
      })
      .join("");

    const serverLeakNote =
      http.server && /\d/.test(http.server)
        ? `<p class="mt-1 text-[12px] text-[#fbbf24]">Exposes a specific software version. Many operators hide exact version numbers to reveal less about their stack.</p>`
        : "";

    el("panel-dns-headers").innerHTML = `
      <div class="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <div class="space-y-3">
          <h3 class="text-[15px] font-semibold text-[#f3f4f6]">DNS &amp; email records</h3>
          <div class="surface-subtle overflow-hidden">
            <table class="w-full text-left border-collapse">
              <tbody>${dnsRows}</tbody>
            </table>
          </div>
        </div>

        <div class="space-y-3">
          <h3 class="text-[15px] font-semibold text-[#f3f4f6]">Browser safety headers</h3>
          ${
            http.status !== "ok"
              ? `<div class="surface-subtle p-4 text-[13px] text-[#c7ccd4]">${escapeHtml(calmUpstreamError("http", http.error))}</div>`
              : `
                <div class="surface-subtle px-4 py-3 text-[13px] space-y-1">
                  <div class="flex justify-between gap-2"><span class="text-[#8b919a]">Checked URL</span><span class="font-mono text-[#e5e7eb] truncate">${escapeHtml(http.url || "—")}</span></div>
                  <div class="flex justify-between gap-2"><span class="text-[#8b919a]">Server header</span><span class="font-mono text-[#e5e7eb]">${escapeHtml(http.server || "Hidden")}</span></div>
                  ${http.x_powered_by ? `<div class="flex justify-between gap-2"><span class="text-[#8b919a]">X-Powered-By</span><span class="font-mono text-[#e5e7eb]">${escapeHtml(http.x_powered_by)}</span></div>` : ""}
                  ${serverLeakNote}
                </div>
                <div class="surface-subtle px-4">${headerRows}</div>
              `
          }
        </div>
      </div>
    `;
  }

  function renderDomainInfoTab(scan) {
    const rdap = scan.rdap || {};
    const panel = el("panel-domain-info");

    if (rdap.status !== "ok") {
      panel.innerHTML = `<div class="surface-subtle p-5 text-[14px] text-[#c7ccd4]">${escapeHtml(calmUpstreamError("rdap", rdap.error))}</div>`;
      return;
    }

    const apexNote =
      rdap.queried_domain && rdap.queried_domain !== scan.domain
        ? `<div class="rounded-lg border border-[#23262b] bg-[#0f1114] px-4 py-3 text-[13px] text-[#c7ccd4]">
             Subdomains aren’t registered individually, so this shows registration info for the parent domain <span class="font-mono text-[#f3f4f6]">${escapeHtml(rdap.queried_domain)}</span>.
           </div>`
        : "";

    const nsList = Array.isArray(rdap.nameservers) ? rdap.nameservers : [];
    const statuses = Array.isArray(rdap.domain_status) ? rdap.domain_status : [];

    panel.innerHTML = `
      <div class="space-y-4">
        ${apexNote}
        <div class="grid grid-cols-1 xl:grid-cols-2 gap-6">
          <dl class="surface-subtle divide-y divide-[#23262b] text-[14px]">
            <div class="px-4 py-3 flex flex-col sm:flex-row sm:justify-between gap-1">
              <dt class="text-[#8b919a]">Queried domain</dt>
              <dd class="font-mono text-[#f3f4f6]">${escapeHtml(rdap.queried_domain || scan.domain)}</dd>
            </div>
            <div class="px-4 py-3 flex flex-col sm:flex-row sm:justify-between gap-1">
              <dt class="text-[#8b919a]">Registrar</dt>
              <dd class="text-[#f3f4f6]">${escapeHtml(rdap.registrar || "Not listed")}</dd>
            </div>
            <div class="px-4 py-3 flex flex-col sm:flex-row sm:justify-between gap-1">
              <dt class="text-[#8b919a]">Registered on</dt>
              <dd class="font-mono text-[#f3f4f6]">${escapeHtml(formatDateOnly(rdap.creation_date))}</dd>
            </div>
            <div class="px-4 py-3 flex flex-col sm:flex-row sm:justify-between gap-1">
              <dt class="text-[#8b919a]">Expires on</dt>
              <dd class="font-mono text-[#f3f4f6]">${escapeHtml(formatDateOnly(rdap.expiration_date))}</dd>
            </div>
          </dl>

          <dl class="surface-subtle divide-y divide-[#23262b] text-[14px]">
            <div class="px-4 py-3 space-y-1.5">
              <dt class="text-[#8b919a]">Registry status</dt>
              <dd class="font-mono text-[12px] text-[#c7ccd4]">${escapeHtml(statuses.join(", ") || "None listed")}</dd>
            </div>
            <div class="px-4 py-3 space-y-1.5">
              <dt class="text-[#8b919a]">Nameservers</dt>
              <dd class="font-mono text-[12px] text-[#e5e7eb] space-y-0.5">${nsList.length ? nsList.map((n) => `<div>${escapeHtml(n)}</div>`).join("") : "None listed"}</dd>
            </div>
          </dl>
        </div>
      </div>
    `;
  }

  function renderWebIntelTab(scan) {
    const wi = scan.web_intel || {};
    const tls = wi.tls || {};
    const geo = wi.ip_geo || {};
    const surf = wi.surface || {};
    const urlscan = wi.history?.urlscan || {};
    const wayback = wi.history?.wayback || {};

    const geoItems = Array.isArray(geo.results) ? geo.results : [];
    const geoHtml = geoItems.length
      ? geoItems
          .map((g) => {
            if (g.status !== "ok") {
              return `<div class="surface-subtle p-3.5 text-[13px] text-[#8b919a]"><span class="font-mono text-[#f3f4f6]">${escapeHtml(g.ip)}</span> — Hosting lookup unavailable.</div>`;
            }
            const loc = [g.city, g.region, g.country].filter(Boolean).join(", ") || "Unknown location";
            return `
              <div class="surface-subtle spotlight-card p-3.5 space-y-1 text-[13px]">
                <div class="flex flex-wrap items-center justify-between gap-2">
                  <span class="font-mono text-[#f3f4f6] font-medium">${escapeHtml(g.ip)}</span>
                  <span class="text-[12px] text-[#8b919a]">${escapeHtml(loc)}</span>
                </div>
                <div class="text-[#c7ccd4]">${escapeHtml(g.isp || g.org || "Provider not listed")}</div>
                ${g.asn ? `<div class="font-mono text-[12px] text-[#8b919a]">${escapeHtml(g.asn)}</div>` : ""}
              </div>
            `;
          })
          .join("")
      : `<p class="text-[13px] text-[#646a73]">No IPv4 geolocation records available.</p>`;

    const days = typeof tls.days_until_expiry === "number" ? tls.days_until_expiry : null;
    const pct = days === null ? 0 : Math.max(0, Math.min(100, Math.round((days / 90) * 100)));
    const barColor = days === null ? "#646a73" : days <= 7 ? "#f87171" : days <= 30 ? "#fbbf24" : "#34d399";
    const tlsHtml =
      tls.status === "ok"
        ? `
          <div class="surface-subtle spotlight-card p-4 space-y-2.5 text-[13px]">
            <div class="flex justify-between gap-2"><span class="text-[#8b919a]">Protocol</span><span class="font-mono text-[#f3f4f6]">${escapeHtml(tls.tls_version || "TLS")}</span></div>
            <div class="flex justify-between gap-2"><span class="text-[#8b919a]">Issuer</span><span class="font-mono text-[12px] text-[#e5e7eb] text-right">${escapeHtml(tls.issuer || "N/A")}</span></div>
            <div class="space-y-1 pt-1">
              <div class="flex justify-between text-[12px]">
                <span class="text-[#8b919a]">Time remaining</span>
                <span class="font-mono text-[#f3f4f6]">${days === null ? "Unknown" : `${days} days`}</span>
              </div>
              <div class="h-1.5 w-full rounded-full bg-[#23262b] overflow-hidden">
                <div class="h-full rounded-full" style="width:${pct}%; background-color:${barColor};"></div>
              </div>
              <div class="text-[11px] font-mono text-[#646a73]">Valid ${escapeHtml(formatDateOnly(tls.valid_from))} → ${escapeHtml(formatDateOnly(tls.valid_to))}</div>
            </div>
          </div>
        `
        : `<div class="surface-subtle p-4 text-[13px] text-[#8b919a]">Live TLS check wasn’t able to read a certificate on port 443.</div>`;

    const tech = Array.isArray(surf.tech_stack) ? surf.tech_stack : [];
    const techHtml = tech.length
      ? `<div class="flex flex-wrap gap-1.5">${tech
          .map((t) => `<span class="rounded border border-[#23262b] bg-[#0b0c0e] px-2.5 py-1 text-[12px] text-[#e5e7eb]">${escapeHtml(t.name)} <span class="text-[#646a73]">· ${escapeHtml(t.category)}</span></span>`)
          .join("")}</div>`
      : `<p class="text-[13px] text-[#646a73]">No common framework or CDN signatures detected.</p>`;

    const cookies = Array.isArray(surf.cookies) ? surf.cookies : [];
    const cookiesHtml = cookies.length
      ? `<div class="surface-subtle overflow-hidden">
           <table class="w-full text-left border-collapse text-[12px]">
             <thead>
               <tr class="border-b border-[#23262b] text-[#646a73]">
                 <th class="px-3 py-2 font-medium">Cookie</th>
                 <th class="px-3 py-2 font-medium">HttpOnly</th>
                 <th class="px-3 py-2 font-medium">Secure</th>
                 <th class="px-3 py-2 font-medium">SameSite</th>
               </tr>
             </thead>
             <tbody class="divide-y divide-[#23262b]">
               ${cookies
                 .map(
                   (c) => `<tr>
                             <td class="px-3 py-2 font-mono text-[#e5e7eb]">${escapeHtml(c.name)}</td>
                             <td class="px-3 py-2">${c.http_only ? pill("good", "On") : pill("warn", "Off")}</td>
                             <td class="px-3 py-2">${c.secure ? pill("good", "On") : pill("warn", "Off")}</td>
                             <td class="px-3 py-2">${c.same_site ? pill("good", c.same_site) : pill("warn", "Off")}</td>
                           </tr>`
                 )
                 .join("")}
             </tbody>
           </table>
         </div>`
      : `<p class="text-[13px] text-[#646a73]">No cookies were set on the homepage response.</p>`;

    const robots = surf.robots_txt || {};
    const sitemap = surf.sitemap_xml || {};
    const secTxt = surf.security_txt || {};
    const urlscanHref = safeExternalUrl(urlscan.latest?.result_url);
    const wbUrls = Array.isArray(wayback.urls) ? wayback.urls : [];

    el("panel-web-intel").innerHTML = `
      <div class="space-y-6">
        <div class="grid grid-cols-1 xl:grid-cols-2 gap-6">
          <div class="space-y-2.5">
            <h3 class="text-[15px] font-semibold text-[#f3f4f6]">Hosting &amp; location</h3>
            <p class="text-[12px] text-[#8b919a]">Where the resolved server addresses appear to be hosted.</p>
            <div class="space-y-2">${geoHtml}</div>
          </div>
          <div class="space-y-2.5">
            <h3 class="text-[15px] font-semibold text-[#f3f4f6]">Live TLS certificate</h3>
            <p class="text-[12px] text-[#8b919a]">The encryption certificate the site presented on port 443.</p>
            ${tlsHtml}
          </div>
        </div>

        <div class="grid grid-cols-1 xl:grid-cols-2 gap-6">
          <div class="space-y-2.5">
            <h3 class="text-[15px] font-semibold text-[#f3f4f6]">Detected technology</h3>
            ${techHtml}
            ${surf.title ? `<p class="text-[12px] text-[#8b919a] pt-1">Page title: <span class="text-[#c7ccd4]">${escapeHtml(surf.title)}</span></p>` : ""}
          </div>
          <div class="space-y-2.5">
            <h3 class="text-[15px] font-semibold text-[#f3f4f6]">Cookie safety flags</h3>
            <p class="text-[12px] text-[#8b919a]">Flags like HttpOnly and Secure help protect session cookies from theft.</p>
            ${cookiesHtml}
          </div>
        </div>

        <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div class="surface-subtle p-4 space-y-1">
            <div class="flex items-center justify-between"><span class="font-mono text-[12px] text-[#f3f4f6]">robots.txt</span>${robots.exists ? pill("good", "Found") : pill("neutral", "Missing")}</div>
            <p class="text-[12px] text-[#8b919a]">${robots.exists ? `${(robots.disallow || []).length} disallow rule(s), ${(robots.sitemaps || []).length} sitemap link(s).` : "No crawler instructions file found."}</p>
          </div>
          <div class="surface-subtle p-4 space-y-1">
            <div class="flex items-center justify-between"><span class="font-mono text-[12px] text-[#f3f4f6]">sitemap.xml</span>${sitemap.exists ? pill("good", "Found") : pill("neutral", "Missing")}</div>
            <p class="text-[12px] text-[#8b919a]">${sitemap.exists ? `${sitemap.url_count ?? 0}${sitemap.capped ? "+" : ""} indexed URL(s).` : "No XML sitemap detected at the default path."}</p>
          </div>
          <div class="surface-subtle p-4 space-y-1">
            <div class="flex items-center justify-between"><span class="font-mono text-[12px] text-[#f3f4f6]">security.txt</span>${secTxt.present ? pill("good", "Found") : pill("warn", "Missing")}</div>
            <p class="text-[12px] text-[#8b919a]">${secTxt.present ? `Lists ${(secTxt.contacts || []).length} security contact(s).` : "No responsible-disclosure contact file found."}</p>
          </div>
        </div>

        <div class="grid grid-cols-1 xl:grid-cols-2 gap-6 pt-2 border-t border-[#23262b]">
          <div class="space-y-2">
            <h3 class="text-[14px] font-semibold text-[#f3f4f6]">urlscan.io public history</h3>
            ${
              urlscan.status === "ok"
                ? `<p class="text-[13px] text-[#8b919a]">${escapeHtml(urlscan.total ?? 0)} public snapshot(s) indexed. ${
                    urlscanHref ? `<a href="${escapeHtml(urlscanHref)}" target="_blank" rel="noopener noreferrer" class="text-[#60a5fa] hover:underline">Open latest report →</a>` : ""
                  }</p>`
                : `<p class="text-[13px] text-[#8b919a]">${escapeHtml(calmUpstreamError("urlscan", urlscan.error))}</p>`
            }
          </div>
          <div class="space-y-2">
            <h3 class="text-[14px] font-semibold text-[#f3f4f6]">Wayback Machine archives</h3>
            ${
              wayback.status === "ok" && wbUrls.length
                ? `<ul class="max-h-44 overflow-y-auto space-y-1 text-[12px] font-mono">
                     ${wbUrls
                       .map((u) => {
                         const href = safeExternalUrl(u.archive_url);
                         return `<li class="flex justify-between gap-2">${
                           href
                             ? `<a href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer" class="text-[#c7ccd4] hover:text-[#60a5fa] truncate">${escapeHtml(u.url)}</a>`
                             : `<span class="text-[#c7ccd4] truncate">${escapeHtml(u.url)}</span>`
                         }<span class="text-[#646a73] shrink-0">${escapeHtml(u.timestamp)}</span></li>`;
                       })
                       .join("")}
                   </ul>`
                : `<p class="text-[13px] text-[#8b919a]">${escapeHtml(wayback.error ? calmUpstreamError("wayback", wayback.error) : "No archived URLs returned.")}</p>`
            }
          </div>
        </div>
      </div>
    `;
  }

  let reportRevealsBound = false;
  function initReportScrollReveals() {
    if (reportRevealsBound) return;
    if (typeof window.gsap === "undefined" || typeof window.ScrollTrigger === "undefined") return;
    reportRevealsBound = true;

    const gsap = window.gsap;
    gsap.registerPlugin(window.ScrollTrigger);
    const mm = gsap.matchMedia();
    mm.add("(prefers-reduced-motion: no-preference)", () => {
      const findingCards = document.querySelectorAll("#findings-grid > div");
      if (findingCards.length) {
        gsap.from(findingCards, {
          y: 18,
          opacity: 0,
          duration: 0.65,
          stagger: 0.045,
          ease: "power3.out",
          clearProps: "transform,opacity",
          scrollTrigger: { trigger: "#findings-grid", start: "top 92%", once: true },
        });
      }

      const trend = el("trend-section");
      if (trend) {
        gsap.from(trend, {
          y: 18,
          opacity: 0,
          duration: 0.65,
          ease: "power3.out",
          clearProps: "transform,opacity",
          scrollTrigger: { trigger: trend, start: "top 92%", once: true },
        });
      }

      const tabsCard = el("report-tabs-card");
      if (tabsCard) {
        gsap.from(tabsCard, {
          y: 18,
          opacity: 0,
          duration: 0.65,
          ease: "power3.out",
          clearProps: "transform,opacity",
          scrollTrigger: { trigger: tabsCard, start: "top 92%", once: true },
        });
      }
    });
  }

  function switchTab(tabName) {
    state.activeTab = tabName;
    document.querySelectorAll("#report-tabs .tab-item").forEach((btn) => {
      btn.setAttribute("aria-selected", String(btn.dataset.tab === tabName));
    });
    updateTabIndicator(tabName);
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      const active = panel.id === `panel-${tabName}`;
      panel.classList.toggle("hidden", !active);
      if (active) {
        panel.classList.remove("panel-glide");
        void panel.offsetWidth;
        panel.classList.add("panel-glide");
      }
    });
  }

  async function fetchPreviousSummary(previousScanId) {
    if (!previousScanId) return null;
    try {
      const resp = await fetch(`/api/scans/${encodeURIComponent(previousScanId)}`);
      if (!resp.ok) return null;
      const data = await resp.json();
      return data.summary || null;
    } catch {
      return null;
    }
  }

  function bindActivePortScanButton(scan) {
    const btn = el("run-active-port-scan-btn");
    if (!btn || !scan?.domain) return;
    btn.addEventListener("click", async () => {
      const ok = await window.Motion.confirmDialog({
        title: `Run active TCP port scan on ${scan.domain}?`,
        message: "This opens polite TCP connections to 28 common ports on the target's primary IPv4 address. Proceed only if you own or have permission to assess this domain.",
        confirmText: "Run Scan",
      });
      if (!ok) return;
      window.location.href = `/report?domain=${encodeURIComponent(scan.domain)}&force=true&active=true`;
    });
  }

  async function runLiveCheck(domain, force, activePortScan = false) {
    renderProgressView(domain);
    try {
      const resp = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({
          domain,
          force: Boolean(force),
          active_port_scan: Boolean(activePortScan),
        }),
      });
      if (!resp.ok) {
        let msg = `Couldn’t check "${domain}". Please verify it’s a valid domain name.`;
        try {
          const payload = await resp.json();
          if (Array.isArray(payload.detail) && payload.detail[0]?.msg) {
            msg = String(payload.detail[0].msg).replace(/^Value error,\s*/i, "");
          } else if (typeof payload.detail === "string") {
            msg = payload.detail;
          }
        } catch {
          // ignore
        }
        showError(msg);
        return;
      }

      const data = await resp.json();
      state.origin = data.cached ? "cached" : "live";
      const prevSummary = await fetchPreviousSummary(data.diff?.previous_scan_id);
      renderReport(data, prevSummary);
    } catch {
      showError("Network error while running this check. Make sure the local server is running and try again.");
    }
  }

  async function loadSavedReport(scanId) {
    el("header-domain").textContent = `Report #${scanId}`;
    try {
      const resp = await fetch(`/api/scans/${encodeURIComponent(scanId)}`);
      if (resp.status === 404) {
        showError(`Report #${scanId} wasn’t found in local history.`);
        return;
      }
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      state.origin = "saved";
      const prevSummary = await fetchPreviousSummary(data.diff?.previous_scan_id);
      renderReport(data, prevSummary);
    } catch {
      showError(`We couldn’t load saved report #${scanId}.`);
    }
  }

  function closeMenus() {
    el("export-menu").classList.add("hidden");
    el("export-toggle").setAttribute("aria-expanded", "false");
    el("delete-menu").classList.add("hidden");
    el("delete-toggle").setAttribute("aria-expanded", "false");
  }

  function bindEvents() {
    document.querySelectorAll("#ribbon-metrics button[data-metric]").forEach((btn) => {
      btn.addEventListener("click", () => renderRibbonMetric(btn.dataset.metric));
    });

    document.querySelectorAll("#report-tabs .tab-item").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    window.addEventListener("resize", () => updateTabIndicator(state.activeTab), { passive: true });

    window.addEventListener("themechange", (evt) => {
      const isLight = evt?.detail?.theme === "light";
      if (state.portsChart) {
        const ds = state.portsChart.data.datasets?.[0];
        if (ds) ds.backgroundColor = isLight ? "rgba(37, 99, 235, 0.72)" : "rgba(96, 165, 250, 0.7)";
        if (state.portsChart.options?.scales?.x) {
          state.portsChart.options.scales.x.ticks.color = isLight ? "#5c6370" : "#646a73";
          state.portsChart.options.scales.x.grid.color = isLight ? "#e5e7eb" : "#1c1f24";
        }
        if (state.portsChart.options?.scales?.y) {
          state.portsChart.options.scales.y.ticks.color = isLight ? "#1f2937" : "#c7ccd4";
        }
        state.portsChart.update("none");
      }
    });

    // Export dropdown
    el("export-toggle").addEventListener("click", (evt) => {
      evt.stopPropagation();
      if (el("export-toggle").disabled) return;
      const willOpen = el("export-menu").classList.contains("hidden");
      closeMenus();
      if (willOpen) {
        el("export-menu").classList.remove("hidden");
        el("export-toggle").setAttribute("aria-expanded", "true");
      }
    });

    [el("export-md"), el("export-json")].forEach((link) => {
      link.addEventListener("click", () => {
        sparkFromEl(el("export-toggle"), { shape: "dot", sparkColor: ["#34d399", "#e5e7eb"], sparkCount: 8, sparkRadius: 24 });
        closeMenus();
      });
    });

    const exportPrintBtn = el("export-print");
    if (exportPrintBtn) {
      exportPrintBtn.addEventListener("click", () => {
        closeMenus();
        setTimeout(() => window.print(), 60);
      });
    }

    // Delete dropdown
    el("delete-toggle").addEventListener("click", (evt) => {
      evt.stopPropagation();
      if (el("delete-toggle").disabled) return;
      const willOpen = el("delete-menu").classList.contains("hidden");
      closeMenus();
      if (willOpen) {
        el("delete-menu").classList.remove("hidden");
        el("delete-toggle").setAttribute("aria-expanded", "true");
      }
    });

    el("delete-this-btn").addEventListener("click", async () => {
      closeMenus();
      const scan = state.scan;
      if (!scan?.scan_id) return;
      const ok = await window.Motion.confirmDialog({
        title: `Delete scan #${scan.scan_id}?`,
        message: `Remove report #${scan.scan_id} for ${scan.domain} from local history? This cannot be undone.`,
        confirmText: "Delete scan",
      });
      if (!ok) return;

      try {
        const resp = await fetch(`/api/scans/${encodeURIComponent(scan.scan_id)}`, { method: "DELETE" });
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        window.Motion.showToast(`Deleted scan #${scan.scan_id}`, "good");
        setTimeout(() => {
          window.location.href = "/";
        }, 280);
      } catch {
        window.Motion.showToast("Could not delete this scan", "danger");
      }
    });

    el("delete-domain-btn").addEventListener("click", async () => {
      closeMenus();
      const scan = state.scan;
      if (!scan?.domain) return;
      const ok = await window.Motion.confirmDialog({
        title: `Delete all scans for ${scan.domain}?`,
        message: `This permanently deletes all saved checks for ${scan.domain} (${state.domainScanCount} recorded) from local SQLite history.`,
        confirmText: "Delete all",
      });
      if (!ok) return;

      try {
        const resp = await fetch(`/api/history?domain=${encodeURIComponent(scan.domain)}`, { method: "DELETE" });
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        const payload = await resp.json();
        window.Motion.showToast(`Deleted ${payload.deleted_count} scan(s) for ${scan.domain}`, "good");
        setTimeout(() => {
          window.location.href = "/";
        }, 280);
      } catch {
        window.Motion.showToast(`Could not delete history for ${scan.domain}`, "danger");
      }
    });

    document.addEventListener("click", (evt) => {
      if (!el("export-wrap").contains(evt.target) && !el("delete-wrap").contains(evt.target)) {
        closeMenus();
      }
    });

    el("recheck-form").addEventListener("submit", (evt) => {
      evt.preventDefault();
      let val = el("recheck-input").value.trim().toLowerCase();
      val = val.replace(/^https?:\/\//, "").split(/[/?#]/)[0];
      if (!val || !val.includes(".")) return;
      sparkFromEl(el("recheck-form").querySelector("button"), { shape: "streak", ring: true, sparkCount: 10, sparkRadius: 30 });
      setTimeout(() => {
        window.location.href = `/report?domain=${encodeURIComponent(val)}`;
      }, 100);
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    if (window.ClickSpark && typeof window.ClickSpark.init === "function") {
      window.ClickSpark.init();
    }
    if (window.CardNav && typeof window.CardNav.mount === "function") {
      state.navCtrl = window.CardNav.mount(el("card-nav-host"), {
        brandText: "PassiveRecon",
        brandHref: "/",
        ctaLabel: "New Check",
        ctaHref: "/",
        cardEffect: "rise",
        accentColor: "#60a5fa",
        maxWidth: 1280,
        cards: buildNavCards(null),
      });
    }
    if (window.Magnet && typeof window.Magnet.refresh === "function") {
      window.Magnet.refresh();
    }
    bindEvents();

    const initialScanId = document.body.dataset.initialScanId;
    if (initialScanId) {
      loadSavedReport(initialScanId);
      return;
    }

    const params = new URLSearchParams(window.location.search);
    const domain = (params.get("domain") || "").trim();
    const force = params.get("force") === "true";
    const active = params.get("active") === "true";

    if (!domain) {
      window.location.replace("/");
      return;
    }

    runLiveCheck(domain, force, active);
  });
})();
