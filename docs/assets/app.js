/* Enixera-Sec-Bot Interactive Docs Engine */
(function () {
  "use strict";

  const DATA_EN = window.ENIXERA_DOCS;
  const DATA_TH = window.ENIXERA_DOCS_TH || DATA_EN;
  if (!DATA_EN) return;

  const UI_STRINGS = {
    en: {
      learn: "Learn",
      byodb: "Connect DB",
      deploy: "Deploy",
      reference: "Reference",
      searchPlaceholder: "Search docs...",
      searchInput: "Search guides, CLI commands, BYODB, deploy, MITRE...",
      tocTitle: "On this page",
      tocCardTitle: "Bring Your Own DB",
      tocCardDesc: "Runs locally with SQLite out of the box, or plug in PostgreSQL, Supabase, HTTP-NoSQL, or Webhooks.",
      tocCardLink: "Configure DB →",
      footer: "Enixera-Sec-Bot Documentation · Personal & Internal Team Use Only · Full Version via Enixera Page",
      prev: "← Previous",
      next: "Next →",
      docsRoot: "Docs",
      noResults: "No matching documentation pages for",
    },
    th: {
      learn: "คู่มือ",
      byodb: "ต่อ DB เอง",
      deploy: "Deploy",
      reference: "อ้างอิง",
      searchPlaceholder: "ค้นหาคู่มือ...",
      searchInput: "ค้นหาบทเรียน, คำสั่ง CLI, BYODB, Deploy, MITRE...",
      tocTitle: "ในหน้านี้",
      tocCardTitle: "ต่อฐานข้อมูลของคุณ (BYODB)",
      tocCardDesc: "เริ่มใช้งานด้วย SQLite ได้ทันที หรือเชื่อมต่อ PostgreSQL, Supabase, HTTP-NoSQL และ Webhook ของคุณเอง",
      tocCardLink: "ตั้งค่า DB →",
      footer: "เอกสาร Enixera-Sec-Bot · ใช้ส่วนตัวและภายในทีมเท่านั้น · ติดต่อ Enixera Page สำหรับ Full Version",
      prev: "← ก่อนหน้า",
      next: "ถัดไป →",
      docsRoot: "คู่มือ",
      noResults: "ไม่พบหน้าที่ตรงกับคำค้น",
    },
  };

  const DEFAULT_ROUTE = "/learn/0.3/overview";
  let currentLang = "en";
  try {
    const savedLang = localStorage.getItem("enixera_docs_lang");
    if (savedLang === "th" || savedLang === "en") currentLang = savedLang;
  } catch (_) {}

  function getActiveDataset() {
    return currentLang === "th" ? DATA_TH : DATA_EN;
  }

  function getFlatPages() {
    const pages = [];
    getActiveDataset().sections.forEach((sec) => {
      sec.items.forEach((item) => {
        pages.push({ ...item, section: sec.title, sectionKey: sec.key });
      });
    });
    return pages;
  }

  const elSidebarNav = document.getElementById("sidebar-nav");
  const elBreadcrumbs = document.getElementById("breadcrumbs");
  const elArticle = document.getElementById("doc-article");
  const elPager = document.getElementById("doc-pager");
  const elTocList = document.getElementById("toc-list");
  const elSidebar = document.getElementById("sidebar");
  const elDrawerBackdrop = document.getElementById("drawer-backdrop");
  const elMobileMenuBtn = document.getElementById("mobile-menu-btn");
  const elThemeBtn = document.getElementById("theme-toggle-btn");
  const elLangBtn = document.getElementById("lang-toggle-btn");
  const elLangEn = document.getElementById("lang-en");
  const elLangTh = document.getElementById("lang-th");
  const elSearchModal = document.getElementById("search-modal");
  const elSearchInput = document.getElementById("search-input");
  const elSearchResults = document.getElementById("search-results");
  const elOpenSearchBtn = document.getElementById("open-search-btn");
  const elCloseSearchBtn = document.getElementById("close-search-btn");
  const elSearchBackdrop = document.getElementById("search-backdrop");

  let tocObserver = null;
  let searchIdx = 0;
  let currentMatches = [];

  /* ---------------- Theme ---------------- */
  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      localStorage.setItem("enixera_docs_theme", theme);
    } catch (_) {}
  }

  (function initTheme() {
    let saved = "dark";
    try {
      saved = localStorage.getItem("enixera_docs_theme") || "dark";
    } catch (_) {}
    applyTheme(saved === "light" ? "light" : "dark");
  })();

  elThemeBtn.addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    applyTheme(cur === "dark" ? "light" : "dark");
  });

  /* ---------------- Mobile Drawer ---------------- */
  function setDrawerOpen(open) {
    elSidebar.classList.toggle("open", open);
    elDrawerBackdrop.hidden = !open;
    elMobileMenuBtn.setAttribute("aria-expanded", String(open));
  }

  elMobileMenuBtn.addEventListener("click", () => {
    setDrawerOpen(!elSidebar.classList.contains("open"));
  });
  elDrawerBackdrop.addEventListener("click", () => setDrawerOpen(false));

  function applyUiStrings() {
    const t = UI_STRINGS[currentLang] || UI_STRINGS.en;
    document.documentElement.lang = currentLang;
    if (elLangEn) elLangEn.classList.toggle("active", currentLang === "en");
    if (elLangTh) elLangTh.classList.toggle("active", currentLang === "th");

    const map = [
      ["top-link-learn", t.learn],
      ["top-link-byodb", t.byodb],
      ["top-link-deploy", t.deploy],
      ["top-link-reference", t.reference],
      ["search-placeholder", t.searchPlaceholder],
      ["toc-title", t.tocTitle],
      ["toc-card-title", t.tocCardTitle],
      ["toc-card-desc", t.tocCardDesc],
      ["toc-card-link", t.tocCardLink],
      ["doc-footer-text", t.footer],
    ];
    map.forEach(([id, txt]) => {
      const el = document.getElementById(id);
      if (el) el.textContent = txt;
    });
    if (elSearchInput) elSearchInput.placeholder = t.searchInput;
  }

  if (elLangBtn) {
    elLangBtn.addEventListener("click", () => {
      currentLang = currentLang === "en" ? "th" : "en";
      try {
        localStorage.setItem("enixera_docs_lang", currentLang);
      } catch (_) {}
      applyUiStrings();
      renderRoute();
    });
  }

  /* ---------------- Sidebar ---------------- */
  function renderSidebar(activeRoute) {
    elSidebarNav.innerHTML = "";
    getActiveDataset().sections.forEach((sec) => {
      const group = document.createElement("div");
      group.className = "nav-group";

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "nav-group-btn";
      btn.innerHTML = `<span>${sec.title}</span><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 9l6 6 6-6"/></svg>`;
      btn.addEventListener("click", () => group.classList.toggle("collapsed"));

      const ul = document.createElement("ul");
      ul.className = "nav-items";
      sec.items.forEach((item) => {
        const li = document.createElement("li");
        const a = document.createElement("a");
        a.href = "#" + item.route;
        a.className = "nav-link" + (item.route === activeRoute ? " active" : "");
        a.innerHTML = `<span>${item.title}</span>${item.badge ? `<span class="nav-badge">${item.badge}</span>` : ""}`;
        a.addEventListener("click", () => setDrawerOpen(false));
        li.appendChild(a);
        ul.appendChild(li);
      });

      group.appendChild(btn);
      group.appendChild(ul);
      elSidebarNav.appendChild(group);
    });
  }

  /* ---------------- Interactive Widgets inside Article ---------------- */
  function wireCodeBlocks() {
    elArticle.querySelectorAll(".copy-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const block = btn.closest(".code-block");
        const code = block ? block.querySelector("pre code") : null;
        if (!code) return;
        const text = code.textContent || "";
        const done = () => {
          btn.textContent = "Copied!";
          btn.classList.add("copied");
          setTimeout(() => {
            btn.textContent = "Copy";
            btn.classList.remove("copied");
          }, 1600);
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(done).catch(() => {
            fallbackCopy(text);
            done();
          });
        } else {
          fallbackCopy(text);
          done();
        }
      });
    });

    elArticle.querySelectorAll(".tab-group").forEach((group) => {
      const triggers = group.querySelectorAll(".tab-trigger");
      const panes = group.querySelectorAll(".tab-pane");
      triggers.forEach((trig, idx) => {
        trig.addEventListener("click", () => {
          triggers.forEach((t, i) => t.classList.toggle("active", i === idx));
          panes.forEach((p, i) => p.classList.toggle("active", i === idx));
        });
      });
    });
  }

  function fallbackCopy(text) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
    } catch (_) {}
    document.body.removeChild(ta);
  }

  /* ---------------- TOC & Scroll-Spy ---------------- */
  function buildToc() {
    if (tocObserver) {
      tocObserver.disconnect();
      tocObserver = null;
    }
    elTocList.innerHTML = "";
    const headings = Array.from(elArticle.querySelectorAll("h2, h3"));
    if (!headings.length) return;

    const links = [];
    headings.forEach((h, i) => {
      if (!h.id) {
        h.id =
          (h.textContent || "sec-" + i)
            .toLowerCase()
            .replace(/[^a-z0-9]+/g, "-")
            .replace(/^-|-$/g, "") || "sec-" + i;
      }
      const li = document.createElement("li");
      const a = document.createElement("a");
      a.href = "javascript:void(0)";
      a.textContent = h.textContent;
      if (h.tagName === "H3") a.classList.add("toc-h3");
      a.addEventListener("click", (e) => {
        e.preventDefault();
        h.scrollIntoView({ behavior: "smooth", block: "start" });
      });
      li.appendChild(a);
      elTocList.appendChild(li);
      links.push({ id: h.id, el: a });
    });

    if (links[0]) links[0].el.classList.add("active");

    if ("IntersectionObserver" in window) {
      tocObserver = new IntersectionObserver(
        (entries) => {
          entries.forEach((entry) => {
            if (entry.isIntersecting) {
              links.forEach((l) => l.el.classList.toggle("active", l.id === entry.target.id));
            }
          });
        },
        { rootMargin: "-76px 0px -70% 0px", threshold: 0.01 }
      );
      headings.forEach((h) => tocObserver.observe(h));
    }
  }

  /* ---------------- Page Renderer ---------------- */
  function parseRoute(flatPages) {
    const raw = (window.location.hash || "").replace(/^#/, "").split("?")[0];
    if (!raw || raw === "/") return DEFAULT_ROUTE;
    const found = flatPages.find((p) => p.route === raw);
    return found ? found.route : DEFAULT_ROUTE;
  }

  function renderRoute() {
    applyUiStrings();
    const t = UI_STRINGS[currentLang] || UI_STRINGS.en;
    const flatPages = getFlatPages();
    const route = parseRoute(flatPages);
    const idx = flatPages.findIndex((p) => p.route === route);
    const page = flatPages[idx] || flatPages[0];

    document.title = `${page.title} — Enixera-Sec-Bot Docs`;
    renderSidebar(page.route);

    // Highlight topbar link
    document.querySelectorAll(".top-links a").forEach((a) => {
      const k = a.getAttribute("data-top");
      const active =
        (k === "deploy" && page.route.endsWith("/deploy")) ||
        (k === "byodb" && page.route.endsWith("/byodb")) ||
        (k === "reference" && page.sectionKey === "reference") ||
        (k === "learn" && !page.route.endsWith("/deploy") && !page.route.endsWith("/byodb") && page.sectionKey !== "reference");
      a.classList.toggle("active", active);
    });

    // Breadcrumbs
    elBreadcrumbs.innerHTML = `<span>${t.docsRoot}</span><span class="sep">/</span><span>${page.section}</span><span class="sep">/</span><strong>${page.title}</strong>`;

    // Article HTML
    elArticle.innerHTML = page.html;
    wireCodeBlocks();
    buildToc();

    // Prev / Next Pager
    const prev = idx > 0 ? flatPages[idx - 1] : null;
    const next = idx < flatPages.length - 1 ? flatPages[idx + 1] : null;
    elPager.innerHTML =
      (prev
        ? `<a class="pager-card prev" href="#${prev.route}"><span class="pager-dir">${t.prev}</span><span class="pager-label">${prev.title}</span></a>`
        : `<div></div>`) +
      (next
        ? `<a class="pager-card next" href="#${next.route}"><span class="pager-dir">${t.next}</span><span class="pager-label">${next.title}</span></a>`
        : `<div></div>`);

    window.scrollTo({ top: 0, behavior: "instant" });
  }

  /* ---------------- Ctrl+K Search ---------------- */
  function buildSearchCorpus() {
    return getFlatPages().map((p) => {
      const plain = p.html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
      return {
        route: p.route,
        title: p.title,
        section: p.section,
        summary: p.summary || "",
        haystack: `${p.title} ${p.section} ${p.summary || ""} ${plain}`.toLowerCase(),
      };
    });
  }

  function openSearch() {
    elSearchModal.hidden = false;
    elSearchInput.value = "";
    renderSearchResults("");
    setTimeout(() => elSearchInput.focus(), 10);
  }

  function closeSearch() {
    elSearchModal.hidden = true;
  }

  function renderSearchResults(q) {
    const t = UI_STRINGS[currentLang] || UI_STRINGS.en;
    const searchCorpus = buildSearchCorpus();
    const term = q.trim().toLowerCase();
    currentMatches = !term
      ? searchCorpus.slice(0, 8)
      : searchCorpus.filter((item) => item.haystack.includes(term)).slice(0, 10);
    searchIdx = 0;

    if (!currentMatches.length) {
      elSearchResults.innerHTML = `<div class="search-empty">${t.noResults} "${term.replace(/</g, "&lt;")}".</div>`;
      return;
    }

    elSearchResults.innerHTML = currentMatches
      .map(
        (m, i) => `
      <a class="search-item ${i === 0 ? "selected" : ""}" href="#${m.route}" data-idx="${i}">
        <div class="search-item-title">${m.title}</div>
        <div class="search-item-meta">${m.section} · ${m.summary}</div>
      </a>`
      )
      .join("");

    elSearchResults.querySelectorAll(".search-item").forEach((el) => {
      el.addEventListener("click", () => closeSearch());
    });
  }

  function highlightSearchItem() {
    elSearchResults.querySelectorAll(".search-item").forEach((el, i) => {
      el.classList.toggle("selected", i === searchIdx);
      if (i === searchIdx) el.scrollIntoView({ block: "nearest" });
    });
  }

  elOpenSearchBtn.addEventListener("click", openSearch);
  elCloseSearchBtn.addEventListener("click", closeSearch);
  elSearchBackdrop.addEventListener("click", closeSearch);
  elSearchInput.addEventListener("input", (e) => renderSearchResults(e.target.value));

  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (elSearchModal.hidden) openSearch();
      else closeSearch();
      return;
    }
    if (elSearchModal.hidden) return;
    if (e.key === "Escape") {
      closeSearch();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      if (currentMatches.length) {
        searchIdx = (searchIdx + 1) % currentMatches.length;
        highlightSearchItem();
      }
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      if (currentMatches.length) {
        searchIdx = (searchIdx - 1 + currentMatches.length) % currentMatches.length;
        highlightSearchItem();
      }
    } else if (e.key === "Enter" && currentMatches[searchIdx]) {
      e.preventDefault();
      window.location.hash = "#" + currentMatches[searchIdx].route;
      closeSearch();
    }
  });

  window.addEventListener("hashchange", renderRoute);
  renderRoute();
})();
