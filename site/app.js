/**
 * CryptoKB 2.0 主应用程序
 * - 沉浸式总览门户（Retina 动态格点画布 + 9 大领域 Bento 矩阵 + 双轨路线）
 * - 居中玻璃拟态 Ctrl+K 全局命令面板（跨文章/实验室/代码库，支持键盘导航）
 * - 学术期刊级阅读器（LaTeX 保护渲染、定理/直觉/警示自动美化、进度条、TOC Scroll-Spy、关联实验室直达、字号与专注模式）
 * - 带行号槽与标准徽章的 Python 代码参考库
 */
(function () {
  "use strict";

  const DATA = window.CRYPTOKB_DATA;
  if (!DATA) {
    document.body.innerHTML =
      '<div style="padding:40px;font-family:sans-serif;"><h3>未找到知识库数据包</h3><p>请先运行 <code>python build_site.py</code> 生成 <code>site/data/kb_data.js</code>。</p></div>';
    return;
  }

  const docById = Object.fromEntries(DATA.docs.map((d) => [d.id, d]));
  let currentDocId = DATA.docs[0] ? DATA.docs[0].id : null;
  let currentCodeName = DATA.codeFiles[0] ? DATA.codeFiles[0].name : null;
  let currentView = "home";
  let readerFontPx = Number(localStorage.getItem("cryptokb-font-px") || 15.5);

  const DOMAIN_ICONS = {
    "01_数学基础": "∑",
    "02_古典密码与密码分析基础": "🏛️",
    "03_对称密码学": "🧊",
    "04_哈希函数与消息认证": "⚡",
    "05_公钥密码学与数字签名": "🔑",
    "06_可证明安全理论": "⚖️",
    "07_高级密码协议与隐私计算": "🛡️",
    "08_后量子密码学与物理安全": "⚛️",
    "09_国密算法专题": "🏮",
  };

  const DOC_TO_LAB = {
    "math-number-theory": { id: "numtheory", label: "🔢 在数论与模运算实验室验证" },
    "math-abstract-algebra": { id: "aes", label: "🧊 在 GF(2⁸) 与 AES 实验室体验" },
    "math-elliptic-curves": { id: "ecc", label: "📈 在椭圆曲线 Fp 画布实验" },
    "math-lattice-theory": { id: "lattice", label: "🔷 在 2D 格与 LLL 规约画布体验" },
    "sym-block-aes": { id: "aes", label: "🧊 启动 AES-128 状态矩阵追踪" },
    "hash-mac-kdf": { id: "hash", label: "⚡ 启动 SHA-256 / SM3 雪崩实验" },
    "pk-rsa": { id: "rsa", label: "🔑 启动 RSA 与 CRT 加速实验室" },
    "pk-ecc-signatures": { id: "ecc", label: "📈 启动椭圆曲线与 ECDH 画布" },
    "proto-zkp": { id: "zkp", label: "🕵️ 启动 Schnorr ZKP 交互模拟器" },
    "proto-mpc-sss": { id: "shamir", label: "🧩 启动 Shamir 门限插值实验室" },
    "pqc-overview": { id: "lattice", label: "🔷 直观体验抗量子格基规约画布" },
    "gm-sm-suite": { id: "hash", label: "⚡ 在国密 SM3 雪崩实验室测试" },
  };

  const CODE_BADGES = {
    "math_utils.py": ["ExtGCD", "CRT", "Tonelli-Shanks", "GF(2⁸)", "精确 LLL"],
    "symmetric.py": ["NIST FIPS 197 ✓", "国密 GM/T 0002 ✓", "AES-128", "SM4", "CTR"],
    "hash_mac.py": ["NIST FIPS 180-4 ✓", "国密 GM/T 0004 ✓", "SHA-256", "SM3", "HMAC"],
    "asymmetric.py": ["RSA-CRT", "secp256k1", "ECDSA", "国密 SM2"],
    "advanced_crypto.py": ["Shamir SSS", "Paillier 同态", "Schnorr NIZK", "抗量子 Mini-Kyber", "抗量子 WOTS"],
    "test_all.py": ["全量标准向量 ✓", "零外部依赖"],
  };

  const LAB_LIST = [
    { id: "numtheory", icon: "🔢", title: "数论与模运算实验室", sub: "扩展欧几里得 · 快速模幂 · CRT 求解" },
    { id: "aes", icon: "🧊", title: "AES-128 与 GF(2⁸) 可视化", sub: "4×4 状态矩阵逐轮变化高亮追踪" },
    { id: "rsa", icon: "🔑", title: "RSA 全流程与 CRT 加速", sub: "密钥生成 · 加解密 · Garner 加速对比" },
    { id: "ecc", icon: "📈", title: "椭圆曲线 Fp 几何画布", sub: "有理点分布 · Hasse 界 · 标量乘轨迹" },
    { id: "lattice", icon: "🔷", title: "2D 格与 Gauss/LLL 规约", sub: "抗量子格密码几何直观与正交短基" },
    { id: "hash", icon: "⚡", title: "哈希雪崩效应实验室", sub: "纯前端 SHA-256 与国密 SM3 比特对比" },
    { id: "shamir", icon: "🧩", title: "Shamir (t,n) 门限秘密共享", sub: "有限域多项式与拉格朗日插值重构" },
    { id: "zkp", icon: "🕵️", title: "Schnorr 零知识证明模拟", sub: "三轮交互与特殊可靠性 Rewind 抽取" },
  ];

  function escapeHtml(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function slugify(text, counts) {
    const base = text.replace(/[^\w\u4e00-\u9fff-]+/g, "-").replace(/^-+|-+$/g, "").toLowerCase() || "sec";
    const c = counts[base] || 0;
    counts[base] = c + 1;
    return c ? `${base}-${c}` : base;
  }

  // =========================================================================
  // 1. Portal Home View + Ambient Mathematical Lattice Canvas
  // =========================================================================
  let heroAnimId = null;

  function startHeroCanvas() {
    const canvas = document.getElementById("hero-canvas");
    if (!canvas) return;
    if (heroAnimId) cancelAnimationFrame(heroAnimId);

    const ctx = canvas.getContext("2d");
    let w = 0, h = 0, dpr = 1;
    const pts = [];
    const mouse = { x: -999, y: -999 };

    function resize() {
      const rect = canvas.parentElement.getBoundingClientRect();
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      w = Math.max(300, rect.width);
      h = Math.max(260, rect.height);
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      pts.length = 0;
      const count = Math.min(46, Math.max(22, Math.floor(w / 28)));
      for (let i = 0; i < count; i++) {
        pts.push({
          x: Math.random() * w,
          y: Math.random() * h,
          vx: (Math.random() - 0.5) * 0.32,
          vy: (Math.random() - 0.5) * 0.32,
          r: 1.6 + Math.random() * 1.8,
        });
      }
    }

    resize();
    window.addEventListener("resize", resize);
    canvas.parentElement.addEventListener("mousemove", (e) => {
      const rect = canvas.getBoundingClientRect();
      mouse.x = e.clientX - rect.left;
      mouse.y = e.clientY - rect.top;
    });
    canvas.parentElement.addEventListener("mouseleave", () => {
      mouse.x = -999; mouse.y = -999;
    });

    function tick() {
      if (currentView !== "home") {
        heroAnimId = null;
        return;
      }
      ctx.clearRect(0, 0, w, h);
      const isDark = document.documentElement.getAttribute("data-theme") !== "light";

      // Subtle background lattice grid lines
      ctx.strokeStyle = isDark ? "rgba(148,163,184,0.05)" : "rgba(15,23,42,0.045)";
      ctx.lineWidth = 1;
      const step = 44;
      for (let x = 0; x < w; x += step) {
        ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, h); ctx.stroke();
      }
      for (let y = 0; y < h; y += step) {
        ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
      }

      // Faint elliptic curve silhouette y^2 = x^3 - 3x + 3 on right side
      ctx.save();
      ctx.strokeStyle = isDark ? "rgba(56,189,248,0.13)" : "rgba(2,132,199,0.14)";
      ctx.lineWidth = 1.6;
      const ox = w * 0.78, oy = h * 0.52, sc = Math.min(w, h) * 0.14;
      for (const sign of [1, -1]) {
        ctx.beginPath();
        let started = false;
        for (let t = -1.65; t <= 2.3; t += 0.04) {
          const rhs = t * t * t - 2.2 * t + 2.2;
          if (rhs >= 0) {
            const px = ox + t * sc;
            const py = oy - sign * Math.sqrt(rhs) * sc * 0.75;
            if (!started) { ctx.moveTo(px, py); started = true; }
            else ctx.lineTo(px, py);
          }
        }
        ctx.stroke();
      }
      ctx.restore();

      // Moving nodes & vector links
      for (let i = 0; i < pts.length; i++) {
        const p = pts[i];
        p.x += p.vx;
        p.y += p.vy;
        if (p.x < 0 || p.x > w) p.vx *= -1;
        if (p.y < 0 || p.y > h) p.vy *= -1;

        for (let j = i + 1; j < pts.length; j++) {
          const q = pts[j];
          const dist = Math.hypot(p.x - q.x, p.y - q.y);
          if (dist < 135) {
            const alpha = (1 - dist / 135) * (isDark ? 0.20 : 0.16);
            ctx.strokeStyle = isDark ? `rgba(56,189,248,${alpha})` : `rgba(2,132,199,${alpha})`;
            ctx.lineWidth = 1;
            ctx.beginPath(); ctx.moveTo(p.x, p.y); ctx.lineTo(q.x, q.y); ctx.stroke();
          }
        }

        const md = Math.hypot(p.x - mouse.x, p.y - mouse.y);
        if (md < 150) {
          const a = (1 - md / 150) * 0.45;
          ctx.strokeStyle = `rgba(251,191,36,${a})`;
          ctx.lineWidth = 1.2;
          ctx.beginPath(); ctx.moveTo(p.x, p.y); ctx.lineTo(mouse.x, mouse.y); ctx.stroke();
        }

        ctx.fillStyle = isDark ? "rgba(129,140,248,0.62)" : "rgba(79,70,229,0.45)";
        ctx.beginPath(); ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2); ctx.fill();
      }

      heroAnimId = requestAnimationFrame(tick);
    }
    tick();
  }

  function renderHomePortal() {
    const metricsEl = document.getElementById("hero-metrics");
    metricsEl.innerHTML = `
      <div class="metric-pill"><div class="metric-val">${DATA.stats.docCount} 篇</div><div class="metric-lbl">体系化深度专题</div></div>
      <div class="metric-pill"><div class="metric-val">~${(DATA.stats.totalChars / 10000).toFixed(1)} 万字</div><div class="metric-lbl">严谨推导与工程细节</div></div>
      <div class="metric-pill"><div class="metric-val">8 项</div><div class="metric-lbl">浏览器交互算法实验</div></div>
      <div class="metric-pill"><div class="metric-val">${DATA.stats.codeCount} 模块</div><div class="metric-lbl">标准向量验证 Python 代码</div></div>
    `;

    const bento = document.getElementById("home-bento-grid");
    const domainCats = DATA.categories.filter((c) => c.id !== "00_导览与知识图谱");
    bento.innerHTML = domainCats
      .map((cat) => {
        const docs = cat.docIds.map((id) => docById[id]).filter(Boolean);
        const firstDoc = docs[0];
        const summary = firstDoc ? firstDoc.summary : "";
        return `
        <div class="bento-card" style="--card-accent:${cat.color};" data-bento-doc="${firstDoc ? firstDoc.id : ""}">
          <div class="bento-top">
            <div class="bento-icon">${DOMAIN_ICONS[cat.id] || "◈"}</div>
            <span class="bento-count">${docs.length} 篇专题</span>
          </div>
          <h3 class="bento-title">${escapeHtml(cat.label)}</h3>
          <p class="bento-desc">${escapeHtml(summary)}</p>
          <div class="bento-links">
            ${docs
              .map(
                (d) =>
                  `<span class="bento-chip" data-chip-doc="${d.id}">${escapeHtml(
                    d.title.length > 15 ? d.title.slice(0, 15) + "…" : d.title
                  )}</span>`
              )
              .join("")}
          </div>
        </div>`;
      })
      .join("");

    bento.querySelectorAll("[data-chip-doc]").forEach((chip) => {
      chip.addEventListener("click", (e) => {
        e.stopPropagation();
        openDoc(chip.dataset.chipDoc);
      });
    });
    bento.querySelectorAll("[data-bento-doc]").forEach((card) => {
      card.addEventListener("click", () => {
        if (card.dataset.bentoDoc) openDoc(card.dataset.bentoDoc);
      });
    });

    // Labs Strip
    const strip = document.getElementById("home-labs-strip");
    strip.innerHTML = LAB_LIST.map(
      (l) => `
      <div class="lab-preview-card" data-jump-lab="${l.id}">
        <div class="lab-preview-ic">${l.icon}</div>
        <div>
          <div class="lab-preview-title">${l.title}</div>
          <div class="lab-preview-sub">${l.sub}</div>
        </div>
      </div>`
    ).join("");
    strip.querySelectorAll("[data-jump-lab]").forEach((card) => {
      card.addEventListener("click", () => openLabById(card.dataset.jumpLab));
    });

    // Curated Learning Tracks
    const trackA = ["math-number-theory", "math-abstract-algebra", "sym-block-aes", "hash-mac-kdf", "pk-rsa", "pk-ecc-signatures", "proto-ake-tls13"];
    const trackB = ["provable-security", "math-lattice-theory", "pqc-overview", "proto-zkp", "proto-fhe-abe", "proto-mpc-sss", "gm-sm-suite"];

    const renderTrack = (elId, ids) => {
      const el = document.getElementById(elId);
      el.innerHTML = ids
        .map((id) => docById[id])
        .filter(Boolean)
        .map((d, idx) => `${idx > 0 ? '<span class="track-arrow">→</span>' : ""}<button class="track-step-btn" data-track-doc="${d.id}">${escapeHtml(d.title)}</button>`)
        .join("");
      el.querySelectorAll("[data-track-doc]").forEach((b) => {
        b.addEventListener("click", () => openDoc(b.dataset.trackDoc));
      });
    };
    renderTrack("track-a-steps", trackA);
    renderTrack("track-b-steps", trackB);

    document.getElementById("hero-start-docs").addEventListener("click", () => openDoc("overview-roadmap"));
    document.getElementById("hero-open-graph").addEventListener("click", () => switchView("graph", true));
    document.getElementById("hero-open-lab").addEventListener("click", () => switchView("lab", true));
    document.getElementById("home-all-labs").addEventListener("click", () => switchView("lab", true));
  }

  // =========================================================================
  // 2. LaTeX-Safe Markdown Renderer + Academic Callout Auto-Detection
  // =========================================================================
  function classifyBlockquote(lines) {
    const first = (lines[0] || "").trim();
    if (/^\*?\*?(定理|定义|引理|推论|命题|Theorem|Definition|Lemma)/i.test(first)) {
      return { cls: "callout-theorem", icon: "📐", label: "数学定义 / 定理" };
    }
    if (/^\*?\*?(核心直觉|直觉|几何直觉|类比|提示|Tip|核心思想)/i.test(first)) {
      return { cls: "callout-intuition", icon: "💡", label: "核心直觉" };
    }
    if (/^\*?\*?(警示|安全警示|注意|陷阱|风险|Warning|Caution|关键教训)/i.test(first)) {
      return { cls: "callout-warning", icon: "⚠️", label: "安全边界与警示" };
    }
    return null;
  }

  function renderMarkdown(md) {
    const codeBlocks = [];
    const inlineTokens = [];
    const slugCounts = {};

    let text = md.replace(/\r\n/g, "\n").replace(/```([a-zA-Z0-9_-]*)\n([\s\S]*?)```/g, (_, lang, code) => {
      const idx = codeBlocks.length;
      codeBlocks.push({ lang: lang || "text", code });
      return `\n@@CODEBLOCK_${idx}@@\n`;
    });

    text = text.replace(/\$\$([\s\S]*?)\$\$/g, (_, math) => {
      const idx = inlineTokens.length;
      inlineTokens.push(`<div class="math-display">$$${escapeHtml(math.trim())}$$</div>`);
      return `\n@@TOKEN_${idx}@@\n`;
    });

    function parseInline(str) {
      const local = [];
      let out = str.replace(/`([^`\n]+)`/g, (_, c) => {
        const i = local.length;
        local.push(`<code>${escapeHtml(c)}</code>`);
        return `@@LOC_${i}@@`;
      });
      out = out.replace(/(^|[^\\])\$(?!\$)([^\n$]+?)\$(?!\$)/g, (m, pre, math) => {
        const i = local.length;
        local.push(`${pre}<span class="math-inline">$${escapeHtml(math)}$</span>`);
        return `@@LOC_${i}@@`;
      });

      out = escapeHtml(out);

      out = out.replace(/\[\[([^\]|]+)(?:\|([^\]]+))?\]\]/g, (_, target, alias) => {
        const clean = target.trim().replace(/\.md$/i, "");
        const resolved = DATA.linkMap[clean] || DATA.linkMap[clean.split("/").pop()];
        const label = alias ? alias.trim() : clean.replace(/^\d+_/, "");
        if (resolved && docById[resolved]) {
          return `<a href="#doc/${resolved}" class="wikilink" data-doc-id="${resolved}">${label}</a>`;
        }
        return `<span class="wikilink">${label}</span>`;
      });

      out = out.replace(/\[([^\]]+)\]\(([^)]+)\)/g, (_, label, url) => {
        if (url.startsWith("#")) return `<a href="${url}" class="wikilink">${label}</a>`;
        return `<a href="${url}" target="_blank" rel="noopener" class="wikilink">${label}</a>`;
      });

      out = out.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
      out = out.replace(/\*([^*]+)\*/g, "<em>$1</em>");

      out = out.replace(/@@LOC_(\d+)@@/g, (_, idx) => local[Number(idx)]);
      out = out.replace(/@@TOKEN_(\d+)@@/g, (_, idx) => inlineTokens[Number(idx)]);
      return out;
    }

    const lines = text.split("\n");
    const html = [];
    let i = 0;

    const isTableSep = (line) => /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)+\|?\s*$/.test(line);
    const splitTableRow = (line) => line.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => c.trim());

    while (i < lines.length) {
      const line = lines[i];
      const trimmed = line.trim();
      if (!trimmed) { i++; continue; }

      const cbMatch = trimmed.match(/^@@CODEBLOCK_(\d+)@@$/);
      if (cbMatch) {
        const blk = codeBlocks[Number(cbMatch[1])];
        html.push(
          `<div class="code-block-wrap">
            <div class="code-block-head">
              <span><span class="code-dots"><i></i><i></i><i></i></span>${escapeHtml(blk.lang)}</span>
              <button class="copy-btn" data-copy-code="${cbMatch[1]}">复制代码</button>
            </div>
            <pre><code>${escapeHtml(blk.code)}</code></pre>
          </div>`
        );
        i++;
        continue;
      }

      const tokMatch = trimmed.match(/^@@TOKEN_(\d+)@@$/);
      if (tokMatch) {
        html.push(inlineTokens[Number(tokMatch[1])]);
        i++;
        continue;
      }

      if (/^([-*_]){3,}$/.test(trimmed)) {
        html.push("<hr />");
        i++;
        continue;
      }

      const hMatch = line.match(/^(#{1,4})\s+(.+?)\s*$/);
      if (hMatch) {
        const lvl = hMatch[1].length;
        const rawTitle = hMatch[2].trim();
        const idAttr = lvl === 2 || lvl === 3 ? ` id="${slugify(rawTitle, slugCounts)}"` : "";
        html.push(`<h${lvl}${idAttr}>${parseInline(rawTitle)}</h${lvl}>`);
        i++;
        continue;
      }

      if (line.includes("|") && i + 1 < lines.length && isTableSep(lines[i + 1])) {
        const headers = splitTableRow(line);
        i += 2;
        const rows = [];
        while (i < lines.length && lines[i].trim() && lines[i].includes("|")) {
          rows.push(splitTableRow(lines[i]));
          i++;
        }
        const thead = `<thead><tr>${headers.map((h) => `<th>${parseInline(h)}</th>`).join("")}</tr></thead>`;
        const tbody = `<tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${parseInline(c)}</td>`).join("")}</tr>`).join("")}</tbody>`;
        html.push(`<div class="table-wrap"><table>${thead}${tbody}</table></div>`);
        continue;
      }

      if (trimmed.startsWith(">")) {
        const qLines = [];
        while (i < lines.length && lines[i].trim().startsWith(">")) {
          qLines.push(lines[i].trim().replace(/^>\s?/, ""));
          i++;
        }
        const callout = classifyBlockquote(qLines);
        const bodyHtml = qLines.map((l) => parseInline(l)).join("<br />");
        if (callout) {
          html.push(`<div class="callout ${callout.cls}"><div class="callout-title"><span>${callout.icon}</span><span>${callout.label}</span></div><div>${bodyHtml}</div></div>`);
        } else {
          html.push(`<blockquote><p>${bodyHtml}</p></blockquote>`);
        }
        continue;
      }

      if (/^\s*[-*+]\s+/.test(line)) {
        const items = [];
        while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
          items.push(lines[i].replace(/^\s*[-*+]\s+/, ""));
          i++;
        }
        html.push(`<ul>${items.map((it) => `<li>${parseInline(it)}</li>`).join("")}</ul>`);
        continue;
      }

      if (/^\s*\d+\.\s+/.test(line)) {
        const items = [];
        while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
          items.push(lines[i].replace(/^\s*\d+\.\s+/, ""));
          i++;
        }
        html.push(`<ol>${items.map((it) => `<li>${parseInline(it)}</li>`).join("")}</ol>`);
        continue;
      }

      const pLines = [];
      while (
        i < lines.length &&
        lines[i].trim() &&
        !/^@@(CODEBLOCK|TOKEN)_\d+@@$/.test(lines[i].trim()) &&
        !/^(#{1,4})\s+/.test(lines[i]) &&
        !/^\s*[-*+]\s+/.test(lines[i]) &&
        !/^\s*\d+\.\s+/.test(lines[i]) &&
        !lines[i].trim().startsWith(">") &&
        !/^([-*_]){3,}$/.test(lines[i].trim()) &&
        !(lines[i].includes("|") && i + 1 < lines.length && isTableSep(lines[i + 1]))
      ) {
        pLines.push(lines[i].trim());
        i++;
      }
      html.push(`<p>${parseInline(pLines.join(" "))}</p>`);
    }

    return { html: html.join("\n"), codeBlocks };
  }

  function renderMath(el) {
    if (typeof window.renderMathInElement === "function") {
      try {
        window.renderMathInElement(el, {
          delimiters: [
            { left: "$$", right: "$$", display: true },
            { left: "$", right: "$", display: false },
          ],
          throwOnError: false,
          strict: false,
        });
      } catch (err) {
        console.warn("KaTeX render warning:", err);
      }
    }
  }

  // =========================================================================
  // 3. Docs Sidebar, Reader & Scroll-Spy
  // =========================================================================
  function renderSidebar(filterText = "") {
    const q = filterText.trim().toLowerCase();
    const nav = document.getElementById("sidebar-nav");
    const statsBar = document.getElementById("kb-stats-bar");
    statsBar.innerHTML = `<span>${DATA.stats.docCount} 篇专题</span><span>~${(DATA.stats.totalChars / 10000).toFixed(1)} 万字</span>`;

    let html = "";
    DATA.categories.forEach((cat) => {
      const catDocs = cat.docIds
        .map((id) => docById[id])
        .filter((d) => {
          if (!q) return true;
          return (
            d.title.toLowerCase().includes(q) ||
            (d.tags || []).some((t) => t.toLowerCase().includes(q)) ||
            d.categoryLabel.toLowerCase().includes(q)
          );
        });
      if (!catDocs.length) return;
      html += `<div class="cat-group">
        <div class="cat-heading"><span class="cat-dot" style="background:${cat.color};color:${cat.color};"></span>${cat.label}</div>
        ${catDocs
          .map(
            (d) =>
              `<a href="#doc/${d.id}" class="doc-link ${d.id === currentDocId ? "active" : ""}" data-doc-id="${d.id}">${d.title}</a>`
          )
          .join("")}
      </div>`;
    });

    nav.innerHTML = html || '<div style="padding:14px;color:var(--text-muted);font-size:13px;">未匹配到章节</div>';
    nav.querySelectorAll(".doc-link").forEach((a) => {
      a.addEventListener("click", (e) => {
        e.preventDefault();
        openDoc(a.dataset.docId);
        document.getElementById("sidebar").classList.remove("open");
      });
    });
  }

  function openDoc(docId, updateHash = true) {
    const doc = docById[docId] || DATA.docs[0];
    if (!doc) return;
    currentDocId = doc.id;
    switchView("docs", false);
    if (updateHash) history.replaceState(null, "", `#doc/${doc.id}`);

    const readMin = Math.max(4, Math.round(doc.wordCount / 420));
    document.getElementById("reader-crumb").textContent = `${doc.categoryLabel}  /  ${doc.path}`;

    const container = document.getElementById("article-container");
    const { html, codeBlocks } = renderMarkdown(doc.markdown);

    const codeBadge = doc.codeRef
      ? `<a href="#code/${doc.codeRef}" class="badge badge-code" data-open-code="${doc.codeRef}">🐍 查看源码: ${doc.codeRef}</a>`
      : "";
    const labLink = DOC_TO_LAB[doc.id];
    const labBadge = labLink
      ? `<a href="#lab/${labLink.id}" class="badge badge-lab-jump" data-jump-lab="${labLink.id}">${labLink.label} →</a>`
      : "";

    container.innerHTML = `
      <div class="doc-hero" style="--doc-accent:${doc.categoryColor};">
        <div class="doc-hero-top">
          <div class="doc-breadcrumb">${escapeHtml(doc.categoryLabel)}</div>
          <div class="doc-read-meta">约 ${(doc.wordCount / 1000).toFixed(1)}k 字 · 预计精读 ${readMin} 分钟</div>
        </div>
        <h1>${escapeHtml(doc.title)}</h1>
        <p class="doc-summary">${escapeHtml(doc.summary)}</p>
        <div class="badge-row">
          <span class="badge badge-level">${escapeHtml(doc.level)}</span>
          ${labBadge}
          ${codeBadge}
          ${(doc.tags || []).map((t) => `<span class="badge">#${escapeHtml(t)}</span>`).join("")}
        </div>
      </div>
      ${html}
    `;

    container.querySelectorAll("[data-copy-code]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const blk = codeBlocks[Number(btn.dataset.copyCode)];
        if (blk && navigator.clipboard) {
          navigator.clipboard.writeText(blk.code).then(() => {
            btn.textContent = "已复制 ✓";
            setTimeout(() => (btn.textContent = "复制代码"), 1500);
          });
        }
      });
    });

    container.querySelectorAll("a[data-doc-id]").forEach((a) => {
      a.addEventListener("click", (e) => {
        e.preventDefault();
        openDoc(a.dataset.docId);
      });
    });
    container.querySelectorAll("[data-open-code]").forEach((a) => {
      a.addEventListener("click", (e) => {
        e.preventDefault();
        openCodeFile(a.dataset.openCode);
      });
    });
    container.querySelectorAll("[data-jump-lab]").forEach((a) => {
      a.addEventListener("click", (e) => {
        e.preventDefault();
        openLabById(a.dataset.jumpLab);
      });
    });

    // TOC
    const tocList = document.getElementById("toc-list");
    tocList.innerHTML = doc.headings.length
      ? doc.headings
          .map(
            (h) =>
              `<a href="#${h.id}" class="${h.level === 3 ? "toc-h3" : ""}" data-scroll-id="${h.id}">${escapeHtml(h.text)}</a>`
          )
          .join("")
      : '<span style="font-size:12px;color:var(--text-muted);">无子节目录</span>';

    tocList.querySelectorAll("a[data-scroll-id]").forEach((a) => {
      a.addEventListener("click", (e) => {
        e.preventDefault();
        const target = document.getElementById(a.dataset.scrollId);
        if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
      });
    });

    // Relations Card
    const relCard = document.getElementById("doc-relations-card");
    const upDocs = (doc.prerequisites || []).map((id) => docById[id]).filter(Boolean);
    const downDocs = DATA.docs.filter((d) => (d.prerequisites || []).includes(doc.id));
    relCard.innerHTML = `
      <div class="toc-title">知识依赖脉络</div>
      <div class="rel-group">
        <div class="rel-label">前置理论基础</div>
        ${
          upDocs.length
            ? upDocs.map((d) => `<a class="rel-pill rel-up" data-rel-doc="${d.id}">${escapeHtml(d.title)}</a>`).join("")
            : '<span style="font-size:12px;color:var(--text-muted);">基础起点专题</span>'
        }
      </div>
      <div class="rel-group">
        <div class="rel-label">下游衍生应用</div>
        ${
          downDocs.length
            ? downDocs.map((d) => `<a class="rel-pill rel-down" data-rel-doc="${d.id}">${escapeHtml(d.title)}</a>`).join("")
            : '<span style="font-size:12px;color:var(--text-muted);">综合应用 / 前沿专题</span>'
        }
      </div>
    `;
    relCard.querySelectorAll("[data-rel-doc]").forEach((a) => {
      a.addEventListener("click", (e) => {
        e.preventDefault();
        openDoc(a.dataset.relDoc);
      });
    });

    // Pager
    const idx = DATA.docs.findIndex((d) => d.id === doc.id);
    const prev = idx > 0 ? DATA.docs[idx - 1] : null;
    const next = idx < DATA.docs.length - 1 ? DATA.docs[idx + 1] : null;
    const pager = document.getElementById("article-pager");
    pager.innerHTML = `
      <div>${
        prev
          ? `<a href="#doc/${prev.id}" class="pager-card" data-pager-doc="${prev.id}"><div class="pager-dir">← 上一篇</div><div class="pager-title">${escapeHtml(prev.title)}</div></a>`
          : ""
      }</div>
      <div>${
        next
          ? `<a href="#doc/${next.id}" class="pager-card pager-next" data-pager-doc="${next.id}"><div class="pager-dir">下一篇 →</div><div class="pager-title">${escapeHtml(next.title)}</div></a>`
          : ""
      }</div>
    `;
    pager.querySelectorAll("[data-pager-doc]").forEach((a) => {
      a.addEventListener("click", (e) => {
        e.preventDefault();
        openDoc(a.dataset.pagerDoc);
      });
    });

    renderSidebar(document.getElementById("sidebar-filter").value);
    renderMath(container);
    window.scrollTo({ top: 0, behavior: "instant" });
    updateScrollUI();
  }

  function openLabById(labId) {
    switchView("lab", false);
    history.replaceState(null, "", `#lab/${labId}`);
    if (window.CryptoLab) {
      window.CryptoLab.init();
      window.CryptoLab.openLab(labId);
    }
  }

  // =========================================================================
  // 4. Python Code Library with Line Numbers & Standard Badges
  // =========================================================================
  function highlightPythonLine(line) {
    const tokens = [];
    let s = escapeHtml(line);
    s = s.replace(/("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')/g, (m) => {
      const id = tokens.length;
      tokens.push(`<span class="py-str">${m}</span>`);
      return `@@PY_${id}@@`;
    });
    s = s.replace(/(#[^\n]*)/g, (m) => {
      const id = tokens.length;
      tokens.push(`<span class="py-com">${m}</span>`);
      return `@@PY_${id}@@`;
    });
    s = s.replace(
      /\b(def|class|return|if|elif|else|for|while|in|not|and|or|import|from|as|try|except|raise|assert|break|continue|with|pass|None|True|False)\b/g,
      '<span class="py-kw">$1</span>'
    );
    s = s.replace(/\b(0x[0-9a-fA-F]+|\d+)\b/g, '<span class="py-num">$1</span>');
    s = s.replace(/@@PY_(\d+)@@/g, (_, idx) => tokens[Number(idx)]);
    return s || " ";
  }

  function renderCodeLibrary() {
    const menu = document.getElementById("code-menu");
    menu.innerHTML = DATA.codeFiles
      .map(
        (cf) => `
      <button class="lab-menu-item ${cf.name === currentCodeName ? "active" : ""}" data-code-file="${cf.name}">
        <span class="lab-menu-name">🐍 ${cf.name}</span>
        <span class="lab-menu-sub">${cf.lines} 行 · ${escapeHtml(cf.description.slice(0, 24))}…</span>
      </button>`
      )
      .join("");
    menu.querySelectorAll("[data-code-file]").forEach((btn) => {
      btn.addEventListener("click", () => openCodeFile(btn.dataset.codeFile));
    });

    const activeFile = DATA.codeFiles.find((f) => f.name === currentCodeName) || DATA.codeFiles[0];
    if (!activeFile) return;

    const badges = (CODE_BADGES[activeFile.name] || [])
      .map((b) => `<span class="badge ${b.includes("✓") ? "badge-code" : "badge-level"}">${b}</span>`)
      .join("");

    const linesHtml = activeFile.code
      .split(/\r?\n/)
      .map((ln, idx) => `<tr><td class="code-ln">${idx + 1}</td><td class="code-src">${highlightPythonLine(ln)}</td></tr>`)
      .join("");

    const stage = document.getElementById("code-stage");
    stage.innerHTML = `
      <div class="lab-header">
        <h2>🐍 ${escapeHtml(activeFile.name)}</h2>
        <p style="margin-bottom:12px;">${escapeHtml(activeFile.description)}</p>
        <div class="badge-row">${badges}</div>
      </div>
      <div class="code-block-wrap">
        <div class="code-block-head">
          <span><span class="code-dots"><i></i><i></i><i></i></span>${escapeHtml(activeFile.path)} · ${activeFile.lines} 行 · 纯 Python 标准库</span>
          <button id="copy-py-file" class="copy-btn">复制全部源码</button>
        </div>
        <div style="overflow-x:auto;padding:12px 0;">
          <table class="code-lines-table"><tbody>${linesHtml}</tbody></table>
        </div>
      </div>
    `;
    document.getElementById("copy-py-file").addEventListener("click", (e) => {
      if (navigator.clipboard) {
        navigator.clipboard.writeText(activeFile.code).then(() => {
          e.target.textContent = "已复制 ✓";
          setTimeout(() => (e.target.textContent = "复制全部源码"), 1500);
        });
      }
    });
  }

  function openCodeFile(name) {
    currentCodeName = name;
    switchView("code", false);
    history.replaceState(null, "", `#code/${name}`);
    renderCodeLibrary();
  }

  // =========================================================================
  // 5. View Switcher, Scroll Progress, TOC Scroll-Spy & Focus Mode
  // =========================================================================
  function switchView(viewName, updateHash = true) {
    currentView = viewName;
    document.querySelectorAll(".nav-tab").forEach((t) => {
      t.classList.toggle("active", t.dataset.view === viewName);
    });
    document.querySelectorAll(".view-panel").forEach((p) => {
      p.classList.toggle("active", p.id === `view-${viewName}`);
    });
    if (viewName !== "lab" && window.CryptoLab && window.CryptoLab.stop) {
      window.CryptoLab.stop();
    }
    if (viewName !== "docs") {
      document.getElementById("reading-progress").style.width = "0%";
    }
    if (viewName === "home") {
      startHeroCanvas();
      if (updateHash) history.replaceState(null, "", "#home");
    } else if (viewName === "graph" && window.CryptoGraph) {
      window.CryptoGraph.init((docId) => openDoc(docId));
      if (updateHash) history.replaceState(null, "", "#graph");
    } else if (viewName === "lab" && window.CryptoLab) {
      window.CryptoLab.init();
      if (updateHash) history.replaceState(null, "", "#lab");
    } else if (viewName === "code") {
      renderCodeLibrary();
      if (updateHash) history.replaceState(null, "", `#code/${currentCodeName || ""}`);
    } else if (viewName === "docs" && updateHash) {
      if (!document.querySelector("#article-container .doc-hero")) {
        openDoc(currentDocId, false);
      }
      history.replaceState(null, "", `#doc/${currentDocId || ""}`);
    }
    window.scrollTo({ top: 0, behavior: "instant" });
  }

  function updateScrollUI() {
    const scrollTop = window.scrollY || document.documentElement.scrollTop;
    const backBtn = document.getElementById("back-to-top");
    backBtn.classList.toggle("hidden", scrollTop < 320);

    const bar = document.getElementById("reading-progress");
    if (currentView === "docs") {
      const docH = document.documentElement.scrollHeight - window.innerHeight;
      const pct = docH > 0 ? Math.min(100, Math.max(0, (scrollTop / docH) * 100)) : 0;
      bar.style.width = `${pct.toFixed(1)}%`;

      // TOC Scroll-Spy
      const headings = document.querySelectorAll("#article-container h2[id], #article-container h3[id]");
      let activeId = null;
      headings.forEach((el) => {
        if (el.getBoundingClientRect().top <= 115) activeId = el.id;
      });
      document.querySelectorAll("#toc-list a[data-scroll-id]").forEach((a) => {
        a.classList.toggle("active", a.dataset.scrollId === activeId);
      });
    } else {
      bar.style.width = "0%";
    }
  }

  // =========================================================================
  // 6. Unified Command Palette Modal (Ctrl+K)
  // =========================================================================
  function setupCommandPalette() {
    const modal = document.getElementById("cmd-modal");
    const input = document.getElementById("cmd-input");
    const listEl = document.getElementById("cmd-list");
    const metaEl = document.getElementById("cmd-meta");
    let items = [];
    let selectedIdx = 0;

    function openModal() {
      modal.classList.remove("hidden");
      input.value = "";
      runQuery("");
      setTimeout(() => input.focus(), 20);
    }
    function closeModal() {
      modal.classList.add("hidden");
    }

    function executeItem(item) {
      if (!item) return;
      closeModal();
      if (item.type === "doc") openDoc(item.id);
      else if (item.type === "lab") openLabById(item.id);
      else if (item.type === "code") openCodeFile(item.id);
    }

    function renderList() {
      if (!items.length) {
        listEl.innerHTML = '<div style="padding:26px;text-align:center;color:var(--text-muted);font-size:13.5px;">未找到匹配条目，试试搜索“格”“AES”“SM2”“Kyber”“归约”或“ZKP”</div>';
        return;
      }
      listEl.innerHTML = items
        .map(
          (it, idx) => `
        <div class="cmd-item ${idx === selectedIdx ? "selected" : ""}" data-cmd-idx="${idx}">
          <div class="cmd-item-head">
            <span class="cmd-item-title">${it.titleHtml}</span>
            <span class="cmd-item-kind">${escapeHtml(it.kind)}</span>
          </div>
          <div class="cmd-item-snip">${it.snipHtml}</div>
        </div>`
        )
        .join("");

      listEl.querySelectorAll("[data-cmd-idx]").forEach((el) => {
        el.addEventListener("click", () => executeItem(items[Number(el.dataset.cmdIdx)]));
        el.addEventListener("mouseenter", () => {
          selectedIdx = Number(el.dataset.cmdIdx);
          listEl.querySelectorAll(".cmd-item").forEach((n, i) => n.classList.toggle("selected", i === selectedIdx));
        });
      });
    }

    function runQuery(raw) {
      const q = raw.trim().toLowerCase();
      const hits = [];
      const hl = (txt) => {
        const safe = escapeHtml(txt);
        if (!q) return safe;
        return safe.replace(new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi"), "<mark>$&</mark>");
      };

      // Labs
      LAB_LIST.forEach((l) => {
        if (!q || l.title.toLowerCase().includes(q) || l.sub.toLowerCase().includes(q)) {
          hits.push({
            type: "lab",
            id: l.id,
            score: q ? 9 : 4,
            kind: "⚗️ 交互实验室",
            titleHtml: `${l.icon} ${hl(l.title)}`,
            snipHtml: hl(l.sub),
          });
        }
      });

      // Code files
      DATA.codeFiles.forEach((cf) => {
        if (!q || cf.name.toLowerCase().includes(q) || cf.description.toLowerCase().includes(q)) {
          hits.push({
            type: "code",
            id: cf.name,
            score: q ? 7 : 3,
            kind: "🐍 Python 源码",
            titleHtml: `🐍 ${hl(cf.name)}`,
            snipHtml: hl(cf.description),
          });
        }
      });

      // Docs
      DATA.docs.forEach((doc) => {
        if (!q) {
          hits.push({
            type: "doc",
            id: doc.id,
            score: 5,
            kind: doc.categoryLabel,
            titleHtml: escapeHtml(doc.title),
            snipHtml: escapeHtml(doc.summary),
          });
          return;
        }
        let score = 0;
        if (doc.title.toLowerCase().includes(q)) score += 12;
        if ((doc.tags || []).join(" ").toLowerCase().includes(q)) score += 8;
        const idx = doc.plainText.toLowerCase().indexOf(q);
        if (idx !== -1) score += 4;
        if (score > 0) {
          const start = Math.max(0, (idx === -1 ? 0 : idx) - 24);
          const snippet = (idx > 0 ? "…" : "") + doc.plainText.slice(start, start + 108) + "…";
          hits.push({
            type: "doc",
            id: doc.id,
            score,
            kind: doc.categoryLabel,
            titleHtml: hl(doc.title),
            snipHtml: hl(snippet),
          });
        }
      });

      hits.sort((a, b) => b.score - a.score);
      items = hits.slice(0, 14);
      selectedIdx = 0;
      metaEl.textContent = q ? `共匹配 ${hits.length} 条结果（展示前 ${items.length} 条）` : `快捷直达：23 篇专题 · 8 个交互实验室 · 6 个 Python 源码模块`;
      renderList();
    }

    document.getElementById("search-trigger").addEventListener("click", openModal);
    document.getElementById("cmd-backdrop").addEventListener("click", closeModal);
    input.addEventListener("input", () => runQuery(input.value));
    input.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        selectedIdx = Math.min(items.length - 1, selectedIdx + 1);
        renderList();
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        selectedIdx = Math.max(0, selectedIdx - 1);
        renderList();
      } else if (e.key === "Enter") {
        e.preventDefault();
        executeItem(items[selectedIdx]);
      } else if (e.key === "Escape") {
        closeModal();
      }
    });

    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (modal.classList.contains("hidden")) openModal();
        else closeModal();
      } else if (e.key === "Escape" && !modal.classList.contains("hidden")) {
        closeModal();
      }
    });
  }

  // =========================================================================
  // 7. Theme, Reader Font Size, Focus Mode & Routing
  // =========================================================================
  function applyFontSize() {
    readerFontPx = Math.min(20, Math.max(13, readerFontPx));
    document.documentElement.style.setProperty("--reader-font", `${readerFontPx}px`);
    localStorage.setItem("cryptokb-font-px", String(readerFontPx));
  }

  function setupThemeAndControls() {
    const themeBtn = document.getElementById("theme-toggle");
    const saved = localStorage.getItem("cryptokb-theme") || "dark";
    document.documentElement.setAttribute("data-theme", saved);
    themeBtn.textContent = saved === "dark" ? "☀" : "☾";
    themeBtn.addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme");
      const nxt = cur === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", nxt);
      localStorage.setItem("cryptokb-theme", nxt);
      themeBtn.textContent = nxt === "dark" ? "☀" : "☾";
      if (window.CryptoLab && window.CryptoLab.redrawActive) window.CryptoLab.redrawActive();
      if (window.CryptoGraph && currentView === "graph") window.CryptoGraph.draw();
    });

    const toggleFocus = () => {
      const on = document.body.classList.toggle("focus-mode");
      document.getElementById("focus-toggle").classList.toggle("active", on);
      document.getElementById("reader-focus-btn").classList.toggle("active", on);
      document.getElementById("reader-focus-btn").textContent = on ? "退出沉浸" : "沉浸阅读";
    };
    document.getElementById("focus-toggle").addEventListener("click", () => {
      if (currentView !== "docs") openDoc(currentDocId);
      toggleFocus();
    });
    document.getElementById("reader-focus-btn").addEventListener("click", toggleFocus);

    document.getElementById("font-dec").addEventListener("click", () => { readerFontPx -= 1; applyFontSize(); });
    document.getElementById("font-inc").addEventListener("click", () => { readerFontPx += 1; applyFontSize(); });
    applyFontSize();

    document.getElementById("back-to-top").addEventListener("click", () => {
      window.scrollTo({ top: 0, behavior: "smooth" });
    });
    window.addEventListener("scroll", updateScrollUI, { passive: true });
  }

  function handleHashRoute() {
    const hash = (location.hash || "").replace(/^#/, "");
    if (hash.startsWith("doc/")) {
      openDoc(hash.slice(4), false);
    } else if (hash === "graph") {
      switchView("graph", false);
    } else if (hash.startsWith("lab/")) {
      openLabById(hash.slice(4));
    } else if (hash === "lab") {
      switchView("lab", false);
    } else if (hash.startsWith("code/")) {
      openCodeFile(hash.slice(5));
    } else if (hash === "code") {
      switchView("code", false);
    } else {
      switchView("home", false);
    }
  }

  // Init
  renderHomePortal();
  renderSidebar();
  setupThemeAndControls();
  setupCommandPalette();

  document.querySelectorAll(".nav-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (btn.dataset.view === "docs") openDoc(currentDocId);
      else switchView(btn.dataset.view, true);
    });
  });
  document.getElementById("brand-home").addEventListener("click", (e) => {
    e.preventDefault();
    switchView("home", true);
  });
  document.getElementById("sidebar-filter").addEventListener("input", (e) => renderSidebar(e.target.value));
  document.getElementById("sidebar-toggle").addEventListener("click", () => {
    if (currentView !== "docs") openDoc(currentDocId);
    document.getElementById("sidebar").classList.toggle("open");
  });

  window.addEventListener("katex-ready", () => {
    renderMath(document.getElementById("article-container"));
  });
  window.addEventListener("hashchange", handleHashRoute);

  handleHashRoute();
})();
