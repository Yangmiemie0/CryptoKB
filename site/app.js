/**
 * CryptoKB 3.0 主应用程序
 * - 双栏沉浸式总览门户（Retina 动态格点画布 + 实时 SM3/SHA-256 脉冲卡片 + 微光追踪 Bento 矩阵）
 * - 4 套主题强调色 × 深浅双主题切换
 * - 居中玻璃拟态 Ctrl+K 命令面板（覆盖 26 篇专题 + 12 个实验室 + 6 个 Python 源码）
 * - 学术期刊级阅读器（LaTeX 保护渲染、定理/直觉/警示高亮框、TOC Scroll-Spy、关联实验室直达）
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
    "math-lattice-theory": { id: "lattice", label: "🔷 在 2D 格与 CVP 规约画布体验" },
    "sym-block-aes": { id: "aes", label: "🧊 启动 AES-128 雪崩扩散实验室" },
    "hash-mac-kdf": { id: "hash", label: "⚡ 启动 SHA-256 / SM3 雪崩实验" },
    "pk-rsa": { id: "rsa", label: "🔑 启动 RSA 与 CRT 加速实验室" },
    "pk-ecc-signatures": { id: "ecc", label: "📈 启动椭圆曲线与 ECDH 画布" },
    "proto-zkp": { id: "zkp", label: "🕵️ 启动 Schnorr ZKP 双端交互图" },
    "proto-fhe-abe": { id: "paillier", label: "🔒 启动 Paillier 密文云端同态实验" },
    "proto-mpc-sss": { id: "shamir", label: "🧩 启动 Shamir 散点插值实验室" },
    "pqc-overview": { id: "mlkem", label: "⚛️ 启动抗量子 ML-KEM 噪声门限实验" },
    "gm-sm-suite": { id: "sm4", label: "🏮 启动国密 SM4 32 轮 Feistel 实验" },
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
    { id: "numtheory", icon: "🔢", title: "数论与模运算实验室", sub: "扩展欧几里得 · 动态二进制位条 · CRT", isNew: false },
    { id: "aes", icon: "🧊", title: "AES-128 雪崩扩散实验室", sub: "单比特翻转双矩阵对比 · 10 轮自动播放", isNew: false },
    { id: "sm4", icon: "🏮", title: "国密 SM4 32 轮 Feistel 实验", sub: "GM/T 0002 标准向量 · 4 寄存器动态流", isNew: true },
    { id: "hash", icon: "⚡", title: "哈希雪崩对比 (SHA-256 / SM3)", sub: "50% 目标仪表盘 · 256 比特矩阵 · 自动扰动", isNew: false },
    { id: "rsa", icon: "🔑", title: "RSA 全流程与 CRT 加速", sub: "直接模幂 vs Garner 分支架构对比", isNew: false },
    { id: "ecc", icon: "📈", title: "椭圆曲线 Fp 几何画布", sub: "Retina 点阵 · Hasse 界标尺 · 动态 kG", isNew: false },
    { id: "lattice", icon: "🔷", title: "2D 格规约与交互式 CVP", sub: "Gauss-LLL 步进动画 · 点击画布体验 Babai 最近点", isNew: false },
    { id: "mlkem", icon: "⚛️", title: "抗量子 ML-KEM (Ring-LWE)", sub: "多项式噪声柱状图 · 调节 η 观察 q/4 门限边界", isNew: true },
    { id: "wots", icon: "🌳", title: "抗量子哈希签名 (WOTS + Merkle)", sub: "哈希链动态验签 · SLH-DSA 认证路径图", isNew: true },
    { id: "paillier", icon: "🔒", title: "Paillier 同态加密云端计算", sub: "无私钥密文求和与标量乘动态流程演示", isNew: true },
    { id: "shamir", icon: "🧩", title: "Shamir (t,n) 门限秘密共享", sub: "有限域散点画布 · 门限仪表条 · 逐步重构", isNew: false },
    { id: "zkp", icon: "🕵️", title: "Schnorr 零知识证明模拟器", sub: "Prover ⇄ Verifier 双端动画 · Rewind 抽取", isNew: false },
  ];

  function escapeHtml(s) {
    return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  function slugify(text, counts) {
    const base = text.replace(/[^\w\u4e00-\u9fff-]+/g, "-").replace(/^-+|-+$/g, "").toLowerCase() || "sec";
    const c = counts[base] || 0;
    counts[base] = c + 1;
    return c ? `${base}-${c}` : base;
  }

  // =========================================================================
  // 1. Portal Home View + Ambient Canvas + Live Crypto Pulse Widget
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
      const count = Math.min(44, Math.max(20, Math.floor(w / 30)));
      for (let i = 0; i < count; i++) {
        pts.push({
          x: Math.random() * w,
          y: Math.random() * h,
          vx: (Math.random() - 0.5) * 0.30,
          vy: (Math.random() - 0.5) * 0.30,
          r: 1.5 + Math.random() * 1.8,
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
    canvas.parentElement.addEventListener("mouseleave", () => { mouse.x = -999; mouse.y = -999; });

    function tick() {
      if (currentView !== "home") { heroAnimId = null; return; }
      ctx.clearRect(0, 0, w, h);
      const isDark = document.documentElement.getAttribute("data-theme") !== "light";

      ctx.strokeStyle = isDark ? "rgba(148,163,184,0.045)" : "rgba(15,23,42,0.04)";
      ctx.lineWidth = 1;
      for (let x = 0; x < w; x += 48) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, h); ctx.stroke(); }
      for (let y = 0; y < h; y += 48) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke(); }

      for (let i = 0; i < pts.length; i++) {
        const p = pts[i];
        p.x += p.vx; p.y += p.vy;
        if (p.x < 0 || p.x > w) p.vx *= -1;
        if (p.y < 0 || p.y > h) p.vy *= -1;
        for (let j = i + 1; j < pts.length; j++) {
          const q = pts[j];
          const dist = Math.hypot(p.x - q.x, p.y - q.y);
          if (dist < 130) {
            const alpha = (1 - dist / 130) * (isDark ? 0.19 : 0.14);
            ctx.strokeStyle = isDark ? `rgba(56,189,248,${alpha})` : `rgba(2,132,199,${alpha})`;
            ctx.lineWidth = 1;
            ctx.beginPath(); ctx.moveTo(p.x, p.y); ctx.lineTo(q.x, q.y); ctx.stroke();
          }
        }
        const md = Math.hypot(p.x - mouse.x, p.y - mouse.y);
        if (md < 145) {
          ctx.strokeStyle = `rgba(251,191,36,${(1 - md / 145) * 0.42})`;
          ctx.lineWidth = 1.1;
          ctx.beginPath(); ctx.moveTo(p.x, p.y); ctx.lineTo(mouse.x, mouse.y); ctx.stroke();
        }
        ctx.fillStyle = isDark ? "rgba(129,140,248,0.58)" : "rgba(79,70,229,0.42)";
        ctx.beginPath(); ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2); ctx.fill();
      }
      heroAnimId = requestAnimationFrame(tick);
    }
    tick();
  }

  function setupHeroPulseWidget() {
    const inp = document.getElementById("hero-pulse-input");
    const sm3El = document.getElementById("hero-sm3-val");
    const shaEl = document.getElementById("hero-sha-val");
    const barEl = document.getElementById("hero-bit-bar");
    const entEl = document.getElementById("hero-entropy-stat");
    if (!inp || !window.CryptoPrimitives) return;

    function update() {
      const txt = inp.value;
      const sm3 = window.CryptoPrimitives.sm3Hex(txt);
      const sha = window.CryptoPrimitives.sha256Hex(txt);
      sm3El.textContent = sm3;
      shaEl.textContent = sha;
      const bits = window.CryptoPrimitives.hexToBits(sm3);
      let ones = 0;
      let html = "";
      // Show 128 compact cells (2 bits summary or first 128 bits) -> 128 cells in 32x4 grid looks crisp!
      for (let i = 0; i < 128; i++) {
        const on = bits[i] === "1";
        if (on) ones++;
        html += `<span class="hero-bit-px ${on ? "on" : ""}"></span>`;
      }
      let totalOnes = 0;
      for (let i = 0; i < 256; i++) if (bits[i] === "1") totalOnes++;
      barEl.innerHTML = html;
      entEl.textContent = `1-bit 占比 ${totalOnes}/256 (${((totalOnes / 256) * 100).toFixed(1)}%)`;
    }

    inp.addEventListener("input", update);
    update();

    document.querySelectorAll("[data-hero-lab]").forEach((btn) => {
      btn.addEventListener("click", () => openLabById(btn.dataset.heroLab));
    });
  }

  function renderHomePortal() {
    document.getElementById("hero-metrics").innerHTML = `
      <div class="metric-pill"><div class="metric-val">${DATA.stats.docCount} 篇</div><div class="metric-lbl">体系化深度专题</div></div>
      <div class="metric-pill"><div class="metric-val">~${(DATA.stats.totalChars / 10000).toFixed(1)} 万字</div><div class="metric-lbl">数学推导与标准细节</div></div>
      <div class="metric-pill"><div class="metric-val">12 项</div><div class="metric-lbl">动态可视化算法实验</div></div>
      <div class="metric-pill"><div class="metric-val">${DATA.stats.codeCount} 模块</div><div class="metric-lbl">标准向量验证 Python</div></div>
    `;

    const bento = document.getElementById("home-bento-grid");
    const domainCats = DATA.categories.filter((c) => c.id !== "00_导览与知识图谱");
    bento.innerHTML = domainCats
      .map((cat) => {
        const docs = cat.docIds.map((id) => docById[id]).filter(Boolean);
        const firstDoc = docs[0];
        return `
        <div class="bento-card" style="--card-accent:${cat.color};" data-bento-doc="${firstDoc ? firstDoc.id : ""}">
          <div class="bento-top">
            <div class="bento-icon">${DOMAIN_ICONS[cat.id] || "◈"}</div>
            <span class="bento-count">${docs.length} 篇专题</span>
          </div>
          <h3 class="bento-title">${escapeHtml(cat.label)}</h3>
          <p class="bento-desc">${escapeHtml(firstDoc ? firstDoc.summary : "")}</p>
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

    bento.querySelectorAll(".bento-card").forEach((card) => {
      card.addEventListener("mousemove", (e) => {
        const rect = card.getBoundingClientRect();
        card.style.setProperty("--mx", `${e.clientX - rect.left}px`);
        card.style.setProperty("--my", `${e.clientY - rect.top}px`);
      });
      card.addEventListener("click", () => {
        if (card.dataset.bentoDoc) openDoc(card.dataset.bentoDoc);
      });
    });
    bento.querySelectorAll("[data-chip-doc]").forEach((chip) => {
      chip.addEventListener("click", (e) => {
        e.stopPropagation();
        openDoc(chip.dataset.chipDoc);
      });
    });

    const strip = document.getElementById("home-labs-strip");
    strip.innerHTML = LAB_LIST.map(
      (l) => `
      <div class="lab-preview-card" data-jump-lab="${l.id}">
        <div class="lab-preview-ic">${l.icon}</div>
        <div>
          <div class="lab-preview-title">${l.title}${l.isNew ? '<span class="lab-new-tag">NEW</span>' : ""}</div>
          <div class="lab-preview-sub">${l.sub}</div>
        </div>
      </div>`
    ).join("");
    strip.querySelectorAll("[data-jump-lab]").forEach((card) => {
      card.addEventListener("click", () => openLabById(card.dataset.jumpLab));
    });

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
    setupHeroPulseWidget();
  }

  // =========================================================================
  // 2. LaTeX-Safe Markdown Renderer + Academic Callout Auto-Detection
  // =========================================================================
  function classifyBlockquote(lines) {
    const first = (lines[0] || "").trim();
    if (/^\*?\*?(定理|定义|引理|推论|命题|Theorem|Definition|Lemma)/i.test(first)) return { cls: "callout-theorem", icon: "📐", label: "数学定义 / 定理" };
    if (/^\*?\*?(核心直觉|直觉|几何直觉|类比|提示|Tip|核心思想)/i.test(first)) return { cls: "callout-intuition", icon: "💡", label: "核心直觉" };
    if (/^\*?\*?(警示|安全警示|注意|陷阱|风险|Warning|Caution|关键教训)/i.test(first)) return { cls: "callout-warning", icon: "⚠️", label: "安全边界与警示" };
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
        i++; continue;
      }

      const tokMatch = trimmed.match(/^@@TOKEN_(\d+)@@$/);
      if (tokMatch) { html.push(inlineTokens[Number(tokMatch[1])]); i++; continue; }
      if (/^([-*_]){3,}$/.test(trimmed)) { html.push("<hr />"); i++; continue; }

      const hMatch = line.match(/^(#{1,4})\s+(.+?)\s*$/);
      if (hMatch) {
        const lvl = hMatch[1].length;
        const rawTitle = hMatch[2].trim();
        const idAttr = lvl === 2 || lvl === 3 ? ` id="${slugify(rawTitle, slugCounts)}"` : "";
        html.push(`<h${lvl}${idAttr}>${parseInline(rawTitle)}</h${lvl}>`);
        i++; continue;
      }

      if (line.includes("|") && i + 1 < lines.length && isTableSep(lines[i + 1])) {
        const headers = splitTableRow(line);
        i += 2;
        const rows = [];
        while (i < lines.length && lines[i].trim() && lines[i].includes("|")) { rows.push(splitTableRow(lines[i])); i++; }
        const thead = `<thead><tr>${headers.map((h) => `<th>${parseInline(h)}</th>`).join("")}</tr></thead>`;
        const tbody = `<tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${parseInline(c)}</td>`).join("")}</tr>`).join("")}</tbody>`;
        html.push(`<div class="table-wrap"><table>${thead}${tbody}</table></div>`);
        continue;
      }

      if (trimmed.startsWith(">")) {
        const qLines = [];
        while (i < lines.length && lines[i].trim().startsWith(">")) { qLines.push(lines[i].trim().replace(/^>\s?/, "")); i++; }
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
        while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) { items.push(lines[i].replace(/^\s*[-*+]\s+/, "")); i++; }
        html.push(`<ul>${items.map((it) => `<li>${parseInline(it)}</li>`).join("")}</ul>`);
        continue;
      }

      if (/^\s*\d+\.\s+/.test(line)) {
        const items = [];
        while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) { items.push(lines[i].replace(/^\s*\d+\.\s+/, "")); i++; }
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
        pLines.push(lines[i].trim()); i++;
      }
      html.push(`<p>${parseInline(pLines.join(" "))}</p>`);
    }

    return { html: html.join("\n"), codeBlocks };
  }

  function renderMath(el) {
    if (typeof window.renderMathInElement === "function") {
      try {
        window.renderMathInElement(el, {
          delimiters: [{ left: "$$", right: "$$", display: true }, { left: "$", right: "$", display: false }],
          throwOnError: false,
          strict: false,
        });
      } catch (err) { console.warn("KaTeX warning:", err); }
    }
  }

  // =========================================================================
  // 3. Docs Sidebar, Reader & Scroll-Spy
  // =========================================================================
  function setMobileDrawer(open) {
    document.getElementById("sidebar").classList.toggle("open", open);
    document.getElementById("mobile-backdrop").classList.toggle("hidden", !open);
  }

  function renderSidebar(filterText = "") {
    const q = filterText.trim().toLowerCase();
    const nav = document.getElementById("sidebar-nav");
    document.getElementById("kb-stats-bar").innerHTML = `<span>${DATA.stats.docCount} 篇专题</span><span>~${(DATA.stats.totalChars / 10000).toFixed(1)} 万字</span>`;

    let html = "";
    DATA.categories.forEach((cat) => {
      const catDocs = cat.docIds
        .map((id) => docById[id])
        .filter((d) => !q || d.title.toLowerCase().includes(q) || (d.tags || []).some((t) => t.toLowerCase().includes(q)) || d.categoryLabel.toLowerCase().includes(q));
      if (!catDocs.length) return;
      html += `<div class="cat-group">
        <div class="cat-heading"><span class="cat-dot" style="background:${cat.color};color:${cat.color};"></span>${cat.label}</div>
        ${catDocs.map((d) => `<a href="#doc/${d.id}" class="doc-link ${d.id === currentDocId ? "active" : ""}" data-doc-id="${d.id}">${d.title}</a>`).join("")}
      </div>`;
    });

    nav.innerHTML = html || '<div style="padding:14px;color:var(--text-muted);font-size:13px;">未匹配到章节</div>';
    nav.querySelectorAll(".doc-link").forEach((a) => {
      a.addEventListener("click", (e) => {
        e.preventDefault();
        openDoc(a.dataset.docId);
        setMobileDrawer(false);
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
    const codeBadge = doc.codeRef ? `<a href="#code/${doc.codeRef}" class="badge badge-code" data-open-code="${doc.codeRef}">🐍 查看源码: ${doc.codeRef}</a>` : "";
    const labLink = DOC_TO_LAB[doc.id] || (doc.category.startsWith("08_") ? { id: "mlkem", label: "⚛️ 在抗量子 ML-KEM 实验室体验" } : null);
    const labBadge = labLink ? `<a href="#lab/${labLink.id}" class="badge badge-lab-jump" data-jump-lab="${labLink.id}">${labLink.label} →</a>` : "";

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
    container.querySelectorAll("a[data-doc-id]").forEach((a) => a.addEventListener("click", (e) => { e.preventDefault(); openDoc(a.dataset.docId); }));
    container.querySelectorAll("[data-open-code]").forEach((a) => a.addEventListener("click", (e) => { e.preventDefault(); openCodeFile(a.dataset.openCode); }));
    container.querySelectorAll("[data-jump-lab]").forEach((a) => a.addEventListener("click", (e) => { e.preventDefault(); openLabById(a.dataset.jumpLab); }));

    const tocList = document.getElementById("toc-list");
    tocList.innerHTML = doc.headings.length
      ? doc.headings.map((h) => `<a href="#${h.id}" class="${h.level === 3 ? "toc-h3" : ""}" data-scroll-id="${h.id}">${escapeHtml(h.text)}</a>`).join("")
      : '<span style="font-size:12px;color:var(--text-muted);">无子节目录</span>';
    tocList.querySelectorAll("a[data-scroll-id]").forEach((a) => {
      a.addEventListener("click", (e) => {
        e.preventDefault();
        const target = document.getElementById(a.dataset.scrollId);
        if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
      });
    });

    const relCard = document.getElementById("doc-relations-card");
    const upDocs = (doc.prerequisites || []).map((id) => docById[id]).filter(Boolean);
    const downDocs = DATA.docs.filter((d) => (d.prerequisites || []).includes(doc.id));
    relCard.innerHTML = `
      <div class="toc-title">知识依赖脉络</div>
      <div class="rel-group">
        <div class="rel-label">前置理论基础</div>
        ${upDocs.length ? upDocs.map((d) => `<a class="rel-pill rel-up" data-rel-doc="${d.id}">${escapeHtml(d.title)}</a>`).join("") : '<span style="font-size:12px;color:var(--text-muted);">基础起点专题</span>'}
      </div>
      <div class="rel-group">
        <div class="rel-label">下游衍生应用</div>
        ${downDocs.length ? downDocs.map((d) => `<a class="rel-pill rel-down" data-rel-doc="${d.id}">${escapeHtml(d.title)}</a>`).join("") : '<span style="font-size:12px;color:var(--text-muted);">综合应用 / 前沿专题</span>'}
      </div>
    `;
    relCard.querySelectorAll("[data-rel-doc]").forEach((a) => a.addEventListener("click", (e) => { e.preventDefault(); openDoc(a.dataset.relDoc); }));

    const idx = DATA.docs.findIndex((d) => d.id === doc.id);
    const prev = idx > 0 ? DATA.docs[idx - 1] : null;
    const next = idx < DATA.docs.length - 1 ? DATA.docs[idx + 1] : null;
    const pager = document.getElementById("article-pager");
    pager.innerHTML = `
      <div>${prev ? `<a href="#doc/${prev.id}" class="pager-card" data-pager-doc="${prev.id}"><div class="pager-dir">← 上一篇</div><div class="pager-title">${escapeHtml(prev.title)}</div></a>` : ""}</div>
      <div>${next ? `<a href="#doc/${next.id}" class="pager-card pager-next" data-pager-doc="${next.id}"><div class="pager-dir">下一篇 →</div><div class="pager-title">${escapeHtml(next.title)}</div></a>` : ""}</div>
    `;
    pager.querySelectorAll("[data-pager-doc]").forEach((a) => a.addEventListener("click", (e) => { e.preventDefault(); openDoc(a.dataset.pagerDoc); }));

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
    s = s.replace(/("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')/g, (m) => { const id = tokens.length; tokens.push(`<span class="py-str">${m}</span>`); return `@@PY_${id}@@`; });
    s = s.replace(/(#[^\n]*)/g, (m) => { const id = tokens.length; tokens.push(`<span class="py-com">${m}</span>`); return `@@PY_${id}@@`; });
    s = s.replace(/\b(def|class|return|if|elif|else|for|while|in|not|and|or|import|from|as|try|except|raise|assert|break|continue|with|pass|None|True|False)\b/g, '<span class="py-kw">$1</span>');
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
        <span class="lab-menu-name"><span>🐍 ${cf.name}</span></span>
        <span class="lab-menu-sub">${cf.lines} 行 · ${escapeHtml(cf.description.slice(0, 24))}…</span>
      </button>`
      )
      .join("");
    menu.querySelectorAll("[data-code-file]").forEach((btn) => btn.addEventListener("click", () => openCodeFile(btn.dataset.codeFile)));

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
  // 5. View Switcher, Scroll Progress & Command Palette
  // =========================================================================
  function switchView(viewName, updateHash = true) {
    currentView = viewName;
    document.querySelectorAll(".nav-tab").forEach((t) => t.classList.toggle("active", t.dataset.view === viewName));
    document.querySelectorAll(".view-panel").forEach((p) => p.classList.toggle("active", p.id === `view-${viewName}`));

    if (viewName !== "lab" && window.CryptoLab && window.CryptoLab.stop) window.CryptoLab.stop();
    if (viewName !== "docs") document.getElementById("reading-progress").style.width = "0%";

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
      if (!document.querySelector("#article-container .doc-hero")) openDoc(currentDocId, false);
      history.replaceState(null, "", `#doc/${currentDocId || ""}`);
    }
    window.scrollTo({ top: 0, behavior: "instant" });
  }

  function updateScrollUI() {
    const scrollTop = window.scrollY || document.documentElement.scrollTop;
    document.getElementById("back-to-top").classList.toggle("hidden", scrollTop < 320);

    const bar = document.getElementById("reading-progress");
    if (currentView === "docs") {
      const docH = document.documentElement.scrollHeight - window.innerHeight;
      bar.style.width = `${docH > 0 ? Math.min(100, Math.max(0, (scrollTop / docH) * 100)).toFixed(1) : 0}%`;

      const headings = document.querySelectorAll("#article-container h2[id], #article-container h3[id]");
      let activeId = null;
      headings.forEach((el) => { if (el.getBoundingClientRect().top <= 115) activeId = el.id; });
      document.querySelectorAll("#toc-list a[data-scroll-id]").forEach((a) => a.classList.toggle("active", a.dataset.scrollId === activeId));
    } else {
      bar.style.width = "0%";
    }
  }

  function setupCommandPalette() {
    const modal = document.getElementById("cmd-modal");
    const input = document.getElementById("cmd-input");
    const listEl = document.getElementById("cmd-list");
    const metaEl = document.getElementById("cmd-meta");
    let items = [];
    let selectedIdx = 0;

    const openModal = () => { modal.classList.remove("hidden"); input.value = ""; runQuery(""); setTimeout(() => input.focus(), 20); };
    const closeModal = () => modal.classList.add("hidden");
    const executeItem = (it) => {
      if (!it) return;
      closeModal();
      if (it.type === "doc") openDoc(it.id);
      else if (it.type === "lab") openLabById(it.id);
      else if (it.type === "code") openCodeFile(it.id);
    };

    function renderList() {
      if (!items.length) {
        listEl.innerHTML = '<div style="padding:26px;text-align:center;color:var(--text-muted);font-size:13.5px;">未找到匹配条目，试试搜索“ML-KEM”“SM4”“Paillier”“格”或“归约”</div>';
        return;
      }
      listEl.innerHTML = items
        .map(
          (it, idx) => `
        <div class="cmd-item ${idx === selectedIdx ? "selected" : ""}" data-cmd-idx="${idx}">
          <div class="cmd-item-head"><span class="cmd-item-title">${it.titleHtml}</span><span class="cmd-item-kind">${escapeHtml(it.kind)}</span></div>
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
        return q ? safe.replace(new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi"), "<mark>$&</mark>") : safe;
      };

      LAB_LIST.forEach((l) => {
        if (!q || l.title.toLowerCase().includes(q) || l.sub.toLowerCase().includes(q)) {
          hits.push({ type: "lab", id: l.id, score: q ? 9 : 4, kind: "⚗️ 动态实验室", titleHtml: `${l.icon} ${hl(l.title)}`, snipHtml: hl(l.sub) });
        }
      });
      DATA.codeFiles.forEach((cf) => {
        if (!q || cf.name.toLowerCase().includes(q) || cf.description.toLowerCase().includes(q)) {
          hits.push({ type: "code", id: cf.name, score: q ? 7 : 3, kind: "🐍 Python 源码", titleHtml: `🐍 ${hl(cf.name)}`, snipHtml: hl(cf.description) });
        }
      });
      DATA.docs.forEach((doc) => {
        if (!q) {
          hits.push({ type: "doc", id: doc.id, score: 5, kind: doc.categoryLabel, titleHtml: escapeHtml(doc.title), snipHtml: escapeHtml(doc.summary) });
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
          hits.push({ type: "doc", id: doc.id, score, kind: doc.categoryLabel, titleHtml: hl(doc.title), snipHtml: hl(snippet) });
        }
      });

      hits.sort((a, b) => b.score - a.score);
      items = hits.slice(0, 14);
      selectedIdx = 0;
      metaEl.textContent = q ? `共匹配 ${hits.length} 条结果（展示前 ${items.length} 条）` : `快捷直达：${DATA.stats.docCount} 篇专题 · 12 个动态实验室 · ${DATA.stats.codeCount} 个 Python 模块`;
      renderList();
    }

    document.getElementById("search-trigger").addEventListener("click", openModal);
    document.getElementById("cmd-backdrop").addEventListener("click", closeModal);
    input.addEventListener("input", () => runQuery(input.value));
    input.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown") { e.preventDefault(); selectedIdx = Math.min(items.length - 1, selectedIdx + 1); renderList(); }
      else if (e.key === "ArrowUp") { e.preventDefault(); selectedIdx = Math.max(0, selectedIdx - 1); renderList(); }
      else if (e.key === "Enter") { e.preventDefault(); executeItem(items[selectedIdx]); }
      else if (e.key === "Escape") { closeModal(); }
    });
    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); modal.classList.contains("hidden") ? openModal() : closeModal(); }
      else if (e.key === "Escape" && !modal.classList.contains("hidden")) closeModal();
    });
  }

  // =========================================================================
  // 6. Theme, 4-Accent Switcher, Font Size & Hash Routing
  // =========================================================================
  function applyFontSize() {
    readerFontPx = Math.min(20, Math.max(13, readerFontPx));
    document.documentElement.style.setProperty("--reader-font", `${readerFontPx}px`);
    localStorage.setItem("cryptokb-font-px", String(readerFontPx));
  }

  function setupThemeAndControls() {
    const themeBtn = document.getElementById("theme-toggle");
    const savedTheme = localStorage.getItem("cryptokb-theme") || "dark";
    document.documentElement.setAttribute("data-theme", savedTheme);
    themeBtn.textContent = savedTheme === "dark" ? "☀" : "☾";
    themeBtn.addEventListener("click", () => {
      const nxt = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", nxt);
      localStorage.setItem("cryptokb-theme", nxt);
      themeBtn.textContent = nxt === "dark" ? "☀" : "☾";
      if (window.CryptoLab && window.CryptoLab.redrawActive) window.CryptoLab.redrawActive();
      if (window.CryptoGraph && currentView === "graph") window.CryptoGraph.draw();
    });

    const savedAccent = localStorage.getItem("cryptokb-accent") || "cyan";
    const applyAccent = (acc) => {
      document.documentElement.setAttribute("data-accent", acc);
      localStorage.setItem("cryptokb-accent", acc);
      document.querySelectorAll("[data-set-accent]").forEach((b) => b.classList.toggle("active", b.dataset.setAccent === acc));
    };
    applyAccent(savedAccent);
    document.querySelectorAll("[data-set-accent]").forEach((b) => {
      b.addEventListener("click", () => applyAccent(b.dataset.setAccent));
    });

    const toggleFocus = () => {
      const on = document.body.classList.toggle("focus-mode");
      document.getElementById("focus-toggle").classList.toggle("active", on);
      document.getElementById("reader-focus-btn").classList.toggle("active", on);
      document.getElementById("reader-focus-btn").textContent = on ? "退出沉浸" : "沉浸阅读";
    };
    document.getElementById("focus-toggle").addEventListener("click", () => { if (currentView !== "docs") openDoc(currentDocId); toggleFocus(); });
    document.getElementById("reader-focus-btn").addEventListener("click", toggleFocus);
    document.getElementById("font-dec").addEventListener("click", () => { readerFontPx -= 1; applyFontSize(); });
    document.getElementById("font-inc").addEventListener("click", () => { readerFontPx += 1; applyFontSize(); });
    applyFontSize();

    document.getElementById("back-to-top").addEventListener("click", () => window.scrollTo({ top: 0, behavior: "smooth" }));
    document.getElementById("mobile-backdrop").addEventListener("click", () => setMobileDrawer(false));
    window.addEventListener("scroll", updateScrollUI, { passive: true });
  }

  function handleHashRoute() {
    const hash = (location.hash || "").replace(/^#/, "");
    if (hash.startsWith("doc/")) openDoc(hash.slice(4), false);
    else if (hash === "graph") switchView("graph", false);
    else if (hash.startsWith("lab/")) openLabById(hash.slice(4));
    else if (hash === "lab") switchView("lab", false);
    else if (hash.startsWith("code/")) openCodeFile(hash.slice(5));
    else if (hash === "code") switchView("code", false);
    else switchView("home", false);
  }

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
  document.getElementById("brand-home").addEventListener("click", (e) => { e.preventDefault(); switchView("home", true); });
  document.getElementById("sidebar-filter").addEventListener("input", (e) => renderSidebar(e.target.value));
  document.getElementById("sidebar-toggle").addEventListener("click", () => {
    if (currentView !== "docs") openDoc(currentDocId);
    const isOpen = document.getElementById("sidebar").classList.contains("open");
    setMobileDrawer(!isOpen);
  });

  window.addEventListener("katex-ready", () => renderMath(document.getElementById("article-container")));
  window.addEventListener("hashchange", handleHashRoute);
  handleHashRoute();
})();
