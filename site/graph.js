/**
 * CryptoKB 2.0 交互式依赖知识图谱引擎 (SVG Layered DAG)
 * 支持：流光依赖路径动画、缩放控制、分类筛选、上下游传递依赖高亮与一键直达正文。
 */
(function () {
  "use strict";

  const LAYERS = [
    { title: "第一层 · 数学理论基石", cats: ["01_数学基础"] },
    { title: "第二层 · 古典、对称与哈希原语", cats: ["02_古典密码与密码分析基础", "03_对称密码学", "04_哈希函数与消息认证"] },
    { title: "第三层 · 公钥密码与可证明安全", cats: ["05_公钥密码学与数字签名", "06_可证明安全理论"] },
    { title: "第四层 · 高级协议与隐私计算", cats: ["07_高级密码协议与隐私计算"] },
    { title: "第五层 · 后量子、实现安全与国密", cats: ["08_后量子密码学与物理安全", "09_国密算法专题"] },
  ];

  let initialized = false;
  let selectedId = null;
  let activeCatFilter = "ALL";
  let zoomLevel = 1.0;
  let onOpenDocCb = null;

  function buildAdjacency(docs) {
    const parents = {};
    const children = {};
    const byId = {};
    docs.forEach((d) => {
      byId[d.id] = d;
      parents[d.id] = [];
      children[d.id] = [];
    });
    docs.forEach((d) => {
      (d.prerequisites || []).forEach((pid) => {
        if (byId[pid]) {
          parents[d.id].push(pid);
          children[pid].push(d.id);
        }
      });
    });
    return { byId, parents, children };
  }

  function bfs(startId, adj) {
    const visited = new Set();
    const queue = [...(adj[startId] || [])];
    while (queue.length) {
      const cur = queue.shift();
      if (!visited.has(cur)) {
        visited.add(cur);
        (adj[cur] || []).forEach((nxt) => {
          if (!visited.has(nxt)) queue.push(nxt);
        });
      }
    }
    return visited;
  }

  function renderInspector(doc, { byId, parents, children }, ancestors, descendants) {
    const box = document.getElementById("graph-inspector");
    if (!doc) {
      box.innerHTML = `
        <div class="inspector-empty">
          <div class="inspector-icon">🕸️</div>
          <h3>点击图谱中任意节点</h3>
          <p>即时以流光动画高亮该主题的全部<strong>前置数学依赖</strong>（青色）与<strong>下游衍生密码算法/协议</strong>（琥珀色），并一键直达正文。</p>
        </div>`;
      return;
    }

    const directUp = (parents[doc.id] || []).map((id) => byId[id]).filter(Boolean);
    const directDown = (children[doc.id] || []).map((id) => byId[id]).filter(Boolean);

    const pills = (list, cls) =>
      list.length
        ? list
            .map(
              (item) =>
                `<button class="rel-pill ${cls}" data-focus-id="${item.id}" style="border:none;font-family:inherit;">${item.title}</button>`
            )
            .join("")
        : `<span style="color:var(--text-muted);font-size:12px;">无（基础起点 / 综合专题）</span>`;

    box.innerHTML = `
      <div style="display:flex;align-items:center;gap:8px;margin-bottom:8px;">
        <span class="cat-dot" style="background:${doc.categoryColor};color:${doc.categoryColor};width:10px;height:10px;"></span>
        <span style="font-size:12px;color:var(--accent);font-weight:700;">${doc.categoryLabel}</span>
      </div>
      <h3 style="margin:0 0 8px;font-family:var(--font-serif);font-size:20px;color:var(--text-bright);">${doc.title}</h3>
      <p style="margin:0 0 14px;font-size:13.5px;color:var(--text-muted);line-height:1.65;">${doc.summary}</p>
      <div class="badge-row" style="margin-bottom:16px;">
        <span class="badge badge-level">${doc.level}</span>
        ${(doc.tags || []).slice(0, 5).map((t) => `<span class="badge">#${t}</span>`).join("")}
      </div>
      <div class="btn-row" style="margin-bottom:18px;">
        <button id="graph-open-doc" class="btn-primary" style="width:100%;">📖 阅读完整专题文档 →</button>
      </div>
      <div class="rel-group">
        <div class="rel-label">直接前置依赖 (${directUp.length} / 传递依赖共 ${ancestors.size})</div>
        <div>${pills(directUp, "rel-up")}</div>
      </div>
      <div class="rel-group" style="margin-top:14px;">
        <div class="rel-label">直接衍生主题 (${directDown.length} / 传递衍生共 ${descendants.size})</div>
        <div>${pills(directDown, "rel-down")}</div>
      </div>
    `;

    document.getElementById("graph-open-doc").addEventListener("click", () => {
      if (onOpenDocCb) onOpenDocCb(doc.id);
    });
    box.querySelectorAll("[data-focus-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        selectedId = btn.dataset.focusId;
        draw();
      });
    });
  }

  function draw() {
    const data = window.CRYPTOKB_DATA;
    if (!data) return;
    const docs = data.docs.filter((d) => d.id !== "overview-roadmap");
    const graphInfo = buildAdjacency(docs);
    const { byId, parents, children } = graphInfo;

    const svg = document.getElementById("graph-svg");
    const colW = 236;
    const colGap = 56;
    const nodeW = 204;
    const nodeH = 66;
    const rowGap = 24;
    const padX = 36;
    const padY = 58;

    const layerDocs = LAYERS.map((layer) => docs.filter((d) => layer.cats.includes(d.category)));
    const maxRows = Math.max(...layerDocs.map((arr) => arr.length), 1);
    const totalW = padX * 2 + LAYERS.length * colW + (LAYERS.length - 1) * colGap;
    const totalH = padY + 34 + maxRows * (nodeH + rowGap) + 42;

    svg.setAttribute("viewBox", `0 0 ${totalW} ${totalH}`);
    svg.style.width = `${Math.round(totalW * zoomLevel)}px`;
    svg.style.height = `${Math.round(totalH * zoomLevel)}px`;
    const zLbl = document.getElementById("graph-zoom-label");
    if (zLbl) zLbl.textContent = `${Math.round(zoomLevel * 100)}%`;

    const positions = {};
    layerDocs.forEach((arr, colIdx) => {
      const x = padX + colIdx * (colW + colGap) + (colW - nodeW) / 2;
      const colTotalH = arr.length * nodeH + Math.max(0, arr.length - 1) * rowGap;
      const startY = padY + 26 + (maxRows * (nodeH + rowGap) - rowGap - colTotalH) / 2;
      arr.forEach((d, rowIdx) => {
        positions[d.id] = {
          x,
          y: startY + rowIdx * (nodeH + rowGap),
          cx: x + nodeW / 2,
          cy: startY + rowIdx * (nodeH + rowGap) + nodeH / 2,
        };
      });
    });

    const ancestors = selectedId ? bfs(selectedId, parents) : new Set();
    const descendants = selectedId ? bfs(selectedId, children) : new Set();

    let html = `
      <defs>
        <filter id="node-shadow" x="-12%" y="-12%" width="124%" height="132%">
          <feDropShadow dx="0" dy="6" stdDeviation="6" flood-color="#000" flood-opacity="0.24" />
        </filter>
        <marker id="arrow-muted" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1.5 L 8 5 L 0 8.5 z" fill="rgba(148,163,184,0.45)"></path>
        </marker>
        <marker id="arrow-up" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M 0 1.5 L 8 5 L 0 8.5 z" fill="#38bdf8"></path>
        </marker>
        <marker id="arrow-down" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M 0 1.5 L 8 5 L 0 8.5 z" fill="#fbbf24"></path>
        </marker>
      </defs>
    `;

    LAYERS.forEach((layer, idx) => {
      const lx = padX + idx * (colW + colGap);
      html += `
        <rect x="${lx}" y="14" width="${colW}" height="${totalH - 28}" rx="14"
              fill="rgba(148,163,184,0.04)" stroke="rgba(148,163,184,0.14)" stroke-dasharray="4 4"></rect>
        <text x="${lx + colW / 2}" y="39" text-anchor="middle" fill="var(--text-muted)"
              font-size="12" font-weight="700">${layer.title}</text>
      `;
    });

    // Edges
    docs.forEach((d) => {
      const toPos = positions[d.id];
      if (!toPos) return;
      (d.prerequisites || []).forEach((pid) => {
        const fromPos = positions[pid];
        if (!fromPos) return;
        const x1 = fromPos.x + nodeW;
        const y1 = fromPos.cy;
        const x2 = toPos.x;
        const y2 = toPos.cy;
        const dx = Math.max(42, Math.abs(x2 - x1) * 0.45);
        const pathD =
          x2 >= x1 - 10
            ? `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`
            : `M ${fromPos.cx} ${fromPos.y + nodeH} C ${fromPos.cx} ${fromPos.y + nodeH + 34}, ${toPos.cx} ${toPos.y - 34}, ${toPos.cx} ${toPos.y}`;

        let stroke = "rgba(148,163,184,0.32)";
        let strokeW = 1.4;
        let opacity = 0.72;
        let marker = "url(#arrow-muted)";
        let cls = "";

        if (selectedId) {
          const isUpEdge = (d.id === selectedId || ancestors.has(d.id)) && ancestors.has(pid);
          const isDownEdge = (pid === selectedId || descendants.has(pid)) && descendants.has(d.id);
          if (isUpEdge) {
            stroke = "#38bdf8";
            strokeW = 2.6;
            opacity = 1;
            marker = "url(#arrow-up)";
            cls = "graph-edge-flow";
          } else if (isDownEdge) {
            stroke = "#fbbf24";
            strokeW = 2.6;
            opacity = 1;
            marker = "url(#arrow-down)";
            cls = "graph-edge-flow";
          } else {
            opacity = 0.10;
          }
        }
        html += `<path d="${pathD}" class="${cls}" fill="none" stroke="${stroke}" stroke-width="${strokeW}" opacity="${opacity}" marker-end="${marker}"></path>`;
      });
    });

    // Nodes
    docs.forEach((d) => {
      const pos = positions[d.id];
      if (!pos) return;
      const filterMatch = activeCatFilter === "ALL" || d.category === activeCatFilter;
      let opacity = filterMatch ? 1 : 0.20;
      let borderStroke = "var(--border-strong)";
      let borderWidth = 1.2;
      let accentBar = d.categoryColor;

      if (selectedId) {
        if (d.id === selectedId) {
          borderStroke = "#f472b6";
          borderWidth = 2.8;
          opacity = 1;
        } else if (ancestors.has(d.id)) {
          borderStroke = "#38bdf8";
          borderWidth = 2.2;
          opacity = 1;
        } else if (descendants.has(d.id)) {
          borderStroke = "#fbbf24";
          borderWidth = 2.2;
          opacity = 1;
        } else {
          opacity = 0.18;
        }
      }

      const shortTitle = d.title.length > 14 ? d.title.slice(0, 14) + "…" : d.title;
      const subTag = (d.tags || []).slice(0, 2).join(" · ");

      html += `
        <g class="graph-node" data-node-id="${d.id}" filter="url(#node-shadow)" style="cursor:pointer;opacity:${opacity};transition:opacity 0.2s;">
          <rect x="${pos.x}" y="${pos.y}" width="${nodeW}" height="${nodeH}" rx="11"
                fill="var(--bg-card)" stroke="${borderStroke}" stroke-width="${borderWidth}"></rect>
          <rect x="${pos.x}" y="${pos.y}" width="5" height="${nodeH}" rx="2.5" fill="${accentBar}"></rect>
          <text x="${pos.x + 15}" y="${pos.y + 28}" fill="var(--text-bright)" font-size="12.8" font-weight="700">${shortTitle}</text>
          <text x="${pos.x + 15}" y="${pos.y + 48}" fill="var(--text-muted)" font-size="10.8">${subTag}</text>
        </g>
      `;
    });

    svg.innerHTML = html;

    svg.querySelectorAll(".graph-node").forEach((g) => {
      g.addEventListener("click", (ev) => {
        ev.stopPropagation();
        selectedId = g.dataset.nodeId;
        draw();
      });
    });

    renderInspector(selectedId ? byId[selectedId] : null, graphInfo, ancestors, descendants);
  }

  function init(onOpenDoc) {
    onOpenDocCb = onOpenDoc;
    if (initialized) {
      draw();
      return;
    }
    initialized = true;
    const data = window.CRYPTOKB_DATA;
    const filterBox = document.getElementById("graph-filters");
    const cats = [{ id: "ALL", short: "全部模块" }].concat(
      data.categories.filter((c) => c.id !== "00_导览与知识图谱")
    );
    filterBox.innerHTML = cats
      .map(
        (c) =>
          `<button class="filter-pill ${c.id === "ALL" ? "active" : ""}" data-cat="${c.id}">${c.short}</button>`
      )
      .join("");

    filterBox.querySelectorAll(".filter-pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeCatFilter = btn.dataset.cat;
        filterBox.querySelectorAll(".filter-pill").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        draw();
      });
    });

    const zoomIn = document.getElementById("graph-zoom-in");
    const zoomOut = document.getElementById("graph-zoom-out");
    if (zoomIn) zoomIn.addEventListener("click", () => { zoomLevel = Math.min(1.6, zoomLevel + 0.15); draw(); });
    if (zoomOut) zoomOut.addEventListener("click", () => { zoomLevel = Math.max(0.55, zoomLevel - 0.15); draw(); });

    document.getElementById("graph-reset-btn").addEventListener("click", () => {
      selectedId = null;
      activeCatFilter = "ALL";
      zoomLevel = window.innerWidth < 900 ? 0.72 : 1.0;
      filterBox.querySelectorAll(".filter-pill").forEach((b) => {
        b.classList.toggle("active", b.dataset.cat === "ALL");
      });
      draw();
    });

    document.getElementById("graph-svg").addEventListener("click", () => {
      if (selectedId) {
        selectedId = null;
        draw();
      }
    });

    if (window.innerWidth < 900) zoomLevel = 0.72;
    draw();
  }

  window.CryptoGraph = { init, draw };
})();
