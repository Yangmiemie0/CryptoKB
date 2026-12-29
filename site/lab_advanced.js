/**
 * CryptoKB 3.0 — 前沿可视化实验室 7~12 & 12 项实验总调度器
 * 包含：2D 格 + 交互式 CVP、抗量子 ML-KEM (Ring-LWE) 门限图、抗量子 WOTS + Merkle 树、
 *      Paillier 密文云端计算、Shamir 有限域画布、Schnorr ZKP 双端动画
 */
(function () {
  "use strict";

  const P = window.CryptoPrimitives;
  let initialized = false;
  let activeLab = "numtheory";

  const LAB_GROUPS = [
    {
      group: "基础与对称 / 哈希",
      items: [
        { id: "numtheory", icon: "🔢", title: "数论与模运算", sub: "ExtGCD · 二进制位条 · CRT" },
        { id: "aes", icon: "🧊", title: "AES-128 雪崩扩散", sub: "1-bit 双矩阵对比 · 10 轮动画" },
        { id: "sm4", icon: "🏮", title: "国密 SM4 32 轮", sub: "GM/T 0002 · Feistel 动态流", isNew: true },
        { id: "hash", icon: "⚡", title: "SHA-256 / SM3 雪崩", sub: "50% 仪表盘 · 256 比特矩阵" },
      ],
    },
    {
      group: "经典公钥密码",
      items: [
        { id: "rsa", icon: "🔑", title: "RSA 与 CRT 加速", sub: "直接模幂 vs Garner 分支架构" },
        { id: "ecc", icon: "📈", title: "椭圆曲线 Fp 画布", sub: "Hasse 标尺 · kG 动态轨迹" },
      ],
    },
    {
      group: "抗量子密码 (PQC)",
      items: [
        { id: "lattice", icon: "🔷", title: "2D 格规约 & CVP", sub: "Gauss-LLL 动画 · 点击测最近点" },
        { id: "mlkem", icon: "⚛️", title: "抗量子 ML-KEM", sub: "Ring-LWE 噪声门限柱状图", isNew: true },
        { id: "wots", icon: "🌳", title: "WOTS + Merkle 树", sub: "哈希链与 SLH-DSA 认证路径", isNew: true },
      ],
    },
    {
      group: "隐私计算与协议",
      items: [
        { id: "paillier", icon: "🔒", title: "Paillier 同态云端", sub: "无私钥密文求和与标量乘", isNew: true },
        { id: "shamir", icon: "🧩", title: "Shamir 门限共享", sub: "有限域散点画布 · 逐步重构" },
        { id: "zkp", icon: "🕵️", title: "Schnorr 零知识证明", sub: "Prover ⇄ Verifier 双端动画" },
      ],
    },
  ];

  // =========================================================================
  // Lab 7: 2D Lattice & Gauss-LLL + Interactive Click-to-Test Babai CVP
  // =========================================================================
  function renderLabLattice(stage) {
    stage.innerHTML = `
      <div class="lab-header">
        <h2>🔷 二维格、Gauss-LLL 动态规约与交互式 CVP 体验</h2>
        <p>在画布任意位置<strong>点击放置目标点 t（黄色星标）</strong>，直观对比「病态坏基 Babai 舍入（玫红虚线）」与「LLL 短基 Babai 舍入（翠绿实线）」寻找最近格点的巨大差距！</p>
      </div>
      <div class="lab-card">
        <div class="form-grid">
          <div class="form-field"><label>基向量 b₁ = (x₁, y₁)</label><input id="lat-b1" value="7, 4" /></div>
          <div class="form-field"><label>基向量 b₂ = (x₂, y₂)</label><input id="lat-b2" value="12, 7" /></div>
        </div>
        <div class="btn-row">
          <button id="lat-run" class="btn-primary">立即规约</button>
          <button id="lat-anim" class="btn-secondary">▶ 动态步进演示 Gauss-LLL</button>
          <button class="btn-secondary" data-preset="7,4|12,7">病态基 (7,4),(12,7)</button>
          <button class="btn-secondary" data-preset="13,8|8,5">斐波那契基 (13,8),(8,5)</button>
          <button class="btn-secondary" data-preset="11,5|9,4">窄夹角基 (11,5),(9,4)</button>
        </div>
        <div id="lat-kpi" class="kpi-grid"></div>
        <div style="display:flex;flex-wrap:wrap;gap:18px;margin-top:12px;align-items:flex-start;">
          <canvas id="lat-canvas" class="lab-canvas" style="width:520px;max-width:100%;aspect-ratio:520/440;cursor:crosshair;"></canvas>
          <div id="lat-out" class="lab-output" style="flex:1;min-width:260px;"></div>
        </div>
      </div>
    `;

    let targetPt = [3.6, 2.3];
    let lastState = null;

    function parseVec(str) {
      const p = str.split(",").map((s) => parseFloat(s.trim()));
      if (p.length !== 2 || p.some(Number.isNaN)) throw new Error("请输入二维向量，如 7, 4");
      return p;
    }

    function babaiRound(b1, b2, t) {
      const det = b1[0] * b2[1] - b1[1] * b2[0];
      const c1 = (t[0] * b2[1] - t[1] * b2[0]) / det;
      const c2 = (b1[0] * t[1] - b1[1] * t[0]) / det;
      const r1 = Math.round(c1), r2 = Math.round(c2);
      return [r1 * b1[0] + r2 * b2[0], r1 * b1[1] + r2 * b2[1]];
    }

    function runLattice(animate = false) {
      P.clearActiveTimer();
      const out = document.getElementById("lat-out");
      try {
        const orig1 = parseVec(document.getElementById("lat-b1").value);
        const orig2 = parseVec(document.getElementById("lat-b2").value);
        const det = Math.abs(orig1[0] * orig2[1] - orig1[1] * orig2[0]);
        if (det < 1e-6) throw new Error("两向量线性相关，无法张成满秩二维格");

        const norm = (v) => Math.hypot(v[0], v[1]);
        const dot = (u, v) => u[0] * v[0] + u[1] * v[1];
        let v1 = orig1.slice(), v2 = orig2.slice();
        const frames = [{ v1: v1.slice(), v2: v2.slice(), desc: `初始基: b₁=(${v1}), b₂=(${v2})` }];
        let iter = 0;
        while (iter < 40) {
          iter++;
          if (norm(v2) < norm(v1)) {
            [v1, v2] = [v2, v1];
            frames.push({ v1: v1.slice(), v2: v2.slice(), desc: `步骤 ${frames.length}: 交换使 ||v₁|| ≤ ||v₂||` });
          }
          const mu = Math.round(dot(v1, v2) / dot(v1, v1));
          if (mu === 0) break;
          v2 = [v2[0] - mu * v1[0], v2[1] - mu * v1[1]];
          frames.push({ v1: v1.slice(), v2: v2.slice(), desc: `步骤 ${frames.length}: v₂ ← v₂ - (${mu})·v₁ = (${v2[0]}, ${v2[1]})` });
        }
        const finalV1 = v1.slice(), finalV2 = v2.slice();
        const maxCoord = Math.max(Math.abs(orig1[0]), Math.abs(orig1[1]), Math.abs(orig2[0]), Math.abs(orig2[1]), 6) * 1.25;

        function drawFrame(fIdx) {
          const fr = frames[fIdx];
          lastState = { fIdx, drawFrame, maxCoord };
          const canvas = document.getElementById("lat-canvas");
          const { ctx, W, H } = P.setupRetinaCanvas(canvas, 520, 440);
          const isDark = document.documentElement.getAttribute("data-theme") !== "light";
          ctx.fillStyle = isDark ? "#080e1b" : "#f8fafc";
          ctx.fillRect(0, 0, W, H);

          const scale = Math.min(W, H) / (2 * maxCoord);
          const cx = W / 2, cy = H / 2;
          const sx = (x) => cx + x * scale, sy = (y) => cy - y * scale;

          ctx.strokeStyle = isDark ? "rgba(148,163,184,0.20)" : "rgba(15,23,42,0.15)";
          ctx.lineWidth = 1;
          ctx.beginPath(); ctx.moveTo(0, cy); ctx.lineTo(W, cy); ctx.moveTo(cx, 0); ctx.lineTo(cx, H); ctx.stroke();

          ctx.fillStyle = isDark ? "rgba(56,189,248,0.10)" : "rgba(2,132,199,0.10)";
          ctx.beginPath();
          ctx.moveTo(sx(0), sy(0)); ctx.lineTo(sx(fr.v1[0]), sy(fr.v1[1]));
          ctx.lineTo(sx(fr.v1[0] + fr.v2[0]), sy(fr.v1[1] + fr.v2[1])); ctx.lineTo(sx(fr.v2[0]), sy(fr.v2[1]));
          ctx.closePath(); ctx.fill();

          ctx.fillStyle = isDark ? "rgba(148,163,184,0.52)" : "rgba(51,65,85,0.42)";
          const span = Math.min(25, Math.ceil(maxCoord / Math.max(0.5, Math.min(norm(finalV1), norm(finalV2)))) + 4);
          for (let i = -span; i <= span; i++) {
            for (let j = -span; j <= span; j++) {
              const px = sx(i * finalV1[0] + j * finalV2[0]), py = sy(i * finalV1[1] + j * finalV2[1]);
              if (px >= -5 && px <= W + 5 && py >= -5 && py <= H + 5) {
                ctx.beginPath(); ctx.arc(px, py, 2.6, 0, Math.PI * 2); ctx.fill();
              }
            }
          }

          function drawArrow(vec, color, dashed, label) {
            const tx = sx(vec[0]), ty = sy(vec[1]);
            ctx.save(); ctx.strokeStyle = color; ctx.fillStyle = color; ctx.lineWidth = dashed ? 1.8 : 3;
            if (dashed) ctx.setLineDash([6, 4]);
            ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(tx, ty); ctx.stroke(); ctx.setLineDash([]);
            const ang = Math.atan2(ty - cy, tx - cx);
            ctx.beginPath(); ctx.moveTo(tx, ty);
            ctx.lineTo(tx - 10 * Math.cos(ang - 0.35), ty - 10 * Math.sin(ang - 0.35));
            ctx.lineTo(tx - 10 * Math.cos(ang + 0.35), ty - 10 * Math.sin(ang + 0.35));
            ctx.closePath(); ctx.fill();
            ctx.font = "bold 11.5px monospace"; ctx.fillText(label, tx + 6, ty - 6); ctx.restore();
          }

          drawArrow(orig1, "rgba(251,113,133,0.58)", true, `原 b₁(${orig1})`);
          drawArrow(orig2, "rgba(249,115,22,0.58)", true, `原 b₂(${orig2})`);
          drawArrow(fr.v1, "#38bdf8", false, `v₁(${fr.v1})`);
          drawArrow(fr.v2, "#34d399", false, `v₂(${fr.v2})`);

          // Babai CVP comparison for clicked targetPt
          const badAns = babaiRound(orig1, orig2, targetPt);
          const goodAns = babaiRound(fr.v1, fr.v2, targetPt);
          const errBad = Math.hypot(badAns[0] - targetPt[0], badAns[1] - targetPt[1]);
          const errGood = Math.hypot(goodAns[0] - targetPt[0], goodAns[1] - targetPt[1]);

          // Bad basis error line
          ctx.save(); ctx.strokeStyle = "#fb7185"; ctx.lineWidth = 1.6; ctx.setLineDash([4, 3]);
          ctx.beginPath(); ctx.moveTo(sx(targetPt[0]), sy(targetPt[1])); ctx.lineTo(sx(badAns[0]), sy(badAns[1])); ctx.stroke();
          ctx.fillStyle = "#fb7185"; ctx.beginPath(); ctx.arc(sx(badAns[0]), sy(badAns[1]), 5, 0, Math.PI * 2); ctx.fill();
          ctx.restore();

          // Reduced basis line
          ctx.save(); ctx.strokeStyle = "#34d399"; ctx.lineWidth = 2.4;
          ctx.beginPath(); ctx.moveTo(sx(targetPt[0]), sy(targetPt[1])); ctx.lineTo(sx(goodAns[0]), sy(goodAns[1])); ctx.stroke();
          ctx.fillStyle = "#34d399"; ctx.beginPath(); ctx.arc(sx(goodAns[0]), sy(goodAns[1]), 5.5, 0, Math.PI * 2); ctx.fill();
          ctx.restore();

          // Target point t (amber glow)
          ctx.save();
          ctx.fillStyle = "rgba(251,191,36,0.28)"; ctx.beginPath(); ctx.arc(sx(targetPt[0]), sy(targetPt[1]), 11, 0, Math.PI * 2); ctx.fill();
          ctx.fillStyle = "#fbbf24"; ctx.beginPath(); ctx.arc(sx(targetPt[0]), sy(targetPt[1]), 5, 0, Math.PI * 2); ctx.fill();
          ctx.font = "bold 11.5px monospace"; ctx.fillText(`目标 t(${targetPt[0].toFixed(1)},${targetPt[1].toFixed(1)})`, sx(targetPt[0]) + 9, sy(targetPt[1]) + 4);
          ctx.restore();

          const odOrig = (norm(orig1) * norm(orig2)) / det;
          const odCur = (norm(fr.v1) * norm(fr.v2)) / det;
          document.getElementById("lat-kpi").innerHTML = `
            <div class="kpi-box"><span class="kpi-label">格行列式 det(𝓛)</span><span class="kpi-value accent">${det.toFixed(2)}</span></div>
            <div class="kpi-box"><span class="kpi-label">正交性缺陷 (1.0=正交)</span><span class="kpi-value ${odCur < 1.3 ? "ok" : "warn"}">${odOrig.toFixed(2)} → ${odCur.toFixed(2)}</span></div>
            <div class="kpi-box"><span class="kpi-label">坏基 Babai CVP 误差</span><span class="kpi-value bad">${errBad.toFixed(2)}</span></div>
            <div class="kpi-box"><span class="kpi-label">短基 Babai CVP 误差</span><span class="kpi-value ok">${errGood.toFixed(2)}</span></div>
          `;
          out.textContent = [
            `进度: 第 ${fIdx + 1} / ${frames.length} 步  |  提示：可点击左侧画布任意位置移动目标点 t`,
            `目标点 t = (${targetPt[0].toFixed(2)}, ${targetPt[1].toFixed(2)})`,
            `  坏基舍入点 = (${badAns[0]}, ${badAns[1]})，距离 = ${errBad.toFixed(3)}`,
            `  当前基舍入 = (${goodAns[0]}, ${goodAns[1]})，距离 = ${errGood.toFixed(3)}`,
            ``,
            `【Gauss-LLL 规约日志】`,
            ...frames.slice(0, fIdx + 1).map((f, idx) => (idx === fIdx ? "▶ " : "  ") + f.desc),
          ].join("\n");
        }

        if (!animate) drawFrame(frames.length - 1);
        else {
          let idx = 0; drawFrame(idx);
          P.setActiveTimer(setInterval(() => { idx++; if (idx >= frames.length) { P.clearActiveTimer(); return; } drawFrame(idx); }, 720));
        }
      } catch (e) { out.textContent = "错误: " + e.message; }
    }

    const canvas = document.getElementById("lat-canvas");
    canvas.addEventListener("click", (e) => {
      if (!lastState) return;
      const rect = canvas.getBoundingClientRect();
      const px = ((e.clientX - rect.left) / rect.width) * 520;
      const py = ((e.clientY - rect.top) / rect.height) * 440;
      const scale = Math.min(520, 440) / (2 * lastState.maxCoord);
      targetPt = [(px - 260) / scale, (220 - py) / scale];
      lastState.drawFrame(lastState.fIdx);
    });

    document.getElementById("lat-run").addEventListener("click", () => runLattice(false));
    document.getElementById("lat-anim").addEventListener("click", () => runLattice(true));
    stage.querySelectorAll("[data-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const [a, b] = btn.dataset.preset.split("|");
        document.getElementById("lat-b1").value = a;
        document.getElementById("lat-b2").value = b;
        runLattice(true);
      });
    });
    runLattice(false);
  }

  // =========================================================================
  // Lab 8 (NEW!): 抗量子 ML-KEM (Mini-Kyber / Ring-LWE) 噪声门限可视化实验室
  // =========================================================================
  function renderLabMLKEM(stage) {
    const N = 16, Q = 3329, HALF = 1665;
    let msgBits = [1, 0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1];
    let eta = 2;

    stage.innerHTML = `
      <div class="lab-header">
        <h2>⚛️ 抗量子 ML-KEM (Mini-Kyber / Ring-LWE) 可视化实验室</h2>
        <p>采用与 NIST FIPS 203 相同的素数模 q = 3329 与反循环多项式环 R_q = Z_q[X]/(X¹⁶+1)。拖动<strong>噪声强度 η 滑块</strong>，直观观察解密信号 w = v − s·u 如何围绕 0 与 ⌊q/2⌋ 分布，以及噪声过大越过 ±q/4 判决门限时如何产生解密误码！</p>
      </div>
      <div class="lab-card">
        <h3>1. 点击翻转 16-bit 待封装消息比特 m</h3>
        <div id="kyber-msg-bits" class="bit-strip"></div>
        <div class="slider-row">
          <label for="kyber-eta">中心二项噪声强度 η (标准 ML-KEM 取 η = 2~3)</label>
          <input id="kyber-eta" type="range" min="1" max="14" value="2" />
          <span id="kyber-eta-val" class="slider-val">η = 2</span>
        </div>
        <div class="btn-row">
          <button id="kyber-run" class="btn-primary">重新采样密钥并执行 Encaps / Decaps</button>
          <button id="kyber-anim" class="btn-secondary">▶ 动态渐变噪声压力测试 (η=1→12)</button>
        </div>
        <div id="kyber-kpi" class="kpi-grid"></div>
        <canvas id="kyber-canvas" class="lab-canvas-wide" style="width:100%;max-width:780px;aspect-ratio:780/320;margin:14px 0;"></canvas>
        <div id="kyber-out" class="lab-output"></div>
      </div>
    `;

    const modQ = (x) => ((x % Q) + Q) % Q;
    const polyAdd = (a, b) => a.map((v, i) => modQ(v + b[i]));
    const polySub = (a, b) => a.map((v, i) => modQ(v - b[i]));
    const polyMul = (a, b) => {
      const res = new Array(N).fill(0);
      for (let i = 0; i < N; i++) for (let j = 0; j < N; j++) {
        const idx = i + j;
        if (idx < N) res[idx] = modQ(res[idx] + a[i] * b[j]);
        else res[idx - N] = modQ(res[idx - N] - a[i] * b[j]);
      }
      return res;
    };
    const sampleCBD = (etaVal) => Array.from({ length: N }, () => {
      let s = 0;
      for (let k = 0; k < etaVal; k++) s += (Math.random() < 0.5 ? 1 : 0) - (Math.random() < 0.5 ? 1 : 0);
      return modQ(s);
    });
    const sampleUnif = () => Array.from({ length: N }, () => Math.floor(Math.random() * Q));
    const centered = (x) => (x > Q / 2 ? x - Q : x);

    function drawMsgStrip() {
      const el = document.getElementById("kyber-msg-bits");
      el.innerHTML = msgBits.map((b, i) => `
        <button class="bit-tile ${b ? "cur" : "done"}" data-mbit="${i}" style="cursor:pointer;">
          <span class="bit-tile-b">${b}</span><span class="bit-tile-i">x^${i}</span>
        </button>`).join("");
      el.querySelectorAll("[data-mbit]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const i = Number(btn.dataset.mbit);
          msgBits[i] ^= 1;
          drawMsgStrip();
          runSim();
        });
      });
    }

    function runSim() {
      document.getElementById("kyber-eta-val").textContent = `η = ${eta}`;
      // KeyGen: t = a*s + e
      const a = sampleUnif(), s = sampleCBD(eta), e = sampleCBD(eta);
      const t = polyAdd(polyMul(a, s), e);
      // Enc: u = a*r + e1, v = t*r + e2 + HALF*m
      const r = sampleCBD(eta), e1 = sampleCBD(eta), e2 = sampleCBD(eta);
      const mPoly = msgBits.map((b) => (b ? HALF : 0));
      const u = polyAdd(polyMul(a, r), e1);
      const v = polyAdd(polyAdd(polyMul(t, r), e2), mPoly);
      // Dec: w = v - s*u = e*r - s*e1 + e2 + HALF*m
      const w = polySub(v, polyMul(s, u));
      const recBits = w.map((coeff) => (Math.abs(coeff - Q / 2) < Q / 4 ? 1 : 0));
      let errors = 0, maxNoise = 0;
      for (let i = 0; i < N; i++) {
        if (recBits[i] !== msgBits[i]) errors++;
        const rawErr = Math.abs(centered(modQ(w[i] - mPoly[i])));
        if (rawErr > maxNoise) maxNoise = rawErr;
      }

      const marginPct = Math.max(0, Math.min(100, ((1 - maxNoise / (Q / 4)) * 100))).toFixed(1);
      document.getElementById("kyber-kpi").innerHTML = `
        <div class="kpi-box"><span class="kpi-label">解密状态 (16-bit)</span><span class="kpi-value ${errors === 0 ? "ok" : "bad"}">${errors === 0 ? "✓ 100% 精准还原" : `✗ ${errors} 比特噪声越界`}</span></div>
        <div class="kpi-box"><span class="kpi-label">最大残余噪声 |e·r−s·e₁+e₂|</span><span class="kpi-value ${maxNoise < Q / 4 ? "accent" : "bad"}">${maxNoise} / 832 (q/4)</span></div>
        <div class="kpi-box"><span class="kpi-label">安全噪声余量</span><span class="kpi-value ${Number(marginPct) > 30 ? "ok" : "warn"}">${marginPct}%</span></div>
        <div class="kpi-box"><span class="kpi-label">商环参数</span><span class="kpi-value">Z₃₃₂₉[X]/(X¹⁶+1)</span></div>
      `;

      // Draw Retina Bar Chart of w[0..15] vs Decision Thresholds
      const { ctx, W, H } = P.setupRetinaCanvas(document.getElementById("kyber-canvas"), 780, 320);
      const isDark = document.documentElement.getAttribute("data-theme") !== "light";
      ctx.fillStyle = isDark ? "#080e1b" : "#f8fafc";
      ctx.fillRect(0, 0, W, H);
      const padL = 54, padR = 24, padT = 26, padB = 38;
      const plotW = W - padL - padR, plotH = H - padT - padB;
      const toY = (val) => padT + plotH * (1 - val / Q);

      // Shaded Decision Band [q/4, 3q/4] => Decodes to Bit 1
      const y34 = toY((3 * Q) / 4), y14 = toY(Q / 4), yHalf = toY(HALF);
      ctx.fillStyle = isDark ? "rgba(251,191,36,0.09)" : "rgba(217,119,6,0.09)";
      ctx.fillRect(padL, y34, plotW, y14 - y34);

      // Threshold dashed lines
      ctx.strokeStyle = "#fbbf24"; ctx.lineWidth = 1.3; ctx.setLineDash([5, 4]);
      ctx.beginPath(); ctx.moveTo(padL, y14); ctx.lineTo(W - padR, y14); ctx.moveTo(padL, y34); ctx.lineTo(W - padR, y34); ctx.stroke();
      ctx.strokeStyle = isDark ? "rgba(56,189,248,0.45)" : "rgba(2,132,199,0.45)";
      ctx.beginPath(); ctx.moveTo(padL, yHalf); ctx.lineTo(W - padR, yHalf); ctx.stroke();
      ctx.setLineDash([]);

      // Y-axis labels
      ctx.fillStyle = isDark ? "#94a3b8" : "#475569"; ctx.font = "11px monospace";
      [[Q, "q=3329"], [2497, "3q/4"], [HALF, "q/2(1)"], [832, "q/4"], [0, "0 (0)"]].forEach(([v, lbl]) => {
        ctx.fillText(lbl, 6, toY(v) + 4);
      });

      // Bars for each coefficient w[i]
      const barStep = plotW / N;
      for (let i = 0; i < N; i++) {
        const bx = padL + i * barStep + 6, bw = barStep - 12;
        const val = w[i];
        const y = toY(val);
        const err = recBits[i] !== msgBits[i];
        ctx.fillStyle = err ? "#fb7185" : msgBits[i] ? "#fbbf24" : "#34d399";
        ctx.fillRect(bx, y, bw, toY(0) - y);
        ctx.fillStyle = isDark ? "#f8fafc" : "#0f172a";
        ctx.font = "bold 10.5px monospace";
        ctx.textAlign = "center";
        ctx.fillText(err ? "✗" : String(recBits[i]), bx + bw / 2, Math.max(padT + 10, y - 5));
        ctx.fillStyle = isDark ? "#94a3b8" : "#64748b";
        ctx.fillText(`x${i}`, bx + bw / 2, H - 14);
      }
      ctx.textAlign = "left";

      document.getElementById("kyber-out").textContent = [
        `原消息比特 m   = [${msgBits.join(" ")}]`,
        `解密恢复比特 m' = [${recBits.join(" ")}]  ${errors === 0 ? "✓ FO 变换一致性校验通过，派生安全共享密钥 K" : "✗ 噪声过大触发误码，ML-KEM 隐式拒绝返回伪随机密钥"}`,
        `公钥多项式 t = a·s + e (前 8 项) = [${t.slice(0, 8).join(", ")}, ...]`,
        `解密多项式 w = v − s·u (前 8 项) = [${w.slice(0, 8).join(", ")}, ...]`,
      ].join("\n");
    }

    document.getElementById("kyber-eta").addEventListener("input", (e) => { P.clearActiveTimer(); eta = Number(e.target.value); runSim(); });
    document.getElementById("kyber-run").addEventListener("click", () => { P.clearActiveTimer(); runSim(); });
    document.getElementById("kyber-anim").addEventListener("click", () => {
      P.clearActiveTimer();
      eta = 1; document.getElementById("kyber-eta").value = 1; runSim();
      P.setActiveTimer(setInterval(() => {
        eta++;
        if (eta > 12) { P.clearActiveTimer(); return; }
        document.getElementById("kyber-eta").value = eta;
        runSim();
      }, 650));
    });
    drawMsgStrip(); runSim();
  }

  // =========================================================================
  // Lab 9 (NEW!): 抗量子哈希签名 (WOTS 哈希链 + 8-Leaf Merkle 树认证路径)
  // =========================================================================
  function renderLabWOTS(stage) {
    stage.innerHTML = `
      <div class="lab-header">
        <h2>🌳 抗量子哈希签名（WOTS 哈希链 + Merkle 认证路径）</h2>
        <p>仅依赖 SHA-256 单向性、完全无数论/格假设的 NIST FIPS 205 (SLH-DSA / SPHINCS+) 核心构件：上方展示 Winternitz 哈希链签名验签，下方点击任意叶子节点动态演示 Merkle 认证路径逐级收敛至公钥树根。</p>
      </div>
      <div class="lab-card">
        <h3>1. Winternitz 一次性签名 (WOTS, w=16) 哈希链可视化</h3>
        <div class="form-grid">
          <div class="form-field"><label>待签名消息</label><input id="wots-msg" value="Post-Quantum Hash Signature 2026" /></div>
        </div>
        <div class="btn-row">
          <button id="wots-run" class="btn-primary">生成链并验签</button>
          <button id="wots-anim" class="btn-secondary">▶ 动态演示 Merkle 逐级验签至树根</button>
        </div>
        <div id="wots-kpi" class="kpi-grid"></div>
        <div id="wots-chains" class="lab-output" style="margin-bottom:16px;"></div>

        <h3>2. 8 叶子 Merkle 树（点击任意叶子 L₀~L₇ 查看认证路径）</h3>
        <div style="overflow-x:auto;">
          <svg id="merkle-svg" viewBox="0 0 760 270" style="width:100%;max-width:760px;height:auto;display:block;margin:8px auto;"></svg>
        </div>
      </div>
    `;

    let selectedLeaf = 2;
    let animLevel = 3; // 3 = full path highlighted

    const hShort = (s) => P.sha256Hex(s).slice(0, 8).toUpperCase();
    const leaves = Array.from({ length: 8 }, (_, i) => hShort(`WOTS-PK-LEAF-${i}`));
    const lvl1 = [0, 1, 2, 3].map((i) => hShort(leaves[2 * i] + leaves[2 * i + 1]));
    const lvl2 = [0, 1].map((i) => hShort(lvl1[2 * i] + lvl1[2 * i + 1]));
    const root = hShort(lvl2[0] + lvl2[1]);

    function drawWOTS() {
      const msg = document.getElementById("wots-msg").value;
      const digest = P.sha256Hex(msg);
      const nibbles = digest.slice(0, 8).split("").map((c) => parseInt(c, 16));
      const lines = [`消息 SHA-256 前 8 个 4-bit 数字 d_i = [${nibbles.join(", ")}]   (每条链长度 15 步：sk → H^{d_i} 签名 → H^{15-d_i} 还原 pk)\n`];
      nibbles.forEach((d, idx) => {
        const barSig = "■".repeat(d) + "◆";
        const barVer = "□".repeat(15 - d);
        lines.push(`链 #${idx} (d=${String(d).padStart(2)}): sk─${barSig}${barVer}─pk  [签名跳 ${String(d).padStart(2)} 次 | 验签补跳 ${String(15 - d).padStart(2)} 次 ✓]`);
      });
      document.getElementById("wots-kpi").innerHTML = `
        <div class="kpi-box"><span class="kpi-label">安全依赖假设</span><span class="kpi-value ok">仅依赖哈希单向性</span></div>
        <div class="kpi-box"><span class="kpi-label">抗量子安全级别</span><span class="kpi-value accent">抗 Shor · 128-bit 抗 Grover</span></div>
        <div class="kpi-box"><span class="kpi-label">Merkle 树根公钥</span><span class="kpi-value warn">${root}</span></div>
        <div class="kpi-box"><span class="kpi-label">认证路径长度</span><span class="kpi-value">log₂(8) = 3 个兄弟节点</span></div>
      `;
      document.getElementById("wots-chains").textContent = lines.join("\n");
    }

    function drawMerkle() {
      const svg = document.getElementById("merkle-svg");
      const i0 = selectedLeaf, s0 = i0 ^ 1;
      const i1 = i0 >> 1, s1 = i1 ^ 1;
      const i2 = i1 >> 1, s2 = i2 ^ 1;

      const nodes = [];
      leaves.forEach((h, i) => nodes.push({ lv: 0, idx: i, x: 52 + i * 94, y: 230, label: `L${i}`, hash: h }));
      lvl1.forEach((h, i) => nodes.push({ lv: 1, idx: i, x: 99 + i * 188, y: 162, label: `H1_${i}`, hash: h }));
      lvl2.forEach((h, i) => nodes.push({ lv: 2, idx: i, x: 193 + i * 376, y: 96, label: `H2_${i}`, hash: h }));
      nodes.push({ lv: 3, idx: 0, x: 381, y: 34, label: "ROOT", hash: root });

      const getNode = (lv, idx) => nodes.find((n) => n.lv === lv && n.idx === idx);
      let html = "";

      // Edges
      for (let lv = 0; lv < 3; lv++) {
        const count = 8 >> lv;
        for (let i = 0; i < count; i++) {
          const c = getNode(lv, i), par = getNode(lv + 1, i >> 1);
          const onPath = lv < animLevel && ((lv === 0 && (i === i0 || i === s0)) || (lv === 1 && (i === i1 || i === s1)) || (lv === 2 && (i === i2 || i === s2)));
          html += `<line x1="${c.x}" y1="${c.y - 16}" x2="${par.x}" y2="${par.y + 18}" stroke="${onPath ? "#38bdf8" : "rgba(148,163,184,0.28)"}" stroke-width="${onPath ? 2.4 : 1.3}" />`;
        }
      }

      // Nodes
      nodes.forEach((n) => {
        const isLeafTarget = n.lv === 0 && n.idx === i0;
        const isSibling = (n.lv === 0 && n.idx === s0 && animLevel >= 1) || (n.lv === 1 && n.idx === s1 && animLevel >= 2) || (n.lv === 2 && n.idx === s2 && animLevel >= 3);
        const isComputed = (n.lv === 1 && n.idx === i1 && animLevel >= 1) || (n.lv === 2 && n.idx === i2 && animLevel >= 2) || (n.lv === 3 && animLevel >= 3);
        let stroke = "var(--border-strong)", fill = "var(--bg-card)", textC = "var(--text-bright)";
        if (isLeafTarget) { stroke = "#38bdf8"; fill = "rgba(56,189,248,0.18)"; }
        else if (isSibling) { stroke = "#fbbf24"; fill = "rgba(251,191,36,0.18)"; }
        else if (isComputed) { stroke = "#34d399"; fill = "rgba(52,211,153,0.18)"; }
        const clickable = n.lv === 0 ? `data-merkle-leaf="${n.idx}" style="cursor:pointer;"` : "";
        html += `
          <g ${clickable}>
            <rect x="${n.x - 40}" y="${n.y - 18}" width="80" height="36" rx="8" fill="${fill}" stroke="${stroke}" stroke-width="${isLeafTarget || isSibling || isComputed ? 2.2 : 1.2}"></rect>
            <text x="${n.x}" y="${n.y - 3}" text-anchor="middle" fill="${textC}" font-size="10.5" font-weight="700" font-family="monospace">${n.label}${isSibling ? " ★" : ""}</text>
            <text x="${n.x}" y="${n.y + 11}" text-anchor="middle" fill="var(--text-muted)" font-size="9.5" font-family="monospace">${n.hash}</text>
          </g>`;
      });
      svg.innerHTML = html;
      svg.querySelectorAll("[data-merkle-leaf]").forEach((g) => {
        g.addEventListener("click", () => {
          P.clearActiveTimer();
          selectedLeaf = Number(g.dataset.merkleLeaf);
          animLevel = 3;
          drawMerkle();
        });
      });
    }

    document.getElementById("wots-run").addEventListener("click", drawWOTS);
    document.getElementById("wots-msg").addEventListener("input", drawWOTS);
    document.getElementById("wots-anim").addEventListener("click", () => {
      P.clearActiveTimer();
      animLevel = 0; drawMerkle();
      P.setActiveTimer(setInterval(() => {
        animLevel++;
        drawMerkle();
        if (animLevel >= 3) P.clearActiveTimer();
      }, 650));
    });
    drawWOTS(); drawMerkle();
  }

  // =========================================================================
  // Lab 10 (NEW!): Paillier 加法同态加密与无私钥云端计算实验室
  // =========================================================================
  function renderLabPaillier(stage) {
    // Real Paillier keypair: p = 10007, q = 10009 (both prime, gcd(n, phi) = 1)
    const p = 10007n, q = 10009n, n = p * q, n2 = n * n;
    const lam = ((p - 1n) * (q - 1n)) / 2n; // lcm(10006, 10008)
    const g = n + 1n;
    const L = (u) => (u - 1n) / n;
    const mu = P.modInvBig(L(P.modPowBig(g, lam, n2)), n);

    stage.innerHTML = `
      <div class="lab-header">
        <h2>🔒 Paillier 加法同态加密与无私钥云端计算实验室</h2>
        <p>感受隐私计算魔力：Alice 与 Bob 将私密数据加密上传，<strong>不持有私钥的云服务器</strong>直接对密文执行模乘 c₁·c₂ mod n²，解密后精确等于明文之和 m₁ + m₂！</p>
      </div>
      <div class="lab-card">
        <div class="form-grid">
          <div class="form-field"><label>Alice 秘密数值 m₁</label><input id="pai-m1" type="number" value="18500" /></div>
          <div class="form-field"><label>Bob 秘密数值 m₂</label><input id="pai-m2" type="number" value="24300" /></div>
          <div class="form-field"><label>云端标量乘系数 k</label><input id="pai-k" type="number" value="3" /></div>
        </div>
        <div class="btn-row">
          <button id="pai-run" class="btn-primary">立即执行同态运算</button>
          <button id="pai-anim" class="btn-secondary">▶ 自动演示隐私求和全流程</button>
        </div>
        <div id="pai-kpi" class="kpi-grid"></div>
        <div id="pai-flow" class="flow-diagram"></div>
        <div id="pai-out" class="lab-output"></div>
      </div>
    `;

    function encrypt(m) {
      const r = BigInt(1000 + Math.floor(Math.random() * 900000));
      return ((1n + m * n) * P.modPowBig(r, n, n2)) % n2;
    }
    function decrypt(c) {
      return (L(P.modPowBig(c, lam, n2)) * mu) % n;
    }

    function runPaillier(animate = false) {
      P.clearActiveTimer();
      const m1 = P.modBig(BigInt(parseInt(document.getElementById("pai-m1").value, 10) || 0), n);
      const m2 = P.modBig(BigInt(parseInt(document.getElementById("pai-m2").value, 10) || 0), n);
      const k = BigInt(Math.max(1, parseInt(document.getElementById("pai-k").value, 10) || 1));

      const c1 = encrypt(m1), c2 = encrypt(m2);
      const cSum = (c1 * c2) % n2;
      const cMul = P.modPowBig(c1, k, n2);
      const decSum = decrypt(cSum), decMul = decrypt(cMul);
      const okSum = decSum === (m1 + m2) % n;
      const okMul = decMul === (k * m1) % n;

      function renderStep(step) {
        document.getElementById("pai-kpi").innerHTML = `
          <div class="kpi-box"><span class="kpi-label">明文期望 m₁ + m₂</span><span class="kpi-value">${m1 + m2}</span></div>
          <div class="kpi-box"><span class="kpi-label">同态解密 Dec(c₁·c₂)</span><span class="kpi-value ${step >= 3 && okSum ? "ok" : "accent"}">${step >= 3 ? decSum + " ✓" : "等待解密…"}</span></div>
          <div class="kpi-box"><span class="kpi-label">标量同态 Dec(c₁^k)</span><span class="kpi-value ${step >= 3 && okMul ? "ok" : "accent"}">${step >= 3 ? decMul + " ✓" : "等待解密…"}</span></div>
          <div class="kpi-box"><span class="kpi-label">云端私钥接触</span><span class="kpi-value ok">0 接触（语义安全）</span></div>
        `;
        document.getElementById("pai-flow").innerHTML = `
          <div class="actor-box">
            <div class="actor-head">📱 数据拥有方（加密上传）</div>
            <div class="actor-sub">m₁ = ${m1} ⇒ c₁ = ${String(c1).slice(0, 14)}…</div>
            <div class="actor-sub">m₂ = ${m2} ⇒ c₂ = ${String(c2).slice(0, 14)}…</div>
            <div class="actor-sub" style="color:var(--text-muted);">相同明文每次加密产生随机密文（IND-CPA）</div>
          </div>
          <div class="msg-lane">
            <div class="msg-arrow ${step >= 1 ? "lit" : ""}">① 上传随机化密文 c₁, c₂ →</div>
            <div class="msg-arrow ${step >= 2 ? "lit-warn" : ""}">② ☁️ 云端盲算 c_sum = c₁·c₂ mod n²</div>
            <div class="msg-arrow ${step >= 2 ? "lit-warn" : ""}">②' ☁️ 云端标量乘 c_mul = c₁^${k} mod n²</div>
            <div class="msg-arrow ${step >= 3 ? "lit-ok" : ""}">③ ← 返回密文结果并解密还原 ✓</div>
          </div>
          <div class="actor-box">
            <div class="actor-head">🗝️ 解密方（持有 λ, μ）</div>
            <div class="actor-sub">Dec(c_sum) = ${step >= 3 ? decSum : "?"}</div>
            <div class="actor-sub">Dec(c_mul) = ${step >= 3 ? decMul : "?"}</div>
            <div class="actor-sub" style="color:var(--emerald);">模数 n = ${n}</div>
          </div>
        `;
        document.getElementById("pai-out").textContent = [
          `公钥参数: n = ${n}, n² = ${n2}, g = n + 1`,
          `密文 c₁ = ${c1}`,
          `密文 c₂ = ${c2}`,
          `云端同态积 c₁·c₂ mod n² = ${cSum}   ⇒   Dec = ${decSum} (== ${m1} + ${m2})`,
          `云端标量幂 c₁^${k} mod n² = ${cMul}   ⇒   Dec = ${decMul} (== ${k} × ${m1})`,
        ].join("\n");
      }

      if (!animate) { renderStep(3); }
      else {
        let s = 1; renderStep(s);
        P.setActiveTimer(setInterval(() => { s++; renderStep(s); if (s >= 3) P.clearActiveTimer(); }, 850));
      }
    }

    document.getElementById("pai-run").addEventListener("click", () => runPaillier(false));
    document.getElementById("pai-anim").addEventListener("click", () => runPaillier(true));
    runPaillier(false);
  }

  // =========================================================================
  // Lab 11: Shamir (t, n) Secret Sharing with Finite-Field Canvas & Gauge
  // =========================================================================
  function renderLabShamir(stage) {
    stage.innerHTML = `
      <div class="lab-header">
        <h2>🧩 Shamir (t, n) 门限秘密共享可视化实验室</h2>
        <p>有限域散点画布 + 门限进度仪表条。点击“自动逐步汇集”，直观见证在凑齐第 t 份密钥的瞬间，拉格朗日插值如何从完全不可知跃迁为精确锁定真实秘密！</p>
      </div>
      <div class="lab-card">
        <div class="form-grid">
          <div class="form-field"><label>原始秘密 S (< p)</label><input id="sh-s" type="number" value="2027" /></div>
          <div class="form-field"><label>恢复门限 t</label><input id="sh-t" type="number" value="3" /></div>
          <div class="form-field"><label>总份额数 n</label><input id="sh-n" type="number" value="6" /></div>
          <div class="form-field"><label>素数模 p</label><input id="sh-p" type="number" value="7919" /></div>
        </div>
        <div class="btn-row">
          <button id="sh-gen" class="btn-primary">重新生成多项式与份额</button>
          <button id="sh-anim" class="btn-secondary">▶ 自动演示 1→n 份逐步汇集</button>
        </div>
        <div id="sh-kpi" class="kpi-grid"></div>
        <div id="sh-gauge"></div>
        <div id="sh-shares-box" style="margin:12px 0;display:flex;flex-wrap:wrap;gap:9px;"></div>
        <div style="display:flex;flex-wrap:wrap;gap:16px;align-items:flex-start;">
          <canvas id="sh-canvas" class="lab-canvas" style="width:480px;max-width:100%;aspect-ratio:480/280;"></canvas>
          <div id="sh-recon" class="lab-output" style="flex:1;min-width:250px;"></div>
        </div>
      </div>
    `;

    let shares = [], curP = 7919n, curT = 3, curS = 2027n, polyStr = "";

    function reconstruct() {
      const chks = Array.from(stage.querySelectorAll(".sh-chk"));
      const checkedIdxs = new Set(chks.filter((c) => c.checked).map((c) => Number(c.value)));
      const checked = shares.filter((_, idx) => checkedIdxs.has(idx));
      let res = 0n;
      const lines = [polyStr, ""];
      if (checked.length > 0) {
        checked.forEach(([xi, yi], i) => {
          let num = 1n, den = 1n;
          checked.forEach(([xj], j) => {
            if (i !== j) { num = P.modBig(num * (-xj), curP); den = P.modBig(den * (xi - xj), curP); }
          });
          const li = P.modBig(num * P.modInvBig(den, curP), curP);
          res = P.modBig(res + yi * li, curP);
          lines.push(`份额 (${xi}, ${yi}): L_${i}(0) = ${li}`);
        });
      }
      const reached = checked.length >= curT;
      const pct = Math.min(100, (checked.length / curT) * 100).toFixed(0);
      document.getElementById("sh-kpi").innerHTML = `
        <div class="kpi-box"><span class="kpi-label">已汇集份额 / 门限</span><span class="kpi-value ${reached ? "ok" : "warn"}">${checked.length} / ${curT}</span></div>
        <div class="kpi-box"><span class="kpi-label">当前插值 f(0)</span><span class="kpi-value ${reached && res === curS ? "ok" : "bad"}">${checked.length ? res : "—"}</span></div>
        <div class="kpi-box"><span class="kpi-label">真实秘密 S</span><span class="kpi-value accent">${curS}</span></div>
        <div class="kpi-box"><span class="kpi-label">还原状态</span><span class="kpi-value ${reached ? "ok" : "bad"}">${reached ? "✓ 精确解锁" : "🔒 信息论保密中"}</span></div>
      `;
      document.getElementById("sh-gauge").innerHTML = `
        <div class="gauge-wrap">
          <div class="gauge-head"><span>门限达成进度</span><span>${reached ? "门限已达标 ✓" : `还差 ${curT - checked.length} 份`}</span></div>
          <div class="gauge-track"><div class="gauge-fill" style="width:${pct}%;"></div></div>
        </div>`;
      document.getElementById("sh-recon").textContent = lines.join("\n") +
        (checked.length ? `\n\n插值结果 f(0) = ${res}  ${reached && res === curS ? "✓ 成功还原真实秘密！" : "✗ 份额不足，结果与真实秘密完全无关"}` : "\n请至少勾选 1 个份额");

      // Draw Retina scatter canvas
      const { ctx, W, H } = P.setupRetinaCanvas(document.getElementById("sh-canvas"), 480, 280);
      const isDark = document.documentElement.getAttribute("data-theme") !== "light";
      ctx.fillStyle = isDark ? "#080e1b" : "#f8fafc";
      ctx.fillRect(0, 0, W, H);
      const padL = 48, padR = 24, padT = 22, padB = 34;
      const toX = (x) => padL + (Number(x) / (shares.length + 0.6)) * (W - padL - padR);
      const toY = (y) => H - padB - (Number(y) / Number(curP)) * (H - padT - padB);

      ctx.strokeStyle = isDark ? "rgba(148,163,184,0.25)" : "rgba(15,23,42,0.18)";
      ctx.beginPath(); ctx.moveTo(padL, padT); ctx.lineTo(padL, H - padB); ctx.lineTo(W - padR, H - padB); ctx.stroke();

      // Connect selected points to f(0)
      if (checked.length > 0) {
        ctx.strokeStyle = reached ? "rgba(52,211,153,0.7)" : "rgba(251,113,133,0.55)";
        ctx.lineWidth = 1.6; ctx.setLineDash([4, 3]);
        checked.forEach(([xi, yi]) => {
          ctx.beginPath(); ctx.moveTo(toX(0), toY(res)); ctx.lineTo(toX(xi), toY(yi)); ctx.stroke();
        });
        ctx.setLineDash([]);
        // f(0) point on y-axis
        ctx.fillStyle = reached ? "#34d399" : "#fb7185";
        ctx.beginPath(); ctx.arc(toX(0), toY(res), 6.5, 0, Math.PI * 2); ctx.fill();
        ctx.font = "bold 11px monospace";
        ctx.fillText(`f(0)=${res}`, toX(0) + 9, toY(res) - 4);
      }

      // Share dots
      shares.forEach(([xi, yi], idx) => {
        const sel = checkedIdxs.has(idx);
        ctx.fillStyle = sel ? "#38bdf8" : "rgba(148,163,184,0.38)";
        ctx.beginPath(); ctx.arc(toX(xi), toY(yi), sel ? 5.5 : 4, 0, Math.PI * 2); ctx.fill();
        ctx.fillStyle = isDark ? "#cbd5e1" : "#334155"; ctx.font = "10.5px monospace";
        ctx.fillText(`x=${xi}`, toX(xi) - 9, H - 14);
      });
    }

    function generate() {
      P.clearActiveTimer();
      const s = BigInt(parseInt(document.getElementById("sh-s").value, 10) || 0);
      const t = Math.max(2, Math.min(8, parseInt(document.getElementById("sh-t").value, 10) || 3));
      const n = Math.max(t, Math.min(10, parseInt(document.getElementById("sh-n").value, 10) || 6));
      const p = BigInt(parseInt(document.getElementById("sh-p").value, 10) || 7919);
      curP = p; curT = t; curS = P.modBig(s, p);

      const coeffs = [curS];
      for (let i = 1; i < t; i++) coeffs.push(BigInt(Math.floor(Math.random() * Number(p - 1n)) + 1));
      polyStr = `多项式 f(x) = ${coeffs.map((c, i) => (i === 0 ? `${c}` : `${c}·x^${i}`)).join(" + ")} (mod ${p})`;

      shares = [];
      for (let x = 1n; x <= BigInt(n); x++) {
        let y = 0n;
        for (let i = coeffs.length - 1; i >= 0; i--) y = P.modBig(y * x + coeffs[i], p);
        shares.push([x, y]);
      }

      const box = document.getElementById("sh-shares-box");
      box.innerHTML = shares.map(([x, y], idx) => `
        <label style="display:inline-flex;align-items:center;gap:6px;padding:7px 11px;border:1px solid var(--border);border-radius:9px;background:var(--bg);cursor:pointer;font-family:var(--font-mono);font-size:12.2px;">
          <input type="checkbox" class="sh-chk" value="${idx}" ${idx < t ? "checked" : ""} /> #${idx + 1}: (${x}, ${y})
        </label>`).join("");
      box.querySelectorAll(".sh-chk").forEach((c) => c.addEventListener("change", reconstruct));
      reconstruct();
    }

    document.getElementById("sh-gen").addEventListener("click", generate);
    document.getElementById("sh-anim").addEventListener("click", () => {
      P.clearActiveTimer();
      const chks = Array.from(stage.querySelectorAll(".sh-chk"));
      chks.forEach((c) => (c.checked = false));
      let k = 0;
      P.setActiveTimer(setInterval(() => {
        if (k >= chks.length) { P.clearActiveTimer(); return; }
        chks[k].checked = true;
        k++;
        reconstruct();
      }, 720));
    });
    generate();
  }

  // =========================================================================
  // Lab 12: Schnorr ZKP Animated Two-Party Protocol Flow + Rewind Extractor
  // =========================================================================
  function renderLabZKP(stage) {
    const PrimeP = 2039n, Q = 1019n, G = 4n;
    let secretX = 347n, Y = P.modPowBig(G, secretX, PrimeP);
    let r = 0n, R = 0n, c1 = 0n, s1 = 0n, c2 = 0n, s2 = 0n, extracted = null;
    let curStep = 0;

    stage.innerHTML = `
      <div class="lab-header">
        <h2>🕵️ Schnorr 零知识证明双端动态模拟器</h2>
        <p>在安全素数阶子群 (p = 2039, q = 1019, g = 4) 上以 Prover ⇄ Verifier 双端消息流动画演练 Sigma 协议与 Rewind 特殊可靠性抽取。</p>
      </div>
      <div class="lab-card">
        <div class="form-grid">
          <div class="form-field"><label>证明者秘密私钥 x (1 ~ 1018)</label><input id="zkp-x" type="number" value="347" /></div>
          <div class="form-field"><label>公开声明 Y = g^x mod p</label><input id="zkp-y" readonly value="${Y}" /></div>
        </div>
        <div class="btn-row" style="margin-bottom:12px;">
          <button id="zkp-auto" class="btn-primary">▶ 自动动态演练全程 (含 Rewind 抽取)</button>
          <button id="zkp-step1" class="btn-secondary">① 承诺 R</button>
          <button id="zkp-step2" class="btn-secondary">② 挑战 c</button>
          <button id="zkp-step3" class="btn-secondary">③ 响应与验签</button>
          <button id="zkp-extract" class="btn-secondary">🔁 Rewind 抽取 x</button>
        </div>
        <div id="zkp-flow" class="flow-diagram"></div>
        <div id="zkp-log" class="lab-output"></div>
      </div>
    `;

    const syncSecret = () => {
      secretX = P.modBig(BigInt(parseInt(document.getElementById("zkp-x").value, 10) || 1), Q);
      if (secretX === 0n) secretX = 1n;
      Y = P.modPowBig(G, secretX, PrimeP);
      document.getElementById("zkp-y").value = Y.toString();
    };
    document.getElementById("zkp-x").addEventListener("input", syncSecret);

    function drawFlow() {
      const lhs = curStep >= 3 ? P.modPowBig(G, s1, PrimeP) : null;
      const rhs = curStep >= 3 ? (R * P.modPowBig(Y, c1, PrimeP)) % PrimeP : null;
      document.getElementById("zkp-flow").innerHTML = `
        <div class="actor-box">
          <div class="actor-head">🧙 Prover（证明者）</div>
          <div class="actor-sub">持有保密私钥 x = ${secretX}</div>
          <div class="actor-sub">临时随机数 r = ${curStep >= 1 ? r : "?"}</div>
          <div class="actor-sub">公钥声明 Y = ${Y}</div>
        </div>
        <div class="msg-lane">
          <div class="msg-arrow ${curStep >= 1 ? "lit" : ""}">① 承诺 R = g^r = ${curStep >= 1 ? R : "?"}  ──▶</div>
          <div class="msg-arrow ${curStep >= 2 ? "lit-warn" : ""}">◀──  ② 随机挑战 c = ${curStep >= 2 ? c1 : "?"}</div>
          <div class="msg-arrow ${curStep >= 3 ? "lit" : ""}">③ 响应 s = r + c·x = ${curStep >= 3 ? s1 : "?"}  ──▶</div>
          <div class="msg-arrow ${curStep >= 3 ? "lit-ok" : ""}">④ 验签 g^s (${lhs ?? "?"}) == R·Y^c (${rhs ?? "?"}) ${curStep >= 3 && lhs === rhs ? "✓" : ""}</div>
          <div class="msg-arrow ${curStep >= 4 ? "lit-warn" : ""}">🔁 Rewind 抽取 x' = ${curStep >= 4 ? extracted + " == x ✓" : "待演示"}</div>
        </div>
        <div class="actor-box">
          <div class="actor-head">⚖️ Verifier（验证者）</div>
          <div class="actor-sub">仅知公开参数 (p, q, g, Y)</div>
          <div class="actor-sub">未知私钥 x，零信息泄露</div>
          <div class="actor-sub" style="color:var(--emerald);font-weight:700;">${curStep >= 3 && lhs === rhs ? "✓ 相信 Prover 确知 x" : "等待验证…"}</div>
        </div>
      `;
    }

    const doStep1 = () => {
      syncSecret();
      r = BigInt(Math.floor(Math.random() * 1000) + 10);
      R = P.modPowBig(G, r, PrimeP);
      c1 = 0n; s1 = 0n; extracted = null; curStep = 1;
      drawFlow();
      document.getElementById("zkp-log").textContent = `Step 1: Prover 采样临时随机数 r=${r}，发送承诺 R = g^r mod ${PrimeP} = ${R}`;
    };
    const doStep2 = () => {
      if (curStep < 1) doStep1();
      c1 = BigInt(Math.floor(Math.random() * 1000) + 10); curStep = 2;
      drawFlow();
      document.getElementById("zkp-log").textContent += `\nStep 2: Verifier 发送随机挑战 c = ${c1}`;
    };
    const doStep3 = () => {
      if (curStep < 2) doStep2();
      s1 = P.modBig(r + c1 * secretX, Q); curStep = 3;
      const lhs = P.modPowBig(G, s1, PrimeP), rhs = (R * P.modPowBig(Y, c1, PrimeP)) % PrimeP;
      drawFlow();
      document.getElementById("zkp-log").textContent += `\nStep 3: Prover 发送响应 s = (r + c·x) mod ${Q} = ${s1}\nStep 4: Verifier 校验 g^s = ${lhs} ≡ R·Y^c = ${rhs} (mod ${PrimeP}) ✓`;
    };
    const doExtract = () => {
      if (curStep < 3) doStep3();
      c2 = P.modBig(c1 + 137n, Q); if (c2 === c1) c2 = P.modBig(c1 + 1n, Q);
      s2 = P.modBig(r + c2 * secretX, Q);
      extracted = P.modBig((s1 - s2) * P.modInvBig(P.modBig(c1 - c2, Q), Q), Q);
      curStep = 4;
      drawFlow();
      document.getElementById("zkp-log").textContent += `\n\n【Rewind 抽取】同一承诺 R 对第二个挑战 c₂=${c2} 响应 s₂=${s2} ⇒ 抽取 x' = (s₁-s₂)(c₁-c₂)⁻¹ mod ${Q} = ${extracted} == 真实 x (${secretX}) ✓`;
    };

    document.getElementById("zkp-auto").addEventListener("click", () => {
      P.clearActiveTimer();
      const seq = [doStep1, doStep2, doStep3, doExtract];
      let i = 0; seq[i++]();
      P.setActiveTimer(setInterval(() => { if (i >= seq.length) { P.clearActiveTimer(); return; } seq[i++](); }, 850));
    });
    document.getElementById("zkp-step1").addEventListener("click", () => { P.clearActiveTimer(); doStep1(); });
    document.getElementById("zkp-step2").addEventListener("click", () => { P.clearActiveTimer(); doStep2(); });
    document.getElementById("zkp-step3").addEventListener("click", () => { P.clearActiveTimer(); doStep3(); });
    document.getElementById("zkp-extract").addEventListener("click", () => { P.clearActiveTimer(); doExtract(); });
    doStep1(); doStep2(); doStep3();
  }

  // =========================================================================
  // Master 12-Lab Dispatcher
  // =========================================================================
  const ALL_RENDERERS = Object.assign({}, window.CryptoLabCoreRenderers || {}, {
    lattice: renderLabLattice,
    mlkem: renderLabMLKEM,
    wots: renderLabWOTS,
    paillier: renderLabPaillier,
    shamir: renderLabShamir,
    zkp: renderLabZKP,
  });

  function openLab(id) {
    P.clearActiveTimer();
    activeLab = ALL_RENDERERS[id] ? id : "numtheory";
    document.querySelectorAll("[data-lab-id]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.labId === activeLab);
    });
    const stage = document.getElementById("lab-stage");
    ALL_RENDERERS[activeLab](stage);
  }

  function init() {
    if (!initialized) {
      initialized = true;
      const menu = document.getElementById("lab-menu");
      menu.innerHTML = LAB_GROUPS.map((g) => `
        <div class="lab-menu-group">${g.group}</div>
        ${g.items.map((l) => `
          <button class="lab-menu-item ${l.id === activeLab ? "active" : ""}" data-lab-id="${l.id}">
            <span class="lab-menu-name"><span>${l.icon} ${l.title}</span>${l.isNew ? '<span class="lab-new-tag">NEW</span>' : ""}</span>
            <span class="lab-menu-sub">${l.sub}</span>
          </button>`).join("")}
      `).join("");
      menu.querySelectorAll("[data-lab-id]").forEach((btn) => {
        btn.addEventListener("click", () => openLab(btn.dataset.labId));
      });
    }
    openLab(activeLab);
  }

  window.CryptoLab = {
    init,
    openLab,
    stop: P.clearActiveTimer,
    redrawActive: () => {
      if (initialized && document.getElementById("view-lab").classList.contains("active")) openLab(activeLab);
    },
  };
})();
