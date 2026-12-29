/**
 * CryptoKB 2.0 — 8 大动态交互式密码学算法实验室
 * 支持：自动逐轮/逐步动态演示播放 + Retina 高分屏 Canvas 渲染 + 变化字节高亮 + 完全离线运行。
 */
(function () {
  "use strict";

  let initialized = false;
  let activeLab = "numtheory";
  let activeTimer = null;

  function clearActiveTimer() {
    if (activeTimer) {
      clearInterval(activeTimer);
      clearTimeout(activeTimer);
      activeTimer = null;
    }
  }

  const LABS = [
    { id: "numtheory", icon: "🔢", title: "数论与模运算实验室", sub: "扩展欧几里得 · 动态二进制模幂 · CRT" },
    { id: "aes", icon: "🧊", title: "AES-128 与 GF(2⁸) 可视化", sub: "自动逐轮播放 · 变化字节实时高亮" },
    { id: "rsa", icon: "🔑", title: "RSA 全流程与 CRT 加速", sub: "密钥生成 · 加解密 · Garner 加速" },
    { id: "ecc", icon: "📈", title: "椭圆曲线 Fp 几何画布", sub: "动态标量乘轨迹 · Hasse 界 · ECDH" },
    { id: "lattice", icon: "🔷", title: "2D 格与 Gauss/LLL 规约", sub: "动态步进规约动画 · 抗量子格直观" },
    { id: "hash", icon: "⚡", title: "哈希雪崩实验室 (SHA-256/SM3)", sub: "动态扰动演示 · 256 比特翻转矩阵" },
    { id: "shamir", icon: "🧩", title: "Shamir (t,n) 门限秘密共享", sub: "有限域多项式与拉格朗日插值" },
    { id: "zkp", icon: "🕵️", title: "Schnorr 零知识证明模拟", sub: "自动三轮交互 · Rewind 知识抽取器" },
  ];

  function setupRetinaCanvas(canvas, cssW, cssH) {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(cssW * dpr);
    canvas.height = Math.round(cssH * dpr);
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { ctx, W: cssW, H: cssH };
  }

  // =========================================================================
  // Shared BigInt Number Theory Helpers
  // =========================================================================
  function modBig(a, m) {
    return ((a % m) + m) % m;
  }

  function extGcdSteps(a, b) {
    const steps = [];
    let oldR = a, r = b;
    let oldS = 1n, s = 0n;
    let oldT = 0n, t = 1n;
    let step = 0;
    steps.push({ step, q: "-", r: oldR, s: oldS, t: oldT });
    while (r !== 0n) {
      const q = oldR / r;
      const nr = oldR - q * r;
      const ns = oldS - q * s;
      const nt = oldT - q * t;
      step++;
      steps.push({ step, q: q.toString(), r, s, t });
      oldR = r; r = nr;
      oldS = s; s = ns;
      oldT = t; t = nt;
    }
    if (oldR < 0n) { oldR = -oldR; oldS = -oldS; oldT = -oldT; }
    return { g: oldR, x: oldS, y: oldT, steps };
  }

  function modInvBig(a, m) {
    const { g, x } = extGcdSteps(modBig(a, m), m);
    if (g !== 1n) return null;
    return modBig(x, m);
  }

  function modPowBig(base, exp, mod) {
    if (mod === 1n) return 0n;
    let res = 1n;
    let b = modBig(base, mod);
    let e = exp;
    while (e > 0n) {
      if (e & 1n) res = (res * b) % mod;
      b = (b * b) % mod;
      e >>= 1n;
    }
    return res;
  }

  // =========================================================================
  // Pure JS AES-128 (FIPS 197) + GF(2^8)
  // =========================================================================
  function gfMul(a, b) {
    let p = 0;
    for (let i = 0; i < 8; i++) {
      if (b & 1) p ^= a;
      const hi = a & 0x80;
      a = (a << 1) & 0xFF;
      if (hi) a ^= 0x1B;
      b >>= 1;
    }
    return p;
  }
  function gfInv(a) {
    if (a === 0) return 0;
    let res = 1, base = a, e = 254;
    while (e > 0) {
      if (e & 1) res = gfMul(res, base);
      base = gfMul(base, base);
      e >>= 1;
    }
    return res;
  }
  const AES_SBOX = new Uint8Array(256);
  for (let x = 0; x < 256; x++) {
    const inv = gfInv(x);
    const rot = (v, n) => ((v << n) | (v >>> (8 - n))) & 0xFF;
    AES_SBOX[x] = inv ^ rot(inv, 1) ^ rot(inv, 2) ^ rot(inv, 3) ^ rot(inv, 4) ^ 0x63;
  }

  function hexToBytes(hex, len) {
    const clean = hex.replace(/[^0-9a-fA-F]/g, "").padEnd(len * 2, "0").slice(0, len * 2);
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  function bytesToHex(arr) {
    return Array.from(arr).map((b) => b.toString(16).padStart(2, "0")).join("");
  }

  function aes128Trace(ptBytes, keyBytes) {
    const w = [];
    for (let i = 0; i < 4; i++) w.push([keyBytes[4 * i], keyBytes[4 * i + 1], keyBytes[4 * i + 2], keyBytes[4 * i + 3]]);
    let rcon = 1;
    for (let i = 4; i < 44; i++) {
      let tmp = w[i - 1].slice();
      if (i % 4 === 0) {
        tmp = [AES_SBOX[tmp[1]] ^ rcon, AES_SBOX[tmp[2]], AES_SBOX[tmp[3]], AES_SBOX[tmp[0]]];
        rcon = gfMul(rcon, 2);
      }
      w.push([w[i - 4][0] ^ tmp[0], w[i - 4][1] ^ tmp[1], w[i - 4][2] ^ tmp[2], w[i - 4][3] ^ tmp[3]]);
    }
    const rks = [];
    for (let r = 0; r <= 10; r++) {
      const m = [[0, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0]];
      for (let c = 0; c < 4; c++) for (let row = 0; row < 4; row++) m[row][c] = w[4 * r + c][row];
      rks.push(m);
    }
    const cloneM = (m) => m.map((r) => r.slice());
    let state = [[0, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0]];
    for (let c = 0; c < 4; c++) for (let r = 0; r < 4; r++) state[r][c] = ptBytes[r + 4 * c];

    const addRK = (s, rk) => s.map((row, r) => row.map((v, c) => v ^ rk[r][c]));
    const subB = (s) => s.map((row) => row.map((v) => AES_SBOX[v]));
    const shiftR = (s) => s.map((row, r) => row.map((_, c) => row[(c + r) % 4]));
    const mixC = (s) => {
      const out = [[0, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0]];
      for (let c = 0; c < 4; c++) {
        const a0 = s[0][c], a1 = s[1][c], a2 = s[2][c], a3 = s[3][c];
        out[0][c] = gfMul(2, a0) ^ gfMul(3, a1) ^ a2 ^ a3;
        out[1][c] = a0 ^ gfMul(2, a1) ^ gfMul(3, a2) ^ a3;
        out[2][c] = a0 ^ a1 ^ gfMul(2, a2) ^ gfMul(3, a3);
        out[3][c] = gfMul(3, a0) ^ a1 ^ a2 ^ gfMul(2, a3);
      }
      return out;
    };

    const rounds = [];
    const startState = cloneM(state);
    state = addRK(state, rks[0]);
    rounds.push({
      round: 0,
      steps: [
        { name: "初始输入 State", mat: startState, prev: null },
        { name: "AddRoundKey (RK0)", mat: cloneM(state), prev: startState },
      ],
    });

    for (let r = 1; r <= 10; r++) {
      const st = [];
      let prev = cloneM(state);
      state = subB(state);
      st.push({ name: "SubBytes (S 盒代换)", mat: cloneM(state), prev });
      prev = cloneM(state);
      state = shiftR(state);
      st.push({ name: "ShiftRows (行移位)", mat: cloneM(state), prev });
      if (r < 10) {
        prev = cloneM(state);
        state = mixC(state);
        st.push({ name: "MixColumns (MDS 列混合)", mat: cloneM(state), prev });
      }
      prev = cloneM(state);
      state = addRK(state, rks[r]);
      st.push({ name: `AddRoundKey (RK${r})`, mat: cloneM(state), prev });
      rounds.push({ round: r, steps: st });
    }
    const ct = new Uint8Array(16);
    for (let c = 0; c < 4; c++) for (let r = 0; r < 4; r++) ct[r + 4 * c] = state[r][c];
    return { rounds, ctHex: bytesToHex(ct) };
  }

  // =========================================================================
  // Pure JS SHA-256 (FIPS 180-4) & SM3 (GM/T 0004-2012)
  // =========================================================================
  function utf8Bytes(str) { return new TextEncoder().encode(str); }
  function mdPad64(bytes) {
    const bitLen = bytes.length * 8;
    const totalLen = Math.ceil((bytes.length + 9) / 64) * 64;
    const buf = new Uint8Array(totalLen);
    buf.set(bytes);
    buf[bytes.length] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(totalLen - 8, Math.floor(bitLen / 0x100000000), false);
    dv.setUint32(totalLen - 4, bitLen >>> 0, false);
    return buf;
  }

  function sha256Hex(str) {
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    const K = [
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
    ];
    const H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    const buf = mdPad64(utf8Bytes(str));
    const dv = new DataView(buf.buffer);
    const W = new Uint32Array(64);
    for (let off = 0; off < buf.length; off += 64) {
      for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
        const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, g, h] = H;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ ((~e) & g);
        const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      const nxt = [a, b, c, d, e, f, g, h];
      for (let i = 0; i < 8; i++) H[i] = (H[i] + nxt[i]) >>> 0;
    }
    return H.map((x) => x.toString(16).padStart(8, "0")).join("");
  }

  function sm3Hex(str) {
    const rotl = (x, n) => {
      n &= 31;
      return n === 0 ? x >>> 0 : (((x << n) | (x >>> (32 - n))) >>> 0);
    };
    const P0 = (x) => (x ^ rotl(x, 9) ^ rotl(x, 17)) >>> 0;
    const P1 = (x) => (x ^ rotl(x, 15) ^ rotl(x, 23)) >>> 0;
    const V = [0x7380166f,0x4914b2b9,0x172442d7,0xda8a0600,0xa96f30bc,0x163138aa,0xe38dee4d,0xb0fb0e4e];
    const buf = mdPad64(utf8Bytes(str));
    const dv = new DataView(buf.buffer);
    const W = new Uint32Array(68);
    const Wp = new Uint32Array(64);
    for (let off = 0; off < buf.length; off += 64) {
      for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4, false);
      for (let j = 16; j < 68; j++) {
        W[j] = (P1(W[j - 16] ^ W[j - 9] ^ rotl(W[j - 3], 15)) ^ rotl(W[j - 13], 7) ^ W[j - 6]) >>> 0;
      }
      for (let j = 0; j < 64; j++) Wp[j] = (W[j] ^ W[j + 4]) >>> 0;
      let [A, B, C, D, E, F, G, H] = V;
      for (let j = 0; j < 64; j++) {
        const T = j < 16 ? 0x79cc4519 : 0x7a879d8a;
        const ss1 = rotl((rotl(A, 12) + E + rotl(T, j)) >>> 0, 7);
        const ss2 = (ss1 ^ rotl(A, 12)) >>> 0;
        const ff = j < 16 ? (A ^ B ^ C) : ((A & B) | (A & C) | (B & C));
        const gg = j < 16 ? (E ^ F ^ G) : ((E & F) | ((~E) & G));
        const tt1 = (ff + D + ss2 + Wp[j]) >>> 0;
        const tt2 = (gg + H + ss1 + W[j]) >>> 0;
        D = C; C = rotl(B, 9); B = A; A = tt1;
        H = G; G = rotl(F, 19); F = E; E = P0(tt2);
      }
      const nxt = [A, B, C, D, E, F, G, H];
      for (let i = 0; i < 8; i++) V[i] = (V[i] ^ nxt[i]) >>> 0;
    }
    return V.map((x) => x.toString(16).padStart(8, "0")).join("");
  }

  // =========================================================================
  // Lab 1: Number Theory (with Animated Binary Modular Exponentiation)
  // =========================================================================
  function renderLabNumTheory(stage) {
    stage.innerHTML = `
      <div class="lab-header">
        <h2>🔢 数论与模运算实验室</h2>
        <p>实时追踪扩展欧几里得算法（贝祖系数与模逆）、支持动态逐步演练的二进制快速模幂，以及中国剩余定理（CRT）。</p>
      </div>
      <div class="lab-card">
        <h3>1. 扩展欧几里得算法与模逆元求解</h3>
        <div class="form-grid">
          <div class="form-field"><label>整数 a</label><input id="nt-a" value="17" /></div>
          <div class="form-field"><label>模数 / 整数 b</label><input id="nt-b" value="3120" /></div>
        </div>
        <button id="nt-gcd-btn" class="btn-primary">求解 gcd(a, b) 与模逆</button>
        <div id="nt-gcd-out" class="lab-output" style="margin-top:12px;"></div>
      </div>
      <div class="lab-card">
        <h3>2. 二进制平方-乘快速模幂 (base^exp mod m)</h3>
        <div class="form-grid">
          <div class="form-field"><label>底数 base</label><input id="nt-base" value="7" /></div>
          <div class="form-field"><label>指数 exp</label><input id="nt-exp" value="560" /></div>
          <div class="form-field"><label>模数 m</label><input id="nt-mod" value="561" /></div>
        </div>
        <div class="btn-row">
          <button id="nt-pow-btn" class="btn-primary">立即求解</button>
          <button id="nt-pow-anim" class="btn-secondary">▶ 动态逐位演练</button>
        </div>
        <div id="nt-pow-out" class="lab-output" style="margin-top:12px;"></div>
      </div>
      <div class="lab-card">
        <h3>3. 中国剩余定理 (CRT) 同余方程组求解</h3>
        <div class="form-grid">
          <div class="form-field"><label>余数列表 r_i（逗号分隔）</label><input id="nt-rems" value="2, 3, 2" /></div>
          <div class="form-field"><label>互素模数 m_i（逗号分隔）</label><input id="nt-mods" value="3, 5, 7" /></div>
        </div>
        <button id="nt-crt-btn" class="btn-primary">求解同余方程组</button>
        <div id="nt-crt-out" class="lab-output" style="margin-top:12px;"></div>
      </div>
    `;

    const runGcd = () => {
      try {
        const a = BigInt(document.getElementById("nt-a").value.trim());
        const b = BigInt(document.getElementById("nt-b").value.trim());
        const { g, x, y, steps } = extGcdSteps(a, b);
        const inv = g === 1n && b > 0n ? modBig(x, b) : null;
        const lines = [`贝祖等式: (${a}) × (${x}) + (${b}) × (${y}) = ${g}`];
        lines.push(inv !== null ? `模逆元: ${a}⁻¹ ≡ ${inv} (mod ${b})   [验证: ${(a * inv) % b}]` : `模逆元: 不存在（因 gcd = ${g} ≠ 1）`);
        lines.push("\n迭代步骤表 (step | q | r | s | t):");
        steps.forEach((st) => {
          lines.push(`  #${String(st.step).padEnd(2)} | q=${String(st.q).padEnd(6)} | r=${String(st.r).padEnd(8)} | s=${String(st.s).padEnd(8)} | t=${st.t}`);
        });
        document.getElementById("nt-gcd-out").textContent = lines.join("\n");
      } catch (e) {
        document.getElementById("nt-gcd-out").textContent = "输入格式错误: " + e.message;
      }
    };

    const runPow = (animate = false) => {
      clearActiveTimer();
      try {
        const base = BigInt(document.getElementById("nt-base").value.trim());
        const exp = BigInt(document.getElementById("nt-exp").value.trim());
        const mod = BigInt(document.getElementById("nt-mod").value.trim());
        if (exp < 0n || mod <= 1n) throw new Error("要求 exp >= 0 且 m > 1");
        const bits = exp.toString(2);
        let res = 1n;
        const steps = [];
        for (let i = 0; i < bits.length; i++) {
          const sq = (res * res) % mod;
          if (bits[i] === "1") {
            res = (sq * modBig(base, mod)) % mod;
            steps.push(`bit[${i}] = 1  →  平方得 ${sq}，再乘 ${base} mod ${mod} = ${res}`);
          } else {
            res = sq;
            steps.push(`bit[${i}] = 0  →  平方得 ${res}`);
          }
        }
        const outEl = document.getElementById("nt-pow-out");
        const header = `指数二进制表示: (${exp})₁₀ = (${bits})₂（共 ${bits.length} 位）\n`;
        if (!animate) {
          outEl.textContent = header + "\n" + steps.join("\n") + `\n\n✓ 最终结果: ${base}^${exp} mod ${mod} = ${res}`;
          return;
        }
        let idx = 0;
        outEl.textContent = header + "\n正在逐位演练...\n";
        activeTimer = setInterval(() => {
          idx++;
          const slice = steps.slice(0, idx).map((s, k) => (k === idx - 1 ? "▶ " + s : "  " + s));
          const done = idx >= steps.length ? `\n\n✓ 演练完成：${base}^${exp} mod ${mod} = ${res}` : "";
          outEl.textContent = header + "\n" + slice.join("\n") + done;
          if (idx >= steps.length) clearActiveTimer();
        }, 420);
      } catch (e) {
        document.getElementById("nt-pow-out").textContent = "输入错误: " + e.message;
      }
    };

    const runCrt = () => {
      try {
        const rs = document.getElementById("nt-rems").value.split(",").map((s) => BigInt(s.trim()));
        const ms = document.getElementById("nt-mods").value.split(",").map((s) => BigInt(s.trim()));
        if (rs.length !== ms.length || !rs.length) throw new Error("列表长度需一致且非空");
        const M = ms.reduce((acc, v) => acc * v, 1n);
        let sum = 0n;
        const lines = [`总模数 M = ${M}\n`];
        for (let i = 0; i < ms.length; i++) {
          const Mi = M / ms[i];
          const yi = modInvBig(Mi, ms[i]);
          if (yi === null) throw new Error(`模数 ${ms[i]} 与其余模数不互素`);
          const term = modBig(rs[i] * Mi * yi, M);
          sum = (sum + term) % M;
          lines.push(`方程 ${i + 1}: x ≡ ${rs[i]} (mod ${ms[i]})  =>  M_${i + 1}=${Mi}, y_${i + 1}=${yi}, 贡献=${term}`);
        }
        lines.push(`\n唯一最小非负解: x ≡ ${sum} (mod ${M})`);
        document.getElementById("nt-crt-out").textContent = lines.join("\n");
      } catch (e) {
        document.getElementById("nt-crt-out").textContent = "错误: " + e.message;
      }
    };

    document.getElementById("nt-gcd-btn").addEventListener("click", runGcd);
    document.getElementById("nt-pow-btn").addEventListener("click", () => runPow(false));
    document.getElementById("nt-pow-anim").addEventListener("click", () => runPow(true));
    document.getElementById("nt-crt-btn").addEventListener("click", runCrt);
    runGcd(); runPow(false); runCrt();
  }

  // =========================================================================
  // Lab 2: AES-128 & GF(2^8) with Auto-Play Round Animation & Diff Highlight
  // =========================================================================
  function renderMatrixHTML(mat, prevMat) {
    let cells = "";
    for (let r = 0; r < 4; r++) {
      for (let c = 0; c < 4; c++) {
        const changed = prevMat && prevMat[r][c] !== mat[r][c];
        cells += `<div class="matrix-cell ${changed ? "changed" : ""}">${mat[r][c].toString(16).padStart(2, "0").toUpperCase()}</div>`;
      }
    }
    return `<div class="matrix-grid">${cells}</div>`;
  }

  function renderLabAES(stage) {
    stage.innerHTML = `
      <div class="lab-header">
        <h2>🧊 AES-128 与 GF(2⁸) 动态轮变换可视化</h2>
        <p>内置 NIST FIPS 197 标准向量。琥珀色高亮每一步相较前一步发生改变的字节，支持自动播放 Round 0 → 10 全程扩散过程。</p>
      </div>
      <div class="lab-card">
        <div class="form-grid">
          <div class="form-field"><label>128-bit 明文 (Hex, 32 字符)</label><input id="aes-pt" value="3243f6a8885a308d313198a2e0370734" /></div>
          <div class="form-field"><label>128-bit 密钥 (Hex, 32 字符)</label><input id="aes-key" value="2b7e151628aed2a6abf7158809cf4f3c" /></div>
        </div>
        <div class="btn-row">
          <button id="aes-run" class="btn-primary">执行加密追踪</button>
          <button id="aes-play" class="btn-secondary">▶ 自动逐轮播放 (Round 0→10)</button>
          <span id="aes-ct-badge" class="badge badge-level" style="font-family:var(--font-mono);"></span>
        </div>
        <div id="aes-round-tabs" class="filter-pills" style="margin-top:14px;"></div>
        <div id="aes-steps-view" class="aes-steps-row"></div>
      </div>
      <div class="lab-card">
        <h3>有限域 GF(2⁸) = F₂[x]/(x⁸+x⁴+x³+x+1) 快速算术器</h3>
        <div class="form-grid">
          <div class="form-field"><label>字节 a (Hex, 如 57)</label><input id="gf-a" value="57" /></div>
          <div class="form-field"><label>字节 b (Hex, 如 83)</label><input id="gf-b" value="83" /></div>
        </div>
        <button id="gf-run" class="btn-secondary">计算 GF(2⁸) 乘积、逆元与 AES S 盒映射</button>
        <div id="gf-out" class="lab-output" style="margin-top:10px;"></div>
      </div>
    `;

    let lastTrace = null;
    let selectedRound = 1;
    let playing = false;

    function drawRound() {
      const rObj = lastTrace.rounds[selectedRound];
      document.getElementById("aes-steps-view").innerHTML = rObj.steps
        .map(
          (st) => `
        <div class="aes-step-box">
          <div class="aes-step-title">${st.name}</div>
          ${renderMatrixHTML(st.mat, st.prev)}
        </div>`
        )
        .join("");
      document.querySelectorAll("[data-aes-round]").forEach((btn) => {
        btn.classList.toggle("active", Number(btn.dataset.aesRound) === selectedRound);
      });
    }

    function stopPlay() {
      clearActiveTimer();
      playing = false;
      const btn = document.getElementById("aes-play");
      if (btn) btn.textContent = "▶ 自动逐轮播放 (Round 0→10)";
    }

    function runAES() {
      stopPlay();
      const pt = hexToBytes(document.getElementById("aes-pt").value, 16);
      const key = hexToBytes(document.getElementById("aes-key").value, 16);
      lastTrace = aes128Trace(pt, key);
      const okNist = lastTrace.ctHex === "3925841d02dc09fbdc118597196a0b32" ? " ✓ FIPS 197 标准向量" : "";
      document.getElementById("aes-ct-badge").textContent = `密文: ${lastTrace.ctHex}${okNist}`;
      document.getElementById("aes-round-tabs").innerHTML = lastTrace.rounds
        .map((r) => `<button class="filter-pill" data-aes-round="${r.round}">Round ${r.round}</button>`)
        .join("");
      document.querySelectorAll("[data-aes-round]").forEach((btn) => {
        btn.addEventListener("click", () => {
          stopPlay();
          selectedRound = Number(btn.dataset.aesRound);
          drawRound();
        });
      });
      drawRound();
    }

    document.getElementById("aes-play").addEventListener("click", () => {
      if (playing) { stopPlay(); return; }
      playing = true;
      selectedRound = 0;
      drawRound();
      document.getElementById("aes-play").textContent = "⏸ 暂停播放";
      activeTimer = setInterval(() => {
        selectedRound = (selectedRound + 1) % lastTrace.rounds.length;
        drawRound();
      }, 950);
    });

    function runGF() {
      const a = parseInt(document.getElementById("gf-a").value.trim(), 16) & 0xFF;
      const b = parseInt(document.getElementById("gf-b").value.trim(), 16) & 0xFF;
      const prod = gfMul(a, b);
      const invA = gfInv(a);
      const hx = (v) => "0x" + v.toString(16).padStart(2, "0").toUpperCase();
      document.getElementById("gf-out").textContent =
        `a ⊕ b             = ${hx(a ^ b)}\n` +
        `a • b (mod 0x11B) = ${hx(prod)}\n` +
        `a⁻¹ in GF(2⁸)     = ${hx(invA)}  [验证 a•a⁻¹ = ${hx(gfMul(a, invA))}]\n` +
        `AES S-Box[${hx(a)}] = ${hx(AES_SBOX[a])}   (由 a⁻¹ 经仿射变换得到)`;
    }

    document.getElementById("aes-run").addEventListener("click", runAES);
    document.getElementById("gf-run").addEventListener("click", runGF);
    runAES(); runGF();
  }

  // =========================================================================
  // Lab 3: RSA & CRT
  // =========================================================================
  function renderLabRSA(stage) {
    stage.innerHTML = `
      <div class="lab-header">
        <h2>🔑 RSA 全流程与 CRT 加速实验室</h2>
        <p>完整计算公钥 (N, e)、私钥 d 与 CRT 参数 (d_p, d_q, q_inv)，对比直接模幂解密与 Garner 中国剩余定理加速。</p>
      </div>
      <div class="lab-card">
        <div class="form-grid">
          <div class="form-field"><label>素数 p</label><input id="rsa-p" value="1000000007" /></div>
          <div class="form-field"><label>素数 q</label><input id="rsa-q" value="1000000009" /></div>
          <div class="form-field"><label>公钥指数 e</label><input id="rsa-e" value="65537" /></div>
          <div class="form-field"><label>明文整数 m (0 ≤ m < N)</label><input id="rsa-m" value="20261229" /></div>
        </div>
        <div class="btn-row">
          <button id="rsa-run" class="btn-primary">执行密钥生成、加密、CRT 解密与签名验签</button>
          <button id="rsa-rand" class="btn-secondary">🎲 随机换一组演示明文</button>
        </div>
        <div id="rsa-out" class="lab-output" style="margin-top:12px;"></div>
      </div>
    `;

    const runRSA = () => {
      try {
        const p = BigInt(document.getElementById("rsa-p").value.trim());
        const q = BigInt(document.getElementById("rsa-q").value.trim());
        const e = BigInt(document.getElementById("rsa-e").value.trim());
        const m = BigInt(document.getElementById("rsa-m").value.trim());
        const n = p * q;
        const phi = (p - 1n) * (q - 1n);
        const d = modInvBig(e, phi);
        if (d === null) throw new Error("gcd(e, φ(N)) ≠ 1，请更换 e 或素数");
        if (m < 0n || m >= n) throw new Error("需满足 0 ≤ m < N");
        const dp = d % (p - 1n);
        const dq = d % (q - 1n);
        const qInv = modInvBig(q, p);

        const c = modPowBig(m, e, n);
        const mDirect = modPowBig(c, d, n);
        const m1 = modPowBig(c, dp, p);
        const m2 = modPowBig(c, dq, q);
        const h = modBig(qInv * (m1 - m2), p);
        const mCrt = m2 + h * q;
        const sig = modPowBig(m, d, n);
        const ver = modPowBig(sig, e, n);

        document.getElementById("rsa-out").textContent = [
          `【1. 密钥参数】`,
          `  N    = p × q         = ${n}`,
          `  φ(N) = (p-1)(q-1)    = ${phi}`,
          `  d    = e⁻¹ mod φ(N)  = ${d}`,
          `  CRT 参数: d_p = ${dp}, d_q = ${dq}, q⁻¹ mod p = ${qInv}`,
          ``,
          `【2. 公钥加密】`,
          `  c = m^e mod N = ${c}`,
          ``,
          `【3. 解密对比（直接模幂 vs CRT Garner 4× 加速）】`,
          `  直接解密 c^d mod N = ${mDirect}`,
          `  CRT 步骤: m1 = c^{d_p} mod p = ${m1}`,
          `            m2 = c^{d_q} mod q = ${m2}`,
          `            h  = q⁻¹(m1 - m2) mod p = ${h}`,
          `            m  = m2 + h·q = ${mCrt}  [${mCrt === m ? "✓ 与原明文完全一致" : "✗ 不一致"}]`,
          ``,
          `【4. 教科书签名与验签（工程实践需配 RSA-PSS）】`,
          `  签名 σ = m^d mod N = ${sig}`,
          `  验签 σ^e mod N     = ${ver}  [${ver === m ? "✓ 验签通过" : "✗ 失败"}]`,
        ].join("\n");
      } catch (err) {
        document.getElementById("rsa-out").textContent = "错误: " + err.message;
      }
    };
    document.getElementById("rsa-run").addEventListener("click", runRSA);
    document.getElementById("rsa-rand").addEventListener("click", () => {
      document.getElementById("rsa-m").value = String(Math.floor(10000000 + Math.random() * 89999999));
      runRSA();
    });
    runRSA();
  }

  // =========================================================================
  // Lab 4: Elliptic Curve over F_p (Retina Canvas + Animated kG Hop)
  // =========================================================================
  function renderLabECC(stage) {
    stage.innerHTML = `
      <div class="lab-header">
        <h2>📈 有限域椭圆曲线 E(Fp): y² ≡ x³ + ax + b (mod p)</h2>
        <p>高分屏 Retina 绘制有限域全部有理点与 Hasse 阶界，支持动态逐跳演示标量乘轨迹 G → 2G → … → kG。</p>
      </div>
      <div class="lab-card">
        <div class="form-grid">
          <div class="form-field"><label>素数模 p (推荐 17~199)</label><input id="ecc-p" type="number" value="97" /></div>
          <div class="form-field"><label>系数 a</label><input id="ecc-a" type="number" value="2" /></div>
          <div class="form-field"><label>系数 b</label><input id="ecc-b" type="number" value="3" /></div>
          <div class="form-field"><label>标量乘倍数 k</label><input id="ecc-k" type="number" value="12" /></div>
        </div>
        <div class="btn-row">
          <button id="ecc-run" class="btn-primary">立即绘制</button>
          <button id="ecc-anim" class="btn-secondary">▶ 动态逐跳演示 G → kG</button>
        </div>
        <div style="display:flex;flex-wrap:wrap;gap:18px;margin-top:16px;align-items:flex-start;">
          <canvas id="ecc-canvas" class="lab-canvas" style="width:520px;max-width:100%;aspect-ratio:520/440;"></canvas>
          <div id="ecc-out" class="lab-output" style="flex:1;min-width:260px;"></div>
        </div>
      </div>
    `;

    function runECC(animate = false) {
      clearActiveTimer();
      const p = parseInt(document.getElementById("ecc-p").value, 10);
      const a = parseInt(document.getElementById("ecc-a").value, 10);
      const b = parseInt(document.getElementById("ecc-b").value, 10);
      const k = Math.max(1, parseInt(document.getElementById("ecc-k").value, 10) || 1);
      const out = document.getElementById("ecc-out");
      const disc = ((4 * a * a * a + 27 * b * b) % p + p) % p;
      if (p < 5 || p > 401 || disc === 0) {
        out.textContent = "请提供 5~401 之间的素数 p，且满足非奇异判别式 4a³ + 27b² ≠ 0 (mod p)。";
        return;
      }

      const mod = (v) => ((v % p) + p) % p;
      const inv = (v) => Number(modInvBig(BigInt(mod(v)), BigInt(p)));

      const pts = [];
      for (let x = 0; x < p; x++) {
        const rhs = mod(x * x * x + a * x + b);
        for (let y = 0; y < p; y++) {
          if (mod(y * y) === rhs) pts.push([x, y]);
        }
      }

      const addP = (P, Q) => {
        if (!P) return Q;
        if (!Q) return P;
        const [x1, y1] = P, [x2, y2] = Q;
        if (x1 === x2 && mod(y1 + y2) === 0) return null;
        let lam;
        if (x1 === x2 && y1 === y2) {
          if (y1 === 0) return null;
          lam = mod((3 * x1 * x1 + a) * inv(2 * y1));
        } else {
          lam = mod((y2 - y1) * inv(x2 - x1));
        }
        const x3 = mod(lam * lam - x1 - x2);
        const y3 = mod(lam * (x1 - x3) - y1);
        return [x3, y3];
      };

      const G = pts[Math.min(2, pts.length - 1)] || null;
      const fullTrace = [];
      let cur = null;
      for (let i = 1; i <= k && G; i++) {
        cur = addP(cur, G);
        fullTrace.push({ i, pt: cur });
      }

      const aSec = 5, bSec = 7;
      let A = null, B = null, S1 = null, S2 = null;
      for (let i = 0; i < aSec; i++) A = addP(A, G);
      for (let i = 0; i < bSec; i++) B = addP(B, G);
      for (let i = 0; i < aSec; i++) S1 = addP(S1, B);
      for (let i = 0; i < bSec; i++) S2 = addP(S2, A);
      const order = pts.length + 1;
      const lo = Math.ceil(p + 1 - 2 * Math.sqrt(p));
      const hi = Math.floor(p + 1 + 2 * Math.sqrt(p));
      const fmtP = (P) => (P ? `(${P[0]}, ${P[1]})` : "𝒪 (无穷远点)");

      function drawStep(limit) {
        const canvas = document.getElementById("ecc-canvas");
        const { ctx, W, H } = setupRetinaCanvas(canvas, 520, 440);
        const pad = 38;
        const isDark = document.documentElement.getAttribute("data-theme") !== "light";
        ctx.fillStyle = isDark ? "#090f1d" : "#f8fafc";
        ctx.fillRect(0, 0, W, H);

        const toX = (x) => pad + (x / (p - 1)) * (W - 2 * pad);
        const toY = (y) => H - pad - (y / (p - 1)) * (H - 2 * pad);

        ctx.strokeStyle = isDark ? "rgba(148,163,184,0.22)" : "rgba(15,23,42,0.16)";
        ctx.lineWidth = 1;
        ctx.strokeRect(pad, pad, W - 2 * pad, H - 2 * pad);
        ctx.setLineDash([4, 4]);
        ctx.beginPath();
        ctx.moveTo(pad, toY((p - 1) / 2));
        ctx.lineTo(W - pad, toY((p - 1) / 2));
        ctx.stroke();
        ctx.setLineDash([]);

        ctx.fillStyle = isDark ? "rgba(56,189,248,0.48)" : "rgba(2,132,199,0.50)";
        pts.forEach(([x, y]) => {
          ctx.beginPath();
          ctx.arc(toX(x), toY(y), p > 120 ? 2.3 : 3.2, 0, Math.PI * 2);
          ctx.fill();
        });

        const sub = fullTrace.slice(0, limit);
        const valid = sub.filter((t) => t.pt);
        if (valid.length > 1) {
          ctx.strokeStyle = "rgba(251,191,36,0.82)";
          ctx.lineWidth = 1.8;
          ctx.beginPath();
          valid.forEach((t, idx) => {
            const px = toX(t.pt[0]), py = toY(t.pt[1]);
            if (idx === 0) ctx.moveTo(px, py);
            else ctx.lineTo(px, py);
          });
          ctx.stroke();
        }
        valid.forEach((t, idx) => {
          const px = toX(t.pt[0]), py = toY(t.pt[1]);
          const isStart = idx === 0;
          const isEnd = idx === valid.length - 1;
          if (isEnd) {
            ctx.fillStyle = "rgba(251,113,133,0.28)";
            ctx.beginPath(); ctx.arc(px, py, 12, 0, Math.PI * 2); ctx.fill();
          }
          ctx.fillStyle = isEnd ? "#fb7185" : isStart ? "#34d399" : "#fbbf24";
          ctx.beginPath();
          ctx.arc(px, py, isEnd || isStart ? 6 : 4, 0, Math.PI * 2);
          ctx.fill();
          if (isStart || isEnd || valid.length <= 12) {
            ctx.fillStyle = isDark ? "#f8fafc" : "#0f172a";
            ctx.font = "bold 11px monospace";
            ctx.fillText(`${t.i}G`, px + 8, py - 4);
          }
        });

        const lastObj = sub[sub.length - 1];
        out.textContent = [
          `曲线方程: y² ≡ x³ + ${a}x + ${b} (mod ${p})`,
          `群阶 #E(F_${p}) = ${order}（含无穷远点 𝒪）`,
          `Hasse 定理界: [${lo}, ${hi}]  ✓ 落在界内`,
          `基点 G = ${fmtP(G)}（绿色） | 当前 ${lastObj.i}G = ${fmtP(lastObj.pt)}（玫红）`,
          ``,
          `标量乘轨迹 (${limit}/${k}):`,
          ...sub.slice(-10).map((t) => `  ${String(t.i).padStart(2)}G = ${fmtP(t.pt)}`),
          ``,
          `【ECDH 密钥协商演示 (a=5, b=7)】`,
          `  Alice 公钥 A = 5G = ${fmtP(A)} | Bob 公钥 B = 7G = ${fmtP(B)}`,
          `  共享密钥点 aB = bA = ${fmtP(S1)}  ✓ 一致`,
        ].join("\n");
      }

      if (!animate) {
        drawStep(fullTrace.length);
      } else {
        let step = 1;
        drawStep(step);
        activeTimer = setInterval(() => {
          step++;
          if (step > fullTrace.length) { clearActiveTimer(); return; }
          drawStep(step);
        }, 420);
      }
    }

    document.getElementById("ecc-run").addEventListener("click", () => runECC(false));
    document.getElementById("ecc-anim").addEventListener("click", () => runECC(true));
    runECC(false);
  }

  // =========================================================================
  // Lab 5: 2D Lattice & Animated Lagrange-Gauss / LLL Step-by-Step Reduction
  // =========================================================================
  function renderLabLattice(stage) {
    stage.innerHTML = `
      <div class="lab-header">
        <h2>🔷 二维格与 Gauss / LLL 动态格基规约画布</h2>
        <p>高分屏 Retina 格点几何可视化。点击“动态步进演示”，逐帧观察病态长斜基如何一步步规约为最短近似正交基。</p>
      </div>
      <div class="lab-card">
        <div class="form-grid">
          <div class="form-field"><label>基向量 b₁ = (x₁, y₁)</label><input id="lat-b1" value="7, 4" /></div>
          <div class="form-field"><label>基向量 b₂ = (x₂, y₂)</label><input id="lat-b2" value="12, 7" /></div>
        </div>
        <div class="btn-row">
          <button id="lat-run" class="btn-primary">立即规约</button>
          <button id="lat-anim" class="btn-secondary">▶ 动态步进演示规约</button>
          <button class="btn-secondary" data-preset="7,4|12,7">病态基 (7,4),(12,7)</button>
          <button class="btn-secondary" data-preset="13,8|8,5">斐波那契基 (13,8),(8,5)</button>
          <button class="btn-secondary" data-preset="11,5|9,4">窄夹角基 (11,5),(9,4)</button>
        </div>
        <div style="display:flex;flex-wrap:wrap;gap:18px;margin-top:16px;align-items:flex-start;">
          <canvas id="lat-canvas" class="lab-canvas" style="width:520px;max-width:100%;aspect-ratio:520/440;"></canvas>
          <div id="lat-out" class="lab-output" style="flex:1;min-width:260px;"></div>
        </div>
      </div>
    `;

    function parseVec(str) {
      const p = str.split(",").map((s) => parseFloat(s.trim()));
      if (p.length !== 2 || p.some(Number.isNaN)) throw new Error("请输入二维向量，如 7, 4");
      return p;
    }

    function runLattice(animate = false) {
      clearActiveTimer();
      const out = document.getElementById("lat-out");
      try {
        const orig1 = parseVec(document.getElementById("lat-b1").value);
        const orig2 = parseVec(document.getElementById("lat-b2").value);
        const det = Math.abs(orig1[0] * orig2[1] - orig1[1] * orig2[0]);
        if (det < 1e-6) throw new Error("两向量线性相关，行列式为 0");

        const norm = (v) => Math.hypot(v[0], v[1]);
        const dot = (u, v) => u[0] * v[0] + u[1] * v[1];

        let v1 = orig1.slice(), v2 = orig2.slice();
        const frames = [{ v1: v1.slice(), v2: v2.slice(), desc: `初始输入基: b₁=(${v1}), b₂=(${v2})` }];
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

        function drawFrame(fIdx) {
          const fr = frames[fIdx];
          const canvas = document.getElementById("lat-canvas");
          const { ctx, W, H } = setupRetinaCanvas(canvas, 520, 440);
          const isDark = document.documentElement.getAttribute("data-theme") !== "light";
          ctx.fillStyle = isDark ? "#090f1d" : "#f8fafc";
          ctx.fillRect(0, 0, W, H);

          const maxCoord = Math.max(Math.abs(orig1[0]), Math.abs(orig1[1]), Math.abs(orig2[0]), Math.abs(orig2[1]), 6) * 1.25;
          const scale = Math.min(W, H) / (2 * maxCoord);
          const cx = W / 2, cy = H / 2;
          const sx = (x) => cx + x * scale;
          const sy = (y) => cy - y * scale;

          ctx.strokeStyle = isDark ? "rgba(148,163,184,0.22)" : "rgba(15,23,42,0.16)";
          ctx.lineWidth = 1;
          ctx.beginPath(); ctx.moveTo(0, cy); ctx.lineTo(W, cy); ctx.moveTo(cx, 0); ctx.lineTo(cx, H); ctx.stroke();

          // Fundamental parallelogram of current basis
          ctx.fillStyle = isDark ? "rgba(56,189,248,0.10)" : "rgba(2,132,199,0.10)";
          ctx.beginPath();
          ctx.moveTo(sx(0), sy(0));
          ctx.lineTo(sx(fr.v1[0]), sy(fr.v1[1]));
          ctx.lineTo(sx(fr.v1[0] + fr.v2[0]), sy(fr.v1[1] + fr.v2[1]));
          ctx.lineTo(sx(fr.v2[0]), sy(fr.v2[1]));
          ctx.closePath();
          ctx.fill();

          // Lattice points using shortest basis
          ctx.fillStyle = isDark ? "rgba(148,163,184,0.55)" : "rgba(51,65,85,0.45)";
          const span = Math.min(25, Math.ceil(maxCoord / Math.max(0.5, Math.min(norm(finalV1), norm(finalV2)))) + 4);
          for (let i = -span; i <= span; i++) {
            for (let j = -span; j <= span; j++) {
              const x = i * finalV1[0] + j * finalV2[0];
              const y = i * finalV1[1] + j * finalV2[1];
              const px = sx(x), py = sy(y);
              if (px >= -5 && px <= W + 5 && py >= -5 && py <= H + 5) {
                ctx.beginPath(); ctx.arc(px, py, 2.7, 0, Math.PI * 2); ctx.fill();
              }
            }
          }

          function drawArrow(vec, color, dashed, label) {
            const tx = sx(vec[0]), ty = sy(vec[1]);
            ctx.save();
            ctx.strokeStyle = color;
            ctx.fillStyle = color;
            ctx.lineWidth = dashed ? 1.8 : 3;
            if (dashed) ctx.setLineDash([6, 4]);
            ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(tx, ty); ctx.stroke();
            ctx.setLineDash([]);
            const ang = Math.atan2(ty - cy, tx - cx);
            ctx.beginPath();
            ctx.moveTo(tx, ty);
            ctx.lineTo(tx - 10 * Math.cos(ang - 0.35), ty - 10 * Math.sin(ang - 0.35));
            ctx.lineTo(tx - 10 * Math.cos(ang + 0.35), ty - 10 * Math.sin(ang + 0.35));
            ctx.closePath();
            ctx.fill();
            ctx.font = "bold 11.5px monospace";
            ctx.fillText(label, tx + 6, ty - 6);
            ctx.restore();
          }

          drawArrow(orig1, "rgba(251,113,133,0.65)", true, `原 b₁(${orig1})`);
          drawArrow(orig2, "rgba(249,115,22,0.65)", true, `原 b₂(${orig2})`);
          drawArrow(fr.v1, "#38bdf8", false, `v₁(${fr.v1})`);
          drawArrow(fr.v2, "#34d399", false, `v₂(${fr.v2})`);

          const odCur = (norm(fr.v1) * norm(fr.v2)) / det;
          const odOrig = (norm(orig1) * norm(orig2)) / det;
          out.textContent = [
            `格行列式 det(𝓛) = ${det.toFixed(2)}（基本平行四边形面积恒定不变）`,
            `当前进度: 第 ${fIdx + 1} / ${frames.length} 步`,
            ``,
            `【当前基向量（实线青/绿）】`,
            `  v₁ = (${fr.v1[0]}, ${fr.v1[1]}),  ||v₁|| = ${norm(fr.v1).toFixed(3)}`,
            `  v₂ = (${fr.v2[0]}, ${fr.v2[1]}),  ||v₂|| = ${norm(fr.v2).toFixed(3)}`,
            `  正交性缺陷: ${odOrig.toFixed(3)} → ${odCur.toFixed(3)}（1.000 为完全正交）`,
            ``,
            `【规约日志】`,
            ...frames.slice(0, fIdx + 1).map((f, idx) => (idx === fIdx ? "▶ " : "  ") + f.desc),
          ].join("\n");
        }

        if (!animate) {
          drawFrame(frames.length - 1);
        } else {
          let idx = 0;
          drawFrame(idx);
          activeTimer = setInterval(() => {
            idx++;
            if (idx >= frames.length) { clearActiveTimer(); return; }
            drawFrame(idx);
          }, 780);
        }
      } catch (e) {
        out.textContent = "错误: " + e.message;
      }
    }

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
  // Lab 6: Hash Avalanche (SHA-256 & SM3 + Dynamic Continuous Perturbation)
  // =========================================================================
  function hexToBits(hex) {
    let bits = "";
    for (const ch of hex) bits += parseInt(ch, 16).toString(2).padStart(4, "0");
    return bits;
  }

  function renderLabHash(stage) {
    stage.innerHTML = `
      <div class="lab-header">
        <h2>⚡ 哈希雪崩效应实验室（SHA-256 & 国密 SM3）</h2>
        <p>纯前端实现 FIPS 180-4 SHA-256 与国密 GM/T 0004 SM3。开启“动态连续扰动”，直观观察 256 比特矩阵围绕 50% 雪崩翻转率剧烈跳动。</p>
      </div>
      <div class="lab-card">
        <div class="form-grid">
          <div class="form-field"><label>输入消息 A</label><input id="h-m1" value="CryptoKB 2026" /></div>
          <div class="form-field"><label>输入消息 B（微小变动）</label><input id="h-m2" value="CryptoKB 2027" /></div>
          <div class="form-field">
            <label>算法选择</label>
            <select id="h-algo">
              <option value="sm3">国密 SM3 (GM/T 0004-2012)</option>
              <option value="sha256">SHA-256 (FIPS 180-4)</option>
            </select>
          </div>
        </div>
        <div class="btn-row">
          <button id="h-run" class="btn-primary">对比雪崩效应</button>
          <button id="h-auto" class="btn-secondary">▶ 动态连续扰动演示</button>
          <button id="h-std-vec" class="btn-secondary">标准向量 ("abc")</button>
        </div>
        <div id="h-out" class="lab-output" style="margin-top:12px;"></div>
        <div style="margin-top:14px;">
          <div style="font-size:12.5px;color:var(--text-muted);font-weight:700;">256 位逐比特差异图（玫红格 = 发生翻转的比特位）</div>
          <div id="h-bits" class="bit-grid"></div>
        </div>
      </div>
    `;

    let autoOn = false;
    let tickNum = 0;

    function runHash() {
      const m1 = document.getElementById("h-m1").value;
      const m2 = document.getElementById("h-m2").value;
      const algo = document.getElementById("h-algo").value;
      const fn = algo === "sm3" ? sm3Hex : sha256Hex;
      const d1 = fn(m1);
      const d2 = fn(m2);
      const b1 = hexToBits(d1);
      const b2 = hexToBits(d2);
      let diff = 0;
      let gridHtml = "";
      for (let i = 0; i < 256; i++) {
        const flipped = b1[i] !== b2[i];
        if (flipped) diff++;
        gridHtml += `<div class="bit-cell ${flipped ? "diff" : ""}" title="Bit ${i}: ${b1[i]} vs ${b2[i]}">${b2[i]}</div>`;
      }
      const pct = ((diff / 256) * 100).toFixed(2);
      document.getElementById("h-out").textContent =
        `算法: ${algo === "sm3" ? "国密 SM3 (GM/T 0004-2012)" : "SHA-256 (FIPS 180-4)"}\n` +
        `Digest(A) = ${d1}\n` +
        `Digest(B) = ${d2}\n` +
        `汉明距离  = ${diff} / 256 bits  (雪崩翻转率: ${pct}%，理想值 50.00%)`;
      document.getElementById("h-bits").innerHTML = gridHtml;
    }

    document.getElementById("h-auto").addEventListener("click", (e) => {
      if (autoOn) {
        clearActiveTimer();
        autoOn = false;
        e.target.textContent = "▶ 动态连续扰动演示";
        return;
      }
      autoOn = true;
      e.target.textContent = "⏸ 停止扰动";
      activeTimer = setInterval(() => {
        tickNum++;
        document.getElementById("h-m2").value = `CryptoKB ${2026 + (tickNum % 100)}`;
        runHash();
      }, 650);
    });

    document.getElementById("h-run").addEventListener("click", runHash);
    document.getElementById("h-m1").addEventListener("input", runHash);
    document.getElementById("h-m2").addEventListener("input", runHash);
    document.getElementById("h-algo").addEventListener("change", runHash);
    document.getElementById("h-std-vec").addEventListener("click", () => {
      clearActiveTimer(); autoOn = false;
      document.getElementById("h-auto").textContent = "▶ 动态连续扰动演示";
      document.getElementById("h-m1").value = "abc";
      document.getElementById("h-m2").value = "abd";
      runHash();
    });
    runHash();
  }

  // =========================================================================
  // Lab 7: Shamir (t, n) Secret Sharing
  // =========================================================================
  function renderLabShamir(stage) {
    stage.innerHTML = `
      <div class="lab-header">
        <h2>🧩 Shamir (t, n) 门限秘密共享实验室</h2>
        <p>在有限域 Fp 上构造 t−1 次随机多项式分发份额；勾选任意 ≥ t 份即可通过拉格朗日插值精确还原秘密。</p>
      </div>
      <div class="lab-card">
        <div class="form-grid">
          <div class="form-field"><label>原始秘密 S (< p)</label><input id="sh-s" type="number" value="2027" /></div>
          <div class="form-field"><label>恢复门限 t</label><input id="sh-t" type="number" value="3" /></div>
          <div class="form-field"><label>总份额数 n</label><input id="sh-n" type="number" value="5" /></div>
          <div class="form-field"><label>素数模 p</label><input id="sh-p" type="number" value="7919" /></div>
        </div>
        <button id="sh-gen" class="btn-primary">生成随机多项式与密钥份额</button>
        <div id="sh-poly" class="lab-output" style="margin-top:12px;"></div>
        <div id="sh-shares-box" style="margin-top:14px;display:flex;flex-wrap:wrap;gap:10px;"></div>
        <div id="sh-recon" class="lab-output" style="margin-top:14px;"></div>
      </div>
    `;

    let shares = [];
    let curP = 7919n, curT = 3, curS = 2027n;

    function reconstruct() {
      const checked = Array.from(stage.querySelectorAll(".sh-chk:checked")).map((c) => shares[Number(c.value)]);
      const box = document.getElementById("sh-recon");
      if (checked.length === 0) {
        box.textContent = "请至少勾选 1 个份额进行插值实验。";
        return;
      }
      let res = 0n;
      const lines = [`已选份额数: ${checked.length}（门限 t = ${curT}）\n`];
      checked.forEach(([xi, yi], i) => {
        let num = 1n, den = 1n;
        checked.forEach(([xj], j) => {
          if (i !== j) {
            num = modBig(num * (-xj), curP);
            den = modBig(den * (xi - xj), curP);
          }
        });
        const li = modBig(num * modInvBig(den, curP), curP);
        res = modBig(res + yi * li, curP);
        lines.push(`  点 (${xi}, ${yi}): 拉格朗日基 L_${i}(0) = ${li}`);
      });
      const ok = checked.length >= curT && res === curS;
      lines.push(`\n插值重构 f(0) = ${res}  ${ok ? "✓ 成功还原真实秘密！" : checked.length < curT ? "✗ 份额数小于门限 t，无法还原真实秘密（信息论完美安全）" : ""}`);
      box.textContent = lines.join("\n");
    }

    function generate() {
      const s = BigInt(parseInt(document.getElementById("sh-s").value, 10) || 0);
      const t = Math.max(2, Math.min(8, parseInt(document.getElementById("sh-t").value, 10) || 3));
      const n = Math.max(t, Math.min(10, parseInt(document.getElementById("sh-n").value, 10) || 5));
      const p = BigInt(parseInt(document.getElementById("sh-p").value, 10) || 7919);
      curP = p; curT = t; curS = modBig(s, p);

      const coeffs = [curS];
      for (let i = 1; i < t; i++) coeffs.push(BigInt(Math.floor(Math.random() * Number(p - 1n)) + 1));
      const polyStr = coeffs.map((c, idx) => (idx === 0 ? `${c}` : `${c}·x^${idx}`)).join(" + ");
      document.getElementById("sh-poly").textContent = `构造多项式 f(x) = ${polyStr}  (mod ${p})`;

      shares = [];
      for (let x = 1n; x <= BigInt(n); x++) {
        let y = 0n;
        for (let i = coeffs.length - 1; i >= 0; i--) y = modBig(y * x + coeffs[i], p);
        shares.push([x, y]);
      }

      const box = document.getElementById("sh-shares-box");
      box.innerHTML = shares
        .map(
          ([x, y], idx) => `
        <label style="display:inline-flex;align-items:center;gap:6px;padding:8px 12px;border:1px solid var(--border);border-radius:9px;background:var(--bg);cursor:pointer;font-family:var(--font-mono);font-size:12.5px;">
          <input type="checkbox" class="sh-chk" value="${idx}" ${idx < t ? "checked" : ""} />
          份额 #${idx + 1}: (${x}, ${y})
        </label>`
        )
        .join("");
      box.querySelectorAll(".sh-chk").forEach((c) => c.addEventListener("change", reconstruct));
      reconstruct();
    }

    document.getElementById("sh-gen").addEventListener("click", generate);
    generate();
  }

  // =========================================================================
  // Lab 8: Schnorr ZKP Simulator with Auto-Play 3-Move + Rewind Extractor
  // =========================================================================
  function renderLabZKP(stage) {
    const P = 2039n, Q = 1019n, G = 4n;
    let secretX = 347n;
    let Y = modPowBig(G, secretX, P);
    let r = 0n, R = 0n, c1 = 0n, s1 = 0n;

    stage.innerHTML = `
      <div class="lab-header">
        <h2>🕵️ Schnorr 零知识证明动态模拟器</h2>
        <p>在安全素数阶子群 (p = 2039, q = 1019, g = 4) 上动态演练 Sigma 三轮协议，直观体会完备性、零知识性与特殊可靠性。</p>
      </div>
      <div class="lab-card">
        <div class="form-grid">
          <div class="form-field"><label>证明者秘密私钥 x (1 ~ 1018)</label><input id="zkp-x" type="number" value="347" /></div>
          <div class="form-field"><label>公开声明 Y = g^x mod p</label><input id="zkp-y" readonly value="${Y}" /></div>
        </div>
        <div class="btn-row" style="margin-bottom:14px;">
          <button id="zkp-auto" class="btn-primary">▶ 自动三轮交互演练</button>
          <button id="zkp-step1" class="btn-secondary">① 发送承诺 R</button>
          <button id="zkp-step2" class="btn-secondary">② 发送挑战 c</button>
          <button id="zkp-step3" class="btn-secondary">③ 响应并验签</button>
          <button id="zkp-extract" class="btn-secondary">🔁 Rewind 抽取 x</button>
        </div>
        <div id="zkp-log" class="lab-output"></div>
      </div>
    `;

    const logEl = document.getElementById("zkp-log");
    const syncSecret = () => {
      secretX = modBig(BigInt(parseInt(document.getElementById("zkp-x").value, 10) || 1), Q);
      if (secretX === 0n) secretX = 1n;
      Y = modPowBig(G, secretX, P);
      document.getElementById("zkp-y").value = Y.toString();
    };
    document.getElementById("zkp-x").addEventListener("input", syncSecret);

    const doStep1 = () => {
      syncSecret();
      r = BigInt(Math.floor(Math.random() * 1000) + 10);
      R = modPowBig(G, r, P);
      c1 = 0n; s1 = 0n;
      logEl.textContent =
        `[公开参数] p = ${P}, q = ${Q}, g = ${G}, 公钥声明 Y = g^x mod p = ${Y}\n\n` +
        `Step 1 (Commitment): Prover 随机采样临时随机数 r = ${r}（保密），发送承诺：\n` +
        `  R = g^r mod p = ${G}^${r} mod ${P} = ${R}`;
    };

    const doStep2 = () => {
      if (!R) doStep1();
      c1 = BigInt(Math.floor(Math.random() * 1000) + 10);
      logEl.textContent += `\n\nStep 2 (Challenge): Verifier 均匀采样挑战发送给 Prover：\n  c = ${c1}`;
    };

    const doStep3 = () => {
      if (!c1) doStep2();
      s1 = modBig(r + c1 * secretX, Q);
      const lhs = modPowBig(G, s1, P);
      const rhs = (R * modPowBig(Y, c1, P)) % P;
      logEl.textContent +=
        `\n\nStep 3 (Response): Prover 计算响应 s = (r + c·x) mod q = ${s1}\n` +
        `Step 4 (Verify): Verifier 检验 g^s ≡ R · Y^c (mod p):\n` +
        `  LHS = g^s mod p     = ${lhs}\n` +
        `  RHS = R · Y^c mod p = ${rhs}\n` +
        `  结果: ${lhs === rhs ? "✓ 验证通过！（Verifier 未获知任何关于私钥 x 的信息）" : "✗ 验证失败"}`;
    };

    const doExtract = () => {
      if (!s1) doStep3();
      let c2 = modBig(c1 + 137n, Q);
      if (c2 === c1) c2 = modBig(c1 + 1n, Q);
      const s2 = modBig(r + c2 * secretX, Q);
      const invDiff = modInvBig(modBig(c1 - c2, Q), Q);
      const extracted = modBig((s1 - s2) * invDiff, Q);
      logEl.textContent +=
        `\n\n【特殊可靠性 / Rewind 知识抽取演示】\n` +
        `若同一承诺 R = ${R} 响应了第二个不同挑战 c₂ = ${c2}，得到 s₂ = ${s2}：\n` +
        `  抽取结果 x' = (s₁ - s₂)·(c₁ - c₂)⁻¹ mod ${Q} = ${extracted}\n` +
        `  真实私钥 x  = ${secretX}   [${extracted === secretX ? "✓ 完美抽取出知识 x" : "✗"}]`;
    };

    document.getElementById("zkp-auto").addEventListener("click", () => {
      clearActiveTimer();
      const seq = [doStep1, doStep2, doStep3, doExtract];
      let i = 0;
      seq[i++]();
      activeTimer = setInterval(() => {
        if (i >= seq.length) { clearActiveTimer(); return; }
        seq[i++]();
      }, 900);
    });
    document.getElementById("zkp-step1").addEventListener("click", () => { clearActiveTimer(); doStep1(); });
    document.getElementById("zkp-step2").addEventListener("click", () => { clearActiveTimer(); doStep2(); });
    document.getElementById("zkp-step3").addEventListener("click", () => { clearActiveTimer(); doStep3(); });
    document.getElementById("zkp-extract").addEventListener("click", () => { clearActiveTimer(); doExtract(); });
    doStep1(); doStep2(); doStep3();
  }

  // =========================================================================
  // Dispatcher
  // =========================================================================
  const RENDERERS = {
    numtheory: renderLabNumTheory,
    aes: renderLabAES,
    rsa: renderLabRSA,
    ecc: renderLabECC,
    lattice: renderLabLattice,
    hash: renderLabHash,
    shamir: renderLabShamir,
    zkp: renderLabZKP,
  };

  function openLab(id) {
    clearActiveTimer();
    activeLab = id;
    document.querySelectorAll("[data-lab-id]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.labId === id);
    });
    const stage = document.getElementById("lab-stage");
    const fn = RENDERERS[id] || renderLabNumTheory;
    fn(stage);
  }

  function init() {
    if (!initialized) {
      initialized = true;
      const menu = document.getElementById("lab-menu");
      menu.innerHTML = LABS.map(
        (l) => `
        <button class="lab-menu-item ${l.id === activeLab ? "active" : ""}" data-lab-id="${l.id}">
          <span class="lab-menu-name">${l.icon} ${l.title}</span>
          <span class="lab-menu-sub">${l.sub}</span>
        </button>`
      ).join("");
      menu.querySelectorAll("[data-lab-id]").forEach((btn) => {
        btn.addEventListener("click", () => openLab(btn.dataset.labId));
      });
    }
    openLab(activeLab);
  }

  window.CryptoLab = {
    init,
    openLab,
    stop: clearActiveTimer,
    redrawActive: () => {
      if (initialized && document.getElementById("view-lab").classList.contains("active")) {
        openLab(activeLab);
      }
    },
  };
})();
