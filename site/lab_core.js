/**
 * CryptoKB 3.0 — 核心密码学原语库 + 实验室 1~6
 * 包含：数论模运算、AES-128 雪崩扩散、国密 SM4 32 轮 Feistel、SHA-256/SM3 双雪崩仪表盘、RSA-CRT 架构对比、椭圆曲线 Fp 画布
 */
(function () {
  "use strict";

  let activeTimer = null;
  function clearActiveTimer() {
    if (activeTimer) {
      clearInterval(activeTimer);
      clearTimeout(activeTimer);
      activeTimer = null;
    }
  }
  function setActiveTimer(id) {
    clearActiveTimer();
    activeTimer = id;
  }

  function setupRetinaCanvas(canvas, cssW, cssH) {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(cssW * dpr);
    canvas.height = Math.round(cssH * dpr);
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { ctx, W: cssW, H: cssH };
  }

  // =========================================================================
  // Shared BigInt Number Theory & Finite Field Primitives
  // =========================================================================
  function modBig(a, m) { return ((a % m) + m) % m; }

  function extGcdSteps(a, b) {
    const steps = [];
    let oldR = a, r = b, oldS = 1n, s = 0n, oldT = 0n, t = 1n, step = 0;
    steps.push({ step, q: "-", r: oldR, s: oldS, t: oldT });
    while (r !== 0n) {
      const q = oldR / r;
      const nr = oldR - q * r, ns = oldS - q * s, nt = oldT - q * t;
      step++;
      steps.push({ step, q: q.toString(), r, s, t });
      oldR = r; r = nr; oldS = s; s = ns; oldT = t; t = nt;
    }
    if (oldR < 0n) { oldR = -oldR; oldS = -oldS; oldT = -oldT; }
    return { g: oldR, x: oldS, y: oldT, steps };
  }

  function modInvBig(a, m) {
    const { g, x } = extGcdSteps(modBig(a, m), m);
    return g === 1n ? modBig(x, m) : null;
  }

  function modPowBig(base, exp, mod) {
    if (mod === 1n) return 0n;
    let res = 1n, b = modBig(base, mod), e = exp;
    while (e > 0n) {
      if (e & 1n) res = (res * b) % mod;
      b = (b * b) % mod;
      e >>= 1n;
    }
    return res;
  }

  function gfMul(a, b, poly = 0x11B) {
    let p = 0;
    a &= 0xFF; b &= 0xFF;
    const red = poly & 0xFF;
    for (let i = 0; i < 8; i++) {
      if (b & 1) p ^= a;
      const hi = a & 0x80;
      a = (a << 1) & 0xFF;
      if (hi) a ^= red;
      b >>= 1;
    }
    return p;
  }
  function gfInv(a, poly = 0x11B) {
    if ((a & 0xFF) === 0) return 0;
    let res = 1, base = a & 0xFF, e = 254;
    while (e > 0) {
      if (e & 1) res = gfMul(res, base, poly);
      base = gfMul(base, base, poly);
      e >>= 1;
    }
    return res;
  }

  // AES S-Box (FIPS 197)
  const AES_SBOX = new Uint8Array(256);
  for (let x = 0; x < 256; x++) {
    const inv = gfInv(x, 0x11B);
    const rot = (v, n) => ((v << n) | (v >>> (8 - n))) & 0xFF;
    AES_SBOX[x] = inv ^ rot(inv, 1) ^ rot(inv, 2) ^ rot(inv, 3) ^ rot(inv, 4) ^ 0x63;
  }

  // SM4 S-Box (GM/T 0002-2012, algebraic over GF(2^8) mod 0x1F5)
  function sm4Affine(x) {
    let res = 0;
    for (let i = 0; i < 8; i++) {
      const row = ((0xD3 >>> i) | (0xD3 << (8 - i))) & 0xFF;
      let v = row & x, parity = 0;
      while (v) { parity ^= (v & 1); v >>>= 1; }
      res = (res << 1) | parity;
    }
    return res ^ 0xD3;
  }
  const SM4_SBOX = new Uint8Array(256);
  for (let x = 0; x < 256; x++) {
    SM4_SBOX[x] = sm4Affine(gfInv(sm4Affine(x), 0x1F5));
  }

  function hexToBytes(hex, len) {
    const clean = hex.replace(/[^0-9a-fA-F]/g, "").padEnd(len * 2, "0").slice(0, len * 2);
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  function bytesToHex(arr) { return Array.from(arr).map((b) => b.toString(16).padStart(2, "0")).join(""); }
  function hexToBits(hex) {
    let bits = "";
    for (const ch of hex) bits += parseInt(ch, 16).toString(2).padStart(4, "0");
    return bits;
  }
  function u32Hex(v) { return (v >>> 0).toString(16).padStart(8, "0").toUpperCase(); }

  // Pure JS AES-128 Trace (FIPS 197)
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
    rounds.push({ round: 0, endState: cloneM(state), steps: [{ name: "初始状态 State", mat: startState, prev: null }, { name: "AddRoundKey (RK0)", mat: cloneM(state), prev: startState }] });
    for (let r = 1; r <= 10; r++) {
      const st = [];
      let prev = cloneM(state);
      state = subB(state); st.push({ name: "SubBytes (S 盒)", mat: cloneM(state), prev });
      prev = cloneM(state);
      state = shiftR(state); st.push({ name: "ShiftRows (行移位)", mat: cloneM(state), prev });
      if (r < 10) { prev = cloneM(state); state = mixC(state); st.push({ name: "MixColumns (列混合)", mat: cloneM(state), prev }); }
      prev = cloneM(state);
      state = addRK(state, rks[r]); st.push({ name: `AddRoundKey (RK${r})`, mat: cloneM(state), prev });
      rounds.push({ round: r, endState: cloneM(state), steps: st });
    }
    const ct = new Uint8Array(16);
    for (let c = 0; c < 4; c++) for (let r = 0; r < 4; r++) ct[r + 4 * c] = state[r][c];
    return { rounds, ctHex: bytesToHex(ct) };
  }

  // Pure JS SM4 Trace (GM/T 0002-2012)
  function sm4Trace(ptBytes, keyBytes) {
    const rotl32 = (x, n) => (((x << n) | (x >>> (32 - n))) >>> 0);
    const tau = (a) => (
      (SM4_SBOX[(a >>> 24) & 0xFF] << 24) |
      (SM4_SBOX[(a >>> 16) & 0xFF] << 16) |
      (SM4_SBOX[(a >>> 8) & 0xFF] << 8) |
      SM4_SBOX[a & 0xFF]
    ) >>> 0;
    const T = (x) => { const b = tau(x); return (b ^ rotl32(b, 2) ^ rotl32(b, 10) ^ rotl32(b, 18) ^ rotl32(b, 24)) >>> 0; };
    const Tp = (x) => { const b = tau(x); return (b ^ rotl32(b, 13) ^ rotl32(b, 23)) >>> 0; };
    const FK = [0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC];
    const CK = Array.from({ length: 32 }, (_, i) => (
      (((4 * i) * 7 % 256) << 24) | (((4 * i + 1) * 7 % 256) << 16) | (((4 * i + 2) * 7 % 256) << 8) | ((4 * i + 3) * 7 % 256)
    ) >>> 0);
    const dvK = new DataView(keyBytes.buffer, keyBytes.byteOffset, 16);
    const K = [0, 1, 2, 3].map((i) => (dvK.getUint32(i * 4, false) ^ FK[i]) >>> 0);
    const rks = [];
    for (let i = 0; i < 32; i++) {
      const ki = (K[i] ^ Tp((K[i + 1] ^ K[i + 2] ^ K[i + 3] ^ CK[i]) >>> 0)) >>> 0;
      K.push(ki); rks.push(ki);
    }
    const dvP = new DataView(ptBytes.buffer, ptBytes.byteOffset, 16);
    const X = [0, 1, 2, 3].map((i) => dvP.getUint32(i * 4, false));
    const rounds = [{ round: 0, regs: X.slice(0, 4), rk: null, xorIn: null, tauOut: null, tOut: null }];
    for (let i = 0; i < 32; i++) {
      const xorIn = (X[i + 1] ^ X[i + 2] ^ X[i + 3] ^ rks[i]) >>> 0;
      const tauOut = tau(xorIn);
      const tOut = (tauOut ^ rotl32(tauOut, 2) ^ rotl32(tauOut, 10) ^ rotl32(tauOut, 18) ^ rotl32(tauOut, 24)) >>> 0;
      const nextX = (X[i] ^ tOut) >>> 0;
      X.push(nextX);
      rounds.push({ round: i + 1, regs: [X[i + 1], X[i + 2], X[i + 3], nextX], rk: rks[i], xorIn, tauOut, tOut });
    }
    const outBuf = new Uint8Array(16);
    const dvO = new DataView(outBuf.buffer);
    dvO.setUint32(0, X[35], false); dvO.setUint32(4, X[34], false);
    dvO.setUint32(8, X[33], false); dvO.setUint32(12, X[32], false);
    return { rounds, ctHex: bytesToHex(outBuf) };
  }

  // SHA-256 & SM3
  function utf8Bytes(str) { return new TextEncoder().encode(str); }
  function mdPad64(bytes) {
    const bitLen = bytes.length * 8;
    const totalLen = Math.ceil((bytes.length + 9) / 64) * 64;
    const buf = new Uint8Array(totalLen);
    buf.set(bytes); buf[bytes.length] = 0x80;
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
    const rotl = (x, n) => { n &= 31; return n === 0 ? x >>> 0 : (((x << n) | (x >>> (32 - n))) >>> 0); };
    const P0 = (x) => (x ^ rotl(x, 9) ^ rotl(x, 17)) >>> 0;
    const P1 = (x) => (x ^ rotl(x, 15) ^ rotl(x, 23)) >>> 0;
    const V = [0x7380166f,0x4914b2b9,0x172442d7,0xda8a0600,0xa96f30bc,0x163138aa,0xe38dee4d,0xb0fb0e4e];
    const buf = mdPad64(utf8Bytes(str));
    const dv = new DataView(buf.buffer);
    const W = new Uint32Array(68), Wp = new Uint32Array(64);
    for (let off = 0; off < buf.length; off += 64) {
      for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4, false);
      for (let j = 16; j < 68; j++) W[j] = (P1(W[j - 16] ^ W[j - 9] ^ rotl(W[j - 3], 15)) ^ rotl(W[j - 13], 7) ^ W[j - 6]) >>> 0;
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
  // Lab 1: Number Theory (KPI Cards + Glowing Binary Bit Strip + CRT)
  // =========================================================================
  function renderLabNumTheory(stage) {
    stage.innerHTML = `
      <div class="lab-header">
        <h2>🔢 数论与模运算实验室</h2>
        <p>结合 KPI 遥测卡片与发光二进制位条，直观追踪扩展欧几里得、二进制快速模幂与中国剩余定理（CRT）。</p>
      </div>
      <div class="lab-card">
        <h3>1. 扩展欧几里得与模逆元求解</h3>
        <div class="form-grid">
          <div class="form-field"><label>整数 a</label><input id="nt-a" value="17" /></div>
          <div class="form-field"><label>模数 b</label><input id="nt-b" value="3120" /></div>
        </div>
        <button id="nt-gcd-btn" class="btn-primary">求解 gcd(a, b) 与模逆</button>
        <div id="nt-gcd-kpi" class="kpi-grid"></div>
        <div id="nt-gcd-out" class="lab-output"></div>
      </div>
      <div class="lab-card">
        <h3>2. 二进制平方-乘快速模幂 (base^exp mod m)</h3>
        <div class="form-grid">
          <div class="form-field"><label>底数 base</label><input id="nt-base" value="7" /></div>
          <div class="form-field"><label>指数 exp</label><input id="nt-exp" value="560" /></div>
          <div class="form-field"><label>模数 m</label><input id="nt-mod" value="561" /></div>
        </div>
        <div class="btn-row">
          <button id="nt-pow-btn" class="btn-primary">立即计算</button>
          <button id="nt-pow-anim" class="btn-secondary">▶ 动态逐位点亮演练</button>
        </div>
        <div id="nt-bit-strip" class="bit-strip"></div>
        <div id="nt-pow-out" class="lab-output"></div>
      </div>
      <div class="lab-card">
        <h3>3. 中国剩余定理 (CRT) 同余方程组</h3>
        <div class="form-grid">
          <div class="form-field"><label>余数 r_i（逗号分隔）</label><input id="nt-rems" value="2, 3, 2" /></div>
          <div class="form-field"><label>互素模数 m_i（逗号分隔）</label><input id="nt-mods" value="3, 5, 7" /></div>
        </div>
        <button id="nt-crt-btn" class="btn-primary">求解同余方程组</button>
        <div id="nt-crt-kpi" class="kpi-grid"></div>
        <div id="nt-crt-out" class="lab-output"></div>
      </div>
    `;

    const runGcd = () => {
      try {
        const a = BigInt(document.getElementById("nt-a").value.trim());
        const b = BigInt(document.getElementById("nt-b").value.trim());
        const { g, x, y, steps } = extGcdSteps(a, b);
        const inv = g === 1n && b > 0n ? modBig(x, b) : null;
        document.getElementById("nt-gcd-kpi").innerHTML = `
          <div class="kpi-box"><span class="kpi-label">最大公约数 gcd</span><span class="kpi-value ${g === 1n ? "ok" : "warn"}">${g}</span></div>
          <div class="kpi-box"><span class="kpi-label">模逆元 a⁻¹ mod b</span><span class="kpi-value accent">${inv !== null ? inv : "不存在"}</span></div>
          <div class="kpi-box"><span class="kpi-label">贝祖系数 (x, y)</span><span class="kpi-value">(${x}, ${y})</span></div>
          <div class="kpi-box"><span class="kpi-label">欧几里得迭代步数</span><span class="kpi-value">${steps.length - 1} 步</span></div>
        `;
        const lines = [`贝祖恒等式: (${a})×(${x}) + (${b})×(${y}) = ${g}`, "", "迭代过程 (step | q | r | s | t):"];
        steps.forEach((st) => lines.push(`  #${String(st.step).padEnd(2)} | q=${String(st.q).padEnd(6)} | r=${String(st.r).padEnd(8)} | s=${String(st.s).padEnd(8)} | t=${st.t}`));
        document.getElementById("nt-gcd-out").textContent = lines.join("\n");
      } catch (e) { document.getElementById("nt-gcd-out").textContent = "错误: " + e.message; }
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
          if (bits[i] === "1") { res = (sq * modBig(base, mod)) % mod; steps.push(`bit[${i}]=1 → 平方=${sq}，再乘 ${base} mod ${mod} = ${res}`); }
          else { res = sq; steps.push(`bit[${i}]=0 → 平方 = ${res}`); }
        }
        const stripEl = document.getElementById("nt-bit-strip");
        const outEl = document.getElementById("nt-pow-out");
        const drawStep = (upto) => {
          stripEl.innerHTML = bits.split("").map((b, i) => {
            const cls = i === upto - 1 ? "cur" : i < upto ? "done" : "";
            return `<div class="bit-tile ${cls}"><span class="bit-tile-b">${b}</span><span class="bit-tile-i">b${i}</span></div>`;
          }).join("");
          outEl.textContent = steps.slice(0, upto).map((s, k) => (k === upto - 1 ? "▶ " : "  ") + s).join("\n") +
            (upto >= steps.length ? `\n\n✓ 完成：${base}^${exp} mod ${mod} = ${res}` : "");
        };
        if (!animate) { drawStep(steps.length); return; }
        let idx = 1; drawStep(idx);
        setActiveTimer(setInterval(() => {
          idx++;
          if (idx > steps.length) { clearActiveTimer(); return; }
          drawStep(idx);
        }, 420));
      } catch (e) { document.getElementById("nt-pow-out").textContent = "错误: " + e.message; }
    };

    const runCrt = () => {
      try {
        const rs = document.getElementById("nt-rems").value.split(",").map((s) => BigInt(s.trim()));
        const ms = document.getElementById("nt-mods").value.split(",").map((s) => BigInt(s.trim()));
        if (rs.length !== ms.length || !rs.length) throw new Error("长度需一致且非空");
        const M = ms.reduce((acc, v) => acc * v, 1n);
        let sum = 0n;
        const lines = [];
        for (let i = 0; i < ms.length; i++) {
          const Mi = M / ms[i], yi = modInvBig(Mi, ms[i]);
          if (yi === null) throw new Error(`模数 ${ms[i]} 与其余模数不互素`);
          const term = modBig(rs[i] * Mi * yi, M);
          sum = (sum + term) % M;
          lines.push(`方程 ${i + 1}: x ≡ ${rs[i]} (mod ${ms[i]})  ⇒  M_${i + 1}=${Mi}, y_${i + 1}=${yi}, 累加项=${term}`);
        }
        document.getElementById("nt-crt-kpi").innerHTML = `
          <div class="kpi-box"><span class="kpi-label">唯一最小非负解 x</span><span class="kpi-value ok">${sum}</span></div>
          <div class="kpi-box"><span class="kpi-label">联合周期模数 M</span><span class="kpi-value accent">${M}</span></div>
          <div class="kpi-box"><span class="kpi-label">方程个数</span><span class="kpi-value">${ms.length} 组</span></div>
        `;
        document.getElementById("nt-crt-out").textContent = lines.join("\n");
      } catch (e) { document.getElementById("nt-crt-out").textContent = "错误: " + e.message; }
    };

    document.getElementById("nt-gcd-btn").addEventListener("click", runGcd);
    document.getElementById("nt-pow-btn").addEventListener("click", () => runPow(false));
    document.getElementById("nt-pow-anim").addEventListener("click", () => runPow(true));
    document.getElementById("nt-crt-btn").addEventListener("click", runCrt);
    runGcd(); runPow(false); runCrt();
  }

  // =========================================================================
  // Lab 2: AES-128 Dual-Mode (Single Round Trace & 1-Bit Avalanche Comparator)
  // =========================================================================
  function renderMatrixHTML(mat, compareMat, diffClass = "changed") {
    let cells = "";
    for (let r = 0; r < 4; r++) {
      for (let c = 0; c < 4; c++) {
        const diff = compareMat && compareMat[r][c] !== mat[r][c];
        const v = mat[r][c];
        cells += `<div class="matrix-cell ${diff ? diffClass : ""}" title="Row ${r}, Col ${c} · Dec=${v} · Bin=${v.toString(2).padStart(8, "0")}">${v.toString(16).padStart(2, "0").toUpperCase()}</div>`;
      }
    }
    return `<div class="matrix-grid">${cells}</div>`;
  }

  function renderLabAES(stage) {
    stage.innerHTML = `
      <div class="lab-header">
        <h2>🧊 AES-128 与 GF(2⁸) 雪崩扩散实验室</h2>
        <p>内置 NIST FIPS 197 标准向量。支持在「单明文轮内四步追踪」与「明文翻转 1 比特双矩阵雪崩对比」间一键切换。</p>
      </div>
      <div class="lab-card">
        <div class="seg-switch">
          <button class="seg-btn active" data-aes-mode="single">单明文四步轮追踪</button>
          <button class="seg-btn" data-aes-mode="avalanche">🔥 1-bit 翻转双矩阵雪崩对比</button>
        </div>
        <div class="form-grid">
          <div class="form-field"><label>128-bit 明文 (Hex)</label><input id="aes-pt" value="3243f6a8885a308d313198a2e0370734" /></div>
          <div class="form-field"><label>128-bit 密钥 (Hex)</label><input id="aes-key" value="2b7e151628aed2a6abf7158809cf4f3c" /></div>
        </div>
        <div class="btn-row">
          <button id="aes-run" class="btn-primary">重新计算</button>
          <button id="aes-play" class="btn-secondary">▶ 自动播放 (Round 0→10)</button>
        </div>
        <div id="aes-kpi" class="kpi-grid"></div>
        <div class="slider-row">
          <label for="aes-slider">轮次进度轴</label>
          <input id="aes-slider" type="range" min="0" max="10" value="1" />
          <span id="aes-slider-val" class="slider-val">Round 1 / 10</span>
        </div>
        <div id="aes-avalanche-gauge"></div>
        <div id="aes-steps-view" class="aes-steps-row"></div>
      </div>
      <div class="lab-card">
        <h3>有限域 GF(2⁸) = F₂[x]/(x⁸+x⁴+x³+x+1) 快速算术器</h3>
        <div class="form-grid">
          <div class="form-field"><label>字节 a (Hex)</label><input id="gf-a" value="57" /></div>
          <div class="form-field"><label>字节 b (Hex)</label><input id="gf-b" value="83" /></div>
        </div>
        <button id="gf-run" class="btn-secondary">计算 GF(2⁸) 运算与 AES S 盒</button>
        <div id="gf-kpi" class="kpi-grid" style="margin-top:12px;"></div>
      </div>
    `;

    let mode = "single", traceA = null, traceB = null, selectedRound = 1, playing = false;

    function stopPlay() {
      clearActiveTimer(); playing = false;
      const b = document.getElementById("aes-play");
      if (b) b.textContent = "▶ 自动播放 (Round 0→10)";
    }

    function countMatrixBitDiff(m1, m2) {
      let bytes = 0, bits = 0;
      for (let r = 0; r < 4; r++) for (let c = 0; c < 4; c++) {
        const x = m1[r][c] ^ m2[r][c];
        if (x) { bytes++; let v = x; while (v) { bits += v & 1; v >>>= 1; } }
      }
      return { bytes, bits };
    }

    function drawRound() {
      document.getElementById("aes-slider").value = selectedRound;
      document.getElementById("aes-slider-val").textContent = `Round ${selectedRound} / 10`;
      const gaugeBox = document.getElementById("aes-avalanche-gauge");
      const view = document.getElementById("aes-steps-view");

      if (mode === "single") {
        gaugeBox.innerHTML = "";
        const rObj = traceA.rounds[selectedRound];
        view.innerHTML = rObj.steps.map((st) => `
          <div class="aes-step-box">
            <div class="aes-step-title">${st.name}</div>
            ${renderMatrixHTML(st.mat, st.prev, "changed")}
          </div>`).join("");
      } else {
        const mA = traceA.rounds[selectedRound].endState;
        const mB = traceB.rounds[selectedRound].endState;
        const { bytes, bits } = countMatrixBitDiff(mA, mB);
        const pct = ((bits / 128) * 100).toFixed(1);
        gaugeBox.innerHTML = `
          <div class="gauge-wrap">
            <div class="gauge-head">
              <span>Round ${selectedRound} 扩散统计：差异字节 ${bytes}/16 · 差异比特 ${bits}/128 (${pct}%)</span>
              <span style="color:var(--amber);">理想雪崩线 50%</span>
            </div>
            <div class="gauge-track"><div class="gauge-marker"></div><div class="gauge-fill" style="width:${pct}%;"></div></div>
          </div>`;
        view.innerHTML = `
          <div class="aes-step-box"><div class="aes-step-title">原始明文 Round ${selectedRound} 状态</div>${renderMatrixHTML(mA, null)}</div>
          <div class="aes-step-box"><div class="aes-step-title">翻转最低 1-bit 后 Round ${selectedRound}（玫红 = 扩散受影响字节）</div>${renderMatrixHTML(mB, mA, "diff-rose")}</div>
        `;
      }
    }

    function compute() {
      stopPlay();
      const ptA = hexToBytes(document.getElementById("aes-pt").value, 16);
      const ptB = ptA.slice(); ptB[15] ^= 0x01; // Flip 1 bit!
      const key = hexToBytes(document.getElementById("aes-key").value, 16);
      traceA = aes128Trace(ptA, key);
      traceB = aes128Trace(ptB, key);
      const okNist = traceA.ctHex === "3925841d02dc09fbdc118597196a0b32";
      document.getElementById("aes-kpi").innerHTML = `
        <div class="kpi-box"><span class="kpi-label">最终 128-bit 密文</span><span class="kpi-value accent" style="font-size:13px;">${traceA.ctHex}</span></div>
        <div class="kpi-box"><span class="kpi-label">NIST FIPS 197 向量校验</span><span class="kpi-value ${okNist ? "ok" : "warn"}">${okNist ? "✓ 官方标准一致" : "自定义输入"}</span></div>
      `;
      drawRound();
    }

    stage.querySelectorAll("[data-aes-mode]").forEach((btn) => {
      btn.addEventListener("click", () => {
        mode = btn.dataset.aesMode;
        stage.querySelectorAll("[data-aes-mode]").forEach((b) => b.classList.toggle("active", b === btn));
        drawRound();
      });
    });
    document.getElementById("aes-slider").addEventListener("input", (e) => { stopPlay(); selectedRound = Number(e.target.value); drawRound(); });
    document.getElementById("aes-run").addEventListener("click", compute);
    document.getElementById("aes-play").addEventListener("click", () => {
      if (playing) { stopPlay(); return; }
      playing = true; selectedRound = 0; drawRound();
      document.getElementById("aes-play").textContent = "⏸ 暂停播放";
      setActiveTimer(setInterval(() => { selectedRound = (selectedRound + 1) % 11; drawRound(); }, 850));
    });

    const runGF = () => {
      const a = parseInt(document.getElementById("gf-a").value.trim(), 16) & 0xFF;
      const b = parseInt(document.getElementById("gf-b").value.trim(), 16) & 0xFF;
      const hx = (v) => "0x" + v.toString(16).padStart(2, "0").toUpperCase();
      document.getElementById("gf-kpi").innerHTML = `
        <div class="kpi-box"><span class="kpi-label">域加法 a ⊕ b</span><span class="kpi-value">${hx(a ^ b)}</span></div>
        <div class="kpi-box"><span class="kpi-label">域乘法 a • b (mod 0x11B)</span><span class="kpi-value accent">${hx(gfMul(a, b))}</span></div>
        <div class="kpi-box"><span class="kpi-label">乘法逆元 a⁻¹</span><span class="kpi-value ok">${hx(gfInv(a))}</span></div>
        <div class="kpi-box"><span class="kpi-label">AES S-Box[a]</span><span class="kpi-value warn">${hx(AES_SBOX[a])}</span></div>
      `;
    };
    document.getElementById("gf-run").addEventListener("click", runGF);
    compute(); runGF();
  }

  // =========================================================================
  // Lab 3 (NEW!): 国密 SM4 32 轮非平衡 Feistel 动态实验室 (GM/T 0002-2012)
  // =========================================================================
  function renderLabSM4(stage) {
    stage.innerHTML = `
      <div class="lab-header">
        <h2>🏮 国密 SM4 32 轮非平衡 Feistel 动态实验室</h2>
        <p>内置国家商用密码标准 GM/T 0002-2012 官方测试向量，动态可视化 4 个 32 位寄存器与合成轮函数 T(·) = L(τ(·)) 的 32 轮演化。</p>
      </div>
      <div class="lab-card">
        <div class="form-grid">
          <div class="form-field"><label>128-bit 明文 (Hex)</label><input id="sm4-pt" value="0123456789abcdeffedcba9876543210" /></div>
          <div class="form-field"><label>128-bit 主密钥 (Hex)</label><input id="sm4-key" value="0123456789abcdeffedcba9876543210" /></div>
        </div>
        <div class="btn-row">
          <button id="sm4-run" class="btn-primary">执行 SM4 加密追踪</button>
          <button id="sm4-play" class="btn-secondary">▶ 自动播放 32 轮迭代</button>
        </div>
        <div id="sm4-kpi" class="kpi-grid"></div>
        <div class="slider-row">
          <label for="sm4-slider">Feistel 迭代轮次</label>
          <input id="sm4-slider" type="range" min="0" max="32" value="1" />
          <span id="sm4-slider-val" class="slider-val">Round 1 / 32</span>
        </div>
        <div id="sm4-regs" class="feistel-row"></div>
        <div id="sm4-detail" class="lab-output"></div>
      </div>
    `;

    let trace = null, rnd = 1, playing = false;
    function stopPlay() {
      clearActiveTimer(); playing = false;
      const b = document.getElementById("sm4-play");
      if (b) b.textContent = "▶ 自动播放 32 轮迭代";
    }

    function draw() {
      document.getElementById("sm4-slider").value = rnd;
      document.getElementById("sm4-slider-val").textContent = `Round ${rnd} / 32`;
      const r = trace.rounds[rnd];
      document.getElementById("sm4-regs").innerHTML = r.regs.map((val, idx) => `
        <div class="reg-card ${rnd > 0 && idx === 3 ? "active-reg" : ""}">
          <div class="reg-name">X[${rnd + idx}] ${rnd > 0 && idx === 3 ? "(本轮新生成)" : ""}</div>
          <div class="reg-hex">0x${u32Hex(val)}</div>
        </div>`).join("");

      const det = document.getElementById("sm4-detail");
      if (rnd === 0) {
        det.textContent = "初始状态：将 128 位明文按大端切分为 4 个 32 位字 (X[0], X[1], X[2], X[3])。\n拖动滑块或点击“自动播放”观察全部 32 轮非平衡 Feistel 递推：X[i+4] = X[i] ⊕ T(X[i+1] ⊕ X[i+2] ⊕ X[i+3] ⊕ rk[i])。";
      } else {
        det.textContent = [
          `【第 ${rnd} 轮轮函数内部细节】`,
          `  轮密钥 rk[${rnd - 1}]         = 0x${u32Hex(r.rk)}`,
          `  异或输入 X₁⊕X₂⊕X₃⊕rk = 0x${u32Hex(r.xorIn)}`,
          `  非线性 τ(·) 4×S盒替换 = 0x${u32Hex(r.tauOut)}`,
          `  线性扩散 L(B)         = 0x${u32Hex(r.tOut)}   (B ⊕ B<<<2 ⊕ B<<<10 ⊕ B<<<18 ⊕ B<<<24)`,
          `  新分支字 X[${rnd + 3}]        = 0x${u32Hex(r.regs[3])}`,
          rnd === 32 ? `\n✓ 第 32 轮结束！执行反序变换 (X[35], X[34], X[33], X[32]) 输出最终密文：${trace.ctHex}` : "",
        ].filter(Boolean).join("\n");
      }
    }

    function compute() {
      stopPlay();
      const pt = hexToBytes(document.getElementById("sm4-pt").value, 16);
      const key = hexToBytes(document.getElementById("sm4-key").value, 16);
      trace = sm4Trace(pt, key);
      const okGmt = trace.ctHex === "681edf34d206965e86b3e94f536e4246";
      document.getElementById("sm4-kpi").innerHTML = `
        <div class="kpi-box"><span class="kpi-label">SM4 最终密文 (反序后)</span><span class="kpi-value accent" style="font-size:13px;">${trace.ctHex}</span></div>
        <div class="kpi-box"><span class="kpi-label">国密 GM/T 0002-2012 校验</span><span class="kpi-value ${okGmt ? "ok" : "warn"}">${okGmt ? "✓ 官方标准一致" : "自定义输入"}</span></div>
        <div class="kpi-box"><span class="kpi-label">S 盒代数构造域</span><span class="kpi-value">GF(2⁸) / 0x1F5</span></div>
      `;
      draw();
    }

    document.getElementById("sm4-run").addEventListener("click", compute);
    document.getElementById("sm4-slider").addEventListener("input", (e) => { stopPlay(); rnd = Number(e.target.value); draw(); });
    document.getElementById("sm4-play").addEventListener("click", () => {
      if (playing) { stopPlay(); return; }
      playing = true; rnd = 0; draw();
      document.getElementById("sm4-play").textContent = "⏸ 暂停播放";
      setActiveTimer(setInterval(() => {
        rnd++;
        if (rnd > 32) { stopPlay(); return; }
        draw();
      }, 360));
    });
    compute();
  }

  // =========================================================================
  // Lab 4: Hash Avalanche Dashboard (Dual SHA-256 & SM3 + 50% Visual Gauge)
  // =========================================================================
  function renderLabHash(stage) {
    stage.innerHTML = `
      <div class="lab-header">
        <h2>⚡ 哈希雪崩实验室（SHA-256 & 国密 SM3）</h2>
        <p>同时测算国际标准 SHA-256 与国密 SM3 的雪崩效应，配备 50% 目标仪表盘与 256 比特逐位发光差异矩阵。</p>
      </div>
      <div class="lab-card">
        <div class="form-grid">
          <div class="form-field"><label>输入消息 A</label><input id="h-m1" value="CryptoKB 2026" /></div>
          <div class="form-field"><label>输入消息 B（仅差 1 字符）</label><input id="h-m2" value="CryptoKB 2027" /></div>
          <div class="form-field">
            <label>矩阵显示算法</label>
            <select id="h-algo">
              <option value="sm3">国密 SM3 (GM/T 0004-2012)</option>
              <option value="sha256">SHA-256 (FIPS 180-4)</option>
            </select>
          </div>
        </div>
        <div class="btn-row">
          <button id="h-run" class="btn-primary">即时对比</button>
          <button id="h-auto" class="btn-secondary">▶ 动态连续扰动演示</button>
          <button id="h-std-vec" class="btn-secondary">标准向量 ("abc")</button>
        </div>
        <div id="h-kpi" class="kpi-grid"></div>
        <div id="h-gauge"></div>
        <div id="h-out" class="lab-output"></div>
        <div style="margin-top:14px;">
          <div style="font-size:12.5px;color:var(--text-muted);font-weight:700;">256 位逐比特差异矩阵（玫红发光格 = 翻转比特）</div>
          <div id="h-bits" class="bit-grid"></div>
        </div>
      </div>
    `;

    let autoOn = false, tickNum = 0;

    function runHash() {
      const m1 = document.getElementById("h-m1").value;
      const m2 = document.getElementById("h-m2").value;
      const algo = document.getElementById("h-algo").value;
      const sm3A = sm3Hex(m1), sm3B = sm3Hex(m2);
      const shaA = sha256Hex(m1), shaB = sha256Hex(m2);
      const d1 = algo === "sm3" ? sm3A : shaA;
      const d2 = algo === "sm3" ? sm3B : shaB;
      const b1 = hexToBits(d1), b2 = hexToBits(d2);
      let diff = 0, gridHtml = "";
      for (let i = 0; i < 256; i++) {
        const fl = b1[i] !== b2[i];
        if (fl) diff++;
        gridHtml += `<div class="bit-cell ${fl ? "diff" : ""}" title="Bit ${i}">${b2[i]}</div>`;
      }
      const otherB1 = hexToBits(algo === "sm3" ? shaA : sm3A);
      const otherB2 = hexToBits(algo === "sm3" ? shaB : sm3B);
      let otherDiff = 0;
      for (let i = 0; i < 256; i++) if (otherB1[i] !== otherB2[i]) otherDiff++;

      const pct = ((diff / 256) * 100).toFixed(2);
      const idealOk = Math.abs(diff - 128) <= 24;
      document.getElementById("h-kpi").innerHTML = `
        <div class="kpi-box"><span class="kpi-label">${algo === "sm3" ? "SM3" : "SHA-256"} 汉明距离</span><span class="kpi-value accent">${diff} / 256 bits</span></div>
        <div class="kpi-box"><span class="kpi-label">雪崩翻转率</span><span class="kpi-value ${idealOk ? "ok" : "warn"}">${pct}%</span></div>
        <div class="kpi-box"><span class="kpi-label">${algo === "sm3" ? "SHA-256" : "SM3"} 同期雪崩</span><span class="kpi-value">${((otherDiff / 256) * 100).toFixed(2)}%</span></div>
        <div class="kpi-box"><span class="kpi-label">理想随机期望</span><span class="kpi-value">128 bits (50%)</span></div>
      `;
      document.getElementById("h-gauge").innerHTML = `
        <div class="gauge-wrap">
          <div class="gauge-head"><span>比特翻转比例仪</span><span style="color:var(--amber);">▲ 50% 理论严格雪崩线</span></div>
          <div class="gauge-track"><div class="gauge-marker"></div><div class="gauge-fill" style="width:${pct}%;"></div></div>
        </div>`;
      document.getElementById("h-out").textContent =
        `SM3(A)     = ${sm3A}\nSM3(B)     = ${sm3B}\nSHA-256(A) = ${shaA}\nSHA-256(B) = ${shaB}`;
      document.getElementById("h-bits").innerHTML = gridHtml;
    }

    document.getElementById("h-auto").addEventListener("click", (e) => {
      if (autoOn) { clearActiveTimer(); autoOn = false; e.target.textContent = "▶ 动态连续扰动演示"; return; }
      autoOn = true; e.target.textContent = "⏸ 停止扰动";
      setActiveTimer(setInterval(() => { tickNum++; document.getElementById("h-m2").value = `CryptoKB ${2026 + (tickNum % 100)}`; runHash(); }, 600));
    });
    document.getElementById("h-run").addEventListener("click", runHash);
    document.getElementById("h-m1").addEventListener("input", runHash);
    document.getElementById("h-m2").addEventListener("input", runHash);
    document.getElementById("h-algo").addEventListener("change", runHash);
    document.getElementById("h-std-vec").addEventListener("click", () => {
      clearActiveTimer(); autoOn = false; document.getElementById("h-auto").textContent = "▶ 动态连续扰动演示";
      document.getElementById("h-m1").value = "abc"; document.getElementById("h-m2").value = "abd"; runHash();
    });
    runHash();
  }

  // =========================================================================
  // Lab 5: RSA & CRT Visual Split-Branch Pipeline
  // =========================================================================
  function renderLabRSA(stage) {
    stage.innerHTML = `
      <div class="lab-header">
        <h2>🔑 RSA 全流程与 CRT 加速对比实验室</h2>
        <p>可视化呈现直接模幂解密与 Garner 中国剩余定理并行分支（$c^{d_p}\bmod p$ 与 $c^{d_q}\bmod q$）约 4 倍加速架构。</p>
      </div>
      <div class="lab-card">
        <div class="form-grid">
          <div class="form-field"><label>素数 p</label><input id="rsa-p" value="1000000007" /></div>
          <div class="form-field"><label>素数 q</label><input id="rsa-q" value="1000000009" /></div>
          <div class="form-field"><label>公钥指数 e</label><input id="rsa-e" value="65537" /></div>
          <div class="form-field"><label>明文整数 m (0 ≤ m < N)</label><input id="rsa-m" value="20261229" /></div>
        </div>
        <div class="btn-row">
          <button id="rsa-run" class="btn-primary">执行加解密与 CRT 验证</button>
          <button id="rsa-rand" class="btn-secondary">🎲 随机换一组演示明文</button>
        </div>
        <div id="rsa-kpi" class="kpi-grid"></div>
        <div id="rsa-flow" class="flow-diagram"></div>
        <div id="rsa-out" class="lab-output"></div>
      </div>
    `;

    const runRSA = () => {
      try {
        const p = BigInt(document.getElementById("rsa-p").value.trim());
        const q = BigInt(document.getElementById("rsa-q").value.trim());
        const e = BigInt(document.getElementById("rsa-e").value.trim());
        const m = BigInt(document.getElementById("rsa-m").value.trim());
        const n = p * q, phi = (p - 1n) * (q - 1n), d = modInvBig(e, phi);
        if (d === null) throw new Error("gcd(e, φ(N)) ≠ 1");
        if (m < 0n || m >= n) throw new Error("需满足 0 ≤ m < N");
        const dp = d % (p - 1n), dq = d % (q - 1n), qInv = modInvBig(q, p);
        const c = modPowBig(m, e, n);
        const mDirect = modPowBig(c, d, n);
        const m1 = modPowBig(c, dp, p), m2 = modPowBig(c, dq, q);
        const h = modBig(qInv * (m1 - m2), p), mCrt = m2 + h * q;
        const sig = modPowBig(m, d, n), ver = modPowBig(sig, e, n);

        document.getElementById("rsa-kpi").innerHTML = `
          <div class="kpi-box"><span class="kpi-label">模数 N 位长</span><span class="kpi-value accent">${n.toString(2).length} bits</span></div>
          <div class="kpi-box"><span class="kpi-label">CRT 理论加速比</span><span class="kpi-value ok">~4.0×</span></div>
          <div class="kpi-box"><span class="kpi-label">加解密往返校验</span><span class="kpi-value ${mCrt === m ? "ok" : "bad"}">${mCrt === m ? "✓ 完全一致" : "✗ 失败"}</span></div>
          <div class="kpi-box"><span class="kpi-label">签名验签校验</span><span class="kpi-value ${ver === m ? "ok" : "bad"}">${ver === m ? "✓ 验签通过" : "✗ 失败"}</span></div>
        `;
        document.getElementById("rsa-flow").innerHTML = `
          <div class="actor-box">
            <div class="actor-head">🔐 发送方 / 公钥加密</div>
            <div class="actor-sub">m = ${m}</div>
            <div class="actor-sub">e = ${e}</div>
            <div class="actor-sub">c = m^e mod N</div>
          </div>
          <div class="msg-lane">
            <div class="msg-arrow lit">密文 c = ${c} →</div>
            <div class="msg-arrow lit-warn">CRT 分支 1: m₁ = c^{d_p} mod p = ${m1}</div>
            <div class="msg-arrow lit-warn">CRT 分支 2: m₂ = c^{d_q} mod q = ${m2}</div>
            <div class="msg-arrow lit-ok">Garner 合并: m₂ + h·q = ${mCrt} ✓</div>
          </div>
          <div class="actor-box">
            <div class="actor-head">🗝️ 接收方 / 私钥 CRT</div>
            <div class="actor-sub">d_p = ${dp}</div>
            <div class="actor-sub">d_q = ${dq}</div>
            <div class="actor-sub">q⁻¹ mod p = ${qInv}</div>
          </div>
        `;
        document.getElementById("rsa-out").textContent =
          `N = ${n}\nφ(N) = ${phi}\nd = ${d}\n直接模幂 c^d mod N = ${mDirect}  |  Garner CRT = ${mCrt}\n签名 σ = m^d mod N = ${sig}  |  验签 σ^e mod N = ${ver}`;
      } catch (err) { document.getElementById("rsa-out").textContent = "错误: " + err.message; }
    };
    document.getElementById("rsa-run").addEventListener("click", runRSA);
    document.getElementById("rsa-rand").addEventListener("click", () => {
      document.getElementById("rsa-m").value = String(Math.floor(10000000 + Math.random() * 89999999));
      runRSA();
    });
    runRSA();
  }

  // =========================================================================
  // Lab 6: Elliptic Curve over F_p (Retina Canvas + Hasse Gauge + ECDH Card)
  // =========================================================================
  function renderLabECC(stage) {
    stage.innerHTML = `
      <div class="lab-header">
        <h2>📈 有限域椭圆曲线 E(Fp): y² ≡ x³ + ax + b (mod p)</h2>
        <p>Retina 高清点阵画布 + Hasse 定理阶界标尺 + 动态标量乘轨迹 G → kG + 双端 ECDH 协商可视化。</p>
      </div>
      <div class="lab-card">
        <div class="form-grid">
          <div class="form-field"><label>素数模 p (17~199)</label><input id="ecc-p" type="number" value="97" /></div>
          <div class="form-field"><label>系数 a</label><input id="ecc-a" type="number" value="2" /></div>
          <div class="form-field"><label>系数 b</label><input id="ecc-b" type="number" value="3" /></div>
          <div class="form-field"><label>标量乘倍数 k</label><input id="ecc-k" type="number" value="14" /></div>
        </div>
        <div class="btn-row">
          <button id="ecc-run" class="btn-primary">立即绘制</button>
          <button id="ecc-anim" class="btn-secondary">▶ 动态逐跳演示 G → kG</button>
        </div>
        <div id="ecc-kpi" class="kpi-grid"></div>
        <div id="ecc-hasse"></div>
        <div style="display:flex;flex-wrap:wrap;gap:18px;margin-top:14px;align-items:flex-start;">
          <canvas id="ecc-canvas" class="lab-canvas" style="width:520px;max-width:100%;aspect-ratio:520/440;"></canvas>
          <div style="flex:1;min-width:260px;display:flex;flex-direction:column;gap:12px;">
            <div id="ecc-ecdh" class="actor-box"></div>
            <div id="ecc-out" class="lab-output"></div>
          </div>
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
      if (p < 5 || p > 401 || disc === 0) { out.textContent = "请提供 5~401 之间的素数 p 且满足 4a³+27b² ≠ 0 (mod p)。"; return; }

      const mod = (v) => ((v % p) + p) % p;
      const inv = (v) => Number(modInvBig(BigInt(mod(v)), BigInt(p)));
      const pts = [];
      for (let x = 0; x < p; x++) {
        const rhs = mod(x * x * x + a * x + b);
        for (let y = 0; y < p; y++) if (mod(y * y) === rhs) pts.push([x, y]);
      }
      const addP = (P, Q) => {
        if (!P) return Q; if (!Q) return P;
        const [x1, y1] = P, [x2, y2] = Q;
        if (x1 === x2 && mod(y1 + y2) === 0) return null;
        const lam = (x1 === x2 && y1 === y2)
          ? (y1 === 0 ? null : mod((3 * x1 * x1 + a) * inv(2 * y1)))
          : mod((y2 - y1) * inv(x2 - x1));
        if (lam === null) return null;
        const x3 = mod(lam * lam - x1 - x2), y3 = mod(lam * (x1 - x3) - y1);
        return [x3, y3];
      };

      const G = pts[Math.min(2, pts.length - 1)] || null;
      const fullTrace = [];
      let cur = null;
      for (let i = 1; i <= k && G; i++) { cur = addP(cur, G); fullTrace.push({ i, pt: cur }); }

      const order = pts.length + 1;
      const lo = Math.ceil(p + 1 - 2 * Math.sqrt(p)), hi = Math.floor(p + 1 + 2 * Math.sqrt(p));
      const posPct = Math.min(100, Math.max(0, ((order - lo) / Math.max(1, hi - lo)) * 100)).toFixed(1);
      const fmtP = (P) => (P ? `(${P[0]}, ${P[1]})` : "𝒪");

      let A = null, B = null, S = null;
      for (let i = 0; i < 5; i++) A = addP(A, G);
      for (let i = 0; i < 7; i++) B = addP(B, G);
      for (let i = 0; i < 5; i++) S = addP(S, B);

      document.getElementById("ecc-kpi").innerHTML = `
        <div class="kpi-box"><span class="kpi-label">群阶 #E(F_${p})</span><span class="kpi-value accent">${order}</span></div>
        <div class="kpi-box"><span class="kpi-label">Hasse 界 [下, 上]</span><span class="kpi-value ok">[${lo}, ${hi}]</span></div>
        <div class="kpi-box"><span class="kpi-label">基点 G (绿)</span><span class="kpi-value">${fmtP(G)}</span></div>
        <div class="kpi-box"><span class="kpi-label">终点 ${k}G (玫红)</span><span class="kpi-value warn">${fmtP(cur)}</span></div>
      `;
      document.getElementById("ecc-hasse").innerHTML = `
        <div class="gauge-wrap">
          <div class="gauge-head"><span>Hasse 定理阶分布位置：| #E - (p+1) | ≤ 2√p</span><span>中心 p+1 = ${p + 1}</span></div>
          <div class="gauge-track"><div class="gauge-marker"></div><div class="gauge-fill" style="width:${posPct}%;"></div></div>
        </div>`;
      document.getElementById("ecc-ecdh").innerHTML = `
        <div class="actor-head">🤝 ECDH 密钥协商示例 (a=5, b=7)</div>
        <div class="actor-sub">Alice 公钥 A = 5G = ${fmtP(A)}</div>
        <div class="actor-sub">Bob   公钥 B = 7G = ${fmtP(B)}</div>
        <div class="actor-sub" style="color:var(--emerald);font-weight:700;">共享密钥点 aB = bA = 35G = ${fmtP(S)} ✓</div>
      `;

      function drawStep(limit) {
        const { ctx, W, H } = setupRetinaCanvas(document.getElementById("ecc-canvas"), 520, 440);
        const pad = 38, isDark = document.documentElement.getAttribute("data-theme") !== "light";
        ctx.fillStyle = isDark ? "#080e1b" : "#f8fafc";
        ctx.fillRect(0, 0, W, H);
        const toX = (x) => pad + (x / (p - 1)) * (W - 2 * pad);
        const toY = (y) => H - pad - (y / (p - 1)) * (H - 2 * pad);

        ctx.strokeStyle = isDark ? "rgba(148,163,184,0.22)" : "rgba(15,23,42,0.16)";
        ctx.strokeRect(pad, pad, W - 2 * pad, H - 2 * pad);
        ctx.setLineDash([4, 4]);
        ctx.beginPath(); ctx.moveTo(pad, toY((p - 1) / 2)); ctx.lineTo(W - pad, toY((p - 1) / 2)); ctx.stroke();
        ctx.setLineDash([]);

        ctx.fillStyle = isDark ? "rgba(56,189,248,0.45)" : "rgba(2,132,199,0.46)";
        pts.forEach(([x, y]) => { ctx.beginPath(); ctx.arc(toX(x), toY(y), p > 120 ? 2.3 : 3.2, 0, Math.PI * 2); ctx.fill(); });

        const sub = fullTrace.slice(0, limit);
        const valid = sub.filter((t) => t.pt);
        if (valid.length > 1) {
          ctx.strokeStyle = "rgba(251,191,36,0.82)"; ctx.lineWidth = 1.8;
          ctx.beginPath();
          valid.forEach((t, idx) => { const px = toX(t.pt[0]), py = toY(t.pt[1]); idx === 0 ? ctx.moveTo(px, py) : ctx.lineTo(px, py); });
          ctx.stroke();
        }
        valid.forEach((t, idx) => {
          const px = toX(t.pt[0]), py = toY(t.pt[1]), isStart = idx === 0, isEnd = idx === valid.length - 1;
          if (isEnd) { ctx.fillStyle = "rgba(251,113,133,0.28)"; ctx.beginPath(); ctx.arc(px, py, 13, 0, Math.PI * 2); ctx.fill(); }
          ctx.fillStyle = isEnd ? "#fb7185" : isStart ? "#34d399" : "#fbbf24";
          ctx.beginPath(); ctx.arc(px, py, isEnd || isStart ? 6 : 4, 0, Math.PI * 2); ctx.fill();
          if (isStart || isEnd || valid.length <= 12) { ctx.fillStyle = isDark ? "#f8fafc" : "#0f172a"; ctx.font = "bold 11px monospace"; ctx.fillText(`${t.i}G`, px + 8, py - 4); }
        });
        out.textContent = `标量乘轨迹 (${limit}/${k}):\n` + sub.slice(-9).map((t) => `  ${String(t.i).padStart(2)}G = ${fmtP(t.pt)}`).join("\n");
      }

      if (!animate) { drawStep(fullTrace.length); }
      else {
        let step = 1; drawStep(step);
        setActiveTimer(setInterval(() => { step++; if (step > fullTrace.length) { clearActiveTimer(); return; } drawStep(step); }, 380));
      }
    }

    document.getElementById("ecc-run").addEventListener("click", () => runECC(false));
    document.getElementById("ecc-anim").addEventListener("click", () => runECC(true));
    runECC(false);
  }

  window.CryptoPrimitives = {
    clearActiveTimer, setActiveTimer, setupRetinaCanvas,
    modBig, extGcdSteps, modInvBig, modPowBig,
    gfMul, gfInv, aes128Trace, sm4Trace, sha256Hex, sm3Hex, hexToBytes, bytesToHex, hexToBits,
  };
  window.CryptoLabCoreRenderers = {
    numtheory: renderLabNumTheory,
    aes: renderLabAES,
    sm4: renderLabSM4,
    hash: renderLabHash,
    rsa: renderLabRSA,
    ecc: renderLabECC,
  };
})();
