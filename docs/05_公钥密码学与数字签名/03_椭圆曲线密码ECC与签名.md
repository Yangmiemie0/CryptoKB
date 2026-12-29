---
id: pk-ecc-signatures
title: 椭圆曲线密码 ECC 与现代数字签名
category: 05_公钥密码学与数字签名
order: 3
level: 进阶 → 硕博核心
prerequisites: [math-elliptic-curves, pk-dlp-dh-elgamal]
tags: [ECC, ECDH, ECDSA, Ed25519, BLS签名, 聚合签名, 安全曲线]
summary: 涵盖 ECDLP 优势、ECDH/ECIES、ECDSA 与随机数安全、EdDSA(Ed25519)、基于配对的 BLS 短签名与聚合签名，以及安全曲线标准。
code_ref: asymmetric.py
---

# 椭圆曲线密码 ECC 与现代数字签名

1985 年 Neal Koblitz 与 Victor Miller 各自独立提出将有限域上的椭圆曲线阿贝尔群 $E(\mathbb{F}_p)$ 引入离散对数密码体制，开启了**椭圆曲线密码学（Elliptic Curve Cryptography, ECC）**时代。凭借极短的密钥尺寸、低功耗高吞吐以及丰富的代数扩展（如双线性配对），ECC 已成为 TLS 1.3、区块链、移动终端与物联网的绝对主流公钥基础设施。

---

## 1. 为何 256 位 ECC 等价于 3072 位 RSA？

设 $E(\mathbb{F}_p)$ 为素域上的椭圆曲线群，$P \in E(\mathbb{F}_p)$ 为大素数阶 $n$ 的基点。**椭圆曲线离散对数问题（ECDLP）**定义为：给定点对 $(P, Q)$，其中 $Q = kP = \underbrace{P + P + \dots + P}_{k\text{ 次}}$，求秘密标量 $k \in \mathbb{Z}_n$。

### 1.1 指数微积分在椭圆曲线上的失效机制

在 RSA（GNFS）与有限域 DLP（NFS-DL）中，存在复杂度仅为 $L_N[1/3, 1.923]$ 的亚指数攻击，其核心前提是能将群元素“自然提升”至整数或多项式环，进而分解为小素因子构成的**因子基（Factor Base）**。

然而在**一般安全椭圆曲线** $E(\mathbb{F}_p)$ 上：
- 椭圆曲线点 $(x, y) \in \mathbb{F}_p^2$ 缺乏天然的“大小序”与“光滑元素分解”结构；
- 将点提升至有理数域 $E(\mathbb{Q})$ 后，高度（Canonical Height）呈指数级爆炸，无法收集到足够多的光滑关系。

因此，经过近四十年的密集研究，针对一般安全素域椭圆曲线的 ECDLP 至今**不存在任何已知的经典亚指数算法**，最优攻击依然受限于通用群下界 **Pollard-Rho**，时间复杂度为完全指数级的 $O(\sqrt{n})$：
- 当群阶 $n \approx 2^{256}$ 时，求解 ECDLP 需约 $2^{128}$ 次椭圆曲线点加（等价于 128 位对称安全强度）；
- 而有限域 DLP 与 RSA 要达到同等 $2^{128}$ 安全水平，模数长度必须膨胀至 **3072 位**（公钥长度是 ECC 的 $12\times$，签名速率差距更达数量级）。

### 1.2 必须规避的三类脆弱特殊曲线

“指数级困难”仅针对精心挑选的一般曲线；若曲线满足以下特殊代数结构，ECDLP 将退化甚至崩溃：
1. **Pohlig-Hellman 退化**：群阶 $\#E(\mathbb{F}_p)$ 不含大素因子 $n$。
2. **MOV / Frey-Rück 攻击（低嵌入度曲线）**：若存在较小的**嵌入度（Embedding Degree）** $k$ 使得 $n \mid (p^k - 1)$（例如超奇异曲线 $k \le 6$），双线性 Weil / Tate 配对可将 $E(\mathbb{F}_p)$ 上的 ECDLP 同态映射至扩展有限域乘法群 $\mathbb{F}_{p^k}^*$ 的 DLP，瞬间暴露于 NFS-DL 亚指数攻击之下。
3. **SSSA 异常曲线（Anomalous Curves）**：当曲线阶恰好等于域特征 $\#E(\mathbb{F}_p) = p$ 时，Smart / Satoh-Araki / Semaev 证明通过 $p$-adic 提升至 $E(\mathbb{Q}_p)$ 可在 **$O(\log p)$ 线性时间**内彻底攻破 ECDLP。

---

## 2. 标量乘 $kP$ 的快速算法与常量时间实现

标量乘法 $Q = kP$ 是所有 ECC 协议的核心性能瓶颈，也是侧信道攻击（SPA/DPA/Cache Timing）的主要靶点。

### 2.1 Double-and-Add 与 NAF 加速

1. **二进制展开（Double-and-Add）**：将 $k = \sum_{i=0}^{m-1} k_i 2^i$（$k_i \in \{0,1\}$）从高位向低位扫描，每步执行 1 次倍点（Doubling），仅当 $k_i = 1$ 时执行 1 次点加（Addition）。平均需 $m$ 次倍点与 $m/2$ 次点加。
   - **侧信道隐患**：点加与倍点的功耗曲线和耗时截然不同，一次简单的功耗追踪（SPA）即可通过分支模式直接读出私钥比特串 $k$。
2. **非相邻形式（NAF, Non-Adjacent Form）**：由于椭圆曲线求负点 $-P = (x, -y)$ 几乎零开销，可将 $k$ 改写为有符号二进制表示 $k_i \in \{-1, 0, +1\}$ 且任意相邻两位不同时非零（$k_i k_{i+1} = 0$）。NAF 唯一存在且将非零位密度从 $1/2$ 降至 $1/3$，结合预计算表的 $w$-NAF 可进一步降至 $1/(w+1)$，显著加速固定基点或验签（公钥已知，无需抗侧信道）运算。

### 2.2 Montgomery Ladder 与常量时间实现

为从算法根源消除秘密依赖分支，现代密码库对涉及私钥的标量乘强制采用 **Montgomery Ladder（蒙哥马利阶梯）**：

```text
初始化: R_0 ← O (无穷远点), R_1 ← P
对于 i = m-1 递减至 0:
    若 k_i == 0:
        R_1 ← R_0 + R_1
        R_0 ← 2 R_0
    否则 (k_i == 1):
        R_0 ← R_0 + R_1
        R_1 ← 2 R_1
返回 R_0
```

- **循环不变式**：每轮结束恒维持 $R_1 - R_0 = P$。
- **常量时间与安全优势**：无论 $k_i = 0$ 还是 $1$，每轮都执行完全相同的“1 次点加 + 1 次倍点”；通过位掩码条件交换（Conditional Swap, `cswap`）避免分支跳转与秘密相关访存。此外，在 Montgomery 曲线（如 Curve25519）上，利用不变式 $R_1 - R_0 = P$ 可采用**仅含 $x$-坐标的差分点加公式**，同时收获极致速度与天然抗侧信道能力。

---

## 3. ECDH 密钥协商与 ECIES 集成加密

### 3.1 ECDH（椭圆曲线 Diffie-Hellman）

将经典 DH 移植到安全椭圆曲线群 $(E(\mathbb{F}_p), G, n, h)$（其中 $h = \#E / n$ 为余因子）：
1. Alice 采样 $d_A \leftarrow [1, n-1]$ 发送 $Q_A = d_A G$；Bob 采样 $d_B \leftarrow [1, n-1]$ 发送 $Q_B = d_B G$。
2. 双方计算共享点 $S = d_A Q_B = d_B Q_A = d_A d_B G$，取 $x$-坐标 $x_S$ 经 HKDF 派生会话密钥。
3. **关键安全校验**：对于短 Weierstrass 曲线（如 NIST P-256），必须校验接收点 $Q_B \neq \mathcal{O}$ 且满足曲线方程 $y^2 \equiv x^3 + ax + b \pmod p$，防止**无效曲线攻击（Invalid Curve Attack）**——攻击者发送落在另一条弱阶曲线上的点，因短 Weierstrass 加法公式不显式用到常数 $b$，受害者会在弱曲线上运算并泄露私钥残余信息！对余因子 $h > 1$ 的曲线，则应采用余因子清零（如 X25519 标量 clamping 将低 3 位置零）避免小子群泄露。

### 3.2 ECIES（椭圆曲线集成加密方案）

ECC 极少直接像 ElGamal 那样将明文编码为曲线点，工业界（IEEE 1363a / SEC 1 / ISO 18033-2）普遍采用 **ECIES** 混合加密框架（实质为 KEM-DEM 架构）：

1. **封装（KEM）**：发送方生成临时密钥对 $(r, R = rG)$，计算共享点 $S = h \cdot r Q_B$（检验 $S \neq \mathcal{O}$），调用密钥派生函数 $(k_{\text{enc}}, k_{\text{mac}}) = \mathsf{KDF}(x_S \| R)$。
2. **数据加密（DEM）**：用认证加密算法（如 AES-GCM 或 AES-CTR + HMAC-SHA256）计算密文 $C$ 与认证标签 $T$，发送三元组 $(R, C, T)$。
3. **解密**：接收方验证 $R$ 合法性，计算 $S = h \cdot d_B R$，派生 $(k_{\text{enc}}, k_{\text{mac}})$，先校验标签 $T$，通过后解密输出明文。

在 ROM 下基于 Gap-DH（或标准模型下基于 Oracle Diffie-Hellman 假设）与安全 AEAD，ECIES 达到完整的 **IND-CCA2** 安全性。

---

## 4. ECDSA 签名体制与随机数安全深度剖析

### 4.1 完整协议与数学正确性证明

设曲线基点 $G$ 阶为素数 $n$，私钥 $d \in [1, n-1]$，公钥 $Q = dG$。

- **签名 $\mathsf{Sign}(d, m)$**：
  1. 计算消息哈希整数 $z = \operatorname{Hash}(m)$（截断至 $\log_2 n$ 比特）。
  2. 均匀随机采样 $k \leftarrow [1, n-1]$，计算曲线点 $R = (x_R, y_R) = kG$，令 $r = x_R \bmod n$（若 $r = 0$ 重选 $k$）。
  3. 计算：
     $$
     s = k^{-1}(z + r d) \bmod n
     $$
     （若 $s = 0$ 重选 $k$），输出签名 $(r, s)$。
- **验签 $\mathsf{Verify}(Q, m, (r, s))$**：
  1. 检查 $r, s \in [1, n-1]$；计算消息哈希整数 $z$。
  2. 计算 $w = s^{-1} \bmod n$，$u_1 = z w \bmod n$，$u_2 = r w \bmod n$。
  3. 计算曲线点 $P = (x_P, y_P) = u_1 G + u_2 Q$；若 $P = \mathcal{O}$ 拒绝，否则验证 $x_P \bmod n \stackrel{?}{=} r$。

**正确性证明**：
$$
P = u_1 G + u_2 Q = (z s^{-1}) G + (r s^{-1}) (dG) = s^{-1}(z + rd) G = s^{-1}(k s) G = k G = R
$$
故 $x_P \equiv x_R \equiv r \pmod n$ 必然成立。 $\blacksquare$

> [!NOTE]
> **ECDSA 签名延展性（Malleability）**：由于点 $-R = (x_R, -y_R)$ 具有相同的 $x$-坐标，若 $(r, s)$ 是合法签名，则 $(r, n - s)$ 亦必然通过验签！这导致原始 ECDSA **仅满足 EUF-CMA 而不满足 SUF-CMA**。区块链协议（如 Bitcoin BIP-62 / Ethereum EIP-2）强制执行 **Low-$S$ 规范化**（要求 $s \le n/2$）以彻底消除交易哈希延展性。

### 4.2 随机数 $k$ 泄露与格方法恢复私钥

1. **完全重用 $k$**：若对 $z_1 \neq z_2$ 复用了同一 $k$（即 $r$ 相同），两式相减立得：
   $$
   k \equiv (z_1 - z_2)(s_1 - s_2)^{-1} \pmod n \implies d \equiv r^{-1}(sk - z) \pmod n
   $$
2. **微弱偏差与部分比特泄露（Hidden Number Problem, HNP）**：
   即使从未发生完整 $k$ 重用，只要每条签名的 $k_i$ 存在微小偏差或侧信道泄露了少量高位/低位比特（例如已知 $k_i < n / 2^\ell$，其中 $\ell$ 甚至小至 **4 比特**），由签名方程变形：
   $$
   k_i - t_i d + u_i \equiv 0 \pmod n, \qquad t_i = r_i s_i^{-1} \bmod n,\; u_i = -z_i s_i^{-1} \bmod n
   $$
   Howgrave-Graham & Smart (2001) 以及 Nguyen & Shparlinski (2002) 证明，收集 $m$ 条此类签名可将其转化为经典的**隐藏数问题（HNP）**，构造 $(m+2)$ 维整数格基：
   $$
   \mathbf{B} = \begin{pmatrix}
   n & 0 & \cdots & 0 & 0 & 0 \\
   0 & n & \cdots & 0 & 0 & 0 \\
   \vdots & \vdots & \ddots & \vdots & \vdots & \vdots \\
   0 & 0 & \cdots & n & 0 & 0 \\
   t_1 & t_2 & \cdots & t_m & B/n & 0 \\
   u_1 & u_2 & \cdots & u_m & 0 & B
   \end{pmatrix}, \qquad B = \frac{n}{2^\ell}
   $$
   由于短目标向量 $\mathbf{v} = (k_1, \dots, k_m, d \cdot B/n, B)$ 的欧氏范数远小于高斯启发式界，利用 **LLL / BKZ 格基规约算法**（详见 [[04_格理论与困难问题]]）仅需约数十至数百个签名即可高精度提取私钥 $d$（2019 年 Minerva 与 TPM-Fail 漏洞即以此攻破多款硬件芯片）。

**工程根治方案**：采用 **RFC 6979 确定性 ECDSA**（使用 HMAC-DRBG 从 $(d, H(m))$ 确定性生成 $k$）或在防故障场景下使用 **Hedged 确定性派生**（混入额外真随机熵 $k = \mathsf{KDF}(d, H(m), \text{aux\_rand})$）。

---

## 5. EdDSA 与 Ed25519（RFC 8032）

由 Daniel J. Bernstein 等人设计的 **EdDSA** 将 Schnorr 签名与**扭曲 Edwards 曲线（Twisted Edwards Curve）**深度融合，旨在打造“默认安全、难以误用、极致高速”的现代签名标杆。最广泛部署的实例 **Ed25519** 定义在素域 $\mathbb{F}_p$（$p = 2^{255} - 19$）上：
$$
-x^2 + y^2 = 1 - \frac{121665}{121666} x^2 y^2
$$
该曲线与 Montgomery 曲线 Curve25519（$v^2 = u^3 + 486662 u^2 + u$）双有理等价，群阶为 $8 \cdot L$（余因子 $h = 8$，$L = 2^{252} + 27742317777372353535851937790883648493$ 为大素数）。

### 5.1 协议设计亮点与核心流程

1. **完备且统一的群律**：由于 $-1$ 是 $\mathbb{F}_p$ 中的二次剩余而 $d = -121665/121666$ 是非二次剩余，扭曲 Edwards 点加公式分母永远非零——**不存在无穷远点特殊分支，也不区分点加与倍点**，天然防御异常点与分支时序攻击。
2. **无外部 RNG 依赖的确定性签名**：
   - 将 32 字节种子私钥经 SHA-512 哈希为 64 字节 $(h_0, \dots, h_{63})$：前 32 字节经位掩码（Clamping，清零低 3 位抵御余因子泄露）得标量 $a$，公钥 $A = a B$；后 32 字节作为秘密前缀 $\text{prefix}$。
   - **派生一次性随机数**：$r = \operatorname{SHA512}(\text{prefix} \| M) \bmod L$，计算 $R = rB$。
   - **挑战与响应**：$k = \operatorname{SHA512}(R \| A \| M) \bmod L$，$S = (r + k a) \bmod L$，输出 64 字节签名 $(R, S)$。
3. **单次与快速批量验签**：
   - 单次验签检查 $8 S B \stackrel{?}{=} 8 R + 8 k A$（乘以余因子 8 或直接严格检查 $SB = R + kA$，需注意共识协议中严防因余因子语义差异导致的验证分歧，详见 ZIP-215 规范）。
   - **批量验签**：给定 $N$ 个签名 $(R_i, S_i)$，采样 128 位随机权重 $z_i$，合并为单次多标量乘校验：
     $$
     \left(\sum_{i=1}^N z_i S_i \bmod L\right) B \stackrel{?}{=} \sum_{i=1}^N z_i R_i + \sum_{i=1}^N (z_i k_i \bmod L) A_i
     $$
     利用 Bos-Coster / Pippenger 算法可将大批量验签速度提升 **$2\times \text{–} 4\times$**。

---

## 6. 基于双线性配对的 BLS 短签名与聚合签名

2001 年 Boneh、Lynn 与 Shacham 提出利用**双线性配对（Bilinear Pairing）**构造极短数字签名——**BLS 签名**，如今已成为以太坊 PoS 共识（Eth2）、Filecoin 与分布式阈值签名的核心引擎。

### 6.1 签名与配对验签机制

设 Type-3 非对称双线性群 $e: \mathbb{G}_1 \times \mathbb{G}_2 \to \mathbb{G}_T$（阶为大素数 $q$，生成元分别为 $g_1, g_2$，配对数学基础见 [[03_椭圆曲线数学理论]]），以及抗碰撞的“哈希到曲线”函数 $H: \{0,1\}^* \to \mathbb{G}_1$（RFC 9380）：

- **密钥生成**：私钥 $sk = x \leftarrow \mathbb{Z}_q^*$，公钥 $pk = g_2^x \in \mathbb{G}_2$（亦可互换 $\mathbb{G}_1, \mathbb{G}_2$ 权衡签名与公钥尺寸）。
- **签名**：极简的单次标量乘，无任何随机数：
  $$
  \sigma = H(m)^x \in \mathbb{G}_1
  $$
- **验签**：利用双线性性质验证单次配对等式：
  $$
  e(\sigma,\; g_2) \stackrel{?}{=} e\big(H(m),\; pk\big)
  $$
  **正确性**：$e(H(m)^x, g_2) = e(H(m), g_2)^x = e(H(m), g_2^x) = e(H(m), pk)$。

**核心优势**：
- **极短尺寸与唯一性**：在 BLS12-381 曲线上，$\mathbb{G}_1$ 压缩点仅占 **48 字节**（比 ECDSA/Ed25519 短 25%）；且对给定 $(pk, m)$ 存在**唯一**合法签名（天然构成可验证随机函数 VRF 的基础，且天然 SUF-CMA）。
- **安全性**：在 ROM 下可紧致归约至 **co-CDH（Gap-DH）假设**。

### 6.2 非交互式聚合签名与 Rogue-Key 防御

BLS 最令人惊叹的特性是支持**完全非交互式的签名聚合**：任何第三方（聚合者）无需与签名者通信，只需将 $n$ 个有效签名直接群乘即可压缩为一个 48 字节的聚合签名：
$$
\sigma_{\text{agg}} = \prod_{i=1}^n \sigma_i \in \mathbb{G}_1
$$
- **不同消息聚合验签**：验证 $e(\sigma_{\text{agg}}, g_2) \stackrel{?}{=} \prod_{i=1}^n e(H(m_i), pk_i)$（虽需 $n+1$ 次配对，但通信/存储压缩 $n$ 倍）。
- **同消息共识聚合验签**：若 $n$ 个验证者对同一区块消息 $m$ 签名，先计算聚合公钥 $pk_{\text{agg}} = \prod_{i=1}^n pk_i$，验证只需**常数级 2 次配对**：
  $$
  e(\sigma_{\text{agg}}, g_2) \stackrel{?}{=} e\big(H(m), pk_{\text{agg}}\big)
  $$

**Rogue-Key（恶意公钥）攻击与两大标准防护**：
在同消息聚合中，若未加限制，恶意攻击者观察到诚实方公钥 $pk_1$ 后，可注册伪造公钥 $pk^* = g_2^\alpha \cdot pk_1^{-1}$；此时 $pk_1 \cdot pk^* = g_2^\alpha$，敌手无需 $pk_1$ 参与即可独自签出合法聚合签名 $\sigma_{\text{agg}} = H(m)^\alpha$！
- **防护 1：所有权证明（Proof of Possession, PoP）**：每个参与方在注册公钥时必须附带对其公钥自身的独立域分离签名 $\pi_i = H_{\text{pop}}(pk_i)^{x_i}$，证明自己确实掌握私钥 $x_i$（以太坊 2.0 质押存款合约采用此法，保持验签仅 2 次配对的极致效率）。
- **防护 2：消息前缀 / 系数加权（BDN 2018）**：无需 PoP 登记，令聚合系数 $a_i = H_{\text{agg}}(pk_i, \{pk_1,\dots,pk_n\})$，计算加权聚合签名 $\sigma_{\text{agg}} = \prod \sigma_i^{a_i}$ 与 $pk_{\text{agg}} = \prod pk_i^{a_i}$，在代数上彻底阻断敌手消去诚实公钥。

---

## 7. 主流安全曲线全景对比与 SafeCurves 准则

### 7.1 主流椭圆曲线参数对比

| 曲线名称 | 域素数 $p$ 特征 | 曲线族与方程特征 | 余因子 $h$ | 安全强度 | 典型应用场景与评价 |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **NIST P-256** (secp256r1) | $2^{256}-2^{224}+2^{192}+2^{96}-1$ | 短 Weierstrass ($a=-3$) | $1$ | 128 位 | TLS/Web PKI、硬件安全芯片；种子刚性曾受质疑，但至今无数学弱点 |
| **NIST P-384** (secp384r1) | 384 位广义梅森素数 | 短 Weierstrass ($a=-3$) | $1$ | 192 位 | 美国 CNSA 机密通信、高安全根证书 |
| **secp256k1** | $2^{256} - 2^{32} - 977$ | Koblitz 曲线 $y^2 = x^3 + 7$ | $1$ | 128 位 | Bitcoin / Ethereum；具备 GLV 自同态加速，参数完全透明无神秘种子 |
| **Curve25519 / Ed25519** | $2^{255} - 19$ | Montgomery / 扭曲 Edwards | $8$ | ~128 位 | TLS 1.3、SSH、Signal、WireGuard；现代工程首选，全项通过 SafeCurves |
| **BLS12-381** | 381 位 Barreto-Lynn-Scott | 配对友好曲线（嵌入度 $k=12$） | $>1$ | ~128 位 | Zcash、以太坊 2.0、zk-SNARKs；平衡配对速度与 NFS 抵抗力 |
| **国密 SM2** (sm2p256v1) | $2^{256}-2^{224}-2^{96}+2^{64}-1$ | 短 Weierstrass ($a=-3$) | $1$ | 128 位 | 中国商用密码体系（GM/T 0003）；支持 SM2 加解密、签名与密钥交换 |

### 7.2 SafeCurves 安全评估准则

Bernstein 与 Lange 提出 **SafeCurves** 基准，首次指出仅保证理论 ECDLP 困难远远不够，还必须同时考察曲线的**实现安全性（ECC Security）**：

1. **ECDLP 数学维度**：大素数阶 $n$（$\ge 2^{250}$）、高嵌入度（防 MOV/Frey-Rück）、大复乘（CM）判别式、以及**刚性（Rigidity）**——曲线常数应由极简透明规则推导（如选最小满足条件的整数），杜绝类似 Dual_EC_DRBG 的潜在参数后门。
2. **ECC 工程实现维度**：
   - **扭转安全（Twist Security）**：曲线的二次扭转曲线 $E'(\mathbb{F}_p)$ 也必须拥有大素数阶！这样在仅用 $x$-坐标的 Montgomery 阶梯（如 X25519）中，即便敌手输入对应扭转曲线上的无效 $x$ 坐标，也无法借小阶子群套取私钥。
   - **完备公式（Completeness）**：是否存在对任意两点均无例外分支的统一加法公式（Edwards 曲线满足；短 Weierstrass 曲线虽有 Bosma-Lenstra 完备公式但代价更高）。
   - **余因子安全与不可区分性**：正确处理余因子 $h$，并支持 Elligator 等将曲线点编码为均匀随机字节串的抗审查特性。

---

## 关联知识图谱

- **数学底层推导**：[[03_椭圆曲线数学理论]]（Weierstrass/Montgomery/Edwards 群律、双线性 Weil/Tate/Ate 配对）
- **离散对数基础**：[[02_离散对数体制_DH与ElGamal]]（Pollard-Rho、Schnorr、RFC 6979）
- **国密专题对比**：[[01_国密SM2_SM3_SM4_SM9详解]]（SM2 曲线与 SM9 配对标识密码）
- **侧信道与后量子**：[[02_侧信道分析与实现防护]]、[[01_后量子密码学PQC全景]]
- **参考代码实验**。`asymmetric.py` 中的 `EllipticCurve`、`ecdsa_sign` 和 `ecdsa_verify` 演示曲线运算与签名验签。
