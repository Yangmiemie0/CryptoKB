---
id: pk-dlp-dh-elgamal
title: 离散对数体制：DH、ElGamal 与 Schnorr
category: 05_公钥密码学与数字签名
order: 2
level: 基础 → 硕博核心
prerequisites: [math-number-theory, math-abstract-algebra]
tags: [Diffie-Hellman, ElGamal, DSA, Schnorr签名, 离散对数算法, BSGS, Pollard-Rho]
summary: 剖析 Diffie-Hellman 密钥交换、ElGamal 加密与签名、DSA 与 Schnorr 签名机制，以及离散对数求解算法谱系与安全群选择。
code_ref: advanced_crypto.py
---

# 离散对数体制：DH、ElGamal 与 Schnorr

**先看等式两边分别由谁计算**。甲知道 $a$ 和收到的 $B$，乙知道 $b$ 和收到的 $A$。在双方诚实且交换值正确的前提下，$B^a=(g^b)^a=(g^a)^b=A^b$。这个等式解释了为什么得到同一个群元素，尚未说明公钥属于谁。阅读时把代数正确性、密钥派生和对端认证分开。

如果说 RSA 构筑了“大整数分解”分支的半壁江山，那么以**循环群上的离散对数问题（Discrete Logarithm Problem, DLP）**为根基的密码体制则开辟了另一条更具结构优雅性与扩展性的主线——它不仅催生了密钥交换、概率公钥加密与紧凑数字签名，更无缝延伸至椭圆曲线密码（ECC）、双线性配对、零知识证明与安全多方计算。

---

## 1. 离散对数三大困难假设及其关系

设 $\mathcal{G}(1^\lambda)$ 为群生成算法，输出循环群 $\mathbb{G}$、其素数阶 $q$（$|q| = \lambda$）及生成元 $g \in \mathbb{G}$。均匀采样指数 $a, b, c \leftarrow \mathbb{Z}_q$，核心困难假设定义如下：

1. **离散对数假设（DLP）**：给定 $(g, g^a)$，任何 PPT 算法求得 $a \in \mathbb{Z}_q$ 的概率均为可忽略函数 $\operatorname{negl}(\lambda)$。
2. **计算性 Diffie-Hellman 假设（CDH）**：给定 $(g, g^a, g^b)$，任何 PPT 算法计算出群元素 $g^{ab}$ 的概率均是可忽略的。
3. **判定性 Diffie-Hellman 假设（DDH）**：任何 PPT 区分器 $\mathcal{D}$ 无法以不可忽略的优势区分“真实 DH 四元组”与“随机四元组”：
   $$
   \left| \Pr\big[\mathcal{D}(g, g^a, g^b, g^{ab}) = 1\big] - \Pr\big[\mathcal{D}(g, g^a, g^b, g^c) = 1\big] \right| \le \operatorname{negl}(\lambda)
   $$

### 1.1 假设强度谱系与 Gap-DH 群

三者之间存在严格的单向多项式时间归约（若能攻破右端，必能攻破左端；故假设强度由左至右递减）：
$$
\text{DDH 成立} \implies \text{CDH 成立} \implies \text{DLP 成立}
$$
- **$\text{CDH} \implies \text{DLP}$**：若存在求解 DLP 的预言机，给定 $(g, g^a, g^b)$ 可先求得 $a$，再直接计算 $(g^b)^a = g^{ab}$ 攻破 CDH。
- **$\text{DDH} \implies \text{CDH}$**：若存在求解 CDH 的预言机，给定 DDH 挑战 $(g, g^a, g^b, Z)$，调用 CDH 预言机得 $W = g^{ab}$ 并判定 $W \stackrel{?}{=} Z$ 即可攻破 DDH。
- **反向不必然成立（Gap-DH 群）**：在配备非退化双线性配对 $e: \mathbb{G} \times \mathbb{G} \to \mathbb{G}_T$ 的对称配对群上，可通过验证 $e(g^a, g^b) \stackrel{?}{=} e(g, Z)$ 在多项式时间内轻松解决 DDH，但 CDH 与 DLP 依然困难。这类“DDH 易而 CDH 难”的群称为 **Gap-DH 群**，是 [[03_椭圆曲线密码ECC与签名]] 中 BLS 签名的理论基石。

---

## 2. Diffie-Hellman 密钥交换与安全群选择

### 2.1 经典协议与中间人（MITM）威胁

双方公开约定循环群参数 $(\mathbb{G}, q, g)$：
1. **Alice** 采样私钥 $a \leftarrow \mathbb{Z}_q^*$，发送公开值 $A = g^a$。
2. **Bob** 采样私钥 $b \leftarrow \mathbb{Z}_q^*$，发送公开值 $B = g^b$。
3. 双方得到 $Z=B^a=A^b$ 后，按协议编码 $Z$，结合规定的盐与上下文派生相应用途的密钥。派生函数的输入与输出分别见 [[02_从字节编码到密钥派生与记录保护]]。

- **安全目标**。恢复共享群元素和区分最终密钥对应不同的实验。后者还需明确派生函数、上下文和允许的查询。
- **主动中间人攻击（MITM）**：基础 DH 协议**不包含任何身份认证**。主动攻击者 Mallory 可截获双方消息，向 Alice 冒充 Bob 发送 $g^{m_1}$，向 Bob 冒充 Alice 发送 $g^{m_2}$，从而分别建立共享密钥 $g^{a m_1}$ 与 $g^{b m_2}$，完全解密并转发篡改所有通信。
- **认证加固**：工业协议必须将临时 DH（Ephemeral DH，提供前向保密性 PFS）与身份认证结合，典型范式包括 **STS（Station-to-Station）协议**（对 $(g^a, g^b)$ 附带数字签名与 MAC）、**SIGMA 协议**（IKEv2 与 TLS 1.3 的核心架构）及 **MQV / HMQV** 隐式认证协议。

### 2.2 为什么不能直接用整个 $\mathbb{Z}_p^*$？安全素数与素数阶子群

在有限域乘法群 $\mathbb{Z}_p^*$（群阶 $p-1$ 为偶数）中，直接部署 DH 或 ElGamal 会面临两类致命代数泄露：

1. **DDH 在 $\mathbb{Z}_p^*$ 中天然不成立**：利用二次剩余与 **Legendre 符号** $\left(\frac{x}{p}\right) \equiv x^{(p-1)/2} \pmod p \in \{+1, -1\}$，可瞬间判断指数的奇偶性——$g^a$ 是二次剩余当且仅当 $a$ 为偶数。给定 $(g^a, g^b)$，敌手立即可推知 $ab$ 的奇偶性，从而以至少 $1/4$ 的不可忽略优势将真实 $g^{ab}$ 与随机 $g^c$ 区分开来！
2. **小子群限制攻击（Small Subgroup Confinement）**：若群阶 $p-1$ 含有小素因子 $r$，且接收方未检验对方公钥是否属于目标子群，恶意方可将发送值替换为 $r$ 阶子群元素 $h$（满足 $h^r = 1$）。此时受害者计算的 $h^a$ 仅泄露 $a \bmod r$；收集多个小因子信息后结合中国剩余定理即可逐步还原静态私钥 $a$。

**工程标准解法**：
- **安全素数与二次剩余子群**：选取 **Sophie Germain 素数** $q$ 使 $p = 2q + 1$ 亦为素数（$p$ 称安全素数）。此时 $\mathbb{Z}_p^*$ 的二次剩余子群 $\mathbb{QR}_p$ 恰好为素数阶 $q$ 循环群（如 RFC 3526 / RFC 7919 预定义群），DDH 假设被认为在 $\mathbb{QR}_p$ 上成立。
- **Schnorr 子群**：选取大素数 $q \mid (p-1)$（如 $|q|=256, |p|=3072$），取生成元 $g = h^{(p-1)/q} \bmod p \neq 1$ 生成 $q$ 阶子群。
- 若明确要求 $y$ 属于给定的奇素数阶 $q$ 子群，可检查规范编码、$1<y<p-1$ 和 $y^q\equiv1\pmod p$。其他协议按各自群与公钥验证规范执行。

---

## 3. ElGamal 公钥加密与 Cramer-Shoup 体制

### 3.1 ElGamal 公钥加密

1985 年 Taher ElGamal 将 DH 密钥交换转化为非交互式概率公钥加密方案。在 $q$ 阶循环群 $(\mathbb{G}, q, g)$ 上：

- **$\mathsf{KeyGen}$**：采样私钥 $x \leftarrow \mathbb{Z}_q$，计算公钥 $h = g^x$。
- **$\mathsf{Enc}(pk, m \in \mathbb{G})$**：采样临时随机数 $r \leftarrow \mathbb{Z}_q$，输出密文对：
  $$
  c = (c_1, c_2) = (g^r,\; m \cdot h^r)
  $$
- **$\mathsf{Dec}(sk, (c_1, c_2))$**：利用 $c_1^x = g^{rx} = h^r$，恢复明文：
  $$
  m = c_2 \cdot c_1^{-x}
  $$

**核心安全特性剖析**：
- **IND-CPA 与 DDH 精确等价**：每次加密引入新随机掩码 $h^r$，从根本上克服了确定性加密的缺陷。在 [[01_安全模型与可证明安全归约]] 中我们将给出完整紧致归约证明：ElGamal 满足 IND-CPA 安全 **当且仅当** DDH 假设在群 $\mathbb{G}$ 上成立。
- **乘法同态与可延展性（不满足 IND-CCA）**：给定密文 $(c_1, c_2) = \mathsf{Enc}(m)$，任何敌手均可无需私钥将其改写为 $(c_1, \alpha \cdot c_2) = \mathsf{Enc}(\alpha m)$（或重随机化为 $(c_1 g^{r'}, c_2 h^{r'})$）。此乘法同态性在电子投票、混币网络等隐私协议中极其宝贵，但在标准加密场景下导致其彻底暴露于选择密文攻击（IND-CCA1/CCA2 均不成立）。

### 3.2 Cramer-Shoup 体制：标准模型下首个实用 IND-CCA2 加密

为克服 ElGamal 的可延展性且不依赖随机预言机模型，Cramer 与 Shoup (1998) 在 DDH 假设与抗碰撞哈希函数（或目标抗碰撞 TCR）$H$ 下构造了里程碑式的 **Cramer-Shoup 体制**：

- **密钥生成**：选取群的两个独立生成元 $g_1, g_2 \in \mathbb{G}$，随机采样私钥 $(x_1, x_2, y_1, y_2, z) \leftarrow \mathbb{Z}_q^5$，计算公钥：
  $$
  c = g_1^{x_1} g_2^{x_2}, \qquad d = g_1^{y_1} g_2^{y_2}, \qquad h = g_1^z
  $$
- **加密**：采样 $r \leftarrow \mathbb{Z}_q$，计算
  $$
  u_1 = g_1^r, \quad u_2 = g_2^r, \quad e = m \cdot h^r, \quad \alpha = H(u_1, u_2, e), \quad v = c^r d^{r\alpha}
  $$
  输出密文 $(u_1, u_2, e, v)$。
- **解密**：计算 $\alpha = H(u_1, u_2, e)$，首先执行**有效性标签校验**：
  $$
  u_1^{x_1 + y_1 \alpha} \cdot u_2^{x_2 + y_2 \alpha} \stackrel{?}{=} v
  $$
  校验不通过立即拒绝输出 $\perp$；通过则输出 $m = e \cdot u_1^{-z}$。

**核心归约直觉（Hash Proof System 视角）**：对于合法密文（满足 $\log_{g_1} u_1 = \log_{g_2} u_2 = r$），公钥 $(c, d)$ 仅约束了线性关系 $x_1 + w x_2$ 与 $y_1 + w y_2$（设 $g_2 = g_1^w$），校验值 $v$ 是唯一确定的；但对于任意**非法密文**（$\log_{g_1} u_1 \neq \log_{g_2} u_2$），私钥在信息论意义上仍保留独立的自由度，使敌手伪造出合法 $v$ 的概率至多为 $1/q$。这一精妙的“双生成元 + 通用哈希证明”结构，让归约算法在无需依赖 ROM 的情况下完美模拟解密预言机，成为公钥密码理论的典范。

---

## 4. 离散对数数字签名家族：ElGamal、DSA 与 Schnorr

### 4.1 ElGamal 签名与 DSA 的历史接口

1. **原始 ElGamal 签名**（在 $\mathbb{Z}_p^*$ 上，公钥 $y = g^x \bmod p$）：
   - 随机采样一次性私钥 $k \leftarrow \mathbb{Z}_{p-1}^*$（满足 $\gcd(k, p-1) = 1$），计算 $r = g^k \bmod p$，求解：
     $$
     s \equiv k^{-1}(H(m) - x r) \pmod{p-1}
     $$
   - 验签：检查 $0 < r < p$ 且 $g^{H(m)} \equiv y^r r^s \pmod p$。
   - **缺点**：签名长达 $2\log_2 p$ 比特（如 3072 位模数对应 6144 位签名）；且若不经哈希直接签名，存在 Bleichenbacher 代数存在性伪造。

2. **DSA（Digital Signature Algorithm，NIST FIPS 186）**：
设 $q\mid p-1$ 是子群阶。下式 $H(m)$ 表示从摘要最左端取不超过 $q$ 位长的比特后转换所得整数。按 [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final)，DSA 仅用于按规定验证既有签名。
   - **签名**：采样 $k \leftarrow \mathbb{Z}_q^*$，计算：
     $$
     r = (g^k \bmod p) \bmod q, \qquad s = k^{-1}\big(H(m) + x r\big) \bmod q
     $$
     （若 $r=0$ 或 $s=0$ 则重新采样 $k$）。
   - **验签**：先验证公钥并检查 $1\le r,s<q$，再令 $w = s^{-1} \bmod q$，$u_1 = H(m)w \bmod q$，$u_2 = r w \bmod q$，检验：
     $$
     \big(g^{u_1} y^{u_2} \bmod p\big) \bmod q \stackrel{?}{=} r
     $$
   - **正确性**：$g^{u_1} y^{u_2} = g^{w(H(m)+xr)} = g^{s^{-1}(ks)} = g^k \pmod p$，再模 $q$ 必等于 $r$。

### 4.2 Schnorr 签名与多签 MuSig 核心直觉

Claus-Peter Schnorr (1989) 提出了一种极其简洁且具备严格可证明安全的签名方案（由于专利直至 2008 年才到期，早期工业界被迫采用了更复杂的 DSA/ECDSA）。Schnorr 签名本质上是将 **Schnorr 零知识身份认证 $\Sigma$-协议**通过 **Fiat-Shamir 启发式**转化为非交互式签名。

在素数阶循环群 $(\mathbb{G}, q, g)$ 上，私钥 $x \leftarrow \mathbb{Z}_q$，公钥 $X = g^x$：
- **签名 $\mathsf{Sign}(x, m)$**：
  1. 采样随机一次性标量 $k \leftarrow \mathbb{Z}_q^*$，计算承诺 $R = g^k$。
  2. 计算挑战值 $e = H(R \| X \| m) \in \mathbb{Z}_q$（绑入公钥 $X$ 可防范多用户密钥替换攻击）。
  3. 计算线性响应 $s = k + e x \bmod q$，输出签名 $\sigma = (R, s)$（或等价形式 $(e, s)$）。
- **验签 $\mathsf{Verify}(X, m, (R, s))$**：
  计算 $e = H(R \| X \| m)$，验证：
  $$
  g^s \stackrel{?}{=} R \cdot X^e
  $$
  正确性一目了然：$g^s = g^{k+ex} = g^k \cdot (g^x)^e = R \cdot X^e$。

**Schnorr 签名的三大现代优势**：
1. **可证明安全**：在随机预言机模型下，利用 **Pointcheval-Stern 分叉引理（Forking Lemma）**可将 EUF-CMA 严格归约至 DLP（详见 [[01_安全模型与可证明安全归约]]），而 DSA/ECDSA 至今在标准 DLP 下缺乏干净归约。
2. **完全线性结构与批量验签**：签名方程 $s = k + ex$ 没有任何模逆元运算，使得多个签名 $(R_i, s_i)$ 可通过随机权重 $z_i$ 在一次多标量乘法中批量验证：$g^{\sum z_i s_i} \stackrel{?}{=} \prod R_i^{z_i} X_i^{z_i e_i}$。
3. **非交互式密钥聚合与多签（MuSig / MuSig2）**：设 $n$ 个参与方持有公钥 $X_1, \dots, X_n$。若朴素求和聚合公钥 $\tilde{X} = \prod X_i$，敌手可发动 **Rogue-Key 攻击**（令 $X_n = g^\alpha \cdot (\prod_{i=1}^{n-1} X_i)^{-1}$ 独自伪造全员签名）。Maxwell-Poelstra-Seurin-Wuille 提出的 **MuSig** 通过给每个公钥乘以与整个公钥集合 $L = \{X_1, \dots, X_n\}$ 绑定的哈希系数 $a_i = H_{\text{agg}}(L, X_i)$，构造聚合公钥：
   $$
   \tilde{X} = \prod_{i=1}^n X_i^{a_i}
   $$
   各参与方仅需交互合并承诺 $R = \prod R_i$ 后各自计算部分签名 $s_i = k_i + e a_i x_i \bmod q$，最终相加 $s = \sum s_i \bmod q$，链上输出与**单方 Schnorr 签名字节完全不可区分**（已在 Bitcoin Taproot BIP-340 中规模部署）。

### 4.3 随机数 $k$ 绝对一次性原则与 RFC 6979

ElGamal、DSA 与 Schnorr 签名均共享一个致命的工程死穴：**临时随机数 $k$ 绝对不可重用，也不可存在可预测偏差**。以 Schnorr 签名为例，若对两条不同消息 $m_1 \neq m_2$ 意外复用了同一个 $k$（故承诺 $R$ 相同，挑战 $e_1 \neq e_2$），则：
$$
\begin{cases}
s_1 \equiv k + e_1 x \pmod q \\
s_2 \equiv k + e_2 x \pmod q
\end{cases}
\implies
x \equiv (s_1 - s_2)(e_1 - e_2)^{-1} \pmod q
$$
两式相减即在微秒内彻底暴露长期私钥 $x$（Sony PS3 ECDSA 私钥泄露即源于此）。

**标准防御（RFC 6979 确定性签名）**：彻底摒弃对运行时硬件 RNG 质量的盲目依赖，改用私钥 $x$ 与消息摘要 $H(m)$ 通过 **HMAC-DRBG** 确定性派生 $k = \mathsf{HMAC\text{-}DRBG}(x, H(m))$。这样同一消息产生确定签名，不同消息则呈现与真随机计算不可区分的独立 $k$（Ed25519 原生内置了类似确定性派生机制）。

---

## 5. 离散对数求解算法谱系与复杂度分析

给定循环群 $\mathbb{G}$（阶为 $n$）中生成元 $g$ 与目标 $h = g^x$，求解 $x$ 的算法分为**通用群算法**（仅利用群运算黑盒，适用于所有群包括椭圆曲线）与**特定表示算法**（利用有限域元素的整数分解结构）。

### 5.1 通用群下界（Shoup, 1997）

在**通用群模型（Generic Group Model, GGM）**下——即算法无法洞察群元素的内部编码，只能通过预言机执行群乘法与相等判断——Shoup 严格证明：任何求解素数阶 $q$ 循环群 DLP 的算法，其成功概率不超过 $O(T^2 / q)$，从而**任何通用群算法的时间复杂度下界为 $\Omega(\sqrt{q})$**。这说明下述 BSGS 与 Pollard-Rho 在通用群意义下已达渐近最优。

### 5.2 Shanks 小步大步算法（BSGS）

基于时空权衡（Time-Memory Trade-off）的确定性算法。令步长 $m = \lceil \sqrt{q} \rceil$，将未知离散对数 $x \in [0, q-1]$ 按 $m$ 进制分解：
$$
x = i \cdot m + j, \qquad 0 \le i, j < m
$$
则目标方程 $g^x = h$ 等价改写为：
$$
g^j = h \cdot (g^{-m})^i
$$
1. **小步（Baby Steps）**：预计算并存入哈希表 $\big\{\, (g^j,\; j) \mid j = 0, 1, \dots, m-1 \,\big\}$。
2. **大步（Giant Steps）**：计算 $\gamma = g^{-m}$，令 $cur = h$，依次迭代 $i = 0, 1, \dots, m-1$ 查询 $cur$ 是否命中哈希表；若命中对应 $j$，立即返回 $x = im + j$，否则更新 $cur \leftarrow cur \cdot \gamma$。

- **复杂度**：时间复杂度 $O(\sqrt{q})$，空间复杂度 $O(\sqrt{q})$。对于 256 位群，空间开销 $2^{128}$ 远超物理存储极限。

### 5.3 Pollard-Rho 随机游走与 Floyd 判圈

John Pollard (1978) 利用**生日悖论**与**伪随机游走碰撞**将空间开销骤降至 $O(1)$：

1. 将群 $\mathbb{G}$ 按确定性哈希或位特征划分为 3 个近似等大的不相交子集 $S_1, S_2, S_3$，定义确定性迭代函数 $f(X)$ 同时追踪表示形式 $X_i = g^{a_i} h^{b_i}$：
   $$
   (X_{i+1}, a_{i+1}, b_{i+1}) = \begin{cases}
   (X_i \cdot h,\; a_i,\; b_i + 1 \bmod q), & X_i \in S_1 \\
   (X_i^2,\; 2a_i \bmod q,\; 2b_i \bmod q), & X_i \in S_2 \\
   (X_i \cdot g,\; a_i + 1 \bmod q,\; b_i), & X_i \in S_3
   \end{cases}
   $$
2. **Floyd 判圈法（龟兔赛跑）**：维护慢指针 $(X_i, a_i, b_i)$（每步前进 1 次）与快指针 $(X_{2i}, a_{2i}, b_{2i})$（每步前进 2 次），无需存储历史节点，仅占 $O(1)$ 内存。
3. **碰撞求解**：由生日悖论，期望在 $\sqrt{\pi q / 2} \approx 1.25\sqrt{q}$ 步内必出现碰撞 $X_i = X_{2i}$，即：
   $$
   g^{a_i} h^{b_i} = g^{a_{2i}} h^{b_{2i}} \implies (b_{2i} - b_i) x \equiv a_i - a_{2i} \pmod q
   $$
   只要 $b_{2i} \not\equiv b_i \pmod q$（概率 $1 - 1/q$），直接乘逆元即可解出 $x$。工程并行化中常结合 **van Oorschot-Wiener 区分点（Distinguished Points）**方法，实现跨 $M$ 台机器的线性 $M\times$ 加速。

### 5.4 Pohlig-Hellman 群阶分解算法

若群 $\mathbb{G}$ 的阶 $n$ 非素数，其素因子分解为 $n = \prod_{k=1}^r p_k^{e_k}$：
1. 对每个素数幂 $p_k^{e_k}$，令 $g_k = g^{n / p_k^{e_k}}$ 与 $h_k = h^{n / p_k^{e_k}}$，将原问题投影到阶为 $p_k^{e_k}$ 的子群中求 $x_k = x \bmod p_k^{e_k}$。
2. 在 $p_k^{e_k}$ 阶子群中，将 $x_k$ 写成 $p_k$-进制展开 $x_k = c_0 + c_1 p_k + \dots + c_{e_k-1} p_k^{e_k-1}$，逐位投影至素数阶 $p_k$ 子群，仅需 $e_k$ 次 $O(\sqrt{p_k})$ 求解即可确定所有系数 $c_j$。
3. 最后利用中国剩余定理（CRT）合并所有同余方程 $x \equiv x_k \pmod{p_k^{e_k}}$，还原唯一 $x \bmod n$。

- **总复杂度**：$O\Big(\sum_{k=1}^r e_k (\log n + \sqrt{p_k})\Big)$。**启示**：离散对数群的安全性仅取决于群阶的**最大素因子**，若群阶光滑则被瞬间攻破！

### 5.5 有限域上的次指数算法：指数微积分与 NFS-DL

在有限域乘法群 $\mathbb{F}_p^*$ 中，元素可以视为整数并分解为小素数乘积，这一**非通用代数结构**彻底打破了 $\Omega(\sqrt{p})$ 下界：

1. **指数微积分（Index Calculus）**：
   - **选定因子基（Factor Base）**：选取所有不超过界限 $B$ 的小素数 $\mathcal{B} = \{p_1, p_2, \dots, p_k\}$。
   - **关系收集**：随机采样 $r$，测试 $g^r \bmod p$ 是否在 $\mathcal{B}$ 上完全分解（$B$-光滑）：$g^r \equiv \prod_{j=1}^k p_j^{e_j} \pmod p$，得线性方程 $r \equiv \sum_{j=1}^k e_j \log_g p_j \pmod{p-1}$。
   - **稀疏线性代数**：收集略多于 $k$ 个独立关系后，在模 $q$ 下求解所有小素数的离散对数 $\log_g p_j$。
   - **个体对数求解**：随机采样 $s$ 直至 $h \cdot g^s \bmod p$ 在 $\mathcal{B}$ 上光滑：$h \cdot g^s \equiv \prod p_j^{f_j} \pmod p$，立得 $\log_g h \equiv (\sum f_j \log_g p_j - s) \pmod q$。
   - **复杂度**：优化参数 $B$ 后达到亚指数复杂度 $L_p[1/2, \sqrt{2}]$。
2. **数域筛法离散对数（NFS-DL）**：将 GNFS 的代数数域筛法迁移至有限域 $\mathbb{F}_p^*$，渐近复杂度降至：
   $$
   L_p\Big[1/3,\; (64/9)^{1/3}\Big]
   $$
   （而在小特征有限域 $\mathbb{F}_{2^m}^*$ 上，Barbulescu-Gaudry-Joux-Thomé 于 2013 年提出了**准多项式时间**算法 $L_{2^m}[0 + o(1)]$，直接宣告小特征域配对与 DLP 彻底出局）。

### 5.6 DLP 求解算法全景对比

| 算法 | 适用群 | 时间复杂度 | 空间复杂度 | 关键制约与防护策略 |
| :--- | :--- | :--- | :--- | :--- |
| **Shanks BSGS** | 任意循环群 | $O(\sqrt{q})$ | $O(\sqrt{q})$ | 内存瓶颈严重；群阶 $\ge 256$ 位即不可行 |
| **Pollard-Rho** | 任意循环群 | $O(\sqrt{q})$ | $O(1)$ | 通用群最优；ECC 的核心安全基准 |
| **Pohlig-Hellman** | 合数阶循环群 | $O(\sum e_i(\log n + \sqrt{p_i}))$ | $O(1)$ | **必须使用大素数阶子群**（$\operatorname{bitlen}(q) \ge 256$） |
| **Index Calculus** | 有限域 $\mathbb{F}_p^*$ | $L_p[1/2, \sqrt{2}]$ | $L_p[1/2, c]$ | 需增大有限域特征 $p$ 的比特长度 |
| **NFS-DL** | 素域 $\mathbb{F}_p^*$ | $L_p[1/3, (64/9)^{1/3}]$ | 亚指数 | **128 位安全需 $\operatorname{bitlen}(p) \ge 3072$ 位**（与 RSA 等长） |
| **Shor 量子算法** | 任意有限阿贝尔群 | $O((\log q)^3)$ | 多项式量子比特 | 全面攻破经典与椭圆曲线 DLP |

---

## 关联知识图谱

- **底层群论与域论**：[[02_抽象代数与有限域]]
- **向更高维群演进**：[[03_椭圆曲线密码ECC与签名]]（ECDLP 如何免疫指数微积分，ECDSA / Ed25519 / BLS）
- **严格归约实战**：[[01_安全模型与可证明安全归约]]（ElGamal IND-CPA 完整归约、分叉引理与 Schnorr 证明）
- **高阶协议应用**：[[01_身份认证密钥交换与TLS13]]、[[02_零知识证明ZKP全景]]（Schnorr $\Sigma$-协议）
- **参考代码实验**。`advanced_crypto.py` 的 `schnorr_nizk_prove` 和 `schnorr_nizk_verify` 演示知识证明。不要将其当作本章数字签名或密钥协商接口。
