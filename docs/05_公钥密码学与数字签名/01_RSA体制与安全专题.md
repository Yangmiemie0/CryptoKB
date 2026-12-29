---
id: pk-rsa
title: RSA 体制与安全专题
category: 05_公钥密码学与数字签名
order: 1
level: 基础 → 硕博核心
prerequisites: [math-number-theory, math-info-complexity]
tags: [RSA, CRT加速, OAEP, PSS, 数论分析, 大整数分解]
summary: 系统推导 RSA 密钥生成、加解密与签名的正确性、CRT 加速、OAEP/PSS 填充标准，以及各类经典数论安全边界与分解算法。
code_ref: asymmetric.py
---

# RSA 体制与安全专题

## 1. 陷门单向置换直觉与 RSA 完整算法

1976 年 Diffie 与 Hellman 提出公钥密码学的核心构想——**陷门单向函数（Trapdoor One-Way Function, TOWF）**：存在一族易于正向计算但难以求逆的函数 $f_{pk}$，只有掌握额外秘密信息（陷门 $sk$）的人才能在多项式时间内求逆 $f_{pk}^{-1}$。1977 年 Rivest、Shamir 与 Adleman 提出 **RSA 体制**，其本质是定义在环 $\mathbb{Z}_N$ 上的**陷门单向置换**：

- **正向易算**：给定大合数 $N = pq$ 与公钥指数 $e$，计算模幂 $x \mapsto x^e \bmod N$ 通过快速平方-乘算法仅需 $O(\log e \cdot \log^2 N)$ 比特运算。
- **逆向困难（RSA 问题）**：未知 $N$ 的素因子分解 $(p, q)$ 时，从随机 $y \in \mathbb{Z}_N^*$ 中求解 $e$ 次方根 $x = y^{1/e} \bmod N$ 被认为计算不可行（目前已知最优通解仍依赖于分解 $N$）。
- **陷门求逆**：掌握 $(p, q)$ 即可计算出群阶 $\varphi(N) = (p-1)(q-1)$，进而由扩展欧几里得算法求出乘法逆元 $d = e^{-1} \bmod \varphi(N)$，瞬间完成开方 $y^d \bmod N = x$。

### 1.1 形式化算法定义

1. **密钥生成 $\mathsf{KeyGen}(1^\lambda)$**：
   - 独立均匀选取两个等长（如各 $\lambda/2$ 比特）的大素数 $p \neq q$，计算模数 $N = pq$。
   - 计算欧拉函数 $\varphi(N) = (p-1)(q-1)$，或在工程标准（如 PKCS#1 / FIPS 186-5）中使用更紧致的 **Carmichael 函数** $\lambda(N) = \operatorname{lcm}(p-1, q-1)$。
   - 选取公钥指数 $e$ 满足 $1 < e < \varphi(N)$ 且 $\gcd(e, \varphi(N)) = 1$（工业界最常取费马素数 $e = 65537 = 2^{16}+1$，其二进制汉明重量仅为 $2$，加密与验签极快）。
   - 计算私钥指数 $d \equiv e^{-1} \pmod{\varphi(N)}$（或模 $\lambda(N)$）。
   - 输出公钥 $pk = (N, e)$，私钥 $sk = (N, d, p, q)$（实际常缓存 CRT 参数）。

2. **教科书 RSA 加解密与签名**：
   - **加密**：明文 $m \in \mathbb{Z}_N$，计算密文 $c = m^e \bmod N$。
   - **解密**：计算 $m = c^d \bmod N$。
   - **签名**：对消息哈希代表 $h \in \mathbb{Z}_N$，计算签名 $\sigma = h^d \bmod N$。
   - **验签**：验证 $\sigma^e \bmod N \stackrel{?}{=} h$。

> [!NOTE]
> 使用 $\lambda(N) = \operatorname{lcm}(p-1, q-1)$ 生成的 $d'$ 比模 $\varphi(N)$ 生成的 $d$ 更小（因 $\lambda(N) \mid \varphi(N)$），且对任意 $m \in \mathbb{Z}_N$ 同样满足 $m^{ed'} \equiv m \pmod N$，因为 $ed' - 1$ 同时是 $p-1$ 与 $q-1$ 的倍数。

---

## 2. RSA 正确性的完整严谨证明

许多入门教材仅用欧拉定理证明 $\gcd(m, N) = 1$ 时的正确性，然而当 $m$ 恰好是 $p$ 或 $q$ 的倍数（即 $\gcd(m, N) > 1$）时，欧拉定理不再适用。严格意义上必须结合**费马小定理**与**中国剩余定理（CRT）**覆盖整个环 $\mathbb{Z}_N$。

**定理（RSA 全局正确性）**：设 $N = pq$（$p, q$ 为互异素数），$ed \equiv 1 \pmod{\lambda(N)}$（特别地当 $ed \equiv 1 \pmod{\varphi(N)}$ 时成立），则对**任意** $m \in \mathbb{Z}_N$，均有：
$$
(m^e)^d \equiv m^{ed} \equiv m \pmod N
$$

**证明**：由条件存在非负整数 $k$ 使得 $ed = 1 + k \cdot \lambda(N)$。因 $(p-1) \mid \lambda(N)$ 且 $(q-1) \mid \lambda(N)$，存在整数 $k_p, k_q$ 使得：
$$
ed = 1 + k_p(p-1) = 1 + k_q(q-1)
$$
先考察模 $p$ 同余关系，分两种情形：
1. **情形 A（$p \nmid m$）**：由费马小定理得 $m^{p-1} \equiv 1 \pmod p$，从而
   $$
   m^{ed} = m \cdot (m^{p-1})^{k_p} \equiv m \cdot 1^{k_p} \equiv m \pmod p
   $$
2. **情形 B（$p \mid m$）**：此时 $m \equiv 0 \pmod p$，由于 $ed \ge 1$，显然有
   $$
   m^{ed} \equiv 0^{ed} \equiv 0 \equiv m \pmod p
   $$
综上，无论 $p$ 是否整除 $m$，恒有 $m^{ed} \equiv m \pmod p$。由对称性，对素数 $q$ 亦恒有 $m^{ed} \equiv m \pmod q$。

由于 $\gcd(p, q) = 1$，根据中国剩余定理（详见 [[01_初等数论与模运算]]），联立两式即得 $p \mid (m^{ed} - m)$ 且 $q \mid (m^{ed} - m) \implies pq \mid (m^{ed} - m)$，故：
$$
m^{ed} \equiv m \pmod N \qquad \blacksquare
$$

---

## 3. CRT 解密加速原理与 Garner 算法

私钥指数 $d$ 通常与模数 $N$ 同比特长度（如 2048 位），直接计算 $c^d \bmod N$ 的时间复杂度在经典乘法下为 $O((\log N)^3)$，计算开销比小公钥 $e$ 的加密高出两个数量级。利用环同构 $\mathbb{Z}_N \cong \mathbb{Z}_p \times \mathbb{Z}_q$，可将一次大模幂分解为两次半长模幂。

### 3.1 4 倍理论提速推导

设模数比特长度为 $n = \log_2 N$，则 $p, q$ 比特长度均为 $n/2$。私钥持有者预计算：
$$
d_p = d \bmod (p-1), \quad d_q = d \bmod (q-1), \quad q_{\text{inv}} = q^{-1} \bmod p
$$
解密密文 $c$ 时，先约减底数并分别在半长模数下做模幂：
$$
m_p = (c \bmod p)^{d_p} \bmod p, \qquad m_q = (c \bmod q)^{d_q} \bmod q
$$
由经典二次乘法复杂度估算：单次模幂操作成本与 $(\text{指数长度}) \times (\text{模数长度})^2$ 成正比。直接计算开销为 $C_{\text{direct}} \propto n \cdot n^2 = n^3$；而两次半长模幂总开销为：
$$
C_{\text{CRT}} \propto 2 \times \left(\frac{n}{2}\right) \cdot \left(\frac{n}{2}\right)^2 = \frac{1}{4} n^3
$$
因此 CRT 解密可带来约 **$4\times$ 的理论加速比**（若采用 Karatsuba 乘法 $O(n^{1.585})$，理论提速约为 $2^{2.585}/2 \approx 3\times$）。

### 3.2 Garner 重组算法与故障注入风险

为避免标准 CRT 公式中模 $N$ 的大数乘法与取模，工程标准（PKCS#1 v2.2）普遍采用 **Garner 算法**合并 $(m_p, m_q)$：
$$
h = q_{\text{inv}} \cdot (m_p - m_q) \bmod p, \qquad m = m_q + h \cdot q
$$
**验证**：
- 模 $q$：$m \equiv m_q + 0 \equiv m_q \pmod q$；
- 模 $p$：$m \equiv m_q + q_{\text{inv}} \cdot q (m_p - m_q) \equiv m_q + (m_p - m_q) \equiv m_p \pmod p$；
- 范围：由于 $0 \le m_q < q$ 且 $0 \le h \le p-1$，故 $0 \le m \le (q-1) + (p-1)q = pq - 1 = N - 1$，完全无需再对 $N$ 取模。

> [!WARNING]
> **Bellcore CRT 故障攻击（Boneh-DeMillo-Lipton, 1997）**：若物理故障注入导致 CRT 签名中 $m_p$ 计算出错（变为 $\tilde{m}_p \neq m_p$）而 $m_q$ 正确，则错误签名 $\tilde{\sigma}$ 满足 $\tilde{\sigma}^e \equiv m \pmod q$ 但 $\tilde{\sigma}^e \not\equiv m \pmod p$。此时敌手仅需单次故障签名即可通过
> $$q = \gcd(\tilde{\sigma}^e - m \bmod N, N)$$
> 在毫秒内彻底分解 $N$！工程实现必须在输出 CRT 签名后执行廉价的验签核对（$\sigma^e \stackrel{?}{\equiv} m \pmod N$）或引入随机致盲（Blinding）。

---

## 4. 教科书 RSA 的结构性缺陷与 PKCS#1 v2.2 填充标准

直接使用 $c = m^e \bmod N$ 与 $\sigma = m^d \bmod N$ 被称为**教科书 RSA（Textbook RSA）**，在实际应用中存在致命结构缺陷：

1. **确定性加密（破坏 IND-CPA）**：相同明文必映射到相同密文；敌手在 IND-CPA 游戏中可直接用公钥加密 $m_0, m_1$ 与挑战密文 $c^*$ 比对，以优势 $1$ 获胜。
2. **乘法同态与可延展性（破坏 IND-CCA / EUF-CMA）**：
   $$
   \mathsf{Enc}(m_1) \cdot \mathsf{Enc}(m_2) \equiv m_1^e m_2^e \equiv (m_1 m_2)^e \equiv \mathsf{Enc}(m_1 m_2 \bmod N) \pmod N
   $$
   - **选择密文解密**：要解密目标密文 $c$，选取随机 $r \in \mathbb{Z}_N^*$，向解密预言机询问 $c' = c \cdot r^e \bmod N \neq c$，获答复 $m' = mr \bmod N$，即得 $m = m' r^{-1} \bmod N$。
   - **存在性签名伪造**：已知 $m_1, m_2$ 的签名 $\sigma_1, \sigma_2$，无需私钥即可伪造 $m_3 = m_1 m_2 \bmod N$ 的合法签名 $\sigma_3 = \sigma_1 \sigma_2 \bmod N$；甚至可任选 $\sigma$ 反推消息 $m = \sigma^e \bmod N$（无消息攻击下的伪造）。
3. **小明文直接开方**：当 $e=3$ 且 $m < N^{1/3}$ 时，$m^3 < N$ 不发生模约减，直接在整数域开立方根即可恢复 $m$。

为此，现代密码学通过 **PKCS#1 v2.2（RFC 8017）** 引入带随机化与单向哈希的填充变换：**RSA-OAEP**（加密）与 **RSA-PSS**（签名）。

### 4.1 RSA-OAEP（最优非对称加密填充）

由 Bellare 与 Rogaway (1994) 提出，OAEP 本质上是在 RSA 模幂前置一个 **2 轮 Feistel 型全或无变换（All-or-Nothing Transform）**。设密钥字节长度对应的比特空间为 $k$，引入两个由哈希函数通过掩码生成函数（MGF1）构造的随机预言机 $G: \{0,1\}^{k_0} \to \{0,1\}^{k - k_0}$ 与 $H: \{0,1\}^{k - k_0} \to \{0,1\}^{k_0}$：

```text
   M || lHash || 00...00 || 0x01          r (随机种子, k_0 比特)
                │                                    │
                │            ┌───────────┐           │
                ├──── ⊕ ◄────┤   G (MGF) │◄──────────┤
                │            └───────────┘           │
                ▼ X                                  │
                │            ┌───────────┐           │
                ├───────────►│   H (MGF) ├────► ⊕ ───┤
                │            └───────────┘           │
                ▼ X                                  ▼ Y
               EM = 0x00 || Y || X   ──►  c = EM^e mod N
```

- **编码**：数据块 $DB = \operatorname{Hash}(L) \| \text{PS}(0\text{x}00\dots) \| 0\text{x}01 \| M$，随机采样种子 $r \leftarrow \{0,1\}^{k_0}$，计算：
  $$
  X = DB \oplus G(r), \qquad Y = r \oplus H(X), \qquad EM = 0\text{x}00 \| Y \| X
  $$
  再执行 RSA 加密 $c = EM^e \bmod N$。
- **解密**：恢复 $EM = c^d \bmod N$，拆分 $(0\text{x}00, Y, X)$，反向计算 $r = Y \oplus H(X)$ 与 $DB = X \oplus G(r)$；**严格校验**前导字节 $0\text{x}00$、$\operatorname{Hash}(L)$ 以及填充定界符 `0x01`，任一不符即输出 $\perp$。
- **IND-CCA2 归约核心思想**：Shoup (2001) 曾指出一般陷门置换下的 OAEP 仅具 IND-CCA1 安全性；随后 Fujisaki-Okamoto-Pointcheval-Stern（FOPS 2001）证明了利用 RSA 自身的**部分域单向性（Partial-Domain One-Wayness，即仅求 $EM$ 的高位 $Y$ 亦与完整求逆等价）**，RSA-OAEP 在随机预言机模型（ROM）下严格达到 **IND-CCA2** 安全。归约中，挑战者通过监控敌手对 $G, H$ 的查询记录，无需私钥即可判断敌手提交给解密预言机的任意密文 $c$ 是否由已知的 $(X, Y)$ 合法构造，若不在查询表中则该密文校验通过的概率可忽略，直接拒绝。

### 4.2 RSA-PSS（概率签名方案）

Bellare 与 Rogaway (1996) 提出的 **RSA-PSS** 在签名前注入随机盐（Salt，典型长度为哈希输出长度 $sLen = hLen$）：

1. 生成随机盐 $salt \leftarrow \{0,1\}^{sLen}$，计算带固定前导零的摘要 $H' = \operatorname{Hash}(0^{64} \| \operatorname{Hash}(M) \| salt)$。
2. 构造数据块 $DB = \text{PS} \| 0\text{x}01 \| salt$，掩码化 $maskedDB = DB \oplus \operatorname{MGF}(H')$。
3. 拼接编码消息 $EM = maskedDB \| H' \| 0\text{x}bc$（清零最高位确保 $EM < N$），签名 $\sigma = EM^d \bmod N$。

**相较于 RSA-FDH（全领域哈希）的理论跃升**：传统确定性 RSA-FDH（$\sigma = H(M)^d \bmod N$）的 EUF-CMA 归约存在至少 $O(q_S)$ 的安全损失（详见 [[01_安全模型与可证明安全归约]]）；而 RSA-PSS 凭借随机盐机制，使归约算法可以将所有合法签名查询与挑战实例完美解耦，在 ROM 下实现了从 RSA 问题到 EUF-CMA 的**紧致归约（Tight Reduction）**，消除了随签名次数增长的安全衰减。

---

## 5. 经典数论安全边界与攻击理论

即便 RSA 的大整数分解问题本身困难，**不当的参数选取、多用户共享模数或薄弱填充**都会触发多项式时间代数攻击。

### 5.1 小私钥指数边界：Wiener 与 Boneh-Durfee

为了加快解密速度，早期实现曾尝试选取较小的私钥指数 $d$，但这会直接暴露密钥：

1. **Wiener 界（1990）**：当 $q < p < 2q$ 且满足
   $$
   d < \frac{1}{3} N^{1/4}
   $$
   时，可在多项式时间内恢复私钥 $d$。
   - **原理**：由 $ed - k\varphi(N) = 1$ 两端同除 $d\varphi(N)$，结合 $N - \varphi(N) = p + q - 1 < 3\sqrt{N}$，可得：
     $$
     \left| \frac{e}{N} - \frac{k}{d} \right| = \left| \frac{ed - kN}{dN} \right| = \left| \frac{1 - k(N-\varphi(N))}{dN} \right| < \frac{3k\sqrt{N}}{dN} < \frac{3}{\sqrt{N}} < \frac{1}{2d^2}
     $$
     根据 **Legendre 连分数定理**，若 $|\alpha - k/d| < \frac{1}{2d^2}$，则 $k/d$ 必然是 $\alpha = e/N$ 的连分数展开中的某个**渐近分数（Convergent）**。依次枚举 $e/N$ 的 $O(\log N)$ 个渐近分数即可验证并解出 $p, q$。
2. **Boneh-Durfee 界（1999）**：利用 Coppersmith 双变量模多项式格基规约技术，将不安全边界显著推进至：
   $$
   d < N^{1 - \frac{1}{\sqrt{2}}} \approx N^{0.292}
   $$
   学术界普遍猜想 $d < N^{0.5}$ 均存在潜在风险，因此现代标准强制 $d$ 保持完整随机长度（接近 $N$）。

### 5.2 小公钥广播：Håstad 广播场景

当公钥指数 $e$ 较小（如 $e=3$），且发送方将**同一明文 $m$** 用相同 $e$ 加密发送给 $e$ 个拥有不同模数 $N_1, N_2, \dots, N_e$ 的接收者时（假设两两互素，否则 $\gcd$ 直接分解）：
$$
c_i \equiv m^e \pmod{N_i}, \qquad i = 1, 2, \dots, e
$$
敌手利用中国剩余定理合并得到唯一 $C \in [0, \prod_{i=1}^e N_i)$ 满足 $C \equiv m^e \pmod{\prod N_i}$。由于对所有 $i$ 有 $m < N_i$，必然有 $m^e < \prod_{i=1}^e N_i$，因此**未发生模约减**，直接计算实数 $e$ 次方根 $m = \sqrt[e]{C}$ 即可瞬间解密。

Håstad 进一步利用 Coppersmith 方法证明：即便每条消息前添加了已知的线性填充 $f_i(m) = a_i m + b_i$（如不同时间戳或接收者 ID），只要收集到约 $e$ 个密文，仍可在多项式时间内恢复 $m$。

### 5.3 Coppersmith 定理：短明文与部分密钥泄露

Don Coppersmith (1996) 将格基规约算法（LLL，详见 [[04_格理论与困难问题]]）引入模多项式求根领域，建立了现代 RSA 代数分析的统一引擎：

**Coppersmith 定理（单变量模多项式小根）**：设 $N$ 为未知分解的整数，$f(x) \in \mathbb{Z}[x]$ 为首一 $d$ 次多项式。给定参数 $\epsilon > 0$，存在时间复杂度关于 $(\log N, d, 1/\epsilon)$ 多项式的算法，能找出所有满足
$$
f(x_0) \equiv 0 \pmod N \quad \text{且} \quad |x_0| \le N^{\frac{1}{d} - \epsilon}
$$
的整数根 $x_0$。更一般地，对于模未知因子 $p \ge N^\beta$ 的多项式 $f(x) \equiv 0 \pmod p$，可求出界限 $|x_0| \le N^{\beta^2 / d - \epsilon}$ 内的小根。

**三大经典推论**：
- **立体关联消息（Franklin-Reiter）与短填充**：当 $e=3$ 且已知两条明文满足线性关系或明文大部分比特已知（仅未知低位 $\le \frac{1}{e} \log N$ 比特）时，可在多项式时间内恢复完整明文。
- **部分素因子泄露（Factoring with High/Low Bits Known）**：取 $d=1, \beta=1/2$，若通过侧信道泄露了素数 $p$ 的高位（或低位）至少 $\frac{1}{2} \log_2 p = \frac{1}{4} \log_2 N$ 比特，令 $f(x) = \tilde{p} + x \equiv 0 \pmod p$，由于 $|x_0| < N^{1/4}$，Coppersmith 算法立即可分解 $N$！
- **部分私钥指数泄露**：已知 $d$ 的四分之一低位比特或一定比例高位比特，在 $e$ 较小时亦可恢复全部私钥。

### 5.4 共模问题（Common Modulus）

若多个用户共享同一模数 $N$：
1. **同明文共模解密**：若同一消息 $m$ 分别用两个互素的公钥指数 $e_1, e_2$（$\gcd(e_1, e_2) = 1$）加密得到 $c_1 = m^{e_1} \bmod N$ 与 $c_2 = m^{e_2} \bmod N$，敌手用扩展欧几里得算法求得整数 $u, v$ 使 $u e_1 + v e_2 = 1$，则无需私钥即可恢复：
   $$
   c_1^u c_2^v \equiv m^{u e_1 + v e_2} \equiv m^1 \equiv m \pmod N
   $$
2. **内部人员分解 $N$**：任何持有一对 $(e_1, d_1)$ 的内部用户已知 $K = e_1 d_1 - 1$ 是 $\varphi(N)$ 的倍数；利用随机概率分解算法（将 $K = 2^s t$，随机选 $g \in \mathbb{Z}_N^*$ 反复平方寻找 $1$ 的非平凡平方根 $x \not\equiv \pm 1 \pmod N$ 但 $x^2 \equiv 1 \pmod N$），即可以每次不低于 $1/2$ 的概率通过 $\gcd(x-1, N)$ 分解 $N$，从而算出同模数下所有其他用户的私钥。**结论：每个 RSA 实体必须独立生成专属模数 $N$。**

### 5.5 PKCS#1 v1.5 填充预言机（Bleichenbacher 理论结论）

老旧的 PKCS#1 v1.5 加密格式要求解密后的字节串必须以固定两字节 `0x00 || 0x02` 开头（即整数落入区间 $[2B, 3B - 1]$，其中 $B = 2^{8(k-2)}$）。

Bleichenbacher (1998) 证明：只要服务端因填充错误与业务错误返回可区分的响应（哪怕仅通过微秒级耗时差异），即构成一个**合法性预言机（PKCS#1 Conforming Oracle）**。敌手利用 RSA 乘法同态构造自适应查询 $c' = c \cdot s^e \bmod N$（对应明文 $m \cdot s \bmod N$）：
- 每当预言机返回“合法”，敌手即获知 $2B \le ms - rN \le 3B - 1$；
- 通过系统搜索乘子 $s_i$ 并不断对可能区间集合 $M_i = \bigcup [a, b]$ 取交缩减，平均仅需约 $2^{20}$（约一百万次，现代优化版本如 ROBOT 与 Marvin 可进一步降低）预言机查询，即可将区间收缩至单点，完全解密任意目标密文（包括 TLS RSA 密钥交换中的 Pre-Master Secret）。

**现代工程防护**：全面弃用 PKCS#1 v1.5 加密（TLS 1.3 已彻底移除 RSA 密钥传输），迁移至 RSA-OAEP；在不得不兼容的遗留系统中，必须采用**恒定时间隐式拒绝（Implicit Rejection）**——即使填充不合法也用确定性伪随机值继续执行后续协议，严禁暴露任何填充校验状态。

---

## 6. 大整数分解算法演进与安全参数标准

RSA 的终极防线是大整数分解问题（IFP）的计算复杂度。渐近复杂度通常用亚指数记号 $L$-notation 表示：
$$
L_N[\alpha, c] = \exp\Big((c + o(1)) (\ln N)^\alpha (\ln \ln N)^{1-\alpha}\Big)
$$
其中 $\alpha = 0$ 对应多项式时间，$\alpha = 1$ 对应全指数时间，$0 < \alpha < 1$ 为亚指数时间。

| 算法类别 | 代表算法 | 渐近时间复杂度 | 核心数学机制与适用场景 |
| :--- | :--- | :--- | :--- |
| **特殊结构分解** | Pollard $p-1$ (1974) | $O(B \log B \cdot \log^2 N)$ | 若 $p-1$ 为 $B$-光滑数，取 $M=\operatorname{lcm}(1,\dots,B)$，由费马小定理 $p \mid \gcd(a^M-1, N)$ |
| **特殊结构分解** | Lenstra 椭圆曲线法 ECM (1987) | $L_p[1/2, \sqrt{2}]$ | 将 $p-1$ 的单群替换为随机椭圆曲线群 $E(\mathbb{F}_p)$，复杂度仅依赖**最小素因子 $p$** |
| **通用平方同余** | 二次筛法 QS (Pomerance, 1981) | $L_N[1/2, 1]$ | 构造 $x^2 \equiv y^2 \pmod N$，通过多项式筛法在因子基上寻找 $B$-光滑数；$<100$ 位十进制最优 |
| **通用数域筛法** | 一般数域筛法 GNFS (1990s) | $L_N\big[1/3, (64/9)^{1/3}\big]$ | 将平方同余推广至代数数域的整数环，当前已知最优经典通用分解算法（$(64/9)^{1/3} \approx 1.923$） |
| **量子算法** | Shor 算法 (1994) | $O((\log N)^3)$ | 利用量子傅里叶变换（QFT）在多项式时间内求模 $N$ 阶 $r$，彻底瓦解经典 RSA 安全 |

> [!TIP]
> **世界纪录里程碑**：2020 年 Boudot 等人利用 GNFS 成功分解了 **RSA-250**（829 比特，耗费约 2700 核·年），进一步验证了 1024 位 RSA 已处于危险边缘。

### NIST SP 800-57 密钥长度与安全强度建议

由于 GNFS 的亚指数增长远快于对称密码的指数增长，RSA 密钥长度需随安全等级急剧膨胀：

| 等价对称安全强度（比特） | RSA 最小模数长度（比特） | 等价 ECC 群阶（比特） | NIST / 工业界合规建议 |
| :---: | :---: | :---: | :--- |
| 80 | 1024 | 160 | **已弃用（不安全）**，禁止新系统使用 |
| 112 | 2048 | 224 | 2030 年前过渡期最低基线（当前 Web PKI 主流） |
| 128 | **3072** | **256** | **现代长期安全推荐标准**（对应 AES-128） |
| ~140+ | 4096 | — | 高敏感根 CA 与长期归档常用（加解密开销约 2048 位的 $6\text{–}8\times$） |
| 192 | 7680 | 384 | 极少直接部署（性能退化严重，优先采用 ECC 或 PQC） |
| 256 | 15360 | 512 | 仅具理论对照意义 |

---

## 关联知识图谱

- **前置数论基石**：[[01_初等数论与模运算]]（欧拉定理、费马小定理、CRT、扩展欧几里得）
- **困难假设与归约**：[[01_安全模型与可证明安全归约]]（RSA-FDH/PSS 的 ROM 证明、IND-CCA2 与 EUF-CMA 形式化定义）
- **代数分析工具**：[[04_格理论与困难问题]]（LLL 规约与 Coppersmith 格构造）
- **对称与后量子视野**：[[03_椭圆曲线密码ECC与签名]]、[[01_后量子密码学PQC全景]]（Shor 算法威胁与 ML-KEM/ML-DSA 替代）
- **参考代码实验**。`asymmetric.py` 中的 `rsa_encrypt_int` 和 `rsa_decrypt_crt` 只演示整数接口，未实现 OAEP/PSS。
