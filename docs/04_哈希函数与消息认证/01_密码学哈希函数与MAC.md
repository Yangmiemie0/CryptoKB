---
id: hash-mac-kdf
title: 密码学哈希函数与消息认证码
category: 04_哈希函数与消息认证
order: 1
level: 基础 → 硕博核心
prerequisites: [math-info-complexity, sym-block-aes]
tags: [哈希函数, SHA-256, SHA-3, Keccak, 海绵结构, HMAC, HKDF, Argon2]
summary: 系统讲解哈希三大安全属性与生日界、Merkle-Damgård 与长度扩展问题、海绵结构与 SHA-3、HMAC 可证明安全以及 KDF/口令哈希。
code_ref: hash_mac.py
---

# 密码学哈希函数与消息认证码

## 1. 直观引入：数字世界的指纹与完整性的基石

**密码学哈希函数（Cryptographic Hash Function）** $H : \{0,1\}^* \to \{0,1\}^n$ 将任意长度的输入消息压缩映射为固定长度（如 $n = 256$ 比特）的“数字指纹（摘要，Digest）”。它在现代密码学中无处不在：数字签名（Hash-and-Sign）、承诺方案、Merkle 树与区块链共识、消息认证码（HMAC）以及密钥派生（KDF）。

而当通信双方共享秘密密钥 $K$、需要防范传输中消息被主动篡改或伪造时，无密钥哈希不足以防止攻击者替换消息并重算哈希，此时需要带密钥的**消息认证码（Message Authentication Code, MAC）**来严格保障数据完整性与来源认证性。

---

## 2. 密码学哈希函数的三大安全属性与生日界

### 2.1 三大核心安全定义与蕴含关系

严格来说，在渐近可证明安全中需讨论带密钥/索引的哈希函数族 $\{H_s\}$（避免非一致敌手硬编码已知碰撞）；在无密钥标准算法（如 SHA-256）中采用实际计算复杂度表述：

1. **抗原像性（Preimage Resistance / 单向性）**：给定随机输出摘要 $y \in \{0,1\}^n$，寻找任意输入 $x$ 使得 $H(x) = y$ 在计算上不可行。通用穷举界为 $\Theta(2^n)$。
2. **抗第二原像性（Second-Preimage Resistance / 弱抗碰撞性）**：给定特定输入 $x_1$，寻找另一个不同输入 $x_2 \neq x_1$ 使得 $H(x_2) = H(x_1)$ 在计算上不可行。通用穷举界为 $\Theta(2^n)$。
3. **抗碰撞性（Collision Resistance / 强抗碰撞性）**：寻找**任意**一对不同输入 $(x_1, x_2)$（$x_1 \neq x_2$）使得 $H(x_1) = H(x_2)$ 在计算上不可行。受生日悖论制约，通用界仅为 $\Theta(2^{n/2})$。

**比较属性前要固定实验。** 若第二原像实验中的目标消息能在给定函数索引后按规定分布高效采样，那么找到不同的第二原像也就给出了一对碰撞。若目标先于索引选定，或对所有目标分别量化，应重新检查所用定义。

抗原像与抗第二原像的挑战输入不同。仅知道消息长度比摘要长一位，无法推出每个摘要都有两个等可能原像。使用压缩条件时，应写出输入分布、输出分布以及压缩量随安全参数的变化。

### 2.2 生日悖论的严格数学推导与无内存碰撞算法

将理想哈希建模为输出空间大小 $N = 2^n$ 的随机预言机。独立采样 $q$ 个不同输入 $x_1, \dots, x_q$，全部输出互不碰撞的概率为：
$$P_{\text{no-coll}} = \prod_{i=0}^{q-1} \left(1 - \frac{i}{N}\right)$$
利用不等式 $1 - u \approx e^{-u}$（当 $u \ll 1$ 精确度极高）：
$$P_{\text{no-coll}} \approx \exp\left( - \sum_{i=0}^{q-1} \frac{i}{N} \right) = \exp\left( - \frac{q(q-1)}{2N} \right)$$
令碰撞概率 $P_{\text{coll}} = 1 - P_{\text{no-coll}} = \frac{1}{2}$，解得 $50\%$ 碰撞阈值：
$$\frac{q(q-1)}{2N} \approx \ln 2 \implies q \approx \sqrt{2 \ln 2} \cdot \sqrt{N} \approx 1.1774 \cdot 2^{n/2}$$

**无内存碰撞寻找（Floyd 判圈 / Pollard-Rho 算法）**：朴素生日搜索需存储 $O(2^{n/2})$ 个哈希值（内存开销巨大）。构造迭代序列 $x_{i+1} = H(x_i)$：由于状态空间有限，该序列必然在约 $\sqrt{\pi N / 2} \approx 1.25 \cdot 2^{n/2}$ 步内进入“$\rho$”形循环，且进入环的汇合点恰好对应一对不同原像碰撞！利用 Floyd 快慢指针（$a_i = H(a_{i-1}),\; b_i = H(H(b_{i-1}))$）仅需 **$O(1)$ 常数存储空间** 和 $O(2^{n/2})$ 时间即可找到精确碰撞（并行化版本采用 Van Oorschot–Wiener 区分点法，支持线性多机加速）。

---

## 3. Merkle-Damgård 结构、长度扩展与 SHA-256

### 3.1 Merkle-Damgård（MD）迭代架构与归约定理

为了将定长压缩函数 $f : \{0,1\}^n \times \{0,1\}^b \to \{0,1\}^n$ 扩展为支持任意长度消息的哈希函数，Merkle 与 Damgård 于 1989 年独立提出迭代结构：
1. **MD 加强填充（MD-Strengthening）**：在消息末尾追加比特 `1`、若干个 `0`，并在最后附上消息原始比特长度的固定宽度编码，使总长恰为块长 $b$ 的整数倍，切分为 $M_1, M_2, \dots, M_L$；
2. **链式迭代**：从公开固定初始向量 $H_0 = \mathrm{IV}$ 开始计算链接值：
   $$H_i = f(H_{i-1}, M_i), \quad i = 1, 2, \dots, L$$
3. **输出**：$H(M) = H_L$。

**Damgård-Merkle 定理**：若压缩函数 $f$ 抗碰撞，则采用 MD 加强填充的迭代哈希函数 $H$ 也严格抗碰撞。
*证明直觉*：设 $M \neq M'$ 产生碰撞 $H(M) = H(M')$。从最后一块向前回溯：
- 若 $|M| \neq |M'|$，因末块包含长度编码必有 $M_L \neq M'_{L'}$，直接获得压缩函数碰撞 $f(H_{L-1}, M_L) = f(H'_{L'-1}, M'_{L'})$；
- 若 $|M| = |M'|$，沿链向前找到最右端差异块 $i$（满足 $(H_{i-1}, M_i) \neq (H'_{i-1}, M'_i)$ 但 $H_i = H'_i$），即构成 $f$ 的一对碰撞。$\blacksquare$

**由分组密码构造压缩函数（Davies-Meyer）**：绝大多数 MD 哈希（MD5、SHA-1、SHA-2、SM3）的压缩函数采用 **Davies-Meyer 构造**（PGV 证明的 12 种安全方案之一）：将消息块 $M_i$ 作为“密钥”，前驱链接值 $H_{i-1}$ 作为“明文”加密并加回前馈：
$$H_i = E_{M_i}(H_{i-1}) \oplus H_{i-1}$$
（前馈异或或模加打破了分组密码的可逆性，是抗原像性的关键。）

### 3.2 长度扩展性质（Length Extension）的数学根源与防护

由于 MD 结构直接将最终内部链接状态 $H_L = H(M)$ 作为公开输出，任何人在**不知道前缀秘密 $K$** 的情况下，只要知道 $H(K \,\|\, M)$ 和 $|K \,\|\, M|$ 的长度，就可以将 $H(K \,\|\, M)$ 直接载入寄存器作为新的“初始状态”，继续喂入任意附加块 $M_{\text{ext}}$，精确计算出：
$$H\big(K \,\|\, M \,\|\, \mathrm{pad}(K \,\|\, M) \,\|\, M_{\text{ext}}\big)$$
因此，**直接构造 $\mathrm{MAC}(K, M) = H(K \,\|\, M)$ 在所有 MD 哈希（MD5 / SHA-1 / SHA-256 / SHA-512 / SM3）上均存在灾难性伪造漏洞！**

**防护手段**：
- 认证场景严禁拼接哈希，必须使用 **HMAC**；
- 在哈希结构层面上，可采用**输出截断**（如 SHA-512/256 截去一半状态，使外部无法恢复完整链接值）、双哈希 $H(H(M))$，或根本性地转向**海绵结构（SHA-3）**。

### 3.3 SHA-256（FIPS 180-4）算法全貌

SHA-256 分组长度 $b = 512$ 比特，输出摘要 $n = 256$ 比特，内部状态为 8 个 32 位字 $(a, b, c, d, e, f, g, h)$，初始值 $H^{(0)}$ 取前 8 个素数平方根的小数部分前 32 位，64 个轮常数 $K_0, \dots, K_{63}$ 取前 64 个素数立方根的小数部分前 32 位（“无后门常数”，Nothing-up-my-sleeve numbers）。

1. **消息扩展（16 字 $\to$ 64 字）**：前 16 字直接取自 512 位消息块 $W_0, \dots, W_{15}$；对 $t = 16, \dots, 63$：
   $$W_t = \sigma_1(W_{t-2}) \boxplus W_{t-7} \boxplus \sigma_0(W_{t-15}) \boxplus W_{t-16}$$
   其中 $\sigma_0(x) = (x \ggg 7) \oplus (x \ggg 18) \oplus (x \gg 3)$，$\sigma_1(x) = (x \ggg 17) \oplus (x \ggg 19) \oplus (x \gg 10)$。
2. **64 轮压缩迭代**：定义布尔选择与多数函数及循环移位函数：
   $$\mathrm{Ch}(e,f,g) = (e \land f) \oplus (\neg e \land g), \qquad \mathrm{Maj}(a,b,c) = (a \land b) \oplus (a \land c) \oplus (b \land c)$$
   $$\Sigma_0(a) = (a \ggg 2) \oplus (a \ggg 13) \oplus (a \ggg 22), \qquad \Sigma_1(e) = (e \ggg 6) \oplus (e \ggg 11) \oplus (e \ggg 25)$$
   第 $t$ 轮（$t = 0, \dots, 63$）更新：
   $$T_1 = h \boxplus \Sigma_1(e) \boxplus \mathrm{Ch}(e,f,g) \boxplus K_t \boxplus W_t, \qquad T_2 = \Sigma_0(a) \boxplus \mathrm{Maj}(a,b,c)$$
   $$(a,b,c,d,e,f,g,h) \leftarrow (T_1 \boxplus T_2,\; a,\; b,\; c,\; d \boxplus T_1,\; e,\; f,\; g)$$
3. **Davies-Meyer 模 $2^{32}$ 前馈**：64 轮结束后，将最终 $(a,\dots,h)$ 逐字模 $2^{32}$ 加回本块输入状态 $H^{(i-1)}$ 得到 $H^{(i)}$。

---

## 4. 海绵结构与 SHA-3 / Keccak（FIPS 202）

为彻底摆脱 MD 结构的长度扩展缺陷及潜在多碰撞风险，NIST 公开竞赛最终选定 Guido Bertoni 等人设计的 **Keccak** 成为 **SHA-3** 标准，确立了现代对称密码学极具影响力的**海绵结构（Sponge Construction）**。

### 4.1 海绵结构原理与不可区分性安全界

海绵结构维护一个固定宽度 $b = r + c$ 比特的内部状态，划分为两部分：
- **速率（Bitrate, $r$）**：对外界可见的输入/输出交互通道，决定吞吐速度；
- **容量（Capacity, $c$）**：永远不直接暴露或直接异或外部数据的内部隐藏状态，影响海绵构造的安全界，具体强度还取决于输出长度和安全目标。

运行分为两阶段（设底层为公开无密钥固定置换 $f : \{0,1\}^b \to \{0,1\}^b$）：
1. **吸收阶段（Absorbing）**：将填充后的消息切成 $r$ 比特块 $P_0, P_1, \dots$；逐块与状态的速率部分异或后，对整个 $b$ 比特状态施加置换 $f$；
2. **挤出阶段（Squeezing）**：从速率部分截出 $r$ 比特输出，若需更长输出则反复施加置换 $f$ 并继续截取。

**海绵不可区分性定理（Bertoni 等, 2008）**：当底层置换 $f$ 建模为理想随机置换时，海绵结构与理想随机预言机（Random Oracle）之间的**不可区分性（Indifferentiability）**优势上界为：
$$\mathrm{Adv}^{\text{indiff}}_{\text{Sponge}}(\mathcal{A}) \le \frac{q(q+1)}{2^{c+1}} = O\left(\frac{q^2}{2^{c+1}}\right)$$
- **安全意义**：若设定容量 $c = 2n$（例如 SHA3-256 中 $b=1600, r=1088, c=512$），海绵内部不可区分性安全界达到 $2^{c/2} = 2^{256}$；因此对 $n=256$ 位输出，碰撞界保持理论最优 $\min(2^{n/2}, 2^{c/2}) = 2^{128}$，原像与第二原像界保持 $\min(2^n, 2^{c/2}) = 2^{256}$；
- **天然免疫长度扩展**：容量部分 $c$ 永不输出，外部无法获知完整内部状态，因此 $H(K \,\|\, M)$ 在 SHA-3 下直接天然具备安全 MAC 性质；
- **可扩展输出函数（XOF）**：只需在挤出阶段按需迭代即可原生输出任意长度伪随机流（如 **SHAKE128 / SHAKE256**，广泛用于后量子标准 ML-KEM/ML-DSA 矩阵采样）。

### 4.2 Keccak-$f[1600]$ 五步置换（24 轮）

SHA-3 将 1600 比特状态组织为 $5 \times 5 \times 64$ 的三维比特立方体 $A[x, y, z]$（$x, y \in \mathbb{Z}_5,\; z \in \mathbb{Z}_{64}$）。每一轮依次执行 5 个极简且硬件友好的步骤 $R = \iota \circ \chi \circ \pi \circ \rho \circ \theta$：

| 步骤 | 数学操作 | 密码学作用 |
| :--- | :--- | :--- |
| **$\theta$ (Theta)** | 每个比特异或相邻两列的奇偶校验和 | 列间全局线性扩散 |
| **$\rho$ (Rho)** | 25 条 64 位通道（Lane）按各自预设偏移量循环移位 | 通道内 $z$ 轴比特扩散 |
| **$\pi$ (Pi)** | $(x, y) \mapsto (y, 2x + 3y \bmod 5)$ 重排 25 条通道位置 | 平面内通道置换扩散 |
| **$\chi$ (Chi)** | $A'[x,y,z] = A[x,y,z] \oplus \big((\neg A[x+1,y,z]) \land A[x+2,y,z]\big)$ | **唯一非线性层**（2 次代数映射，按行 5 比特局部 S 盒，无查表常量时间） |
| **$\iota$ (Iota)** | 向 $A[0,0]$ 异或由 LFSR 生成的轮常数 $RC_i$ | 打破全轮与空间对称性 |

```text
Algorithm 7: 海绵结构 Sponge[f, pad, r](M, d) 通用流程
Input : 任意长度消息 M，期望输出比特长度 d，速率 r，容量 c (b = r + c)
Output: d 比特伪随机摘要 Z

1. S <- 0^b                                    // 初始化 r 比特速率区与 c 比特容量区全零
2. P_0 || P_1 || ... || P_{k-1} <- M || pad(r, |M|)   // pad10*1 填充至 r 的整数倍
3. // 吸收阶段 (Absorbing)
4. for i = 0 to k - 1 do
5.     S <- f( S xor (P_i || 0^c) )            // 仅向速率区异或，容量区不直接接触外部输入
6. // 挤出阶段 (Squeezing)
7. Z <- empty string
8. while |Z| < d do
9.     Z <- Z || Trunc_r(S)                    // 仅从速率区截取输出
10.    if |Z| < d then S <- f(S)
11. return Trunc_d(Z)
```

---

## 5. 消息认证码（MAC）：CBC-MAC、CMAC 与 HMAC

### 5.1 形式化定义：EUF-CMA 安全性

消息认证码由 $(\mathrm{KeyGen}, \mathrm{Mac}, \mathrm{Verify})$ 构成。标准安全目标是**选择消息攻击下的存在性不可伪造（Existential Unforgeability under Chosen-Message Attack, EUF-CMA）**：
- 敌手 $\mathcal{A}$ 可适应性向预言机提交任意消息 $m_1, \dots, m_q$ 并获取合法标签 $t_i = \mathrm{Mac}_K(m_i)$；
- 若 $\mathcal{A}$ 最终输出 $(m^*, t^*)$，满足 $\mathrm{Verify}_K(m^*, t^*) = 1$ 且 $m^* \notin \{m_1, \dots, m_q\}$ 的概率为 $\mathrm{negl}(\lambda)$，则称该 MAC 是 EUF-CMA 安全的。

*(注：工程中 `Verify` 必须采用**常量时间字节比较**，防止逐字节短路返回引发的时序侧信道标签伪造。)*

### 5.2 基于分组密码的 MAC：CBC-MAC 与 CMAC

- **基础 CBC-MAC**：取全零 $\mathrm{IV} = 0^n$ 对消息执行 CBC 加密，仅输出最后一个密文块 $T = C_L$。
  - **重大限制**：基础 CBC-MAC **仅对固定长度消息安全**！若允许变长消息，敌手查询单块消息 $m_1$（得 $t_1 = E_K(m_1)$）和 $m_2$（得 $t_2 = E_K(m_2)$），可直接伪造两块消息 $m^* = m_1 \,\|\, (m_2 \oplus t_1)$ 的合法标签恰为 $t_2$（因为第二块加密输入为 $(m_2 \oplus t_1) \oplus t_1 = m_2$）！
- **CMAC（NIST SP 800-38B / RFC 4493）**：通过引入两个由 $L = E_K(0^n)$ 经有限域 $\mathbb{F}_{2^n}$ 乘以 $x$ 派生的子密钥 $K_1, K_2$，在加密最后一块前按是否整块分别异或 $K_1$（整块）或经 `10*` 填充后异或 $K_2$（非整块），无需显式拼接长度即严格实现任意变长消息的 EUF-CMA 安全性。

### 5.3 HMAC（RFC 2104）的构造与安全目标

**HMAC** 是目前全球应用最广泛的基于哈希的 MAC，其简洁的嵌套双层结构定义为：
$$\mathrm{HMAC}_K(m) = H\Big( (K' \oplus \mathrm{opad}) \;\|\; H\big( (K' \oplus \mathrm{ipad}) \,\|\, m \big) \Big)$$
其中 $K'$ 是将主密钥 $K$ 调整到哈希分组长度 $b$ 比特后的字节串（短则右补 `0x00`，长则先取 $H(K)$ 再补零），固定常量 $\mathrm{ipad} = \texttt{0x36}$ 重复 $b/8$ 次，$\mathrm{opad} = \texttt{0x5C}$ 重复 $b/8$ 次（二者汉明距离足够大以隔离内外层状态）。

**安全目标**。
外层哈希以另一组密钥相关输入处理内层摘要。评价 HMAC 时，应区分哈希碰撞、消息认证码伪造与伪随机函数区分三个实验。某个哈希的碰撞结果不能直接给出 HMAC 的伪造概率。选用算法仍须遵循所在协议的要求，见 [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104.html)。

---

## 6. 密钥派生函数（HKDF）与现代口令哈希

真实场景中的秘密源（如 Diffie-Hellman 共享椭圆曲线点坐标，或用户记忆的低熵口令）往往分布不均匀或熵值极低，绝不可直接作为 AES/ChaCha20 密钥使用。

### 6.1 密钥派生函数 HKDF（RFC 5869）

面对**高熵但分布非均匀**的输入密钥材料（IKM，如 ECDH 共享秘密），Hugo Krawczyk 提出的 **HKDF** 遵循严格的 **Extract-then-Expand（提取-扩展）** 两阶段范式（广泛用于 TLS 1.3、Signal、Noise 协议）：

1. **提取（Extract）**。以盐值为 HMAC 的密钥，以输入密钥材料为消息。省略盐时使用 `HashLen` 个零字节。伪随机密钥（PRK）长度为哈希输出长度 `HashLen` 字节。
$$\mathrm{PRK}=\mathrm{HMAC}(\mathrm{salt},\mathrm{IKM}).$$
2. **扩展（Expand）**。上下文 `info` 可编码协议版本、方向和用途。输出长度 $L$ 以字节计，须满足 $0\le L\le255\cdot\mathrm{HashLen}$。令 $T_0$ 为空字节串，对 $i=1,\dots,\lceil L/\mathrm{HashLen}\rceil$ 依次计算
$$T_i=\mathrm{HMAC}(\mathrm{PRK}, T_{i-1}\parallel\mathrm{info}\parallel\mathrm{byte}(i)).$$
计数器编码为一个字节。依次拼接各块并取前 $L$ 字节作为输出密钥材料（OKM）。相同 PRK 和 `info` 下，较短输出是较长输出的前缀。区分用途时应更换标签，不能仅靠请求不同的长度。

**动手验证**。在 `python_impl` 目录下运行下列代码。对照 [RFC 5869 附录 A.1](https://www.rfc-editor.org/rfc/rfc5869.html#appendix-A.1)，42 字节输出取第一块的 32 字节和第二块的前 10 字节。把 `info` 的末字节改成 `fa`，观察哪一步首先变化。

```python
from hash_mac import hkdf_extract, hkdf_expand
prk = hkdf_extract(bytes(range(13)), b"\x0b" * 22)
info = bytes(range(0xf0, 0xfa))
okm = hkdf_expand(prk, info, 42)
print(prk.hex(), okm.hex())
assert okm.hex() == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
```

改变 `info` 只会影响扩展阶段。若输入是人类口令，仍需采用专用口令哈希方案。

### 6.2 抗 GPU / ASIC 口令哈希演进（PBKDF2 $\to$ scrypt $\to$ Argon2id）

面对**低熵人类口令**，防御目标是极致抬高离线字典穷举（尤其是 GPU 与定制 ASIC 集群）的单次校验成本，同时必须为每个用户混入唯一高熵随机盐（Salt，抵御彩虹表与跨用户同密码碰撞）：

| 算法 | 标准 | 核心设计机制 | 抗 CPU / GPU / ASIC 能力评估 |
| :--- | :--- | :--- | :--- |
| **PBKDF2** | RFC 8018 / NIST SP 800-132 | 迭代 HMAC 数十万次（纯计算密集型） | 仅耗算力、几乎不占内存，易被 GPU/ASIC 并行加速 |
| **scrypt** | RFC 7914 | 构造大内存伪随机查表并执行数据相关随机访存（Memory-Hard） | 显著压制 GPU/ASIC，但数据相关访存存在缓存侧信道风险 |
| **Argon2id** | [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html#section-1) | 第一遍内存遍历的前半段采用与数据无关的寻址，其余阶段采用依赖数据的寻址 | 参数选择需结合内存、时延和并发预算 |

---

## 7. 工程实践与延伸阅读

- **核心规范**：
  - **FIPS 180-4**（SHA-2 家族）、**FIPS 202**（SHA-3 与 SHAKE128/256）。
  - **GM/T 0004-2012**：中国商用密码杂凑算法 **SM3**（256 位输出，Merkle-Damgård 架构，在消息扩展中引入 $W'_j = W_j \oplus W_{j+4}$ 与跨字扩散，设计风格与 SHA-256 高度可比）。
  - **RFC 2104**（HMAC）、**RFC 5869**（HKDF）、**RFC 9106**（Argon2）。
- **知识库关联**：
  - 参考实现：`python_impl/hash_mac.py`（SHA-256、SM3、HMAC 和 HKDF-SHA256）
  - 理论衔接：[[03_工作模式与认证加密AEAD]]、[[01_安全模型与可证明安全归约]]（随机预言机模型 ROM 与不可区分性）、[[01_身份认证密钥交换与TLS13]]（HKDF 密钥调度树）
  - 国密对照：[[01_国密SM2_SM3_SM4_SM9详解]]（SM3 杂凑算法详解）

- 练习：[[02_从字节编码到密钥派生与记录保护]]。
