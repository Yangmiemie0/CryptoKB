---
id: sym-modes-aead
title: 工作模式与认证加密 AEAD
category: 03_对称密码学
order: 3
level: 基础 → 工程与理论核心
prerequisites: [sym-block-aes, math-info-complexity]
tags: [工作模式, CBC, CTR, GCM, AEAD, Poly1305, PaddingOracle]
summary: 系统比较 ECB/CBC/CFB/OFB/CTR 的安全界与并行性，分析填充预言机问题，深入讲解 AEAD 安全定义与 AES-GCM、ChaCha20-Poly1305 原理。
code_ref: symmetric.py
---

# 工作模式与认证加密 AEAD

**一张包裹单上的三个字段**。路由需要看记录类型，收件人需要读正文，双方都关心两者是否被改动。可以把类型编码为附加关联数据，把正文交给认证加密算法，并在接收端验证标签。记录是否已经交付过，还需要序号和接收状态。先用这个例子区分机密性、完整性与重放防护。

要把单次值规则落实到重启和备份恢复，见 [[05_随机性与密钥生命周期]]。

## 1. 直观引入：为什么不能直接用原始分组密码加密？

一个安全的分组密码（如 AES-128）仅仅是单个固定长度分组 $\{0,1\}^{128} \to \{0,1\}^{128}$ 上的确定性双射置换。在真实应用中，消息长度任意且极可能重复出现相同数据块。若直接对每个 16 字节块独立调用 $C_i = E_K(P_i)$，即 **电子密码本模式（ECB）**：
- 相同明文块必然映射为完全相同的密文块，**严重泄露明文的宏观结构与相等性模式**（著名的“ECB 加密企鹅图像仍清晰可见轮廓”现象）；
- 在选择明文模型（IND-CPA）下，敌手只需查询挑战明文对应的单块即可直接区分，故 **ECB 在语义安全意义下完全不安全**，绝不可用于加密超过一个分组的数据。

**工作模式（Modes of Operation）** 旨在基于安全 PRP 构造能够安全处理任意长度消息的**概率加密方案**；而现代密码工程进一步要求加密同时提供**机密性与完整性/认证性**，由此演化出 **带关联数据的认证加密（AEAD）**。

---

## 2. 五大经典机密性工作模式深度对比

设分组长度为 $n$ 比特，分组记为 $P_i$。ECB 对每个完整分组独立计算 $C_i=E_K(P_i)$。下面的 CBC 和全分组反馈 CFB 也以完整分组为单位。若输入不能整分，须按规范确定填充、反馈段长或其他封装方式。CTR 和 OFB 可以截取末块所需的密钥流前缀。

### 2.1 加解密公式

1. **CBC（密码分组链接，Cipher Block Chaining）**：
   $$C_0 = \mathrm{IV}, \quad C_i = E_K(P_i \oplus C_{i-1}), \qquad P_i = D_K(C_i) \oplus C_{i-1}$$
2. **CFB（密文反馈，Cipher Feedback，全分组形态）**：
   $$C_0 = \mathrm{IV}, \quad C_i = P_i \oplus E_K(C_{i-1}), \qquad P_i = C_i \oplus E_K(C_{i-1})$$
3. **OFB（输出反馈，Output Feedback）**：
   $$Z_0 = \mathrm{IV}, \quad Z_i = E_K(Z_{i-1}), \quad C_i = P_i \oplus Z_i, \qquad P_i = C_i \oplus Z_i$$
4. **CTR（计数器模式，Counter Mode）**：
   将唯一 $\mathrm{Nonce}$ 与块计数器 $i$ 拼接为 $n$ 位计数器块 $T_i = \mathrm{Nonce} \,\|\, \langle i \rangle$：
   $$C_i = P_i \oplus E_K(T_i), \qquad P_i = C_i \oplus E_K(T_i)$$
   CTR 将分组密码转化为高性能、支持随机访问的同步流密码。

### 2.2 核心特性与安全界矩阵

| 工作模式 | 仅需加密核 $E_K$ | 需填充 | 加密并行 | 解密并行 | IV / Nonce 严格要求 | 密文单块损坏影响 | IND-CPA 安全界 |
| :--- | :---: | :---: | :---: | :---: | :--- | :--- | :--- |
| **ECB** | 否（需 $D_K$） | 需整块输入 | 是 | 是 | 无 | 当前块 | **不安全** |
| **CBC** | 否（需 $D_K$） | 需整块输入 | **否**（串行） | 是 | **必须随机且不可预测** | 当前块全乱 + 下一块同位翻转 | $O(q^2 / 2^n)$ |
| **CFB** | **是** | 全分组形式需整块 | **否**（串行） | 是 | 必须不可预测（随机） | 当前块同位翻转 + 下一块全乱 | $O(q^2 / 2^n)$ |
| **OFB** | **是** | 否 | 否（密钥流可预计算） | 否（同左） | **绝不可重复**（Nonce 唯一） | 仅当前块对应比特翻转 | $O(q^2 / 2^n)$ |
| **CTR** | **是** | 否 | **是**（完全并行） | **是** | **绝不可重复**（计数器空间不重叠） | 仅当前块对应比特翻转 | $O(q^2 / 2^n)$ |

> **关键理论细节（CBC 的 IV 陷阱）**：CBC 模式中，若 IV 可被敌手预先预测（例如简单使用递增计数器或上一条消息的末块密文，历史上 TLS 1.0 的 BEAST 漏洞即源于此），敌手在 CPA 中可构造 $P^* = P_{\text{guess}} \oplus \mathrm{IV}_{\text{prev}} \oplus \mathrm{IV}_{\text{next}}$，从而验证明文猜测，彻底破坏 IND-CPA。相反，CTR 模式不要求 Nonce 不可预测，但严格要求 $(K, \mathrm{Nonce})$ 组合永不重用。

### 2.3 IND-CPA 生日安全界（$O(q^2 / 2^n)$）

表格最后一列仅提示典型的生日量级。设 $q$ 为同一密钥下处理的总分组数。独立均匀抽取 $q$ 个 $n$ 比特串时，对每一对相等事件使用并集界，可得
$$\Pr[\text{至少一次重复}]\le\binom q2\,2^{-n}.$$
这是随机抽样模型中的概率界。推导具体模式的安全界还要给出底层原语的优势、初始化方法以及查询限制。
- **CBC 碰撞泄露**：当两个不同密文块满足 $C_i = C_j$ 时（生日碰撞在 $q \approx 2^{n/2}$ 出现），必然导出 $P_i \oplus C_{i-1} = P_j \oplus C_{j-1} \implies P_i \oplus P_j = C_{i-1} \oplus C_{j-1}$，直接泄露两块明文的异或值！
- **CTR 的 PRP/PRF 切换差异**：真随机密钥流允许块重复，而 $E_K(T_i)$ 是双射置换永不输出重复密钥流块；查询约 $2^{n/2}$ 块后，“从未出现相同 $E_K(T_i)$ 输出”这一统计异常即可区分密文与真随机串。

---

## 3. 填充预言机问题（Padding Oracle）与认证加密的必要性

ECB 不满足通常的选择明文攻击下不可区分性（IND-CPA）。CBC、CTR 等模式在满足各自初始向量或计数器要求并采用安全分组密码时，可以提供选择明文攻击下的机密性。它们本身没有消息认证功能。

### 3.1 PKCS#7 填充规范

CBC 要求明文长度必须是分组大小 $B$（AES 为 16 字节）的整数倍。PKCS#7 规定：若最后一块缺少 $k \in \{1, 2, \dots, B\}$ 字节，则附加 $k$ 个值均为整数 $k$ 的字节（若原明文恰好整除 $B$，仍须追加完整的一块 `0x10 0x10 ... 0x10` 以消除歧义）。

### 3.2 填充预言机（Padding Oracle）的数学机理

假设服务端在解密 CBC 密文 $(C_{i-1}, C_i)$ 后，若发现解密明文块 $P_i = D_K(C_i) \oplus C_{i-1}$ 的末尾填充格式不合法，会通过报错类型、状态码或响应延迟向外部暴露“填充有效 / 填充无效”这一单比特反馈（Oracle）。

记中间态 $I_i = D_K(C_i)$。外部观测者虽不知 $K$，但可构造修改后的前驱密文块 $C'_{i-1}$ 并发送 $(C'_{i-1}, C_i)$，解密结果满足线性可控关系：
$$P'_i = I_i \oplus C'_{i-1}$$
1. **逐字节推导**：固定 $C'_{i-1}$ 的前 15 字节，枚举最后 1 字节 $g \in \{0, \dots, 255\}$。当预言机返回“填充合法”时，意味着解密结果末尾大概率为有效 1 字节填充 `0x01`，于是直接确定中间态末字节：
   $$I_i[15] = g \oplus \texttt{0x01} \implies P_i[15] = I_i[15] \oplus C_{i-1}[15]$$
2. **迭代恢复全块**：随后令 $C'_{i-1}[15] = I_i[15] \oplus \texttt{0x02}$，枚举倒数第 2 字节以触发合法 `0x02 0x02` 填充……如此仅需至多 $256 \times 16 = 4096$ 次查询，即可**在完全不知晓密钥的情况下还原任意密文块对应的明文**。

**接收端检查**。应使用协议指定的认证加密接口。只有标签验证成功后才能向业务层交付明文，认证失败时统一处理错误。

---

## 4. 加密与 MAC 的通用组合（Bellare-Namprempre 定理）

若已有一个 IND-CPA 安全的加密方案 $\mathcal{E}$ 与一个 EUF-CMA 安全的消息认证码 $\mathcal{M}$，将二者使用**独立密钥 $(K_e, K_m)$** 组合存在三种范式：

| 组合方式 | 构造表达式 | 理论安全性结论（Bellare & Namprempre, 2000） | 历史案例 |
| :--- | :--- | :--- | :--- |
| **Encrypt-and-MAC (E&M)** | $C = E_{K_e}(M),\; T = \mathrm{MAC}_{K_m}(M)$ | **不保证 IND-CPA**（确定性 MAC 直接泄露相同明文特征） | SSH（早期设计曾有微妙缺陷） |
| **MAC-then-Encrypt (MtE)** | $T = \mathrm{MAC}_{K_m}(M),\; C = E_{K_e}(M \,\parallel\, T)$ | **不保证通用 CCA 安全**（解密端须先解密再验证标签，易在填充/解密步骤引入预言机泄露） | SSL 3.0 / TLS 1.0–1.2（POODLE, Lucky13） |
| **Encrypt-then-MAC (EtM)** | $C=E_{K_e}(M), T=\mathrm{MAC}_{K_m}(C)$ | 见下方定理及其条件 | 密文编码应包含解密所需的 IV 等字段 |

> **核心定理**：若 $\mathcal{E}$ 为 IND-CPA 安全且 $\mathcal{M}$ 为强不可伪造（SUF-CMA）的 MAC，则采用独立密钥的 **Encrypt-then-MAC** 构造同时满足 IND-CPA 与密文完整性（INT-CTXT），进而严格蕴含 **IND-CCA2 安全**。

---

## 5. AEAD 的形式化安全定义

**带关联数据的认证加密（Authenticated Encryption with Associated Data, AEAD，Rogaway 2002）** 接受四元输入 $(K, N, A, P)$，输出密文与认证标签 $(C, T)$：
- $K$：共享密钥；
- $N$：单次使用随机数（Nonce）；
- $A$：关联数据（Associated Data，如 IP/TLS 协议包头、路由信息——**不加密但必须受完整性认证保护**）；
- $P$：机密明文载荷。

解密算法 $\mathrm{Dec}_K(N, A, C, T)$ 要么输出完整明文 $P$，要么在认证失败时输出唯一错误符号 $\bot$（**绝不释放任何未通过验证的明文片段**）。

以下采用基于唯一随机数（Nonce）的认证加密实验，要求同一密钥下加密时 Nonce 不重复。这里选用密文与随机串不可区分的机密性定义，它强于通常的等长消息不可区分性。
1. **机密性**（`IND$-CPA`）。敌手自适应提交 $(N_i,A_i,P_i)$，其中 $N_i$ 互异。比较真实输出 $(C_i,T_i)$ 与等长随机串。
2. **完整性（INT-CTXT / 密文不可伪造性）**：敌手在任意查询加密预言机后，输出一个从未被加密预言机返回过的新元组 $(N^*, A^*, C^*, T^*)$，使得 $\mathrm{Dec}_K(N^*, A^*, C^*, T^*) \neq \bot$ 的概率可忽略。

---

## 6. 现代两大工业级 AEAD 标准剖析

### 6.1 AES-GCM（NIST SP 800-38D）

**GCM（Galois/Counter Mode）** 使用计数器模式加密，在关联数据与密文上计算 GHASH，再用分组密码输出掩蔽认证值。其内部子密钥来自同一把分组密码密钥，不能直接套用上面的独立密钥组合定理。

#### （1）底层有限域与 GHASH 定义
GCM 在有限域 $\mathbb{F}_{2^{128}} \cong \mathbb{F}_2[x]/(x^{128} + x^7 + x^2 + x + 1)$ 上运算。认证子密钥 $H$ 由全零块加密生成：
$$H = E_K(0^{128})$$
对输入块序列 $X_1, X_2, \dots, X_m \in \mathbb{F}_{2^{128}}$，定义多项式求值函数 $\mathrm{GHASH}_H$：
$$\mathrm{GHASH}_H(X_1, \dots, X_m) = \sum_{i=1}^{m} X_i \cdot H^{m - i + 1} \in \mathbb{F}_{2^{128}}$$
（可通过 Horner 法则迭代计算：$Y_i = (Y_{i-1} \oplus X_i) \cdot H$）。

#### （2）AES-GCM 完整加密与标签生成流程
推荐 96 位 Nonce $N$，构成初始计数器块 $J_0 = N \,\|\, \texttt{0x00000001}$：
1. **CTR 加密**：从 $J_1 = \mathrm{inc}_{32}(J_0)$ 起生成密文块 $C_i = P_i \oplus E_K(\mathrm{inc}_{32}^i(J_0))$；
2. **构造认证输入**：将关联数据 $A$（0 填充至 128 位倍数）、密文 $C$（0 填充至 128 位倍数）以及 128 位长度编码块（两个 64 位大端整数分别表示 A 和 C 的比特数） $L = \mathrm{len}(A)_{64} \,\|\, \mathrm{len}(C)_{64}$ 串联为 $X_1, \dots, X_m$；
3. **一次性掩码生成标签**：
   $$T = \mathrm{MSB}_t\Big( \mathrm{GHASH}_H(A \,\|\, 0^* \,\|\, C \,\|\, 0^* \,\|\, L) \oplus E_K(J_0) \Big)$$
   其中 $E_K(J_0)$ 作为一次性随机盲化掩码保护内部多项式值，通常取完整标签长度 $t = 128$ 比特。

```text
Algorithm 4: AES-GCM 认证加密算法 (NIST SP 800-38D, 96-bit Nonce)
Input : 密钥 K，96 位唯一 Nonce N，关联数据 A，明文 P
Output: 密文 C，128 位认证标签 T

1. H <- AES_Enc(K, 0^128)                     // 生成 GHASH 认证子密钥
2. J_0 <- N || 0x00000001                     // 构造初始 128 位计数器块
3. C <- CTR_Encrypt(K, inc32(J_0), P)         // 从 J_1 起并行 CTR 加密
4. u <- (-len(A)) mod 128; v <- (-len(C)) mod 128
5. X <- A || 0^u || C || 0^v || uint64(len(A)) || uint64(len(C))
6. Y <- 0^128
7. for each 128-bit block X_i in X do
8.     Y <- GF2_128_Mul(Y xor X_i, H)         // 在 F_{2^128} 中执行 Horner 乘加
9. T <- Y xor AES_Enc(K, J_0)                 // 叠加一次性盲化掩码
10. return (C, T)
```

#### （3）GCM 的灾难性禁忌：Nonce 重用导致认证密钥 $H$ 泄露（Forbidden Attack）
**数学推导（Joux, 2006）**：假设同一密钥 $K$ 下，相同 Nonce $N$（从而相同的 $J_0$ 与盲化掩码 $S = E_K(J_0)$）被误用于加密两条不同消息，得到两组认证密文 $(A, C, T)$ 和 $(A', C', T')$。记其 GHASH 多项式系数分别为 $\{X_i\}$ 和 $\{X'_i\}$，则：
$$T = \sum_{i=1}^m X_i H^{m-i+1} \oplus S, \qquad T' = \sum_{i=1}^{m'} X'_i H^{m'-i+1} \oplus S$$
在特征为 $2$ 的域 $\mathbb{F}_{2^{128}}$ 中将两式异或，**未知掩码 $S = E_K(J_0)$ 彻底消去**：
$$(T \oplus T') \oplus \sum_{i=1}^m X_i H^{m-i+1} \oplus \sum_{i=1}^{m'} X'_i H^{m'-i+1} = 0$$
这是一个以未知认证密钥 $H$ 为变元的有限域 $\mathbb{F}_{2^{128}}[H]$ 上的一元多项式方程！利用 **Cantor-Zassenhaus 多项式求根算法** 可在毫秒级时间内求出该方程的全部至多 $\max(m, m')$ 个根，进而立即锁定真实认证密钥 $H$。一旦 $H$ 泄露：
- 不仅此次重用 Nonce 下的明文因 CTR 重用而泄露（$C \oplus C' = P \oplus P'$）；
- **该主密钥 $K$ 整个生命周期内的认证机制永久崩溃**——攻击者可利用 $H$ 为任意后续消息（即使采用新 Nonce，只要拿到一个合法包）任意伪造合法认证标签！

### 6.2 ChaCha20-Poly1305（RFC 8439）

为提供在无 AES-NI / PCLMULQDQ 硬件环境下同样高速、常量时间的 AEAD 方案，TLS 1.3 与 WireGuard 全面采纳了 **ChaCha20-Poly1305**：
1. **一次性认证密钥派生**：取 ChaCha20 块计数器 $\text{ctr} = 0$ 的前 32 字节作为一次性 Poly1305 密钥 $(r, s)$（将 $r$ 的特定比特清零以防溢出），从 $\text{ctr} = 1$ 开始加密明文得到 $C$；
2. **Poly1305 素域多项式 MAC**：工作在梅森类素数 $p = 2^{130} - 5$ 构成的素域 $\mathbb{F}_p$ 上。将关联数据、填充、密文、填充及长度切分为 16 字节块并附加高位字节 `0x01` 转化为整数 $c_1, \dots, c_q$，计算：
   $$T = \left( \left( \sum_{i=1}^{q} c_i r^{q - i + 1} \bmod (2^{130} - 5) \right) + s \right) \bmod 2^{128}$$
3. **优势与对比**：
   - 实现是否满足常量时间要求取决于指令、编译器与具体平台。
   - [RFC 8439 第 2.8 节](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8) 要求同一密钥下的 Nonce 不重复。应为各发送方或方向分配独立密钥或互不重叠的编号空间。

### 6.3 抗 Nonce 误用 AEAD：AES-GCM-SIV（RFC 8452）

[RFC 8452 第 4、9 节](https://www.rfc-editor.org/rfc/rfc8452.html) 定义了 AES-GCM-SIV。发送方按密钥和 Nonce 派生认证与加密子密钥，对填充后的关联数据、明文及长度块计算 POLYVAL，将结果与 Nonce 组合并按规范处理标志位，再加密得到标签。计数器由标签设置相应标志位后得到。

该构造考虑了 Nonce 意外重复的情形。固定密钥和 Nonce 时，相同的关联数据与明文会得到相同输出，消息长度也可见。仍应按规范生成 Nonce 并遵守使用限额。

**自测**。接收端对同一条合法记录连续验证标签两次，能否由此判断请求只执行了一次？不能。认证解密判断记录是否有效，重放防护还需要经认证的序号、已接收状态或应用层去重。参见 [RFC 5116](https://www.rfc-editor.org/rfc/rfc5116.html) 和 [[01_身份认证密钥交换与TLS13|TLS 1.3 早期数据]]。

---

## 7. 工程实践准则与延伸阅读

1. **现代默认选型**：严禁在新系统中使用裸 ECB/CBC/CTR；优先采用 **AES-256-GCM**（有硬件加速）或 **ChaCha20-Poly1305**（纯软件/移动端），在难以保证全局 Nonce 唯一性时选用 **AES-GCM-SIV**。
2. **调用上限**。按 [NIST SP 800-38D 第 8 节](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf) 区分确定性构造与随机比特生成器构造。第 8.3 节的 $2^{32}$ 次上限按同一密钥跨设备合计，仅使用 96 位确定性构造的情形适用例外。仍须保证不重复，遵守协议的更严限制。
3. **标签长度严禁随意截断**：AES-GCM 标签截断（如截短至 32 位）会大幅放大密文伪造概率，并可能通过重复验证尝试协助恢复 $H$，生产环境应强制使用完整 128 位标签。

- **核心规范与文献**：
  - **NIST SP 800-38A / 38D**：分组密码工作模式与 GCM 官方规范。
  - **RFC 8439 / RFC 8452**：ChaCha20-Poly1305 与 AES-GCM-SIV 规范。
  - M. Bellare & C. Namprempre, *Authenticated Encryption: Relations among Notions and Analysis of the Generic Composition Paradigm*, ASIACRYPT 2000.
- **知识库关联**：
  - 参考实现：`python_impl/symmetric.py`（`ctr_crypt` 演示 CTR，不提供认证加密）
  - 前置知识：[[02_分组密码结构与DES_AES]]、[[01_流密码与伪随机生成器]]
  - 后续深化：[[01_密码学哈希函数与MAC]]、[[01_安全模型与可证明安全归约]]、[[01_身份认证密钥交换与TLS13]]
