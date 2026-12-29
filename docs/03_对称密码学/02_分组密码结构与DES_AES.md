---
id: sym-block-aes
title: 分组密码结构与 DES / AES
category: 03_对称密码学
order: 2
level: 基础 → 硕博核心
prerequisites: [math-abstract-algebra, math-info-complexity]
tags: [分组密码, Feistel, SPN, DES, AES, Rijndael, 宽轨迹策略]
summary: 详解 Feistel 与 SPN 两大核心架构，剖析 DES 及其演进，全面推导 AES-128/192/256 的有限域 S 盒、轮函数变换、MDS 矩阵与密钥编排。
code_ref: symmetric.py
---

# 分组密码结构与 DES / AES

**先确认长度**。AES-256 的 256 指密钥位数。AES-128、192、256 的分组均为 128 比特。十六进制输入 `000102030405060708090a0b0c0d0e0f` 共 16 字节，按列装入状态后，第一行是 `00 04 08 0c`。若手算第一步就不同，先检查排布方向。

## 1. 直观引入：从理想随机置换到迭代轮函数

流密码按位连续产生密钥流，而**分组密码（Block Cipher）**将明文切分为固定长度 $n$ 比特的数据块（如 $n=64$ 或 $128$），在 $k$ 比特密钥控制下将其双射映射为等长的密文块。从密码学系统工程的视角看，分组密码不仅用于加密，更是构建工作模式、认证加密（AEAD）、消息认证码（CMAC）、伪随机生成器（CTR_DRBG）乃至哈希压缩函数的核心“瑞士军刀”。

要从 $(2^n)!$ 个全部可能置换中均匀抽取一个真正随机置换，所需描述空间高达 $\log_2((2^n)!) \approx n \cdot 2^n$ 比特，完全无法实现。因此，现代分组密码普遍采用 **迭代结构（Iterated Cipher）**：将结构简单、硬件/软件友好的**轮函数（Round Function）**重复迭代 $r$ 轮，并在每轮注入由主密钥派生出的**轮密钥（Round Key）**，逐步放大混淆与扩散效应，使其在计算意义上不可区分于真随机置换。

---

## 2. 理论模型：伪随机置换（PRP）与强 PRP

设 $E : \{0,1\}^k \times \{0,1\}^n \to \{0,1\}^n$ 是一个高效可计算的映射族，对每个固定密钥 $K \in \{0,1\}^k$，$E_K(\cdot)$ 都是 $\{0,1\}^n$ 上的双射且存在高效逆算法 $E_K^{-1}(\cdot)$。

- **伪随机置换（Pseudorandom Permutation, PRP）**：记 $\mathrm{Perm}_n$ 为 $\{0,1\}^n$ 上全体 $(2^n)!$ 个双射置换构成的集合。若对任意 PPT 区分器 $\mathcal{D}$，存在可忽略函数 $\mathrm{negl}(k)$，使得：
  $$\left| \Pr_{K \leftarrow \{0,1\}^k}[\mathcal{D}^{E_K(\cdot)}(1^k) = 1] - \Pr_{\pi \leftarrow \mathrm{Perm}_n}[\mathcal{D}^{\pi(\cdot)}(1^k) = 1] \right| \le \mathrm{negl}(k)$$
  则称 $E$ 是一个安全的 PRP。
- **强伪随机置换（Strong PRP, SPRP）**：若进一步赋予区分器 $\mathcal{D}$ 同时访问正向与逆向预言机的能力（即对比 $\mathcal{D}^{E_K, E_K^{-1}}$ 与 $\mathcal{D}^{\pi, \pi^{-1}}$），优势依然可忽略，则称 $E$ 为强 PRP。现代分组密码（如 AES）在设计上均以充当理想 SPRP 为目标。
- **PRP/PRF 切换引理（Switching Lemma）**：对任意最多发起 $q$ 次查询的区分器，真随机置换 $\pi \leftarrow \mathrm{Perm}_n$ 与真随机函数 $f \leftarrow \mathrm{Func}_n$ 之间的统计区分优势至多为：
  $$\left| \Pr[\mathcal{D}^{\pi} = 1] - \Pr[\mathcal{D}^{f} = 1] \right| \le \frac{q(q-1)}{2^{n+1}} \approx \frac{q^2}{2^{n+1}}$$
  该生日界解释了为何 64 位分组密码（如 DES/3DES，安全界在 $q \approx 2^{32}$ 块即约 32 GB 处告急，参见 Sweet32 问题）必须升级为 128 位分组密码（如 AES/SM4，阈值提升至 $2^{64}$ 块）。

---

## 3. 两大核心架构：Feistel 网络与 SPN

### 3.1 Feistel 网络与 Luby-Rackoff 定理

Feistel 结构将 $2m$ 比特状态均分为左右两半 $(L_i, R_i) \in \{0,1\}^m \times \{0,1\}^m$。第 $i$ 轮（$i = 1, \dots, r$）利用子密钥 $K_i$ 和轮函数 $F_{K_i} : \{0,1\}^m \to \{0,1\}^m$ 执行：
$$L_i = R_{i-1}, \qquad R_i = L_{i-1} \oplus F_{K_i}(R_{i-1})$$

**核心优势——轮函数无需可逆**：解密时只需逆序输入轮密钥 $K_r, \dots, K_1$，直接由方程反解：
$$R_{i-1} = L_i, \qquad L_{i-1} = R_i \oplus F_{K_i}(L_i)$$
只要轮函数按约定输出 $m$ 比特，就能按上式反解一轮。可逆性只描述整个状态变换，不要求 $F$ 本身为双射。

**Luby-Rackoff 定理（1988）**：若各轮函数 $F_1, F_2, \dots, F_r$ 是独立的伪随机函数（PRF），则：
- **1 轮与 2 轮 Feistel**：不是 PRP（1 轮直接暴露左半部分；2 轮在 CPA 下令输入左半变化、右半固定即可观察到右半输出差分等于左半输入差分）；
- **3 轮 Feistel**：是一个安全的 **PRP**（抵抗选择明文区分），但在 CCA 逆向查询下可被 3 次查询区分，故不是强 PRP；
- **4 轮 Feistel**：是一个安全的 **强 PRP（SPRP）**。

> 注：实际 Feistel 密码（如 DES 16 轮、SM4 32 轮、Camellia 18/24 轮）的轮函数 $F$ 并非理想 PRF，因此需要远超 4 轮的迭代次数以抵御差分、线性等结构性密码分析。

### 3.2 代换-置换网络（SPN）与宽轨迹策略

**SPN（Substitution-Permutation Network）** 在每一轮对**整个分组状态**并行施加三层可逆变换：
1. **轮密钥加（Key Mixing）**：状态与轮密钥异或；
2. **非线性代换层（S-Layer）**：将状态切分为多个小字节块（如 16 个 8 比特字节），并行通过可逆非线性 S 盒（混淆）；
3. **线性扩散层（P-Layer）**：通过字节移位与高分支数矩阵乘法将单个 S 盒的输出迅速扩散至全局（扩散）。

与 Feistel 每轮仅更新一半状态不同，SPN 每轮更新全部状态，扩散速度更快，但要求 S 层与线性层均必须严格可逆（解密电路与加密电路互为逆结构）。

**宽轨迹策略（Wide Trail Strategy，Daemen & Rijmen）**：AES 的核心设计哲学不追求单个超大 S 盒，而是通过精巧设计线性层的高**分支数（Branch Number）**，从数学上保证任何非零差分路径或线性逼近路径在连续若干轮中，必然激活大量非线性 S 盒（例如 AES 任意连续 4 轮至少包含 **25 个活跃 S 盒**），从而将整条路径的差分概率与线性偏差压低至 $2^{-150}$ 量级，从根本上杜绝差分与线性分析。

---

## 4. DES、2DES 中间相遇与 3DES

### 4.1 DES 核心结构回顾

**DES（Data Encryption Standard, FIPS 46，1977）** 采用 64 位分组、56 位有效密钥（含 8 位奇偶校验位）和 16 轮平衡 Feistel 结构：
- **轮函数 $F(R, K_i)$**：$32 \xrightarrow{\text{扩展置换 } E} 48 \xrightarrow{\oplus K_i} 48 \xrightarrow{8\text{ 个 } 6\to 4\text{ S盒}} 32 \xrightarrow{\text{置换 } P} 32$。
- **S 盒设计远见**：当年 IBM 与 NSA 设计的 8 个非均匀 S 盒曾引发猜疑；直到 1990 年 Biham 与 Shamir 重新发现差分分析，学界才证实 DES 的 S 盒正是针对差分分析高度优化的（例如输入仅改变 1 位时输出至少改变 2 位）。
- **结构性局限**：56 位密钥空间（$2^{56} \approx 7.2 \times 10^{16}$）已被专用硬件（如 1998 年 EFF Deep Crack 与现代 FPGA 集群）在数小时内穷举，DES 现已彻底废弃。

### 4.2 双重加密的中间相遇问题（Meet-in-the-Middle, MITM）

若简单串联两次 DES（$C = E_{K_2}(E_{K_1}(P))$），表面密钥长度为 112 比特，但实际安全强度仅约 **57 比特**。分析者利用关系式：
$$E_{K_1}(P) = D_{K_2}(C)$$
仅需 2~3 组已知明密文对：
1. 枚举所有 $2^{56}$ 个 $K_1$，计算中间值 $M = E_{K_1}(P)$ 并以 $(M, K_1)$ 存入哈希表（空间复杂度 $O(2^{56})$）；
2. 枚举 $K_2 \in \{0,1\}^{56}$，计算 $M' = D_{K_2}(C)$ 并查表碰撞；对命中候选 $(K_1, K_2)$ 用第二组明密文对过滤误报。
总时间复杂度由 $2^{112}$ 骤降至 $2 \times 2^{56} = 2^{57}$。

### 4.3 3DES（Triple DES）

为克服 MITM 同时兼容旧硬件，标准采用 **EDE（Encrypt-Decrypt-Encrypt）** 三重模式：
$$C = E_{K_3}(D_{K_2}(E_{K_1}(P)))$$
- 当 $K_1 = K_2 = K_3$ 时退化为单次 DES（向后兼容）；
- 当 $K_1, K_2, K_3$ 互异时（3TDEA，168 位密钥），MITM 复杂度为 $2^{112}$ 比特，但受限于 64 位分组长度导致的 $2^{32}$ 块生日碰撞风险（Sweet32），NIST 已在 SP 800-131A 中正式弃用 3DES，全面过渡至 AES。

---

## 5. AES（Rijndael, FIPS 197）完整数学推导

2001 年由 Joan Daemen 与 Vincent Rijmen 设计的 Rijndael 胜出并标准化为 **AES（Advanced Encryption Standard）**。AES 固定分组长度为 **128 比特（16 字节）**，支持三种密钥规格：

| 规格 | 密钥长度（位 / 32位字 $N_k$） | 分组字数 $N_b$ | 轮数 $N_r$ | 扩展轮密钥总数 |
| :--- | :--- | :--- | :--- | :--- |
| **AES-128** | 128 位（$N_k = 4$） | 4 | 10 | 11 个 128 位轮密钥（44 字） |
| **AES-192** | 192 位（$N_k = 6$） | 4 | 12 | 13 个 128 位轮密钥（52 字） |
| **AES-256** | 256 位（$N_k = 8$） | 4 | 14 | 15 个 128 位轮密钥（60 字） |

### 5.1 状态矩阵与底层有限域 $\mathbb{F}_{2^8}$

16 字节输入 $a_0, a_1, \dots, a_{15}$ 按**列优先（Column-Major）**排列为 $4 \times 4$ 字节状态矩阵 $S$：
$$
S = \begin{pmatrix}
s_{0,0} & s_{0,1} & s_{0,2} & s_{0,3} \\
s_{1,0} & s_{1,1} & s_{1,2} & s_{1,3} \\
s_{2,0} & s_{2,1} & s_{2,2} & s_{2,3} \\
s_{3,0} & s_{3,1} & s_{3,2} & s_{3,3}
\end{pmatrix}
=
\begin{pmatrix}
a_0 & a_4 & a_8 & a_{12} \\
a_1 & a_5 & a_9 & a_{13} \\
a_2 & a_6 & a_{10} & a_{14} \\
a_3 & a_7 & a_{11} & a_{15}
\end{pmatrix}
$$

每个字节 $b = (b_7 b_6 b_5 b_4 b_3 b_2 b_1 b_0)_2$ 被视为有限域 $\mathbb{F}_{2^8} \cong \mathbb{F}_2[x]/(m(x))$ 中的元素，其中不可约多项式为：
$$m(x) = x^8 + x^4 + x^3 + x + 1 \quad (\text{十六进制 } \texttt{0x11B})$$
域加法为按位异或（$\oplus$）；域乘法为多项式乘法后模 $m(x)$ 约减。特别地，乘以 $x$（即字节 `0x02`）称为 `xtime` 操作：左移 1 位，若原最高位 $b_7 = 1$ 则再异或 `0x1B`。

### 5.2 四大核心轮变换

AES 加密流程为：初始 `AddRoundKey` $\to$ 前 $N_r - 1$ 轮依次执行 `(SubBytes, ShiftRows, MixColumns, AddRoundKey)` $\to$ 最终第 $N_r$ 轮**省略 `MixColumns`**（否则无法增加安全性且破坏加密/解密结构对称性），仅执行 `(SubBytes, ShiftRows, AddRoundKey)`。

#### （1）字节代换 `SubBytes`（唯一非线性层）
对状态矩阵中每个字节 $a \in \mathbb{F}_{2^8}$ 独立施加复合双射 $S(a) = A(\mathrm{Inv}(a))$：
1. **有限域乘法求逆**：
   $$b = \mathrm{Inv}(a) = \begin{cases} a^{-1} \in \mathbb{F}_{2^8}^*, & a \neq 0 \\ 0, & a = 0 \end{cases}$$
   （等价于计算 $a^{254}$）。逆映射在 $\mathbb{F}_{2^8}$ 上具有极佳的抗差分性（最大差分均匀度 $\delta = 4$，最大差分概率 $2^{-6}$）、极高非线性度（$112$，最大线性偏差 $2^{-4}$）及最高代数次数（$7$ 次）。
2. **$\mathbb{F}_2$ 上的仿射变换**：将 $b = (b_0, \dots, b_7)^T$ 视为 $\mathbb{F}_2^8$ 列向量，计算：
   $$s_i = b_i \oplus b_{(i+4)\bmod 8} \oplus b_{(i+5)\bmod 8} \oplus b_{(i+6)\bmod 8} \oplus b_{(i+7)\bmod 8} \oplus c_i, \quad i = 0, \dots, 7$$
   其中常数向量 $c = \texttt{0x63} = (01100011)_2$（即 $c_0=1, c_1=1, c_5=1, c_6=1$）。
   **为何需要仿射变换？** 纯逆映射在 $\mathbb{F}_{2^8}$ 中具有极简的代数表达（易受插值攻击），且 $0, 1$ 是不动点。引入 $\mathbb{F}_2$ 上的仿射变换彻底破坏了 $\mathbb{F}_{2^8}$ 上的简洁代数结构，同时消除了全部不动点（$S(a) \neq a$）和反不动点（$S(a) \neq \bar{a}$），且不损失逆映射的差分与线性最优指标。

#### （2）行移位 `ShiftRows`（跨列字节置换）
对状态矩阵第 $r$ 行（$r \in \{0,1,2,3\}$）循环左移 $r$ 个字节：
$$s'_{r, c} = s_{r, (c + r) \bmod 4}$$
其作用是将原本处于同一列的 4 个字节打散到 4 个不同的列中，配合 `MixColumns` 在仅 2 轮内实现**完全扩散**（每个输入字节影响全部 16 个输出字节）。

#### （3）列混合 `MixColumns`（MDS 线性扩散层）
将状态矩阵的每一列 $(s_{0,c}, s_{1,c}, s_{2,c}, s_{3,c})^T$ 视为 $\mathbb{F}_{2^8}[X]/(X^4 + 1)$ 上的三次多项式 $s(X) = s_{3,c}X^3 + s_{2,c}X^2 + s_{1,c}X + s_{0,c}$，与固定可逆多项式 $a(X) = \texttt{03}\cdot X^3 + \texttt{01}\cdot X^2 + \texttt{01}\cdot X + \texttt{02}$ 模 $(X^4 + 1)$ 相乘。写成矩阵形式为：
$$
\begin{pmatrix} s'_{0,c} \\ s'_{1,c} \\ s'_{2,c} \\ s'_{3,c} \end{pmatrix}
=
\begin{pmatrix}
\texttt{02} & \texttt{03} & \texttt{01} & \texttt{01} \\
\texttt{01} & \texttt{02} & \texttt{03} & \texttt{01} \\
\texttt{01} & \texttt{01} & \texttt{02} & \texttt{03} \\
\texttt{03} & \texttt{01} & \texttt{01} & \texttt{02}
\end{pmatrix}
\begin{pmatrix} s_{0,c} \\ s_{1,c} \\ s_{2,c} \\ s_{3,c} \end{pmatrix}
$$

**MDS 矩阵与分支数证明**：上述循环矩阵 $M$ 由里德-所罗门（Reed-Solomon）码生成，是一个 **最大距离可分（Maximum Distance Separable, MDS）矩阵**。定义线性变换的字节分支数（Branch Number）为：
$$\mathcal{B}(M) = \min_{\mathbf{x} \neq \mathbf{0}} \big( w_B(\mathbf{x}) + w_B(M\mathbf{x}) \big)$$
其中 $w_B(\cdot)$ 表示非零字节个数。根据 Singleton 界，对 $4 \times 4$ 矩阵有 $\mathcal{B}(M) \le 4 + 1 = 5$，而 MDS 矩阵精确达到理论最大值 **$\mathcal{B}(M) = 5$**！这意味着：
- 若某列仅 1 字节存在非零差分，经过 `MixColumns` 后该列必有全部 4 字节非零；
- 结合 `ShiftRows`，任何非零差分在连续 2 轮中至少有 5 个活跃 S 盒，在连续 4 轮中至少有 **$5 \times 5 = 25$ 个活跃 S 盒**！

#### （4）轮密钥加 `AddRoundKey`
将当前状态矩阵与 128 位轮密钥 $K^{(r)}$ 逐比特异或：$S \leftarrow S \oplus K^{(r)}$。

### 5.3 密钥编排（KeyExpansion）

密钥编排将 $N_k$ 个 32 位主密钥字扩展为 $4(N_r + 1)$ 个 32 位字 $W[0 \dots 4N_r+3]$。以 AES-128（$N_k=4$）为例，设 $i = 4, \dots, 43$：
$$
W[i] = \begin{cases}
W[i - 4] \oplus \mathrm{SubWord}(\mathrm{RotWord}(W[i-1])) \oplus \mathrm{Rcon}[i/4], & \text{if } i \equiv 0 \pmod{4} \\
W[i - 4] \oplus W[i - 1], & \text{otherwise}
\end{cases}
$$
其中：
- `RotWord` 将 4 字节字循环左移 1 字节；
- `SubWord` 对 4 个字节分别施加 AES S 盒（注入非线性，阻止线性推导轮密钥）；
- 轮常数 $\mathrm{Rcon}[j] = (x^{j-1} \bmod m(x),\; \texttt{00},\; \texttt{00},\; \texttt{00})$（在 $\mathbb{F}_{2^8}$ 中依次为 `01, 02, 04, 08, 10, 20, 40, 80, 1B, 36`），用于打破轮间对称性，抵御**滑动分析（Slide Attack）**与相关密钥对称性。

*(注：对于 AES-256，$N_k=8$，在 $i \equiv 4 \pmod{8}$ 时额外执行一次无旋转的 `SubWord(W[i-1])` 以加强扩散。)*

### 5.4 解密与等价逆结构（Equivalent Inverse Cipher）

直接逆序执行逆变换会得到顺序 `(InvShiftRows, InvSubBytes, AddRoundKey, InvMixColumns)`，其中 `InvMixColumns` 使用逆多项式 $a^{-1}(X) = \texttt{0B}\cdot X^3 + \texttt{0D}\cdot X^2 + \texttt{09}\cdot X + \texttt{0E}$。利用以下两条代数交换律：
1. `InvShiftRows` 仅重排字节位置，而 `InvSubBytes` 逐字节独立作用，二者严格可交换；
2. `InvMixColumns` 是 $\mathbb{F}_2$ 上的线性变换，故对轮密钥加满足分配律：
   $$\mathrm{InvMixColumns}(S \oplus K^{(r)}) = \mathrm{InvMixColumns}(S) \oplus \mathrm{InvMixColumns}(K^{(r)})$$
因此，只需对中间各轮的轮密钥预先施加 `InvMixColumns` 变换，即可获得与加密轮序完全同构的**等价逆结构** `(InvSubBytes, InvShiftRows, InvMixColumns, AddRoundKey)`，极大简化了硬件与软件实现。

```text
Algorithm 3: AES-128 加密伪代码 (FIPS 197)
Input : 16 字节明文块 P，16 字节密钥 K
Output: 16 字节密文块 C

1. W[0..43] <- KeyExpansion(K)
2. State <- BytesToMatrix4x4(P)
3. State <- AddRoundKey(State, W[0..3])
4. for round = 1 to 9 do
5.     State <- SubBytes(State)
6.     State <- ShiftRows(State)
7.     State <- MixColumns(State)
8.     State <- AddRoundKey(State, W[4*round .. 4*round+3])
9. State <- SubBytes(State)
10. State <- ShiftRows(State)
11. State <- AddRoundKey(State, W[40..43])
12. return Matrix4x4ToBytes(State)
```

---

## 6. 工程实现与硬件加速（AES-NI 与抗侧信道）

1. **T-Table 查表优化的隐患**：早期纯软件实现将 `SubBytes`、`ShiftRows` 与 `MixColumns` 合并为 4 张 1 KB 的查找表（T-Table），虽极大加速了 32 位 CPU 吞吐，但密钥相关的查表索引极易触发 L1 缓存命中/未命中时间差，导致 **Cache-Timing 侧信道密钥恢复**（Bernstein, Osvik-Shamir-Tromer）。
2. **硬件辅助**。x86 的 AES-NI 和 Arm 的密码扩展提供 AES 轮运算相关指令。确认程序采用哪条执行路径时，还要检查密钥扩展、回退代码与工作模式。不同平台的延迟和吞吐量需分别测量。
3. **无硬件时的常量时间软件实现**：采用 **Bitslicing（位切片）** 技术，将 S 盒转化为纯布尔逻辑门电路（利用同构塔域 $\mathbb{F}_{((2^2)^2)^2}$ 极大减少门数），在 SIMD 寄存器中同时并行加密多个块，兼顾性能与防侧信道安全。

---

## 7. 参考标准与延伸阅读

- **核心规范**：
  - **NIST FIPS 197** (2001 / 2023 更新)：*Advanced Encryption Standard (AES)*。
  - **GM/T 0002-2012**：国密 **SM4** 分组密码标准（128 位分组、32 轮非平衡 Feistel 结构，与 AES 形成互补对照）。
  - Joan Daemen & Vincent Rijmen, *The Design of Rijndael* (2nd Ed., 2020)——宽轨迹策略与 AES 数学理论权威专著。
- **知识库关联**：
  - 参考实现：`python_impl/symmetric.py`（含 AES-128 单块加解密。状态矩阵可视化见网页实验室）
  - 后续深化：[[03_工作模式与认证加密AEAD]]、[[04_对称密码分析方法]]（AES 宽轨迹 4 轮 25 活跃 S 盒分析与积分分析）、[[01_国密SM2_SM3_SM4_SM9详解]]
