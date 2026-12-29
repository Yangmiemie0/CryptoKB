---
id: proto-mpc-sss
title: 安全多方计算（MPC）与秘密共享
category: 07_高级密码协议与隐私计算
order: 4
level: 科研前沿
prerequisites: [math-abstract-algebra, provable-security]
tags: [MPC, Shamir秘密共享, 门限密码, 不经意传输, 混淆电路, SPDZ, PSI]
summary: 系统讲解秘密共享与门限密码、理想/现实模拟安全范式、不经意传输、Yao 混淆电路、GMW/BGW/SPDZ 协议及隐私集合求交 PSI。
code_ref: advanced_crypto.py
---

# 安全多方计算（MPC）与秘密共享

**安全多方计算（Secure Multi-Party Computation, MPC）**起源于姚期智院士（Andrew Yao）1982 年提出的著名“百万富翁问题”：两位互不信任的富翁希望比较谁更富有，但都不愿暴露各自的具体财富数额。广义而言，$n$ 个参与方 $P_1, \dots, P_n$ 各自持有私密输入 $x_i$，希望在不依赖可信第三方（TTP）的前提下协同计算公开函数 $(y_1, \dots, y_n) = f(x_1, \dots, x_n)$，使得除各自合法输出 $y_i$ 外，**任何一方（或合谋子集）均无法推断其他方私密输入的任何额外信息**。

---

## 1. 敌手模型与理想/现实模拟安全范式

### 1.1 MPC 安全维度划分

| 划分维度 | 模型分类 | 定义与特征 |
| :--- | :--- | :--- |
| **敌手行为能力** | **半诚实（Semi-honest / Passive）** | 严格按协议指令执行，但试图通过记录分析所有可见消息推断诚实方输入。 |
| | **恶意（Malicious / Active）** | 可任意偏离协议、篡改消息、发送伪造输入或中途恶意中止（Abort）。 |
| | **隐蔽（Covert）** | 折中模型：恶意作弊会被诚实方以显著概率（如 $1/2$）抓获，起威慑作用。 |
| **腐化门限 $t$** | **诚实多数（Honest Majority）** | $t < n/2$（半诚实）或 $t < n/3$（恶意带公平性/保障输出），可实现**信息论安全**与极高吞吐。 |
| | **不诚实多数（Dishonest Majority）** | 允许最多 $t = n - 1$ 方腐化（如 2PC 中 $t=1$），必须依赖计算假设，且一般无法保证公平性（仅支持 Security with Abort）。 |
| **腐化时机** | **静态（Static）vs 自适应（Adaptive）** | 静态敌手在协议开始前固定腐化名单；自适应敌手可在执行途中动态决定腐化对象。 |

### 1.2 理想世界—现实世界模拟范式（Simulation Paradigm）

如何严格定义“除了输出 $f(x_1,\dots,x_n)$ 外不泄露任何信息”？Goldreich-Micali-Wigderson 确立了现代协议安全的基石——**模拟范式**：

```text
   [现实世界 Real World]                             [理想世界 Ideal World]
  P_1(x_1) <---> P_2(x_2)                          P_1(x_1) --\          /-- y_1
     ^  \       /  ^                                           v        v
     |   (协议 Π)  |                                         [可信理想功能 F]
     v  /       \  v                                           ^        ^
  P_n(x_n) <--- [敌手 A]                           P_n(x_n) --/          \-- [模拟器 S]
```

- **理想世界**：存在一个绝对诚实的虚拟黑盒**理想功能（Ideal Functionality）$\mathcal{F}$**，所有参与方直接将输入交给 $\mathcal{F}$，由 $\mathcal{F}$ 计算并仅向各方返还对应输出。
- **形式化定义**：称协议 $\Pi$ 安全实现了功能 $\mathcal{F}$，当且仅当对现实世界中任意敌手 $\mathcal{A}$，都存在理想世界中的 PPT **模拟器（Simulator）$\mathcal{S}$**（仅能看到被腐化方的输入与 $\mathcal{F}$ 返回的输出），使得现实世界与理想世界的联合输出分布不可区分：
  $$\big\{\operatorname{REAL}_{\Pi, \mathcal{A}(z), I}(\vec{x}, \lambda)\big\} \;\approx\; \big\{\operatorname{IDEAL}_{\mathcal{F}, \mathcal{S}(z), I}(\vec{x}, \lambda)\big\}$$
- **直觉含义**：凡是现实敌手 $\mathcal{A}$ 在真实协议交互中能“学到”或“破坏”的一切，模拟器 $\mathcal{S}$ 仅凭合法输出就能在理想世界中自己伪造出来——因此协议交互过程本身**零信息泄露**。

---

## 2. 秘密共享与门限密码体系

### 2.1 Shamir $(t, n)$ 门限秘密共享（1979）

Adi Shamir 基于有限域 $\mathbb{F}_p$（素数 $p > n$）上的多项式插值唯一性，构造了优雅的 $(t, n)$ 门限方案（任意 $t$ 份碎片可精确恢复秘密，任意 $t-1$ 份碎片对秘密**零信息泄露**）：

1. **分发算法 $\operatorname{Share}(s, t, n)$**：
   欲共享秘密 $s \in \mathbb{F}_p$，分发者随机独立采样 $t-1$ 个系数 $a_1, \dots, a_{t-1} \xleftarrow{\$} \mathbb{F}_p$，构造次数至多为 $t-1$ 的多项式：
   $$f(X) = s + a_1 X + a_2 X^2 + \dots + a_{t-1} X^{t-1} \in \mathbb{F}_p[X]$$
   为参与方 $P_i$（$i = 1, \dots, n$）秘密分发份额 $(x_i, y_i) = (i, f(i))$。
2. **重构算法 $\operatorname{Reconstruct}(\{(x_i, y_i)\}_{i \in S})$**（$|S| = t$）：
   由**拉格朗日插值公式**，多项式在 $X = 0$ 处的取值（即秘密 $s$）为份额的公开线性组合：
   $$s = f(0) = \sum_{i \in S} y_i \cdot \lambda_i \pmod p, \qquad \lambda_i = \prod_{j \in S,\, j \neq i} \frac{-x_j}{x_i - x_j} \bmod p$$

#### 信息论完美安全性证明
> **定理**：对于任意大小至多为 $t-1$ 的合谋集合 $T$，已知其份额 $\{(x_i, y_i)\}_{i \in T}$，秘密 $s$ 的后验分布与先验分布完全一致。
> **证明**。记秘密为随机变量 $S$，观察到的份额向量为 $Y_T$，设 $r$ 个公开横坐标非零且互异，$r<t$。固定任意候选秘密 $s$，再任意选定 $t-1-r$ 个额外非零横坐标，避开已有坐标。每种额外纵坐标赋值与 $(0,s)$ 和已有份额一起唯一确定一个次数至多为 $t-1$ 的多项式。因此每个 $s$ 对应的相容系数向量都恰有 $p^{t-1-r}$ 个。

系数独立均匀采样，并独立于秘密。对先验概率非零的 $s$，
$$\Pr[Y_T=y\mid S=s]=\frac{p^{t-1-r}}{p^{t-1}}=p^{-r}.$$
该概率与 $s$ 无关。由贝叶斯公式，$\Pr[S=s\mid Y_T=y]=\Pr[S=s]$。只有在秘密均匀分布时，右端才等于 $1/p$。

**检查直觉**。若秘密取 0 的先验概率为 90%，观察不足门限的份额后仍为 90%。共享方案保护既有不确定性，不会让偏斜的先验自动变均匀。

#### 完整手算算例：$\mathbb{F}_{17}$ 上的 $(3, 5)$ 门限共享与重构
设素域 $p = 17$，秘密 $s = 5$，门限 $t = 3$，总份额 $n = 5$：
1. **多项式生成**：随机采样 $a_1 = 3, a_2 = 2$，得 $f(X) = 5 + 3X + 2X^2 \bmod 17$。
2. **份额分发**：计算 5 份碎片：$(1, 10), (2, 2), (3, 15), (4, 15), (5, 2)$（例如 $f(2) = 5 + 6 + 8 = 19 \equiv 2 \pmod{17}$，$f(3) = 5 + 9 + 18 = 32 \equiv 15 \pmod{17}$）。
3. **3 方拉格朗日重构**（取前 3 份 $S = \{1, 2, 3\}$）：
   $$\lambda_1 = \frac{(0-2)(0-3)}{(1-2)(1-3)} = \frac{6}{2} = 3, \quad \lambda_2 = \frac{(0-1)(0-3)}{(2-1)(2-3)} = \frac{3}{-1} \equiv 14, \quad \lambda_3 = \frac{(0-1)(0-2)}{(3-1)(3-2)} = \frac{2}{2} = 1 \pmod{17}$$
   线性加权立即精确恢复秘密：
   $$s = \big(10 \times 3 + 2 \times 14 + 15 \times 1\big) \bmod 17 = (30 + 28 + 15) \bmod 17 = 73 \bmod 17 = 5$$

### 2.2 可验证秘密共享（VSS）与门限签名直觉

Shamir 方案假设分发者诚实。若恶意分发者给出不一致的碎片，则需引入**可验证秘密共享（VSS）**：
- **Feldman VSS（1987）**：在阶为 $q$ 的离散对数群 $\mathbb{G} = \langle g \rangle$ 中，分发者公开系数承诺 $C_j = g^{a_j}$ ($j=0,\dots,t-1$，其中 $a_0=s$)。参与方 $P_i$ 收到份额 $y_i$ 后检验：
  $$g^{y_i} \stackrel{?}{=} \prod_{j=0}^{t-1} C_j^{x_i^j}$$
  缺点：暴露了 $C_0 = g^s$，仅满足计算隐藏性（离散对数假设）。
- **Pedersen VSS（1991）**：引入另一独立生成元 $h$ 与伴随随机多项式 $r(X) = \sum b_j X^j$，公布承诺 $C_j = g^{a_j} h^{b_j}$ 并分发双份额 $(f(i), r(i))$，检验 $g^{f(i)} h^{r(i)} \stackrel{?}{=} \prod C_j^{x_i^j}$。由于 $C_0 = g^s h^{b_0}$ 是信息论完美隐藏的，Pedersen VSS 同时实现了**信息论隐藏性 + 计算绑定性**。
- **门限密码（Threshold Cryptography）直觉**：通过分布式密钥生成（DKG，如多方并行执行 Pedersen VSS），私钥 $sk$ 以秘密共享形态分散在 $n$ 个节点中，**全生命周期从未在任何单点完整拼接**；签名（如 FROST 门限 Schnorr、GG20/CGGMP 门限 ECDSA）时，任意 $t$ 个节点仅在本地用份额生成部分签名并在公开信道聚合为标准合法签名，彻底消除单点私钥托管风险。

---

## 3. 不经意传输（Oblivious Transfer, OT）与 OT 扩展

**1-out-of-2 不经意传输（$\text{OT}_1^2$）**是 MPC 领域最核心的原子构件：
- **发送方 $S$** 输入两条消息 $(m_0, m_1)$；**接收方 $R$** 输入选择比特 $b \in \{0,1\}$。
- **安全要求**：$R$ 仅学到 $m_b$（对 $m_{1-b}$ 一无所知）；$S$ 对选择比特 $b$ 一无所知。
- **Kilian 完备性定理（1988）**：仅凭借 $\text{OT}_1^2$ 即可在无额外假设下实现**任意通用安全多方计算**（OT 是 MPC 世界的“NAND 门”）。

### 3.1 经典 DH 型 OT（Chou-Orlandi 协议直觉）
1. $S$ 采样 $a \xleftarrow{\$} \mathbb{Z}_q$，发送 $A = g^a$ 给 $R$。
2. $R$ 采样 $r \xleftarrow{\$} \mathbb{Z}_q$；若 $b = 0$ 则发送 $B = g^r$，若 $b = 1$ 则发送 $B = A \cdot g^r$。
3. $S$ 分别派生两把加密密钥 $k_0 = H(B^a)$ 与 $k_1 = H((B / A)^a)$，发送密文 $c_0 = \operatorname{Enc}_{k_0}(m_0), c_1 = \operatorname{Enc}_{k_1}(m_1)$。
4. $R$ 计算 $k_b = H(A^r)$ 恰好等于 $k_0$（当 $b=0$）或 $k_1$（当 $b=1$），成功解密 $m_b$；而在 CDH/DDH 假设下无法算出 $k_{1-b}$。

### 3.2 IKNP OT 扩展（2003）
Impagliazzo-Rudich 定理指出 OT 无法仅靠单向函数黑盒构造（必须使用开销昂贵的公钥运算）。然而，大规模电路需要数百万次 OT。**IKNP 协议**利用巧妙的**比特矩阵转置 + 相关性稳健哈希（Correlation-Robust Hash）**技巧，仅执行 $\kappa = 128$ 次公钥**基础 OT（Base OT）**，随后全凭极高速的对称哈希/AES 运算即可扩展出**数百万至上亿次 OT**（吞吐量达每秒千万级），是现代实用 MPC 工程落地的核心引擎。

---

## 4. 通用 MPC 三大协议范式

### 4.1 Yao 混淆电路（Garbled Circuits）：恒定轮数 2PC

姚期智提出的两方布尔电路协议，**通信轮数恒定为 $O(1)$**，非常适合高延迟广域网（WAN）场景：

```text
  Garbler P_1 (输入 x)                                 Evaluator P_2 (输入 y)
    1. 为每根导线生成标签 (W_i^0, W_i^1)
       加密并打乱所有布尔门真值表 -> 混淆电路 GC
    2. 发送 GC 与 P_1 自身输入标签 W_x  --------------->
    3. <============ 并行执行 1-out-of-2 OT ===========> 获取 P_2 对应输入标签 W_y
                                                         4. 逐门查表解密，算出输出标签 W_out
                                       <--- 返回 W_out -- (或直接按输出表译码得结果)
```

1. **电路混淆（Garbler $P_1$）**：为电路每根导线 $w_i$ 随机生成两把对称密钥标签 $(W_i^0, W_i^1)$ 分别代表逻辑 0 和 1。对每个双输入门 $g(a, b) = c$，将 4 行真值表用对应输入标签双重加密并打乱顺序，形成 4 行**混淆表（Garbled Table）**：
   $$E_{W_a^u, W_b^v}\big(W_c^{g(u,v)}\big), \qquad (u,v) \in \{0,1\}^2$$
2. **输入标签传递**：$P_1$ 直接发送自己输入对应的标签；$P_2$（Evaluator）通过 **$\text{OT}_1^2$** 获取自己输入对应的标签，使 $P_1$ 不知 $P_2$ 输入、$P_2$ 不知另一套标签。
3. **逐门求值**：$P_2$ 从输入门开始，用手中持有的每根导线唯一标签逐层解密输出标签，最终依据输出映射表还原明文结果。

**三大里程碑式工程优化**：
- **Point-and-Permute**：为每根导线的两把标签附加相反的随机 1-bit 颜色位（Color Bit），求值者直接按颜色位索引对应密文行，仅需 **1 次**解密而非试探 4 次。
- **Free-XOR（Kolesnikov-Schneider 2008）**：取全局偏移 $\Delta$，强制所有导线满足 $W_i^1 = W_i^0 \oplus \Delta$，则 XOR 门直接计算 $W_c = W_a \oplus W_b$，**零密文、零通信、零哈希开销**！
- **Half-Gates（Zahur-Rosulek-Evans 2015）**：利用恒等式 $a \cdot b = (a \cdot r) \oplus \big(a \cdot (b \oplus r)\big)$（其中 $r$ 为 Garbler 已知的随机掩码位），将每个 AND 门拆分为一个“Garbler 半门”与一个“Evaluator 半门”，使每个 AND 门的混淆表从 4 条密文压降至仅 **2 条密文**（配合 Free-XOR 逼近信息论最优通信下界）。

### 4.2 秘密共享型 MPC：GMW 与 BGW

与 Yao 的恒定轮数相反，秘密共享型 MPC 的**通信轮数与电路乘法深度 $D$ 成正比**，但在低延迟局域网（LAN）与多方（$n \ge 3$）场景吞吐量极高：

- **GMW 协议（Goldreich-Micali-Wigderson 1987，布尔电路）**：
  所有线值在 $\mathbb{F}_2$ 上采用加性秘密共享 $x = x_1 \oplus x_2$。**XOR 门完全本地零通信**；**AND 门**转化为利用 $\text{OT}_1^4$（或 Beaver 比特三元组）交互 1 轮完成。
- **BGW 协议（Ben-Or-Goldwasser-Wigderson 1988，算术电路）**：
  基于 Shamir $(t+1, n)$ 秘密共享在有限域 $\mathbb{F}_p$ 上计算，支持多方信息论安全：
  - **加法与标量乘**：多项式天然具备线性同态性，本地计算 $[x] + [y]$，零通信。
  - **乘法与降次（Degree Reduction）**：两份 $t$ 次多项式份额本地相乘 $f(i) \cdot g(i)$ 后，秘密 $xy$ 确实等于乘积多项式在 0 点的值，但多项式次数翻倍至 $2t$！只要满足诚实多数 $2t < n$（即 $t < n/2$），各方将本地乘积再作为新秘密进行一轮 $t$ 次 Shamir 共享，利用公开拉格朗日系数线性组合即可将多项式次数安全降回 $t$ 次。

### 4.3 现代工业级主流：SPDZ 离线—在线范式

由 Damgård 等人（CRYPTO 2012）提出的 **SPDZ** 及其后续演进（MASCOT / Overdrive）代表了现代**不诚实多数（$t < n$）+ 恶意敌手安全**算术 MPC 的最高水准，核心思想是**将昂贵的密码学运算剥离至输入无关的离线阶段（Offline）**：

1. **带信息论 MAC 的加性共享**：
   全局存在一个任何单方均不知晓的秘密 MAC 密钥 $\alpha = \sum_{i=1}^n \alpha_i \in \mathbb{F}_p$。任意共享值 $x$ 表示为带认证的共享对象：
   $$\llbracket x \rrbracket = \Big(\{x_i\}_{i=1}^n, \; \{m_i\}_{i=1}^n\Big), \quad \text{满足 } \sum_{i=1}^n x_i = x, \quad \sum_{i=1}^n m_i = \alpha \cdot x$$
   - 任何线性组合 $c \cdot \llbracket x \rrbracket + \llbracket y \rrbracket$ 均自动保持 MAC 关系，**零通信**。
   - 批量校验的错误接受概率取决于域、随机系数的生成方式和检查次数，应按具体协议给出。
2. **离线预处理阶段（Beaver 乘法三元组）**：
   在真实隐私数据到来之前，利用 SHE（如 BGV/BFV）或 OT 扩展预先批量生成大量随机 **Beaver 三元组** $(\llbracket a \rrbracket, \llbracket b \rrbracket, \llbracket c \rrbracket)$ 满足 $c = a \cdot b$。
3. **极速在线乘法（1 轮通信，纯域算术）**：
   欲计算 $\llbracket x \cdot y \rrbracket$，消费一个预存三元组 $(\llbracket a \rrbracket, \llbracket b \rrbracket, \llbracket c \rrbracket)$：
   - 各方本地计算 $\llbracket d \rrbracket = \llbracket x \rrbracket - \llbracket a \rrbracket$ 与 $\llbracket e \rrbracket = \llbracket y \rrbracket - \llbracket b \rrbracket$ 并**公开重构** $d, e$（因 $a, b$ 均匀随机，公开 $d, e$ 完美隐藏 $x, y$）。
   - 利用代数恒等式 $xy = (a+d)(b+e) = ab + db + ea + de$，各方**无需任何通信**直接本地计算：
     其中公共常数 $de$ 只加到一个指定参与方的数值份额，每方把 $\alpha_i de$ 加到自己的认证份额，保证总认证关系成立。
     $$\llbracket x \cdot y \rrbracket = \llbracket c \rrbracket + d \cdot \llbracket b \rrbracket + e \cdot \llbracket a \rrbracket + d \cdot e$$
4. **批量 MAC 校验（MAC Check）**：
   对待验证的公开值作随机线性组合得 $A$，各方以同一组系数合并本地认证份额得 $\gamma_i$。参与方先承诺再打开校验差值 $\sigma_i=\gamma_i-\alpha_i A$，检查 $\sum_i\sigma_i=0$，失败则中止。这里打开的是校验差值，密钥份额 $\alpha_i$ 保持秘密。一个具体版本见 [SPDZ 批量认证检查](https://eprint.iacr.org/2021/1579)。

### 4.4 四大通用 MPC 协议横向选型对比

| 协议路线 | 参与方数 | 电路类型 | 通信轮数 | 腐化容忍 | 核心优势与最佳场景 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Yao 混淆电路** | 2 方（可拓展 BMR） | 布尔电路 | **恒定 $O(1)$** | 不诚实多数（$t=1$） | 高延迟广域网（WAN）、位比较/ReLU/AES 计算 |
| **GMW** | $n \ge 2$ | 布尔电路 | 深度 $O(D)$ | 不诚实多数（$t<n$） | 低延迟局域网（LAN），配合 OT 扩展并发度高 |
| **BGW / ABY3** | $n \ge 3$ | 算术电路 | 深度 $O(D)$ | 诚实多数（$t<n/2$） | 信息论安全、极高吞吐量（三方 3PC 联邦学习主力） |
| **SPDZ 家族** | $n \ge 2$ | 算术电路 | 在线 $O(D)$ | **不诚实多数 + 恶意安全** | 离线-在线解耦、矩阵乘/隐私线性代数计算极快 |

> **工程混合框架（如 ABY / MP-SPDZ / SecretFlow-SPU）**：实际隐私机器学习任务中，矩阵乘法用算术秘密共享（A-share）执行，遇到 ReLU 或比较算子时实时转换为混淆电路（Y-share）或布尔共享（B-share），取长补短实现数量级提速。

---

## 5. 隐私集合求交（Private Set Intersection, PSI）

**PSI** 是 MPC 在商业金融、广告归因与威胁情报共享中落地最广的专用协议：两方分别持有私有集合 $X$ 与 $Y$，仅输出交集 $X \cap Y$（或交集基数 $|X \cap Y|$），绝不暴露各自差集元素。

| 技术路线 | 核心密码学原理 | 性能与特点 |
| :--- | :--- | :--- |
| **DH-PSI**（Meadows 1986） | 利用交换指数加密：Alice 发 $\{H(x)^a\}$，Bob 加密返回 $\{H(x)^{ab}\}$ 并发送 $\{H(y)^b\}$，Alice 再加幂得 $\{H(y)^{ab}\}$ 后直接比对重合项。 | 协议最简洁、**通信量最小**，但每个元素均需椭圆曲线标量乘，百万级数据耗时较长。 |
| **OPRF + OKVS PSI**（KKRT / VOLE-PSI） | 接收方与发送方执行批量不经意伪随机函数（OPRF），结合布谷鸟哈希（Cuckoo Hashing）或键值存储（OKVS / PaXoS）将全集编码压缩。 | 几乎全靠高速对称密码与向量线性运算，**百万级数据秒级完成**，当今工业界绝对主力。 |
| **Circuit-PSI** | 将交集比对输出保持为秘密共享态而非明文，直接接入下游 Yao/GMW/SPDZ 电路继续计算（如交集和、交集均值）。 | 避免暴露交集元素本身，专为“PSI + 联邦建模/风控统计”联合场景设计。 |

---

## 6. 延伸阅读与代码实验

- 配套代码：`advanced_crypto.py` 中实现了有限域上的 **Shamir $(t, n)$ 门限秘密共享与拉格朗日插值重构**。
- 关联笔记：[[02_零知识证明ZKP全景|零知识证明（ZKP）全景]]、[[03_同态加密与函数加密|同态加密与基于属性的加密]]、[[01_安全模型与可证明安全归约|安全模型与可证明安全]]。
- 推荐文献：Shamir (CACM 1979), Yao (FOCS 1986), Evans-Kolesnikov-Rosulek (*A Pragmatic Introduction to Secure Multi-Party Computation*, 2018), Damgård et al. (*SPDZ*, CRYPTO 2012).

- **代码边界**。`shamir_reconstruct` 要求非空份额和互异、非零的横坐标。调用者须确认模数为素数、份额来自同一轮且数量达到门限，普通插值本身不验证份额来源。`test_all.py` 核对了本章算例全部十种三份组合。
