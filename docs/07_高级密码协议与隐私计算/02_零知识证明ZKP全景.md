---
id: proto-zkp
title: 零知识证明（ZKP）全景
category: 07_高级密码协议与隐私计算
order: 2
level: 科研前沿
prerequisites: [math-elliptic-curves, provable-security]
tags: [零知识证明, Sigma协议, Fiat-Shamir, zk-SNARK, Groth16, PLONK, zk-STARK]
summary: 系统阐述 ZKP 三大性质、Sigma 协议与 Fiat-Shamir 变换，深度剖析现代 zk-SNARK（R1CS/QAP/Groth16/PLONK）、Bulletproofs 与 zk-STARK 原理。
code_ref: advanced_crypto.py
---

# 零知识证明（ZKP）全景

**把“证明什么”写成关系**。以模 101 的等式 $x^3+x+5=35$ 为例，公开的是等式和模数，见证可以是 $x=3$。代入后得到 35，说明这是合法见证。把 3 直接发给验证者也能核对等式，却没有保护见证。零知识要通过验证者视图的模拟来表述。

想区分承诺中的隐藏性与证明中的零知识，可先读 [[07_承诺与门限签名]]。

**零知识证明（Zero-Knowledge Proof, ZKP）**由 Goldwasser、Micali 与 Rackoff 于 1985 年提出，被誉为现代密码学最具颠覆性的理论突破之一。它允许**证明者（Prover, $\mathcal{P}$）**向**验证者（Verifier, $\mathcal{V}$）**令人信服地证明某个断言 $x \in L$ 为真（例如“我知道满足 $R(x, w) = 1$ 的秘密见证 $w$”），而**除断言本身为真外，不泄露关于见证 $w$ 的任何额外信息**。

---

## 1. 形式化定义与三大核心性质

设 $R \subseteq \{0,1\}^* \times \{0,1\}^*$ 为一个多项式时间可判定的 NP 关系，对应语言 $L_R = \{x \mid \exists w, (x, w) \in R\}$。交互式证明系统 $\langle \mathcal{P}, \mathcal{V} \rangle$（其中 $\mathcal{V}$ 为概率多项式时间算法 PPT）满足以下三大公理：

1. **完备性（Completeness）**：若声明为真且双方诚实执行，验证者以压倒性概率接受。
   $$\forall (x, w) \in R, \quad \Pr\big[\langle \mathcal{P}(x, w), \mathcal{V}(x) \rangle = 1\big] \ge 1 - \operatorname{negl}(\lambda)$$
2. **可靠性（Soundness）与知识可靠性（Knowledge Soundness）**：
   - **普通可靠性**：若 $x \notin L_R$，任何作弊证明者 $\mathcal{P}^*$ 使 $\mathcal{V}$ 接受的概率可忽略（对无界 $\mathcal{P}^*$ 成立称为 **Proof**；仅对 PPT $\mathcal{P}^*$ 成立称为 **Argument 论证**）。
   - **知识可靠性**。对成功概率超过知识误差的证明者，要求存在满足相应运行时间与成功概率条件的抽取器，能得到关系中的合法见证。是否允许倒带、使用何种访问方式以及损失多大，取决于具体知识证明定义。
3. **零知识性（Zero-Knowledge）**：通过**模拟范式（Simulation Paradigm）**严格刻画——凡是恶意验证者 $\mathcal{V}^*$ 在与真实证明者交互后能获得的任何知识，它**无需接触证明者或见证 $w$**，仅靠自己运行一个 PPT **模拟器（Simulator）$\mathcal{S}$** 就能生成完全不可区分的交互视图：
   $$\forall \text{ PPT } \mathcal{V}^*, \;\exists \text{ PPT } \mathcal{S}, \;\forall (x, w) \in R: \quad \operatorname{View}_{\mathcal{V}^*}\big[\langle \mathcal{P}(x, w), \mathcal{V}^*(x) \rangle\big] \approx \mathcal{S}(x)$$
   根据两个分布的不可区分强度，分为**完美零知识（Perfect ZK，分布完全相同）**、**统计零知识（Statistical ZK，统计距离可忽略）**与**计算零知识（Computational ZK，计算不可区分）**。

---

## 2. $\Sigma$-协议与 Fiat-Shamir 变换

### 2.1 三步公币交互：Schnorr 协议完整推导

**$\Sigma$-协议**是一类结构高度规整的 3-move 公币（Public-coin）交互式知识证明，消息流形如大写希腊字母 $\Sigma$：承诺 $a \to$ 随机挑战 $e \to$ 响应 $z$。

以素数阶循环群 $\mathbb{G} = \langle g \rangle$（阶为大素数 $q$）中离散对数知识证明 $R_{\text{DL}} = \{(y, x) \mid y = g^x\}$ 为例（**Schnorr 识别协议**）：

```text
Prover P(y, x)                                      Verifier V(y)
  1. 随机采样 r <-$- Z_q
     计算承诺 a = g^r      -------  a  ------->
                                                      2. 均匀采样挑战 e <-$- Z_q
                           <------  e  --------
  3. 计算响应
     z = r + e * x mod q   -------  z  ------->
                                                      4. 检验等式：g^z == a * y^e ?
```

- **完备性**：$g^z = g^{r + ex} = g^r \cdot (g^x)^e = a \cdot y^e$，诚实证明者以概率 1 通过。
- **特殊可靠性（Special Soundness，知识抽取定理）**：
  > **定理**：若给定同一承诺 $a$ 下两份不同的合法转录 $(a, e, z)$ 与 $(a, e', z')$ 且 $e \neq e' \pmod q$，则可在多项式时间内精确抽取出见证 $x$。
  > **证明**：由验证方程得 $g^z = a y^e$ 且 $g^{z'} = a y^{e'}$。两式相除消去 $a$，得 $g^{z - z'} = y^{e - e'}$。因 $e \neq e' \pmod q$ 且 $q$ 为素数，$(e - e')^{-1} \bmod q$ 存在，故：
  > $$x = (z - z')(e - e')^{-1} \bmod q$$
  > 结合**分叉引理（Forking Lemma）**，若 $\mathcal{P}^*$ 以不可忽略概率通过验证，抽取器倒带重放 $\mathcal{P}^*$ 并喂入新挑战 $e'$，即可高概率抽取 $x$。
- **特殊诚实验证者零知识（SHVZK）**：
  > **证明**：给定公开语句 $y$ 与任意挑战 $e \in \mathbb{Z}_q$，构造模拟器 $\mathcal{S}(y, e)$ 如下：
  > 1. 均匀随机采样 $z \xleftarrow{\$} \mathbb{Z}_q$；
  > 2. 反向计算 $a \leftarrow g^z \cdot y^{-e}$；
  > 3. 输出转录 $(a, e, z)$。
  > 在真实执行中，$r$ 均匀随机故 $z = r + ex \bmod q$ 在 $\mathbb{Z}_q$ 上均匀分布，且 $a$ 被 $(y, e, z)$ 唯一确定为 $g^z y^{-e}$。因此模拟分布与真实分布**完全相同（完美 HVZK）**。

### 2.2 Fiat-Shamir 启发式：从交互式到 NIZK

在这里的 Schnorr 例子中，公开值是 $y$，见证是 $x$。用 Fiat–Shamir 变换产生挑战时，先把协议标识、公开参数、语句、承诺及上下文按约定编码，记为 $T$，再由双方约定的映射产生标量挑战。
$$T=\mathrm{Encode}(\mathrm{domain},\mathrm{params},y,a,\mathrm{context}),\qquad e=H_q(T),\qquad\pi=(a,z).$$
验证者按同一规则重算 $e$ 并检查 $g^z=a\,y^e$。这是数据流示意。签名方案还要规定消息如何参与、随机性怎样生成、何时拒绝非规范编码。具体安全结论依赖相应变换的条件。

> [!WARNING]
> **工程致命陷阱：弱 Fiat-Shamir（Frozen Heart 漏洞）**
> 若实现时仅计算 $e = H(a)$ 而遗漏了公开语句 $x$（或电路公开输入），攻击者可先伪造 $(z, a)$ 或利用模拟器先选 $e$ 再反推合法语句 $x$，彻底击穿可靠性！这是现实中多个 zk-SNARK 库曾曝出的高危漏洞。

---

## 3. 现代通用简洁证明架构：算术化（Arithmetization）

$\Sigma$-协议仅擅长证明代数结构规整的陈述；要为任意通用计算程序（如 SHA-256 哈希原像、区块链状态转移、机器学习推理）生成**常数级/对数级大小且极速验证的证明（zk-SNARK / zk-STARK）**，核心步骤是将计算**算术化**为有限域 $\mathbb{F}_p$ 上的多项式恒等式。

```text
[通用程序/NP陈述] ==> [算术电路] ==> [R1CS 秩1约束系统] ==> [QAP 二次算术程序] ==> [密码学后端: 配对/KZG/IPA/FRI]
```

### 3.1 R1CS（Rank-1 Constraint System）

将算术电路中的每一个乘法门编码为一条秩-1 双线性约束。设所有线值（常数 1、公开输入、私密见证与中间门输出）组成见证向量 $\vec{s} = (1, s_1, s_2, \dots, s_N) \in \mathbb{F}_p^{N+1}$。电路共有 $m$ 个约束，第 $k$ 个约束由三个稀疏向量 $(\vec{a}_k, \vec{b}_k, \vec{c}_k)$ 定义：
$$\langle \vec{a}_k, \vec{s} \rangle \cdot \langle \vec{b}_k, \vec{s} \rangle = \langle \vec{c}_k, \vec{s} \rangle, \qquad k = 1, 2, \dots, m$$
线性组合可以折叠进后续约束。若要为一个中间结果保留独立变量，则要约束它与原表达式一致。下例为了展示矩阵，先显式保留两条线性关系。

#### 完整算例：将 $f(x) = x^3 + x + 5 = 35$ 算术化为 R1CS
在 $\mathbb F_{101}$ 中，公开输出为 35，取见证 $x=3$ 演示约束生成。这里列出见证便于手算，约束系统自身不提供零知识。
1. **拍平（Flattening）为基本乘法/加法门**（引入中间变量 $v_1, v_2, v_3$）：
   - 门 1：$v_1 = x \cdot x$（$9 = 3 \times 3$）
   - 门 2：$v_2 = v_1 \cdot x$（$27 = 9 \times 3$）
   - 门 3：$v_3 = (v_2 + x) \cdot 1$（$30 = (27 + 3) \times 1$）
   - 门 4：$\text{out} = (v_3 + 5) \cdot 1$（$35 = (30 + 5) \times 1$）
2. **构造完整赋值向量**。本例将常数、秘密输入、公开输出和中间变量排成 $\vec s=(1,x,\mathrm{out},v_1,v_2,v_3)^\top=(1,3,35,9,27,30)^\top$。
3. **写出 4 条 R1CS 约束矩阵 $(A, B, C)$**（每行对应一个门，验证 $A\vec{s} \circ B\vec{s} = C\vec{s}$，其中 $\circ$ 为哈达玛逐元素乘积）：

| 门序号 | $\vec{a}_k$（左输入） | $\vec{b}_k$（右输入） | $\vec{c}_k$（门输出） | 对应约束等式 |
| :---: | :--- | :--- | :--- | :--- |
| **1** | $(0, 1, 0, 0, 0, 0)$ | $(0, 1, 0, 0, 0, 0)$ | $(0, 0, 0, 1, 0, 0)$ | $x \cdot x = v_1$ |
| **2** | $(0, 0, 0, 1, 0, 0)$ | $(0, 1, 0, 0, 0, 0)$ | $(0, 0, 0, 0, 1, 0)$ | $v_1 \cdot x = v_2$ |
| **3** | $(0, 1, 0, 0, 1, 0)$ | $(1, 0, 0, 0, 0, 0)$ | $(0, 0, 0, 0, 0, 1)$ | $(v_2 + x) \cdot 1 = v_3$ |
| **4** | $(5, 0, 0, 0, 0, 1)$ | $(1, 0, 0, 0, 0, 0)$ | $(0, 0, 1, 0, 0, 0)$ | $(v_3 + 5) \cdot 1 = \text{out}$ |

**逐行验算**。三组矩阵向量积分别为 $(3,9,30,35)^\top$、$(3,3,1,1)^\top$ 和 $(9,27,30,35)^\top$。前两组逐项相乘正好得到第三组。

若只需检查公开输出 $o$，可消去 $v_2,v_3$，保留 $x\cdot x=v_1$ 和 $v_1\cdot x=o-x-5$。代入上面的见证，第二条给出 $27=35-3-5$。反过来，对任意满足这两条约束的赋值，定义 $v_2=v_1x,v_3=v_2+x$，即可恢复原四条约束。

### 3.2 QAP（Quadratic Arithmetic Program）与 Schwartz-Zippel 引理

逐条检查 $m$ 个约束需要 $O(m)$ 验证时间。Gennaro-Gentry-Parno-Raykova (GGPR13) 提出将 $m$ 个约束打包为单一多项式整除问题：
1. 选取 $m$ 个互异域元素 $r_1,\ldots,r_m$，要求 $m\le p$。若用 $\mathbb F_p^*$ 中的 $m$ 阶单位根子群作求值域，还需 $m\mid(p-1)$。
2. 对每个变量下标 $i \in \{0, \dots, N\}$，拉格朗日插值得到多项式 $u_i(X), v_i(X), w_i(X)$，满足对所有 $k \in \{1,\dots,m\}$：
   $$u_i(r_k) = a_{k,i}, \quad v_i(r_k) = b_{k,i}, \quad w_i(r_k) = c_{k,i}$$
3. 定义见证聚合多项式 $A(X) = \sum_{i=0}^N s_i u_i(X)$，$B(X) = \sum_{i=0}^N s_i v_i(X)$，$C(X) = \sum_{i=0}^N s_i w_i(X)$，以及**消失多项式（Vanishing Polynomial）** $Z(X) = \prod_{k=1}^m (X - r_k)$。
4. **等价转化**：向量 $\vec{s}$ 满足全部 $m$ 条 R1CS 约束，**当且仅当**存在商多项式 $H(X)$（次数 $< m$）使得多项式恒等式成立：
   $$A(X) \cdot B(X) - C(X) = H(X) \cdot Z(X)$$

**为什么能用整除关系？** 在第 $k$ 个点，$A(r_k)B(r_k)-C(r_k)$ 就是第 $k$ 行约束的残差。各点互异，所有残差为零等价于每个一次因子都整除差多项式，因此乘积也整除它。

**单点检查的限制**。若非零多项式 $P$ 在取样前已固定，次数至多为 $d$，独立均匀选择 $\tau\in\mathbb F_p$，则 $\Pr[P(\tau)=0]\le\min(1,d/p)$。这是单变量根数界。证明系统还须说明如何约束证明者的选择及其承诺。

---

## 4. 四大现代主流 ZKP 协议体系深度拆解

### 4.1 Groth16：极致简洁的配对型 zk-SNARK

Jens Groth (EUROCRYPT 2016) 提出的 **Groth16** 至今仍保持着**最小证明尺寸（仅 3 个群元素，约 128–192 字节）与最快验证速度**的记录。

- **双线性配对基础**：非对称 Type-III 配对 $e: \mathbb{G}_1 \times \mathbb{G}_2 \to \mathbb{G}_T$（如 BN254、BLS12-381，参见 [[03_椭圆曲线数学理论|椭圆曲线数学理论]]），记 $[a]_1 = a G_1, [b]_2 = b G_2$。
- **设置**。Groth16 为特定电路生成证明密钥和验证密钥。下式把结构化参考串中的元素写成指数记号。生成过程中的秘密参数须受保护，多方设置还需验证参与者的贡献及仪式的完整性。
- **证明生成与完美零知识盲化**：证明者采样两个独立随机盲化因子 $r, s \xleftarrow{\$} \mathbb{F}_p$，利用 CRS 在指数上直接计算仅含 3 个群元素的证明 $\pi = (\pi_A \in \mathbb{G}_1, \pi_B \in \mathbb{G}_2, \pi_C \in \mathbb{G}_1)$：
  $$\pi_A = \Big[\alpha + \sum_{i=0}^N s_i u_i(\tau) + r \delta\Big]_1, \qquad \pi_B = \Big[\beta + \sum_{i=0}^N s_i v_i(\tau) + s \delta\Big]_2$$
  $$\pi_C = \left[\frac{\sum_{i=\ell+1}^N s_i \big(\beta u_i(\tau) + \alpha v_i(\tau) + w_i(\tau)\big) + H(\tau) Z(\tau)}{\delta} + s A' + r B' - r s \delta\right]_1$$
其中 $A^\prime=\alpha+\sum_i s_i u_i(\tau)+r\delta$，$B^\prime=\beta+\sum_i s_i v_i(\tau)+s\delta$。$r,s$ 是盲化标量，$s_i$ 是赋值分量。零知识论证要处理完整证明的联合分布。
- **验证方程**。约定 $s_0=1$，$s_1,\dots,s_\ell$ 为公开输入，其余为私密赋值。前面的矩阵例若采用这个约定，需要同时重排赋值和矩阵列。$e([\alpha]_1,[\beta]_2)$ 可预计算，公开输入的线性组合仍需单独计算。
  $$e(\pi_A, \pi_B) \stackrel{?}{=} e([\alpha]_1, [\beta]_2) \cdot e\!\left(\sum_{i=0}^\ell s_i \left[\frac{\beta u_i(\tau)+\alpha v_i(\tau)+w_i(\tau)}{\gamma}\right]_1, [\gamma]_2\right) \cdot e(\pi_C, [\delta]_2)$$
**正确性方向**。若赋值满足 QAP 恒等式，则它在 $\tau$ 处也成立。把 $\pi_C$ 中的 $sA^\prime+rB^\prime-rs\delta$ 乘以 $\delta$，得到交叉项和一份 $rs\delta^2$，与左侧的展开相符。反向只检查一个点不能单独推出多项式恒等。

- **成本**。证明为三个群元素。实际字节数取决于曲线和序列化。公开输入的数目会影响验证代价。

### 4.2 PLONK：通用可更新 SRS 与多项式承诺范式

Gabizon-Williamson-Ciobotaru (2019) 提出的 **PLONK** 革新了 SNARK 设计范式，将 **多项式交互式预言机证明（PIOP）** 与 **多项式承诺方案（PCS）** 解耦：

1. **Plonkish 算术化与自定义门**：
   摒弃固定 R1CS，采用更灵活的门约束模板（第 $i$ 行有左输入 $a_i$、右输入 $b_i$、输出 $c_i$ 与选择器 $q$）：
   $$(q_L)_i a_i + (q_R)_i b_i + (q_O)_i c_i + (q_M)_i a_i b_i + (q_C)_i = 0$$
   易于扩展为**高次自定义门（TurboPLONK）**及**查表论证（Plookup / UltraPLONK）**，使位运算（如 SHA-256、AES）约束开销降低一个数量级。
2. **拷贝约束与置换论证（Permutation Argument）**：
   电路中不同门之间的连线（如“第 1 门输出等于第 5 门左输入”）抽象为坐标置换 $\sigma$。利用乘性子群 $H = \{\omega^0, \dots, \omega^{n-1}\}$ 与随机挑战 $(\beta, \gamma)$，构造 Grand-Product 累乘多项式 $Z(X)$ 满足 $Z(\omega^0) = 1$ 及递推关系：
   $$Z(\omega \cdot X) \cdot \prod_{k \in \{a,b,c\}} \big(f_k(X) + \beta \cdot \sigma_k(X) + \gamma\big) = Z(X) \cdot \prod_{k \in \{a,b,c\}} \big(f_k(X) + \beta \cdot \operatorname{id}_k(X) + \gamma\big)$$
正确的连线赋值使置换前后的因子按多重集对应。在相应分母非零时，可由递推得到闭合条件。反向需要结合挑战抽样顺序、多项式承诺和错误概率进行可靠性论证。
3. **KZG10 多项式承诺（Kate-Zaverucha-Goldberg）**：
   - **结构化参考串**。基本 KZG 例中需要 $[\tau^i]_1$（$0\le i\le D$）、$[1]_2$ 和 $[\tau]_2$ 等元素。可复用范围受次数上限和协议版本约束，电路相关的预处理仍需执行。
   - **承诺**：$C_f = [f(\tau)]_1 = \sum_{j=0}^d f_j [\tau^j]_1$（单群元素，48 字节）。
   - **求值开启**：证明 $f(z) = y$ 等价于 $(X - z) \mid (f(X) - y)$，令商多项式 $q(X) = \frac{f(X) - y}{X - z}$，证明仅为 $\pi = [q(\tau)]_1$。
   - **配对验证**：
     $$e\big(\pi, [\tau]_2 - [z]_2\big) \stackrel{?}{=} e\big(C_f - [y]_1, [1]_2\big)$$

### 4.3 Bulletproofs：无信任设置与内积论证（IPA）

Bünz 等人 (IEEE S&P 2018) 提出的 **Bulletproofs** 仅基于标准离散对数假设（无配对、**无任何可信设置**），核心是递归折叠的 **内积论证（Inner Product Argument, IPA）**：
- 欲证明 $\langle \vec{a}, \vec{b} \rangle = c$（向量长 $n$），每轮将向量对半拆分 $(\vec{a}_L, \vec{a}_R), (\vec{b}_L, \vec{b}_R)$，发送交叉承诺 $L, R \in \mathbb{G}$，收到非零挑战 $u$ 后折叠为长度为 $n/2$ 的新向量：
  $$\vec{a}' = u \vec{a}_L + u^{-1} \vec{a}_R, \qquad \vec{b}' = u^{-1} \vec{b}_L + u \vec{b}_R$$
- 经 $\log_2 n$ 轮递归折叠至长度 1，总证明大小仅 **$O(\log n)$** 个群元素（如 64 位范围证明仅约 672 字节），广泛用于门罗币等隐私交易的范围证明（Range Proof）与 Halo2 无信任设置多项式承诺。代价是验证时间为线性 $O(n)$。

### 4.4 zk-STARK：透明且抗量子的哈希证明体系

Ben-Sasson 等人提出的 **zk-STARK（Scalable Transparent ARgument of Knowledge）** 彻底抛弃椭圆曲线与配对，**仅依赖抗碰撞哈希函数**：
1. **AIR（代数中间表示）**：将计算执行轨迹（Execution Trace）表示为二维状态转移矩阵，利用低次多项式约束相邻行状态转换。
2. **Reed-Solomon 编码与 Merkle 承诺**：将轨迹多项式在更大求值域（Blowup Factor $\rho^{-1}$）上求值并用 Merkle 树承诺。
3. **FRI（Fast Reed-Solomon IOP of Proximity）低度测试**：
   将次数 $< d$ 的多项式 $f_0(X)$ 拆分为偶次项与奇次项 $f_0(X) = f_{\text{even}}(X^2) + X \cdot f_{\text{odd}}(X^2)$，由验证者给出随机挑战 $\alpha_0$ 折叠为次数减半的新多项式：
   $$f_1(Y) = f_{\text{even}}(Y) + \alpha_0 \cdot f_{\text{odd}}(Y)$$
   经 $\log_2 d$ 轮递归折叠直至常数多项式，并在每层使用 Merkle 路径抽查随机点的一致性。由此证明所承诺的求值向量“足够接近”某个低次多项式，防止恶意证明者利用高次插值多项式伪造约束。
- **透明设置**指不需要秘密陷门的结构化设置。要讨论对量子敌手的安全性，还需指定哈希假设、挑战生成方式和量子查询模型。

---

## 5. 主流现代 ZKP 体系全景横向对比

设电路规模（约束数）为 $n$，以下对比总结了各路线在工程与科研选型中的核心权衡：

| 维度 | Groth16 | PLONK (+KZG) | Bulletproofs (IPA) | zk-STARK (FRI) |
| :--- | :--- | :--- | :--- | :--- |
| **可信设置** | 电路专用（每电路重做） | 通用可更新（Universal SRS） | **无（透明）** | **无（透明）** |
| 验证的主要对象 | 配对方程与公开输入 | 多项式承诺及开启 | 内积折叠关系 | 查询路径、低度与一致性检查 |
| 读参数时关注 | 群及点编码、公开输入个数 | 最高次数与承诺后端 | 向量长度与批量数 | 域大小、查询次数与哈希长度 |
| 比较字节数 | 三个群元素如何编码 | 承诺和求值数据的个数 | 各轮群元素及最终标量 | 路径共享和批量开启方式 |

若用外层证明验证内层证明，最终系统还需满足外层的设置和安全假设。比较实验时应固定电路、公开输入、安全参数、硬件和计时范围。

---

## 6. 延伸阅读与代码实验

- 配套代码。`advanced_crypto.py` 提供 Fiat–Shamir 非交互式 Schnorr 知识证明演示。三轮交互见网页实验室。
- 前置与关联笔记：[[03_椭圆曲线数学理论|椭圆曲线与双线性配对]]、[[01_安全模型与可证明安全归约|可证明安全归约]]、[[03_同态加密与函数加密|同态加密与基于属性的加密]]、[[04_安全多方计算MPC与秘密共享|安全多方计算（MPC）与秘密共享]]。
- 推荐文献：Groth (EUROCRYPT 2016), Gabizon et al. (*PLONK*, 2019), Bünz et al. (*Bulletproofs*, IEEE S&P 2018), Thaler (*Proofs, Arguments, and Zero-Knowledge*, 2022).
