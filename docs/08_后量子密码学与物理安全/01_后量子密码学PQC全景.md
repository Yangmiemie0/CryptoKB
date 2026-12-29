---
id: pqc-overview
title: 后量子密码学（PQC）全景
category: 08_后量子密码学与物理安全
order: 1
level: 科研前沿
prerequisites: [math-lattice-theory, hash-mac-kdf]
tags: [后量子密码, PQC, ML-KEM, Kyber, ML-DSA, Dilithium, SLH-DSA, HQC, NIST标准]
summary: 区分后量子密钥封装与签名，按标准核对参数、封装接口、签名验证和混合部署条件。
code_ref: advanced_crypto.py
---

# 后量子密码学（PQC）全景

后量子密码学（Post-Quantum Cryptography，PQC）研究可在经典设备上运行、以抵抗经典和量子对手为目标的密码方案。学习时先区分两类任务。密钥封装机制（KEM）用于建立共享秘密，数字签名用于验证消息与签名公钥的关系。系统可能要分别迁移这两类组件。

## 1. 从保护期限出发安排迁移

设一类数据需要保密 15 年，系统从选型到全量升级还要 4 年。评估时应同时考虑今天留存的密文和升级期间继续产生的密文。对于软件签名，还要考虑已发布设备能否更新信任锚、验证新签名以及处置旧签名。这个例子没有假设量子计算机在某年达到特定能力。

### 1.1 如何理解量子算法的影响

Shor 算法涉及传统公钥体系采用的整数分解与离散对数问题。Grover 算法讨论无结构搜索的查询次数。查询复杂度、实际硬件资源、运行时长和标准中的安全类别是不同指标，不能把理想查询次数直接换算成系统安全位数。有关量子对手能否叠加查询哈希函数，参见 [[01_安全模型与可证明安全归约|随机预言机模型]]。

## 2. 标准与候选方案的对应关系

2024 年 8 月发布的三份美国联邦信息处理标准分别为 [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)、[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) 和 [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)。ML-KEM 源自 Kyber，ML-DSA 源自 Dilithium，SLH-DSA 源自 SPHINCS+。候选方案的旧版本与最终标准不能仅凭名称对应就判定互通。实现时应同时核对版本、勘误和测试向量。

[NIST 于 2025 年 3 月宣布选择 HQC 进入标准化流程](https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption)。HQC 采用编码路线，ML-KEM 采用模格路线。下文将已发布的三份标准与 [[03_HQC与ML-KEM的接口及协议边界|指定版本的 HQC 提交规范]] 分开阅读。

### 2.1 参数与编码长度

下表单位均为字节。KEM 的两种密钥分别是封装密钥和解封装密钥，签名的两种密钥分别是验签公钥和签名私钥。表中不计证书、协议头和密钥容器的额外编码。

| 参数集 | 类别 | 公钥 | 私钥 | 密文 | 共享秘密 | 签名 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-KEM-512 | 1 | 800 | 1632 | 768 | 32 | — |
| ML-KEM-768 | 3 | 1184 | 2400 | 1088 | 32 | — |
| ML-KEM-1024 | 5 | 1568 | 3168 | 1568 | 32 | — |
| ML-DSA-44 | 2 | 1312 | 2560 | — | — | 2420 |
| ML-DSA-65 | 3 | 1952 | 4032 | — | — | 3309 |
| ML-DSA-87 | 5 | 2592 | 4896 | — | — | 4627 |
| SLH-DSA-SHAKE-128s | 1 | 32 | 64 | — | — | 7856 |
| SLH-DSA-SHAKE-128f | 1 | 32 | 64 | — | — | 17088 |

**例**。若一次握手恰好在线发送一个 ML-KEM-768 封装密钥和一份密文，这两项合计 $1184+1088=2272$ 字节。预置封装密钥时不必重复计入。32 字节共享秘密由双方本地获得，不作为明文字段传输。

## 3. ML-KEM 的内部加密与外部封装

ML-KEM 采用模格结构，内部的 K-PKE 只服务于标准定义的封装过程。下文先写系数域的代数关系，再回到编码后的标准接口。

### 3.1 代数环结构与 NTT 加速

ML-KEM 的多项式算术定义在如下商环上：
$$R_q = \mathbb{Z}_q[X] / (X^n + 1), \qquad n = 256, \quad q = 3329 = 13 \cdot 2^8 + 1$$
- **数论变换（NTT）优化**：由于 $q - 1 = 3328$ 被 $256$ 整除（但未被 $512$ 整除），$X^{256}+1$ 在 $\mathbb{Z}_{3329}$ 上可分裂为 128 个二次不可约因子 $X^2 - \zeta^{2\operatorname{br}(i)+1}$（$\zeta = 17$ 为 256 次本原单位根）。借助不完全 NTT，多项式乘法复杂度从 $O(n^2)$ 骤降至 **$O(n \log n)$**，且矩阵 $\mathbf{A}$ 直接在 NTT 域生成。
- **参数联动**。按 FIPS 203 表 2，依次列出 $(k,\eta_1,\eta_2,d_u,d_v)$。ML-KEM-512 为 $(2,3,2,10,4)$，ML-KEM-768 为 $(3,2,2,10,4)$，ML-KEM-1024 为 $(4,2,2,11,5)$。切换参数集时要同时检查采样与压缩。

- **中心二项分布（$\text{CBD}_\eta$）**：为避免离散高斯采样的复杂性与侧信道风险，私钥与噪声系数均由随机比特直接求和差生成：$\sum_{i=1}^\eta (a_i - b_i)$。

### 3.2 底层 IND-CPA 方案：K-PKE

1. **密钥生成**：由 32 字节种子 $\rho$ 经 SHAKE128 扩展出公开矩阵 $\mathbf{A} \in R_q^{k \times k}$；采样短向量 $\mathbf{s}, \mathbf{e} \leftarrow \text{CBD}_{\eta_1}^k$；计算：
   $$\mathbf{t} = \mathbf{A}\mathbf{s} + \mathbf{e} \pmod q, \qquad pk = (\mathbf{t}, \rho), \quad sk = \mathbf{s}$$
2. **加密（明文 $m \in \{0,1\}^{256}$ 视作系数为 $0/1$ 的多项式）**：采样短随机向量 $\mathbf{r} \leftarrow \text{CBD}_{\eta_1}^k$，$\mathbf{e}_1 \leftarrow \text{CBD}_{\eta_2}^k$，$e_2 \leftarrow \text{CBD}_{\eta_2}$，计算：
   $$\mathbf{u} = \mathbf{A}^\top \mathbf{r} + \mathbf{e}_1, \qquad v = \mathbf{t}^\top \mathbf{r} + e_2 + \left\lceil \frac{q}{2} \right\rfloor \cdot m$$
   **有损压缩（Compress / Decompress）**：按模数缩放并舍入 $\mathbf{u}, v$（分别压缩至 $d_u, d_v$ 比特，如 ML-KEM-768 取 $d_u=10, d_v=4$），定义如下量化算子：
   $$\operatorname{Compress}_d(x) = \left\lceil \frac{2^d}{q} \cdot x \right\rfloor \bmod 2^d, \qquad \operatorname{Decompress}_d(y) = \left\lceil \frac{q}{2^d} \cdot y \right\rfloor$$
这里的混合括号表示就近取整，正好在中点时向上取。比较压缩前后的系数应采用模 $q$ 的环形距离。例如 $q-1$ 与 $0$ 的距离为 1。
3. **解密**。记解压后的分量为 $\tilde{\mathbf u},\tilde v$。计算 $\tilde v-\mathbf s^\top\tilde{\mathbf u}$，按标准压缩到每个系数一位并编码为 32 字节。噪声和量化误差会影响恢复结果。上式略去了数论变换域中的表示和字节编解码，互操作应对照 FIPS 203 算法 13–15。

### 3.3 解封装时的两种检查

[FIPS 203 第 6–7 节](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.203.pdf) 区分外部输入检查与内部重加密比较。封装方核对封装密钥的长度和编码。解封装前须完成密文与解封装密钥的类型、长度检查以及规定的密钥内部哈希一致性检查。外部检查失败的输入不能继续按合格输入处理。

```text
ML-KEM.Encaps(ek)                 ML-KEM.Decaps(dk, c)
m ← 32 个随机字节                 从 dk 解析 dkPKE、ek、h = H(ek)、z
(K,r) ← G(m || H(ek))            m' ← K-PKE.Decrypt(dkPKE, c)
c ← K-PKE.Encrypt(ek,m,r)        (K',r') ← G(m' || h)
                                 Kalt ← J(z || c)
                                 c' ← K-PKE.Encrypt(ek,m',r')
返回 (K,c)                       c' = c 时选 K'，否则选 Kalt，返回所选密钥
```

这段流程假定输入检查和随机数生成成功。隐式拒绝指内部比较不一致时选用备用密钥。比较结果不属于解封装输出。实现还需避免通过时间或错误信息泄露选择结果。上层协议如何认证实体、确认密钥，需另行规定。

**自测**。一个函数返回 `(key, ok)`，它能直接当作 ML-KEM 的标准解封装接口吗？不能。即使正常样例的双方密钥相同，额外的标志也改变了调用者可见的信息。

---

## 4. ML-DSA（Dilithium, FIPS 204）深度拆解

**ML-DSA** 基于 **Module-LWE** 与 **Module-SIS**，采用 Lyubashevsky 创立的 **带中止的 Fiat-Shamir（Fiat-Shamir with Aborts）** 范式，是格签名工程化的典范。

### 4.1 核心参数与密钥压缩

- 多项式环：$R_q = \mathbb{Z}_q[X]/(X^{256}+1)$，模数 $q = 8380417 = 2^{23} - 2^{13} + 1$（满足 $q \equiv 1 \pmod{512}$，支持完整 256 点 NTT）。
- 矩阵维度 $(k, \ell)$：ML-DSA-44 为 $(4,4)$，ML-DSA-65 为 $(6,5)$，ML-DSA-87 为 $(8,7)$。
- 密钥关系：$\mathbf{t} = \mathbf{A}\mathbf{s}_1 + \mathbf{s}_2$。通过 **`Power2Round`** 将 $\mathbf{t}$ 拆分为高位 $\mathbf{t}_1$ 与低位部分（$d=13$） $\mathbf{t}_0$（$\mathbf{t} = \mathbf{t}_1 \cdot 2^d + \mathbf{t}_0$），公钥**仅公布高位 $(\rho, \mathbf{t}_1)$**，低位 $\mathbf{t}_0$ 留存在私钥中。

### 4.2 挑战种子、响应与提示

1. **准备输入**。签名方按所选接口编码上下文和消息。纯 ML-DSA 与预哈希版本 HashML-DSA 的输入格式不同。验证方必须使用相同接口和上下文。
2. **计算挑战**。签名方扩展掩码向量 $\mathbf y$，计算 $\mathbf w=\mathbf A\mathbf y$ 并提取高位 $\mathbf w_1$。先对消息相关摘要 $\mu$ 和 `w1Encode` 的结果进行哈希得到挑战种子 $\tilde c$，再用 `SampleInBall` 得到稀疏多项式 $c$。签名中编码的是种子。
3. **检查候选值**。计算 $\mathbf z=\mathbf y+c\mathbf s_1$。按标准检查响应、低位、$c\mathbf t_0$ 的范数及提示向量的重量。任一拒绝条件成立时重新生成候选值。不能把某一项范数检查单独解释为完整的安全证明。
4. **验证**。解码签名，恢复挑战多项式，通过公钥、响应与提示重建高位，重新计算挑战种子。格式、界限或挑战校验失败则拒绝。具体细节见 [FIPS 204 算法 7、8](https://nvlpubs.nist.gov/nistpubs/fips/NIST.FIPS.204.pdf)。

## 5. 基于哈希的签名与其他路线

### 5.1 SLH-DSA 的三层结构

签名方根据随机化值、公钥及消息计算摘要，从中取得 FORS 所签的比特串和树索引。少次签名组件 FORS 将消息摘要与 FORS 公钥关联，超树使用多层 XMSS 签名把该公钥连接到顶层根。验证方从签名逐层重建，最后与公钥中的根比较。

其中 WOTS+ 使用带地址的哈希链和校验和。无状态指签名者不必持久记录下一片可用叶子的编号。这个性质属于整个 SLH-DSA 构造，不能据此重复使用独立的一次性签名私钥。对照 [FIPS 205](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.205.pdf) 与本库的简化 WOTS 演示时，应区分两者的公钥格式和哈希输入。

### 5.2 其余三大后量子数学路线概览

基于编码的方案利用纠错码，HQC 是密钥封装的例子。多变量与同源路线也有签名研究。做横向比较时，要先按原语分类，然后固定参数集、版本与编码格式。不能直接把某一参数集的签名长度与另一个方案的密文长度作为同一项指标排名。

## 6. 混合密钥建立的条件

混合协议可同时使用传统密钥交换与后量子封装。核对协议时，应逐项记录交换值的编码顺序、共享秘密的组合函数、协商结果如何进入握手认证、组件失败时如何终止，以及密钥派生所需的上下文。仅将两个字节串拼接，无法推出认证、抗降级或前向安全。组合后的保证取决于具体构造、假设和协议证明。可参阅 [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final)。

## 7. 延伸阅读与代码实验

- `advanced_crypto.py` 中的 `mini_kyber_*` 是简化的单环教学示例，默认维度为 64，重加密检查返回布尔值，失败分支只有公开占位值。`wots_*` 用于演示哈希链。两者均不得用于实际密钥或签名，也不能代表标准方案的性能。

- 关联笔记：[[04_格理论与困难问题|格理论与困难问题]]、[[01_身份认证密钥交换与TLS13|TLS 1.3 协议]]、[[02_侧信道分析与实现防护|侧信道分析与实现防护]]。
- 权威标准：NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), Peikert (*A Decade of Lattice Cryptography*, 2016).
