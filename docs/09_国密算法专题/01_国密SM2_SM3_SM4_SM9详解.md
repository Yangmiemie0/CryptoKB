---
id: gm-sm-suite
title: 中国商用密码标准：SM2 / SM3 / SM4 / SM9 详解
category: 09_国密算法专题
order: 1
level: 基础 → 硕博与工程核心
prerequisites: [sym-block-aes, hash-mac-kdf, pk-ecc-signatures, math-elliptic-curves]
tags: [国密, SM2, SM3, SM4, SM9, 商用密码, 双线性对, 椭圆曲线]
summary: 全面解析中国商用密码核心标准体系：SM2 椭圆曲线公钥、SM3 密码杂凑、SM4 分组密码与 SM9 标识密码的完整数学参数与算法流程。
code_ref: symmetric.py
---

# 中国商用密码标准：SM2 / SM3 / SM4 / SM9 详解

**先写出输入和输出**。手里只有 SM3 摘要时，能否确认文件由某人签署？要验证 SM2 签名，还要取得签名、验证公钥、约定标识以及算法规定的消息输入。要把验签结果归于某人，还得解释公钥与身份的绑定依据。

按功能阅读商用密码标准。SM4 处理分组加解密，SM3 计算杂凑值，SM2 覆盖签名、密钥交换和公钥加密，SM9 使用标识密码体系。具体采用哪一部分，需要结合应用协议和版本判断。

## 1. 标准检索入口

| 算法 | 国家标准检索号 | 阅读时核对 |
| :--- | :--- | :--- |
| SM4 | GB/T 32907 | 分组与密钥长度、轮密钥顺序、上层工作模式 |
| SM3 | GB/T 32905 | 消息填充、字节序、摘要编码 |
| SM2 | GB/T 32918 系列 | 第 2 部分签名、第 3 部分密钥交换、第 4 部分公钥加密、第 5 部分参数 |
| SM9 | GB/T 38635 系列 | 系统主密钥、用户标识与私钥分发 |

可在[国家标准全文公开系统](https://openstd.samr.gov.cn/)按编号查阅版本与状态。[RFC 8998](https://www.rfc-editor.org/rfc/rfc8998.html) 另行说明 TLS 1.3 中的商用密码套件，属于信息类文档。

## 2. SM4 分组密码

### 2.1 整体结构与加解密对合特性

```text
   X_i        X_{i+1}       X_{i+2}       X_{i+3}
    |            |             |             |
    |            +----->(+)<---+-----(+)<----+
    |                    ^
    |                    | rk_i (32-bit 轮密钥)
    |                    v
    |               [ 合成置换 T = L(tau(·)) ]
    |                    |
    +-------------------(+)  (32-bit 异或)
                         |
                         v
                       X_{i+4}       (循环 32 轮，末尾反序 R 输出 (X_35,X_34,X_33,X_32))
```

将 128 位明文划分为 4 个 32 位字 $(X_0, X_1, X_2, X_3) \in (\mathbb{Z}_2^{32})^4$，轮密钥为 $rk_i \in \mathbb{Z}_2^{32}$ ($i = 0, \dots, 31$)：
1. **32 轮迭代**：
   $$X_{i+4} = F(X_i, X_{i+1}, X_{i+2}, X_{i+3}, rk_i) = X_i \oplus T\big(X_{i+1} \oplus X_{i+2} \oplus X_{i+3} \oplus rk_i\big), \qquad i = 0, 1, \dots, 31$$
2. **反序变换 $R$**：
   $$(Y_0, Y_1, Y_2, Y_3) = R(X_{32}, X_{33}, X_{34}, X_{35}) = (X_{35}, X_{34}, X_{33}, X_{32})$$

- **解密复用轮函数**。已知 $X_{i+1},\ldots,X_{i+4}$ 时，将同一轮变换值再异或到 $X_{i+4}$ 即可恢复 $X_i$。结合末尾反序，解密依次使用 $rk_{31},\ldots,rk_0$。

### 2.2 合成置换 $T(\cdot) = L(\tau(\cdot))$ 数学设计

1. **非线性变换 $\tau$（4 个并行 8×8 S 盒）**：
   输入 32 位字 $A = (a_0, a_1, a_2, a_3)$，经 4 个完全相同的 S 盒输出 $B = (\operatorname{Sbox}(a_0), \operatorname{Sbox}(a_1), \operatorname{Sbox}(a_2), \operatorname{Sbox}(a_3))$。
- **核验字节顺序**。按从高字节到低字节的书写约定，输入 `00 01 02 03` 得到 `d6 90 e9 fe`。这是四个字节分别查表的结果，尚未执行线性变换。可对照 [SM4 说明草案的 S 盒表](https://datatracker.ietf.org/doc/html/draft-ribose-cfrg-sm4-10#section-7.2)。
2. **线性扩散变换 $L$**：
   $$L(B) = B \oplus (B \lll 2) \oplus (B \lll 10) \oplus (B \lll 18) \oplus (B \lll 24)$$
   这些循环移位的单位为比特。密钥扩展使用另一组移位距离，不能直接复用轮函数的线性变换。

### 2.3 密钥扩展算法（$FK$ 与 $CK$）

1. 系统固定参数 $FK$：
   $$FK_0 = \texttt{0xA3B1BAC6}, \quad FK_1 = \texttt{0x56AA3350}, \quad FK_2 = \texttt{0x677D9197}, \quad FK_3 = \texttt{0xB27022DC}$$
2. 固定常数 $CK_i=(ck_{i,0},ck_{i,1},ck_{i,2},ck_{i,3})$ 满足 $ck_{i,j}=7(4i+j)\bmod256$。例如 $CK_0$ 的四字节为 `00 07 0e 15`。
3. 初始密钥异或：$(K_0, K_1, K_2, K_3) = (MK_0 \oplus FK_0, MK_1 \oplus FK_1, MK_2 \oplus FK_2, MK_3 \oplus FK_3)$。
4. 轮密钥生成（复用 $\tau$，简化线性变换 $L'(B) = B \oplus (B \lll 13) \oplus (B \lll 23)$）：
   $$rk_i = K_{i+4} = K_i \oplus T'\big(K_{i+1} \oplus K_{i+2} \oplus K_{i+3} \oplus CK_i\big), \qquad i = 0, \dots, 31$$

---

## 3. SM3 密码杂凑算法（GB/T 32905）详解

SM3 由王小云院士团队设计，输出长度 **256 位**，分组长度 **512 位**，采用改进型 **Merkle-Damgård 迭代结构**（参见 [[01_密码学哈希函数与MAC|密码学哈希与 MAC]]），在结构设计上针对差分碰撞路径分析做了深刻增强。

### 3.1 填充与初始向量 $IV$

- **消息填充**：与 SHA-256 相同——在消息末尾补 1 个比特 `1`，再补 $k$ 个 `0` 使总长 $\equiv 448 \pmod{512}$，最后附加 64 位大端无符号整数表示原始消息比特长度（支持最大 $2^{64}-1$ 位消息）。
- **256 位初始向量 $IV$**（8 个 32 位大端字）：
  ```text
  IV = 7380166f 4914b2b9 172442d7 da8a0600 a96f30bc 163138aa e38dee4d b0fb0e4e
  ```
- **轮常数 $T_j$**：$T_j = \texttt{0x79cc4519}$ ($0 \le j \le 15$)，$T_j = \texttt{0x7a879d8a}$ ($16 \le j \le 63$)。

### 3.2 消息扩展与置换函数 $P_0 / P_1$

SM3 定义两个强扩散线性置换：
$$P_0(X) = X \oplus (X \lll 9) \oplus (X \lll 17), \qquad P_1(X) = X \oplus (X \lll 15) \oplus (X \lll 23)$$

将 512 位消息块按大端拆为 16 个 32 位字 $W_0,\dots,W_{15}$，再扩展出 52 个字，合计 68 个 $W_j$。另计算 64 个 $W'_j$。
$$W_j = P_1\big(W_{j-16} \oplus W_{j-9} \oplus (W_{j-3} \lll 15)\big) \oplus (W_{j-13} \lll 7) \oplus W_{j-6}, \qquad j = 16, \dots, 67$$
$$W'_j = W_j \oplus W_{j+4}, \qquad j = 0, \dots, 63$$

### 3.3 布尔函数与 64 轮压缩迭代

分阶段布尔函数：
$$FF_j(X,Y,Z) = \begin{cases} X \oplus Y \oplus Z, & 0 \le j \le 15 \\ (X \wedge Y) \vee (X \wedge Z) \vee (Y \wedge Z), & 16 \le j \le 63 \end{cases}$$
$$GG_j(X,Y,Z) = \begin{cases} X \oplus Y \oplus Z, & 0 \le j \le 15 \\ (X \wedge Y) \vee (\neg X \wedge Z), & 16 \le j \le 63 \end{cases}$$

将当前链变量 $V^{(i)}$ 载入 8 个工作寄存器 $A, B, C, D, E, F, G, H$，执行 $j = 0 \dots 63$ 轮压缩（$+$ 表示模 $2^{32}$ 加）：

```text
   [A] ---> (<<<12) --+---> (+ E + T_j<<<j) ---> (<<<7) ===> SS1 --+--> [TT2 = GG_j(E,F,G) + H + SS1 + W_j] -> P_0 -> E'
                      |                                       |
                      +-----------------(XOR)-----------------+===> SS2 --> [TT1 = FF_j(A,B,C) + D + SS2 + W'_j] ----> A'
   移位更新: D<-C, C<-B<<<9, B<-A, A<-TT1  |  H<-G, G<-F<<<19, F<-E, E<-P_0(TT2)
```

$$\begin{aligned}
SS1 &= \big((A \lll 12) + E + (T_j \lll (j \bmod 32))\big) \lll 7 \\
SS2 &= SS1 \oplus (A \lll 12) \\
TT1 &= FF_j(A, B, C) + D + SS2 + W'_j \\
TT2 &= GG_j(E, F, G) + H + SS1 + W_j \\
D \leftarrow C, \quad C \leftarrow B \lll 9, \quad B \leftarrow A, \quad A \leftarrow TT1 \\
H \leftarrow G, \quad G \leftarrow F \lll 19, \quad F \leftarrow E, \quad E \leftarrow P_0(TT2)
\end{aligned}$$
最终采用 **Davies-Meyer 异或前馈**更新链变量：$V^{(i+1)} = ABCDEFGH \oplus V^{(i)}$。

> **SM3 vs SHA-256 核心结构差异**：
> 1. **消息字索引**。SM3 每轮使用 $W_j$ 和 $W'_j=W_j\oplus W_{j+4}$。最后一轮 $j=63$ 仍需用到 $W_{67}$，这解释了前面的扩展长度。
> 2. **双路更新与前馈**：SM3 每轮同步更新 $A$ 和 $E$ 且对 $B, F$ 施加额外循环移位，最终链变量合并采用异或 $\oplus$（SHA-256 采用模加 $+$）。

---

## 4. SM2 椭圆曲线公钥密码（GB/T 32918）详解

SM2 是基于素域 $\mathbb{F}_p$ 上椭圆曲线离散对数问题（ECDLP，参见 [[03_椭圆曲线数学理论|椭圆曲线数学理论]]）的完整非对称算法套件，涵盖**数字签名、公钥加密与密钥交换**三大核心功能。

### 4.1 推荐 256 位素域曲线参数（`sm2p256v1`）

曲线方程：$y^2 \equiv x^3 + ax + b \pmod p$（余因子 $h = 1$，素数阶群）：

| 参数 | 十六进制精确值（大端） | 数学工程优化特征 |
| :--- | :--- | :--- |
| **$p$** | `FFFFFFFE FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF 00000000 FFFFFFFF FFFFFFFF` | 广义梅森素数 $2^{256}-2^{224}-2^{96}+2^{64}-1$，极速无除法模约简 |
| **$a$** | `FFFFFFFE FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF 00000000 FFFFFFFF FFFFFFFC` | 恰好等于 $p - 3$，大幅加速雅可比坐标倍点运算 |
| **$b$** | `28E9FA9E 9D9F5E34 4D5A9E4B CF6509A7 F39789F5 15AB8F92 DDBCBD41 4D940E93` | 随机选取，满足安全曲线防 MOV/反常曲线条件 |
| **$n$** | `FFFFFFFE FFFFFFFF FFFFFFFF FFFFFFFF 7203DF6B 21C6052B 53BBF409 39D54123` | 基点 $G$ 的素数阶，接近 $2^{256}$ |
| **$G_x$** | `32C4AE2C 1F198119 5F990446 6A39C994 8FE30BBF F2660BE1 715A4589 334C74C7` | 推荐基点横坐标 |
| **$G_y$** | `BC3736A2 F4F6779C 59BDCEE3 6B692153 D0A9877C C62A4740 02DF32E5 2139F0A0` | 推荐基点纵坐标 |

### 4.2 用户标识杂凑值 $Z_A$ 的安全设计

在签名与密钥交换前，SM2 强制计算签名者（或参与方）的绑定摘要 $Z_A$（本库教学代码默认 $ID_A = \text{"1234567812345678"}$，$ENTL_A$ 为 $ID_A$ 比特长度的 2 字节大端编码）：
$$Z_A = \operatorname{SM3}\big(ENTL_A \| ID_A \| a \| b \| x_G \| y_G \| x_A \| y_A\big)$$
**验证者还需核对什么？** $Z_A$ 绑定标识字节、曲线参数与公钥。验签双方必须使用一致的字节编码，验证者仍须通过可信渠道确认公钥归属。按 [RFC 8998 第 3.3.1 节](https://www.rfc-editor.org/rfc/rfc8998.html#section-3.3.1)，握手签名使用 `TLSv1.3+GM+Cipher+Suite`，证书签名中的标识应按该节及签发方约定核对。本库 `sm2_sign` 的默认参数不适用于所有协议。

### 4.3 SM2 数字签名与验签（对比 ECDSA 的独到精妙）

设用户私钥 $d_A \in [1, n-2]$，公钥 $P_A = [d_A]G$：

1. **签名生成**：
   - 计算待签哈希 $e = \operatorname{SM3}(Z_A \| M)$（转整数）。
   - 随机均匀选取临时私钥 $k \in [1, n-1]$，计算椭圆曲线点 $(x_1, y_1) = [k]G$。
   - 计算 $r = (e + x_1) \bmod n$（若 $r = 0$ 或 $r + k = n$，重选 $k$）。
   - 计算 $s = \big((1 + d_A)^{-1} \cdot (k - r \cdot d_A)\big) \bmod n$（若 $s = 0$，重选 $k$）。输出签名 $(r, s)$。
2. **签名验证**：
   - 检验 $r, s \in [1, n-1]$；重算 $e = \operatorname{SM3}(Z_A \| M)$；计算 $t = (r + s) \bmod n$（若 $t = 0$ 拒绝）。
   - 计算椭圆曲线点 $(x'_1, y'_1) = [s]G + [t]P_A$。
   - 验证 $R = (e + x'_1) \bmod n \stackrel{?}{=} r$。

> **正确性验证**：
> $$[s]G + [t]P_A = [s + (r+s)d_A]G = [s(1 + d_A) + r d_A]G = [(k - r d_A) + r d_A]G = [k]G = (x_1, y_1)$$
>
> **运算成本如何比较？** 签名式中的 $(1+d_A)^{-1}\bmod n$ 仅依赖私钥，可以预计算。本库 `sm2_sign` 每次调用会计算一次。验签标量公式没有 $s^{-1}\bmod n$，但仿射坐标点加仍可能在基域上求逆。仅凭公式不能给出速度排名。

### 4.4 SM2 公钥加密与密钥交换

- **SM2 公钥加密（ECIES 混合结构）**：
  1. 选随机 $k \in [1, n-1]$，算 $C_1 = [k]G$ 与共享点 $(x_2, y_2) = [k]P_B$（检验非无穷远点）。
  2. 用基于 SM3 的密钥派生函数算出掩码 $t = \operatorname{KDF}(x_2 \| y_2, \operatorname{len}(M))$（若 $t$ 全零重试）。
  3. 密文块 $C_2 = M \oplus t$，完整性认证标签 $C_3 = \operatorname{SM3}(x_2 \| M \| y_2)$。
  4. **标准密文拼接顺序**：GB/T 32918.4-2016 规定为 **`C1 || C3 || C2`**（注：2010 年早期草案曾用 `C1 || C2 || C3`，跨库对接时务必核对密文排列）。
### SM2 密钥交换的两侧验算

令长期公钥 $P_A=[d_A]G,P_B=[d_B]G$，临时点 $R_A=[r_A]G=(x_1,y_1)$、$R_B=[r_B]G=(x_2,y_2)$，$n$ 是基点阶，$h$ 是余因子。先按协议验证长期公钥与身份的对应关系，并在使用对方临时点前完成规定的点检查。取 $w=\lceil\lceil\log_2 n\rceil/2\rceil-1$，对常用的 256 位阶有 $w=127$。

$$\bar x_i=2^w+(x_i\bmod 2^w),\quad t_A=(d_A+\bar x_1r_A)\bmod n,\quad t_B=(d_B+\bar x_2r_B)\bmod n.$$
$$U=[ht_A](P_B+[\bar x_2]R_B),\qquad V=[ht_B](P_A+[\bar x_1]R_A).$$

代入诚实生成的公钥与临时点，两式都等于 $[ht_At_B]G$。若得到无穷远点，终止本次协商。A 计算 $\operatorname{KDF}(x_U\parallel y_U\parallel Z_A\parallel Z_B,klen)$，B 用 $V$ 的坐标，仍按 A、B 的顺序拼接身份杂凑值。这里 $klen$ 按比特计。

若启用双向确认，A 比较收到的 $S_B$ 与本地 $S_1$，B 比较收到的 $S_A$ 与本地 $S_2$。各方须按所选确认流程检查后再接受。代数等式只解释共享点一致性。可对照[国家密码管理局 2010 年发布材料中的密钥交换示例](https://oscca.gov.cn/sca/xxgk/2010-12/17/1002386/files/b791a9f908bb4803875ab6aeeb7b4e03.pdf#page=69)，工程互操作以所用版本的 GB/T 32918.3 为准。

---

## 5. SM9 标识密码（GB/T 38635）详解

**标识密码（Identity-Based Cryptography，IBC）**允许使用约定编码的用户标识，结合经认证的系统参数、功能标识和主公钥进行公开运算。系统需要明确标识规范化、私钥领取与更新规则。参阅 [[03_同态加密与函数加密|按属性授权的另一种思路]]。

### 5.1 底层数学架构：BN256 曲线与 R-ate 双线性对

- **配对友好曲线**：256 位 **BN（Barreto-Naehrig）曲线** $E(\mathbb{F}_q): y^2 = x^3 + 5$，嵌入次数 $k = 12$，阶为 256 位素数 $N$。
- **非对称双线性映射**：采用高效的 Type-III **R-ate 配对** $e: \mathbb{G}_1 \times \mathbb{G}_2 \to \mathbb{G}_T$（其中 $\mathbb{G}_1 = \langle P_1 \rangle \subset E(\mathbb{F}_q)$，$\mathbb{G}_2 = \langle P_2 \rangle \subset E'(\mathbb{F}_{q^2})$ 为六次扭曲曲线群，$\mathbb{G}_T \subset \mathbb{F}_{q^{12}}^*$）。
- **KGC（密钥生成中心）**：持有系统主私钥，向用户签发绑定身份与函数标识字节 $hid$ 的私钥（签名主私钥 $ks$ 与加密主私钥 $ke$ 独立分离）。

### 5.2 SM9 数字签名核心数学方程（Sakai-Kasahara 体制）

1. **主密钥与用户签名私钥**：
   - KGC 主公钥 $P_{\text{pub-s}} = [ks] P_2 \in \mathbb{G}_2$。
   - 取签名用途的 $hid$，令 $h_1=H_1(ID_A\parallel hid,N)$。若 $h_1+ks\equiv0\pmod N$，停止该次提取并按规范处理主密钥更新。否则
     $$ds_A = \left[\frac{ks}{h_1 + ks} \bmod N\right] P_1 \in \mathbb{G}_1$$
2. **签名过程**：
   - 计算预配对值 $g = e(P_1, P_{\text{pub-s}}) \in \mathbb{G}_T$；采样 $r \in [1, N-1]$，计算 $w = g^r$。
   - 计算 $h=H_2(M\parallel\operatorname{enc}(w),N)$，$l=(r-h)\bmod N$。若 $l=0$，重新选取 $r$ 并重算 $w,h,l$。否则计算 $S=[l]ds_A$，输出 $(h,S)$。这里 $\operatorname{enc}$ 指规定的元素编码。
3. **验签过程与正确性证明**：
   - 检查 $1\le h<N$ 以及 $S$ 的编码、非零点和群成员条件，检查失败则拒绝。计算 $t=g^h$，$h_1=H_1(ID_A\parallel hid,N)$，$P=[h_1]P_2+P_{\text{pub-s}}$。验证者只需要主公钥。
   - 计算 $u=e(S,P)$，$w'=u\cdot t$，仅当 $H_2(M\parallel\operatorname{enc}(w'),N)=h$ 时通过。
   - **代数验证**：
     $$w' = e(S, P) \cdot g^h = e\!\left(\left[\frac{(r-h)\cdot ks}{h_1 + ks}\right] P_1, \; [h_1 + ks] P_2\right) \cdot e(P_1, [ks]P_2)^h = e(P_1, P_2)^{(r-h)ks + h \cdot ks} = g^r = w$$

### 5.3 SM9 标识加密（KEM-DEM）核心方程

1. **提取解密私钥**。主公钥为 $P_{\text{pub-e}}=[ke]P_1$。本节以加密用途的 $hid$ 重新定义 $h_1=H_1(ID_B\parallel hid,N)$。若 $h_1+ke\equiv0\pmod N$ 则停止并按规范处理主密钥更新。否则
   $$de_B = \left[\frac{ke}{H_1(ID_B \| hid, N) + ke} \bmod N\right] P_2 \in \mathbb{G}_2$$
2. **封装**。计算 $Q_B=[h_1]P_1+P_{\text{pub-e}}$，均匀采样 $r\in\{1,\ldots,N-1\}$，令 $C_1=[r]Q_B$，$w=e(P_{\text{pub-e}},P_2)^r$，按规定的编码派生
   $$K=\operatorname{KDF}(\operatorname{enc}(C_1)\parallel\operatorname{enc}(w)\parallel ID_B,klen).$$
   独立封装中若派生结果全零则重新采样。调用库时核对长度参数是位数还是字节数。
3. **解封装**。按规范验证 $C_1$ 并拒绝不合格点，按下式恢复 $w'$，以相同编码派生并检查密钥。
$$w' = e(C_1, de_B) = e\!\left([r(h_1+ke)] P_1, \; \left[\frac{ke}{h_1+ke}\right] P_2\right) = e([ke]P_1, P_2)^r = w$$

完整标识加密还要按具体变体划分加密与认证材料、检查要求非零的部分，并验证完整性标签后才能向上层交付明文。可对照 GmSSL 的[签名实现](https://github.com/guanzhi/GmSSL/blob/master/src/sm9_sign.c)和[封装与加密实现](https://github.com/guanzhi/GmSSL/blob/master/src/sm9_enc.c)阅读，具体格式以采用的标准版本为准。

> **信任边界**。密钥生成中心（KGC）持有主私钥，可以为用户标识生成相应私钥。应用仍需认证系统参数、保护私钥分发渠道，并规定密钥更新和撤销流程。

## 6. 从标识编码到验签的三个检查

1. **标识长度**。示例标识 `1234567812345678` 按 ASCII 编码为 16 字节，因此 $ENTL_A$ 编码的是 128 比特，两个字节为 `00 80`。中文标识应先按约定转换成字节再计数。
2. **验证对象**。证书签名和本次握手签名的签名者、被签消息与标识来源可能不同。证书路径验证通过，不能省略握手签名验证。
3. **代码对照**。检查 `sm2_compute_za` 的拼接顺序，在 `test_all.py` 中找到同一条消息更换标识后拒绝的测试。该测试只覆盖本地接口行为。

## 7. 延伸阅读与代码实验

- 配套代码：`symmetric.py`、`hash_mac.py` 与 `asymmetric.py` 中分别提供了国密对称/哈希/椭圆曲线的核心算法参考实现。
- 关联笔记：[[02_分组密码结构与DES_AES|分组密码与 AES]]、[[01_密码学哈希函数与MAC|密码学哈希与 MAC]]、[[03_椭圆曲线密码ECC与签名|椭圆曲线密码与数字签名]]、[[03_同态加密与函数加密|同态加密与 IBE/ABE]]。
- 标准入口见第 1 节。TLS 1.3 的证书与握手验证见 [[01_身份认证密钥交换与TLS13]]。
