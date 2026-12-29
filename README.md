# CryptoKB — 密码学全栈知识库与交互式实验室

> 一套集 **严谨数学理论、现代密码算法原理、可证明安全、后量子与国密标准、可运行 Python 参考实现、交互式知识图谱与浏览器算法实验室** 于一体的密码学全栈知识系统。

---

## 核心特性

1. **双模式无缝兼容**：
   - **纯静态交互式网站**：直接双击打开 `site/index.html` 即可使用（无需搭建后端或 Node 环境，也支持部署至 GitHub Pages / 任意静态服务器）。
   - **Obsidian 知识库**：直接用 Obsidian 打开 `docs/` 目录，所有文档均采用标准 Markdown + LaTeX 公式（`$...$` / `$$...$$`）+ YAML Frontmatter + 知识图谱关联。
2. **三层融合的内容深度**：
   - **直觉与全景层**：架构图、核心动机、通俗类比与前后置依赖定位。
   - **硕博/科研理论层**：严格数学定义、核心定理与证明思路、安全模型（IND-CPA/CCA2、EUF-CMA 等）与归约范式。
   - **工程与实践层**：完整算法伪代码、NIST/RFC/国密（GM/T）参数标准、常见实现陷阱与防护实践。
3. **交互式知识图谱（Knowledge Graph）**：
   - 可视化呈现 **数学基础 → 困难性假设 → 核心原语 → 安全理论 → 前沿协议与后量子** 的完整依赖网络。
   - 点击任意节点可高亮其所有**前置数学基础**与**下游衍生算法**，一键直达对应专题。
4. **8 大浏览器内算法实验室（Interactive Labs）**：
   - 数论与模运算实验室（扩展欧几里得步骤表、快速幂二进制追踪、中国剩余定理、欧拉函数与素性检测）
   - AES-128 与 $\mathbb{F}_{2^8}$ 状态矩阵可视化（S 盒、SubBytes / ShiftRows / MixColumns / AddRoundKey 逐轮追踪）
   - RSA 全流程与 CRT 加速实验室（密钥生成、加解密、签名验签、中国剩余定理对比）
   - 有限域椭圆曲线 $\mathbb{F}_p$ 几何画布（绘制曲线全部有理点、点加 $P+Q$、标量乘 $kP$、ECDH 密钥协商）
   - 二维格与 Gauss/LLL 格基规约画布（实时拖拽/调节基向量、观察格点与正交性缺陷、对比规约前后）
   - 哈希雪崩效应实验室（纯前端实现 SHA-256 与国密 SM3，逐比特对比雪崩翻转率）
   - Shamir 门限秘密共享实验室（多项式生成、份额分发、任意 $t$ 份拉格朗日插值重构）
   - Schnorr 零知识证明交互模拟器（三轮交互 $R \to c \to s$、验证方程、特殊可靠性抽取器演示）
5. **纯标准库可运行 Python 参考代码库 (`python_impl/`)**：
   - 零第三方依赖，附带 NIST FIPS 197 (AES)、FIPS 180-4 (SHA-256)、国密 GM/T 0004-2012 (SM3)、GM/T 0002-2012 (SM4) 等官方测试向量验证。

---

## 目录结构

```text
CryptoKB/
├── README.md                  # 本说明文件
├── build_site.py              # 静态站点数据构建脚本（修改文档或代码后运行以同步网页）
├── docs/                      # Markdown + LaTeX 知识库源文件（可直接用 Obsidian 打开）
│   ├── 00_导览与知识图谱/
│   ├── 01_数学基础/
│   ├── 02_古典密码与密码分析基础/
│   ├── 03_对称密码学/
│   ├── 04_哈希函数与消息认证/
│   ├── 05_公钥密码学与数字签名/
│   ├── 06_可证明安全理论/
│   ├── 07_高级密码协议与隐私计算/
│   ├── 08_后量子密码学与物理安全/
│   └── 09_国密算法专题/
├── python_impl/               # 教学版纯 Python 标准库参考实现与单元测试
│   ├── math_utils.py          # 数论、有限域 GF(2^8)、LLL 格基规约
│   ├── symmetric.py           # AES-128 与国密 SM4
│   ├── hash_mac.py            # SHA-256、国密 SM3 与 HMAC
│   ├── asymmetric.py          # RSA (含 CRT)、ECC、ECDSA、国密 SM2、DH
│   ├── advanced_crypto.py     # Shamir 秘密共享、Paillier 同态、Schnorr ZKP、Toy LWE
│   └── test_all.py            # 全量自动化验证测试套件
└── site/                      # 纯静态交互网站
    ├── index.html             # 主入口（浏览器直接双击打开）
    ├── styles.css
    ├── app.js                 # 阅读器、全文检索、目录大纲、代码查看器
    ├── graph.js               # 交互式依赖知识图谱
    ├── lab.js                 # 8 大浏览器内算法实验室
    └── data/kb_data.js        # 由 build_site.py 自动生成的索引与内容包
```

---

## 快速开始

### 1. 打开交互式网站
直接用 Chrome / Edge / Firefox 双击打开 `site/index.html`。
> 提示：联网状态下会自动通过 KaTeX CDN 渲染出版级 LaTeX 数学公式；断网状态下仍可完整浏览正文、检索全文、操作知识图谱与全部 8 个交互实验室。

### 2. 运行 Python 参考实现与标准测试向量验证
```powershell
cd CryptoKB
python python_impl/test_all.py
```

### 3. 编辑或新增知识文档后重建网站
在 `docs/` 下编辑任意 `.md` 文件（或新增章节）后，运行：
```powershell
cd CryptoKB
python build_site.py
```
刷新 `site/index.html` 即可看到最新内容与搜索索引。

### 4. 发布成公网直接打开的链接（4 种零门槛方案）
- **方案 A · Netlify Drop（最快，10 秒无需命令行）**：打开 https://app.netlify.com/drop ，直接把 `CryptoKB/site` 文件夹拖入浏览器，即刻生成 HTTPS 公网链接。
- **方案 B · Cloudflare Pages（国内访问友好、免费不限流量）**：登录 Cloudflare Pages → Create a project → Direct Upload，上传 `CryptoKB/site` 目录即可获得 `*.pages.dev` 链接。
- **方案 C · GitHub Pages（永久托管 + 自动构建）**：项目已内置 `.github/workflows/deploy-pages.yml`，将 `CryptoKB` 推送至 GitHub 仓库并在 Settings → Pages 中选择 `GitHub Actions`，每次提交自动重建并发布 `https://<用户名>.github.io/<仓库名>/`。
- **方案 D · Vercel 或本地局域网多设备测试**：项目已内置 `vercel.json` 与 `netlify.toml`；若只需手机/平板同 Wi-Fi 访问，运行 `python start_preview.py` 即可获取局域网地址。
