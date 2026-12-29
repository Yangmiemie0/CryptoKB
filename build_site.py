"""
CryptoKB 静态站点构建器
扫描 docs/**/*.md（解析 YAML Frontmatter、目录大纲、纯文本检索索引、Obsidian 双向链接）
以及 python_impl/*.py，生成供 site/index.html 本地直接加载的 site/data/kb_data.js。
纯 Python 标准库实现，无任何外部依赖。
"""

from __future__ import annotations
import datetime
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

ROOT = Path(__file__).resolve().parent
DOCS_DIR = ROOT / "docs"
CODE_DIR = ROOT / "python_impl"
OUT_FILE = ROOT / "site" / "data" / "kb_data.js"

CATEGORY_META = {
    "00_导览与知识图谱": {"label": "00 导览与学习路线", "short": "全局导览", "color": "#38bdf8"},
    "01_数学基础": {"label": "01 数学理论基石", "short": "数学基础", "color": "#60a5fa"},
    "02_古典密码与密码分析基础": {"label": "02 古典密码与分析基础", "short": "古典密码", "color": "#94a3b8"},
    "03_对称密码学": {"label": "03 对称密码学", "short": "对称密码", "color": "#34d399"},
    "04_哈希函数与消息认证": {"label": "04 哈希函数与消息认证", "short": "哈希/MAC", "color": "#2dd4bf"},
    "05_公钥密码学与数字签名": {"label": "05 公钥密码与数字签名", "short": "公钥密码", "color": "#a78bfa"},
    "06_可证明安全理论": {"label": "06 可证明安全理论", "short": "可证明安全", "color": "#f472b6"},
    "07_高级密码协议与隐私计算": {"label": "07 高级协议与隐私计算", "short": "隐私计算/协议", "color": "#fbbf24"},
    "08_后量子密码学与物理安全": {"label": "08 后量子密码与实现安全", "short": "后量子/物理安全", "color": "#fb7185"},
    "09_国密算法专题": {"label": "09 中国商用密码专题", "short": "国密标准", "color": "#f97316"},
}

CODE_DESCRIPTIONS = {
    "math_utils.py": "初等数论（扩展欧几里得、CRT、Tonelli-Shanks、Miller-Rabin）、有限域 GF(2^8) 与精确有理数 LLL 格基规约",
    "symmetric.py": "NIST FIPS 197 AES-128（代数构造 S 盒）、国密 GM/T 0002 SM4 分组密码与 CTR 工作模式",
    "hash_mac.py": "NIST FIPS 180-4 SHA-256、国密 GM/T 0004 SM3 密码杂凑算法与通用 HMAC 构造",
    "asymmetric.py": "RSA（含 CRT Garner 加速）、短 Weierstrass 椭圆曲线群律、secp256k1/ECDSA 与国密 SM2 签名验签",
    "advanced_crypto.py": "Shamir 秘密共享、Paillier 加法同态、Schnorr NIZK、抗量子 Ring-LWE Mini-Kyber KEM 与抗量子 WOTS 签名",
    "test_all.py": "全量自动化单元测试套件（包含 NIST FIPS 197/180-4 与国密 GM/T 0002/0004 官方标准测试向量）",
}


def parse_frontmatter(raw: str) -> Tuple[Dict[str, Any], str]:
    """轻量级 YAML Frontmatter 解析器，不依赖 PyYAML。"""
    if not raw.startswith("---"):
        return {}, raw
    match = re.match(r"^---\s*\r?\n(.*?)\r?\n---\s*\r?\n?", raw, flags=re.DOTALL)
    if not match:
        return {}, raw
    block = match.group(1)
    body = raw[match.end():]
    meta: Dict[str, Any] = {}
    for line in block.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip()
        val = val.strip()
        if val.startswith("[") and val.endswith("]"):
            inner = val[1:-1].strip()
            if not inner:
                meta[key] = []
            else:
                meta[key] = [item.strip().strip("\"'") for item in inner.split(",") if item.strip()]
        elif (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
            meta[key] = val[1:-1]
        elif val.isdigit():
            meta[key] = int(val)
        else:
            meta[key] = val
    return meta, body


def extract_headings(md: str) -> List[Dict[str, Any]]:
    """提取 h2 / h3 标题作为右侧目录大纲（跳过代码块）。"""
    headings: List[Dict[str, Any]] = []
    in_code = False
    slug_counts: Dict[str, int] = {}
    for line in md.splitlines():
        if line.strip().startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            continue
        m = re.match(r"^(#{2,3})\s+(.+?)\s*$", line)
        if m:
            level = len(m.group(1))
            text = m.group(2).strip()
            base_slug = re.sub(r"[^\w\u4e00-\u9fff-]+", "-", text).strip("-").lower() or "sec"
            count = slug_counts.get(base_slug, 0)
            slug_counts[base_slug] = count + 1
            slug = f"{base_slug}-{count}" if count else base_slug
            headings.append({"level": level, "text": text, "id": slug})
    return headings


def make_plain_text(md: str) -> str:
    """提取去除标记后的纯文本供前端全文检索。"""
    text = re.sub(r"```[\s\S]*?```", " ", md)
    text = re.sub(r"\$\$[\s\S]*?\$\$", " ", text)
    text = re.sub(r"[#>*`|_\[\]]+", " ", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def build() -> None:
    docs: List[Dict[str, Any]] = []
    link_map: Dict[str, str] = {}

    md_files = sorted(DOCS_DIR.rglob("*.md"))
    for path in md_files:
        raw = path.read_text(encoding="utf-8")
        meta, body = parse_frontmatter(raw)
        rel = path.relative_to(DOCS_DIR).as_posix()
        cat_dir = path.parent.name
        doc_id = str(meta.get("id") or path.stem)
        title = str(meta.get("title") or path.stem)
        order = int(meta.get("order", 99))
        category = str(meta.get("category") or cat_dir)

        doc_entry = {
            "id": doc_id,
            "title": title,
            "category": category,
            "categoryLabel": CATEGORY_META.get(category, {}).get("label", category),
            "categoryColor": CATEGORY_META.get(category, {}).get("color", "#60a5fa"),
            "order": order,
            "level": str(meta.get("level", "核心")),
            "prerequisites": list(meta.get("prerequisites", [])),
            "tags": list(meta.get("tags", [])),
            "summary": str(meta.get("summary", "")),
            "codeRef": str(meta.get("code_ref", "")),
            "path": f"docs/{rel}",
            "stem": path.stem,
            "headings": extract_headings(body),
            "markdown": body,
            "plainText": make_plain_text(body),
            "wordCount": len(re.sub(r"\s+", "", body)),
        }
        docs.append(doc_entry)
        link_map[path.stem] = doc_id
        link_map[title] = doc_id
        link_map[doc_id] = doc_id
        link_map[rel] = doc_id
        link_map[rel.replace(".md", "")] = doc_id

    docs.sort(key=lambda d: (d["category"], d["order"], d["path"]))

    categories: List[Dict[str, Any]] = []
    seen_cats: Dict[str, Dict[str, Any]] = {}
    for d in docs:
        c = d["category"]
        if c not in seen_cats:
            info = CATEGORY_META.get(c, {"label": c, "short": c, "color": "#60a5fa"})
            seen_cats[c] = {
                "id": c,
                "label": info["label"],
                "short": info["short"],
                "color": info["color"],
                "docIds": [],
            }
            categories.append(seen_cats[c])
        seen_cats[c]["docIds"].append(d["id"])

    code_order = [
        "math_utils.py",
        "symmetric.py",
        "hash_mac.py",
        "asymmetric.py",
        "advanced_crypto.py",
        "test_all.py",
    ]
    code_files: List[Dict[str, Any]] = []
    for fname in code_order:
        fpath = CODE_DIR / fname
        if fpath.exists():
            content = fpath.read_text(encoding="utf-8")
            code_files.append({
                "name": fname,
                "path": f"python_impl/{fname}",
                "description": CODE_DESCRIPTIONS.get(fname, ""),
                "lines": len(content.splitlines()),
                "code": content,
            })

    payload = {
        "generatedAt": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "stats": {
            "docCount": len(docs),
            "categoryCount": len(categories),
            "codeCount": len(code_files),
            "totalChars": sum(d["wordCount"] for d in docs),
        },
        "categories": categories,
        "docs": docs,
        "codeFiles": code_files,
        "linkMap": link_map,
    }

    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    js_text = "// Auto-generated by build_site.py — do not edit manually\nwindow.CRYPTOKB_DATA = "
    js_text += json.dumps(payload, ensure_ascii=False)
    js_text += ";\n"
    OUT_FILE.write_text(js_text, encoding="utf-8")
    print(f"Built {OUT_FILE} ({len(docs)} docs, {len(code_files)} code files, {OUT_FILE.stat().st_size / 1024:.1f} KB)")


if __name__ == "__main__":
    build()
