"""
CryptoKB 教学版参考实现：SHA-256 (FIPS 180-4)、国密 SM3 (GM/T 0004-2012) 与 HMAC (RFC 2104)
纯 Python 标准库实现，按规范逐步骤展示压缩函数细节。
"""

from __future__ import annotations
import struct
from typing import Callable, List

MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & MASK32


def _rotl32(x: int, n: int) -> int:
    n %= 32
    return ((x << n) | (x >> (32 - n))) & MASK32


# ============================================================
# 1. SHA-256 (FIPS 180-4)
# ============================================================

_SHA256_H0 = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]

_SHA256_K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]


def _md_pad_64(data: bytes) -> bytes:
    """Merkle-Damgård 512 位（64 字节）消息填充：append 0x80, 0x00..., 64-bit big-endian bit length。"""
    bit_len = len(data) * 8
    padded = bytearray(data)
    padded.append(0x80)
    while (len(padded) % 64) != 56:
        padded.append(0x00)
    padded.extend(struct.pack(">Q", bit_len))
    return bytes(padded)


def sha256(data: bytes) -> bytes:
    """完整教学版 SHA-256 哈希实现。"""
    padded = _md_pad_64(data)
    h = list(_SHA256_H0)

    for offset in range(0, len(padded), 64):
        w = list(struct.unpack(">16I", padded[offset:offset + 64]))
        for i in range(16, 64):
            s0 = _rotr32(w[i - 15], 7) ^ _rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3)
            s1 = _rotr32(w[i - 2], 17) ^ _rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & MASK32)

        a, b, c, d, e, f, g, hh = h
        for i in range(64):
            S1 = _rotr32(e, 6) ^ _rotr32(e, 11) ^ _rotr32(e, 25)
            ch = (e & f) ^ ((~e & MASK32) & g)
            temp1 = (hh + S1 + ch + _SHA256_K[i] + w[i]) & MASK32
            S0 = _rotr32(a, 2) ^ _rotr32(a, 13) ^ _rotr32(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (S0 + maj) & MASK32

            hh, g, f, e, d, c, b, a = (
                g, f, e, (d + temp1) & MASK32, c, b, a, (temp1 + temp2) & MASK32
            )

        for idx, val in enumerate((a, b, c, d, e, f, g, hh)):
            h[idx] = (h[idx] + val) & MASK32

    return struct.pack(">8I", *h)


# ============================================================
# 2. 国密 SM3 密码杂凑算法 (GM/T 0004-2012 / GB/T 32905)
# ============================================================

_SM3_IV = [
    0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
    0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E,
]


def _sm3_p0(x: int) -> int:
    return x ^ _rotl32(x, 9) ^ _rotl32(x, 17)


def _sm3_p1(x: int) -> int:
    return x ^ _rotl32(x, 15) ^ _rotl32(x, 23)


def _sm3_ff(x: int, y: int, z: int, j: int) -> int:
    return (x ^ y ^ z) if j < 16 else ((x & y) | (x & z) | (y & z))


def _sm3_gg(x: int, y: int, z: int, j: int) -> int:
    return (x ^ y ^ z) if j < 16 else ((x & y) | ((~x & MASK32) & z))


def sm3(data: bytes) -> bytes:
    """完整国密 SM3 256 位杂凑算法实现。"""
    padded = _md_pad_64(data)
    v = list(_SM3_IV)

    for offset in range(0, len(padded), 64):
        w: List[int] = list(struct.unpack(">16I", padded[offset:offset + 64]))
        for j in range(16, 68):
            val = w[j - 16] ^ w[j - 9] ^ _rotl32(w[j - 3], 15)
            w.append(_sm3_p1(val) ^ _rotl32(w[j - 13], 7) ^ w[j - 6])
        w_prime = [w[j] ^ w[j + 4] for j in range(64)]

        A, B, C, D, E, F, G, H = v
        for j in range(64):
            t_j = 0x79CC4519 if j < 16 else 0x7A879D8A
            ss1 = _rotl32((_rotl32(A, 12) + E + _rotl32(t_j, j)) & MASK32, 7)
            ss2 = ss1 ^ _rotl32(A, 12)
            tt1 = (_sm3_ff(A, B, C, j) + D + ss2 + w_prime[j]) & MASK32
            tt2 = (_sm3_gg(E, F, G, j) + H + ss1 + w[j]) & MASK32
            D = C
            C = _rotl32(B, 9)
            B = A
            A = tt1
            H = G
            G = _rotl32(F, 19)
            F = E
            E = _sm3_p0(tt2)

        for idx, val in enumerate((A, B, C, D, E, F, G, H)):
            v[idx] ^= val

    return struct.pack(">8I", *v)


# ============================================================
# 3. HMAC (RFC 2104) 与简易 KDF
# ============================================================

def hmac_digest(key: bytes, msg: bytes, hash_fn: Callable[[bytes], bytes] = sha256, block_size: int = 64) -> bytes:
    """通用 HMAC 构造：H((K' ⊕ opad) || H((K' ⊕ ipad) || m))。"""
    if len(key) > block_size:
        key = hash_fn(key)
    key_padded = key + b"\x00" * (block_size - len(key))
    o_key_pad = bytes(b ^ 0x5C for b in key_padded)
    i_key_pad = bytes(b ^ 0x36 for b in key_padded)
    return hash_fn(o_key_pad + hash_fn(i_key_pad + msg))


# RFC 5869 §§2.2–2.3。此处固定使用 SHA-256，长度单位为字节。
def hkdf_extract(salt: bytes | None, ikm: bytes) -> bytes:
    """提取 32 字节伪随机密钥。缺省盐用 32 个零字节。"""
    return hmac_digest(bytes(32) if salt is None else salt, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """派生 length 字节。info 的无歧义编码和用途区分由上层协议规定。"""
    if len(prk) < 32:
        raise ValueError("HKDF-SHA256 的 PRK 至少需要 32 字节")
    if not 0 <= length <= 255 * 32:
        raise ValueError("输出长度必须在 0 到 8160 字节之间")
    okm = bytearray()
    block = b""
    for i in range(1, (length + 31) // 32 + 1):
        block = hmac_digest(prk, block + info + bytes([i]))
        okm.extend(block)
    return bytes(okm[:length])
