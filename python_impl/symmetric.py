"""
CryptoKB 教学版参考实现：AES-128 (FIPS 197) 与国密 SM4 (GM/T 0002-2012)
纯 Python 标准库实现，S 盒直接由有限域 GF(2^8) 乘法逆元与仿射变换代数生成。
"""

from __future__ import annotations
import struct
from typing import List, Tuple
from math_utils import gf256_inv, gf256_mul


# ============================================================
# 1. AES-128 (FIPS 197)
# ============================================================

def _rotl8(x: int, n: int) -> int:
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _build_aes_sboxes() -> Tuple[List[int], List[int]]:
    """根据 FIPS 197 代数定义构造 AES S 盒与逆 S 盒：inv over GF(2^8) + 仿射变换。"""
    sbox = [0] * 256
    inv_sbox = [0] * 256
    for x in range(256):
        inv = gf256_inv(x, 0x11B)
        s = inv ^ _rotl8(inv, 1) ^ _rotl8(inv, 2) ^ _rotl8(inv, 3) ^ _rotl8(inv, 4) ^ 0x63
        sbox[x] = s
        inv_sbox[s] = x
    return sbox, inv_sbox


AES_SBOX, AES_INV_SBOX = _build_aes_sboxes()


def _bytes_to_state(block: bytes) -> List[List[int]]:
    """将 16 字节按列优先转为 4x4 状态矩阵。"""
    return [[block[r + 4 * c] for c in range(4)] for r in range(4)]


def _state_to_bytes(state: List[List[int]]) -> bytes:
    return bytes(state[r][c] for c in range(4) for r in range(4))


def _sub_bytes(state: List[List[int]], sbox: List[int]) -> List[List[int]]:
    return [[sbox[state[r][c]] for c in range(4)] for r in range(4)]


def _shift_rows(state: List[List[int]]) -> List[List[int]]:
    return [state[r][r:] + state[r][:r] for r in range(4)]


def _inv_shift_rows(state: List[List[int]]) -> List[List[int]]:
    return [state[r][-r:] + state[r][:-r] if r > 0 else list(state[r]) for r in range(4)]


def _mix_single_column(col: List[int]) -> List[int]:
    return [
        gf256_mul(2, col[0]) ^ gf256_mul(3, col[1]) ^ col[2] ^ col[3],
        col[0] ^ gf256_mul(2, col[1]) ^ gf256_mul(3, col[2]) ^ col[3],
        col[0] ^ col[1] ^ gf256_mul(2, col[2]) ^ gf256_mul(3, col[3]),
        gf256_mul(3, col[0]) ^ col[1] ^ col[2] ^ gf256_mul(2, col[3]),
    ]


def _inv_mix_single_column(col: List[int]) -> List[int]:
    return [
        gf256_mul(0x0E, col[0]) ^ gf256_mul(0x0B, col[1]) ^ gf256_mul(0x0D, col[2]) ^ gf256_mul(0x09, col[3]),
        gf256_mul(0x09, col[0]) ^ gf256_mul(0x0E, col[1]) ^ gf256_mul(0x0B, col[2]) ^ gf256_mul(0x0D, col[3]),
        gf256_mul(0x0D, col[0]) ^ gf256_mul(0x09, col[1]) ^ gf256_mul(0x0E, col[2]) ^ gf256_mul(0x0B, col[3]),
        gf256_mul(0x0B, col[0]) ^ gf256_mul(0x0D, col[1]) ^ gf256_mul(0x09, col[2]) ^ gf256_mul(0x0E, col[3]),
    ]


def _mix_columns(state: List[List[int]], inverse: bool = False) -> List[List[int]]:
    fn = _inv_mix_single_column if inverse else _mix_single_column
    out = [[0] * 4 for _ in range(4)]
    for c in range(4):
        col = [state[r][c] for r in range(4)]
        mixed = fn(col)
        for r in range(4):
            out[r][c] = mixed[r]
    return out


def _add_round_key(state: List[List[int]], round_key: List[List[int]]) -> List[List[int]]:
    return [[state[r][c] ^ round_key[r][c] for c in range(4)] for r in range(4)]


def aes128_key_expansion(key: bytes) -> List[List[List[int]]]:
    """AES-128 密钥扩展：生成 11 个 4x4 轮密钥矩阵。"""
    if len(key) != 16:
        raise ValueError("AES-128 密钥必须为 16 字节")
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    rcon = 0x01
    for i in range(4, 44):
        temp = list(words[i - 1])
        if i % 4 == 0:
            temp = temp[1:] + temp[:1]
            temp = [AES_SBOX[b] for b in temp]
            temp[0] ^= rcon
            rcon = gf256_mul(rcon, 2)
        words.append([words[i - 4][j] ^ temp[j] for j in range(4)])

    round_keys = []
    for r in range(11):
        rk = [[words[4 * r + c][row] for c in range(4)] for row in range(4)]
        round_keys.append(rk)
    return round_keys


def aes128_encrypt_block(plaintext: bytes, key: bytes) -> bytes:
    """AES-128 单分组（16 字节）加密。"""
    if len(plaintext) != 16:
        raise ValueError("分组长度必须为 16 字节")
    rks = aes128_key_expansion(key)
    state = _add_round_key(_bytes_to_state(plaintext), rks[0])
    for rnd in range(1, 10):
        state = _sub_bytes(state, AES_SBOX)
        state = _shift_rows(state)
        state = _mix_columns(state, inverse=False)
        state = _add_round_key(state, rks[rnd])
    state = _sub_bytes(state, AES_SBOX)
    state = _shift_rows(state)
    state = _add_round_key(state, rks[10])
    return _state_to_bytes(state)


def aes128_decrypt_block(ciphertext: bytes, key: bytes) -> bytes:
    """AES-128 单分组（16 字节）解密。"""
    if len(ciphertext) != 16:
        raise ValueError("分组长度必须为 16 字节")
    rks = aes128_key_expansion(key)
    state = _add_round_key(_bytes_to_state(ciphertext), rks[10])
    for rnd in range(9, 0, -1):
        state = _inv_shift_rows(state)
        state = _sub_bytes(state, AES_INV_SBOX)
        state = _add_round_key(state, rks[rnd])
        state = _mix_columns(state, inverse=True)
    state = _inv_shift_rows(state)
    state = _sub_bytes(state, AES_INV_SBOX)
    state = _add_round_key(state, rks[0])
    return _state_to_bytes(state)


# ============================================================
# 2. 国密 SM4 分组密码 (GM/T 0002-2012 / GB/T 32907)
# ============================================================

def _sm4_affine(x: int) -> int:
    """SM4 仿射变换 A(x) = M*x ⊕ 0xD3（MSB-first 表示，循环矩阵首行 11010011 = 0xD3）。"""
    res = 0
    for i in range(8):
        row = ((0xD3 >> i) | (0xD3 << (8 - i))) & 0xFF
        bit = bin(row & x).count("1") & 1
        res = (res << 1) | bit
    return res ^ 0xD3


def _build_sm4_sbox() -> List[int]:
    """根据 GM/T 0002 规范在 GF(2^8) (不可约多项式 x^8+x^7+x^6+x^5+x^4+x^2+1 = 0x1F5) 上代数构造 SM4 S 盒。"""
    sbox = [0] * 256
    for x in range(256):
        y = _sm4_affine(x)
        inv = gf256_inv(y, 0x1F5)
        sbox[x] = _sm4_affine(inv)
    return sbox


SM4_SBOX = _build_sm4_sbox()

_SM4_FK = [0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC]
_SM4_CK = [
    (((4 * i + 0) * 7 % 256) << 24)
    | (((4 * i + 1) * 7 % 256) << 16)
    | (((4 * i + 2) * 7 % 256) << 8)
    | ((4 * i + 3) * 7 % 256)
    for i in range(32)
]


def _rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _sm4_tau(a: int) -> int:
    return (
        (SM4_SBOX[(a >> 24) & 0xFF] << 24)
        | (SM4_SBOX[(a >> 16) & 0xFF] << 16)
        | (SM4_SBOX[(a >> 8) & 0xFF] << 8)
        | SM4_SBOX[a & 0xFF]
    )


def _sm4_t(x: int) -> int:
    b = _sm4_tau(x)
    return b ^ _rotl32(b, 2) ^ _rotl32(b, 10) ^ _rotl32(b, 18) ^ _rotl32(b, 24)


def _sm4_t_prime(x: int) -> int:
    b = _sm4_tau(x)
    return b ^ _rotl32(b, 13) ^ _rotl32(b, 23)


def sm4_key_expansion(key: bytes) -> List[int]:
    """SM4 密钥扩展：生成 32 个 32 位轮密钥 rk_0 .. rk_31。"""
    if len(key) != 16:
        raise ValueError("SM4 密钥必须为 16 字节")
    mk = struct.unpack(">4I", key)
    k = [mk[i] ^ _SM4_FK[i] for i in range(4)]
    rks: List[int] = []
    for i in range(32):
        ki = k[i] ^ _sm4_t_prime(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ _SM4_CK[i])
        k.append(ki)
        rks.append(ki)
    return rks


def _sm4_crypt_block(block: bytes, round_keys: List[int]) -> bytes:
    x = list(struct.unpack(">4I", block))
    for i in range(32):
        xi = x[i] ^ _sm4_t(x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ round_keys[i])
        x.append(xi)
    return struct.pack(">4I", x[35], x[34], x[33], x[32])


def sm4_encrypt_block(plaintext: bytes, key: bytes) -> bytes:
    """SM4 单分组（16 字节）加密。"""
    if len(plaintext) != 16:
        raise ValueError("分组长度必须为 16 字节")
    return _sm4_crypt_block(plaintext, sm4_key_expansion(key))


def sm4_decrypt_block(ciphertext: bytes, key: bytes) -> bytes:
    """SM4 单分组（16 字节）解密（轮密钥逆序使用）。"""
    if len(ciphertext) != 16:
        raise ValueError("分组长度必须为 16 字节")
    return _sm4_crypt_block(ciphertext, list(reversed(sm4_key_expansion(key))))


# ============================================================
# 3. 通用分组密码工作模式：CTR 计数器模式
# ============================================================

def ctr_crypt(data: bytes, key: bytes, nonce12: bytes, block_enc=aes128_encrypt_block) -> bytes:
    """CTR 模式加解密（12 字节 Nonce + 4 字节大端计数器）。"""
    if len(nonce12) != 12:
        raise ValueError("Nonce 必须为 12 字节")
    out = bytearray()
    for counter in range((len(data) + 15) // 16):
        ctr_block = nonce12 + struct.pack(">I", counter)
        keystream = block_enc(ctr_block, key)
        chunk = data[counter * 16:(counter + 1) * 16]
        out.extend(a ^ b for a, b in zip(chunk, keystream))
    return bytes(out)
