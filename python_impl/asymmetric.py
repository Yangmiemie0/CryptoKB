"""
CryptoKB 教学版参考实现：RSA (含 CRT 加速)、椭圆曲线点运算、ECDSA 与国密 SM2 签名验签
纯 Python 标准库实现，仅用于原理教学，不具备生产环境要求的常量时间等保障。
"""

from __future__ import annotations
import dataclasses
import random
import struct
from typing import Optional, Tuple
from math_utils import generate_prime, mod_inverse
from hash_mac import sha256, sm3


# ============================================================
# 1. RSA 与 CRT 加速
# ============================================================

@dataclasses.dataclass
class RSAKeyPair:
    n: int
    e: int
    d: int
    p: int
    q: int
    dp: int
    dq: int
    q_inv: int


def rsa_keygen(bits: int = 512, e: int = 65537) -> RSAKeyPair:
    """生成教学用 RSA 密钥对（生产环境请至少使用 2048 位与 OAEP/PSS 填充）。"""
    half = bits // 2
    while True:
        p = generate_prime(half)
        q = generate_prime(bits - half)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        try:
            d = mod_inverse(e, phi)
            break
        except ValueError:
            continue
    return RSAKeyPair(
        n=p * q,
        e=e,
        d=d,
        p=p,
        q=q,
        dp=d % (p - 1),
        dq=d % (q - 1),
        q_inv=mod_inverse(q, p),
    )


def rsa_encrypt_int(m: int, e: int, n: int) -> int:
    if not (0 <= m < n):
        raise ValueError("消息整数必须满足 0 <= m < n")
    return pow(m, e, n)


def rsa_decrypt_crt(c: int, key: RSAKeyPair) -> int:
    """使用中国剩余定理（Garner 算法）加速 RSA 私钥指数运算。"""
    m1 = pow(c, key.dp, key.p)
    m2 = pow(c, key.dq, key.q)
    h = (key.q_inv * (m1 - m2)) % key.p
    return m2 + h * key.q


# ============================================================
# 2. 素域短 Weierstrass 椭圆曲线 E(F_p): y^2 = x^3 + ax + b (mod p)
# ============================================================

Point = Optional[Tuple[int, int]]  # None 表示无穷远点 O


@dataclasses.dataclass(frozen=True)
class EllipticCurve:
    name: str
    p: int
    a: int
    b: int
    gx: int
    gy: int
    n: int

    @property
    def G(self) -> Tuple[int, int]:
        return (self.gx, self.gy)

    def is_on_curve(self, P: Point) -> bool:
        if P is None:
            return True
        x, y = P
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def valid_public_key(self, point: Point) -> bool:
        """本文件的两条固定曲线余因子均为 1。不可直接推广到任意曲线。"""
        if point is None:
            return False
        x, y = point
        return 0 <= x < self.p and 0 <= y < self.p and self.is_on_curve(point)

    def neg(self, P: Point) -> Point:
        if P is None:
            return None
        return (P[0], (-P[1]) % self.p)

    def add(self, P: Point, Q: Point) -> Point:
        """短 Weierstrass 曲线仿射坐标群加法（含倍点与无穷远点）。"""
        if P is None:
            return Q
        if Q is None:
            return P
        x1, y1 = P
        x2, y2 = Q
        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None
        if P == Q:
            if y1 == 0:
                return None
            lam = ((3 * x1 * x1 + self.a) * mod_inverse(2 * y1, self.p)) % self.p
        else:
            lam = ((y2 - y1) * mod_inverse(x2 - x1, self.p)) % self.p
        x3 = (lam * lam - x1 - x2) % self.p
        y3 = (lam * (x1 - x3) - y1) % self.p
        return (x3, y3)

    def scalar_mul(self, k: int, P: Point) -> Point:
        """二进制倍加算法计算标量乘 k * P。"""
        k %= self.n
        if k == 0 or P is None:
            return None
        result: Point = None
        addend: Point = P
        while k > 0:
            if k & 1:
                result = self.add(result, addend)
            addend = self.add(addend, addend)
            k >>= 1
        return result


# 标准曲线 1：secp256k1
SECP256K1 = EllipticCurve(
    name="secp256k1",
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
    a=0,
    b=7,
    gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
)

# 标准曲线 2：国密 SM2 推荐 256 位素域曲线 sm2p256v1 (GM/T 0003-2012)
SM2_CURVE = EllipticCurve(
    name="sm2p256v1",
    p=0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF,
    a=0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC,
    b=0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93,
    gx=0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7,
    gy=0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0,
    n=0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123,
)


# ============================================================
# 3. ECDSA 数字签名与验签
# ============================================================

def ecdsa_sign(msg: bytes, priv_d: int, curve: EllipticCurve = SECP256K1) -> Tuple[int, int]:
    """ECDSA 签名生成。"""
    if not 1 <= priv_d < curve.n:
        raise ValueError("ECDSA 私钥超出范围")
    z = int.from_bytes(sha256(msg), "big")
    rng = random.SystemRandom()
    while True:
        k = rng.randrange(1, curve.n)
        R = curve.scalar_mul(k, curve.G)
        assert R is not None
        r = R[0] % curve.n
        if r == 0:
            continue
        s = (mod_inverse(k, curve.n) * (z + r * priv_d)) % curve.n
        if s != 0:
            return r, s


def ecdsa_verify(msg: bytes, sig: Tuple[int, int], pub_Q: Tuple[int, int], curve: EllipticCurve = SECP256K1) -> bool:
    """ECDSA 签名验证。"""
    if not curve.valid_public_key(pub_Q):
        return False
    r, s = sig
    if not (1 <= r < curve.n and 1 <= s < curve.n):
        return False
    z = int.from_bytes(sha256(msg), "big")
    w = mod_inverse(s, curve.n)
    u1 = (z * w) % curve.n
    u2 = (r * w) % curve.n
    P = curve.add(curve.scalar_mul(u1, curve.G), curve.scalar_mul(u2, pub_Q))
    return P is not None and (P[0] % curve.n) == r


# ============================================================
# 4. 国密 SM2 数字签名算法 (GM/T 0003.2-2012)
# ============================================================

def sm2_compute_za(user_id: bytes, pub_P: Tuple[int, int], curve: EllipticCurve = SM2_CURVE) -> bytes:
    """计算 SM2 用户标识杂凑值 Z_A = SM3(ENTL_A || ID_A || a || b || x_G || y_G || x_A || y_A)。"""
    if len(user_id) * 8 >= 2**16:
        raise ValueError("标识比特长度必须能编码为两个字节")
    entl = struct.pack(">H", len(user_id) * 8)
    parts = [
        entl,
        user_id,
        curve.a.to_bytes(32, "big"),
        curve.b.to_bytes(32, "big"),
        curve.gx.to_bytes(32, "big"),
        curve.gy.to_bytes(32, "big"),
        pub_P[0].to_bytes(32, "big"),
        pub_P[1].to_bytes(32, "big"),
    ]
    return sm3(b"".join(parts))


def sm2_sign(
    msg: bytes,
    priv_d: int,
    user_id: bytes = b"1234567812345678",
    curve: EllipticCurve = SM2_CURVE,
    fixed_k: Optional[int] = None,
) -> Tuple[int, int]:
    """国密 SM2 数字签名（无需计算 k^{-1}，改为预计算 (1 + d_A)^{-1}）。"""
    if not 1 <= priv_d <= curve.n - 2:
        raise ValueError("SM2 私钥超出范围")
    if fixed_k is not None and not 1 <= fixed_k < curve.n:
        raise ValueError("测试向量中的 k 超出范围")
    pub_P = curve.scalar_mul(priv_d, curve.G)
    assert pub_P is not None
    za = sm2_compute_za(user_id, pub_P, curve)
    e = int.from_bytes(sm3(za + msg), "big")
    inv_1_plus_d = mod_inverse((1 + priv_d) % curve.n, curve.n)
    rng = random.SystemRandom()

    while True:
        k = fixed_k if fixed_k is not None else rng.randrange(1, curve.n)
        P1 = curve.scalar_mul(k, curve.G)
        assert P1 is not None
        r = (e + P1[0]) % curve.n
        if r == 0 or (r + k) % curve.n == 0:
            if fixed_k is not None:
                raise ValueError("给定的固定 k 不合法")
            continue
        s = (inv_1_plus_d * (k - r * priv_d)) % curve.n
        if s != 0:
            return r, s
        if fixed_k is not None:
            raise ValueError("给定测试值产生了零分量")


def sm2_verify(
    msg: bytes,
    sig: Tuple[int, int],
    pub_P: Tuple[int, int],
    user_id: bytes = b"1234567812345678",
    curve: EllipticCurve = SM2_CURVE,
) -> bool:
    """国密 SM2 数字签名验证：检验 R = (e + x_1') mod n == r。"""
    if not curve.valid_public_key(pub_P):
        return False
    r, s = sig
    if not (1 <= r < curve.n and 1 <= s < curve.n):
        return False
    za = sm2_compute_za(user_id, pub_P, curve)
    e = int.from_bytes(sm3(za + msg), "big")
    t = (r + s) % curve.n
    if t == 0:
        return False
    P1 = curve.add(curve.scalar_mul(s, curve.G), curve.scalar_mul(t, pub_P))
    return P1 is not None and ((e + P1[0]) % curve.n) == r
