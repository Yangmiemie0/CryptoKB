"""
CryptoKB 教学版参考实现：数论、有限域 GF(2^8) 与格基规约工具库
纯 Python 标准库实现，无任何第三方依赖。
"""

from __future__ import annotations
import math
import random
from fractions import Fraction
from typing import List, Tuple


# ============================================================
# 1. 初等数论与模运算
# ============================================================

def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
    """扩展欧几里得算法：返回 (g, x, y) 满足 a*x + b*y = g = gcd(a, b)。"""
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    if old_r < 0:
        return -old_r, -old_s, -old_t
    return old_r, old_s, old_t


def mod_inverse(a: int, m: int) -> int:
    """计算 a 在模 m 下的乘法逆元，不存在时抛出 ValueError。"""
    g, x, _ = extended_gcd(a % m, m)
    if g != 1:
        raise ValueError(f"{a} 在模 {m} 下不存在逆元 (gcd={g})")
    return x % m


def mod_pow(base: int, exp: int, mod: int) -> int:
    """二进制平方-乘快速模幂算法。"""
    if mod == 1:
        return 0
    if exp < 0:
        base = mod_inverse(base, mod)
        exp = -exp
    result = 1
    base %= mod
    while exp > 0:
        if exp & 1:
            result = (result * base) % mod
        base = (base * base) % mod
        exp >>= 1
    return result


def crt_solve(remainders: List[int], moduli: List[int]) -> Tuple[int, int]:
    """中国剩余定理求解同余方程组 x ≡ r_i (mod m_i)（要求模数两两互素）。"""
    if len(remainders) != len(moduli) or not moduli:
        raise ValueError("余数列表与模数列表长度必须一致且非空")
    M = 1
    for m in moduli:
        M *= m
    total = 0
    for r_i, m_i in zip(remainders, moduli):
        M_i = M // m_i
        inv_i = mod_inverse(M_i, m_i)
        total = (total + r_i * M_i * inv_i) % M
    return total, M


def legendre_symbol(a: int, p: int) -> int:
    """计算奇素数 p 的勒让德符号 (a / p) ∈ {-1, 0, 1}。"""
    ls = pow(a, (p - 1) // 2, p)
    return -1 if ls == p - 1 else ls


def tonelli_shanks(n: int, p: int) -> int:
    """Tonelli-Shanks 算法：求奇素数 p 下同余方程 r^2 ≡ n (mod p) 的一个解。"""
    n %= p
    if n == 0:
        return 0
    if p == 2:
        return n
    if legendre_symbol(n, p) != 1:
        raise ValueError(f"{n} 不是模 {p} 的二次剩余")
    if p % 4 == 3:
        return pow(n, (p + 1) // 4, p)

    q = p - 1
    s = 0
    while q % 2 == 0:
        q //= 2
        s += 1

    z = 2
    while legendre_symbol(z, p) != -1:
        z += 1

    m = s
    c = pow(z, q, p)
    t = pow(n, q, p)
    r = pow(n, (q + 1) // 2, p)

    while t != 1:
        i = 1
        t2i = (t * t) % p
        while t2i != 1:
            t2i = (t2i * t2i) % p
            i += 1
        b = pow(c, 1 << (m - i - 1), p)
        m = i
        c = (b * b) % p
        t = (t * c) % p
        r = (r * b) % p
    return r


def is_probable_prime(n: int, rounds: int = 20) -> bool:
    """Miller-Rabin 概率素性检验（错误率上界 <= 4^-rounds）。"""
    if n < 2:
        return False
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    for sp in small_primes:
        if n == sp:
            return True
        if n % sp == 0:
            return False

    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    rng = random.SystemRandom()
    for _ in range(rounds):
        a = rng.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    """生成指定比特长度的随机大素数。"""
    if bits < 2:
        raise ValueError("素数位数必须 >= 2")
    rng = random.SystemRandom()
    while True:
        cand = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(cand):
            return cand


# ============================================================
# 2. 有限域 GF(2^8) 算术（AES 不可约多项式 x^8+x^4+x^3+x+1 = 0x11B）
# ============================================================

def gf256_mul(a: int, b: int, poly: int = 0x11B) -> int:
    """有限域 GF(2^8) 乘法（Russian Peasant 算法，默认 AES 模多项式 0x11B）。"""
    res = 0
    a &= 0xFF
    b &= 0xFF
    for _ in range(8):
        if b & 1:
            res ^= a
        hi_bit = a & 0x80
        a = (a << 1) & 0xFF
        if hi_bit:
            a ^= (poly & 0xFF)
        b >>= 1
    return res


def gf256_pow(a: int, exp: int, poly: int = 0x11B) -> int:
    """有限域 GF(2^8) 快速幂。"""
    res = 1
    base = a & 0xFF
    while exp > 0:
        if exp & 1:
            res = gf256_mul(res, base, poly)
        base = gf256_mul(base, base, poly)
        exp >>= 1
    return res


def gf256_inv(a: int, poly: int = 0x11B) -> int:
    """有限域 GF(2^8) 乘法逆元：由拉格朗日定理 a^{-1} = a^{254}，且约定 inv(0) = 0。"""
    if (a & 0xFF) == 0:
        return 0
    return gf256_pow(a, 254, poly)


# ============================================================
# 3. 格理论：Gram-Schmidt 正交化与精确分数 LLL 格基规约
# ============================================================

def _dot(u: List[Fraction], v: List[Fraction]) -> Fraction:
    return sum(x * y for x, y in zip(u, v))


def gram_schmidt(basis: List[List[int]]) -> Tuple[List[List[Fraction]], List[List[Fraction]]]:
    """精确有理数 Gram-Schmidt 正交化，返回 (正交基 B*, 系数矩阵 mu)。"""
    n = len(basis)
    dim = len(basis[0])
    ortho: List[List[Fraction]] = []
    mu = [[Fraction(0) for _ in range(n)] for _ in range(n)]

    for i in range(n):
        v = [Fraction(x) for x in basis[i]]
        for j in range(i):
            denom = _dot(ortho[j], ortho[j])
            mu[i][j] = _dot([Fraction(x) for x in basis[i]], ortho[j]) / denom if denom != 0 else Fraction(0)
            v = [v[k] - mu[i][j] * ortho[j][k] for k in range(dim)]
        ortho.append(v)
    return ortho, mu


def lll_reduce(basis: List[List[int]], delta: Fraction = Fraction(3, 4)) -> List[List[int]]:
    """
    Lenstra-Lenstra-Lovász (LLL) 格基规约算法（精确有理数实现，无浮点误差）。
    输入：行向量组成的整数格基 basis；参数 delta ∈ (1/4, 1)，默认 3/4。
    输出：满足尺寸规约与 Lovász 条件的规约格基。
    """
    B = [list(vec) for vec in basis]
    n = len(B)
    ortho, mu = gram_schmidt(B)
    k = 1
    while k < n:
        # 1. 尺寸规约 (Size reduction)
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > Fraction(1, 2):
                q = round(mu[k][j])
                B[k] = [B[k][i] - q * B[j][i] for i in range(len(B[k]))]
                ortho, mu = gram_schmidt(B)

        # 2. Lovász 条件检验
        lhs = _dot(ortho[k], ortho[k])
        rhs = (delta - mu[k][k - 1] ** 2) * _dot(ortho[k - 1], ortho[k - 1])
        if lhs >= rhs:
            k += 1
        else:
            B[k], B[k - 1] = B[k - 1], B[k]
            ortho, mu = gram_schmidt(B)
            k = max(k - 1, 1)
    return B


def vector_norm(v: List[int]) -> float:
    return math.sqrt(sum(x * x for x in v))
