"""
CryptoKB 教学版参考实现：高级协议与抗量子密码原理演示
包含：
1. Shamir (t, n) 门限秘密共享（拉格朗日插值）
2. Paillier 加法同态公钥加密
3. Schnorr 零知识证明协议（Fiat-Shamir 非交互式演示）
4. 环上加密与封装 教学实现：Ring-LWE / Mini-Kyber (Z_q[X]/(X^n+1))
5. 哈希链签名教学实现：Winternitz 一次性签名 (WOTS)
"""

from __future__ import annotations
import dataclasses
import math
import random
from typing import List, Tuple
from math_utils import generate_prime, mod_inverse
from hash_mac import sha256


# ============================================================
# 1. Shamir (t, n) 门限秘密共享
# ============================================================

def shamir_split(secret: int, threshold: int, num_shares: int, prime: int) -> List[Tuple[int, int]]:
    """在有限域 F_prime 上构造次数至多为 t-1 的随机多项式并生成 n 个份额 (x_i, f(x_i))。"""
    if not (1 <= threshold <= num_shares < prime):
        raise ValueError("需满足 1 <= threshold <= num_shares < prime")
    if not (0 <= secret < prime):
        raise ValueError("秘密必须满足 0 <= secret < prime")
    rng = random.SystemRandom()
    coeffs = [secret] + [rng.randrange(0, prime) for _ in range(threshold - 1)]

    def eval_poly(x: int) -> int:
        val = 0
        for c in reversed(coeffs):
            val = (val * x + c) % prime
        return val

    return [(x, eval_poly(x)) for x in range(1, num_shares + 1)]


def shamir_reconstruct(shares: List[Tuple[int, int]], prime: int) -> int:
    """利用拉格朗日插值公式计算 f(0) = sum y_i * L_i(0) (mod prime)。"""
    # 无门限元数据，调用方须另行确认数量达到 t 且份额来自同一次分发。
    if not shares or any(not (0 < x < prime and 0 <= y < prime) for x, y in shares):
        raise ValueError("需提供非空份额，横坐标非零，坐标均使用域内标准代表元")
    if len({x for x, _ in shares}) != len(shares):
        raise ValueError("份额横坐标必须互异")
    secret = 0
    for i, (x_i, y_i) in enumerate(shares):
        num = 1
        den = 1
        for j, (x_j, _) in enumerate(shares):
            if i != j:
                num = (num * (-x_j)) % prime
                den = (den * (x_i - x_j)) % prime
        lagrange = (num * mod_inverse(den, prime)) % prime
        secret = (secret + y_i * lagrange) % prime
    return secret


# ============================================================
# 2. Paillier 加法同态公钥加密
# ============================================================

@dataclasses.dataclass
class PaillierKeyPair:
    n: int
    n2: int
    g: int
    lam: int
    mu: int


def _paillier_L(u: int, n: int) -> int:
    return (u - 1) // n


def paillier_keygen(bits: int = 256) -> PaillierKeyPair:
    """生成简化版 Paillier 密钥对（取 g = n + 1）。"""
    half = bits // 2
    while True:
        p = generate_prime(half)
        q = generate_prime(bits - half)
        if p == q:
            continue
        n = p * q
        if math.gcd(n, (p - 1) * (q - 1)) == 1:
            break
    lam = math.lcm(p - 1, q - 1)
    n2 = n * n
    g = n + 1
    mu = mod_inverse(_paillier_L(pow(g, lam, n2), n), n)
    return PaillierKeyPair(n=n, n2=n2, g=g, lam=lam, mu=mu)


def paillier_encrypt(m: int, key: PaillierKeyPair) -> int:
    if not (0 <= m < key.n):
        raise ValueError("明文必须满足 0 <= m < n")
    rng = random.SystemRandom()
    while True:
        r = rng.randrange(1, key.n)
        if math.gcd(r, key.n) == 1:
            break
    # (1 + n)^m ≡ 1 + m*n (mod n^2)
    return ((1 + m * key.n) * pow(r, key.n, key.n2)) % key.n2


def paillier_decrypt(c: int, key: PaillierKeyPair) -> int:
    u = pow(c, key.lam, key.n2)
    return (_paillier_L(u, key.n) * key.mu) % key.n


def paillier_homomorphic_add(c1: int, c2: int, key: PaillierKeyPair) -> int:
    """同态加法：Enc(m1) * Enc(m2) mod n^2 = Enc(m1 + m2 mod n)。"""
    return (c1 * c2) % key.n2


def paillier_homomorphic_mul_const(c: int, k: int, key: PaillierKeyPair) -> int:
    """标量同态乘：Enc(m)^k mod n^2 = Enc(k * m mod n)。"""
    return pow(c, k, key.n2)


# ============================================================
# 3. Schnorr 零知识证明（Sigma 协议与 Fiat-Shamir 非交互变换）
# ============================================================

@dataclasses.dataclass
class SchnorrGroup:
    p: int
    q: int
    g: int


# 演示用安全素数子群：p = 2q + 1
SCHNORR_DEMO_GROUP = SchnorrGroup(
    p=0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF,
    q=0x7FFFFFFFFFFFFFFFE487ED5110B4611A62633145C06E0E68948127044533E63A0105DF531D89CD9128A5043CC71A026EF7CA8CD9E69D218D98158536F92F8A1BA7F09AB6B6A8E122F242DABB312F3F637A262174D31D1B107FFFFFFFFFFFFFFF,
    g=4,  # 2^2 mod p 落在 q 阶二次剩余子群中
)


def schnorr_nizk_prove(secret_x: int, context: bytes = b"CryptoKB", grp: SchnorrGroup = SCHNORR_DEMO_GROUP) -> Tuple[int, int, int]:
    """Fiat-Shamir 非交互式 Schnorr 知识证明，返回 (公开值 y, 承诺 R, 响应 s)。"""
    y = pow(grp.g, secret_x, grp.p)
    rng = random.SystemRandom()
    r = rng.randrange(1, grp.q)
    R = pow(grp.g, r, grp.p)
    c_bytes = sha256(f"{grp.g}|{y}|{R}|".encode() + context)
    c = int.from_bytes(c_bytes, "big") % grp.q
    s = (r + c * secret_x) % grp.q
    return y, R, s


def schnorr_nizk_verify(y: int, R: int, s: int, context: bytes = b"CryptoKB", grp: SchnorrGroup = SCHNORR_DEMO_GROUP) -> bool:
    """验证 g^s ≡ R * y^c (mod p)。"""
    c_bytes = sha256(f"{grp.g}|{y}|{R}|".encode() + context)
    c = int.from_bytes(c_bytes, "big") % grp.q
    lhs = pow(grp.g, s, grp.p)
    rhs = (R * pow(y, c, grp.p)) % grp.p
    return lhs == rhs


# ============================================================
# 4. 环上加密与封装：Ring-LWE / Mini-Kyber (Z_q[X]/(X^n+1))
#    采用与 ML-KEM (FIPS 203) 相同的素数模 q = 3329 与反循环多项式环结构
# ============================================================

class RingPoly:
    """商环 R_q = Z_q[X] / (X^n + 1) 上的多项式算术（默认 n=64, q=3329 供快速教学演示）。"""

    def __init__(self, coeffs: List[int], n: int = 64, q: int = 3329):
        self.n = n
        self.q = q
        c = [x % q for x in coeffs[:n]]
        if len(c) < n:
            c.extend([0] * (n - len(c)))
        self.c = c

    def __add__(self, other: "RingPoly") -> "RingPoly":
        return RingPoly([(a + b) % self.q for a, b in zip(self.c, other.c)], self.n, self.q)

    def __sub__(self, other: "RingPoly") -> "RingPoly":
        return RingPoly([(a - b) % self.q for a, b in zip(self.c, other.c)], self.n, self.q)

    def __mul__(self, other: "RingPoly") -> "RingPoly":
        # 反循环卷积：X^n ≡ -1
        res = [0] * self.n
        for i in range(self.n):
            ai = self.c[i]
            if ai == 0:
                continue
            for j in range(self.n):
                idx = i + j
                if idx < self.n:
                    res[idx] = (res[idx] + ai * other.c[j]) % self.q
                else:
                    res[idx - self.n] = (res[idx - self.n] - ai * other.c[j]) % self.q
        return RingPoly(res, self.n, self.q)


def _sample_cbd(n: int, q: int, eta: int = 2, rng: random.Random | None = None) -> RingPoly:
    """中心二项分布 CBD_eta（与 Kyber/ML-KEM 相同的短噪声采样方式）。"""
    r = rng or random.SystemRandom()
    coeffs = []
    for _ in range(n):
        a = sum(r.getrandbits(1) for _ in range(eta))
        b = sum(r.getrandbits(1) for _ in range(eta))
        coeffs.append((a - b) % q)
    return RingPoly(coeffs, n, q)


def _sample_uniform(n: int, q: int, rng: random.Random | None = None) -> RingPoly:
    r = rng or random.SystemRandom()
    return RingPoly([r.randrange(0, q) for _ in range(n)], n, q)


def mini_kyber_keygen(n: int = 64, q: int = 3329) -> Tuple[Tuple[RingPoly, RingPoly], RingPoly]:
    """Ring-LWE / Mini-Kyber 密钥生成：pk = (a, t = a*s + e), sk = s。"""
    a = _sample_uniform(n, q)
    s = _sample_cbd(n, q, eta=2)
    e = _sample_cbd(n, q, eta=2)
    t = a * s + e
    return (a, t), s


def mini_kyber_encrypt_bits(msg_bits: List[int], pk: Tuple[RingPoly, RingPoly], seed: bytes | None = None) -> Tuple[RingPoly, RingPoly]:
    """加密 n 比特消息：u = a*r + e1, v = t*r + e2 + ceil(q/2)*m。"""
    a, t = pk
    n, q = a.n, a.q
    if len(msg_bits) != n:
        raise ValueError(f"消息比特长度必须等于环维度 n={n}")
    rng = random.Random(int.from_bytes(seed, "big")) if seed is not None else random.SystemRandom()
    r = _sample_cbd(n, q, eta=2, rng=rng)
    e1 = _sample_cbd(n, q, eta=2, rng=rng)
    e2 = _sample_cbd(n, q, eta=2, rng=rng)
    half_q = (q + 1) // 2
    m_poly = RingPoly([half_q if bit else 0 for bit in msg_bits], n, q)
    u = a * r + e1
    v = t * r + e2 + m_poly
    return u, v


def mini_kyber_decrypt_bits(ct: Tuple[RingPoly, RingPoly], sk: RingPoly) -> List[int]:
    """解密：计算 w = v - s*u ≈ ceil(q/2)*m + 小噪声，按距离 0 或 q/2 门限判决。"""
    u, v = ct
    q = u.q
    w = v - sk * u
    bits = []
    for coeff in w.c:
        # 将模 q 系数映射到居中距离，判断是否靠近 q/2
        dist_to_half = abs(coeff - q / 2)
        bits.append(1 if dist_to_half < q / 4 else 0)
    return bits


def mini_kyber_kem_encaps(pk: Tuple[RingPoly, RingPoly]) -> Tuple[Tuple[RingPoly, RingPoly], bytes]:
    """类 Fujisaki-Okamoto 封装思想：随机选取消息 m，派生确定性加密种子与共享密钥 K。"""
    a, _ = pk
    rng = random.SystemRandom()
    m_bits = [rng.getrandbits(1) for _ in range(a.n)]
    m_bytes = bytes(m_bits)
    seed = sha256(b"FO-COIN|" + m_bytes)
    ct = mini_kyber_encrypt_bits(m_bits, pk, seed=seed)
    shared_key = sha256(b"FO-KEY|" + m_bytes)
    return ct, shared_key


def mini_kyber_kem_decaps(ct: Tuple[RingPoly, RingPoly], pk: Tuple[RingPoly, RingPoly], sk: RingPoly) -> Tuple[bytes, bool]:
    """类 FO 解封装（含重加密一致性检验，返回布尔值仅供观察，接口与 FIPS 203 不同）。"""
    m_prime_bits = mini_kyber_decrypt_bits(ct, sk)
    m_prime_bytes = bytes(m_prime_bits)
    seed_prime = sha256(b"FO-COIN|" + m_prime_bytes)
    u_check, v_check = mini_kyber_encrypt_bits(m_prime_bits, pk, seed=seed_prime)
    ok = (u_check.c == ct[0].c) and (v_check.c == ct[1].c)
    if ok:
        return sha256(b"FO-KEY|" + m_prime_bytes), True
    # 教学占位值仅取自公开数据，不能作为秘密使用；未实现 ML-KEM 隐式拒绝。
    return sha256(b"FO-REJECT|" + bytes(x & 0xFF for x in ct[0].c)), False


# ============================================================
# 5. 哈希链签名：Winternitz 一次性签名 (WOTS, w = 16)
#    用于演示哈希链与校验和。SLH-DSA 使用 WOTS+，两者不可互换。
# ============================================================

def _hash_chain(val: bytes, steps: int) -> bytes:
    cur = val
    for _ in range(steps):
        cur = sha256(cur)
    return cur


def _wots_nibbles_with_checksum(digest: bytes) -> List[int]:
    """将 256 位摘要拆为 64 个 4-bit 十六进制数字，附加 3 个校验和数字（共 67 条哈希链）。"""
    digits: List[int] = []
    for byte in digest:
        digits.append((byte >> 4) & 0xF)
        digits.append(byte & 0xF)
    checksum = sum(15 - d for d in digits)
    # checksum 最大值为 64 * 15 = 960 < 16^3 = 4096
    digits.extend([(checksum >> 8) & 0xF, (checksum >> 4) & 0xF, checksum & 0xF])
    return digits


def wots_keygen() -> Tuple[List[bytes], List[bytes]]:
    """生成 WOTS (w=16) 私钥链起点 sk[0..66] 与公钥链终点 pk[i] = H^{15}(sk[i])。"""
    rng = random.SystemRandom()
    sk = [rng.randbytes(32) for _ in range(67)]
    pk = [_hash_chain(s, 15) for s in sk]
    return sk, pk


def wots_sign(msg: bytes, sk: List[bytes]) -> List[bytes]:
    """对消息哈希的每个 4-bit 数字 d_i，输出签名链节点 sig[i] = H^{d_i}(sk[i])。"""
    digits = _wots_nibbles_with_checksum(sha256(msg))
    return [_hash_chain(sk[i], digits[i]) for i in range(67)]


def wots_verify(msg: bytes, sig: List[bytes], pk: List[bytes]) -> bool:
    """将每个签名节点继续哈希 15 - d_i 次，验证是否全部还原至公钥终点 pk[i]。"""
    if len(sig) != 67 or len(pk) != 67:
        return False
    digits = _wots_nibbles_with_checksum(sha256(msg))
    return all(_hash_chain(sig[i], 15 - digits[i]) == pk[i] for i in range(67))
