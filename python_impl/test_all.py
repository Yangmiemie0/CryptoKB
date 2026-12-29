"""
CryptoKB 教学示例与回归测试
使用 NIST FIPS 197 (AES-128)、FIPS 180-4 (SHA-256)、国密 GM/T 0004-2012 (SM3)、
GM/T 0002-2012 (SM4) 标准测试向量以及功能断言验证选定样例。通过测试不代表安全认证。
"""

from __future__ import annotations
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import hashlib
import hmac as std_hmac
from math_utils import (
    extended_gcd, mod_inverse, mod_pow, crt_solve, tonelli_shanks,
    is_probable_prime, gf256_mul, gf256_inv, lll_reduce, vector_norm,
)
from hash_mac import sha256, sm3, hmac_digest, hkdf_extract, hkdf_expand
from symmetric import (
    aes128_encrypt_block, aes128_decrypt_block,
    sm4_encrypt_block, sm4_decrypt_block, ctr_crypt,
)
from asymmetric import (
    rsa_keygen, rsa_encrypt_int, rsa_decrypt_crt,
    SECP256K1, SM2_CURVE, ecdsa_sign, ecdsa_verify, sm2_sign, sm2_verify,
)
from advanced_crypto import (
    shamir_split, shamir_reconstruct,
    paillier_keygen, paillier_encrypt, paillier_decrypt,
    paillier_homomorphic_add, paillier_homomorphic_mul_const,
    schnorr_nizk_prove, schnorr_nizk_verify,
    mini_kyber_keygen, mini_kyber_kem_encaps, mini_kyber_kem_decaps,
    wots_keygen, wots_sign, wots_verify,
)


def test_math_utils() -> None:
    g, x, y = extended_gcd(240, 46)
    assert g == 2 and 240 * x + 46 * y == 2
    assert mod_inverse(17, 3120) == 2753
    assert mod_pow(7, 560, 561) == pow(7, 560, 561)

    sol, M = crt_solve([2, 3, 2], [3, 5, 7])
    assert sol == 23 and M == 105

    r = tonelli_shanks(10, 13)
    assert (r * r) % 13 == 10
    assert is_probable_prime(1000000007)
    assert not is_probable_prime(561)  # Carmichael 数

    # GF(2^8) AES 乘法与求逆验证
    assert gf256_mul(0x57, 0x83) == 0xC1
    for a in range(1, 256):
        assert gf256_mul(a, gf256_inv(a)) == 1

    # LLL 格基规约验证（经典 3D 病态格基）
    bad_basis = [[1, 1, 1], [-1, 0, 2], [3, 5, 6]]
    reduced = lll_reduce(bad_basis)
    assert vector_norm(reduced[0]) <= vector_norm(bad_basis[0])
    assert sorted(abs(x) for x in reduced[0]) == [0, 0, 1] or vector_norm(reduced[0]) < 2.0
    print("[PASS] math_utils: 数论、CRT、Tonelli-Shanks、GF(2^8)、LLL 格基规约")


def test_hash_and_mac() -> None:
    # FIPS 180-4 SHA-256 标准向量
    for sample in [b"", b"abc", b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"]:
        assert sha256(sample) == hashlib.sha256(sample).digest()

    # GM/T 0004-2012 SM3 官方标准测试向量 1 ("abc") 与向量 2 (16 组 "abcd")
    assert sm3(b"abc").hex() == "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
    assert sm3(b"abcd" * 16).hex() == "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"

    # HMAC-SHA256 与标准库对照
    key, msg = b"secret-key-cryptokb", b"hello authenticated message"
    assert hmac_digest(key, msg, sha256) == std_hmac.new(key, msg, hashlib.sha256).digest()
    print("[PASS] hash_mac: SHA-256 (FIPS 180-4)、国密 SM3 (GM/T 0004)、HMAC-SHA256")


def test_hkdf() -> None:
    # RFC 5869 附录 A.1、A.3。分开检查提取和扩展，防止只验证往返。
    ikm = bytes([0x0b]) * 22
    info = bytes(range(0xf0, 0xfa))
    prk = hkdf_extract(bytes(range(13)), ikm)
    assert prk.hex() == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    assert hkdf_expand(prk, info, 42).hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )
    empty = hkdf_extract(None, ikm)
    assert empty == hkdf_extract(b"", ikm)
    assert empty.hex() == "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
    assert hkdf_expand(empty, b"", 42).hex() == (
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
    )
    assert hkdf_expand(prk, info, 0) == b""
    assert hkdf_expand(prk, info, 16) == hkdf_expand(prk, info, 32)[:16]
    assert hkdf_expand(prk, b"send", 32) != hkdf_expand(prk, b"receive", 32)
    block = b""
    for i in range(1, 256):
        block = std_hmac.digest(prk, block + info + bytes([i]), "sha256")
    assert hkdf_expand(prk, info, 8160)[-32:] == block
    for key, length in [(prk, -1), (prk, 8161), (prk[:-1], 32)]:
        try:
            hkdf_expand(key, info, length)
        except ValueError:
            continue
        raise AssertionError("未拒绝非法 HKDF 输入")
    print("[PASS] HKDF-SHA256: RFC 5869 A.1/A.3、长度边界和用途区分")


def test_symmetric() -> None:
    # NIST FIPS 197 Appendix B AES-128 官方标准测试向量
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    pt = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
    expected_ct = bytes.fromhex("3925841d02dc09fbdc118597196a0b32")
    ct = aes128_encrypt_block(pt, key)
    assert ct == expected_ct, f"AES 密文不符: {ct.hex()}"
    assert aes128_decrypt_block(ct, key) == pt

    # GM/T 0002-2012 SM4 官方标准测试向量
    sm4_key = bytes.fromhex("0123456789abcdeffedcba9876543210")
    sm4_pt = bytes.fromhex("0123456789abcdeffedcba9876543210")
    sm4_expected = bytes.fromhex("681edf34d206965e86b3e94f536e4246")
    sm4_ct = sm4_encrypt_block(sm4_pt, sm4_key)
    assert sm4_ct == sm4_expected, f"SM4 密文不符: {sm4_ct.hex()}"
    assert sm4_decrypt_block(sm4_ct, sm4_key) == sm4_pt

    # CTR 模式往返验证（AES 与 SM4）
    nonce = b"\x01" * 12
    data = b"CryptoKB symmetric CTR mode verification payload!"
    assert ctr_crypt(ctr_crypt(data, key, nonce, aes128_encrypt_block), key, nonce, aes128_encrypt_block) == data
    assert ctr_crypt(ctr_crypt(data, sm4_key, nonce, sm4_encrypt_block), sm4_key, nonce, sm4_encrypt_block) == data
    print("[PASS] symmetric: AES-128 (FIPS 197 向量)、国密 SM4 (GM/T 0002 向量)、CTR 模式")


def test_asymmetric() -> None:
    # RSA + CRT 加速验证
    rsa_kp = rsa_keygen(bits=512)
    m = 20261229987654321
    c = rsa_encrypt_int(m, rsa_kp.e, rsa_kp.n)
    assert pow(c, rsa_kp.d, rsa_kp.n) == m
    assert rsa_decrypt_crt(c, rsa_kp) == m

    # secp256k1 椭圆曲线与 ECDSA
    assert SECP256K1.is_on_curve(SECP256K1.G)
    priv_d = 0x1E99423A4ED27608A15A2616A2B0E9E52CED330AC530EDCC32C8FFC6A526AEDD
    pub_Q = SECP256K1.scalar_mul(priv_d, SECP256K1.G)
    assert pub_Q is not None and SECP256K1.is_on_curve(pub_Q)
    msg = b"CryptoKB ECDSA test message"
    sig = ecdsa_sign(msg, priv_d, SECP256K1)
    assert ecdsa_verify(msg, sig, pub_Q, SECP256K1)
    assert not ecdsa_verify(msg + b"!", sig, pub_Q, SECP256K1)

    # 国密 SM2 推荐曲线与签名验签
    assert SM2_CURVE.is_on_curve(SM2_CURVE.G)
    sm2_d = 0x3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8
    sm2_P = SM2_CURVE.scalar_mul(sm2_d, SM2_CURVE.G)
    assert sm2_P is not None and SM2_CURVE.is_on_curve(sm2_P)
    sm2_sig = sm2_sign(b"message digest", sm2_d, curve=SM2_CURVE)
    assert sm2_verify(b"message digest", sm2_sig, sm2_P, curve=SM2_CURVE)
    assert not sm2_verify(b"message digest", sm2_sig, sm2_P, user_id=b"other-id")
    assert not sm2_verify(b"tampered", sm2_sig, sm2_P, curve=SM2_CURVE)
    # 仅覆盖本库的两条固定曲线。群的单位元可以参与运算，但不能作为验签公钥。
    for curve, verify, signature in (
        (SECP256K1, ecdsa_verify, sig), (SM2_CURVE, sm2_verify, sm2_sig)
    ):
        for invalid in (None, (0, 0), (curve.gx + curve.p, curve.gy)):
            assert not verify(msg, signature, invalid, curve=curve)
    print("[PASS] asymmetric: RSA-CRT、secp256k1/ECDSA、国密 SM2 签名与验签")


def test_advanced_and_pqc() -> None:
    # 1. Shamir (3, 5) 秘密共享
    prime = 2**127 - 1
    secret = 3141592653589793238462643383279
    shares = shamir_split(secret, threshold=3, num_shares=5, prime=prime)
    assert shamir_reconstruct([shares[0], shares[2], shares[4]], prime) == secret
    assert shamir_reconstruct([shares[1], shares[3], shares[4]], prime) == secret

    # 对应 MPC 笔记中的手算例，核对全部十种三份组合。
    from itertools import combinations
    demo = [(1, 10), (2, 2), (3, 15), (4, 15), (5, 2)]
    assert all(shamir_reconstruct(list(group), 17) == 5 for group in combinations(demo, 3))
    for bad in ([], [(0, 5)], [(1, 2), (1, 3)], [(1, 17)]):
        try:
            shamir_reconstruct(bad, 17)
        except ValueError:
            continue
        raise AssertionError("未拒绝非法份额")

    # 2. Paillier 加法与标量乘同态
    pkp = paillier_keygen(bits=256)
    c1 = paillier_encrypt(1234, pkp)
    c2 = paillier_encrypt(5678, pkp)
    c_sum = paillier_homomorphic_add(c1, c2, pkp)
    assert paillier_decrypt(c_sum, pkp) == 1234 + 5678
    c_mul = paillier_homomorphic_mul_const(c1, 7, pkp)
    assert paillier_decrypt(c_mul, pkp) == 1234 * 7

    # 3. Schnorr 非交互零知识证明
    y, R, s = schnorr_nizk_prove(secret_x=9876543210123456789)
    assert schnorr_nizk_verify(y, R, s)
    assert not schnorr_nizk_verify(y, R, s + 1)

    # 4. 教学 Ring-LWE / Mini-Kyber KEM
    pk, sk = mini_kyber_keygen(n=64, q=3329)
    ct, k_sender = mini_kyber_kem_encaps(pk)
    k_receiver, ok = mini_kyber_kem_decaps(ct, pk, sk)
    assert ok and k_sender == k_receiver
    # 检查本例的重加密不一致分支，返回标志仅供教学
    tampered_u = ct[0]
    tampered_u.c[0] = (tampered_u.c[0] + 1000) % 3329
    k_bad, ok_bad = mini_kyber_kem_decaps((tampered_u, ct[1]), pk, sk)
    assert (not ok_bad) and (k_bad != k_sender)

    # 5. 抗量子哈希签名 WOTS
    w_sk, w_pk = wots_keygen()
    w_msg = b"Post-quantum Winternitz one-time signature verification"
    w_sig = wots_sign(w_msg, w_sk)
    assert wots_verify(w_msg, w_sig, w_pk)
    assert not wots_verify(w_msg + b"!", w_sig, w_pk)
    print("[PASS] advanced_crypto: Shamir、Paillier同态、Schnorr ZKP、教学 Mini-Kyber KEM、教学 WOTS 签名")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("测试依赖 assert，请去掉 -O 或 PYTHONOPTIMIZE")
    test_math_utils()
    test_hash_and_mac()
    test_hkdf()
    test_symmetric()
    test_asymmetric()
    test_advanced_and_pqc()
    print("\nALL CRYPTOKB TESTS PASSED SUCCESSFULLY!")
