#!/usr/bin/env python3
"""
test_all.py

"""

import time
from classical import substitution, transposition
from symmetric import des, aes
from publickey import rsa, ecc


def test_substitution():
    print("Testing Substitution Cipher...")
    key = substitution.generate_random_key()
    pt = "The quick brown fox jumps over the lazy dog"
    ct = substitution.encrypt(pt, key)
    dec = substitution.decrypt(ct, key)
    assert dec == pt, "Substitution round-trip failed"

    fa = substitution.frequency_analysis(ct)
    assert 'guessed_plaintext' in fa

    bf = substitution.brute_force_caesar(ct)
    assert len(bf) == 26
    print("  PASSED\n")


def test_transposition():
    print("Testing Double Transposition Cipher...")
    pt = "ATTACKATDAWN"
    k1 = [3, 1, 4, 2]
    k2 = [2, 4, 1, 3]
    ct = transposition.encrypt(pt, k1, k2)
    dec = transposition.decrypt(ct, k1, k2)
    assert dec.rstrip('X') == pt.rstrip('X') or dec == pt + 'X' * (len(dec) - len(pt))
    print("  PASSED\n")


def test_des():
    print("Testing DES...")
    # Round trip test
    key = des.generate_key()
    pt = "DES ROUND TRIP TEST MESSAGE"
    ct = des.encrypt(pt, key)
    dec = des.decrypt(ct, key)
    assert dec == pt, "DES round-trip failed"

    # Official FIPS 46-3 test vector
    key_vec = bytes.fromhex('133457799BBCDFF1')
    pt_block = bytes.fromhex('0123456789ABCDEF')
    expected_ct = bytes.fromhex('85E813540F0AB405')
    round_keys = des.generate_round_keys(key_vec)
    ct_block = des._des_block(pt_block, round_keys, decrypt=False)
    assert ct_block == expected_ct, f"DES FIPS test vector failed: got {ct_block.hex()}"
    print("  Round-trip: PASSED")
    print("  FIPS 46-3 official test vector: PASSED\n")


def test_aes():
    print("Testing AES-128...")
    key = aes.generate_key()
    pt = "AES ROUND TRIP TEST MESSAGE 123"
    ct = aes.encrypt(pt, key)
    dec = aes.decrypt(ct, key)
    assert dec == pt, "AES round-trip failed"

    # Official FIPS 197 test vector
    key_vec = bytes.fromhex('000102030405060708090a0b0c0d0e0f')
    pt_block = bytes.fromhex('00112233445566778899aabbccddeeff')
    expected_ct = bytes.fromhex('69c4e0d86a7b0430d8cdb78070b4c55a')
    key_words = aes.key_expansion(key_vec)
    ct_block = aes._aes_encrypt_block(pt_block, key_words)
    assert ct_block == expected_ct, f"AES FIPS test vector failed: got {ct_block.hex()}"
    print("  Round-trip: PASSED")
    print("  FIPS 197 official test vector: PASSED\n")


def test_rsa():
    print("Testing RSA...")
    pub, priv, p, q = rsa.generate_keypair(bits=256)
    msg = "RSA Test Message!"
    ct = rsa.encrypt(msg, pub)
    dec = rsa.decrypt(ct, priv)
    assert dec == msg, "RSA round-trip failed"

    # Factorization attack on small key
    pub_small, priv_small, p_small, q_small = rsa.generate_keypair(bits=28)
    result = rsa.factorization_attack(pub_small[1])
    assert result is not None, "Factorization attack failed to find factors"
    found_p, found_q = result
    assert {found_p, found_q} == {p_small, q_small}, "Factorization attack found wrong factors"
    print("  Round-trip (256-bit): PASSED")
    print("  Factorization attack (28-bit demo key): PASSED\n")


def test_ecc():
    print("Testing ECC...")
    curve = ecc.demo_curve()
    pts = curve.all_points()
    assert len(pts) == curve.n, f"Expected {curve.n} points, found {len(pts)}"

    dA, QA = ecc.generate_keypair(curve)
    dB, QB = ecc.generate_keypair(curve)
    shared_A = ecc.ecdh_shared_secret(curve, dA, QB)
    shared_B = ecc.ecdh_shared_secret(curve, dB, QA)
    assert shared_A == shared_B, "ECDH shared secrets do not match"
    print("  Point enumeration: PASSED")
    print("  ECDH key exchange: PASSED\n")


def run_performance_comparison():
    """Bonus: simple performance comparison between DES and AES."""
    print("Performance Comparison: DES vs AES (100 encryptions of a 64-char message)")
    msg = "Performance test message padded to a reasonable length for timing." * 1
    des_key = des.generate_key()
    aes_key = aes.generate_key()

    t0 = time.time()
    for _ in range(100):
        des.encrypt(msg, des_key)
    des_time = time.time() - t0

    t0 = time.time()
    for _ in range(100):
        aes.encrypt(msg, aes_key)
    aes_time = time.time() - t0

    print(f"  DES: {des_time:.4f}s total ({des_time/100*1000:.3f} ms/op)")
    print(f"  AES: {aes_time:.4f}s total ({aes_time/100*1000:.3f} ms/op)\n")


if __name__ == "__main__":
    print("=" * 70)
    print("RUNNING FULL TEST SUITE".center(70))
    print("=" * 70 + "\n")

    test_substitution()
    test_transposition()
    test_des()
    test_aes()
    test_rsa()
    test_ecc()
    run_performance_comparison()

    print("=" * 70)
    print("ALL TESTS PASSED".center(70))
    print("=" * 70)
