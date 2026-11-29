#!/usr/bin/env python3
"""Spike S0.03: Kiểm chứng toán học Diffie-Hellman Group 14 (2048-bit) & Dẫn xuất khóa prf+ IKEv2."""

from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from pipeline.crypto_core.ikev2_math import (
    compute_dh_keypair,
    compute_dh_shared_secret,
    derive_child_sa_keymat,
    derive_ikev2_keys,
)


def main() -> None:
    print("=" * 75)
    print("SPIKE S0.03: KIỂM CHỨNG TOÁN HỌC IKEv2 DIFFIE-HELLMAN GROUP 14 & PRF+")
    print("=" * 75)
    t0 = time.perf_counter()
    priv_i, pub_i, ke_i = compute_dh_keypair()
    priv_r, pub_r, ke_r = compute_dh_keypair()
    k_i = compute_dh_shared_secret(pub_r, priv_i)
    k_r = compute_dh_shared_secret(pub_i, priv_r)
    assert k_i == k_r, "Khóa chung Diffie-Hellman không khớp!"

    kh = derive_ikev2_keys(os.urandom(8), os.urandom(8), os.urandom(32), os.urandom(32), k_i)
    ck = derive_child_sa_keymat(kh.sk_d, kh.nonce_i, kh.nonce_r)
    dt_ms = (time.perf_counter() - t0) * 1000

    print(f"[PASS] Khóa công khai KE_i / KE_r : {len(ke_i) * 8} bits ({len(ke_i)} Bytes)")
    print(f"[PASS] Khóa bí mật chung K_i == K_r: {k_i[:16].hex().upper()}...")
    print(f"[PASS] SKEYSEED (256-bit)         : {kh.skeyseed.hex().upper()}")
    print(f"[PASS] Dẫn xuất 7 khóa IKE + 6 khóa Child SA hoàn tất trong {dt_ms:.2f} ms!")
    assert len(ck["enc_key_i2r"]) == 32


if __name__ == "__main__":
    main()
