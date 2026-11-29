#!/usr/bin/env python3
"""Spike S0.05: So sánh hiệu năng mã hóa AEAD (AES-256-GCM, ChaCha20-Poly1305) vs AES-256-CBC + HMAC-SHA256."""

from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from pipeline.crypto_core.esp_ah_engine import ESPCryptoEngine, PacketBuilder


def main() -> None:
    print("=" * 75)
    print("SPIKE S0.05: BENCHMARK AEAD (AES-256-GCM / CHACHA20) VS AES-256-CBC + HMAC")
    print("=" * 75)
    payload = b"X" * 1392
    icmp = PacketBuilder.build_icmp_echo(seq=1, payload=payload)
    orig_ip = PacketBuilder.build_ipv4_packet("192.168.1.100", "192.168.2.100", 1, icmp)

    for suite in ("aes-256-cbc-sha256", "aes-256-gcm", "chacha20-poly1305"):
        eng = ESPCryptoEngine(spi=0x11223344, enc_key=os.urandom(32), auth_key=os.urandom(32), cipher_suite=suite)
        iters = 1000
        t0 = time.perf_counter()
        for _ in range(iters):
            eng.encapsulate(orig_ip)
        dt = time.perf_counter() - t0
        mb_s = (len(orig_ip) * iters / (1024 * 1024)) / dt
        us_pkt = (dt / iters) * 1e6
        print(f"  - {suite:<22}: {mb_s:8.2f} MB/s | Độ trễ: {us_pkt:6.2f} us/gói")


if __name__ == "__main__":
    main()
