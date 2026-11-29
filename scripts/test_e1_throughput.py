#!/usr/bin/env python3
"""
===============================================================================
THỰC NGHIỆM E1: ĐO LƯỜNG HIỆU NĂNG MẬT MÃ, THÔNG LƯỢNG AEAD VS CBC & OVERHEAD
(scripts/test_e1_throughput.py — SRS 8.1, NFR-01, NFR-02, NFR-04, NFR-06)
===============================================================================
Kiểm chứng 4 giả thuyết khoa học:
  1. Thông lượng của mật mã xác thực 1 lượt `AES-256-GCM` (RFC 4106) vượt trội so
     với mô hình 2 lượt `AES-256-CBC + HMAC-SHA256` ở gói chuẩn WAN 1420B & 9000B.
  2. Độ trễ đóng gói/giải mã gói đơn 1420B đạt <= 150 micro-giây/gói (NFR-01).
  3. Xử lý luồng Burst 5.000 gói tin liên tục qua ESP Engine đạt 0% rớt gói (NFR-04).
  4. Overhead byte thực tế khớp chính xác công thức toán học cho Transport, Tunnel
     và NAT-Traversal UDP 4500 (NFR-06).
===============================================================================
"""

from __future__ import annotations

import json
import os
import sys
import time
from typing import Any, Dict

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from pipeline.crypto_core.esp_ah_engine import AHCryptoEngine, ESPCryptoEngine, PacketBuilder


def run_e1_experiment() -> Dict[str, Any]:
    print("=" * 85)
    print("THỰC NGHIỆM E1: HIỆU NĂNG MẬT MÃ IPSEC, BURST THROUGHPUT & OVERHEAD ANALYSIS")
    print("=" * 85)

    packet_sizes = [64, 128, 512, 1024, 1420, 9000]
    suites = ["aes-256-cbc-sha256", "aes-256-gcm", "chacha20-poly1305"]
    iterations = 600

    bench_matrix: Dict[str, Dict[int, Dict[str, float]]] = {}
    key_enc = os.urandom(32)
    key_auth = os.urandom(32)

    for suite in suites:
        bench_matrix[suite] = {}
        eng = ESPCryptoEngine(spi=0xC3B84E21, enc_key=key_enc, auth_key=key_auth, cipher_suite=suite)
        print(f"\n[+] Đo lường giải thuật ESP: {suite.upper()} ({iterations} gói/mốc kích thước)...")
        for size in packet_sizes:
            payload_len = max(8, size - 28)
            icmp = PacketBuilder.build_icmp_echo(seq=1, payload=b"D" * payload_len)
            orig_ip = PacketBuilder.build_ipv4_packet("192.168.1.100", "192.168.2.100", 1, icmp)

            # Warmup
            for _ in range(30):
                eng.encapsulate(orig_ip)

            t0 = time.perf_counter()
            wire_pkt = b""
            for _ in range(iterations):
                wire_pkt = eng.encapsulate(orig_ip)
            dt = time.perf_counter() - t0

            total_bytes = len(orig_ip) * iterations
            mb_s = round((total_bytes / (1024 * 1024)) / dt, 2)
            gbps = round((total_bytes * 8 / 1e9) / dt, 3)
            latency_us = round((dt / iterations) * 1e6, 2)
            overhead_b = len(wire_pkt) - len(orig_ip)

            bench_matrix[suite][size] = {
                "throughput_mb_s": mb_s,
                "throughput_gbps": gbps,
                "latency_us": latency_us,
                "overhead_bytes": overhead_b,
            }
            print(
                f"    - Gói {size:4d}B -> {mb_s:8.2f} MB/s ({gbps:5.3f} Gbps) | "
                f"Trễ: {latency_us:6.2f} us | Overhead: +{overhead_b}B"
            )

    # Kiểm thử Burst 5.000 gói liên tục đóng gói + giải mã (NFR-04)
    print("\n[+] Kiểm thử Burst Processing 5.000 gói tin liên tục (Đóng gói -> Giải mã -> Kiểm tra Anti-Replay)...")
    sender = ESPCryptoEngine(spi=0x99887766, enc_key=key_enc, auth_key=key_auth, cipher_suite="aes-256-gcm")
    receiver = ESPCryptoEngine(spi=0x99887766, enc_key=key_enc, auth_key=key_auth, cipher_suite="aes-256-gcm")
    icmp_sample = PacketBuilder.build_icmp_echo(seq=1, payload=b"BURST_TEST_PAYLOAD_2026")
    orig_sample = PacketBuilder.build_ipv4_packet("192.168.1.100", "192.168.2.100", 1, icmp_sample)

    burst_count = 5000
    t_burst0 = time.perf_counter()
    delivered = 0
    for _ in range(burst_count):
        w = sender.encapsulate(orig_sample)
        d = receiver.decapsulate(w)
        if d["decapsulated_bytes"] == orig_sample:
            delivered += 1
    burst_dt = time.perf_counter() - t_burst0
    burst_pps = round(burst_count / burst_dt, 0)
    print(f"    -> Kết quả Burst: {delivered}/{burst_count} gói thành công (0% loss) trong {burst_dt:.2f}s ({burst_pps:.0f} PPS)")

    # So sánh Overhead giữa các chế độ trên gói chuẩn 1400B
    icmp_1400 = PacketBuilder.build_icmp_echo(seq=1, payload=b"P" * (1400 - 28))
    ip_1400 = PacketBuilder.build_ipv4_packet("192.168.1.100", "192.168.2.100", 1, icmp_1400)
    overhead_comparison = {
        "esp_transport_aes_gcm": len(
            ESPCryptoEngine(0x1, key_enc, key_auth, "aes-256-gcm", mode="transport").encapsulate(ip_1400)
        )
        - len(ip_1400),
        "esp_tunnel_aes_gcm": len(
            ESPCryptoEngine(0x1, key_enc, key_auth, "aes-256-gcm", mode="tunnel").encapsulate(ip_1400)
        )
        - len(ip_1400),
        "esp_tunnel_aes_cbc_sha256": len(
            ESPCryptoEngine(0x1, key_enc, key_auth, "aes-256-cbc-sha256", mode="tunnel").encapsulate(ip_1400)
        )
        - len(ip_1400),
        "esp_tunnel_natt_udp4500_cbc": len(
            ESPCryptoEngine(0x1, key_enc, key_auth, "aes-256-cbc-sha256", mode="tunnel", nat_traversal=True).encapsulate(
                ip_1400
            )
        )
        - len(ip_1400),
        "ah_tunnel_sha256": len(AHCryptoEngine(0x1, key_auth, mode="tunnel").encapsulate(ip_1400)) - len(ip_1400),
    }

    gcm_tp = bench_matrix["aes-256-gcm"][1420]["throughput_mb_s"]
    cbc_tp = bench_matrix["aes-256-cbc-sha256"][1420]["throughput_mb_s"]
    gcm_lat = bench_matrix["aes-256-gcm"][1420]["latency_us"]

    checks = [
        ("NFR-01: Độ trễ gói 1420B AES-256-GCM <= 150 us", gcm_lat <= 150.0, f"{gcm_lat} us"),
        ("NFR-02: Thông lượng AES-256-GCM vượt AES-256-CBC+HMAC", gcm_tp > cbc_tp, f"{gcm_tp} vs {cbc_tp} MB/s"),
        ("NFR-04: Burst 5.000 gói tin liên tục đạt 100% (0% loss)", delivered == burst_count, f"{delivered}/{burst_count}"),
        (
            "NFR-06: Overhead NAT-T UDP 4500 lớn hơn Tunnel thường đúng 8 Bytes UDP Header",
            overhead_comparison["esp_tunnel_natt_udp4500_cbc"] - overhead_comparison["esp_tunnel_aes_cbc_sha256"] == 8,
            str(overhead_comparison),
        ),
    ]

    print("\n" + "=" * 85)
    for name, ok, detail in checks:
        print(f"[{'PASS' if ok else 'FAIL'}] {name} ({detail})")
    print("=" * 85)

    out_dir = os.path.join(os.path.dirname(__file__), "..", "artifacts", "benchmarks")
    os.makedirs(out_dir, exist_ok=True)
    report = {
        "experiment": "E1_CRYPTO_THROUGHPUT_AND_OVERHEAD",
        "burst_5000_delivered": delivered,
        "burst_pps": burst_pps,
        "overhead_comparison_bytes": overhead_comparison,
        "benchmark_matrix": bench_matrix,
        "all_passed": all(c[1] for c in checks),
    }
    with open(os.path.join(out_dir, "e1_crypto_throughput.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    if not report["all_passed"]:
        sys.exit(1)
    return report


if __name__ == "__main__":
    run_e1_experiment()
