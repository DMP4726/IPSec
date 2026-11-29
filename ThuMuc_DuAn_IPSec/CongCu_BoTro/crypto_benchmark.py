#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
===============================================================================
HỆ THỐNG ĐO LƯỜNG HIỆU NĂNG MẬT MÃ IPSEC CHUẨN QUỐC TẾ (CRYPTO BENCHMARK SUITE)
NIST SP 800-77 Rev 1, RFC 4106 (AES-GCM), RFC 7634 (ChaCha20-Poly1305)
===============================================================================
Tác giả: Nhóm Nghiên Cứu An Toàn Thông Tin & Mạng Máy Tính
Mô tả:
  - Khảo sát và đo lường hiệu năng thực tế của các giải thuật mã hóa & xác thực:
      1. AES-128-CBC + HMAC-SHA256 (Mô hình truyền thống 2 lượt)
      2. AES-256-CBC + HMAC-SHA256 (Bảo mật cao truyền thống)
      3. AES-128-GCM (AEAD 1 lượt - Khuyến nghị NIST)
      4. AES-256-GCM (AEAD 1 lượt - Chuẩn NSA Suite B / CNSA)
      5. ChaCha20-Poly1305 (AEAD - Tối ưu cho thiết bị di động/không có AES-NI)
      6. Hàm băm HMAC-SHA256, HMAC-SHA384, HMAC-SHA512
  - Khảo sát trên các kích thước MTU điển hình:
      * 64 Bytes (VoIP RTP / Gói nhỏ điều khiển)
      * 128 Bytes
      * 512 Bytes (DNS Query/Response)
      * 1024 Bytes
      * 1420 Bytes (Kích thước tối ưu cho IPsec WAN MTU 1500)
      * 9000 Bytes (Jumbo Frame trung tâm dữ liệu)
  - Đo đạc: Thông lượng (MB/s & Gbps), Độ trễ (micro giây/gói), Tốc độ PPS.
  - Vẽ biểu đồ ASCII và xuất file kết quả JSON/CSV.
===============================================================================
"""

import sys
import os
import io
import time
import json
import statistics
from typing import Dict, List, Any

if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives import hashes, hmac

class IPsecCryptoBenchmark:
    """Công cụ đo lường hiệu năng mật mã IPsec chuyên sâu."""

    PACKET_SIZES = [64, 128, 512, 1024, 1420, 9000]
    ITERATIONS_PER_TEST = 2000

    def __init__(self):
        self.results: Dict[str, Dict[int, Dict[str, float]]] = {}

    def run_full_benchmark(self) -> Dict[str, Any]:
        """Thực thi toàn bộ bài kiểm tra hiệu năng."""
        print("=" * 90)
        print("    HỆ THỐNG ĐO LƯỜNG & KHẢO SÁT HIỆU NĂNG MẬT MÃ IPSEC CHUẨN QUỐC TẾ")
        print("    Tiêu chuẩn: NIST SP 800-77 Rev 1, RFC 4106, RFC 7634, FIPS 140-3")
        print("=" * 90)

        # 1. AES-128-CBC + HMAC-SHA256
        self._bench_aes_cbc_hmac("AES-128-CBC + HMAC-SHA256", key_size=16)

        # 2. AES-256-CBC + HMAC-SHA256
        self._bench_aes_cbc_hmac("AES-256-CBC + HMAC-SHA256", key_size=32)

        # 3. AES-128-GCM (AEAD)
        self._bench_aes_gcm("AES-128-GCM (AEAD RFC 4106)", key_size=16)

        # 4. AES-256-GCM (AEAD)
        self._bench_aes_gcm("AES-256-GCM (AEAD RFC 4106)", key_size=32)

        # 5. ChaCha20-Poly1305 (AEAD)
        self._bench_chacha20("ChaCha20-Poly1305 (AEAD RFC 7634)")

        # In bảng tổng hợp
        self.print_summary_table()
        self.print_ascii_charts()

        report = self.export_results()
        return report

    def _bench_aes_cbc_hmac(self, name: str, key_size: int):
        """Đo lường AES-CBC (Mã hóa) kết hợp HMAC-SHA256 (Toàn vẹn) - 2 lượt độc lập."""
        print(f"\n[+] Đang đo lường: {name}...")
        self.results[name] = {}
        aes_key = os.urandom(key_size)
        hmac_key = os.urandom(32)
        iv = os.urandom(16)
        aad = b"\x12\x34\x56\x78\x00\x00\x00\x01" # Giả lập SPI + Seq (8 bytes)

        for size in self.PACKET_SIZES:
            # Dữ liệu kiểm thử đã được đệm bội số 16 byte
            padded_size = ((size + 15) // 16) * 16
            payload = os.urandom(padded_size)

            times: List[float] = []
            # Khởi động cache (Warmup)
            for _ in range(100):
                cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
                encryptor = cipher.encryptor()
                ct = encryptor.update(payload) + encryptor.finalize()
                h = hmac.HMAC(hmac_key, hashes.SHA256())
                h.update(aad + iv + ct)
                tag = h.finalize()

            # Bắt đầu đo
            start_total = time.perf_counter()
            for _ in range(self.ITERATIONS_PER_TEST):
                t0 = time.perf_counter()
                cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
                encryptor = cipher.encryptor()
                ct = encryptor.update(payload) + encryptor.finalize()
                h = hmac.HMAC(hmac_key, hashes.SHA256())
                h.update(aad + iv + ct)
                tag = h.finalize()
                t1 = time.perf_counter()
                times.append(t1 - t0)
            total_duration = time.perf_counter() - start_total

            total_bytes = size * self.ITERATIONS_PER_TEST
            throughput_mb_s = (total_bytes / (1024 * 1024)) / total_duration
            throughput_gbps = (total_bytes * 8 / 1e9) / total_duration
            avg_latency_us = statistics.mean(times) * 1e6
            pps = self.ITERATIONS_PER_TEST / total_duration

            self.results[name][size] = {
                "throughput_mb_s": round(throughput_mb_s, 2),
                "throughput_gbps": round(throughput_gbps, 3),
                "latency_us": round(avg_latency_us, 2),
                "pps": round(pps, 0)
            }
            print(f"    - Kích thước: {size:4d}B -> {throughput_mb_s:8.2f} MB/s ({throughput_gbps:6.3f} Gbps) | Trễ: {avg_latency_us:6.2f} μs | {pps:8.0f} PPS")

    def _bench_aes_gcm(self, name: str, key_size: int):
        """Đo lường AES-GCM (Authenticated Encryption with Associated Data - 1 lượt)."""
        print(f"\n[+] Đang đo lường: {name}...")
        self.results[name] = {}
        aes_key = os.urandom(key_size)
        nonce = os.urandom(12)
        aad = b"\x12\x34\x56\x78\x00\x00\x00\x01" # SPI + Seq
        aesgcm = AESGCM(aes_key)

        for size in self.PACKET_SIZES:
            payload = os.urandom(size)
            times: List[float] = []

            # Warmup
            for _ in range(100):
                ct = aesgcm.encrypt(nonce, payload, aad)

            start_total = time.perf_counter()
            for _ in range(self.ITERATIONS_PER_TEST):
                t0 = time.perf_counter()
                ct = aesgcm.encrypt(nonce, payload, aad)
                t1 = time.perf_counter()
                times.append(t1 - t0)
            total_duration = time.perf_counter() - start_total

            total_bytes = size * self.ITERATIONS_PER_TEST
            throughput_mb_s = (total_bytes / (1024 * 1024)) / total_duration
            throughput_gbps = (total_bytes * 8 / 1e9) / total_duration
            avg_latency_us = statistics.mean(times) * 1e6
            pps = self.ITERATIONS_PER_TEST / total_duration

            self.results[name][size] = {
                "throughput_mb_s": round(throughput_mb_s, 2),
                "throughput_gbps": round(throughput_gbps, 3),
                "latency_us": round(avg_latency_us, 2),
                "pps": round(pps, 0)
            }
            print(f"    - Kích thước: {size:4d}B -> {throughput_mb_s:8.2f} MB/s ({throughput_gbps:6.3f} Gbps) | Trễ: {avg_latency_us:6.2f} μs | {pps:8.0f} PPS")

    def _bench_chacha20(self, name: str):
        """Đo lường ChaCha20-Poly1305 (RFC 7634)."""
        print(f"\n[+] Đang đo lường: {name}...")
        self.results[name] = {}
        key = os.urandom(32)
        nonce = os.urandom(12)
        aad = b"\x12\x34\x56\x78\x00\x00\x00\x01"
        chacha = ChaCha20Poly1305(key)

        for size in self.PACKET_SIZES:
            payload = os.urandom(size)
            times: List[float] = []

            for _ in range(100):
                ct = chacha.encrypt(nonce, payload, aad)

            start_total = time.perf_counter()
            for _ in range(self.ITERATIONS_PER_TEST):
                t0 = time.perf_counter()
                ct = chacha.encrypt(nonce, payload, aad)
                t1 = time.perf_counter()
                times.append(t1 - t0)
            total_duration = time.perf_counter() - start_total

            total_bytes = size * self.ITERATIONS_PER_TEST
            throughput_mb_s = (total_bytes / (1024 * 1024)) / total_duration
            throughput_gbps = (total_bytes * 8 / 1e9) / total_duration
            avg_latency_us = statistics.mean(times) * 1e6
            pps = self.ITERATIONS_PER_TEST / total_duration

            self.results[name][size] = {
                "throughput_mb_s": round(throughput_mb_s, 2),
                "throughput_gbps": round(throughput_gbps, 3),
                "latency_us": round(avg_latency_us, 2),
                "pps": round(pps, 0)
            }
            print(f"    - Kích thước: {size:4d}B -> {throughput_mb_s:8.2f} MB/s ({throughput_gbps:6.3f} Gbps) | Trễ: {avg_latency_us:6.2f} μs | {pps:8.0f} PPS")

    def print_summary_table(self):
        """In bảng so sánh chi tiết tại kích thước gói IPsec tiêu chuẩn (1420 Bytes)."""
        target_size = 1420
        print("\n" + "=" * 90)
        print(f"     BẢNG SO SÁNH HIỆU NĂNG TẠI KÍCH THƯỚC GÓI IPSEC WAN TIÊU CHUẨN (1420 BYTES)")
        print("=" * 90)
        print(f"{'Giải Thuật Mật Mã':<32} | {'Thông Lượng (MB/s)':<18} | {'Băng Thông (Gbps)':<18} | {'Độ Trễ (μs)':<12}")
        print("-" * 90)
        for algo, data in self.results.items():
            if target_size in data:
                row = data[target_size]
                print(f"{algo:<32} | {row['throughput_mb_s']:18.2f} | {row['throughput_gbps']:18.3f} | {row['latency_us']:12.2f}")
        print("=" * 90)

    def print_ascii_charts(self):
        """Vẽ biểu đồ thanh ASCII so sánh thông lượng và độ trễ."""
        target_size = 1420
        print("\n" + "=" * 90)
        print("     BIỂU ĐỒ THANH TRỰC QUAN HÓA THÔNG LƯỢNG (MB/s) TẠI GÓI 1420 BYTES")
        print("=" * 90)
        max_tp = max(data[target_size]["throughput_mb_s"] for data in self.results.values())
        for algo, data in self.results.items():
            tp = data[target_size]["throughput_mb_s"]
            bar_len = int((tp / max_tp) * 40)
            bar = "█" * bar_len
            print(f"{algo:<32} | {bar:<40} {tp:8.2f} MB/s")
        print("=" * 90)

    def export_results(self) -> Dict[str, Any]:
        """Xuất dữ liệu benchmark ra JSON."""
        out_path = os.path.join(os.path.dirname(__file__), "crypto_benchmark_results.json")
        report = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "system_info": {
                "python_version": sys.version.split()[0],
                "platform": sys.platform
            },
            "packet_sizes": self.PACKET_SIZES,
            "benchmark_results": self.results
        }
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        print(f"[OK] Đã xuất báo cáo hiệu năng mật mã ra: {out_path}")
        return report


if __name__ == "__main__":
    bench = IPsecCryptoBenchmark()
    bench.run_full_benchmark()
