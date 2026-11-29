#!/usr/bin/env python3
"""
===============================================================================
TRÌNH ĐIỀU PHỐI DEMO TỔNG HỢP TOÀN HỆ THỐNG SECTUNNEL IPSEC
(run_master_demo.py)
===============================================================================
Cung cấp 2 chế độ chạy:
  1. Chế độ Tự động Toàn diện (`python run_master_demo.py --auto`):
     Chạy liên hoàn toàn bộ 7 phân hệ của dự án trong 1 lệnh duy nhất:
       [Pha 1] Tổng hợp 5 Stack Hạ tầng IaC & Biên dịch 5 Cấu hình Multi-Vendor
       [Pha 2] Kiểm chứng Toán học IKEv2 (DH Group 14 2048-bit, ECDH P-256, X.509 PKI, Wire Packet)
       [Pha 3] Chu trình Đóng gói & Giải mã Data Plane (ESP Tunnel/Transport, AH Zero-Mutable, NAT-T 4500)
       [Pha 4] Thực nghiệm E1 (Đo thông lượng AEAD vs CBC+HMAC, Burst 5.000 gói & Overhead)
       [Pha 5] Thực nghiệm E2 (Xoay khóa Make-before-Break Rekey 0% loss & DPD Reconciler)
       [Pha 6] Thực nghiệm E3 (Kiểm thử 7 Kịch bản Tấn công & Phân quyền Zero-Trust RBAC)
       [Pha 7] Kiểm thử Đầu-Cuối Toàn hệ thống (38/38 E2E Checks + 32 Pytest Unit Tests)
  2. Chế độ Menu Tương tác (`python run_master_demo.py`):
     Cho phép giảng viên / người dùng chọn chạy từng phần, khởi động FastAPI Server
     (`http://localhost:8000/api/docs`) hoặc mở ngay Giao diện Web Dashboard &
     Trình soi gói tin Wireshark Web trên trình duyệt.
===============================================================================
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
import webbrowser

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT_DIR)
sys.path.insert(0, os.path.join(ROOT_DIR, "backend"))
sys.path.insert(0, os.path.join(ROOT_DIR, "infra"))

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")


def print_header() -> None:
    print("\n" + "=" * 88)
    print("   SECTUNNEL v1.1 — NỀN TẢNG MẬT MÃ & BẢO MẬT MẠNG IPSEC (RFC 4301 / 4302 / 4303 / 7296)")
    print("   Kiến trúc 5 Tầng chuẩn Kỹ sư An toàn thông tin (Infra • Backend • Pipeline • Web • E1-E3)")
    print("=" * 88)


def run_step_1_infra() -> None:
    print("\n>>> [PHA 1/7] TỔNG HỢP 5 STACK HẠ TẦNG IaC & BIÊN DỊCH CẤU HÌNH 5 HÃNG (MULTI-VENDOR)...")
    from infra.app import build_app

    manifest = build_app().synth()
    for st_name, tpl in manifest["stacks"].items():
        print(f"  [✓] Stack: {st_name:<30} | {tpl['Description']}")
    print("  [✓] Đã xuất 5 cấu hình thiết bị tại: infra/cdk.out/multivendor_configs/")


def run_step_2_ikev2_and_pki() -> None:
    print("\n>>> [PHA 2/7] KIỂM CHỨNG BẮT TAY NHỊ PHÂN IKEv2, DH GROUP 14, ECDH P-256 & CHỨNG CHỈ X.509v3...")
    from pipeline.crypto_core.ikev2_wire_and_pki import (
        ECDHKeyExchange,
        IKEv2Const,
        IKEv2WirePacketCodec,
        X509PKIAuthenticator,
    )
    from pipeline.daemons.ike_negotiator.handler import IKENegotiatorDaemon

    neg = IKENegotiatorDaemon()
    tun = neg.negotiate_full_ikev2_tunnel("master-demo-tunnel", cipher_suite="aes-256-gcm")
    kh = tun["key_hierarchy"]
    print(f"  [✓] Bắt tay IKEv2 4 gói hoàn tất trong {tun['handshake_latency_ms']} ms")
    print(f"  [✓] SPI Initiator / Responder : 0x{kh.spi_i.hex().upper()} / 0x{kh.spi_r.hex().upper()}")
    print(f"  [✓] Hạt giống SKEYSEED (256b) : {kh.skeyseed.hex().upper()}")
    print(f"  [✓] Cặp Child SA SPI Out / In : {tun['spi_out']} / {tun['spi_in']}")

    pki = X509PKIAuthenticator(algo="ecdsa-p256")
    gw_priv, gw_cert, gw_der = pki.issue_gateway_certificate("Gateway-R1", "203.0.113.1")
    sig = pki.sign_ike_auth_octets(gw_priv, b"IKE_AUTH_SIGNED_OCTETS_2026")
    verified = pki.verify_ike_auth_signature(gw_der, sig, b"IKE_AUTH_SIGNED_OCTETS_2026")
    print(f"  [✓] Xác thực Chứng chỉ số X.509v3 PKI ({gw_cert.subject.rfc4514_string()}): {'HỢP LỆ 100%' if verified else 'LỖI'}")


def run_step_3_dataplane_and_pcap() -> None:
    print("\n>>> [PHA 3/7] CHU TRÌNH ĐÓNG GÓI & GIẢI MÃ DATA PLANE (ESP, AH ZERO-MUTABLE, NAT-T 4500 & PCAP)...")
    from pipeline.daemons.esp_processor.handler import ESPPacketProcessorDaemon

    for mode_desc, suite, proto, natt in [
        ("ESP Tunnel + AES-256-GCM (AEAD RFC 4106)", "aes-256-gcm", "esp", False),
        ("ESP Tunnel + ChaCha20-Poly1305 (AEAD RFC 7634)", "chacha20-poly1305", "esp", False),
        ("ESP Tunnel + NAT-Traversal (UDP 4500 - RFC 3948)", "aes-256-gcm", "esp", True),
        ("ESP Transport + AES-256-CBC + HMAC-SHA256", "aes-256-cbc-sha256", "esp", False),
        ("AH Tunnel (Proto 51 - Zero-Mutable IPv4 Header)", "aes-256-cbc-sha256", "ah", False),
    ]:
        proc = ESPPacketProcessorDaemon(cipher_suite=suite, mode="transport" if "Transport" in mode_desc else "tunnel", protocol_type=proto, nat_traversal=natt)
        res = proc.process_flow(payload_text="CONFIDENTIAL_SWIFT_PAYMENT_2026")
        print(
            f"  [✓] {mode_desc:<50} -> {res['verdict']} | "
            f"Gốc: {res['original_size']}B -> Wire: {res['wire_size']}B (+{res['overhead_bytes']}B)"
        )


def run_step_4_5_6_7_experiments() -> None:
    print("\n>>> [PHA 4/7] CHẠY THỰC NGHIỆM E1 (THROUGHPUT, BURST 5.000 GÓI & OVERHEAD)...")
    from scripts.test_e1_throughput import run_e1_experiment

    run_e1_experiment()

    print("\n>>> [PHA 5/7] CHẠY THỰC NGHIỆM E2 (MAKE-BEFORE-BREAK REKEY 0% LOSS & DPD RECONCILER)...")
    from scripts.test_e2_fault_recovery import run_e2_experiment

    run_e2_experiment()

    print("\n>>> [PHA 6/7] CHẠY THỰC NGHIỆM E3 (7 KỊCH BẢN TẤN CÔNG & ZERO-TRUST RBAC)...")
    from scripts.test_e3_security import run_e3_experiment

    run_e3_experiment()

    print("\n>>> [PHA 7/7] CHẠY KIỂM THỬ ĐẦU-CUỐI TOÀN HỆ THỐNG (38/38 E2E CHECKS)...")
    from scripts.e2e_dev import main as run_e2e

    try:
        run_e2e()
    except SystemExit as e:
        if e.code != 0:
            raise


def open_visual_dashboards() -> None:
    dash = os.path.join(ROOT_DIR, "ThuMuc_DuAn_IPSec", "Demo_IPSec_ICMP", "web_dashboard.html")
    pcap_view = os.path.join(ROOT_DIR, "ThuMuc_DuAn_IPSec", "Demo_IPSec_ICMP", "soi_goi_tin.html")
    for path in (dash, pcap_view):
        if os.path.exists(path):
            print(f"  [*] Đang mở giao diện trực quan trên trình duyệt: {path}")
            webbrowser.open(f"file://{os.path.abspath(path)}")


def interactive_menu() -> None:
    while True:
        print_header()
        print("CHỌN CHẾ ĐỘ CHẠY DEMO & THỰC NGHIỆM:")
        print("  [1] Chạy TỰ ĐỘNG TOÀN BỘ 7 Pha (Infra Synth + IKEv2/PKI + Data Plane + E1 + E2 + E3 + 38 E2E Checks)")
        print("  [2] Mở Giao diện Web Dashboard Tương tác & Trình Soi Gói Tin Wireshark Web (Trình duyệt)")
        print("  [3] Khởi động Backend Control Plane FastAPI Server tại http://localhost:8000/api/docs")
        print("  [4] Chạy Bộ 32 Unit Tests với Pytest (Backend + Crypto Core + Daemons + Infra)")
        print("  [5] Chạy Demo CLI Tương tác Gói tin ICMP & Tấn công (ThuMuc_DuAn_IPSec/Demo_IPSec_ICMP/run_demo.py)")
        print("  [0] Thoát")
        choice = input("\nNhập lựa chọn của bạn [0-5]: ").strip()

        if choice == "1":
            run_step_1_infra()
            run_step_2_ikev2_and_pki()
            run_step_3_dataplane_and_pcap()
            run_step_4_5_6_7_experiments()
            input("\nNhấn Enter để quay lại Menu...")
        elif choice == "2":
            open_visual_dashboards()
            time.sleep(1)
        elif choice == "3":
            print("\n[*] Đang khởi động FastAPI Server tại http://127.0.0.1:8000/ (Nhấn Ctrl+C để dừng)...")
            subprocess.run([sys.executable, os.path.join(ROOT_DIR, "start_web_demo.py")], cwd=ROOT_DIR)
        elif choice == "4":
            subprocess.run([sys.executable, "-m", "pytest", "-v"], cwd=ROOT_DIR)
            input("\nNhấn Enter để quay lại Menu...")
        elif choice == "5":
            demo_script = os.path.join(ROOT_DIR, "ThuMuc_DuAn_IPSec", "Demo_IPSec_ICMP", "run_demo.py")
            subprocess.run([sys.executable, demo_script, "--auto"], cwd=os.path.dirname(demo_script))
            input("\nNhấn Enter để quay lại Menu...")
        elif choice == "0":
            print("\n[OK] Cảm ơn bạn đã sử dụng nền tảng SecTunnel IPSec!")
            break


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SecTunnel IPSec Master Orchestrator")
    parser.add_argument("--auto", action="store_true", help="Chạy tự động toàn bộ 7 pha từ A-Z")
    args = parser.parse_args()

    if args.auto:
        print_header()
        run_step_1_infra()
        run_step_2_ikev2_and_pki()
        run_step_3_dataplane_and_pcap()
        run_step_4_5_6_7_experiments()
    else:
        interactive_menu()
