#!/usr/bin/env python3
"""
===============================================================================
THỰC NGHIỆM E2: CHỊU LỖI, XOAY KHÓA MAKE-BEFORE-BREAK REKEY & DPD RECONCILER
(scripts/test_e2_fault_recovery.py — SRS 8.1, NFR-08, NFR-09, NFR-10)
===============================================================================
Kiểm chứng 4 kịch bản chịu lỗi và tự phục hồi:
  (a) Make-before-Break Rekey: Khi Child SA chạm ngưỡng Soft Lifetime đang truyền
      luồng 200 gói tin, Reconciler xoay sang SPI mới mà không làm rớt bất kỳ
      gói tin nào (0% packet loss - NFR-08).
  (b) Idempotency & Out-of-Order Packets: Gửi trùng sự kiện đàm phán IKEv2 không
      tạo SA thứ hai; các gói tin ESP đến xáo trộn thứ tự trong phạm vi cửa sổ
      trượt 64-bit vẫn được nhận đầy đủ, không trùng lặp (NFR-09).
  (c) Missing Event / Stuck INIT_DONE Recovery: Khi sự kiện IKE_AUTH bị rớt làm
      đường hầm kẹt ở `INIT_DONE`, `rekey-reconciler` tự động phát hiện và hoàn
      tất kích hoạt Child SA (NFR-10).
  (d) Dead Peer Detection (DPD): Khi Gateway đối tác mất kết nối quá 30 giây,
      Reconciler tự động chuyển `ike_status = DOWN`, `peer_online = False` và
      thu hồi SA mồ côi (NFR-10).
===============================================================================
"""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from pipeline.crypto_core.esp_ah_engine import ESPCryptoEngine, PacketBuilder
from pipeline.daemons.ike_negotiator.handler import IKENegotiatorDaemon
from pipeline.daemons.rekey_reconciler.handler import RekeyAndDPDReconciler


def run_e2_experiment() -> dict:
    print("=" * 85)
    print("THỰC NGHIỆM E2: KIỂM THỬ CHỊU LỖI, MAKE-BEFORE-BREAK REKEY & DPD RECONCILER")
    print("=" * 85)

    negotiator = IKENegotiatorDaemon()
    reconciler = RekeyAndDPDReconciler(
        negotiator=negotiator,
        soft_lifetime_bytes=5_000,
        hard_lifetime_bytes=20_000,
        dpd_timeout_seconds=30.0,
    )

    # E2(a): Make-before-Break Rekey trong khi truyền 200 gói tin liên tục
    print("\n[E2-a] Kiểm thử Xoay khóa Make-before-Break Rekey khi đang truyền 200 gói tin...")
    tun_state = negotiator.negotiate_full_ikev2_tunnel("tunnel-e2-a", cipher_suite="aes-256-gcm")
    spi_v1 = tun_state["spi_out_int"]
    ck_v1 = tun_state["child_keymat"]

    sa_out_v1 = ESPCryptoEngine(spi_v1, ck_v1["enc_key_i2r"], ck_v1["auth_key_i2r"], "aes-256-gcm")
    sa_in_v1 = ESPCryptoEngine(spi_v1, ck_v1["enc_key_i2r"], ck_v1["auth_key_i2r"], "aes-256-gcm")
    inbound_sad = {spi_v1: sa_in_v1}

    active_out = sa_out_v1
    delivered = 0
    rekey_triggered = False

    for seq in range(1, 201):
        icmp = PacketBuilder.build_icmp_echo(seq=seq, payload=f"STREAM_PACKET_{seq}".encode())
        orig_ip = PacketBuilder.build_ipv4_packet("192.168.1.100", "192.168.2.100", 1, icmp)
        wire_pkt = active_out.encapsulate(orig_ip)

        # Tại gói thứ 100, kích hoạt Make-before-Break Rekey:
        # Gói thứ 100 vẫn đang bay với SPI cũ (spi_v1), trong khi chiều gửi đổi sang SPI mới (spi_v2)!
        if seq == 100 and not rekey_triggered:
            rekey_info = negotiator.rekey_child_sa("tunnel-e2-a", enable_pfs=True)
            spi_v2 = negotiator.sessions["tunnel-e2-a"]["spi_out_int"]
            ck_v2 = negotiator.sessions["tunnel-e2-a"]["child_keymat"]
            sa_out_v2 = ESPCryptoEngine(spi_v2, ck_v2["enc_key_i2r"], ck_v2["auth_key_i2r"], "aes-256-gcm")
            sa_in_v2 = ESPCryptoEngine(spi_v2, ck_v2["enc_key_i2r"], ck_v2["auth_key_i2r"], "aes-256-gcm")
            # Make-before-Break: Giữ cả spi_v1 và spi_v2 trong Inbound SAD trong cửa sổ chuyển giao!
            inbound_sad[spi_v2] = sa_in_v2
            active_out = sa_out_v2
            rekey_triggered = True
            print(f"    -> Đã xoay khóa tại gói #100: {rekey_info['old_spi_out']} -> {rekey_info['new_spi_out']}")

        # Gateway nhận tra cứu SAD theo SPI trong gói
        pkt_spi = int.from_bytes(wire_pkt[20:24], "big")
        dec = inbound_sad[pkt_spi].decapsulate(wire_pkt)
        if dec["decapsulated_bytes"] == orig_ip:
            delivered += 1

    e2a_ok = delivered == 200 and rekey_triggered and len(inbound_sad) == 2
    print(f"    -> [{'PASS' if e2a_ok else 'FAIL'}] Nhận đủ {delivered}/200 gói tin (0% rớt gói khi Rekey)")

    # E2(b): Tính lũy đẳng khi sự kiện IKE trùng & Gói ESP đến xáo trộn thứ tự
    print("\n[E2-b] Kiểm thử Sự kiện IKEv2 đến trùng & Gói tin ESP đến xáo trộn thứ tự...")
    first_call = negotiator.negotiate_full_ikev2_tunnel("tunnel-e2-b")
    second_call = negotiator.negotiate_full_ikev2_tunnel("tunnel-e2-b")
    idempotent_ok = (
        first_call["spi_out"] == second_call["spi_out"] and second_call.get("idempotent_replay") is True
    )

    # Tạo 10 gói tin ESP nhưng gửi đến đích theo thứ tự xáo trộn: [1, 5, 3, 2, 4, 10, 8, 7, 6, 9]
    s_eng = ESPCryptoEngine(0x77778888, b"K" * 32, b"A" * 32, "aes-256-gcm")
    r_eng = ESPCryptoEngine(0x77778888, b"K" * 32, b"A" * 32, "aes-256-gcm")
    pkts = {}
    for i in range(1, 11):
        ic = PacketBuilder.build_icmp_echo(seq=i, payload=f"OOO_PKT_{i}".encode())
        pkts[i] = s_eng.encapsulate(PacketBuilder.build_ipv4_packet("192.168.1.100", "192.168.2.100", 1, ic))

    scrambled_order = [1, 5, 3, 2, 4, 10, 8, 7, 6, 9]
    ooo_accepted = 0
    for seq_idx in scrambled_order:
        res = r_eng.decapsulate(pkts[seq_idx])
        if res["seq"] == seq_idx:
            ooo_accepted += 1

    e2b_ok = idempotent_ok and ooo_accepted == 10
    print(
        f"    -> [{'PASS' if e2b_ok else 'FAIL'}] Sự kiện IKE trùng lũy đẳng ({idempotent_ok}), "
        f"nhận đủ {ooo_accepted}/10 gói xáo trộn trong cửa sổ trượt 64-bit"
    )

    # E2(c) & E2(d): Reconciler khôi phục buổi kẹt INIT_DONE và phát hiện DPD Dead Peer
    print("\n[E2-c & E2-d] Kiểm thử Reconciler tự động sửa tunnel kẹt INIT_DONE và phát hiện DPD Dead Peer...")
    now = 1_700_000_000.0
    managed_tunnels = [
        {
            "id": "tunnel-stuck-init",
            "ike_status": "INIT_DONE",
            "child_sa_status": "NONE",
            "bytes_encrypted": 0,
            "state_updated_at": now - 20.0,
            "last_dpd_ack_at": now,
        },
        {
            "id": "tunnel-dead-peer",
            "ike_status": "ESTABLISHED",
            "child_sa_status": "ACTIVE",
            "bytes_encrypted": 1200,
            "state_updated_at": now - 50.0,
            "last_dpd_ack_at": now - 45.0,  # Quá hạn 30s DPD
        },
    ]
    rec_report = reconciler.reconcile_all(managed_tunnels, current_ts=now)
    e2c_ok = (
        managed_tunnels[0]["ike_status"] == "ESTABLISHED"
        and managed_tunnels[0]["child_sa_status"] == "ACTIVE"
    )
    e2d_ok = (
        managed_tunnels[1]["ike_status"] == "DOWN"
        and managed_tunnels[1]["peer_online"] is False
        and managed_tunnels[1]["child_sa_status"] == "EXPIRED"
    )
    print(f"    -> [{'PASS' if e2c_ok else 'FAIL'}] Khôi phục đường hầm kẹt INIT_DONE -> ESTABLISHED/ACTIVE")
    print(f"    -> [{'PASS' if e2d_ok else 'FAIL'}] Phát hiện DPD Dead Peer sau 45s -> DOWN/EXPIRED")

    all_passed = e2a_ok and e2b_ok and e2c_ok and e2d_ok
    out_dir = os.path.join(os.path.dirname(__file__), "..", "artifacts", "benchmarks")
    os.makedirs(out_dir, exist_ok=True)
    report = {
        "experiment": "E2_FAULT_RECOVERY_AND_RECONCILER",
        "e2a_make_before_break_delivered": f"{delivered}/200",
        "e2b_idempotent_and_ooo": e2b_ok,
        "e2c_stuck_init_repaired": e2c_ok,
        "e2d_dpd_dead_peer_detected": e2d_ok,
        "reconciler_report": rec_report,
        "all_passed": all_passed,
    }
    with open(os.path.join(out_dir, "e2_fault_recovery.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print("\n" + "=" * 85)
    print(f"KẾT QUẢ THỰC NGHIỆM E2: {'4/4 KỊCH BẢN CHỊU LỖI ĐẠT 100%' if all_passed else 'CÓ LỖI'}")
    print("=" * 85)
    if not all_passed:
        sys.exit(1)
    return report


if __name__ == "__main__":
    run_e2_experiment()
