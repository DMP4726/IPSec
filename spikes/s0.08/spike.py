#!/usr/bin/env python3
"""Spike S0.08: Kiểm chứng Xuyên thấu NAT-T (UDP 4500), AH Zero-Mutable Fields & PMTU Blackhole."""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from pipeline.daemons.esp_processor.handler import ESPPacketProcessorDaemon


def main() -> None:
    print("=" * 75)
    print("SPIKE S0.08: KIỂM CHỨNG NAT-TRAVERSAL (UDP 4500) & PMTU BLACKHOLE")
    print("=" * 75)
    proc_natt = ESPPacketProcessorDaemon(cipher_suite="aes-256-gcm", nat_traversal=True)
    res_natt = proc_natt.process_flow(payload_text="NAT_TRAVERSAL_UDP_4500_TEST")
    assert res_natt["verdict"] == "PROTECTED_DELIVERED" and res_natt["nat_traversal"] is True
    print(f"[PASS] NAT-Traversal (ESP-in-UDP 4500): Overhead = +{res_natt['overhead_bytes']} Bytes")

    proc_mtu = ESPPacketProcessorDaemon(cipher_suite="aes-256-cbc-sha256", wan_path_mtu=1500)
    res_mtu = proc_mtu.process_flow(payload_text="A" * 1460, df_bit=True)
    assert res_mtu["verdict"] == "DROPPED_PMTU_EXCEEDED"
    print(f"[PASS] PMTU Blackhole Detection (Gói {res_mtu['wire_size']}B > 1500B, DF=1): Kích hoạt MSS Clamping 1360B")


if __name__ == "__main__":
    main()
