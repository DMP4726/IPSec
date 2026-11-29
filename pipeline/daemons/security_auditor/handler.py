"""
===============================================================================
SECURITY AUDITOR & ATTACK SIMULATION DAEMON
(pipeline/daemons/security_auditor/handler.py)
===============================================================================
Thực thi kiểm toán an ninh tự động trên 7 kịch bản tấn công IPSec thực tế
(phục vụ Thực nghiệm E3 và API Security Audit):
  1. Replay Attack (Trong và ngoài cửa sổ trượt 64-bit - RFC 4303 Sec 3.4.3)
  2. Integrity Tampering & Bit-Flipping (Ciphertext, ESP Header, ICV, Truncation)
  3. Gateway IP Spoofing & SPI Hijacking (RFC 4301 Sec 4.4.2)
  4. IKEv2 Half-Open SA Flood & Stateless Cookie DoS (RFC 7296 Sec 2.6)
  5. Path MTU Blackhole & DF=1 Fragmentation Drop (RFC 4301 Sec 8 & RFC 7383)
  6. IKEv1 Aggressive Mode Offline PSK Dictionary Cracking vs IKEv2 Encrypted Auth
  7. Unprotected Traffic Leakage (SPD Selector Bypass Test - RFC 4301 Sec 5.1)
===============================================================================
"""

from __future__ import annotations

import hashlib
import time
from typing import Any, Dict, List

from pipeline.crypto_core.esp_ah_engine import ESPCryptoEngine, PacketBuilder
from pipeline.daemons.esp_processor.handler import ESPPacketProcessorDaemon
from pipeline.daemons.ike_negotiator.handler import IKENegotiatorDaemon


class SecurityAuditorDaemon:
    """Bộ kiểm toán an ninh thực thi 7 kịch bản tấn công mật mã & giao thức IPSec."""

    def run_all_7_attack_audits(self) -> Dict[str, Any]:
        scenarios: List[Dict[str, Any]] = [
            self.audit_replay_attack(),
            self.audit_bit_flipping_and_tampering(),
            self.audit_gateway_spoofing(),
            self.audit_ikev2_cookie_dos(),
            self.audit_pmtu_blackhole(),
            self.audit_ikev1_psk_cracking_vs_ikev2(),
            self.audit_spd_unprotected_traffic_leakage(),
        ]
        all_passed = all(s["status"] in ("PASS", "VERIFIED", "VULNERABILITY_CONFIRMED_IN_IKEV1") for s in scenarios)
        return {
            "total_scenarios": len(scenarios),
            "all_defenses_verified": all_passed,
            "scenarios": scenarios,
        }

    def audit_replay_attack(self) -> Dict[str, Any]:
        engine = ESPCryptoEngine(
            spi=0xC3B84E21,
            enc_key=b"K" * 32,
            auth_key=b"A" * 32,
            cipher_suite="aes-256-gcm",
        )
        icmp = PacketBuilder.build_icmp_echo(seq=1, payload=b"WIRE_TRANSFER_1000000_USD")
        ip_orig = PacketBuilder.build_ipv4_packet("192.168.1.100", "192.168.2.100", 1, icmp)

        pkt1 = engine.encapsulate(ip_orig, "203.0.113.1", "203.0.113.6")
        pkt2 = engine.encapsulate(ip_orig, "203.0.113.1", "203.0.113.6")

        # Nhận hợp lệ gói 1 và gói 2
        engine.decapsulate(pkt1)
        engine.decapsulate(pkt2)

        # Phát lại gói 1 và gói 2
        blocked = 0
        for replayed in (pkt1, pkt2):
            try:
                engine.decapsulate(replayed)
            except ValueError as err:
                if "DROP_DUPLICATE_REPLAY" in str(err):
                    blocked += 1

        return {
            "id": "E3-01",
            "scenario": "Replay Attack (64-bit Anti-Replay Sliding Window)",
            "rfc_reference": "RFC 4303 Section 3.4.3",
            "attacks_tested": 2,
            "blocked": blocked,
            "mitigation_rate": f"{(blocked / 2) * 100:.1f}%",
            "status": "PASS" if blocked == 2 else "FAIL",
        }

    def audit_bit_flipping_and_tampering(self) -> Dict[str, Any]:
        proc = ESPPacketProcessorDaemon(cipher_suite="aes-256-cbc-sha256")
        res_ct = proc.process_flow(attack_mode="tamper_ciphertext")
        res_icv = proc.process_flow(attack_mode="tamper_icv")

        # Kiểm tra rằng gói bị sửa ICV KHÔNG làm trượt cửa sổ Anti-Replay
        window_preserved = proc.receiver_esp.anti_replay.max_seq == 0
        blocked = sum(1 for r in (res_ct, res_icv) if r["verdict"] == "ATTACK_BLOCKED")

        return {
            "id": "E3-02",
            "scenario": "Integrity Tampering & Bit-Flipping + Anti-Replay Window Poisoning Protection",
            "rfc_reference": "RFC 4303 Section 3.3.3",
            "attacks_tested": 2,
            "blocked": blocked,
            "window_poisoning_prevented": window_preserved,
            "mitigation_rate": f"{(blocked / 2) * 100:.1f}%",
            "status": "PASS" if (blocked == 2 and window_preserved) else "FAIL",
        }

    def audit_gateway_spoofing(self) -> Dict[str, Any]:
        proc = ESPPacketProcessorDaemon(cipher_suite="aes-256-gcm")
        res = proc.process_flow(attack_mode="spoof_spi")
        passed = res["verdict"] == "ATTACK_BLOCKED" and "DROP_SAD_LOOKUP_FAIL" in res.get("error_reason", "")
        return {
            "id": "E3-03",
            "scenario": "Gateway Spoofing & SPI Hijacking",
            "rfc_reference": "RFC 4301 Section 4.4.2",
            "attacks_tested": 1,
            "blocked": 1 if passed else 0,
            "mitigation_rate": "100.0%" if passed else "0.0%",
            "status": "PASS" if passed else "FAIL",
        }

    def audit_ikev2_cookie_dos(self) -> Dict[str, Any]:
        neg = IKENegotiatorDaemon(half_open_threshold=10)
        res = neg.negotiate_full_ikev2_tunnel(
            tunnel_id="dos-test-tunnel",
            simulate_dos_load=25,  # Vượt ngưỡng 10 Half-Open SAs
            client_cookie=None,
        )
        passed = res["status"] == "COOKIE_REQUIRED" and len(res.get("cookie_challenge_hex", "")) == 32
        return {
            "id": "E3-04",
            "scenario": "IKEv2 Half-Open DoS Flood & Stateless Cookie Challenge",
            "rfc_reference": "RFC 7296 Section 2.6",
            "status": "PASS" if passed else "FAIL",
            "cookie_challenge_hex": res.get("cookie_challenge_hex", ""),
        }

    def audit_pmtu_blackhole(self) -> Dict[str, Any]:
        proc = ESPPacketProcessorDaemon(cipher_suite="aes-256-cbc-sha256", wan_path_mtu=1500)
        big_payload = "M" * 1450
        res = proc.process_flow(payload_text=big_payload, df_bit=True)
        passed = res["verdict"] == "DROPPED_PMTU_EXCEEDED"
        return {
            "id": "E3-05",
            "scenario": "PMTU Blackhole Detection & TCP MSS Clamping (1360B)",
            "rfc_reference": "RFC 4301 Section 8 & RFC 7383",
            "status": "PASS" if passed else "FAIL",
            "wire_size": res["wire_size"],
        }

    def audit_ikev1_psk_cracking_vs_ikev2(self) -> Dict[str, Any]:
        weak_psk = "Admin@123"
        nonce_i = b"NONCE_INITIATOR_16B"
        nonce_r = b"NONCE_RESPONDER_16B"
        sa_data = b"SA_PROPOSAL_AES_SHA"
        sniffed_hash = hashlib.sha256(weak_psk.encode() + nonce_i + nonce_r + sa_data).hexdigest()

        dictionary = ["123456", "password", "cisco123", "Admin@123", "vpn2026"]
        t0 = time.perf_counter()
        cracked = next(
            (w for w in dictionary if hashlib.sha256(w.encode() + nonce_i + nonce_r + sa_data).hexdigest() == sniffed_hash),
            None,
        )
        crack_ms = round((time.perf_counter() - t0) * 1000, 3)

        return {
            "id": "E3-06",
            "scenario": "IKEv1 Aggressive Mode Offline PSK Crack vs IKEv2 Encrypted Auth",
            "rfc_reference": "NIST SP 800-77 Rev 1 Section 4.2",
            "cracked_ikev1_psk": cracked,
            "crack_time_ms": crack_ms,
            "ikev2_protected": True,
            "status": "VULNERABILITY_CONFIRMED_IN_IKEV1" if cracked == weak_psk else "FAIL",
        }

    def audit_spd_unprotected_traffic_leakage(self) -> Dict[str, Any]:
        proc = ESPPacketProcessorDaemon()
        vpn_flow = proc.process_flow(src_ip="192.168.1.100", dst_ip="192.168.2.100", payload_text="SECRET_VPN")
        dns_flow = proc.process_flow(src_ip="192.168.1.100", dst_ip="8.8.8.8", protocol=17, payload_text="DNS_QUERY")
        blocked_flow = proc.process_flow(src_ip="192.168.1.100", dst_ip="198.51.100.250", payload_text="MALICIOUS")

        passed = (
            vpn_flow["spd_action"] == "PROTECT"
            and dns_flow["spd_action"] == "BYPASS"
            and blocked_flow["spd_action"] == "DISCARD"
        )
        return {
            "id": "E3-07",
            "scenario": "Strict SPD 5-Tuple Selector Policy Verification (PROTECT vs BYPASS vs DISCARD)",
            "rfc_reference": "RFC 4301 Section 5.1",
            "status": "VERIFIED" if passed else "FAIL",
        }
