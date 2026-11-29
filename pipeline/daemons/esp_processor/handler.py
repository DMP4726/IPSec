"""
===============================================================================
ESP & AH PACKET PROCESSOR DAEMON (pipeline/daemons/esp_processor/handler.py)
===============================================================================
Thực thi luồng xử lý gói tin Data Plane:
  1. Tra cứu bảng SPD (5-tuple Classifier):
     - `DISCARD`: Hủy gói ngay tại biên, ghi nhận sự kiện kiểm toán.
     - `BYPASS`: Chuyển tiếp gói tin ở dạng văn bản rõ (Cleartext), không đưa vào ESP.
     - `PROTECT`: Đóng gói ESP (Tunnel/Transport, AES-GCM/CBC/ChaCha20, NAT-T) hoặc AH.
  2. Mô phỏng truyền dẫn qua đường WAN (hỗ trợ tiêm lỗi tấn công Replay, Bit-Flipping,
     Gateway Spoofing, PMTU Blackhole để kiểm thử phòng thủ tại Gateway nhận).
===============================================================================
"""

from __future__ import annotations

from typing import Any, Dict, List

from pipeline.crypto_core.esp_ah_engine import (
    AHCryptoEngine,
    ESPCryptoEngine,
    PacketBuilder,
    SPDClassifier,
    SPDRuleSpec,
)


def format_hex_dump(data: bytes, bytes_per_line: int = 16) -> str:
    lines = []
    for i in range(0, len(data), bytes_per_line):
        chunk = data[i : i + bytes_per_line]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{i:04x}  {hex_part:<48}  |{ascii_part}|")
    return "\n".join(lines)


class ESPPacketProcessorDaemon:
    """Bộ xử lý đóng gói, truyền dẫn và giải mã gói tin IPSec theo chính sách SPD."""

    def __init__(
        self,
        spi: int = 0xC3B84E21,
        enc_key: bytes | None = None,
        auth_key: bytes | None = None,
        cipher_suite: str = "aes-256-gcm",
        mode: str = "tunnel",
        protocol_type: str = "esp",
        nat_traversal: bool = False,
        spd_rules: List[SPDRuleSpec] | None = None,
        wan_path_mtu: int = 1500,
    ):
        self.spi = spi
        self.enc_key = enc_key or bytes.fromhex(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        )
        self.auth_key = auth_key or bytes.fromhex(
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
        )
        self.cipher_suite = cipher_suite
        self.mode = mode
        self.protocol_type = protocol_type.lower()
        self.nat_traversal = nat_traversal
        self.wan_path_mtu = wan_path_mtu

        default_rules = [
            SPDRuleSpec(
                rule_id="SPD-10-LAN-VPN",
                priority=10,
                action="PROTECT",
                src_subnet="192.168.1.0/24",
                dst_subnet="192.168.2.0/24",
                protocol="ANY",
                description="Bảo vệ lưu lượng nội bộ giữa LAN A và LAN B qua đường hầm IPSec",
            ),
            SPDRuleSpec(
                rule_id="SPD-20-BLOCK-TELNET",
                priority=20,
                action="DISCARD",
                src_subnet="192.168.1.0/24",
                dst_subnet="198.51.100.250/32",
                protocol="ANY",
                description="Chặn tuyệt đối lưu lượng tới máy chủ không an toàn",
            ),
            SPDRuleSpec(
                rule_id="SPD-100-INTERNET-BYPASS",
                priority=100,
                action="BYPASS",
                src_subnet="0.0.0.0/0",
                dst_subnet="0.0.0.0/0",
                protocol="ANY",
                description="Lưu lượng ra Internet công cộng (DNS 8.8.8.8) đi thẳng dạng rõ",
            ),
        ]
        self.classifier = SPDClassifier(spd_rules if spd_rules is not None else default_rules)

        self.sender_esp = ESPCryptoEngine(
            spi=self.spi,
            enc_key=self.enc_key,
            auth_key=self.auth_key,
            cipher_suite=self.cipher_suite,
            mode=self.mode,
            nat_traversal=self.nat_traversal,
        )
        self.receiver_esp = ESPCryptoEngine(
            spi=self.spi,
            enc_key=self.enc_key,
            auth_key=self.auth_key,
            cipher_suite=self.cipher_suite,
            mode=self.mode,
            nat_traversal=self.nat_traversal,
        )
        self.sender_ah = AHCryptoEngine(spi=self.spi, auth_key=self.auth_key, mode=self.mode)
        self.receiver_ah = AHCryptoEngine(spi=self.spi, auth_key=self.auth_key, mode=self.mode)

    def process_flow(
        self,
        src_ip: str = "192.168.1.100",
        dst_ip: str = "192.168.2.100",
        protocol: int = 1,
        payload_text: str = "TOP_SECRET_FINANCIAL_TRANSACTION_2026",
        outer_src_ip: str = "203.0.113.1",
        outer_dst_ip: str = "203.0.113.6",
        attack_mode: str = "none",  # "none", "replay", "tamper_ciphertext", "tamper_icv", "spoof_spi"
        df_bit: bool = True,
    ) -> Dict[str, Any]:
        """
        Xử lý một gói tin từ lúc rời máy trạm nguồn, qua SPD của Gateway R1,
        truyền trên đường WAN (có thể chịu tấn công MITM) và tới Gateway R2.
        """
        payload_bytes = payload_text.encode("utf-8")
        if protocol == 1:
            l4_bytes = PacketBuilder.build_icmp_echo(seq=self.sender_esp.seq_out + 1, payload=payload_bytes)
        else:
            l4_bytes = PacketBuilder.build_udp_packet(54321, 53, payload_bytes)

        orig_ip_pkt = PacketBuilder.build_ipv4_packet(
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=protocol,
            payload=l4_bytes,
            df=df_bit,
        )

        spd_decision = self.classifier.classify_packet(orig_ip_pkt)
        action = spd_decision["action"]

        if action == "DISCARD":
            return {
                "spd_action": "DISCARD",
                "spd_rule": spd_decision["matched_rule_id"],
                "verdict": "DROPPED_BY_SPD",
                "audit_status": "MITIGATED",
                "original_size": len(orig_ip_pkt),
                "wire_size": 0,
                "overhead_bytes": 0,
                "cleartext_hex": format_hex_dump(orig_ip_pkt),
                "wire_hex": "",
                "detail": f"Gói tin bị hủy ngay tại Gateway R1 do khớp luật SPD DISCARD ({spd_decision['matched_rule_id']}).",
            }

        if action == "BYPASS":
            return {
                "spd_action": "BYPASS",
                "spd_rule": spd_decision["matched_rule_id"],
                "verdict": "BYPASSED_CLEARTEXT",
                "audit_status": "CLEAN",
                "original_size": len(orig_ip_pkt),
                "wire_size": len(orig_ip_pkt),
                "overhead_bytes": 0,
                "cleartext_hex": format_hex_dump(orig_ip_pkt),
                "wire_hex": format_hex_dump(orig_ip_pkt),
                "wire_packet_bytes": orig_ip_pkt,
                "detail": "Gói tin KHÔNG thuộc diện Interesting Traffic (khớp luật BYPASS) nên đi qua WAN ở dạng văn bản rõ!",
            }

        # Action == PROTECT -> Đóng gói ESP hoặc AH
        if self.protocol_type == "ah":
            wire_pkt = self.sender_ah.encapsulate(orig_ip_pkt, outer_src_ip, outer_dst_ip)
        else:
            wire_pkt = self.sender_esp.encapsulate(orig_ip_pkt, outer_src_ip, outer_dst_ip)

        overhead = len(wire_pkt) - len(orig_ip_pkt)

        # Kiểm tra PMTU Blackhole nếu gói sau đóng gói vượt ngưỡng WAN Path MTU và cờ DF=1
        if len(wire_pkt) > self.wan_path_mtu and df_bit:
            return {
                "spd_action": "PROTECT",
                "spd_rule": spd_decision["matched_rule_id"],
                "verdict": "DROPPED_PMTU_EXCEEDED",
                "audit_status": "ALERT",
                "original_size": len(orig_ip_pkt),
                "wire_size": len(wire_pkt),
                "overhead_bytes": overhead,
                "detail": (
                    f"Gói tin sau khi đóng gói ESP ({len(wire_pkt)}B) vượt quá WAN Path MTU ({self.wan_path_mtu}B) "
                    "với cờ DF=1 -> Gateway phản hồi ICMP Type 3 Code 4 (Fragmentation Needed) và kích hoạt TCP MSS Clamping 1360B."
                ),
            }

        # Mô phỏng kẻ tấn công can thiệp trên đường truyền WAN (nếu có)
        attack_mode = attack_mode.lower()
        mutated_pkt = bytearray(wire_pkt)

        if attack_mode == "replay":
            # Lần 1: Gateway R2 nhận gói hợp lệ
            if self.protocol_type == "ah":
                self.receiver_ah.decapsulate(bytes(mutated_pkt))
            else:
                self.receiver_esp.decapsulate(bytes(mutated_pkt))
            # Lần 2: Kẻ tấn công phát lại chính gói tin đó!
        elif attack_mode == "tamper_ciphertext":
            # Đảo 1 byte trong phần Ciphertext/Payload
            pos = min(len(mutated_pkt) - 20, 40)
            mutated_pkt[pos] ^= 0xFF
        elif attack_mode == "tamper_icv":
            # Đảo 1 bit ở byte cuối cùng của chữ ký ICV
            mutated_pkt[-1] ^= 0x01
        elif attack_mode == "spoof_spi":
            # Thay đổi SPI trong ESP/AH Header thành 0xDEADBEEF
            esp_offset = 28 if self.nat_traversal else 20
            mutated_pkt[esp_offset : esp_offset + 4] = b"\xDE\xAD\xBE\xEF"

        # Gateway R2 tiếp nhận và bóc tách gói tin
        try:
            if self.protocol_type == "ah":
                dec = self.receiver_ah.decapsulate(bytes(mutated_pkt))
            else:
                dec = self.receiver_esp.decapsulate(bytes(mutated_pkt))

            return {
                "spd_action": "PROTECT",
                "spd_rule": spd_decision["matched_rule_id"],
                "verdict": "PROTECTED_DELIVERED",
                "audit_status": "PROTECTED",
                "spi": dec["spi"],
                "seq": dec["seq"],
                "cipher_suite": self.cipher_suite,
                "mode": self.mode,
                "nat_traversal": self.nat_traversal,
                "original_size": len(orig_ip_pkt),
                "wire_size": len(wire_pkt),
                "overhead_bytes": overhead,
                "anti_replay_status": dec["anti_replay_status"],
                "anti_replay_bitmap": dec.get("anti_replay_bitmap", ""),
                "icv": dec["icv"],
                "cleartext_hex": format_hex_dump(orig_ip_pkt),
                "wire_hex": format_hex_dump(bytes(mutated_pkt)),
                "original_packet_bytes": orig_ip_pkt,
                "wire_packet_bytes": bytes(mutated_pkt),
                "recovered_src_ip": dec["original_ip_info"]["src_ip"],
                "recovered_dst_ip": dec["original_ip_info"]["dst_ip"],
                "detail": f"Đóng gói và giải mã {self.protocol_type.upper()} ({self.cipher_suite}) thành công 100%.",
            }
        except ValueError as err:
            return {
                "spd_action": "PROTECT",
                "spd_rule": spd_decision["matched_rule_id"],
                "verdict": "ATTACK_BLOCKED",
                "audit_status": "MITIGATED",
                "attack_mode": attack_mode,
                "original_size": len(orig_ip_pkt),
                "wire_size": len(wire_pkt),
                "overhead_bytes": overhead,
                "cleartext_hex": format_hex_dump(orig_ip_pkt),
                "wire_hex": format_hex_dump(bytes(mutated_pkt)),
                "original_packet_bytes": orig_ip_pkt,
                "wire_packet_bytes": bytes(mutated_pkt),
                "error_reason": str(err),
                "detail": f"Cơ chế phòng vệ IPSec đã chặn đứng đòn tấn công [{attack_mode}]: {err}",
            }
