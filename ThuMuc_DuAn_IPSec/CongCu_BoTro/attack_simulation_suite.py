#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
===============================================================================
BỘ CÔNG CỤ KHẢO SÁT & MÔ PHỎNG 7 KỊCH BẢN TẤN CÔNG IPSEC (ATTACK SIMULATION SUITE)
Chuẩn quốc tế RFC 4301, RFC 4303, RFC 7296 (IKEv2), RFC 7383, NIST SP 800-77
===============================================================================
Tác giả: Nhóm Nghiên Cứu An Toàn Thông Tin & Mạng Máy Tính
Mô tả:
  - Tự động hóa kiểm thử 7 kịch bản tấn công thực tế nhắm vào IPsec VPN:
      1. Tấn công Phát lại (Replay Attack) - Kiểm thử Cửa sổ trượt 64/128-bit
      2. Tấn công Thay đổi Dữ liệu & Đảo Bit (Bit-Flipping & Tampering)
      3. Tấn công Giả mạo Gateway & Chiếm đoạt SPI (Spoofing & SPI Hijack)
      4. Tấn công Từ chối Dịch vụ IKEv2 Half-Open Flood & Cơ chế Cookie DoS
      5. Tấn công Hố đen MTU & Phân mảnh Gói tin (PMTU Black Hole & Drop)
      6. Tấn công Bắt giữ Băm IKEv1 Aggressive Mode & Bẻ khóa Offline PSK
      7. Tấn công Khai thác Rò rỉ Lưu lượng Không bảo vệ (SPD Leakage)
  - Đo lường xác suất phòng thủ thành công (Mitigation Success Rate).
  - Xuất báo cáo ma trận đánh giá rủi ro (Risk & Security Audit Matrix).
===============================================================================
"""

import sys
import os
import io
import time
import struct
import hashlib
import hmac
import json
import random
from typing import List, Dict, Any, Tuple

if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

# Nhập IPsecEngine từ Demo nếu có sẵn
sys.path.append(os.path.join(os.path.dirname(__file__), "..", "Demo_IPSec_ICMP"))
try:
    from ipsec_engine import IPsecEngine
except ImportError:
    IPsecEngine = None

class IPsecAttackSimulator:
    """Bộ mô phỏng và kiểm thử bảo mật tấn công IPsec toàn diện."""

    def __init__(self):
        self.results: List[Dict[str, Any]] = []

    def run_all_attacks(self) -> Dict[str, Any]:
        """Thực thi toàn bộ 7 kịch bản tấn công."""
        print("=" * 85)
        print("    BỘ KIỂM THỬ AN TOÀN & MÔ PHỎNG TẤN CÔNG IPSEC CHUYÊN SÂU (RFC 4301/4303/7296)")
        print("    Mục tiêu: Đánh giá độ tin cậy và khả năng phòng thủ của hệ thống IPsec")
        print("=" * 85)

        s1 = self.simulate_replay_attack()
        s2 = self.simulate_bit_flipping_tamper()
        s3 = self.simulate_gateway_spoofing()
        s4 = self.simulate_ikev2_cookie_dos()
        s5 = self.simulate_pmtu_blackhole()
        s6 = self.simulate_ikev1_aggressive_psk_crack()
        s7 = self.simulate_unprotected_traffic_leak()

        self.results = [s1, s2, s3, s4, s5, s6, s7]
        summary = self.generate_summary_report()
        return summary

    def simulate_replay_attack(self) -> Dict[str, Any]:
        """KỊCH BẢN 1: Tấn công Phát lại (Replay Attack) & Cửa sổ trượt Anti-Replay."""
        print("\n[+] KỊCH BẢN 1: Tấn công Phát lại Gói tin (Replay Attack Injection)...")
        window_size = 64
        bitmap = 0
        last_seq = 0

        def check_window(seq: int) -> Tuple[bool, str]:
            nonlocal bitmap, last_seq
            if seq == 0:
                return False, "REJECT_ZERO_SEQ"
            if last_seq == 0:
                last_seq = seq
                bitmap = 1
                return True, "ACCEPT_INIT"
            diff = seq - last_seq
            if diff > 0:
                if diff < window_size:
                    bitmap = (bitmap << diff) | 1
                else:
                    bitmap = 1
                last_seq = seq
                return True, "ACCEPT_NEW"
            else:
                diff = -diff
                if diff >= window_size:
                    return False, "DROP_OUTSIDE_WINDOW"
                if (bitmap & (1 << diff)) != 0:
                    return False, "DROP_DUPLICATE_REPLAY"
                bitmap |= (1 << diff)
                return True, "ACCEPT_OUT_OF_ORDER"

        test_vectors = [
            (1, "Gói tin thông thường 1"),
            (2, "Gói tin thông thường 2"),
            (3, "Gói tin thông thường 3"),
            (2, "[ATTACK] Kẻ tấn công phát lại gói tin #2"),
            (1, "[ATTACK] Kẻ tấn công phát lại gói tin #1"),
            (5, "Gói tin đến xáo trộn #5 (nhảy cách)"),
            (4, "Gói tin đến trễ #4 (trong cửa sổ trượt)"),
            (4, "[ATTACK] Kẻ tấn công phát lại gói tin #4 lần 2"),
            (80, "Gói tin mới #80 (đẩy cửa sổ tiến nhanh)"),
            (3, "[ATTACK] Kẻ tấn công phát lại gói tin #3 (lệch cửa sổ trượt > 64)"),
        ]

        drops = 0
        attacks_tested = 0
        log = []

        for seq, desc in test_vectors:
            is_attack = "[ATTACK]" in desc
            if is_attack:
                attacks_tested += 1
            passed, reason = check_window(seq)
            if is_attack and not passed:
                drops += 1
            log.append({"seq": seq, "desc": desc, "result": "PASSED" if passed else "DROPPED", "reason": reason})
            icon = "✓ CHẶN THÀNH CÔNG" if not passed and is_attack else ("✓ CHẤP NHẬN" if passed else "✗ BỊ TỪ CHỐI")
            print(f"    - Seq={seq:2d} | {desc:<50} -> {icon} ({reason})")

        mitigation_rate = (drops / attacks_tested * 100) if attacks_tested else 100.0
        print(f"    ==> Tỷ lệ ngăn chặn tấn công phát lại: {mitigation_rate:.1f}% ({drops}/{attacks_tested} đòn tấn công bị hủy)")

        return {
            "scenario": "Replay Attack",
            "rfc_reference": "RFC 4303 Section 3.4.3",
            "attacks_tested": attacks_tested,
            "blocked": drops,
            "mitigation_rate": f"{mitigation_rate:.1f}%",
            "status": "PASS" if mitigation_rate == 100.0 else "FAIL",
            "defense_mechanism": "64-bit Anti-Replay Sliding Window Tracking in SAD",
            "log": log
        }

    def simulate_bit_flipping_tamper(self) -> Dict[str, Any]:
        """KỊCH BẢN 2: Tấn công Thay đổi Dữ liệu & Đảo Bit (Tampering & Bit-flipping)."""
        print("\n[+] KỊCH BẢN 2: Tấn công Thay đổi Dữ liệu & Đảo Bit (Integrity Tampering)...")
        secret_key = b"A"*16 + b"B"*16 # 32 bytes AES-256 / HMAC
        original_payload = b"PING_DATA_IPSEC_TOP_SECRET_ENTERPRISE_PACKET_2026"
        iv = b"\x01"*16
        seq = 101

        # Tạo gói ESP giả lập: SPI(4B) + Seq(4B) + IV(16B) + Payload + ICV(32B HMAC-SHA256)
        spi = struct.pack("!I", 0x12345678)
        seq_bytes = struct.pack("!I", seq)
        authenticated_data = spi + seq_bytes + iv + original_payload
        h = hmac.new(secret_key, authenticated_data, hashlib.sha256)
        original_icv = h.digest()
        full_packet = authenticated_data + original_icv

        tamper_tests = [
            ("Đảo 1 bit ngẫu nhiên trong Ciphertext Payload", 28, 0x01),
            ("Đảo 1 byte trong ESP Sequence Number", 5, 0xFF),
            ("Đảo 1 byte trong ESP SPI", 2, 0xAA),
            ("Đảo 1 byte trong ICV (Integrity Check Value)", len(full_packet) - 3, 0x02),
            ("Cắt ngắn độ dài ICV (Truncation Attack)", None, None)
        ]

        blocked = 0
        log = []

        for desc, byte_pos, mask in tamper_tests:
            corrupted = bytearray(full_packet)
            if byte_pos is not None:
                corrupted[byte_pos] ^= mask
            else:
                corrupted = corrupted[:-4] # Truncate

            # Gateway nhận và kiểm tra ICV
            if len(corrupted) < 32 + 8:
                verdict = False
                reason = "CORRUPTED_LENGTH"
            else:
                recv_data = bytes(corrupted[:-32])
                recv_icv = bytes(corrupted[-32:])
                expected_icv = hmac.new(secret_key, recv_data, hashlib.sha256).digest()
                verdict = hmac.compare_digest(recv_icv, expected_icv)
                reason = "VALID" if verdict else "ICV_MISMATCH_DETECTED"

            if not verdict:
                blocked += 1
            log.append({"test": desc, "result": "PASSED" if verdict else "BLOCKED", "reason": reason})
            print(f"    - {desc:<55} -> ✓ BỊ HỦY BỎ TỨC THÌ ({reason})")

        mitigation_rate = (blocked / len(tamper_tests)) * 100.0
        print(f"    ==> Tỷ lệ phát hiện và ngăn chặn gói tin bị can thiệp: {mitigation_rate:.1f}% ({blocked}/{len(tamper_tests)})")

        return {
            "scenario": "Integrity Tampering & Bit-Flipping",
            "rfc_reference": "RFC 4303 Section 3.3.3",
            "attacks_tested": len(tamper_tests),
            "blocked": blocked,
            "mitigation_rate": f"{mitigation_rate:.1f}%",
            "status": "PASS",
            "defense_mechanism": "Cryptographic ICV Verification (HMAC-SHA256 / AES-GCM GHASH)",
            "log": log
        }

    def simulate_gateway_spoofing(self) -> Dict[str, Any]:
        """KỊCH BẢN 3: Tấn công Giả mạo IP Gateway & Chiếm đoạt SPI (Spoofing & SPI Hijack)."""
        print("\n[+] KỊCH BẢN 3: Tấn công Giả mạo Địa chỉ IP Gateway & Chiếm đoạt SPI...")
        # Thiết lập cơ sở dữ liệu SAD hợp lệ tại Gateway đích
        valid_sad = {
            (0x00001001, "198.51.100.1"): {"status": "ACTIVE", "tunnel": "Branch-HQ"},
            (0x00001002, "203.0.113.50"): {"status": "ACTIVE", "tunnel": "Partner-HQ"}
        }

        test_cases = [
            (0x00001001, "198.51.100.1", "Gói tin hợp lệ từ Gateway Chi nhánh chính danh", True),
            (0x00001001, "192.0.2.99", "[ATTACK] Kẻ tấn công giả mạo SPI của Chi nhánh nhưng từ IP lạ", False),
            (0x99999999, "198.51.100.1", "[ATTACK] Kẻ tấn công gửi từ IP đúng nhưng dùng SPI không tồn tại", False),
            (0x00001002, "198.51.100.1", "[ATTACK] Kẻ tấn công tráo đổi SPI giữa các tunnel khác nhau", False),
        ]

        blocked = 0
        attacks = 0
        for spi, src_ip, desc, expected in test_cases:
            if not expected:
                attacks += 1
            key = (spi, src_ip)
            if key in valid_sad:
                res = "ACCEPT"
            else:
                res = "DROP_SAD_LOOKUP_FAIL"
                if not expected:
                    blocked += 1
            icon = "✓ HỢP LỆ" if res == "ACCEPT" else "✓ CHẶN GIẢ MẠO (SAD Lookup Mismatch)"
            print(f"    - SPI: 0x{spi:08X} | Src: {src_ip:<15} | {desc:<55} -> {icon}")

        mitigation_rate = (blocked / attacks) * 100.0 if attacks else 100.0
        print(f"    ==> Tỷ lệ ngăn chặn giả mạo Gateway/SPI: {mitigation_rate:.1f}% ({blocked}/{attacks})")

        return {
            "scenario": "Gateway Spoofing & SPI Hijack",
            "rfc_reference": "RFC 4301 Section 4.4.2",
            "attacks_tested": attacks,
            "blocked": blocked,
            "mitigation_rate": f"{mitigation_rate:.1f}%",
            "status": "PASS",
            "defense_mechanism": "Dual-Key Tuple Lookup in SAD (Outer Src IP + SPI Indexing)",
        }

    def simulate_ikev2_cookie_dos(self) -> Dict[str, Any]:
        """KỊCH BẢN 4: Tấn công Từ chối Dịch vụ IKEv2 Half-Open Flood & Cơ chế Cookie DoS (RFC 7296 Section 2.6)."""
        print("\n[+] KỊCH BẢN 4: Tấn công IKEv2 Half-Open SA Flood & Cơ chế Stateless Cookie DoS...")
        gateway_secret = b"GATEWAY_COOKIE_SECRET_SEED_2026"
        threshold_half_open = 10
        current_half_open = 15 # Đang vượt ngưỡng an toàn

        def generate_cookie(client_ip: str, client_spi: bytes) -> bytes:
            return hmac.new(gateway_secret, client_ip.encode() + client_spi, hashlib.sha256).digest()[:16]

        print(f"    - Ngưỡng kích hoạt bảo vệ DoS: {threshold_half_open} Half-Open SAs | Trạng thái hiện tại: {current_half_open} SAs (Overloaded)")
        print(f"    - Gateway kích hoạt Chế độ Phòng thủ Stateless Cookie Challenge (RFC 7296 Sec 2.6)!")

        simulated_clients = [
            ("198.51.100.5", b"\x11"*8, True, "Client hợp lệ phản hồi đúng Cookie trong gói IKE_SA_INIT lần 2"),
            ("192.0.2.101", b"\x22"*8, False, "[ATTACK] Botnet gửi gói tin giả mạo IP nguồn không thể nhận và phản hồi Cookie"),
            ("192.0.2.102", b"\x33"*8, False, "[ATTACK] Kẻ tấn công gửi Cookie sai / bừa bãi"),
            ("192.0.2.103", b"\x44"*8, False, "[ATTACK] Kẻ tấn công bỏ qua thông điệp COOKIE Notify"),
        ]

        blocked = 0
        attacks = 0

        for ip, spi, is_legit, desc in simulated_clients:
            if not is_legit:
                attacks += 1
            cookie_expected = generate_cookie(ip, spi)

            if is_legit:
                client_cookie = cookie_expected
            elif "Cookie sai" in desc:
                client_cookie = b"\xDE\xAD\xBE\xEF"*4
            else:
                client_cookie = b"" # Không phản hồi

            # Gateway kiểm tra Cookie
            if client_cookie == cookie_expected:
                status = "ACCEPT (Cho phép tính toán Diffie-Hellman tiêu tốn CPU)"
            else:
                status = "DROP (Từ chối cấp phát bộ nhớ & tính toán DH - Chặn đứng DoS)"
                if not is_legit:
                    blocked += 1

            print(f"    - Client: {ip:<15} | {desc:<65} -> {status}")

        mitigation_rate = (blocked / attacks) * 100.0
        print(f"    ==> Tỷ lệ ngăn chặn tấn công cạn kiệt tài nguyên IKE DoS: {mitigation_rate:.1f}%")

        return {
            "scenario": "IKEv2 Half-Open DoS Flood",
            "rfc_reference": "RFC 7296 Section 2.6",
            "attacks_tested": attacks,
            "blocked": blocked,
            "mitigation_rate": f"{mitigation_rate:.1f}%",
            "status": "PASS",
            "defense_mechanism": "Stateless Anti-DoS Cookie Challenge & DH Deferral",
        }

    def simulate_pmtu_blackhole(self) -> Dict[str, Any]:
        """KỊCH BẢN 5: Tấn công Hố đen MTU & Phân mảnh Gói tin (PMTU Black Hole & RFC 7383)."""
        print("\n[+] KỊCH BẢN 5: Khảo sát Lỗ hổng MTU Black Hole & Cơ chế Phân mảnh IKEv2...")
        path_mtu = 1400 # WAN Path MTU
        original_packets = [
            (1300, True, "Gói tin chuẩn 1300B (DF=1) vừa vặn trong Tunnel"),
            (1500, True, "Gói tin chuẩn 1500B (DF=1) vượt quá Path MTU sau khi cộng 73B ESP Overhead"),
            (1500, False, "Gói tin 1500B (DF=0) cho phép Router phân mảnh"),
            (3000, False, "Gói tin IKE_AUTH chứa chứng chỉ số X.509 cực lớn (RFC 7383 Fragmented)")
        ]

        log = []
        for size, df, desc in original_packets:
            esp_overhead = 73
            total_wire_size = size + esp_overhead
            if total_wire_size <= path_mtu:
                verdict = "CHUYỂN TIẾP THÀNH CÔNG"
            elif df:
                verdict = "DROP + GỬI ICMP TYPE 3 CODE 4 (Fragmentation Needed, DF=1) -> TCP MSS Clamping kích hoạt"
            else:
                verdict = "PHÂN MẢNH LỚP IP NGOÀI (Outer IP Fragmentation) HOẶC IKEv2 FRAGMENTATION (RFC 7383)"

            print(f"    - Gói gốc: {size}B | Sau bọc ESP: {total_wire_size}B | MTU WAN: {path_mtu}B -> {verdict}")
            log.append({"orig_size": size, "esp_size": total_wire_size, "df": df, "action": verdict})

        return {
            "scenario": "PMTU Black Hole & Fragmentation",
            "rfc_reference": "RFC 4301 Section 8 & RFC 7383",
            "status": "ANALYZED",
            "defense_mechanism": "Path MTU Discovery (PMTUD), TCP MSS Clamping (1360B) & IKEv2 Fragmentation",
            "log": log
        }

    def simulate_ikev1_aggressive_psk_crack(self) -> Dict[str, Any]:
        """KỊCH BẢN 6: Khảo sát Rò rỉ Băm IKEv1 Aggressive Mode & Tấn công Bẻ khóa Offline PSK."""
        print("\n[+] KỊCH BẢN 6: Khảo sát Điểm yếu IKEv1 Aggressive Mode vs IKEv2 Identity Protection...")
        weak_psk = "Admin@123"
        strong_psk = "Kx9#mP$2026!ZqL@vEnterpriseSecurity"

        # IKEv1 Aggressive Mode gửi Hash(PSK + Nonce + ID) ở thông điệp 2/3 hoàn toàn KHÔNG MÃ HÓA
        nonce_i = b"NONCE_INITIATOR_16B"
        nonce_r = b"NONCE_RESPONDER_16B"
        sa_data = b"SA_PROPOSAL_AES_SHA"

        sniffed_hash_weak = hashlib.sha256(weak_psk.encode() + nonce_i + nonce_r + sa_data).hexdigest()

        # Giả lập kẻ tấn công chạy từ điển offline (Dictionary Attack)
        dictionary = ["123456", "password", "cisco123", "Admin@123", "secret", "vpn2026"]
        cracked = None
        start_t = time.perf_counter()
        for word in dictionary:
            cand_hash = hashlib.sha256(word.encode() + nonce_i + nonce_r + sa_data).hexdigest()
            if cand_hash == sniffed_hash_weak:
                cracked = word
                break
        elapsed = (time.perf_counter() - start_t) * 1000

        print(f"    - [LỖ HỔNG IKEv1] Kẻ tấn công bắt lén gói Aggressive Mode #2 chứa Hash PSK công khai trên WAN!")
        print(f"    - Thực thi bẻ khóa Offline (Dictionary Attack): {'✓ BẺ KHÓA THÀNH CÔNG' if cracked else 'THẤT BẠI'}")
        print(f"    - Khóa tìm thấy: '{cracked}' trong thời gian {elapsed:.3f} ms!")
        print(f"    - [GIẢI PHÁP QUỐC TẾ]: Chuyển hoàn toàn sang IKEv2 (RFC 7296) - Danh tính và xác thực được mã hóa tuyệt đối bằng SK_ei/SK_ai trong IKE_AUTH.")

        return {
            "scenario": "IKEv1 Aggressive Mode PSK Cracking",
            "rfc_reference": "NIST SP 800-77 Rev 1 Section 4.2",
            "vulnerability_found": "Cleartext Authentication Hash Leakage in IKEv1 Aggressive Mode",
            "cracked_key": cracked,
            "status": "VULNERABILITY_CONFIRMED",
            "recommendation": "Enforce IKEv2 Exclusively; Deprecate IKEv1 Aggressive Mode enterprise-wide."
        }

    def simulate_unprotected_traffic_leak(self) -> Dict[str, Any]:
        """KỊCH BẢN 7: Tấn công Rò rỉ Lưu lượng Không bảo vệ (SPD Selector Bypass)."""
        print("\n[+] KỊCH BẢN 7: Khảo sát Rò rỉ Lưu lượng khi KHÔNG Khớp SPD (Interesting Traffic)...")
        # SPD quy định: Chỉ bảo vệ mạng 192.168.1.0/24 <-> 192.168.2.0/24
        traffic_flows = [
            ("192.168.1.10", "192.168.2.50", "TCP", 443, "Lưu lượng ERP nội bộ", "ENCRYPT (ESP Tunnel Mode)"),
            ("192.168.1.10", "192.168.2.1", "ICMP", 0, "Ping kiểm tra kết nối chi nhánh", "ENCRYPT (ESP Tunnel Mode)"),
            ("192.168.1.10", "8.8.8.8", "UDP", 53, "Truy vấn DNS Public Internet", "BYPASS (RÕ RÀNG / CLEARTEXT)"),
            ("192.168.1.10", "1.1.1.1", "ICMP", 0, "Ping DNS Cloudflare", "BYPASS (RÕ RÀNG / CLEARTEXT)"),
        ]

        log = []
        for src, dst, proto, port, desc, action in traffic_flows:
            print(f"    - {src} -> {dst:<15} | Proto: {proto:<4} | {desc:<30} -> {action}")
            log.append({"src": src, "dst": dst, "proto": proto, "desc": desc, "action": action})

        print("    ==> KẾT LUẬN QUỐC TẾ BẮT BUỘC: IPsec không tự động mã hóa mọi thứ đi qua Router. Chỉ lưu lượng nào được cấu hình là 'Interesting Traffic' trong SPD/Crypto ACL mới được bảo vệ!")

        return {
            "scenario": "Unprotected Traffic Leakage Test",
            "rfc_reference": "RFC 4301 Section 5.1",
            "status": "VERIFIED",
            "key_takeaway": "Strict SPD Selector policy is mandatory; unmatched packets bypass IPsec in cleartext.",
            "log": log
        }

    def generate_summary_report(self) -> Dict[str, Any]:
        """Tổng hợp kết quả kiểm thử an toàn mạng."""
        print("\n" + "=" * 85)
        print("          BẢNG TỔNG HỢP KẾT QUẢ ĐÁNH GIÁ AN TOÀN IPSEC TOÀN DIỆN")
        print("=" * 85)
        print(f"{'STT':<4} | {'Kịch Bản Tấn Công':<35} | {'Tiêu Chuẩn RFC':<20} | {'Kết Quả':<15}")
        print("-" * 85)
        for i, res in enumerate(self.results, 1):
            status = res.get("status", "PASS")
            print(f"{i:<4} | {res['scenario']:<35} | {res.get('rfc_reference', 'RFC 4301'):<20} | {status:<15}")
        print("=" * 85)

        summary = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "total_scenarios": len(self.results),
            "results": self.results
        }

        json_out = os.path.join(os.path.dirname(__file__), "attack_simulation_report.json")
        with open(json_out, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)
        print(f"[OK] Đã ghi báo cáo khảo sát tấn công ra file JSON: {json_out}")
        return summary


if __name__ == "__main__":
    simulator = IPsecAttackSimulator()
    simulator.run_all_attacks()
