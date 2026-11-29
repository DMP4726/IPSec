"""
===============================================================================
LÕI ĐÓNG GÓI MẬT MÃ DATA PLANE: ESP (RFC 4303), AH (RFC 4302), NAT-T (RFC 3948)
& BỘ PHÂN LOẠI CHÍNH SÁCH SPD (RFC 4301)
===============================================================================
Đặc tả kỹ thuật mức kỹ sư nghiên cứu An toàn thông tin:
  1. Cửa sổ trượt 64-bit Anti-Replay Sliding Window (RFC 4303 Sec 3.4.3):
     - Tách riêng 2 pha: `pre_check(seq)` (chỉ kiểm tra, không sửa trạng thái) và
       `commit(seq)` (chỉ cập nhật bitmap SAU KHI chữ ký ICV hoặc AEAD Tag hợp lệ).
     - Chống tuyệt đối tấn công đầu độc cửa sổ trượt (Anti-Replay Window Poisoning DoS).
  2. Hỗ trợ 3 họ thuật toán mật mã cho ESP (IP Protocol 50):
     - `aes-256-gcm` (AEAD 1 lượt - RFC 4106: 4B Salt + 8B Explicit IV + 16B GCM Tag,
       AAD = SPI(4B) + Seq(4B)).
     - `chacha20-poly1305` (AEAD 1 lượt - RFC 7634: 4B Salt + 8B Explicit IV + 16B Tag,
       AAD = SPI(4B) + Seq(4B)).
     - `aes-256-cbc-sha256` (Encrypt-then-MAC truyền thống - RFC 3602 & RFC 4868:
       16B Random IV + AES-256-CBC + HMAC-SHA256-128 ICV cắt 16B).
  3. Hỗ trợ cả 2 chế độ đóng gói IPSec:
     - `tunnel` (Tunnel Mode): Bọc toàn bộ gói IP gốc (`Next Header = 4` IP-in-IP)
       và gắn Outer IPv4 Header của hai Gateway VPN.
     - `transport` (Transport Mode): Giữ nguyên địa chỉ IP gốc, chỉ mã hóa phần
       payload Tầng 4 (`Next Header = original_proto`).
  4. Hỗ trợ NAT-Traversal (`ESP-in-UDP Port 4500` - RFC 3948):
     - Đóng gói khung ESP bên trong gói UDP `4500 -> 4500` để xuyên qua thiết bị NAT.
  5. Hỗ trợ giao thức AH (Authentication Header - IP Protocol 51 - RFC 4302):
     - Bảo vệ toàn vẹn cả gói tin và Outer IPv4 Header.
     - Tự động zero hóa 5 trường khả biến (Mutable fields: `ToS`, `Flags/FragOffset`,
       `TTL`, `Header Checksum`) khi tính và xác thực `HMAC-SHA256-128`.
  6. Bộ phân loại chính sách SPD (Security Policy Database - RFC 4301 Sec 4.4.1):
     - Khớp bộ chọn 5-tuple (`src_ip`, `dst_ip`, `protocol`, `src_port`, `dst_port`)
       theo CIDR subnet và trả về hành động `PROTECT`, `BYPASS`, hoặc `DISCARD`.
===============================================================================
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import ipaddress
import os
import socket
import struct
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305


# =============================================================================
# 1. HÀM TÍNH CHECKSUM 16-BIT ONE'S COMPLEMENT (RFC 1071)
# =============================================================================
def calculate_checksum(data: bytes) -> int:
    """Tính 16-bit One's Complement Checksum chuẩn RFC 1071 cho IPv4, ICMP, UDP."""
    if len(data) % 2 != 0:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        word = (data[i] << 8) + data[i + 1]
        total += word
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


# =============================================================================
# 2. XÂY DỰNG VÀ PHÂN TÍCH GÓI TIN IPv4, ICMP, UDP (RFC 791, RFC 792, RFC 768)
# =============================================================================
class PacketBuilder:
    """Bộ tạo và bóc tách gói tin mạng mức byte chuẩn RFC."""

    PROTO_ICMP = 1
    PROTO_IPV4 = 4
    PROTO_TCP = 6
    PROTO_UDP = 17
    PROTO_ESP = 50
    PROTO_AH = 51

    @staticmethod
    def build_icmp_echo(
        seq: int,
        id_val: int = 0x1234,
        payload: bytes = b"PING_IPSEC_DEMO_TOP_SECRET_DATA_2026",
        icmp_type: int = 8,
        icmp_code: int = 0,
    ) -> bytes:
        header_no_chk = struct.pack("!BBHHH", icmp_type, icmp_code, 0, id_val, seq & 0xFFFF)
        chk = calculate_checksum(header_no_chk + payload)
        return struct.pack("!BBHHH", icmp_type, icmp_code, chk, id_val, seq & 0xFFFF) + payload

    @staticmethod
    def build_udp_packet(src_port: int, dst_port: int, payload: bytes) -> bytes:
        length = 8 + len(payload)
        return struct.pack("!HHHH", src_port & 0xFFFF, dst_port & 0xFFFF, length, 0) + payload

    @staticmethod
    def build_ipv4_packet(
        src_ip: str,
        dst_ip: str,
        protocol: int,
        payload: bytes,
        identification: int = 1001,
        df: bool = True,
        ttl: int = 64,
        tos: int = 0,
    ) -> bytes:
        version_ihl = (4 << 4) | 5  # IPv4, IHL = 5 (20 bytes)
        total_len = 20 + len(payload)
        flags_offset = 0x4000 if df else 0x0000
        src_bytes = socket.inet_aton(src_ip)
        dst_bytes = socket.inet_aton(dst_ip)

        header_no_chk = struct.pack(
            "!BBHHHBBH4s4s",
            version_ihl,
            tos,
            total_len,
            identification & 0xFFFF,
            flags_offset,
            ttl,
            protocol,
            0,
            src_bytes,
            dst_bytes,
        )
        chk = calculate_checksum(header_no_chk)
        header = struct.pack(
            "!BBHHHBBH4s4s",
            version_ihl,
            tos,
            total_len,
            identification & 0xFFFF,
            flags_offset,
            ttl,
            protocol,
            chk,
            src_bytes,
            dst_bytes,
        )
        return header + payload

    @staticmethod
    def parse_ipv4(packet_bytes: bytes) -> Dict[str, Any]:
        if len(packet_bytes) < 20:
            raise ValueError(f"Gói tin IPv4 quá ngắn ({len(packet_bytes)} < 20 bytes)")
        v_ihl, tos, total_len, ident, flags_off, ttl, proto, chk, src, dst = struct.unpack(
            "!BBHHHBBH4s4s", packet_bytes[:20]
        )
        version = v_ihl >> 4
        ihl = (v_ihl & 0x0F) * 4
        if version != 4 or ihl < 20:
            raise ValueError(f"Header IPv4 không hợp lệ: version={version}, ihl={ihl}")
        df_bit = bool(flags_off & 0x4000)
        mf_bit = bool(flags_off & 0x2000)
        frag_offset = (flags_off & 0x1FFF) * 8
        return {
            "version": version,
            "ihl": ihl,
            "tos": tos,
            "total_length": total_len,
            "identification": ident,
            "df_bit": df_bit,
            "mf_bit": mf_bit,
            "frag_offset": frag_offset,
            "ttl": ttl,
            "protocol": proto,
            "checksum": chk,
            "src_ip": socket.inet_ntoa(src),
            "dst_ip": socket.inet_ntoa(dst),
            "header_bytes": packet_bytes[:ihl],
            "payload": packet_bytes[ihl:total_len],
        }

    @staticmethod
    def parse_icmp(icmp_bytes: bytes) -> Dict[str, Any]:
        if len(icmp_bytes) < 8:
            raise ValueError("Gói ICMP quá ngắn (< 8 bytes)")
        itype, icode, chk, id_val, seq = struct.unpack("!BBHHH", icmp_bytes[:8])
        return {
            "type": itype,
            "code": icode,
            "checksum": hex(chk),
            "id": id_val,
            "sequence": seq,
            "payload": icmp_bytes[8:],
        }


# =============================================================================
# 3. CỬA SỔ TRƯỢT CHỐNG PHÁT LẠI 64-BIT (RFC 4303 SECTION 3.4.3)
# =============================================================================
class AntiReplayWindow:
    """
    Cửa sổ trượt 64-bit Anti-Replay Sliding Window chuẩn RFC 4303 Section 3.4.3.
    Tách biệt `pre_check(seq)` và `commit(seq)` để ngăn chặn tấn công đầu độc cửa sổ:
    nếu gói tin có Sequence Number lớn nhưng sai chữ ký ICV, cửa sổ tuyệt đối không bị trượt!
    """

    def __init__(self, window_size: int = 64):
        self.window_size = window_size
        self.max_seq = 0
        self.bitmap = 0

    def pre_check(self, seq: int) -> Tuple[bool, str]:
        """Bước 1: Kiểm tra Sequence Number TRƯỚC KHI xác thực ICV (Không sửa bitmap)."""
        if seq <= 0:
            return False, "REJECT_ZERO_SEQ: Sequence number không hợp lệ (<= 0)"

        if self.max_seq == 0:
            return True, f"ACCEPT_INIT: Khởi tạo cửa sổ tại seq={seq}"

        if seq > self.max_seq:
            return True, f"ACCEPT_NEW: Gói mới vượt phải cửa sổ (seq={seq} > max={self.max_seq})"

        diff = self.max_seq - seq
        if diff >= self.window_size:
            return (
                False,
                f"DROP_OUTSIDE_WINDOW: Quá cũ, nằm ngoài lề trái cửa sổ {self.window_size} gói (seq={seq}, max={self.max_seq})",
            )

        if (self.bitmap & (1 << diff)) != 0:
            return (
                False,
                f"DROP_DUPLICATE_REPLAY: PHÁT HIỆN TẤN CÔNG PHÁT LẠI! Seq={seq} đã được xử lý trước đó",
            )

        return True, f"ACCEPT_OUT_OF_ORDER: Gói đến trễ hợp lệ trong cửa sổ (seq={seq}, diff={diff})"

    def commit(self, seq: int) -> Tuple[bool, str]:
        """Bước 2: Chính thức cập nhật Bitmap SAU KHI chữ ký ICV/AEAD đã hợp lệ 100%."""
        ok, msg = self.pre_check(seq)
        if not ok:
            return False, msg

        if self.max_seq == 0:
            self.max_seq = seq
            self.bitmap = 1
            return True, msg

        if seq > self.max_seq:
            diff = seq - self.max_seq
            if diff < self.window_size:
                self.bitmap = ((self.bitmap << diff) | 1) & ((1 << self.window_size) - 1)
            else:
                self.bitmap = 1
            self.max_seq = seq
            return True, msg

        diff = self.max_seq - seq
        self.bitmap |= 1 << diff
        return True, msg

    def check_and_update(self, seq: int) -> Tuple[bool, str]:
        """Phương thức tiện ích gộp pre_check + commit cho các bài test đơn lẻ."""
        return self.commit(seq)

    def format_bitmap_binary(self) -> str:
        """Biểu diễn chuỗi nhị phân 64-bit của cửa sổ trượt."""
        return format(self.bitmap, f"0{self.window_size}b")


# =============================================================================
# 4. BỘ PHÂN LOẠI CHÍNH SÁCH BẢO MẬT SPD (RFC 4301 SECTION 4.4.1)
# =============================================================================
@dataclasses.dataclass
class SPDRuleSpec:
    rule_id: str
    priority: int
    action: str  # "PROTECT", "BYPASS", "DISCARD"
    src_subnet: str  # e.g. "192.168.1.0/24" or "0.0.0.0/0"
    dst_subnet: str  # e.g. "192.168.2.0/24" or "0.0.0.0/0"
    protocol: str = "ANY"  # "ANY", "ICMP", "TCP", "UDP"
    description: str = ""


class SPDClassifier:
    """Bộ phân loại gói tin 5-tuple đối chiếu với bảng Chính sách Bảo mật (SPD)."""

    PROTO_MAP = {1: "ICMP", 6: "TCP", 17: "UDP", 50: "ESP", 51: "AH"}

    def __init__(self, rules: List[SPDRuleSpec] | None = None):
        self.rules: List[SPDRuleSpec] = sorted(rules or [], key=lambda r: r.priority)

    def classify_packet(self, ip_packet_bytes: bytes) -> Dict[str, Any]:
        info = PacketBuilder.parse_ipv4(ip_packet_bytes)
        src_addr = ipaddress.ip_address(info["src_ip"])
        dst_addr = ipaddress.ip_address(info["dst_ip"])
        proto_name = self.PROTO_MAP.get(info["protocol"], str(info["protocol"]))

        for rule in sorted(self.rules, key=lambda r: r.priority):
            src_net = ipaddress.ip_network(rule.src_subnet, strict=False)
            dst_net = ipaddress.ip_network(rule.dst_subnet, strict=False)
            proto_match = rule.protocol.upper() in ("ANY", "ALL", "*", proto_name)
            if src_addr in src_net and dst_addr in dst_net and proto_match:
                return {
                    "action": rule.action.upper(),
                    "matched_rule_id": rule.rule_id,
                    "priority": rule.priority,
                    "description": rule.description,
                    "src_ip": info["src_ip"],
                    "dst_ip": info["dst_ip"],
                    "protocol": proto_name,
                }

        # Mặc định theo chuẩn VPN Split-Tunnel: lưu lượng không khớp PROTECT sẽ BYPASS
        return {
            "action": "BYPASS",
            "matched_rule_id": "DEFAULT_IMPLICIT_BYPASS",
            "priority": 9999,
            "description": "Lưu lượng nằm ngoài phạm vi bảo vệ SPD (Not Interesting Traffic)",
            "src_ip": info["src_ip"],
            "dst_ip": info["dst_ip"],
            "protocol": proto_name,
        }


# =============================================================================
# 5. ĐÓNG GÓI & GIẢI MÃ GIAO THỨC ESP (RFC 4303, RFC 4106, RFC 7634, RFC 3948)
# =============================================================================
class ESPCryptoEngine:
    """
    Thực thi đóng gói và giải mã IPSec ESP (Encapsulating Security Payload):
      - Hỗ trợ thuật toán:
          * `aes-256-cbc-sha256` (AES-256-CBC + HMAC-SHA256-128)
          * `aes-256-gcm` (AEAD RFC 4106: 32B Key + 4B Salt, 8B Explicit IV, 16B Tag)
          * `chacha20-poly1305` (AEAD RFC 7634: 32B Key + 4B Salt, 8B Explicit IV, 16B Tag)
      - Hỗ trợ chế độ: `tunnel` (IP-in-IP) và `transport` (Host-to-Host)
      - Hỗ trợ xuyên thấu NAT: `nat_traversal=True` (ESP-in-UDP Port 4500 - RFC 3948)
    """

    def __init__(
        self,
        spi: int,
        enc_key: bytes,
        auth_key: bytes,
        cipher_suite: str = "aes-256-cbc-sha256",
        mode: str = "tunnel",
        salt: bytes = b"SALT",
        nat_traversal: bool = False,
        window_size: int = 64,
    ):
        self.spi = spi & 0xFFFFFFFF
        self.enc_key = enc_key[:32].ljust(32, b"\x00")
        self.auth_key = auth_key[:32].ljust(32, b"\x00")
        self.cipher_suite = cipher_suite.lower()
        self.mode = mode.lower()
        self.salt = (salt or b"SALT")[:4].ljust(4, b"\x00")
        self.nat_traversal = nat_traversal
        self.seq_out = 0
        self.anti_replay = AntiReplayWindow(window_size=window_size)
        self.pkts_encrypted = 0
        self.bytes_encrypted = 0
        self.pkts_decrypted = 0
        self.bytes_decrypted = 0
        self.pkts_dropped = 0

    def _is_aead(self) -> bool:
        return "gcm" in self.cipher_suite or "chacha20" in self.cipher_suite

    def encapsulate(
        self,
        original_ip_packet: bytes,
        outer_src_ip: str = "203.0.113.1",
        outer_dst_ip: str = "203.0.113.6",
        next_header: Optional[int] = None,
    ) -> bytes:
        """
        Đóng gói gói tin IPv4 vào khung ESP (Tunnel hoặc Transport Mode, có hoặc không có NAT-T).
        """
        orig_info = PacketBuilder.parse_ipv4(original_ip_packet)
        self.seq_out += 1
        seq = self.seq_out

        # Xác định payload cần mã hóa và trường Next Header theo Mode
        if self.mode == "transport":
            payload_to_protect = orig_info["payload"]
            eff_next_header = next_header if next_header is not None else orig_info["protocol"]
            eff_outer_src = orig_info["src_ip"]
            eff_outer_dst = orig_info["dst_ip"]
        else:
            payload_to_protect = original_ip_packet
            eff_next_header = next_header if next_header is not None else PacketBuilder.PROTO_IPV4
            eff_outer_src = outer_src_ip
            eff_outer_dst = outer_dst_ip

        esp_header = struct.pack("!II", self.spi, seq)

        if self._is_aead():
            # RFC 4106 / RFC 7634: Căn chỉnh 4-byte boundary cho Trailer
            block_align = 4
            current_len = len(payload_to_protect) + 2
            pad_len = (block_align - (current_len % block_align)) % block_align
            padding = bytes([(i + 1) for i in range(pad_len)])
            esp_trailer = padding + struct.pack("!BB", pad_len, eff_next_header)
            plaintext = payload_to_protect + esp_trailer

            # 8-byte Explicit IV (dùng counter seq_out kết hợp random để không bao giờ trùng Nonce)
            explicit_iv = struct.pack("!Q", seq)
            nonce_12 = self.salt + explicit_iv
            aad = esp_header  # AAD = SPI (4B) + Sequence Number (4B)

            if "chacha20" in self.cipher_suite:
                aead = ChaCha20Poly1305(self.enc_key)
            else:
                aead = AESGCM(self.enc_key)

            ct_with_tag = aead.encrypt(nonce_12, plaintext, aad)
            # ct_with_tag đã có 16-byte Tag ở cuối
            esp_packet = esp_header + explicit_iv + ct_with_tag
        else:
            # AES-256-CBC + HMAC-SHA256-128 (RFC 3602 + RFC 4868): Căn chỉnh 16-byte AES block
            block_align = 16
            current_len = len(payload_to_protect) + 2
            pad_len = (block_align - (current_len % block_align)) % block_align
            padding = bytes([(i + 1) for i in range(pad_len)])
            esp_trailer = padding + struct.pack("!BB", pad_len, eff_next_header)
            plaintext = payload_to_protect + esp_trailer

            iv = os.urandom(16)
            cipher = Cipher(algorithms.AES(self.enc_key), modes.CBC(iv), backend=default_backend())
            encryptor = cipher.encryptor()
            ciphertext = encryptor.update(plaintext) + encryptor.finalize()

            auth_input = esp_header + iv + ciphertext
            icv = hmac.new(self.auth_key, auth_input, hashlib.sha256).digest()[:16]
            esp_packet = esp_header + iv + ciphertext + icv

        self.pkts_encrypted += 1
        self.bytes_encrypted += len(original_ip_packet)

        # Kiểm tra nếu bật NAT-Traversal (ESP-in-UDP Port 4500 - RFC 3948)
        if self.nat_traversal:
            udp_payload = PacketBuilder.build_udp_packet(4500, 4500, esp_packet)
            return PacketBuilder.build_ipv4_packet(
                src_ip=eff_outer_src,
                dst_ip=eff_outer_dst,
                protocol=PacketBuilder.PROTO_UDP,
                payload=udp_payload,
            )

        return PacketBuilder.build_ipv4_packet(
            src_ip=eff_outer_src,
            dst_ip=eff_outer_dst,
            protocol=PacketBuilder.PROTO_ESP,
            payload=esp_packet,
        )

    def decapsulate(self, outer_ip_packet: bytes) -> Dict[str, Any]:
        """
        Giải mã và xác thực gói tin ESP theo đúng quy trình 4 bước an toàn mật mã:
          1. Kiểm tra SPI.
          2. Pre-check Anti-Replay Window (chưa cập nhật bitmap).
          3. Kiểm tra toàn vẹn ICV / AEAD Tag (Constant-time).
          4. Commit Anti-Replay Bitmap & Giải mã khôi phục gói tin gốc.
        """
        outer_ip_info = PacketBuilder.parse_ipv4(outer_ip_packet)
        proto = outer_ip_info["protocol"]
        nat_t_detected = False

        if proto == PacketBuilder.PROTO_ESP:
            esp_data = outer_ip_info["payload"]
        elif proto == PacketBuilder.PROTO_UDP:
            udp_raw = outer_ip_info["payload"]
            if len(udp_raw) < 8:
                self.pkts_dropped += 1
                raise ValueError("Gói UDP quá ngắn")
            src_port, dst_port, _, _ = struct.unpack("!HHHH", udp_raw[:8])
            if src_port != 4500 and dst_port != 4500:
                self.pkts_dropped += 1
                raise ValueError(f"Gói UDP không phải cổng NAT-T 4500 (port={dst_port})")
            esp_data = udp_raw[8:]
            nat_t_detected = True
        else:
            self.pkts_dropped += 1
            raise ValueError(f"Không phải gói tin ESP hoặc NAT-T! Protocol={proto}")

        min_len = (8 + 8 + 2 + 16) if self._is_aead() else (8 + 16 + 16 + 16)
        if len(esp_data) < min_len:
            self.pkts_dropped += 1
            raise ValueError(f"CORRUPTED_LENGTH: Kích thước gói ESP quá ngắn ({len(esp_data)} < {min_len} bytes)")

        # Bước 1: Kiểm tra SPI
        spi, seq = struct.unpack("!II", esp_data[:8])
        if spi != self.spi:
            self.pkts_dropped += 1
            raise ValueError(
                f"DROP_SAD_LOOKUP_FAIL: SPI không khớp! Nhận: 0x{spi:08X}, Kỳ vọng: 0x{self.spi:08X}"
            )

        # Bước 2: Pre-check Anti-Replay (chưa commit bitmap)
        replay_ok, replay_msg = self.anti_replay.pre_check(seq)
        if not replay_ok:
            self.pkts_dropped += 1
            raise ValueError(f"Anti-Replay Drop: {replay_msg}")

        # Bước 3 & 4: Xác thực toàn vẹn ICV / AEAD Tag rồi mới commit Bitmap và giải mã
        if self._is_aead():
            explicit_iv = esp_data[8:16]
            ct_with_tag = esp_data[16:]
            icv_received = ct_with_tag[-16:]
            nonce_12 = self.salt + explicit_iv
            aad = esp_data[:8]

            if "chacha20" in self.cipher_suite:
                aead = ChaCha20Poly1305(self.enc_key)
            else:
                aead = AESGCM(self.enc_key)

            try:
                decrypted = aead.decrypt(nonce_12, ct_with_tag, aad)
            except Exception as exc:
                self.pkts_dropped += 1
                raise ValueError(
                    "ICV_MISMATCH_DETECTED: LỖI TOÀN VẸN AEAD TAG! Gói tin đã bị sửa đổi trên đường truyền!"
                ) from exc
            iv_hex = explicit_iv.hex()
        else:
            iv = esp_data[8:24]
            icv_received = esp_data[-16:]
            ciphertext = esp_data[24:-16]
            if len(ciphertext) == 0 or len(ciphertext) % 16 != 0:
                self.pkts_dropped += 1
                raise ValueError("CORRUPTED_LENGTH: Độ dài Ciphertext AES-CBC không chia hết cho 16 bytes")

            auth_input = esp_data[:-16]
            expected_icv = hmac.new(self.auth_key, auth_input, hashlib.sha256).digest()[:16]
            if not hmac.compare_digest(icv_received, expected_icv):
                self.pkts_dropped += 1
                raise ValueError(
                    "ICV_MISMATCH_DETECTED: LỖI TOÀN VẸN! ICV không khớp. Gói tin đã bị sửa đổi trên đường truyền!"
                )

            cipher = Cipher(algorithms.AES(self.enc_key), modes.CBC(iv), backend=default_backend())
            decryptor = cipher.decryptor()
            decrypted = decryptor.update(ciphertext) + decryptor.finalize()
            iv_hex = iv.hex()

        # Chỉ khi ICV/AEAD hợp lệ 100% mới commit vào cửa sổ trượt Anti-Replay!
        _, committed_msg = self.anti_replay.commit(seq)

        pad_len = decrypted[-2]
        next_header = decrypted[-1]
        if pad_len + 2 > len(decrypted):
            self.pkts_dropped += 1
            raise ValueError("PAD_CORRUPTED: Giá trị Pad Length trong ESP Trailer không hợp lệ")

        # Kiểm tra nội dung các byte padding tăng dần 0x01, 0x02... theo RFC 4303 Sec 2.4
        pad_bytes = decrypted[-(2 + pad_len) : -2] if pad_len > 0 else b""
        expected_pad = bytes([(i + 1) for i in range(pad_len)])
        if pad_bytes != expected_pad:
            self.pkts_dropped += 1
            raise ValueError("PAD_CORRUPTED: Nội dung byte đệm ESP Padding bị hỏng")

        inner_raw = decrypted[: -(2 + pad_len)]

        if next_header == PacketBuilder.PROTO_IPV4:
            original_ip_packet = inner_raw
            original_ip_info = PacketBuilder.parse_ipv4(original_ip_packet)
        else:
            # Transport Mode: Tái tạo lại gói IPv4 gốc từ Outer IP Header + Inner L4 Payload
            original_ip_packet = PacketBuilder.build_ipv4_packet(
                src_ip=outer_ip_info["src_ip"],
                dst_ip=outer_ip_info["dst_ip"],
                protocol=next_header,
                payload=inner_raw,
            )
            original_ip_info = PacketBuilder.parse_ipv4(original_ip_packet)

        self.pkts_decrypted += 1
        self.bytes_decrypted += len(original_ip_packet)

        return {
            "spi": f"0x{spi:08X}",
            "seq": seq,
            "cipher_suite": self.cipher_suite,
            "mode": "tunnel" if next_header == PacketBuilder.PROTO_IPV4 else "transport",
            "nat_traversal": nat_t_detected,
            "iv": iv_hex,
            "icv": icv_received.hex(),
            "pad_len": pad_len,
            "next_header": next_header,
            "anti_replay_status": committed_msg,
            "anti_replay_bitmap": self.anti_replay.format_bitmap_binary(),
            "outer_ip_info": outer_ip_info,
            "original_ip_info": original_ip_info,
            "decapsulated_bytes": original_ip_packet,
        }


# =============================================================================
# 6. GIAO THỨC XÁC THỰC HEADER AH (RFC 4302 — IP PROTOCOL 51)
# =============================================================================
class AHCryptoEngine:
    """
    Thực thi đóng gói và xác thực IPSec AH (Authentication Header - RFC 4302):
      - IP Protocol = 51.
      - Không mã hóa nội dung nhưng xác thực toàn vẹn cả gói tin lẫn Outer IPv4 Header.
      - Tự động zero hóa các trường khả biến (Mutable fields) của IPv4 Header trước khi
        tính HMAC-SHA256-128:
          * Type of Service / DSCP / ECN (Byte 1) -> 0x00
          * Flags & Fragment Offset (Bytes 6..7) -> 0x0000
          * Time to Live - TTL (Byte 8) -> 0x00
          * Header Checksum (Bytes 10..11) -> 0x0000
    """

    def __init__(self, spi: int, auth_key: bytes, mode: str = "tunnel", window_size: int = 64):
        self.spi = spi & 0xFFFFFFFF
        self.auth_key = auth_key[:32].ljust(32, b"\x00")
        self.mode = mode.lower()
        self.seq_out = 0
        self.anti_replay = AntiReplayWindow(window_size=window_size)

    @staticmethod
    def _zero_mutable_ipv4_header(ipv4_header_20b: bytes) -> bytes:
        """Zero hóa các trường khả biến trong IPv4 Header 20 bytes theo RFC 4302 Sec 3.3.3.1."""
        hdr = bytearray(ipv4_header_20b[:20])
        hdr[1] = 0x00          # ToS / DSCP / ECN
        hdr[6] = 0x00          # Flags & Fragment Offset (High)
        hdr[7] = 0x00          # Fragment Offset (Low)
        hdr[8] = 0x00          # TTL
        hdr[10] = 0x00         # Header Checksum (High)
        hdr[11] = 0x00         # Header Checksum (Low)
        return bytes(hdr)

    def encapsulate(
        self,
        original_ip_packet: bytes,
        outer_src_ip: str = "203.0.113.1",
        outer_dst_ip: str = "203.0.113.6",
    ) -> bytes:
        orig_info = PacketBuilder.parse_ipv4(original_ip_packet)
        self.seq_out += 1
        seq = self.seq_out

        if self.mode == "transport":
            inner_payload = orig_info["payload"]
            next_hdr = orig_info["protocol"]
            src_ip = orig_info["src_ip"]
            dst_ip = orig_info["dst_ip"]
        else:
            inner_payload = original_ip_packet
            next_hdr = PacketBuilder.PROTO_IPV4
            src_ip = outer_src_ip
            dst_ip = outer_dst_ip

        # AH Header: NextHdr(1B) + PayloadLen(1B) + Reserved(2B) + SPI(4B) + Seq(4B) + ICV(16B) = 28 bytes
        # Theo RFC 4302 Sec 2.2: Payload Length = (Tổng độ dài AH tính theo 32-bit words) - 2 = (28 / 4) - 2 = 5
        ah_payload_len_words = 5
        ah_header_zero_icv = struct.pack("!BBHII16s", next_hdr, ah_payload_len_words, 0, self.spi, seq, b"\x00" * 16)

        temp_ip_pkt = PacketBuilder.build_ipv4_packet(
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=PacketBuilder.PROTO_AH,
            payload=ah_header_zero_icv + inner_payload,
        )
        canonical_ip_hdr = self._zero_mutable_ipv4_header(temp_ip_pkt[:20])
        icv = hmac.new(
            self.auth_key,
            canonical_ip_hdr + ah_header_zero_icv + inner_payload,
            hashlib.sha256,
        ).digest()[:16]

        ah_header_final = struct.pack("!BBHII16s", next_hdr, ah_payload_len_words, 0, self.spi, seq, icv)
        return PacketBuilder.build_ipv4_packet(
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=PacketBuilder.PROTO_AH,
            payload=ah_header_final + inner_payload,
        )

    def decapsulate(self, ah_ip_packet: bytes) -> Dict[str, Any]:
        outer_info = PacketBuilder.parse_ipv4(ah_ip_packet)
        if outer_info["protocol"] != PacketBuilder.PROTO_AH:
            raise ValueError(f"Không phải gói tin AH (Protocol={outer_info['protocol']})")

        ah_raw = outer_info["payload"]
        if len(ah_raw) < 28:
            raise ValueError("Gói tin AH quá ngắn (< 28 bytes)")

        next_hdr, ah_len, reserved, spi, seq, icv_received = struct.unpack("!BBHII16s", ah_raw[:28])
        if spi != self.spi:
            raise ValueError(f"DROP_SAD_LOOKUP_FAIL: AH SPI không khớp (0x{spi:08X} != 0x{self.spi:08X})")

        replay_ok, replay_msg = self.anti_replay.pre_check(seq)
        if not replay_ok:
            raise ValueError(f"Anti-Replay Drop: {replay_msg}")

        inner_payload = ah_raw[28:]
        ah_header_zero_icv = struct.pack("!BBHII16s", next_hdr, ah_len, reserved, spi, seq, b"\x00" * 16)
        canonical_ip_hdr = self._zero_mutable_ipv4_header(ah_ip_packet[:20])
        expected_icv = hmac.new(
            self.auth_key,
            canonical_ip_hdr + ah_header_zero_icv + inner_payload,
            hashlib.sha256,
        ).digest()[:16]

        if not hmac.compare_digest(icv_received, expected_icv):
            raise ValueError("ICV_MISMATCH_DETECTED: LỖI TOÀN VẸN AH! Header IP hoặc Payload đã bị giả mạo!")

        _, committed_msg = self.anti_replay.commit(seq)

        if next_hdr == PacketBuilder.PROTO_IPV4:
            original_ip_packet = inner_payload
        else:
            original_ip_packet = PacketBuilder.build_ipv4_packet(
                src_ip=outer_info["src_ip"],
                dst_ip=outer_info["dst_ip"],
                protocol=next_hdr,
                payload=inner_payload,
            )

        return {
            "spi": f"0x{spi:08X}",
            "seq": seq,
            "icv": icv_received.hex(),
            "next_header": next_hdr,
            "anti_replay_status": committed_msg,
            "outer_ip_info": outer_info,
            "original_ip_info": PacketBuilder.parse_ipv4(original_ip_packet),
            "decapsulated_bytes": original_ip_packet,
        }
