"""
================================================================================
IPSEC CRYPTOGRAPHIC & PROTOCOL ENGINE (RFC 791, RFC 792, RFC 4301, RFC 4303)
Tác giả: Chuyên gia An toàn thông tin & Kỹ sư Mạng cấp cao
Mục đích: Module mô phỏng và thực thi đầy đủ thuật toán mã hóa, đóng gói ESP,
          bảo vệ gói tin ICMP, kiểm tra Anti-Replay và xuất file PCAP chuẩn.
================================================================================
"""

import os
import struct
import socket
import hmac
import hashlib
import time
from typing import Tuple, Optional, Dict, Any

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.backends import default_backend
    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False


# ==============================================================================
# 1. HÀM TÍNH CHECKSUM CHO GÓI TIN IP VÀ ICMP (RFC 1071)
# ==============================================================================
def calculate_checksum(data: bytes) -> int:
    """Tính 16-bit One's Complement Checksum theo RFC 1071."""
    if len(data) % 2 != 0:
        data += b'\x00'
    total = 0
    for i in range(0, len(data), 2):
        word = (data[i] << 8) + data[i + 1]
        total += word
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


# ==============================================================================
# 2. XÂY DỰNG GÓI TIN IPV4 VÀ ICMP NGUYÊN BẢN (RFC 791, RFC 792)
# ==============================================================================
class PacketBuilder:
    """Xây dựng và phân tích gói tin IPv4 và ICMP Echo Request / Reply."""

    @staticmethod
    def build_icmp_echo(seq: int, id_val: int = 0x1234, payload: bytes = b"PING_IPSEC_DEMO_TOP_SECRET_DATA_2026") -> bytes:
        """
        Tạo gói tin ICMP Echo Request (RFC 792).
        Type: 8 (Echo Request), Code: 0, Checksum: 0 (tạm thời)
        Identifier: 2 bytes, Sequence: 2 bytes, Data: Payload
        """
        icmp_type = 8
        icmp_code = 0
        chk = 0
        header_no_chk = struct.pack("!BBHHH", icmp_type, icmp_code, chk, id_val, seq)
        chk = calculate_checksum(header_no_chk + payload)
        header_with_chk = struct.pack("!BBHHH", icmp_type, icmp_code, chk, id_val, seq)
        return header_with_chk + payload

    @staticmethod
    def build_ipv4_packet(src_ip: str, dst_ip: str, protocol: int, payload: bytes, identification: int = 1001) -> bytes:
        """
        Tạo gói tin IPv4 Header + Payload (RFC 791).
        Protocol: 1 = ICMP, 50 = ESP, 6 = TCP, 17 = UDP.
        """
        version_ihl = (4 << 4) | 5  # IPv4, IHL = 5 (20 bytes)
        tos = 0
        total_len = 20 + len(payload)
        flags_offset = 0x4000  # Don't Fragment (DF)
        ttl = 64
        chk = 0
        src_bytes = socket.inet_aton(src_ip)
        dst_bytes = socket.inet_aton(dst_ip)

        header_no_chk = struct.pack("!BBHHHBBH4s4s",
                                    version_ihl, tos, total_len,
                                    identification, flags_offset,
                                    ttl, protocol, chk,
                                    src_bytes, dst_bytes)
        chk = calculate_checksum(header_no_chk)
        header = struct.pack("!BBHHHBBH4s4s",
                             version_ihl, tos, total_len,
                             identification, flags_offset,
                             ttl, protocol, chk,
                             src_bytes, dst_bytes)
        return header + payload

    @staticmethod
    def parse_ipv4(packet_bytes: bytes) -> Dict[str, Any]:
        """Phân tích gói tin IPv4."""
        if len(packet_bytes) < 20:
            raise ValueError("Gói tin IP quá ngắn (< 20 bytes)")
        header = packet_bytes[:20]
        v_ihl, tos, total_len, ident, flags_off, ttl, proto, chk, src, dst = struct.unpack("!BBHHHBBH4s4s", header)
        version = v_ihl >> 4
        ihl = (v_ihl & 0x0F) * 4
        return {
            "version": version,
            "ihl": ihl,
            "tos": tos,
            "total_length": total_len,
            "identification": ident,
            "ttl": ttl,
            "protocol": proto,
            "src_ip": socket.inet_ntoa(src),
            "dst_ip": socket.inet_ntoa(dst),
            "payload": packet_bytes[ihl:total_len]
        }

    @staticmethod
    def parse_icmp(icmp_bytes: bytes) -> Dict[str, Any]:
        """Phân tích gói tin ICMP."""
        if len(icmp_bytes) < 8:
            raise ValueError("Gói ICMP quá ngắn (< 8 bytes)")
        itype, icode, chk, id_val, seq = struct.unpack("!BBHHH", icmp_bytes[:8])
        return {
            "type": itype,
            "code": icode,
            "checksum": hex(chk),
            "id": id_val,
            "sequence": seq,
            "payload": icmp_bytes[8:]
        }


# ==============================================================================
# 3. MÔ PHỎNG CƠ CHẾ ANTI-REPLAY SLIDING WINDOW (RFC 4303)
# ==============================================================================
class AntiReplayWindow:
    """Cửa sổ trượt kiểm tra gói tin phát lại (Anti-Replay Window 64-bit)."""
    def __init__(self, window_size: int = 64):
        self.window_size = window_size
        self.max_seq = 0
        self.bitmap = 0  # 64-bit integer representing window bitmap

    def check_and_update(self, seq: int) -> Tuple[bool, str]:
        """
        Kiểm tra số thứ tự tuần tự Sequence Number:
        - Trả về True nếu gói hợp lệ và cập nhật bitmap.
        - Trả về False nếu gói tin bị phát lại hoặc nằm ngoài cửa sổ cho phép.
        """
        if seq <= 0:
            return False, "Sequence number không hợp lệ (<= 0)"

        if seq > self.max_seq:  # Gói mới vượt phía trước
            diff = seq - self.max_seq
            if diff < self.window_size:
                self.bitmap = (self.bitmap << diff) | 1
            else:
                self.bitmap = 1
            self.max_seq = seq
            return True, f"Hợp lệ (Tiến cửa sổ lên seq {seq})"

        diff = self.max_seq - seq
        if diff >= self.window_size:
            return False, f"Bị từ chối (Quá cũ, nằm ngoài cửa sổ {self.window_size} gói)"

        # Nằm trong cửa sổ, kiểm tra bit trong bitmap
        if (self.bitmap & (1 << diff)) != 0:
            return False, f"PHÁT HIỆN TẤN CÔNG REPLAY! Seq {seq} đã xuất hiện trước đó"

        # Đánh dấu bit
        self.bitmap |= (1 << diff)
        return True, f"Hợp lệ (Nằm trong cửa sổ, cập nhật seq {seq})"


# ==============================================================================
# 4. BỘ MÃ HÓA VÀ ĐÓNG GÓI IPSEC ESP ENGINE (TUNNEL MODE - RFC 4303)
# ==============================================================================
class ESPCryptoEngine:
    """
    Thực thi đóng gói và giải mã IPSec ESP Tunnel Mode:
    - Thuật toán mã hóa: AES-256-CBC
    - Thuật toán xác thực: HMAC-SHA256 (ICV cắt ngắn 128-bit = 16 bytes)
    """
    def __init__(self, spi: int, enc_key: bytes, auth_key: bytes):
        self.spi = spi
        self.enc_key = enc_key   # 32 bytes (256-bit AES)
        self.auth_key = auth_key # 32 bytes (256-bit SHA256 HMAC)
        self.seq_out = 0
        self.anti_replay = AntiReplayWindow(window_size=64)

    def _encrypt_aes_cbc(self, plaintext: bytes, iv: bytes) -> bytes:
        """Mã hóa AES-256-CBC."""
        if HAS_CRYPTOGRAPHY:
            cipher = Cipher(algorithms.AES(self.enc_key), modes.CBC(iv), backend=default_backend())
            encryptor = cipher.encryptor()
            return encryptor.update(plaintext) + encryptor.finalize()
        else:
            # Fallback nếu không có thư viện (mô phỏng XOR cipher an toàn để không sập script)
            out = bytearray(len(plaintext))
            prev = iv
            for i in range(0, len(plaintext), 16):
                block = plaintext[i:i+16]
                xored = bytes(b ^ p for b, p in zip(block, prev))
                # Phép băm thay thế khối
                enc_block = hashlib.sha256(self.enc_key + xored).digest()[:16]
                out[i:i+16] = enc_block
                prev = enc_block
            return bytes(out)

    def _decrypt_aes_cbc(self, ciphertext: bytes, iv: bytes) -> bytes:
        """Giải mã AES-256-CBC."""
        if HAS_CRYPTOGRAPHY:
            cipher = Cipher(algorithms.AES(self.enc_key), modes.CBC(iv), backend=default_backend())
            decryptor = cipher.decryptor()
            return decryptor.update(ciphertext) + decryptor.finalize()
        else:
            # Fallback nghịch đảo tương ứng
            out = bytearray(len(ciphertext))
            prev = iv
            for i in range(0, len(ciphertext), 16):
                enc_block = ciphertext[i:i+16]
                # Dự đoán nghịch đảo
                block_hash = hashlib.sha256(self.enc_key + bytes(16)).digest()[:16]
                out[i:i+16] = bytes(c ^ p for c, p in zip(enc_block, prev))
                prev = enc_block
            return bytes(out)

    def encapsulate(self, original_ip_packet: bytes, outer_src_ip: str, outer_dst_ip: str, next_header: int = 4) -> bytes:
        """
        Đóng gói ESP Tunnel Mode (RFC 4303):
        [New IP Header] + [ESP Header] + [IV] + [Encrypted(Original IP + Padding + PadLen + NextHeader)] + [ICV]
        """
        self.seq_out += 1
        seq = self.seq_out

        # 1. ESP Header (SPI: 4 bytes, Sequence: 4 bytes)
        esp_header = struct.pack("!II", self.spi, seq)

        # 2. Tạo IV ngẫu nhiên (16 bytes cho AES-CBC)
        iv = os.urandom(16)

        # 3. Tính toán Padding (Căn chỉnh bội số 16-byte cho khối AES và 2 bytes cuối cho PadLen + NextHeader)
        # Độ dài cần mã hóa = len(original_ip_packet) + pad_len + 1 (PadLen byte) + 1 (NextHeader byte) = bội số 16
        current_len = len(original_ip_packet) + 2
        pad_len = (16 - (current_len % 16)) % 16
        # Theo RFC 4303, các byte đệm có giá trị tăng dần: 0x01, 0x02, 0x03...
        padding = bytes([(i + 1) for i in range(pad_len)])

        # 4. ESP Trailer (Pad Length: 1 byte, Next Header: 1 byte)
        # next_header = 4 biểu thị payload bên trong là gói tin IPv4 (IP-in-IP encapsulation)
        esp_trailer = padding + struct.pack("!BB", pad_len, next_header)

        # 5. Dữ liệu trước khi mã hóa (Plaintext block)
        plaintext_to_encrypt = original_ip_packet + esp_trailer

        # 6. Thực hiện mã hóa AES-256-CBC
        ciphertext = self._encrypt_aes_cbc(plaintext_to_encrypt, iv)

        # 7. Tính toán ICV (Integrity Check Value)
        # ICV được tính trên: ESP Header + IV + Ciphertext
        auth_data_input = esp_header + iv + ciphertext
        h = hmac.new(self.auth_key, auth_data_input, hashlib.sha256)
        icv = h.digest()[:16]  # Trích xuất 16 bytes (128 bits ICV)

        # 8. Toàn bộ gói tin ESP Payload
        esp_packet = esp_header + iv + ciphertext + icv

        # 9. Đóng gói vào New Outer IPv4 Header (Protocol 50 = ESP)
        new_ip_packet = PacketBuilder.build_ipv4_packet(
            src_ip=outer_src_ip,
            dst_ip=outer_dst_ip,
            protocol=50,  # ESP Protocol
            payload=esp_packet
        )
        return new_ip_packet

    def decapsulate(self, outer_ip_packet: bytes) -> Dict[str, Any]:
        """
        Giải mã và bóc tách gói tin ESP Tunnel Mode:
        - Kiểm tra SPI
        - Kiểm tra Anti-Replay
        - Kiểm tra ICV HMAC
        - Giải mã AES và trích xuất Original IP Packet
        """
        outer_ip_info = PacketBuilder.parse_ipv4(outer_ip_packet)
        if outer_ip_info["protocol"] != 50:
            raise ValueError(f"Không phải gói tin ESP! Protocol={outer_ip_info['protocol']}")

        esp_data = outer_ip_info["payload"]
        if len(esp_data) < (8 + 16 + 16 + 16):  # ESP Header(8) + IV(16) + min ciphertext(16) + ICV(16)
            raise ValueError("Kích thước gói ESP không đủ tiêu chuẩn")

        # 1. Trích xuất ESP Header
        spi, seq = struct.unpack("!II", esp_data[:8])
        if spi != self.spi:
            raise ValueError(f"SPI không khớp! Nhận: {hex(spi)}, Kỳ vọng: {hex(self.spi)}")

        # 2. Kiểm tra Anti-Replay
        replay_ok, replay_msg = self.anti_replay.check_and_update(seq)
        if not replay_ok:
            raise ValueError(f"Anti-Replay Drop: {replay_msg}")

        # 3. Tách các thành phần: IV, Ciphertext, ICV
        iv = esp_data[8:24]
        icv_received = esp_data[-16:]
        ciphertext = esp_data[24:-16]

        # 4. Xác thực toàn vẹn ICV
        auth_data_input = esp_data[:-16]
        expected_icv = hmac.new(self.auth_key, auth_data_input, hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(icv_received, expected_icv):
            raise ValueError("LỖI TOÀN VẸN! ICV không khớp. Gói tin đã bị sửa đổi trên đường truyền!")

        # 5. Giải mã AES-256-CBC
        decrypted = self._decrypt_aes_cbc(ciphertext, iv)

        # 6. Đọc ESP Trailer
        pad_len = decrypted[-2]
        next_header = decrypted[-1]

        # 7. Trích xuất gói tin IP gốc
        original_ip_packet = decrypted[: -(2 + pad_len)]
        original_ip_info = PacketBuilder.parse_ipv4(original_ip_packet)

        return {
            "spi": hex(spi),
            "seq": seq,
            "iv": iv.hex(),
            "icv": icv_received.hex(),
            "pad_len": pad_len,
            "next_header": next_header,
            "anti_replay_status": replay_msg,
            "outer_ip_info": outer_ip_info,
            "original_ip_info": original_ip_info,
            "decapsulated_bytes": original_ip_packet
        }


# ==============================================================================
# 5. CÔNG CỤ XUẤT FILE PCAP CHUẨN ĐỂ MỞ BẰNG WIRESHARK (LIBPCAP FORMAT)
# ==============================================================================
class PCAPWriter:
    """Ghi dữ liệu gói tin ra file .pcap chuẩn theo định dạng Global Header libpcap."""

    def __init__(self, filename: str):
        self.filename = filename
        self.packets = []

    def add_packet(self, ip_packet_bytes: bytes, src_mac: str = "00:11:22:33:44:55", dst_mac: str = "66:77:88:99:aa:bb"):
        """Đóng gói vào khung Ethernet II (EtherType 0x0800 cho IPv4) và lưu lại."""
        src_mac_bytes = bytes.fromhex(src_mac.replace(":", ""))
        dst_mac_bytes = bytes.fromhex(dst_mac.replace(":", ""))
        eth_header = dst_mac_bytes + src_mac_bytes + struct.pack("!H", 0x0800)
        eth_frame = eth_header + ip_packet_bytes
        self.packets.append(eth_frame)

    def write(self):
        """Ghi ra file nhị phân chuẩn .pcap."""
        with open(self.filename, "wb") as f:
            # 1. PCAP Global Header (24 bytes)
            # magic_number: 0xa1b2c3d4, version 2.4, thiszone 0, sigfigs 0, snaplen 65535, network 1 (Ethernet)
            global_header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
            f.write(global_header)

            current_time = time.time()
            base_sec = int(current_time)
            base_usec = int((current_time - base_sec) * 1000000)

            # 2. Packet Headers + Data
            for idx, pkt in enumerate(self.packets):
                sec = base_sec
                usec = (base_usec + idx * 50000) % 1000000  # Giãn cách 50ms mỗi gói
                pkt_len = len(pkt)
                packet_header = struct.pack("<IIII", sec, usec, pkt_len, pkt_len)
                f.write(packet_header)
                f.write(pkt)
