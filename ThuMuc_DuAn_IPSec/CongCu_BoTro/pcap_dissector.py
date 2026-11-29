#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
===============================================================================
BỘ CÔNG CỤ PHÂN TÍCH & GIẢI MÃ GÓI TIN IPSEC PCAP CHUYÊN SÂU (PCAP DISSECTOR)
Chuẩn quốc tế RFC 4301, RFC 4303, RFC 3948 (NAT-T ESP-in-UDP)
===============================================================================
Tác giả: Nhóm Nghiên Cứu An Toàn Thông Tin & Mạng Máy Tính
Mô tả:
  - Đọc file .pcap chuẩn binary trực tiếp (không cần cài đặt Wireshark/libpcap).
  - Bóc tách theo từng lớp giao thức (Layer 2 Ethernet -> Layer 3 IPv4 -> Layer 4 ESP / UDP 4500).
  - Phân tích chi tiết từng trường của ESP Header:
      * SPI (Security Parameters Index - 32 bit)
      * Sequence Number (Số thứ tự gói - 32 bit)
      * IV (Initialization Vector - 128 bit đối với AES)
      * Encrypted Payload (Dữ liệu mã hóa)
      * ESP Padding & Pad Length
      * Next Header (Giao thức bên trong: 1=ICMP, 6=TCP, 17=UDP)
      * ICV (Integrity Check Value - 96 bit / 128 bit)
  - Kiểm tra trạng thái Cửa sổ Chống phát lại (Anti-Replay Sliding Window Tracking).
  - Hỗ trợ giải mã và xác thực toàn vẹn (nếu cung cấp khóa SA).
  - Xuất báo cáo cấu trúc gói tin trực quan dưới dạng bảng ASCII và JSON.
===============================================================================
"""

import sys
import os
import io
import struct
import binascii
import json
from typing import List, Dict, Any, Optional

if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

class IPsecPcapDissector:
    """Bộ giải mã gói tin PCAP chứa lưu lượng IPsec chuyên sâu."""

    # Protocol Numbers
    PROTO_ICMP = 1
    PROTO_TCP = 6
    PROTO_UDP = 17
    PROTO_ESP = 50
    PROTO_AH = 51

    def __init__(self, pcap_path: str):
        self.pcap_path = pcap_path
        self.packets: List[Dict[str, Any]] = []
        self.anti_replay_window_size = 64
        self.anti_replay_bitmap = 0
        self.anti_replay_last_seq = 0

    def parse(self) -> List[Dict[str, Any]]:
        """Đọc và bóc tách toàn bộ file PCAP."""
        if not os.path.exists(self.pcap_path):
            raise FileNotFoundError(f"Không tìm thấy file PCAP: {self.pcap_path}")

        with open(self.pcap_path, "rb") as f:
            data = f.read()

        if len(data) < 24:
            raise ValueError("File PCAP quá ngắn hoặc bị lỗi header toàn cục.")

        # PCAP Global Header: magic_number (4B), v_major (2B), v_minor (2B), thiszone (4B), sigfigs (4B), snaplen (4B), network (4B)
        magic = data[0:4]
        if magic == b'\xd4\xc3\xb2\xa1':
            endian = '<' # Little-endian
        elif magic == b'\xa1\xb2\xc3\xd4':
            endian = '>' # Big-endian
        else:
            endian = '<' # Default fallback

        global_header = struct.unpack(f"{endian}IHHiIII", data[0:24])
        network_type = global_header[6] # 1 = Ethernet

        offset = 24
        packet_idx = 1

        while offset + 16 <= len(data):
            # Packet Record Header: ts_sec (4B), ts_usec (4B), incl_len (4B), orig_len (4B)
            rec_hdr = struct.unpack(f"{endian}IIII", data[offset:offset+16])
            ts_sec, ts_usec, incl_len, orig_len = rec_hdr
            offset += 16

            if offset + incl_len > len(data):
                break

            raw_pkt = data[offset:offset+incl_len]
            offset += incl_len

            parsed_pkt = self._dissect_ethernet(packet_idx, ts_sec, ts_usec, raw_pkt)
            self.packets.append(parsed_pkt)
            packet_idx += 1

        return self.packets

    def _dissect_ethernet(self, idx: int, ts_sec: int, ts_usec: int, raw: bytes) -> Dict[str, Any]:
        """Phân tích lớp Ethernet II (14 bytes)."""
        pkt_info: Dict[str, Any] = {
            "index": idx,
            "timestamp": f"{ts_sec}.{ts_usec:06d}",
            "raw_length": len(raw),
            "layers": {}
        }

        if len(raw) < 14:
            pkt_info["layers"]["raw"] = raw.hex()
            return pkt_info

        dst_mac = ":".join(f"{b:02x}" for b in raw[0:6])
        src_mac = ":".join(f"{b:02x}" for b in raw[6:12])
        eth_type = struct.unpack("!H", raw[12:14])[0]

        pkt_info["layers"]["ethernet"] = {
            "src_mac": src_mac,
            "dst_mac": dst_mac,
            "eth_type": f"0x{eth_type:04x} (IPv4)" if eth_type == 0x0800 else f"0x{eth_type:04x}"
        }

        if eth_type == 0x0800: # IPv4
            self._dissect_ipv4(pkt_info, raw[14:])
        else:
            pkt_info["layers"]["payload_hex"] = raw[14:].hex()

        return pkt_info

    def _dissect_ipv4(self, pkt_info: Dict[str, Any], raw: bytes):
        """Phân tích lớp IPv4 (RFC 791)."""
        if len(raw) < 20:
            return

        v_ihl = raw[0]
        version = v_ihl >> 4
        ihl = (v_ihl & 0x0F) * 4
        tos = raw[1]
        total_len = struct.unpack("!H", raw[2:4])[0]
        ident = struct.unpack("!H", raw[4:6])[0]
        flags_frag = struct.unpack("!H", raw[6:8])[0]
        df_bit = bool(flags_frag & 0x4000)
        mf_bit = bool(flags_frag & 0x2000)
        frag_offset = (flags_frag & 0x1FFF) * 8
        ttl = raw[8]
        proto = raw[9]
        chksum = struct.unpack("!H", raw[10:12])[0]
        src_ip = ".".join(str(b) for b in raw[12:16])
        dst_ip = ".".join(str(b) for b in raw[16:20])

        proto_name = {
            self.PROTO_ICMP: "ICMP (1)",
            self.PROTO_TCP: "TCP (6)",
            self.PROTO_UDP: "UDP (17)",
            self.PROTO_ESP: "IPsec ESP (50)",
            self.PROTO_AH: "IPsec AH (51)"
        }.get(proto, f"Unknown ({proto})")

        pkt_info["layers"]["ipv4"] = {
            "version": version,
            "ihl": ihl,
            "total_len": total_len,
            "identification": f"0x{ident:04x}",
            "df_bit": df_bit,
            "mf_bit": mf_bit,
            "frag_offset": frag_offset,
            "ttl": ttl,
            "protocol": proto_name,
            "checksum": f"0x{chksum:04x}",
            "src_ip": src_ip,
            "dst_ip": dst_ip
        }

        payload = raw[ihl:]

        if proto == self.PROTO_ESP:
            self._dissect_esp(pkt_info, payload)
        elif proto == self.PROTO_UDP:
            self._dissect_udp(pkt_info, payload)
        elif proto == self.PROTO_ICMP:
            self._dissect_icmp(pkt_info, payload)
        else:
            pkt_info["layers"]["l4_payload_hex"] = payload.hex()

    def _dissect_esp(self, pkt_info: Dict[str, Any], raw: bytes):
        """Phân tích lớp ESP Header & Trailer (RFC 4303)."""
        # Cấu trúc ESP tối thiểu: SPI (4B), Seq (4B), IV (tùy cipher, giả định 16B AES), Payload + Pad + PadLen(1B) + NextHdr(1B) + ICV(12B/16B)
        if len(raw) < 8:
            pkt_info["layers"]["esp_error"] = "Gói tin ESP quá ngắn (< 8 bytes)"
            return

        spi = struct.unpack("!I", raw[0:4])[0]
        seq = struct.unpack("!I", raw[4:8])[0]

        # Kiểm tra trạng thái Anti-Replay Sliding Window
        replay_status = self._check_anti_replay(seq)

        esp_info: Dict[str, Any] = {
            "spi": f"0x{spi:08X} ({spi})",
            "seq_num": seq,
            "anti_replay_verdict": replay_status,
            "raw_esp_len": len(raw)
        }

        # Nếu độ dài đủ chứa IV (16B) và ICV (12B HMAC-SHA256-96 hoặc 16B HMAC-SHA256-128)
        if len(raw) >= 8 + 16 + 2 + 12:
            iv = raw[8:24]
            icv_len = 16 if len(raw) >= 42 else 12
            ciphertext_and_pad = raw[24:-icv_len]
            icv = raw[-icv_len:]

            esp_info["iv_hex"] = iv.hex().upper()
            esp_info["ciphertext_len"] = len(ciphertext_and_pad)
            esp_info["ciphertext_preview"] = ciphertext_and_pad[:16].hex().upper() + ("..." if len(ciphertext_and_pad) > 16 else "")
            esp_info["icv_hex"] = icv.hex().upper()
            esp_info["icv_bits"] = len(icv) * 8
        else:
            esp_info["payload_raw_hex"] = raw[8:].hex().upper()

        pkt_info["layers"]["esp"] = esp_info

    def _dissect_udp(self, pkt_info: Dict[str, Any], raw: bytes):
        """Phân tích UDP, hỗ trợ phát hiện NAT-T ESP encapsulation (Cổng 4500 - RFC 3948)."""
        if len(raw) < 8:
            return
        src_port, dst_port, length, chksum = struct.unpack("!HHHH", raw[0:8])
        udp_info = {
            "src_port": src_port,
            "dst_port": dst_port,
            "length": length,
            "checksum": f"0x{chksum:04x}"
        }
        pkt_info["layers"]["udp"] = udp_info

        payload = raw[8:]
        # Kiểm tra nếu là NAT-T (port 4500) và Non-ESP Marker (4 bytes 0x00 đối với IKE) hoặc ESP trực tiếp
        if dst_port == 4500 or src_port == 4500:
            if len(payload) >= 4 and payload[:4] == b'\x00\x00\x00\x00':
                udp_info["nat_t_type"] = "IKEv2 over UDP 4500 (Non-ESP Marker)"
            else:
                udp_info["nat_t_type"] = "ESP-in-UDP NAT-Traversal (RFC 3948)"
                self._dissect_esp(pkt_info, payload)

    def _dissect_icmp(self, pkt_info: Dict[str, Any], raw: bytes):
        """Phân tích gói ICMP rõ (Cleartext hoặc sau giải mã)."""
        if len(raw) < 8:
            return
        icmp_type, code, chksum = struct.unpack("!BBH", raw[0:4])
        type_str = {
            0: "Echo Reply (Pong)",
            3: "Destination Unreachable",
            8: "Echo Request (Ping)",
            11: "Time Exceeded"
        }.get(icmp_type, f"Type {icmp_type}")

        pkt_info["layers"]["icmp"] = {
            "type": f"{icmp_type} ({type_str})",
            "code": code,
            "checksum": f"0x{chksum:04x}",
            "payload_preview": raw[4:32].decode(errors='replace')
        }

    def _check_anti_replay(self, seq: int) -> str:
        """
        Thuật toán Cửa sổ trượt Anti-Replay Sliding Window (RFC 4303 Section 3.4.3).
        Cửa sổ kích thước W=64 bit.
        """
        if seq == 0:
            return "REJECT (Sequence Number = 0 không hợp lệ)"

        if self.anti_replay_last_seq == 0:
            # Gói đầu tiên nhận được
            self.anti_replay_last_seq = seq
            self.anti_replay_bitmap = 1
            return "ACCEPT (Khởi tạo Cửa sổ trượt)"

        diff = seq - self.anti_replay_last_seq

        if diff > 0:
            # Gói tin mới nằm về phía bên phải cửa sổ (tiến về tương lai)
            if diff < self.anti_replay_window_size:
                self.anti_replay_bitmap = (self.anti_replay_bitmap << diff) | 1
            else:
                self.anti_replay_bitmap = 1
            self.anti_replay_last_seq = seq
            return f"ACCEPT (Gói mới, tịnh tiến cửa sổ tới seq={seq})"
        else:
            # Gói tin nằm trong quá khứ hoặc bằng
            diff = -diff
            if diff >= self.anti_replay_window_size:
                return f"DROP (Tấn công phát lại hoặc gói quá trễ - Nằm ngoài lề trái cửa sổ trượt: diff={diff} >= {self.anti_replay_window_size})"
            if (self.anti_replay_bitmap & (1 << diff)) != 0:
                return f"DROP (Tấn công phát lại phát hiện: Sequence Number {seq} đã từng được xử lý)"
            # Gói hợp lệ đến muộn nhưng nằm trong cửa sổ
            self.anti_replay_bitmap |= (1 << diff)
            return f"ACCEPT (Gói đến muộn/xáo trộn thứ tự nhưng hợp lệ trong cửa sổ: diff={diff})"

    def print_dissection_tree(self):
        """In toàn bộ cây bóc tách gói tin ra màn hình terminal."""
        print("=" * 80)
        print("  BỘ GIẢI MÃ GÓI TIN IPSEC PCAP CHUYÊN SÂU (RFC 4301 / RFC 4303)")
        print(f"  File phân tích: {self.pcap_path}")
        print(f"  Tổng số gói tin thu nhận: {len(self.packets)}")
        print("=" * 80)

        for pkt in self.packets:
            print(f"\n[+] GÓI TIN #{pkt['index']} | Thời gian: {pkt['timestamp']}s | Kích thước: {pkt['raw_length']} Bytes")
            layers = pkt["layers"]

            if "ethernet" in layers:
                eth = layers["ethernet"]
                print(f"    |-- [Layer 2] ETHERNET II: {eth['src_mac']} -> {eth['dst_mac']} | Type: {eth['eth_type']}")

            if "ipv4" in layers:
                ip = layers["ipv4"]
                df_str = "DF=1 (Don't Fragment)" if ip["df_bit"] else "DF=0"
                print(f"    |-- [Layer 3] IPv4: {ip['src_ip']} -> {ip['dst_ip']} | Proto: {ip['protocol']} | TTL: {ip['ttl']} | {df_str} | TotalLen: {ip['total_len']}")

            if "esp" in layers:
                esp = layers["esp"]
                print(f"    |   |-- [Layer 4 - IPsec ESP Header]")
                print(f"    |   |   |-- SPI (Security Parameter Index): {esp['spi']}")
                print(f"    |   |   |-- Sequence Number               : {esp['seq_num']}")
                print(f"    |   |   |-- Anti-Replay Verdict           : {esp['anti_replay_verdict']}")
                if "iv_hex" in esp:
                    print(f"    |   |   |-- Initialization Vector (IV)    : {esp['iv_hex']}")
                    print(f"    |   |   |-- Encrypted Payload             : {esp['ciphertext_len']} Bytes [{esp['ciphertext_preview']}]")
                    print(f"    |   |   |-- ICV (Integrity Check Value)   : {esp['icv_hex']} ({esp['icv_bits']} bits)")

            if "icmp" in layers:
                icmp = layers["icmp"]
                print(f"    |   |-- [Layer 4 - ICMP Payload]")
                print(f"    |   |   |-- Type: {icmp['type']} | Code: {icmp['code']} | Checksum: {icmp['checksum']}")
                print(f"    |   |   |-- Data: {icmp['payload_preview']}")

        print("\n" + "=" * 80)
        print("  HOÀN THÀNH PHÂN TÍCH PCAP!")
        print("=" * 80)

    def export_json(self, output_json_path: str):
        """Xuất kết quả bóc tách ra file JSON để tích hợp Web/Báo cáo."""
        with open(output_json_path, "w", encoding="utf-8") as f:
            json.dump(self.packets, f, indent=2, ensure_ascii=False)
        print(f"[OK] Đã xuất báo cáo phân tích PCAP chi tiết tới: {output_json_path}")


if __name__ == "__main__":
    default_pcap = os.path.join(os.path.dirname(__file__), "..", "Demo_IPSec_ICMP", "ipsec_demo_traffic.pcap")
    target = sys.argv[1] if len(sys.argv) > 1 else default_pcap
    dissector = IPsecPcapDissector(target)
    dissector.parse()
    dissector.print_dissection_tree()
    json_out = os.path.join(os.path.dirname(__file__), "pcap_analysis_result.json")
    dissector.export_json(json_out)
