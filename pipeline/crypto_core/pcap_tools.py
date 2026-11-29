"""
===============================================================================
BỘ XUẤT VÀ GIẢI MÃ GÓI TIN WIRESHARK PCAP 4 TẦNG (LIBPCAP BINARY & DISSECTOR)
===============================================================================
- Ghi file nhị phân `.pcap` chuẩn Global Header `0xa1b2c3d4` (Ethernet II 0x0800).
- Bóc tách cây giao thức 4 tầng:
    Layer 2 (Ethernet II) -> Layer 3 (IPv4) -> Layer 4 (ESP / AH / UDP 4500 / ICMP)
- Tương thích 100% với phần mềm Wireshark và giao diện Trình soi gói tin Web.
===============================================================================
"""

from __future__ import annotations

import os
import struct
import time
from typing import Any, Dict, List

from .esp_ah_engine import AntiReplayWindow, PacketBuilder


class PCAPWriter:
    """Ghi danh sách gói tin IPv4 ra file .pcap chuẩn libpcap để mở trên Wireshark."""

    def __init__(self, filename: str):
        self.filename = filename
        self.packets: List[bytes] = []

    def add_packet(
        self,
        ip_packet_bytes: bytes,
        src_mac: str = "00:11:22:33:44:55",
        dst_mac: str = "66:77:88:99:aa:bb",
    ) -> int:
        src_mac_bytes = bytes.fromhex(src_mac.replace(":", ""))
        dst_mac_bytes = bytes.fromhex(dst_mac.replace(":", ""))
        eth_header = dst_mac_bytes + src_mac_bytes + struct.pack("!H", 0x0800)
        self.packets.append(eth_header + ip_packet_bytes)
        return len(self.packets)

    def write(self) -> str:
        os.makedirs(os.path.dirname(os.path.abspath(self.filename)), exist_ok=True)
        with open(self.filename, "wb") as f:
            global_header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
            f.write(global_header)
            now = time.time()
            base_sec = int(now)
            base_usec = int((now - base_sec) * 1_000_000)

            for idx, pkt in enumerate(self.packets):
                sec = base_sec + ((base_usec + idx * 50_000) // 1_000_000)
                usec = (base_usec + idx * 50_000) % 1_000_000
                pkt_len = len(pkt)
                f.write(struct.pack("<IIII", sec, usec, pkt_len, pkt_len))
                f.write(pkt)
        return os.path.abspath(self.filename)


class IPsecPcapDissector:
    """Bộ phân tích gói tin PCAP chuyên sâu cho lưu lượng ICMP, ESP, AH và NAT-T."""

    def __init__(self, pcap_path: str):
        self.pcap_path = pcap_path
        self.packets: List[Dict[str, Any]] = []
        self.replay_tracker = AntiReplayWindow(window_size=64)

    def parse(self) -> List[Dict[str, Any]]:
        if not os.path.exists(self.pcap_path):
            raise FileNotFoundError(f"Không tìm thấy file PCAP: {self.pcap_path}")

        with open(self.pcap_path, "rb") as f:
            data = f.read()

        if len(data) < 24:
            raise ValueError("File PCAP quá ngắn (< 24 bytes Global Header)")

        magic = data[0:4]
        endian = "<" if magic == b"\xd4\xc3\xb2\xa1" else ">"
        offset = 24
        idx = 1
        self.packets = []

        while offset + 16 <= len(data):
            ts_sec, ts_usec, incl_len, _ = struct.unpack(f"{endian}IIII", data[offset : offset + 16])
            offset += 16
            if offset + incl_len > len(data):
                break
            raw_pkt = data[offset : offset + incl_len]
            offset += incl_len
            self.packets.append(self._dissect_frame(idx, ts_sec, ts_usec, raw_pkt))
            idx += 1

        return self.packets

    def _dissect_frame(self, idx: int, ts_sec: int, ts_usec: int, raw: bytes) -> Dict[str, Any]:
        pkt: Dict[str, Any] = {
            "index": idx,
            "timestamp": f"{ts_sec}.{ts_usec:06d}",
            "raw_length": len(raw),
            "layers": {},
        }
        if len(raw) < 14:
            return pkt

        dst_mac = ":".join(f"{b:02x}" for b in raw[0:6])
        src_mac = ":".join(f"{b:02x}" for b in raw[6:12])
        eth_type = struct.unpack("!H", raw[12:14])[0]
        pkt["layers"]["ethernet"] = {
            "src_mac": src_mac,
            "dst_mac": dst_mac,
            "eth_type": f"0x{eth_type:04x}",
        }

        if eth_type == 0x0800 and len(raw) >= 34:
            ip_info = PacketBuilder.parse_ipv4(raw[14:])
            proto = ip_info["protocol"]
            proto_label = {
                1: "ICMP (1)",
                6: "TCP (6)",
                17: "UDP (17)",
                50: "IPsec ESP (50)",
                51: "IPsec AH (51)",
            }.get(proto, f"Proto ({proto})")

            pkt["layers"]["ipv4"] = {
                "src_ip": ip_info["src_ip"],
                "dst_ip": ip_info["dst_ip"],
                "protocol": proto_label,
                "ttl": ip_info["ttl"],
                "df_bit": ip_info["df_bit"],
                "total_len": ip_info["total_length"],
                "checksum": f"0x{ip_info['checksum']:04x}",
            }
            l4 = ip_info["payload"]
            if proto == 50:
                self._dissect_esp(pkt, l4)
            elif proto == 51:
                self._dissect_ah(pkt, l4)
            elif proto == 17 and len(l4) >= 8:
                sport, dport, ulen, uchk = struct.unpack("!HHHH", l4[:8])
                pkt["layers"]["udp"] = {"src_port": sport, "dst_port": dport, "length": ulen}
                if sport == 4500 or dport == 4500:
                    if len(l4[8:]) >= 4 and l4[8:12] == b"\x00\x00\x00\x00":
                        pkt["layers"]["udp"]["nat_t"] = "IKEv2 over UDP 4500 (Non-ESP Marker)"
                    else:
                        pkt["layers"]["udp"]["nat_t"] = "ESP-in-UDP NAT-Traversal (RFC 3948)"
                        self._dissect_esp(pkt, l4[8:])
            elif proto == 1 and len(l4) >= 8:
                icmp = PacketBuilder.parse_icmp(l4)
                pkt["layers"]["icmp"] = {
                    "type": icmp["type"],
                    "code": icmp["code"],
                    "sequence": icmp["sequence"],
                    "payload_preview": icmp["payload"][:40].decode("utf-8", errors="replace"),
                }

        return pkt

    def _dissect_esp(self, pkt: Dict[str, Any], raw: bytes) -> None:
        if len(raw) < 8:
            return
        spi, seq = struct.unpack("!II", raw[:8])
        ok, verdict = self.replay_tracker.check_and_update(seq)
        pkt["layers"]["esp"] = {
            "spi": f"0x{spi:08X}",
            "seq_num": seq,
            "anti_replay_ok": ok,
            "anti_replay_verdict": verdict,
            "iv_preview": raw[8:24].hex().upper() if len(raw) >= 24 else "",
            "icv_hex": raw[-16:].hex().upper() if len(raw) >= 24 else "",
            "encrypted_len": max(0, len(raw) - 24),
        }

    def _dissect_ah(self, pkt: Dict[str, Any], raw: bytes) -> None:
        if len(raw) < 28:
            return
        next_hdr, ah_len, _, spi, seq, icv = struct.unpack("!BBHII16s", raw[:28])
        ok, verdict = self.replay_tracker.check_and_update(seq)
        pkt["layers"]["ah"] = {
            "spi": f"0x{spi:08X}",
            "seq_num": seq,
            "next_header": next_hdr,
            "ah_len_words": ah_len,
            "icv_hex": icv.hex().upper(),
            "anti_replay_ok": ok,
            "anti_replay_verdict": verdict,
        }
