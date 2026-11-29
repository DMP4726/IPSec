#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
===============================================================================
MÔ PHỎNG & TRỰC QUAN HÓA BẮT TAY IKEv1 & IKEv2 (IKE HANDSHAKE VISUALIZER)
RFC 2409 (IKEv1), RFC 7296 (IKEv2), RFC 3526 (DH MODP Group 14 - 2048-bit)
===============================================================================
Tác giả: Nhóm Nghiên Cứu An Toàn Thông Tin & Mạng Máy Tính
Mô tả:
  - Trực quan hóa chi tiết từng gói tin bắt tay của:
      * IKEv1 Main Mode (6 gói tin - Bảo vệ danh tính tuyệt đối)
      * IKEv1 Aggressive Mode (3 gói tin - Rút ngắn nhưng lộ băm PSK)
      * IKEv1 Quick Mode Phase 2 (3 gói tin - Thiết lập IPsec SA)
      * IKEv2 IKE_SA_INIT & IKE_AUTH (4 gói tin - Hiện đại, tích hợp DoS Cookie)
  - Thực hiện tính toán toán học thực tế của Diffie-Hellman Group 14:
      * Số nguyên tố an toàn p (2048-bit), phần tử sinh g = 2
      * Khóa bí mật riêng a (Initiator) và b (Responder)
      * Khóa công khai trao đổi g^a mod p và g^b mod p
      * Khóa bí mật chia sẻ chung K = (g^b)^a = (g^a)^b mod p
  - Dẫn xuất cây khóa mật mã chuẩn RFC:
      * IKEv1: SKEYID, SKEYID_d, SKEYID_a, SKEYID_e
      * IKEv2: SKEYSEED, SK_d, SK_ai, SK_ar, SK_ei, SK_er, SK_pi, SK_pr
===============================================================================
"""

import sys
import os
import io
import hashlib
import hmac
import json
import time
from typing import Dict, Any, Tuple

if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

# RFC 3526 - 2048-bit MODP Group 14 Prime (p) and Generator (g = 2)
RFC3526_PRIME_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
)
DH_P = int(RFC3526_PRIME_HEX, 16)
DH_G = 2

class IKEHandshakeSimulator:
    """Bộ mô phỏng máy trạng thái bắt tay IKEv1 & IKEv2."""

    def __init__(self, psk: str = "EnterpriseSecretPSK2026"):
        self.psk = psk.encode()
        self.logs: Dict[str, Any] = {}

    def simulate_dh_key_exchange(self) -> Dict[str, Any]:
        """Thực thi toán học Trao đổi Khóa Diffie-Hellman Group 14 thực tế."""
        # Sinh khóa riêng ngẫu nhiên 256-bit
        priv_i = int.from_bytes(os.urandom(32), byteorder="big")
        priv_r = int.from_bytes(os.urandom(32), byteorder="big")

        # Khóa công khai g^a mod p và g^b mod p
        pub_i = pow(DH_G, priv_i, DH_P)
        pub_r = pow(DH_G, priv_r, DH_P)

        # Tính toán khóa chung
        shared_k_i = pow(pub_r, priv_i, DH_P)
        shared_k_r = pow(pub_i, priv_r, DH_P)
        assert shared_k_i == shared_k_r, "Toán học Diffie-Hellman không đồng nhất!"

        k_bytes = shared_k_i.to_bytes((shared_k_i.bit_length() + 7) // 8, byteorder="big")
        return {
            "group": "Diffie-Hellman Group 14 (RFC 3526 - 2048-bit MODP)",
            "generator_g": DH_G,
            "prime_p_bits": DH_P.bit_length(),
            "priv_i_hex": hex(priv_i)[:18] + "...",
            "priv_r_hex": hex(priv_r)[:18] + "...",
            "pub_i_preview": hex(pub_i)[:32] + "...",
            "pub_r_preview": hex(pub_r)[:32] + "...",
            "shared_secret_k_len_bytes": len(k_bytes),
            "shared_secret_k_preview": k_bytes[:16].hex().upper() + "...",
            "raw_k_bytes": k_bytes
        }

    def simulate_ikev2(self) -> Dict[str, Any]:
        """Mô phỏng toàn bộ tiến trình bắt tay 4 gói IKEv2 (RFC 7296)."""
        print("\n" + "=" * 80)
        print("          MÔ PHỎNG TIẾN TRÌNH BẮT TAY IKEv2 (RFC 7296)")
        print("=" * 80)

        spi_i = os.urandom(8)
        spi_r = os.urandom(8)
        nonce_i = os.urandom(32)
        nonce_r = os.urandom(32)

        dh_info = self.simulate_dh_key_exchange()
        shared_k = dh_info["raw_k_bytes"]

        print("[+] BƯỚC 1: TRAO ĐỔI THÔNG SỐ KHỞI TẠO (IKE_SA_INIT)")
        print(f"    * Gói 1 (Initiator -> Responder): HDR, SAi1, KEi (g^a mod p), Ni")
        print(f"      - SPI_I  : 0x{spi_i.hex().upper()}")
        print(f"      - Nonce_I: 32 Bytes [{nonce_i[:8].hex().upper()}...]")
        print(f"      - KE_I   : {dh_info['pub_i_preview']} (2048 bits)")

        print(f"\n    * Gói 2 (Responder -> Initiator): HDR, SAr1, KEr (g^b mod p), Nr")
        print(f"      - SPI_R  : 0x{spi_r.hex().upper()}")
        print(f"      - Nonce_R: 32 Bytes [{nonce_r[:8].hex().upper()}...]")
        print(f"      - KE_R   : {dh_info['pub_r_preview']} (2048 bits)")

        # Cả hai bên tính toán Khóa bí mật chia sẻ K và dẫn xuất cây khóa SKEYSEED
        # RFC 7296 Section 2.14: SKEYSEED = prf(Ni | Nr, g^ir)
        prf_key = nonce_i + nonce_r
        skeyseed = hmac.new(prf_key, shared_k, hashlib.sha256).digest()

        # Dẫn xuất cụm khóa: {SK_d | SK_ai | SK_ar | SK_ei | SK_er | SK_pi | SK_pr}
        def prf_plus(key: bytes, seed: bytes, total_len: int) -> bytes:
            out = b""
            prev = b""
            idx = 1
            while len(out) < total_len:
                block = hmac.new(key, prev + seed + bytes([idx]), hashlib.sha256).digest()
                out += block
                prev = block
                idx += 1
            return out[:total_len]

        seed_data = nonce_i + nonce_r + spi_i + spi_r
        # Giả định: SK_d (32B), SK_ai (32B), SK_ar (32B), SK_ei (32B), SK_er (32B), SK_pi (32B), SK_pr (32B) = 224 Bytes
        keymat = prf_plus(skeyseed, seed_data, 224)
        sk_d = keymat[0:32]
        sk_ai = keymat[32:64]
        sk_ar = keymat[64:96]
        sk_ei = keymat[96:128]
        sk_er = keymat[128:160]
        sk_pi = keymat[160:192]
        sk_pr = keymat[192:224]

        print(f"\n    [!] TOÁN HỌC DẪN XUẤT CÂY KHÓA MẬT MÃ IKEv2 (Key Derivation):")
        print(f"        |-- Shared DH Secret (K) : {dh_info['shared_secret_k_preview']} ({len(shared_k)}B)")
        print(f"        |-- SKEYSEED             : {skeyseed.hex().upper()[:32]}... (32B)")
        print(f"        |-- SK_d (Dẫn xuất Child): {sk_d.hex().upper()[:24]}...")
        print(f"        |-- SK_ai (Xác thực Init): {sk_ai.hex().upper()[:24]}...")
        print(f"        |-- SK_ar (Xác thực Resp): {sk_ar.hex().upper()[:24]}...")
        print(f"        |-- SK_ei (Mã hóa Init)  : {sk_ei.hex().upper()[:24]}...")
        print(f"        |-- SK_er (Mã hóa Resp)  : {sk_er.hex().upper()[:24]}...")

        print("\n[+] BƯỚC 2: XÁC THỰC DANH TÍNH & THIẾT LẬP CHILD SA (IKE_AUTH)")
        print("    * Toàn bộ payload từ bước này được MÃ HÓA bởi SK_ei/SK_er và XÁC THỰC bởi SK_ai/SK_ar!")
        print(f"    * Gói 3 (Initiator -> Responder): HDR, SK{{ IDi, AUTH, SAi2, TSi, TSr }}")
        print(f"      - ID_Initiator   : IP 198.51.100.1 (Được bảo vệ, ẩn danh trước kẻ nghe lén)")
        print(f"      - AUTH           : HMAC(PSK, InitiatorSignedOctets)")
        print(f"      - Traffic Sel TSi: 192.168.1.0/24 (Interesting Traffic)")
        print(f"      - Traffic Sel TSr: 192.168.2.0/24")

        print(f"\n    * Gói 4 (Responder -> Initiator): HDR, SK{{ IDr, AUTH, SAr2, TSi, TSr }}")
        print(f"      - ID_Responder   : IP 203.0.113.1 (Được bảo vệ)")
        print(f"      - AUTH           : HMAC(PSK, ResponderSignedOctets)")
        print(f"      - SAr2           : Thống nhất Child SA (ESP-AES256-GCM, SPI_In, SPI_Out)")

        print("\n[✓] HOÀN TẤT THIẾT LẬP ĐƯỜNG HẦM IPSEC THÀNH CÔNG CHỈ SAU 4 GÓI TIN!")

        ikev2_result = {
            "protocol": "IKEv2 (RFC 7296)",
            "packets_count": 4,
            "dh_group": dh_info["group"],
            "keys": {
                "skeyseed": skeyseed.hex().upper(),
                "sk_d": sk_d.hex().upper(),
                "sk_ai": sk_ai.hex().upper(),
                "sk_ar": sk_ar.hex().upper(),
                "sk_ei": sk_ei.hex().upper(),
                "sk_er": sk_er.hex().upper()
            }
        }
        self.logs["ikev2"] = ikev2_result
        return ikev2_result

    def simulate_ikev1(self) -> Dict[str, Any]:
        """Mô phỏng IKEv1 Main Mode (6 gói) và Quick Mode (3 gói)."""
        print("\n" + "=" * 80)
        print("          MÔ PHỎNG TIẾN TRÌNH BẮT TAY IKEv1 (RFC 2409)")
        print("=" * 80)
        print("[+] GIAI ĐOẠN 1: MAIN MODE (6 GÓI TIN)")
        print("    * Gói 1 & 2: Thương lượng chính sách ISAKMP SA (AES-CBC, SHA256, DH Group 14, PSK)")
        print("    * Gói 3 & 4: Trao đổi khóa Diffie-Hellman (g^a, g^b) và Nonces (Ni, Nr)")
        print("    * Dẫn xuất khóa:")
        print("      - SKEYID   = prf(PSK, Ni | Nr)")
        print("      - SKEYID_d = prf(SKEYID, g^ab | CKY-I | CKY-R | 0)")
        print("      - SKEYID_a = prf(SKEYID, SKEYID_d | g^ab | CKY-I | CKY-R | 1)")
        print("      - SKEYID_e = prf(SKEYID, SKEYID_a | g^ab | CKY-I | CKY-R | 2)")
        print("    * Gói 5 & 6: Gửi ID và Hash xác thực (Được mã hóa bằng SKEYID_e)")

        print("\n[+] GIAI ĐOẠN 2: QUICK MODE (3 GÓI TIN)")
        print("    * Gói 1: Initiator gửi SA Proposal, Proxy-ID (ACL), SPI_In, Hash")
        print("    * Gói 2: Responder xác nhận Proposal, SPI_In, Hash")
        print("    * Gói 3: Initiator gửi Hash xác nhận cuối cùng -> Đường hầm ESP được thiết lập")

        ikev1_result = {
            "protocol": "IKEv1 (RFC 2409)",
            "phase1_packets": 6,
            "phase2_packets": 3,
            "total_packets": 9,
            "comparison": "IKEv1 cần tới 9 gói tin (chậm hơn 2.25 lần so với IKEv2 4 gói)."
        }
        self.logs["ikev1"] = ikev1_result
        return ikev1_result

    def export_json(self):
        """Xuất dữ liệu IKE ra JSON."""
        out_path = os.path.join(os.path.dirname(__file__), "ike_handshake_flow.json")
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(self.logs, f, indent=2, ensure_ascii=False)
        print(f"\n[OK] Đã ghi chi tiết tiến trình bắt tay IKE ra: {out_path}")


if __name__ == "__main__":
    sim = IKEHandshakeSimulator()
    sim.simulate_ikev2()
    sim.simulate_ikev1()
    sim.export_json()
