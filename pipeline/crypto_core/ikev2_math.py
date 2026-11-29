"""
===============================================================================
TOÁN HỌC MẬT MÃ IKEv2 & TRAO ĐỔI KHÓA DIFFIE-HELLMAN (RFC 7296, RFC 3526)
===============================================================================
Triển khai chuẩn kỹ sư nghiên cứu mật mã:
  1. Nhóm MODP Group 14 (2048-bit Safe Prime p, Generator g = 2 - RFC 3526).
  2. Hàm giả ngẫu nhiên PRF (HMAC-SHA256 / HMAC-SHA384) và hàm mở rộng khóa
     đệ quy prf+ theo đúng đặc tả IETF RFC 7296 Section 2.13 & 2.14:
       T1 = prf(K, S | 0x01)
       T2 = prf(K, T1 | S | 0x02)
       T3 = prf(K, T2 | S | 0x03) ...
  3. Dẫn xuất hạt giống SKEYSEED = prf(Ni | Nr, g^ir) và tách luồng 224-byte
     thành 7 khóa độc lập: {SK_d, SK_ai, SK_ar, SK_ei, SK_er, SK_pi, SK_pr}.
  4. Tính toán chữ ký xác thực danh tính ẩn danh IKE_AUTH (RFC 7296 Sec 2.15):
       AUTH_i = prf(prf(PSK, "Key Pad for IKEv2"), InitiatorSignedOctets)
       InitiatorSignedOctets = RealMessage1 | NonceRData | prf(SK_pi, IDi')
  5. Dẫn xuất khóa phiên KEYMAT cho Child SA (ESP/AH) có hoặc không kèm PFS
     (Perfect Forward Secrecy):
       KEYMAT = prf+(SK_d, [g^ir (new) |] Ni | Nr)
  6. Cơ chế chống tấn công từ chối dịch vụ Stateless Cookie Challenge
     (RFC 7296 Section 2.6):
       Cookie = HMAC-SHA256(Secret, IP_i | SPI_i | Ni)[:16]
===============================================================================
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import os
from typing import Dict, Any, Tuple

# RFC 3526 Section 3 - 2048-bit MODP Group 14 Safe Prime (p = 2q + 1)
RFC3526_GROUP14_PRIME_HEX = (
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
DH_P: int = int(RFC3526_GROUP14_PRIME_HEX, 16)
DH_G: int = 2
DH_BYTE_LEN: int = 256  # 2048 bits = 256 bytes cố định theo RFC 7296 Sec 2.14

IKEV2_KEY_PAD: bytes = b"Key Pad for IKEv2"


def prf_hmac_sha256(key: bytes, data: bytes) -> bytes:
    """Hàm giả ngẫu nhiên PRF_HMAC_SHA2_256 (RFC 4868) trả về 32 octets (256 bits)."""
    return hmac.new(key, data, hashlib.sha256).digest()


def prf_plus(key: bytes, seed: bytes, total_bytes: int) -> bytes:
    """
    Hàm mở rộng khóa đệ quy prf+ theo chuẩn RFC 7296 Section 2.13:
      prf+ (K, S) = T1 | T2 | T3 | T4 | ...
      T1 = prf(K, S | 0x01)
      T2 = prf(K, T1 | S | 0x02)
      Tn = prf(K, T(n-1) | S | n)
    Hỗ trợ tối đa 255 khối (255 * 32 = 8160 bytes).
    """
    if total_bytes <= 0:
        return b""
    if total_bytes > 255 * 32:
        raise ValueError("prf+ với HMAC-SHA256 chỉ hỗ trợ tối đa 255 khối (8160 bytes)")

    output = bytearray()
    prev_block = b""
    counter = 1
    while len(output) < total_bytes:
        block = prf_hmac_sha256(key, prev_block + seed + bytes([counter]))
        output.extend(block)
        prev_block = block
        counter += 1
    return bytes(output[:total_bytes])


def compute_dh_keypair(private_exponent_bytes: bytes | None = None) -> Tuple[int, int, bytes]:
    """
    Sinh cặp khóa Diffie-Hellman MODP Group 14 (2048-bit):
      - Khóa bí mật a (256-bit random integer in [2, p-2])
      - Khóa công khai KE = g^a mod p
      - Mảng byte cố định 256-byte big-endian của KE
    """
    raw_priv = private_exponent_bytes if private_exponent_bytes is not None else os.urandom(32)
    priv = int.from_bytes(raw_priv, byteorder="big")
    if priv < 2:
        priv += 2
    pub = pow(DH_G, priv, DH_P)
    pub_bytes = pub.to_bytes(DH_BYTE_LEN, byteorder="big")
    return priv, pub, pub_bytes


def compute_dh_shared_secret(peer_public_int: int, own_private_int: int) -> bytes:
    """
    Tính khóa bí mật chia sẻ Diffie-Hellman K = (KE_peer)^(own_priv) mod p.
    Kiểm tra tính hợp lệ của khóa công khai đối phương (1 < KE_peer < p - 1)
    nhằm ngăn chặn tấn công nhóm con nhỏ (Small Subgroup Confinement Attack - RFC 6989).
    """
    if peer_public_int <= 1 or peer_public_int >= (DH_P - 1):
        raise ValueError("Khóa công khai Diffie-Hellman không hợp lệ (Vi phạm 1 < KE < p-1, nghi vấn Small Subgroup Attack)")
    shared_int = pow(peer_public_int, own_private_int, DH_P)
    return shared_int.to_bytes(DH_BYTE_LEN, byteorder="big")


@dataclasses.dataclass(frozen=True)
class IKEv2KeyHierarchy:
    """Cây khóa mật mã IKEv2 hoàn chỉnh sau pha IKE_SA_INIT (RFC 7296 Sec 2.14)."""
    spi_i: bytes
    spi_r: bytes
    nonce_i: bytes
    nonce_r: bytes
    dh_shared_secret: bytes
    skeyseed: bytes
    sk_d: bytes
    sk_ai: bytes
    sk_ar: bytes
    sk_ei: bytes
    sk_er: bytes
    sk_pi: bytes
    sk_pr: bytes

    def to_public_metadata(self) -> Dict[str, Any]:
        """Chỉ xuất thông số fingerprint an toàn (không lộ raw key cho vai trò student/auditor)."""
        return {
            "spi_i": f"0x{self.spi_i.hex().upper()}",
            "spi_r": f"0x{self.spi_r.hex().upper()}",
            "dh_group": "Group 14 (2048-bit MODP - RFC 3526)",
            "prf_algorithm": "PRF_HMAC_SHA2_256 (RFC 4868)",
            "skeyseed_fingerprint": hashlib.sha256(self.skeyseed).hexdigest()[:16].upper(),
            "sk_d_fingerprint": hashlib.sha256(self.sk_d).hexdigest()[:16].upper(),
        }

    def to_admin_dict(self) -> Dict[str, str]:
        """Xuất chi tiết toàn bộ cây khóa 7 nhánh dành riêng cho Quản trị viên (Admin/Teacher)."""
        return {
            "spi_i": f"0x{self.spi_i.hex().upper()}",
            "spi_r": f"0x{self.spi_r.hex().upper()}",
            "nonce_i": self.nonce_i.hex().upper(),
            "nonce_r": self.nonce_r.hex().upper(),
            "dh_shared_k_preview": self.dh_shared_secret[:16].hex().upper() + "...",
            "skeyseed": self.skeyseed.hex().upper(),
            "sk_d": self.sk_d.hex().upper(),
            "sk_ai": self.sk_ai.hex().upper(),
            "sk_ar": self.sk_ar.hex().upper(),
            "sk_ei": self.sk_ei.hex().upper(),
            "sk_er": self.sk_er.hex().upper(),
            "sk_pi": self.sk_pi.hex().upper(),
            "sk_pr": self.sk_pr.hex().upper(),
        }


def derive_ikev2_keys(
    spi_i: bytes,
    spi_r: bytes,
    nonce_i: bytes,
    nonce_r: bytes,
    dh_shared_k: bytes,
) -> IKEv2KeyHierarchy:
    """
    Dẫn xuất SKEYSEED và 7 khóa IKE_SA theo chuẩn RFC 7296 Section 2.14:
      SKEYSEED = prf(Ni | Nr, g^ir)
      {SK_d | SK_ai | SK_ar | SK_ei | SK_er | SK_pi | SK_pr}
               = prf+ (SKEYSEED, Ni | Nr | SPIi | SPIr)
    Mỗi khóa dài 32 bytes (256 bits), tổng cộng 7 * 32 = 224 bytes.
    """
    if len(spi_i) != 8 or len(spi_r) != 8:
        raise ValueError("SPI_i và SPI_r của IKEv2 phải dài đúng 8 bytes (64 bits)")
    if len(nonce_i) < 16 or len(nonce_r) < 16:
        raise ValueError("Nonce_i và Nonce_r của IKEv2 phải dài ít nhất 16 bytes (128 bits)")

    skeyseed = prf_hmac_sha256(nonce_i + nonce_r, dh_shared_k)
    seed_material = nonce_i + nonce_r + spi_i + spi_r
    keymat = prf_plus(skeyseed, seed_material, 224)

    return IKEv2KeyHierarchy(
        spi_i=spi_i,
        spi_r=spi_r,
        nonce_i=nonce_i,
        nonce_r=nonce_r,
        dh_shared_secret=dh_shared_k,
        skeyseed=skeyseed,
        sk_d=keymat[0:32],
        sk_ai=keymat[32:64],
        sk_ar=keymat[64:96],
        sk_ei=keymat[96:128],
        sk_er=keymat[128:160],
        sk_pi=keymat[160:192],
        sk_pr=keymat[192:224],
    )


def compute_ikev2_psk_auth(
    psk: bytes,
    sk_p: bytes,
    id_payload: bytes,
    ike_sa_init_msg_bytes: bytes,
    peer_nonce: bytes,
) -> bytes:
    """
    Tính toán giá trị xác thực AUTH cho pha IKE_AUTH với Pre-Shared Key (RFC 7296 Section 2.15):
      SignedOctets = RealIKE_SA_INIT_Message | PeerNonce | prf(SK_p, ID')
      AUTH = prf(prf(SharedSecret, "Key Pad for IKEv2"), SignedOctets)
    """
    mac_id = prf_hmac_sha256(sk_p, id_payload)
    signed_octets = ike_sa_init_msg_bytes + peer_nonce + mac_id
    auth_key = prf_hmac_sha256(psk, IKEV2_KEY_PAD)
    return prf_hmac_sha256(auth_key, signed_octets)


def derive_child_sa_keymat(
    sk_d: bytes,
    nonce_i: bytes,
    nonce_r: bytes,
    pfs_dh_shared_k: bytes | None = None,
) -> Dict[str, bytes]:
    """
    Dẫn xuất khóa phiên KEYMAT cho cặp Child SA (Inbound & Outbound ESP/AH)
    theo chuẩn RFC 7296 Section 2.17:
      KEYMAT = prf+(SK_d, [g^ir (new) |] Ni | Nr)
    Trả về:
      - enc_key_i2r (32B AES-256), salt_i2r (4B AES-GCM Salt), auth_key_i2r (32B HMAC-SHA256)
      - enc_key_r2i (32B AES-256), salt_r2i (4B AES-GCM Salt), auth_key_r2i (32B HMAC-SHA256)
    """
    seed = (pfs_dh_shared_k or b"") + nonce_i + nonce_r
    # Cần 2 chiều * (32B enc + 4B salt + 32B auth) = 136 bytes
    raw = prf_plus(sk_d, seed, 136)
    return {
        "enc_key_i2r": raw[0:32],
        "salt_i2r": raw[32:36],
        "auth_key_i2r": raw[36:68],
        "enc_key_r2i": raw[68:100],
        "salt_r2i": raw[100:104],
        "auth_key_r2i": raw[104:136],
    }


class IKEv2StatelessCookie:
    """
    Bộ sinh và kiểm tra Stateless Anti-DoS Cookie (RFC 7296 Section 2.6):
      Cookie = <VersionIDofSecret> | Hash(Ni | IPi | SPIi | <secret>)
    Giúp Gateway Responder chống lại tấn công IKE_SA_INIT Flood giả mạo địa chỉ IP
    mà không cần cấp phát trạng thái (0 bytes memory state) và không cần tính DH 2048-bit.
    """

    def __init__(self, secret_seed: bytes | None = None, half_open_threshold: int = 10):
        self.secret_seed = secret_seed or b"SECTUNNEL_GATEWAY_STATELESS_COOKIE_SECRET_2026"
        self.half_open_threshold = half_open_threshold

    def generate(self, client_ip: str, spi_i: bytes, nonce_i: bytes) -> bytes:
        payload = client_ip.encode("utf-8") + spi_i + nonce_i
        return hmac.new(self.secret_seed, payload, hashlib.sha256).digest()[:16]

    def verify(self, cookie: bytes, client_ip: str, spi_i: bytes, nonce_i: bytes) -> bool:
        if not cookie or len(cookie) != 16:
            return False
        expected = self.generate(client_ip, spi_i, nonce_i)
        return hmac.compare_digest(cookie, expected)
