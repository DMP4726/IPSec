"""
===============================================================================
BỘ ĐÓNG GÓI & PHÂN TÍCH GÓI TIN NHỊ PHÂN IKEv2 MỨC BIT/BYTE & X.509 PKI / ECDH
(pipeline/crypto_core/ikev2_wire_and_pki.py)
===============================================================================
Triển khai ở trình độ kỹ sư nghiên cứu Mật mã & Giao thức mạng theo đúng chuẩn:
  - IETF RFC 7296 Section 3: Cấu trúc nhị phân của IKEv2 Header (28 Bytes) và
    chuỗi Generic Payload Headers (SA Payload #33, KE Payload #34, IDi #35, IDr #36,
    CERT #37, AUTH #39, Ni/Nr #40, Notify #41, Delete #42, TSi #44, TSr #45,
    SK Encrypted & Authenticated Payload #46).
  - IETF RFC 5903: Elliptic Curve Diffie-Hellman (ECDH) Group 19 (NIST P-256 /
    secp256r1) và Group 20 (NIST P-384 / secp384r1) tốc độ cao bên cạnh MODP 2048.
  - IETF RFC 7296 Section 2.15 & RFC 7427: Xác thực chữ ký số bất đối xứng PKI
    với chứng chỉ số X.509v3 (ECDSA-SHA256 trên đường cong P-256 và RSA-PSS-SHA256)
    chống hoàn toàn tấn công Man-in-the-Middle khi lộ Pre-Shared Key.
  - IETF RFC 4303 Section 2.2.1: Extended Sequence Numbers (ESN 64-bit) đưa 32-bit
    cao (High-order ESN bits) vào vùng dữ liệu tính ICV mà không tốn thêm băng thông
    trên đường truyền (Implicit 32-bit High ESN).
===============================================================================
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import os
import socket
import struct
from typing import Any, Dict, List, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID


# =============================================================================
# 1. HẰNG SỐ ĐỊNH DANH PAYLOAD & EXCHANGE TYPE CỦA IKEv2 (RFC 7296 SECTION 3)
# =============================================================================
class IKEv2Const:
    # Exchange Types (1 Byte tại offset 18 của IKE Header)
    EXCHANGE_IKE_SA_INIT = 34
    EXCHANGE_IKE_AUTH = 35
    EXCHANGE_CREATE_CHILD_SA = 36
    EXCHANGE_INFORMATIONAL = 37

    # Flags (1 Byte tại offset 19 của IKE Header)
    FLAG_INITIATOR = 0x08
    FLAG_VERSION = 0x10
    FLAG_RESPONSE = 0x20

    # Next Payload Types
    PAYLOAD_NONE = 0
    PAYLOAD_SA = 33      # Security Association
    PAYLOAD_KE = 34      # Key Exchange
    PAYLOAD_IDi = 35     # Identification - Initiator
    PAYLOAD_IDr = 36     # Identification - Responder
    PAYLOAD_CERT = 37    # Certificate
    PAYLOAD_AUTH = 39    # Authentication
    PAYLOAD_NONCE = 40   # Nonce (Ni, Nr)
    PAYLOAD_NOTIFY = 41  # Notify (N(COOKIE), N(NAT_DETECTION_*))
    PAYLOAD_DELETE = 42  # Delete SA
    PAYLOAD_TSi = 44     # Traffic Selector - Initiator
    PAYLOAD_TSr = 45     # Traffic Selector - Responder
    PAYLOAD_SK = 46      # Encrypted and Authenticated

    # Notify Message Types
    NOTIFY_NAT_DETECTION_SOURCE_IP = 16388
    NOTIFY_NAT_DETECTION_DESTINATION_IP = 16389
    NOTIFY_COOKIE = 16390
    NOTIFY_REKEY_SA = 16393

    # Auth Methods
    AUTH_METHOD_RSA_SIG = 1
    AUTH_METHOD_SHARED_KEY_MIC = 2
    AUTH_METHOD_ECDSA_SHA256_P256 = 9
    AUTH_METHOD_DIGITAL_SIG_RFC7427 = 14


# =============================================================================
# 2. ĐÓNG GÓI & BÓC TÁCH GÓI TIN NHỊ PHÂN IKEv2 (WIRE FORMAT RFC 7296)
# =============================================================================
class IKEv2WirePacketCodec:
    """
    Bộ đóng gói và giải mã gói tin nhị phân IKEv2 thực tế ở mức byte:
      IKEv2 Header (28 Bytes):
        - Initiator SPI (8 Bytes)
        - Responder SPI (8 Bytes)
        - Next Payload (1 Byte)
        - Version (1 Byte = 0x20 cho IKEv2 Major=2, Minor=0)
        - Exchange Type (1 Byte: 34=IKE_SA_INIT, 35=IKE_AUTH, 36=CREATE_CHILD_SA, 37=INFO)
        - Flags (1 Byte: Initiator=0x08, Response=0x20)
        - Message ID (4 Bytes Big-Endian)
        - Length (4 Bytes Big-Endian: Tổng chiều dài gói IKE tính theo byte)
      Generic Payload Header (4 Bytes):
        - Next Payload (1 Byte)
        - Critical Bit + Reserved (1 Byte)
        - Payload Length (2 Bytes Big-Endian, bao gồm cả 4 byte header)
    """

    HEADER_FORMAT = "!8s8sBBBBII"
    HEADER_LEN = 28
    GENERIC_PAYLOAD_HDR_FORMAT = "!BBH"
    GENERIC_PAYLOAD_HDR_LEN = 4

    @classmethod
    def build_ike_packet(
        cls,
        spi_i: bytes,
        spi_r: bytes,
        exchange_type: int,
        is_initiator: bool,
        is_response: bool,
        message_id: int,
        payload_tuples: List[Tuple[int, bytes]],
    ) -> bytes:
        """
        Đóng gói danh sách các payload `[(payload_type, raw_body_bytes), ...]`
        vào gói tin IKEv2 hoàn chỉnh với chuỗi `next_payload` nối tiếp tự động.
        """
        if len(spi_i) != 8 or len(spi_r) != 8:
            raise ValueError("SPI_i và SPI_r phải dài đúng 8 bytes")

        flags = (IKEv2Const.FLAG_INITIATOR if is_initiator else 0) | (
            IKEv2Const.FLAG_RESPONSE if is_response else 0
        )
        first_payload_type = payload_tuples[0][0] if payload_tuples else IKEv2Const.PAYLOAD_NONE

        encoded_payloads = bytearray()
        for idx, (p_type, body) in enumerate(payload_tuples):
            next_p = payload_tuples[idx + 1][0] if (idx + 1) < len(payload_tuples) else IKEv2Const.PAYLOAD_NONE
            p_len = cls.GENERIC_PAYLOAD_HDR_LEN + len(body)
            hdr = struct.pack(cls.GENERIC_PAYLOAD_HDR_FORMAT, next_p, 0x00, p_len)
            encoded_payloads.extend(hdr + body)

        total_length = cls.HEADER_LEN + len(encoded_payloads)
        ike_header = struct.pack(
            cls.HEADER_FORMAT,
            spi_i,
            spi_r,
            first_payload_type,
            0x20,  # IKEv2 Version 2.0
            exchange_type,
            flags,
            message_id,
            total_length,
        )
        return ike_header + bytes(encoded_payloads)

    @classmethod
    def parse_ike_packet(cls, raw_bytes: bytes) -> Dict[str, Any]:
        """Bóc tách gói tin nhị phân IKEv2 thành cấu trúc Header + Danh sách Payloads."""
        if len(raw_bytes) < cls.HEADER_LEN:
            raise ValueError(f"Gói tin IKEv2 quá ngắn ({len(raw_bytes)} < 28 bytes)")

        spi_i, spi_r, first_np, ver, exch, flags, msg_id, total_len = struct.unpack(
            cls.HEADER_FORMAT, raw_bytes[: cls.HEADER_LEN]
        )
        if ver != 0x20:
            raise ValueError(f"Phiên bản IKE không phải 2.0 (version=0x{ver:02x})")
        if total_len != len(raw_bytes):
            raise ValueError(f"Độ dài IKE Header ({total_len}) không khớp độ dài thực tế ({len(raw_bytes)})")

        exch_name = {
            34: "IKE_SA_INIT (34)",
            35: "IKE_AUTH (35)",
            36: "CREATE_CHILD_SA (36)",
            37: "INFORMATIONAL (37)",
        }.get(exch, f"UNKNOWN ({exch})")

        payload_names = {
            33: "SA (Security Association)",
            34: "KE (Key Exchange)",
            35: "IDi (Initiator ID)",
            36: "IDr (Responder ID)",
            37: "CERT (X.509 Certificate)",
            39: "AUTH (Authentication)",
            40: "Ni/Nr (Nonce)",
            41: "N (Notify)",
            42: "D (Delete)",
            44: "TSi (Traffic Selector Init)",
            45: "TSr (Traffic Selector Resp)",
            46: "SK (Encrypted & Authenticated)",
        }

        payloads: List[Dict[str, Any]] = []
        curr_type = first_np
        offset = cls.HEADER_LEN

        while curr_type != IKEv2Const.PAYLOAD_NONE and offset + 4 <= len(raw_bytes):
            next_p, crit, p_len = struct.unpack(cls.GENERIC_PAYLOAD_HDR_FORMAT, raw_bytes[offset : offset + 4])
            if p_len < 4 or offset + p_len > len(raw_bytes):
                raise ValueError("Payload Length trong IKEv2 bị hỏng hoặc tràn bộ đệm")
            body = raw_bytes[offset + 4 : offset + p_len]
            payloads.append(
                {
                    "payload_type": curr_type,
                    "payload_name": payload_names.get(curr_type, f"Payload({curr_type})"),
                    "critical": bool(crit & 0x80),
                    "length": p_len,
                    "body_bytes": body,
                    "body_hex_preview": body[:24].hex().upper() + ("..." if len(body) > 24 else ""),
                }
            )
            offset += p_len
            curr_type = next_p

        return {
            "spi_i": f"0x{spi_i.hex().upper()}",
            "spi_r": f"0x{spi_r.hex().upper()}",
            "version": "2.0 (0x20)",
            "exchange_type": exch,
            "exchange_name": exch_name,
            "is_initiator": bool(flags & IKEv2Const.FLAG_INITIATOR),
            "is_response": bool(flags & IKEv2Const.FLAG_RESPONSE),
            "message_id": msg_id,
            "total_length": total_len,
            "payloads": payloads,
        }

    @staticmethod
    def build_ke_payload_body(dh_group: int, public_key_bytes: bytes) -> bytes:
        """KE Payload Body (RFC 7296 Sec 3.4): DH Group Num (2B) + Reserved (2B) + KE Data."""
        return struct.pack("!HH", dh_group, 0) + public_key_bytes

    @staticmethod
    def build_notify_payload_body(notify_type: int, notification_data: bytes, spi: bytes = b"") -> bytes:
        """Notify Payload Body (RFC 7296 Sec 3.10): Protocol ID (1B) + SPI Size (1B) + Notify Type (2B) + SPI + Data."""
        return struct.pack("!BBH", 1, len(spi), notify_type) + spi + notification_data

    @staticmethod
    def build_id_ipv4_payload_body(ipv4_str: str) -> bytes:
        """Identification Payload Body (RFC 7296 Sec 3.5): ID Type (1B = 1 ID_IPV4_ADDR) + Reserved (3B) + IP (4B)."""
        return struct.pack("!BBBB4s", 1, 0, 0, 0, socket.inet_aton(ipv4_str))

    @staticmethod
    def build_auth_payload_body(auth_method: int, signature_or_mac: bytes) -> bytes:
        """Authentication Payload Body (RFC 7296 Sec 3.8): Auth Method (1B) + Reserved (3B) + Auth Data."""
        return struct.pack("!BBBB", auth_method, 0, 0, 0) + signature_or_mac

    @classmethod
    def wrap_encrypted_sk_payload(
        cls,
        spi_i: bytes,
        spi_r: bytes,
        exchange_type: int,
        is_initiator: bool,
        is_response: bool,
        message_id: int,
        inner_payload_tuples: List[Tuple[int, bytes]],
        sk_e: bytes,
    ) -> bytes:
        """
        Mã hóa chuỗi các payload bên trong (`IDi, CERT, AUTH, SAi2, TSi, TSr`)
        vào trong một `SK (Encrypted and Authenticated) Payload #46` sử dụng
        `AES-256-GCM` với AAD là 28-byte IKE Header + 4-byte SK Generic Header
        theo đúng chuẩn RFC 5282 (Authenticated Encryption in IKEv2).
        """
        first_inner_type = inner_payload_tuples[0][0] if inner_payload_tuples else IKEv2Const.PAYLOAD_NONE
        inner_plain = bytearray()
        for idx, (p_type, body) in enumerate(inner_payload_tuples):
            next_p = (
                inner_payload_tuples[idx + 1][0]
                if (idx + 1) < len(inner_payload_tuples)
                else IKEv2Const.PAYLOAD_NONE
            )
            hdr = struct.pack(cls.GENERIC_PAYLOAD_HDR_FORMAT, next_p, 0x00, 4 + len(body))
            inner_plain.extend(hdr + body)

        explicit_iv = os.urandom(8)
        salt = sk_e[:4]
        nonce_12 = salt + explicit_iv
        aesgcm = AESGCM(sk_e[:32])

        # SK body = Explicit IV (8B) + Ciphertext (len(inner_plain)) + GCM Tag (16B)
        sk_payload_len = 4 + 8 + len(inner_plain) + 16
        total_len = cls.HEADER_LEN + sk_payload_len
        flags = (IKEv2Const.FLAG_INITIATOR if is_initiator else 0) | (
            IKEv2Const.FLAG_RESPONSE if is_response else 0
        )
        ike_hdr = struct.pack(
            cls.HEADER_FORMAT,
            spi_i,
            spi_r,
            IKEv2Const.PAYLOAD_SK,
            0x20,
            exchange_type,
            flags,
            message_id,
            total_len,
        )
        sk_generic_hdr = struct.pack(cls.GENERIC_PAYLOAD_HDR_FORMAT, first_inner_type, 0x00, sk_payload_len)
        aad = ike_hdr + sk_generic_hdr
        ct_and_tag = aesgcm.encrypt(nonce_12, bytes(inner_plain), aad)
        return ike_hdr + sk_generic_hdr + explicit_iv + ct_and_tag

    @classmethod
    def unwrap_encrypted_sk_payload(cls, raw_ike_packet: bytes, sk_e: bytes) -> Dict[str, Any]:
        """Giải mã và xác thực `SK Payload #46` của gói IKE_AUTH hoặc CREATE_CHILD_SA."""
        outer = cls.parse_ike_packet(raw_ike_packet)
        if not outer["payloads"] or outer["payloads"][0]["payload_type"] != IKEv2Const.PAYLOAD_SK:
            raise ValueError("Gói tin không chứa SK Encrypted Payload (#46)")

        first_inner_np = raw_ike_packet[cls.HEADER_LEN]
        sk_body = raw_ike_packet[cls.HEADER_LEN + 4 :]
        if len(sk_body) < 24:
            raise ValueError("SK Payload quá ngắn (< 24 bytes)")

        explicit_iv = sk_body[:8]
        ct_and_tag = sk_body[8:]
        nonce_12 = sk_e[:4] + explicit_iv
        aad = raw_ike_packet[: cls.HEADER_LEN + 4]

        aesgcm = AESGCM(sk_e[:32])
        try:
            inner_plain = aesgcm.decrypt(nonce_12, ct_and_tag, aad)
        except Exception as exc:
            raise ValueError("IKEv2 SK Payload AEAD Tag Mismatch: Gói IKE_AUTH đã bị giả mạo!") from exc

        # Tái tạo gói IKE giả lập chứa các inner payloads đã giải mã để dùng lại bộ parser
        synthetic_hdr = struct.pack(
            cls.HEADER_FORMAT,
            bytes.fromhex(outer["spi_i"][2:]),
            bytes.fromhex(outer["spi_r"][2:]),
            first_inner_np,
            0x20,
            outer["exchange_type"],
            0x08 if outer["is_initiator"] else 0x20,
            outer["message_id"],
            cls.HEADER_LEN + len(inner_plain),
        )
        decrypted_parsed = cls.parse_ike_packet(synthetic_hdr + inner_plain)
        outer["decrypted_inner_payloads"] = decrypted_parsed["payloads"]
        return outer


# =============================================================================
# 3. TRAO ĐỔI KHÓA ĐƯỜNG CONG ELLIPTIC (ECDH GROUP 19 P-256 & GROUP 20 P-384)
# =============================================================================
class ECDHKeyExchange:
    """
    Thực thi Elliptic Curve Diffie-Hellman cho IKEv2 theo chuẩn IETF RFC 5903:
      - Group 19: 256-bit Random ECP Group (`secp256r1` / NIST P-256) -> KE Payload 64 Bytes (X || Y)
      - Group 20: 384-bit Random ECP Group (`secp384r1` / NIST P-384) -> KE Payload 96 Bytes (X || Y)
    Nhanh gấp ~15-25 lần so với MODP 2048-bit nhưng cung cấp độ an toàn tương đương 3072-bit / 7680-bit RSA!
    """

    def __init__(self, group_num: int = 19):
        if group_num == 19:
            self.group_num = 19
            self.curve = ec.SECP256R1()
            self.coord_size = 32
        elif group_num == 20:
            self.group_num = 20
            self.curve = ec.SECP384R1()
            self.coord_size = 48
        else:
            raise ValueError(f"Chỉ hỗ trợ ECDH Group 19 (P-256) và Group 20 (P-384), nhận: {group_num}")

    def generate_keypair(self) -> Tuple[ec.EllipticCurvePrivateKey, bytes]:
        """Sinh khóa riêng ECDH và chuỗi byte tọa độ không nén `X || Y` theo RFC 5903 Sec 2."""
        priv = ec.generate_private_key(self.curve)
        nums = priv.public_key().public_numbers()
        ke_bytes = nums.x.to_bytes(self.coord_size, "big") + nums.y.to_bytes(self.coord_size, "big")
        return priv, ke_bytes

    def compute_shared_secret(self, own_priv: ec.EllipticCurvePrivateKey, peer_ke_bytes: bytes) -> bytes:
        """Khôi phục điểm đường cong từ `X || Y` và tính phép nhân vô hướng ECDH `d * Q_peer`."""
        expected_len = self.coord_size * 2
        if len(peer_ke_bytes) != expected_len:
            raise ValueError(f"Độ dài KE ECDH Group {self.group_num} phải là {expected_len} bytes")
        x = int.from_bytes(peer_ke_bytes[: self.coord_size], "big")
        y = int.from_bytes(peer_ke_bytes[self.coord_size :], "big")
        peer_pub = ec.EllipticCurvePublicNumbers(x, y, self.curve).public_key()
        return own_priv.exchange(ec.ECDH(), peer_pub)


# =============================================================================
# 4. HẠ TẦNG CHỨNG CHỈ SỐ X.509v3 PKI CHO XÁC THỰC IKE_AUTH (RFC 7296 / RFC 7427)
# =============================================================================
class X509PKIAuthenticator:
    """
    Cơ quan cấp phát chứng chỉ số nội bộ (Enterprise Root CA) và xác thực chữ ký
    bất đối xứng cho pha `IKE_AUTH` (ECDSA-SHA256 P-256 & RSA-2048 PSS):
      - Sinh Root CA Certificate.
      - Cấp phát chứng chỉ X.509v3 kèm `SubjectAlternativeName (IPAddress)` cho
        Gateway R1 (`203.0.113.1`) và Gateway R2 (`203.0.113.6`).
      - Ký số lên `InitiatorSignedOctets` / `ResponderSignedOctets` và kiểm tra
        chuỗi tin cậy (Chain of Trust) chống giả mạo MITM tuyệt đối.
    """

    def __init__(self, algo: str = "ecdsa-p256"):
        self.algo = algo.lower()
        self.ca_priv, self.ca_cert = self._create_root_ca()

    def _generate_key(self):
        if "rsa" in self.algo:
            return rsa.generate_private_key(public_exponent=65537, key_size=2048)
        return ec.generate_private_key(ec.SECP256R1())

    def _create_root_ca(self):
        priv = self._generate_key()
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecTunnel Enterprise Root CA"),
                x509.NameAttribute(NameOID.COMMON_NAME, "SecTunnel Global VPN Root CA 2026"),
            ]
        )
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(priv.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(priv, hashes.SHA256())
        )
        return priv, cert

    def issue_gateway_certificate(self, gw_name: str, gw_ip: str) -> Tuple[Any, x509.Certificate, bytes]:
        """Cấp chứng chỉ X.509v3 cho VPN Gateway có gắn SAN IP Address."""
        gw_priv = self._generate_key()
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "VN"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecTunnel VPN Gateway"),
                x509.NameAttribute(NameOID.COMMON_NAME, f"{gw_name} ({gw_ip})"),
            ]
        )
        now = datetime.datetime.now(datetime.timezone.utc)
        import ipaddress

        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.ca_cert.subject)
            .public_key(gw_priv.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(
                x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(gw_ip))]),
                critical=False,
            )
            .sign(self.ca_priv, hashes.SHA256())
        )
        der_bytes = cert.public_bytes(serialization.Encoding.DER)
        return gw_priv, cert, der_bytes

    def sign_ike_auth_octets(self, gw_priv: Any, signed_octets: bytes) -> bytes:
        if isinstance(gw_priv, rsa.RSAPrivateKey):
            return gw_priv.sign(
                signed_octets,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256(),
            )
        return gw_priv.sign(signed_octets, ec.ECDSA(hashes.SHA256()))

    def verify_ike_auth_signature(self, peer_cert_der: bytes, signature: bytes, signed_octets: bytes) -> bool:
        """Xác thực cả chữ ký của Root CA trên chứng chỉ Peer lẫn chữ ký của Peer trên IKE_AUTH."""
        peer_cert = x509.load_der_x509_certificate(peer_cert_der)

        # 1. Kiểm tra chứng chỉ Peer có đúng do Root CA của hệ thống cấp phát không
        ca_pub = self.ca_cert.public_key()
        try:
            if isinstance(ca_pub, rsa.RSAPublicKey):
                ca_pub.verify(
                    peer_cert.signature,
                    peer_cert.tbs_certificate_bytes,
                    padding.PKCS1v15(),
                    peer_cert.signature_hash_algorithm,
                )
            else:
                ca_pub.verify(
                    peer_cert.signature,
                    peer_cert.tbs_certificate_bytes,
                    ec.ECDSA(peer_cert.signature_hash_algorithm),
                )
        except Exception:
            return False

        # 2. Kiểm tra chữ ký số của Peer trên khối dữ liệu IKE_AUTH SignedOctets
        peer_pub = peer_cert.public_key()
        try:
            if isinstance(peer_pub, rsa.RSAPublicKey):
                peer_pub.verify(
                    signature,
                    signed_octets,
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                    hashes.SHA256(),
                )
            else:
                peer_pub.verify(signature, signed_octets, ec.ECDSA(hashes.SHA256()))
            return True
        except Exception:
            return False


# =============================================================================
# 5. SỐ THỨ TỰ MỞ RỘNG 64-BIT ESN (EXTENDED SEQUENCE NUMBERS - RFC 4303 SEC 2.2.1)
# =============================================================================
class ESN64Authenticator:
    """
    Hỗ trợ Extended Sequence Numbers (64-bit ESN - RFC 4303 Section 2.2.1)
    dành cho đường truyền quang tốc độ cao 10Gbps / 100Gbps (chống tràn bộ đếm 32-bit
    sau mỗi 4,29 tỷ gói tin):
      - Trên đường truyền (Wire): Chỉ gửi 32-bit thấp `seq_low = seq_64 & 0xFFFFFFFF`
        trong ESP Header (tiết kiệm 4 bytes trên mỗi gói tin).
      - Khi tính ICV / AEAD AAD: Ghép thêm 32-bit cao `seq_high = (seq_64 >> 32) & 0xFFFFFFFF`
        vào cuối vùng dữ liệu xác thực (Implicit ESN Authentication):
          AAD_ESN = SPI (4B) || Seq_Low (4B) || Seq_High (4B) (RFC 4106 Section 5).
    """

    @staticmethod
    def build_esn_aad(spi: int, seq_64: int) -> Tuple[bytes, bytes]:
        seq_low = seq_64 & 0xFFFFFFFF
        seq_high = (seq_64 >> 32) & 0xFFFFFFFF
        wire_esp_header = struct.pack("!II", spi & 0xFFFFFFFF, seq_low)
        implicit_esn_aad = struct.pack("!III", spi & 0xFFFFFFFF, seq_low, seq_high)
        return wire_esp_header, implicit_esn_aad

    @staticmethod
    def compute_esn_hmac_icv(auth_key: bytes, wire_esp_header: bytes, iv_and_ciphertext: bytes, seq_high: int) -> bytes:
        high_bytes = struct.pack("!I", seq_high & 0xFFFFFFFF)
        return hmac.new(auth_key, wire_esp_header + iv_and_ciphertext + high_bytes, hashlib.sha256).digest()[:16]
