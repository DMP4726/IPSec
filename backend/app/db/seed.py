"""Dữ liệu mẫu khởi tạo (Seed Data) với đủ 3 trạng thái đường hầm: ESTABLISHED/ACTIVE, REKEYING, và IDLE."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import (
    ChildSARow,
    EnrollmentRow,
    SPDRuleRow,
    SecurityAuditLogRow,
    TopologyRow,
    TunnelRow,
    strip_vietnamese_diacritics,
)

DEFAULT_TOPOLOGY_ID = UUID("11111111-2222-3333-4444-555555555555")
ACTIVE_TUNNEL_ID = UUID("aaaaaaaa-bbbb-cccc-dddd-000000000001")
REKEYING_TUNNEL_ID = UUID("aaaaaaaa-bbbb-cccc-dddd-000000000002")
IDLE_TUNNEL_ID = UUID("aaaaaaaa-bbbb-cccc-dddd-000000000003")


def seed_default_data(db: Session) -> None:
    if db.scalar(select(TopologyRow.id).limit(1)) is not None:
        return

    topo = TopologyRow(
        id=DEFAULT_TOPOLOGY_ID,
        name="Mật mã & An toàn thông tin — Hạ tầng IPSec VPN Doanh nghiệp",
        join_code="IPSEC6",
        created_by_sub="teacher",
        local_gw_ip="203.0.113.1",
        remote_gw_ip="203.0.113.6",
        local_lan_cidr="192.168.1.0/24",
        remote_lan_cidr="192.168.2.0/24",
    )
    db.add(topo)
    db.add(EnrollmentRow(topology_id=topo.id, user_sub="teacher", role="teacher"))
    db.add(EnrollmentRow(topology_id=topo.id, user_sub="student", role="student"))

    # 3 Luật SPD chuẩn RFC 4301
    db.add_all(
        [
            SPDRuleRow(
                topology_id=topo.id,
                priority=10,
                action="PROTECT",
                src_subnet="192.168.1.0/24",
                dst_subnet="192.168.2.0/24",
                protocol="ANY",
                description="Bảo vệ toàn bộ lưu lượng nội bộ LAN A <-> LAN B bằng đường hầm IPSec ESP",
            ),
            SPDRuleRow(
                topology_id=topo.id,
                priority=20,
                action="DISCARD",
                src_subnet="192.168.1.0/24",
                dst_subnet="198.51.100.250/32",
                protocol="ANY",
                description="Chặn tuyệt đối lưu lượng tới mạng đen (Blacklisted Host)",
            ),
            SPDRuleRow(
                topology_id=topo.id,
                priority=100,
                action="BYPASS",
                src_subnet="0.0.0.0/0",
                dst_subnet="0.0.0.0/0",
                protocol="ANY",
                description="Lưu lượng ra Internet công cộng (DNS 8.8.8.8) đi thẳng dạng rõ (Split-Tunnel)",
            ),
        ]
    )

    sample_ike_keys = {
        "spi_i": "0xA1B2C3D4E5F60718",
        "spi_r": "0x9988776655443322",
        "dh_group": "Group 14 (2048-bit MODP - RFC 3526)",
        "prf_algorithm": "PRF_HMAC_SHA2_256 (RFC 4868)",
        "skeyseed": "4A8F9C1E2B3D4E5F60718293A4B5C6D7E8F90112233445566778899AABBCCDDE",
        "sk_d": "11223344556677889900AABBCCDDEEFF11223344556677889900AABBCCDDEEFF",
        "sk_ai": "223344556677889900AABBCCDDEEFF11223344556677889900AABBCCDDEEFF11",
        "sk_ar": "3344556677889900AABBCCDDEEFF11223344556677889900AABBCCDDEEFF1122",
        "sk_ei": "44556677889900AABBCCDDEEFF11223344556677889900AABBCCDDEEFF112233",
        "sk_er": "556677889900AABBCCDDEEFF11223344556677889900AABBCCDDEEFF11223344",
        "sk_pi": "6677889900AABBCCDDEEFF11223344556677889900AABBCCDDEEFF1122334455",
        "sk_pr": "77889900AABBCCDDEEFF11223344556677889900AABBCCDDEEFF112233445566",
    }
    sample_child_keys = {
        "enc_key_i2r": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "auth_key_i2r": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
        "salt_i2r": "53414c54",
    }

    # Đường hầm 1: Đã thiết lập hoàn chỉnh (ESTABLISHED / ACTIVE / PROTECTED)
    t1 = TunnelRow(
        id=ACTIVE_TUNNEL_ID,
        topology_id=topo.id,
        title="Tuần 9: Đường hầm Site-to-Site AES-256-GCM & Cửa sổ trượt Anti-Replay",
        cipher_suite="aes-256-gcm",
        ipsec_mode="tunnel",
        protocol_type="esp",
        nat_traversal=False,
        dh_group=14,
        ike_status="ESTABLISHED",
        child_sa_status="ACTIVE",
        audit_status="PROTECTED",
        peer_online=True,
        active_spi_out="0xC3B84E21",
        active_spi_in="0xD4C95F32",
        ike_keys_json=json.dumps(sample_ike_keys),
        child_keys_json=json.dumps(sample_child_keys),
        rekey_count=1,
        anti_replay_max_seq=5,
        anti_replay_bitmap_hex="0x1f",
        pkts_encrypted=5,
        bytes_encrypted=420,
        pkts_decrypted=5,
        bytes_decrypted=420,
        pkts_dropped=2,
        established_at=datetime.now(UTC),
        executive_summary=(
            "Đường hầm IKEv2 đã hoàn tất bắt tay 4 gói với Diffie-Hellman Group 14 (2048-bit MODP). "
            "Cặp Child SA ESP sử dụng AES-256-GCM (AEAD RFC 4106) đang bảo vệ lưu lượng 192.168.1.0/24 <-> 192.168.2.0/24. "
            "Đã phát hiện và chặn đứng 2 đòn tấn công (Replay Attack và Bit-Flipping ICV Tampering)."
        ),
    )

    # Đường hầm 2: Đang xoay khóa (ESTABLISHED / REKEYING / CLEAN)
    t2 = TunnelRow(
        id=REKEYING_TUNNEL_ID,
        topology_id=topo.id,
        title="Tuần 10: Xoay khóa tự động Make-before-Break Rekey & DPD CloudWatch",
        cipher_suite="aes-256-cbc-sha256",
        ipsec_mode="tunnel",
        protocol_type="esp",
        nat_traversal=True,
        dh_group=14,
        ike_status="ESTABLISHED",
        child_sa_status="REKEYING",
        audit_status="CLEAN",
        peer_online=True,
        active_spi_out="0x11223344",
        active_spi_in="0x55667788",
        ike_keys_json=json.dumps(sample_ike_keys),
        child_keys_json=json.dumps(sample_child_keys),
    )

    # Đường hầm 3: Chưa khởi chạy (IDLE / NONE / CLEAN)
    t3 = TunnelRow(
        id=IDLE_TUNNEL_ID,
        topology_id=topo.id,
        title="Tuần 11: Giao thức xác thực AH (Protocol 51) & Kiến trúc Zero-Trust",
        cipher_suite="chacha20-poly1305",
        ipsec_mode="transport",
        protocol_type="ah",
        nat_traversal=False,
        dh_group=19,
        ike_status="IDLE",
        child_sa_status="NONE",
        audit_status="CLEAN",
        peer_online=False,
    )

    db.add_all([t1, t2, t3])
    db.add(
        ChildSARow(
            tunnel_id=t1.id,
            spi_out="0xC3B84E21",
            spi_in="0xD4C95F32",
            cipher_suite="aes-256-gcm",
            status="ACTIVE",
        )
    )

    audit_samples = [
        (
            "IKEV2_AUTH",
            "ACCEPTED",
            "INFO",
            "0xC3B84E21",
            0,
            "203.0.113.1",
            "203.0.113.6",
            "Thiết lập tự động đường hầm IKEv2 thành công với Diffie-Hellman Group 14 và dẫn xuất prf+ 7 khóa.",
        ),
        (
            "ANTI_REPLAY",
            "DROPPED",
            "HIGH",
            "0xC3B84E21",
            2,
            "203.0.113.1",
            "203.0.113.6",
            "Chặn tấn công phát lại (Replay Attack): Cửa sổ trượt Anti-Replay 64-bit phát hiện Sequence Number 2 bị trùng lặp (target tracking window).",
        ),
        (
            "ICV_TAMPER",
            "DROPPED",
            "CRITICAL",
            "0xC3B84E21",
            3,
            "203.0.113.1",
            "203.0.113.6",
            "Chặn tấn công sửa đổi bit (Data Tampering): Chữ ký toàn vẹn ICV HMAC-SHA256 / GCM Tag không khớp.",
        ),
        (
            "SPD_BYPASS",
            "BYPASSED",
            "INFO",
            "0x00000000",
            0,
            "192.168.1.100",
            "8.8.8.8",
            "Lưu lượng DNS tới 8.8.8.8 không khớp Interesting Traffic trong SPD nên đi thẳng dạng văn bản rõ (Cleartext).",
        ),
    ]
    for cat, verdict, sev, spi, seq, src, dst, detail in audit_samples:
        db.add(
            SecurityAuditLogRow(
                tunnel_id=t1.id,
                category=cat,
                verdict=verdict,
                severity=sev,
                spi=spi,
                seq_num=seq,
                src_ip=src,
                dst_ip=dst,
                detail=detail,
                search_text=strip_vietnamese_diacritics(f"{cat} {verdict} {spi} {detail}"),
            )
        )

    db.commit()
