"""
===============================================================================
MÔ HÌNH CƠ SỞ DỮ LIỆU SQLALCHEMY 2.0 (backend/app/db/models.py)
===============================================================================
Lưu trữ bền vững:
  - `topologies`: Không gian mạng VPN (Gateway IPs, LAN CIDRs, Join Code)
  - `enrollments`: Phân quyền thành viên (`teacher` = Admin, `student` = Auditor)
  - `spd_rules`: Bảng Chính sách Bảo mật SPD (5-tuple selectors & PROTECT/BYPASS/DISCARD)
  - `tunnels`: Phiên đường hầm IPSec với 3 cột trạng thái độc lập (`ike_status`,
    `child_sa_status`, `audit_status`), khóa dẫn xuất IKEv2, bộ đếm lưu lượng và
    trạng thái Anti-Replay 64-bit.
  - `child_sas`: Lịch sử các cặp Inbound/Outbound Child SA (phục vụ Make-before-Break Rekey)
  - `security_audit_logs`: Nhật ký kiểm toán gói tin và tấn công (kèm cột `search_text`
    đã chuẩn hóa tiếng Việt bỏ dấu để tìm kiếm toàn văn tốc độ cao).
===============================================================================
"""

from __future__ import annotations

import unicodedata
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(UTC)


def strip_vietnamese_diacritics(text_val: str) -> str:
    """Chuẩn hóa chuỗi tiếng Việt về chữ thường không dấu để phục vụ Full-Text Search."""
    if not text_val:
        return ""
    replaced = text_val.replace("đ", "d").replace("Đ", "D")
    nfd = unicodedata.normalize("NFD", replaced)
    without_marks = "".join(ch for ch in nfd if unicodedata.category(ch) != "Mn")
    return unicodedata.normalize("NFC", without_marks).lower()


class Base(DeclarativeBase):
    pass


class TopologyRow(Base):
    __tablename__ = "topologies"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(Text)
    join_code: Mapped[str] = mapped_column(Text, unique=True)
    created_by_sub: Mapped[str] = mapped_column(Text)
    local_gw_ip: Mapped[str] = mapped_column(Text, default="203.0.113.1")
    remote_gw_ip: Mapped[str] = mapped_column(Text, default="203.0.113.6")
    local_lan_cidr: Mapped[str] = mapped_column(Text, default="192.168.1.0/24")
    remote_lan_cidr: Mapped[str] = mapped_column(Text, default="192.168.2.0/24")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class EnrollmentRow(Base):
    __tablename__ = "enrollments"
    __table_args__ = (CheckConstraint("role IN ('teacher', 'student')", name="ck_enrollments_role"),)

    topology_id: Mapped[UUID] = mapped_column(
        ForeignKey("topologies.id", ondelete="CASCADE"),
        primary_key=True,
    )
    user_sub: Mapped[str] = mapped_column(Text, primary_key=True)
    role: Mapped[str] = mapped_column(Text)
    joined_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SPDRuleRow(Base):
    __tablename__ = "spd_rules"
    __table_args__ = (
        CheckConstraint("action IN ('PROTECT', 'BYPASS', 'DISCARD')", name="ck_spd_rules_action"),
        Index("ix_spd_rules_topology_priority", "topology_id", "priority"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    topology_id: Mapped[UUID] = mapped_column(ForeignKey("topologies.id", ondelete="CASCADE"))
    priority: Mapped[int] = mapped_column(Integer, default=10)
    action: Mapped[str] = mapped_column(Text, default="PROTECT")
    src_subnet: Mapped[str] = mapped_column(Text)
    dst_subnet: Mapped[str] = mapped_column(Text)
    protocol: Mapped[str] = mapped_column(Text, default="ANY")
    description: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class TunnelRow(Base):
    __tablename__ = "tunnels"
    __table_args__ = (
        CheckConstraint(
            "ike_status IN ('IDLE', 'INIT_DONE', 'ESTABLISHED', 'REKEYING', 'DOWN')",
            name="ck_tunnels_ike_status",
        ),
        CheckConstraint(
            "child_sa_status IN ('NONE', 'ACTIVE', 'REKEYING', 'EXPIRED', 'FAILED')",
            name="ck_tunnels_child_sa_status",
        ),
        CheckConstraint(
            "audit_status IN ('CLEAN', 'PROTECTED', 'UNDER_ATTACK', 'MITIGATED')",
            name="ck_tunnels_audit_status",
        ),
        Index("ix_tunnels_topology_scheduled", "topology_id", "scheduled_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    topology_id: Mapped[UUID] = mapped_column(ForeignKey("topologies.id", ondelete="CASCADE"))
    title: Mapped[str] = mapped_column(Text)
    cipher_suite: Mapped[str] = mapped_column(Text, default="aes-256-gcm")
    ipsec_mode: Mapped[str] = mapped_column(Text, default="tunnel")
    protocol_type: Mapped[str] = mapped_column(Text, default="esp")
    nat_traversal: Mapped[bool] = mapped_column(Boolean, default=False)
    dh_group: Mapped[int] = mapped_column(Integer, default=14)
    scheduled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    # Ba cột trạng thái độc lập (SRS 6.1)
    ike_status: Mapped[str] = mapped_column(Text, default="IDLE")
    child_sa_status: Mapped[str] = mapped_column(Text, default="NONE")
    audit_status: Mapped[str] = mapped_column(Text, default="CLEAN")
    peer_online: Mapped[bool] = mapped_column(Boolean, default=False)

    # Thông số SPI & Khóa dẫn xuất IKEv2 (JSON serialized)
    active_spi_out: Mapped[str | None] = mapped_column(Text)
    active_spi_in: Mapped[str | None] = mapped_column(Text)
    ike_keys_json: Mapped[str | None] = mapped_column(Text)
    child_keys_json: Mapped[str | None] = mapped_column(Text)

    # Bộ đếm lưu lượng & Cửa sổ trượt Anti-Replay 64-bit
    rekey_count: Mapped[int] = mapped_column(Integer, default=0)
    anti_replay_max_seq: Mapped[int] = mapped_column(Integer, default=0)
    anti_replay_bitmap_hex: Mapped[str] = mapped_column(Text, default="0x0")
    pkts_encrypted: Mapped[int] = mapped_column(Integer, default=0)
    bytes_encrypted: Mapped[int] = mapped_column(BigInteger, default=0)
    pkts_decrypted: Mapped[int] = mapped_column(Integer, default=0)
    bytes_decrypted: Mapped[int] = mapped_column(BigInteger, default=0)
    pkts_dropped: Mapped[int] = mapped_column(Integer, default=0)

    executive_summary: Mapped[str | None] = mapped_column(Text)
    failed_step: Mapped[str | None] = mapped_column(Text)
    established_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    child_sas: Mapped[list[ChildSARow]] = relationship(
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    audit_events: Mapped[list[SecurityAuditLogRow]] = relationship(
        order_by="SecurityAuditLogRow.id",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class ChildSARow(Base):
    """Một phiên Child SA (Inbound + Outbound ESP/AH); một đường hầm có thể xoay khóa qua nhiều Child SA."""

    __tablename__ = "child_sas"
    __table_args__ = (
        CheckConstraint("status IN ('ACTIVE', 'REKEYING', 'EXPIRED', 'FAILED')", name="ck_child_sas_status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tunnel_id: Mapped[UUID] = mapped_column(ForeignKey("tunnels.id", ondelete="CASCADE"))
    spi_out: Mapped[str] = mapped_column(Text)
    spi_in: Mapped[str] = mapped_column(Text)
    cipher_suite: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(Text, default="ACTIVE")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SecurityAuditLogRow(Base):
    """Nhật ký kiểm toán gói tin và tấn công, tích hợp tìm kiếm toàn văn tiếng Việt không dấu."""

    __tablename__ = "security_audit_logs"
    __table_args__ = (Index("ix_security_audit_logs_tunnel_id", "tunnel_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tunnel_id: Mapped[UUID] = mapped_column(ForeignKey("tunnels.id", ondelete="CASCADE"))
    category: Mapped[str] = mapped_column(Text)  # IKEV2_INIT, ESP_PROTECT, ANTI_REPLAY, ICV_TAMPER, SPOOF_SPI, SPD_BYPASS
    verdict: Mapped[str] = mapped_column(Text)   # ACCEPTED, PROTECTED, DROPPED, BYPASSED
    severity: Mapped[str] = mapped_column(Text, default="INFO")  # INFO, HIGH, CRITICAL
    spi: Mapped[str] = mapped_column(Text, default="0x00000000")
    seq_num: Mapped[int] = mapped_column(Integer, default=0)
    src_ip: Mapped[str] = mapped_column(Text, default="192.168.1.100")
    dst_ip: Mapped[str] = mapped_column(Text, default="192.168.2.100")
    detail: Mapped[str] = mapped_column(Text)
    search_text: Mapped[str] = mapped_column(Text)  # Văn bản không dấu phục vụ tìm kiếm
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
