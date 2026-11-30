"""
===============================================================================
HỢP ĐỒNG DỮ LIỆU & SCHEMA REST API (SRS v1.1 MỤC 6)
===============================================================================
Mọi thay đổi tại đây là sửa hợp đồng dùng chung giữa Backend, Pipeline Daemons
và Frontend Web: bắt buộc mở PR, báo cả nhóm và sinh lại `backend/openapi.json`.
===============================================================================
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Dict, List, Literal, Optional
from uuid import UUID

from pydantic import BaseModel, Field


class Role(StrEnum):
    TEACHER = "teacher"  # Quản trị viên Bảo mật / Giảng viên
    STUDENT = "student"  # Kiểm toán viên / Sinh viên


# --- Ba cột trạng thái đường hầm độc lập (SRS 6.1) ---


class IKEStatus(StrEnum):
    IDLE = "IDLE"
    INIT_DONE = "INIT_DONE"
    ESTABLISHED = "ESTABLISHED"
    REKEYING = "REKEYING"
    DOWN = "DOWN"


class ChildSAStatus(StrEnum):
    NONE = "NONE"
    ACTIVE = "ACTIVE"
    REKEYING = "REKEYING"
    EXPIRED = "EXPIRED"
    FAILED = "FAILED"


class AuditStatus(StrEnum):
    CLEAN = "CLEAN"
    PROTECTED = "PROTECTED"
    UNDER_ATTACK = "UNDER_ATTACK"
    MITIGATED = "MITIGATED"


class SPDAction(StrEnum):
    PROTECT = "PROTECT"
    BYPASS = "BYPASS"
    DISCARD = "DISCARD"


# --- Không gian mạng / Topology (Tương ứng Class trong SyncStream) ---


class TopologyCreate(BaseModel):
    name: str = Field(
        min_length=1,
        max_length=200,
        examples=["Mật mã & An toàn thông tin - Hệ thống VPN Liên Chi Nhánh"],
    )
    local_gw_ip: str = Field(default="203.0.113.1", examples=["203.0.113.1"])
    remote_gw_ip: str = Field(default="203.0.113.6", examples=["203.0.113.6"])
    local_lan_cidr: str = Field(default="192.168.1.0/24", examples=["192.168.1.0/24"])
    remote_lan_cidr: str = Field(default="192.168.2.0/24", examples=["192.168.2.0/24"])


class TopologyJoin(BaseModel):
    join_code: str = Field(min_length=6, max_length=12, examples=["IPSEC6"])


class TopologyOut(BaseModel):
    id: UUID
    name: str
    join_code: Optional[str] = Field(None, description="Chỉ trả về cho Quản trị viên (teacher) của Topology")
    my_role: Role
    local_gw_ip: str
    remote_gw_ip: str
    local_lan_cidr: str
    remote_lan_cidr: str
    created_at: datetime


# --- Cơ sở dữ liệu Chính sách Bảo mật (SPD - RFC 4301) ---


class SPDRuleCreate(BaseModel):
    priority: int = Field(ge=1, le=9999, default=10, examples=[10])
    action: SPDAction = Field(default=SPDAction.PROTECT)
    src_subnet: str = Field(default="192.168.1.0/24", examples=["192.168.1.0/24"])
    dst_subnet: str = Field(default="192.168.2.0/24", examples=["192.168.2.0/24"])
    protocol: str = Field(default="ANY", examples=["ANY", "ICMP", "TCP", "UDP"])
    description: str = Field(
        default="Bảo vệ lưu lượng nội bộ qua đường hầm IPSec ESP",
        max_length=300,
    )


class SPDRuleOut(BaseModel):
    id: UUID
    topology_id: UUID
    priority: int
    action: SPDAction
    src_subnet: str
    dst_subnet: str
    protocol: str
    description: str
    created_at: datetime


# --- Đường hầm IPSec & 3 Cột trạng thái độc lập (SRS 6.1) ---


class TunnelCreate(BaseModel):
    title: str = Field(
        min_length=1,
        max_length=200,
        examples=["Đường hầm Site-to-Site HQ <-> Branch (IKEv2 + ESP AES-256-GCM)"],
    )
    cipher_suite: Literal["aes-256-gcm", "aes-256-cbc-sha256", "chacha20-poly1305"] = "aes-256-gcm"
    ipsec_mode: Literal["tunnel", "transport"] = "tunnel"
    protocol_type: Literal["esp", "ah"] = "esp"
    nat_traversal: bool = False
    dh_group: int = Field(default=14, description="RFC 3526 Group 14 (2048-bit MODP) hoặc Group 19 (ECDH-256)")
    scheduled_at: Optional[datetime] = None


class TunnelStatusBlock(BaseModel):
    ike_status: IKEStatus
    child_sa_status: ChildSAStatus
    audit_status: AuditStatus
    updated_at: datetime
    established_at: Optional[datetime] = Field(
        None,
        description="Mốc hoàn tất IKE_AUTH; đồng hồ thời gian sống của SA đếm từ đây",
    )
    peer_online: bool = Field(
        False,
        description="Trạng thái tín hiệu DPD tức thời; false khi mất kết nối tạm thời nhưng chưa đóng tunnel",
    )
    active_spi_out: Optional[str] = None
    active_spi_in: Optional[str] = None
    rekey_count: int = 0
    anti_replay_max_seq: int = 0
    anti_replay_bitmap_bin: str = Field(default="0" * 64)
    pkts_encrypted: int = 0
    bytes_encrypted: int = 0
    pkts_decrypted: int = 0
    bytes_decrypted: int = 0
    pkts_dropped: int = 0


class AuditEventOut(BaseModel):
    id: int
    tunnel_id: UUID
    category: str
    verdict: str
    severity: str
    spi: str
    seq_num: int
    src_ip: str
    dst_ip: str
    detail: str
    created_at: datetime


class TunnelSummary(BaseModel):
    id: UUID
    topology_id: UUID
    title: str
    cipher_suite: str
    ipsec_mode: str
    protocol_type: str
    nat_traversal: bool
    dh_group: int
    scheduled_at: datetime
    status: TunnelStatusBlock


class TunnelOut(TunnelSummary):
    executive_summary: Optional[str] = Field(
        None,
        description="Báo cáo tóm tắt mật mã và kiểm toán an ninh của đường hầm",
    )
    ike_public_metadata: Dict[str, Any] = Field(default_factory=dict)
    audit_events: List[AuditEventOut] = Field(default_factory=list)
    failed_step: Optional[str] = None


class KeyMaterialOut(BaseModel):
    tunnel_id: UUID
    cipher_suite: str
    dh_group: str
    spi_i: str
    spi_r: str
    spi_out: str
    spi_in: str
    skeyseed: str
    sk_d: str
    sk_ai: str
    sk_ar: str
    sk_ei: str
    sk_er: str
    sk_pi: str
    sk_pr: str
    enc_key_i2r_preview: str
    auth_key_i2r_preview: str


class PacketSimulateIn(BaseModel):
    src_ip: str = Field(default="192.168.1.100", examples=["192.168.1.100"])
    dst_ip: str = Field(default="192.168.2.100", examples=["192.168.2.100", "8.8.8.8"])
    protocol: int = Field(default=1, description="1 = ICMP, 6 = TCP, 17 = UDP")
    payload_text: str = Field(
        default="TOP_SECRET_BANK_SWIFT_TRANSACTION_2026",
        max_length=2000,
    )
    attack_mode: Literal[
        "none",
        "replay",
        "tamper_ciphertext",
        "tamper_icv",
        "spoof_spi",
    ] = "none"
    df_bit: bool = True


class PacketSimulateOut(BaseModel):
    spd_action: str
    spd_rule: str
    verdict: str
    audit_status: AuditStatus
    spi: Optional[str] = None
    seq: Optional[int] = None
    cipher_suite: str
    mode: str
    nat_traversal: bool
    original_size: int
    wire_size: int
    overhead_bytes: int
    anti_replay_status: Optional[str] = None
    anti_replay_bitmap: Optional[str] = None
    icv: Optional[str] = None
    cleartext_hex: str
    wire_hex: str
    detail: str


class PCAPDissectionOut(BaseModel):
    tunnel_id: UUID
    pcap_path: str
    packet_count: int
    packets: List[Dict[str, Any]]


class MultiVendorConfigsOut(BaseModel):
    tunnel_id: UUID
    vendors: Dict[str, str]


# --- Tìm kiếm Toàn văn tiếng Việt không dấu & Ask the Security Advisor (SRS 6.5) ---


class SearchHit(BaseModel):
    tunnel_id: UUID
    tunnel_title: str
    event_id: int
    category: str
    verdict: str
    spi: str
    snippet: str = Field(description="Đoạn nhật ký có từ khóa, đánh dấu bằng <b>…</b>")
    rank: float


class SearchOut(BaseModel):
    q: str
    hits: List[SearchHit]


class AskIn(BaseModel):
    question: str = Field(
        min_length=3,
        max_length=500,
        examples=["Tại sao gói tin Replay bị chặn bởi cửa sổ trượt 64-bit?"],
    )


class Citation(BaseModel):
    event_id: int
    category: str
    spi: str


class AskOut(BaseModel):
    grounded: bool
    answer: Optional[str] = Field(None, description="null khi không tìm thấy dữ liệu trong nhật ký đường hầm")
    citations: List[Citation] = []


class AttackHistoryItemOut(BaseModel):
    id: int
    tunnel_id: UUID
    category: str
    verdict: str
    severity: str
    spi: str
    seq_num: int
    src_ip: str
    dst_ip: str
    created_at: datetime
    attack_method: str = Field(description="Phương thức tấn công / Tên kịch bản")
    attack_mechanism: str = Field(description="Cách thức thực hiện của kẻ tấn công trên đường truyền")
    mitigation_measure: str = Field(description="Biện pháp & cơ chế mật mã ngăn chặn tại Gateway")
    lesson_learned: str = Field(description="Kinh nghiệm tích lũy & khuyến nghị thiết kế an toàn")
    rfc_reference: str = Field(description="Chuẩn IETF RFC / NIST đối chiếu")
    raw_detail: str


class AttackKnowledgeSummaryOut(BaseModel):
    category: str
    attack_method: str
    occurrences: int
    blocked_count: int
    rfc_reference: str
    attack_mechanism: str
    mitigation_measure: str
    lesson_learned: str


class DefenseHistoryReportOut(BaseModel):
    tunnel_id: UUID
    total_events: int
    total_attacks_blocked: int
    unique_attack_types_seen: int
    history: List[AttackHistoryItemOut]
    accumulated_knowledge: List[AttackKnowledgeSummaryOut]
