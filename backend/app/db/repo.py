"""
===============================================================================
REPOSITORY LAYER & DATA ACCESS (backend/app/db/repo.py)
===============================================================================
Chứa toàn bộ truy vấn SQL/ORM cho Topology, SPD, Tunnel, Child SA và Tìm kiếm
toàn văn tiếng Việt không dấu.
Lưu ý: Câu lệnh `FINALIZE_CHILD_SA_SQL` có bản giống hệt trong
`pipeline/daemons/ike_negotiator/handler.py`; sửa một bên thì sửa cả bên kia.
===============================================================================
"""

from __future__ import annotations

import json
import re
import secrets
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any, Dict, List, Tuple
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from pipeline.crypto_core.esp_ah_engine import SPDRuleSpec
from pipeline.daemons.esp_processor.handler import ESPPacketProcessorDaemon
from pipeline.daemons.ike_negotiator.handler import IKENegotiatorDaemon

from ..models import (
    AuditStatus,
    ChildSAStatus,
    IKEStatus,
    PacketSimulateIn,
    PacketSimulateOut,
    Role,
    SearchHit,
    SPDRuleCreate,
    TopologyCreate,
    TunnelCreate,
)
from .models import (
    ChildSARow,
    EnrollmentRow,
    SPDRuleRow,
    SecurityAuditLogRow,
    TopologyRow,
    TunnelRow,
    strip_vietnamese_diacritics,
)

# Bản giống hệt pipeline/daemons/ike_negotiator/handler.py (FINALIZE_CHILD_SA_SQL);
# sửa một bên thì bắt buộc sửa cả bên kia.
FINALIZE_CHILD_SA_SQL = """
UPDATE tunnels SET
    ike_status = 'ESTABLISHED',
    child_sa_status = CASE WHEN :active_count > 0 THEN 'ACTIVE' ELSE 'FAILED' END,
    active_spi_out = :spi_out,
    active_spi_in = :spi_in,
    rekey_count = rekey_count + :is_rekey,
    peer_online = 1,
    updated_at = CURRENT_TIMESTAMP
WHERE id = :tunnel_id
  AND ike_status IN ('IDLE', 'INIT_DONE', 'ESTABLISHED', 'REKEYING')
"""


def topology_for(db: Session, topology_id: UUID, user_sub: str) -> Tuple[TopologyRow, Role] | None:
    row = db.execute(
        select(TopologyRow, EnrollmentRow.role)
        .join(EnrollmentRow, EnrollmentRow.topology_id == TopologyRow.id)
        .where(TopologyRow.id == topology_id, EnrollmentRow.user_sub == user_sub)
    ).first()
    return (row[0], Role(row[1])) if row else None


def tunnel_for(db: Session, tunnel_id: UUID, user_sub: str) -> Tuple[TunnelRow, Role] | None:
    row = db.execute(
        select(TunnelRow, EnrollmentRow.role)
        .join(EnrollmentRow, EnrollmentRow.topology_id == TunnelRow.topology_id)
        .where(TunnelRow.id == tunnel_id, EnrollmentRow.user_sub == user_sub)
    ).first()
    return (row[0], Role(row[1])) if row else None


def create_topology(db: Session, body: TopologyCreate, user_sub: str) -> TopologyRow:
    while True:
        code = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(6))
        existing = db.scalar(select(TopologyRow.id).where(TopologyRow.join_code == code))
        if existing is None:
            break

    topo = TopologyRow(
        name=body.name,
        join_code=code,
        created_by_sub=user_sub,
        local_gw_ip=body.local_gw_ip,
        remote_gw_ip=body.remote_gw_ip,
        local_lan_cidr=body.local_lan_cidr,
        remote_lan_cidr=body.remote_lan_cidr,
    )
    db.add(topo)
    db.flush()
    db.add(EnrollmentRow(topology_id=topo.id, user_sub=user_sub, role=Role.TEACHER.value))

    # Tạo sẵn 2 luật SPD cơ bản cho Topology mới
    db.add_all(
        [
            SPDRuleRow(
                topology_id=topo.id,
                priority=10,
                action="PROTECT",
                src_subnet=body.local_lan_cidr,
                dst_subnet=body.remote_lan_cidr,
                protocol="ANY",
                description="Bảo vệ lưu lượng LAN nội bộ qua đường hầm IPSec",
            ),
            SPDRuleRow(
                topology_id=topo.id,
                priority=100,
                action="BYPASS",
                src_subnet="0.0.0.0/0",
                dst_subnet="0.0.0.0/0",
                protocol="ANY",
                description="Lưu lượng Internet công cộng đi thẳng dạng rõ",
            ),
        ]
    )
    db.commit()
    db.refresh(topo)
    return topo


def join_topology(db: Session, join_code: str, user_sub: str) -> Tuple[TopologyRow, Role] | None:
    topo = db.scalar(select(TopologyRow).where(TopologyRow.join_code == join_code.upper()))
    if topo is None:
        return None
    enrollment = db.get(EnrollmentRow, (topo.id, user_sub))
    if enrollment is None:
        enrollment = EnrollmentRow(topology_id=topo.id, user_sub=user_sub, role=Role.STUDENT.value)
        db.add(enrollment)
        db.commit()
    return topo, Role(enrollment.role)


def my_topologies(db: Session, user_sub: str) -> List[Tuple[TopologyRow, Role]]:
    rows = db.execute(
        select(TopologyRow, EnrollmentRow.role)
        .join(EnrollmentRow, EnrollmentRow.topology_id == TopologyRow.id)
        .where(EnrollmentRow.user_sub == user_sub)
        .order_by(TopologyRow.created_at)
    ).all()
    return [(r[0], Role(r[1])) for r in rows]


def list_spd_rules(db: Session, topology_id: UUID) -> Sequence[SPDRuleRow]:
    return db.scalars(
        select(SPDRuleRow)
        .where(SPDRuleRow.topology_id == topology_id)
        .order_by(SPDRuleRow.priority, SPDRuleRow.created_at)
    ).all()


def create_spd_rule(db: Session, topology_id: UUID, body: SPDRuleCreate) -> SPDRuleRow:
    rule = SPDRuleRow(
        topology_id=topology_id,
        priority=body.priority,
        action=body.action.value,
        src_subnet=body.src_subnet,
        dst_subnet=body.dst_subnet,
        protocol=body.protocol.upper(),
        description=body.description,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return rule


def list_tunnels(db: Session, topology_id: UUID) -> Sequence[TunnelRow]:
    return db.scalars(
        select(TunnelRow)
        .where(TunnelRow.topology_id == topology_id)
        .order_by(TunnelRow.scheduled_at, TunnelRow.created_at)
    ).all()


def create_and_negotiate_tunnel(
    db: Session,
    topo: TopologyRow,
    body: TunnelCreate,
    negotiator: IKENegotiatorDaemon,
) -> TunnelRow:
    tun = TunnelRow(
        topology_id=topo.id,
        title=body.title,
        cipher_suite=body.cipher_suite,
        ipsec_mode=body.ipsec_mode,
        protocol_type=body.protocol_type,
        nat_traversal=body.nat_traversal,
        dh_group=body.dh_group,
        scheduled_at=body.scheduled_at or datetime.now(UTC),
    )
    db.add(tun)
    db.flush()

    # Thực thi bắt tay IKEv2 4 gói (IKE_SA_INIT + IKE_AUTH) thật
    ike_res = negotiator.negotiate_full_ikev2_tunnel(
        tunnel_id=str(tun.id),
        local_gw_ip=topo.local_gw_ip,
        remote_gw_ip=topo.remote_gw_ip,
        local_subnet=topo.local_lan_cidr,
        remote_subnet=topo.remote_lan_cidr,
        cipher_suite=body.cipher_suite,
    )
    kh = ike_res["key_hierarchy"]
    ck = ike_res["child_keymat"]

    tun.ike_status = IKEStatus.ESTABLISHED.value
    tun.child_sa_status = ChildSAStatus.ACTIVE.value
    tun.audit_status = AuditStatus.CLEAN.value
    tun.peer_online = True
    tun.active_spi_out = ike_res["spi_out"]
    tun.active_spi_in = ike_res["spi_in"]
    tun.established_at = datetime.now(UTC)
    tun.ike_keys_json = json.dumps(kh.to_admin_dict())
    tun.child_keys_json = json.dumps({k: v.hex() for k, v in ck.items()})
    tun.executive_summary = (
        f"Đường hầm '{tun.title}' đã thiết lập IKEv2 thành công sau {ike_res['handshake_latency_ms']} ms "
        f"(DH Group {tun.dh_group}, {tun.cipher_suite.upper()}, Mode: {tun.ipsec_mode.upper()}). "
        f"SPI Outbound = {tun.active_spi_out}, SPI Inbound = {tun.active_spi_in}."
    )

    db.add(
        ChildSARow(
            tunnel_id=tun.id,
            spi_out=ike_res["spi_out"],
            spi_in=ike_res["spi_in"],
            cipher_suite=body.cipher_suite,
            status="ACTIVE",
        )
    )
    detail_msg = (
        f"Hoàn tất bắt tay IKEv2 4 gói (IKE_SA_INIT + IKE_AUTH) trong {ike_res['handshake_latency_ms']} ms; "
        f"kích hoạt Child SA {ike_res['spi_out']}."
    )
    db.add(
        SecurityAuditLogRow(
            tunnel_id=tun.id,
            category="IKEV2_ESTABLISHED",
            verdict="ACCEPTED",
            severity="INFO",
            spi=ike_res["spi_out"],
            seq_num=0,
            src_ip=topo.local_gw_ip,
            dst_ip=topo.remote_gw_ip,
            detail=detail_msg,
            search_text=strip_vietnamese_diacritics(f"IKEV2_ESTABLISHED ACCEPTED {ike_res['spi_out']} {detail_msg}"),
        )
    )
    db.commit()
    db.refresh(tun)
    return tun


def close_tunnel(db: Session, tunnel_id: UUID) -> bool:
    """Quản trị viên đóng đường hầm (IKE INFORMATIONAL Delete). Lũy đẳng khi gọi lại."""
    tun = db.get(TunnelRow, tunnel_id)
    if tun is None or tun.ike_status == IKEStatus.DOWN.value:
        return False

    tun.ike_status = IKEStatus.DOWN.value
    tun.child_sa_status = ChildSAStatus.EXPIRED.value
    tun.peer_online = False
    tun.closed_at = datetime.now(UTC)
    tun.updated_at = datetime.now(UTC)
    for sa in tun.child_sas:
        if sa.status == "ACTIVE":
            sa.status = "EXPIRED"
            sa.expired_at = datetime.now(UTC)

    msg = "Quản trị viên đã đóng đường hầm (IKEv2 INFORMATIONAL Delete Payload) và thu hồi toàn bộ khóa Child SA."
    db.add(
        SecurityAuditLogRow(
            tunnel_id=tun.id,
            category="IKEV2_DELETE",
            verdict="CLOSED",
            severity="INFO",
            spi=tun.active_spi_out or "0x00000000",
            seq_num=0,
            src_ip="203.0.113.1",
            dst_ip="203.0.113.6",
            detail=msg,
            search_text=strip_vietnamese_diacritics(msg),
        )
    )
    db.commit()
    return True


def rekey_tunnel(db: Session, tun: TunnelRow, negotiator: IKENegotiatorDaemon) -> TunnelRow:
    if tun.ike_status == IKEStatus.DOWN.value:
        raise ValueError("Đường hầm đã đóng (DOWN), không thể xoay khóa Rekey")

    tid_str = str(tun.id)
    if tid_str not in negotiator.sessions:
        negotiator.negotiate_full_ikev2_tunnel(tunnel_id=tid_str, cipher_suite=tun.cipher_suite)

    rekey_res = negotiator.rekey_child_sa(tid_str, enable_pfs=True)
    for sa in tun.child_sas:
        if sa.status == "ACTIVE":
            sa.status = "EXPIRED"
            sa.expired_at = datetime.now(UTC)

    db.add(
        ChildSARow(
            tunnel_id=tun.id,
            spi_out=rekey_res["new_spi_out"],
            spi_in=rekey_res["new_spi_in"],
            cipher_suite=tun.cipher_suite,
            status="ACTIVE",
        )
    )
    db.execute(
        text(FINALIZE_CHILD_SA_SQL),
        {
            "active_count": 1,
            "spi_out": rekey_res["new_spi_out"],
            "spi_in": rekey_res["new_spi_in"],
            "is_rekey": 1,
            "tunnel_id": tun.id.hex if db.bind and db.bind.dialect.name == "sqlite" else tun.id,
        },
    )
    msg = (
        f"Xoay khóa Make-before-Break Child SA thành công (PFS DH Group {tun.dh_group}): "
        f"{rekey_res['old_spi_out']} -> {rekey_res['new_spi_out']}."
    )
    db.add(
        SecurityAuditLogRow(
            tunnel_id=tun.id,
            category="CHILD_SA_REKEY",
            verdict="ACCEPTED",
            severity="INFO",
            spi=rekey_res["new_spi_out"],
            seq_num=0,
            src_ip="203.0.113.1",
            dst_ip="203.0.113.6",
            detail=msg,
            search_text=strip_vietnamese_diacritics(msg),
        )
    )
    db.commit()
    db.refresh(tun)
    return tun


def simulate_packet_on_tunnel(
    db: Session,
    tun: TunnelRow,
    topo: TopologyRow,
    body: PacketSimulateIn,
) -> PacketSimulateOut:
    spd_rows = list_spd_rules(db, topo.id)
    rules = [
        SPDRuleSpec(
            rule_id=f"SPD-{r.priority}",
            priority=r.priority,
            action=r.action,
            src_subnet=r.src_subnet,
            dst_subnet=r.dst_subnet,
            protocol=r.protocol,
            description=r.description,
        )
        for r in spd_rows
    ]
    spi_int = int(tun.active_spi_out or "0xC3B84E21", 16)
    ck = json.loads(tun.child_keys_json) if tun.child_keys_json else {}
    enc_key = bytes.fromhex(ck.get("enc_key_i2r", "01" * 32))
    auth_key = bytes.fromhex(ck.get("auth_key_i2r", "fe" * 32))

    proc = ESPPacketProcessorDaemon(
        spi=spi_int,
        enc_key=enc_key,
        auth_key=auth_key,
        cipher_suite=tun.cipher_suite,
        mode=tun.ipsec_mode,
        protocol_type=tun.protocol_type,
        nat_traversal=tun.nat_traversal,
        spd_rules=rules,
    )
    # Đồng bộ trạng thái Sequence và Anti-Replay hiện tại của đường hầm
    proc.sender_esp.seq_out = tun.anti_replay_max_seq
    proc.receiver_esp.anti_replay.max_seq = tun.anti_replay_max_seq
    proc.receiver_esp.anti_replay.bitmap = int(tun.anti_replay_bitmap_hex or "0x0", 16)

    res = proc.process_flow(
        src_ip=body.src_ip,
        dst_ip=body.dst_ip,
        protocol=body.protocol,
        payload_text=body.payload_text,
        outer_src_ip=topo.local_gw_ip,
        outer_dst_ip=topo.remote_gw_ip,
        attack_mode=body.attack_mode,
        df_bit=body.df_bit,
    )

    if res["verdict"] == "PROTECTED_DELIVERED":
        tun.pkts_encrypted += 1
        tun.bytes_encrypted += res["original_size"]
        tun.pkts_decrypted += 1
        tun.bytes_decrypted += res["original_size"]
        tun.anti_replay_max_seq = proc.receiver_esp.anti_replay.max_seq
        tun.anti_replay_bitmap_hex = hex(proc.receiver_esp.anti_replay.bitmap)
        tun.audit_status = AuditStatus.PROTECTED.value
        cat, sev = "ESP_PROTECT", "INFO"
    elif res["verdict"] == "ATTACK_BLOCKED":
        tun.pkts_dropped += 1
        tun.audit_status = AuditStatus.MITIGATED.value
        mode_map = {
            "replay": ("ANTI_REPLAY", "HIGH"),
            "tamper_ciphertext": ("ICV_TAMPER", "CRITICAL"),
            "tamper_icv": ("ICV_TAMPER", "CRITICAL"),
            "spoof_spi": ("SPI_SPOOFING", "HIGH"),
        }
        cat, sev = mode_map.get(body.attack_mode.lower(), (f"ATTACK_{body.attack_mode.upper()}", "CRITICAL"))
    elif res["verdict"] == "DROPPED_BY_SPD":
        tun.audit_status = AuditStatus.MITIGATED.value
        cat, sev = "SPD_DISCARD", "WARNING"
    else:
        cat, sev = f"SPD_{res['spd_action']}", "INFO"

    tun.updated_at = datetime.now(UTC)
    db.add(
        SecurityAuditLogRow(
            tunnel_id=tun.id,
            category=cat,
            verdict=res["verdict"],
            severity=sev,
            spi=res.get("spi") or (tun.active_spi_out or "0x00000000"),
            seq_num=res.get("seq") or tun.anti_replay_max_seq,
            src_ip=body.src_ip,
            dst_ip=body.dst_ip,
            detail=res["detail"],
            search_text=strip_vietnamese_diacritics(f"{cat} {res['verdict']} {res['detail']}"),
        )
    )
    db.commit()
    db.refresh(tun)

    return PacketSimulateOut(
        spd_action=res["spd_action"],
        spd_rule=res["spd_rule"],
        verdict=res["verdict"],
        audit_status=AuditStatus(tun.audit_status),
        spi=res.get("spi"),
        seq=res.get("seq"),
        cipher_suite=tun.cipher_suite,
        mode=tun.ipsec_mode,
        nat_traversal=tun.nat_traversal,
        original_size=res["original_size"],
        wire_size=res["wire_size"],
        overhead_bytes=res["overhead_bytes"],
        anti_replay_status=res.get("anti_replay_status"),
        anti_replay_bitmap=res.get("anti_replay_bitmap"),
        icv=res.get("icv"),
        cleartext_hex=res["cleartext_hex"],
        wire_hex=res["wire_hex"],
        detail=res["detail"],
    )


def search_audit_logs(db: Session, topology_id: UUID, q: str) -> List[SearchHit]:
    """
    Tìm kiếm toàn văn trong nhật ký kiểm toán an ninh của Topology,
    hỗ trợ cả tiếng Việt có dấu và không dấu (ví dụ 'phat lai' khớp 'phát lại').
    """
    norm_q = strip_vietnamese_diacritics(q).strip()
    tokens = [t for t in norm_q.split() if t]
    if not tokens:
        return []

    rows = db.execute(
        select(SecurityAuditLogRow, TunnelRow.title)
        .join(TunnelRow, TunnelRow.id == SecurityAuditLogRow.tunnel_id)
        .where(TunnelRow.topology_id == topology_id)
        .order_by(SecurityAuditLogRow.id)
    ).all()

    hits: List[SearchHit] = []
    for log_row, tun_title in rows:
        matched_count = sum(1 for tok in tokens if tok in log_row.search_text)
        if matched_count == len(tokens):
            rank = round(matched_count / max(1, len(log_row.search_text.split())) * 10.0, 4)
            snippet = log_row.detail
            # Đánh dấu <b>...</b> lên từ khóa khớp
            for raw_word in q.split():
                if len(raw_word) >= 2:
                    snippet = re.sub(
                        f"({re.escape(raw_word)})",
                        r"<b>\1</b>",
                        snippet,
                        flags=re.IGNORECASE,
                    )
            if "<b>" not in snippet:
                snippet = f"<b>[{log_row.category}]</b> {snippet}"

            hits.append(
                SearchHit(
                    tunnel_id=log_row.tunnel_id,
                    tunnel_title=tun_title,
                    event_id=log_row.id,
                    category=log_row.category,
                    verdict=log_row.verdict,
                    spi=log_row.spi,
                    snippet=snippet,
                    rank=max(0.1, rank),
                )
            )

    hits.sort(key=lambda h: (-h.rank, h.event_id))
    return hits[:20]
