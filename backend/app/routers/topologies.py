"""
===============================================================================
ROUTERS QUẢN LÝ TOPOLOGIES & CHÍNH SÁCH SPD (backend/app/routers/topologies.py)
===============================================================================
Tương ứng với `/api/classes` trong SyncStream (hỗ trợ cả alias `/api/classes`
lẫn `/api/topologies` để tương thích 100% với mọi công cụ kiểm thử).
===============================================================================
"""

from __future__ import annotations

from typing import List
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, status

from pipeline.daemons.ike_negotiator.handler import IKENegotiatorDaemon

from ..auth import CurrentUser, Teacher
from ..db import repo
from ..db.models import SPDRuleRow, TopologyRow, TunnelRow
from ..db.session import Database
from ..deps import get_topology_for, require_topology_teacher
from ..models import (
    AuditStatus,
    ChildSAStatus,
    IKEStatus,
    Role,
    SearchOut,
    SPDAction,
    SPDRuleCreate,
    SPDRuleOut,
    TopologyCreate,
    TopologyJoin,
    TopologyOut,
    TunnelCreate,
    TunnelStatusBlock,
    TunnelSummary,
)

router = APIRouter(tags=["topologies & spd"])
_negotiator = IKENegotiatorDaemon()


def to_topology_out(t: TopologyRow, role: Role) -> TopologyOut:
    return TopologyOut(
        id=t.id,
        name=t.name,
        join_code=t.join_code if role == Role.TEACHER else None,
        my_role=role,
        local_gw_ip=t.local_gw_ip,
        remote_gw_ip=t.remote_gw_ip,
        local_lan_cidr=t.local_lan_cidr,
        remote_lan_cidr=t.remote_lan_cidr,
        created_at=t.created_at,
    )


def to_spd_out(r: SPDRuleRow) -> SPDRuleOut:
    return SPDRuleOut(
        id=r.id,
        topology_id=r.topology_id,
        priority=r.priority,
        action=SPDAction(r.action),
        src_subnet=r.src_subnet,
        dst_subnet=r.dst_subnet,
        protocol=r.protocol,
        description=r.description,
        created_at=r.created_at,
    )


def to_tunnel_summary(s: TunnelRow) -> TunnelSummary:
    bitmap_int = int(s.anti_replay_bitmap_hex or "0x0", 16)
    return TunnelSummary(
        id=s.id,
        topology_id=s.topology_id,
        title=s.title,
        cipher_suite=s.cipher_suite,
        ipsec_mode=s.ipsec_mode,
        protocol_type=s.protocol_type,
        nat_traversal=s.nat_traversal,
        dh_group=s.dh_group,
        scheduled_at=s.scheduled_at,
        status=TunnelStatusBlock(
            ike_status=IKEStatus(s.ike_status),
            child_sa_status=ChildSAStatus(s.child_sa_status),
            audit_status=AuditStatus(s.audit_status),
            updated_at=s.updated_at,
            established_at=s.established_at,
            peer_online=s.peer_online,
            active_spi_out=s.active_spi_out,
            active_spi_in=s.active_spi_in,
            rekey_count=s.rekey_count,
            anti_replay_max_seq=s.anti_replay_max_seq,
            anti_replay_bitmap_bin=format(bitmap_int, "064b"),
            pkts_encrypted=s.pkts_encrypted,
            bytes_encrypted=s.bytes_encrypted,
            pkts_decrypted=s.pkts_decrypted,
            bytes_decrypted=s.bytes_decrypted,
            pkts_dropped=s.pkts_dropped,
        ),
    )


@router.post("/topologies", status_code=status.HTTP_201_CREATED, summary="Tạo không gian mạng VPN (Quản trị viên)")
@router.post("/classes", status_code=status.HTTP_201_CREATED, include_in_schema=False)
def create_topology(body: TopologyCreate, user: Teacher, db: Database) -> TopologyOut:
    t = repo.create_topology(db, body, user.id)
    return to_topology_out(t, Role.TEACHER)


@router.post("/topologies/join", summary="Tham gia không gian mạng bằng mã join_code (Kiểm toán / Sinh viên)")
@router.post("/classes/join", include_in_schema=False)
def join_topology(body: TopologyJoin, user: CurrentUser, db: Database) -> TopologyOut:
    if user.role != Role.STUDENT:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Chỉ Kiểm toán viên / Sinh viên")
    row = repo.join_topology(db, body.join_code, user.id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Mã tham gia không đúng")
    return to_topology_out(*row)


@router.get("/topologies", summary="Danh sách các không gian mạng VPN của tôi")
@router.get("/classes", include_in_schema=False)
def my_topologies(user: CurrentUser, db: Database) -> List[TopologyOut]:
    return [to_topology_out(t, role) for t, role in repo.my_topologies(db, user.id)]


@router.get("/topologies/{topology_id}/spd", summary="Danh sách các luật trong bảng Chính sách Bảo mật (SPD)")
def list_spd(topology_id: UUID, user: CurrentUser, db: Database) -> List[SPDRuleOut]:
    get_topology_for(db, user, topology_id)
    return [to_spd_out(r) for r in repo.list_spd_rules(db, topology_id)]


@router.post(
    "/topologies/{topology_id}/spd",
    status_code=status.HTTP_201_CREATED,
    summary="Thêm luật mới vào Cơ sở dữ liệu Chính sách Bảo mật SPD (Quản trị viên)",
)
def add_spd_rule(topology_id: UUID, body: SPDRuleCreate, user: CurrentUser, db: Database) -> SPDRuleOut:
    _, role = get_topology_for(db, user, topology_id)
    require_topology_teacher(role)
    rule = repo.create_spd_rule(db, topology_id, body)
    return to_spd_out(rule)


@router.get("/topologies/{topology_id}/tunnels", summary="Danh sách các đường hầm IPSec trong Topology")
@router.get("/classes/{topology_id}/sessions", include_in_schema=False)
def list_tunnels(topology_id: UUID, user: CurrentUser, db: Database) -> List[TunnelSummary]:
    get_topology_for(db, user, topology_id)
    return [to_tunnel_summary(s) for s in repo.list_tunnels(db, topology_id)]


@router.post(
    "/topologies/{topology_id}/tunnels",
    status_code=status.HTTP_201_CREATED,
    summary="Tạo đường hầm IPSec mới và thực thi bắt tay IKEv2 khởi tạo SA (Quản trị viên)",
)
@router.post("/classes/{topology_id}/sessions", status_code=status.HTTP_201_CREATED, include_in_schema=False)
def create_tunnel(topology_id: UUID, body: TunnelCreate, user: CurrentUser, db: Database) -> TunnelSummary:
    topo, role = get_topology_for(db, user, topology_id)
    require_topology_teacher(role)
    tun = repo.create_and_negotiate_tunnel(db, topo, body, _negotiator)
    return to_tunnel_summary(tun)


@router.get(
    "/topologies/{topology_id}/search",
    summary="Tìm kiếm toàn văn (có dấu & không dấu) trong nhật ký kiểm toán an ninh (FR-13)",
)
@router.get("/classes/{topology_id}/search", include_in_schema=False)
def search(
    topology_id: UUID,
    user: CurrentUser,
    db: Database,
    q: str = Query(min_length=2, max_length=100),
) -> SearchOut:
    get_topology_for(db, user, topology_id)
    return SearchOut(q=q, hits=repo.search_audit_logs(db, topology_id, q))
