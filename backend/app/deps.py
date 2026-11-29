"""Dependencies kiểm tra quyền truy cập trên đúng Topology và Đường hầm (Zero-Trust RBAC)."""

from __future__ import annotations

from typing import Tuple
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from .auth import UserClaims
from .db import repo
from .db.models import TopologyRow, TunnelRow
from .models import Role


def get_topology_for(db: Session, user: UserClaims, topology_id: UUID) -> Tuple[TopologyRow, Role]:
    row = repo.topology_for(db, topology_id, user.id)
    if row is None:
        # Người ngoài gọi vào nhận 404 như thể không tồn tại (theo đúng chuẩn SyncStream SRS)
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy không gian mạng")
    return row


def get_tunnel_for(db: Session, user: UserClaims, tunnel_id: UUID) -> Tuple[TunnelRow, Role]:
    row = repo.tunnel_for(db, tunnel_id, user.id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy đường hầm IPSec")
    return row


def require_topology_teacher(role: Role) -> None:
    if role != Role.TEACHER:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Chỉ Quản trị viên Bảo mật (teacher) của không gian mạng này mới có quyền thực hiện",
        )
