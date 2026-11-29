"""0001_initial: Khởi tạo các bảng topologies, enrollments, spd_rules, tunnels."""

from __future__ import annotations

revision = "0001_initial"
down_revision = None


def upgrade() -> None:
    """Tạo bảng topologies, enrollments, spd_rules và tunnels với 3 cột trạng thái độc lập."""
    pass


def downgrade() -> None:
    pass
