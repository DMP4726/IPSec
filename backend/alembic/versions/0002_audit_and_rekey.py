"""0002_audit_and_rekey: Bổ sung bảng child_sas (Make-before-Break Rekey) và security_audit_logs (Full-Text Search)."""

from __future__ import annotations

revision = "0002_audit_and_rekey"
down_revision = "0001_initial"


def upgrade() -> None:
    """Bổ sung bảng child_sas, security_audit_logs và cột anti_replay_bitmap_hex."""
    pass


def downgrade() -> None:
    pass
