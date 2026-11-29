"""
===============================================================================
REKEY & DPD RECONCILER DAEMON (pipeline/daemons/rekey_reconciler/handler.py)
===============================================================================
Tương ứng với Lambda `reconciler` trong kiến trúc SyncStream (Kiến trúc mục 7.2):
Chạy định kỳ để đối soát và tự phục hồi 4 trường hợp bất thường của đường hầm:
  1. Child SA chạm ngưỡng Soft Lifetime (bytes hoặc seconds) -> Khởi động xoay khóa
     Make-before-Break Rekey (tạo SA mới trước khi thu hồi SA cũ, 0% packet loss).
  2. Child SA vượt ngưỡng Hard Lifetime mà chưa được rekey -> Thu hồi khẩn cấp
     (`child_sa_status = EXPIRED`) rồi tự động tái đàm phán SA mới.
  3. Phiên IKEv2 bị kẹt ở `INIT_DONE` hoặc `REKEYING` quá thời gian cho phép do
     mất sự kiện thông báo trên mạng -> Đối soát và hoàn tất hoặc dọn sạch.
  4. Đối tác VPN mất tín hiệu DPD (Dead Peer Detection - RFC 7296 Sec 2.4) quá
     3 chu kỳ liên tiếp (30 giây) -> Đánh dấu `peer_online = False`, chuyển
     `ike_status = DOWN` và ghi nhận metric `reconciler_repaired_tunnels`.
===============================================================================
"""

from __future__ import annotations

import time
from typing import Any, Dict, List

from pipeline.daemons.ike_negotiator.handler import IKENegotiatorDaemon


class RekeyAndDPDReconciler:
    """Tiến trình đối soát tự động vòng đời khóa SA và phát hiện Dead Peer (DPD)."""

    def __init__(
        self,
        negotiator: IKENegotiatorDaemon,
        soft_lifetime_bytes: int = 50_000,
        hard_lifetime_bytes: int = 100_000,
        dpd_timeout_seconds: float = 30.0,
    ):
        self.negotiator = negotiator
        self.soft_lifetime_bytes = soft_lifetime_bytes
        self.hard_lifetime_bytes = hard_lifetime_bytes
        self.dpd_timeout_seconds = dpd_timeout_seconds
        self.reconciler_metrics = {
            "runs_count": 0,
            "rekeyed_tunnels": 0,
            "expired_cleaned": 0,
            "stuck_init_repaired": 0,
            "dpd_dead_peers_detected": 0,
        }

    def reconcile_all(self, tunnels_state: List[Dict[str, Any]], current_ts: float | None = None) -> Dict[str, Any]:
        """
        Quét toàn bộ danh sách đường hầm và sửa các trường hợp lệch trạng thái,
        hết hạn khóa hoặc đứt kết nối DPD.
        """
        now = current_ts if current_ts is not None else time.time()
        self.reconciler_metrics["runs_count"] += 1
        actions_taken: List[Dict[str, Any]] = []

        for tun in tunnels_state:
            tid = str(tun["id"])
            ike_st = tun.get("ike_status", "IDLE")
            child_st = tun.get("child_sa_status", "NONE")
            bytes_enc = tun.get("bytes_encrypted", 0)
            last_dpd_ack = tun.get("last_dpd_ack_at", now)
            state_updated_at = tun.get("state_updated_at", now)

            # Trường hợp 1: Kiểm tra DPD Dead Peer Timeout (> 30s không phản hồi R-U-THERE)
            if ike_st == "ESTABLISHED" and (now - last_dpd_ack) > self.dpd_timeout_seconds:
                tun["peer_online"] = False
                tun["ike_status"] = "DOWN"
                tun["child_sa_status"] = "EXPIRED"
                self.reconciler_metrics["dpd_dead_peers_detected"] += 1
                actions_taken.append(
                    {
                        "tunnel_id": tid,
                        "case": "DPD_DEAD_PEER_TIMEOUT",
                        "action": "SET_DOWN_AND_EXPIRE_SA",
                        "detail": f"Peer không phản hồi DPD sau {now - last_dpd_ack:.1f}s (> {self.dpd_timeout_seconds}s)",
                    }
                )
                continue

            # Trường hợp 2: Buổi bị kẹt ở INIT_DONE quá 15 giây (thiếu sự kiện IKE_AUTH)
            if ike_st == "INIT_DONE" and (now - state_updated_at) > 15.0:
                res = self.negotiator.negotiate_full_ikev2_tunnel(
                    tunnel_id=tid,
                    local_gw_ip=tun.get("local_gw_ip", "203.0.113.1"),
                    remote_gw_ip=tun.get("remote_gw_ip", "203.0.113.6"),
                    cipher_suite=tun.get("cipher_suite", "aes-256-gcm"),
                )
                tun["ike_status"] = res["ike_status"]
                tun["child_sa_status"] = res["child_sa_status"]
                tun["spi_out"] = res["spi_out"]
                tun["spi_in"] = res["spi_in"]
                tun["peer_online"] = True
                self.reconciler_metrics["stuck_init_repaired"] += 1
                actions_taken.append(
                    {
                        "tunnel_id": tid,
                        "case": "STUCK_INIT_DONE_RECOVERY",
                        "action": "COMPLETED_IKE_AUTH_AND_ACTIVATED_CHILD_SA",
                        "new_spi_out": res["spi_out"],
                    }
                )
                continue

            # Trường hợp 3: Vượt ngưỡng Hard Lifetime -> Thu hồi SA cũ ngay và tạo SA mới
            if child_st == "ACTIVE" and bytes_enc >= self.hard_lifetime_bytes:
                tun["child_sa_status"] = "EXPIRED"
                self.reconciler_metrics["expired_cleaned"] += 1
                if tid not in self.negotiator.sessions:
                    self.negotiator.negotiate_full_ikev2_tunnel(tunnel_id=tid)
                rekey_res = self.negotiator.rekey_child_sa(tid, enable_pfs=True)
                tun["spi_out"] = rekey_res["new_spi_out"]
                tun["spi_in"] = rekey_res["new_spi_in"]
                tun["child_sa_status"] = "ACTIVE"
                tun["bytes_encrypted"] = 0
                tun["rekey_count"] = tun.get("rekey_count", 0) + 1
                self.reconciler_metrics["rekeyed_tunnels"] += 1
                actions_taken.append(
                    {
                        "tunnel_id": tid,
                        "case": "HARD_LIFETIME_EXCEEDED",
                        "action": "FORCED_EXPIRE_AND_PFS_REKEY",
                        "old_spi_out": rekey_res["old_spi_out"],
                        "new_spi_out": rekey_res["new_spi_out"],
                    }
                )
                continue

            # Trường hợp 4: Chạm ngưỡng Soft Lifetime -> Xoay khóa Make-before-Break Rekey
            if child_st in ("ACTIVE", "REKEYING") and bytes_enc >= self.soft_lifetime_bytes:
                tun["child_sa_status"] = "REKEYING"
                if tid not in self.negotiator.sessions:
                    self.negotiator.negotiate_full_ikev2_tunnel(tunnel_id=tid)
                rekey_res = self.negotiator.rekey_child_sa(tid, enable_pfs=True)
                tun["spi_out"] = rekey_res["new_spi_out"]
                tun["spi_in"] = rekey_res["new_spi_in"]
                tun["child_sa_status"] = "ACTIVE"
                tun["bytes_encrypted"] = 0
                tun["rekey_count"] = tun.get("rekey_count", 0) + 1
                self.reconciler_metrics["rekeyed_tunnels"] += 1
                actions_taken.append(
                    {
                        "tunnel_id": tid,
                        "case": "SOFT_LIFETIME_MAKE_BEFORE_BREAK",
                        "action": "ZERO_DOWNTIME_PFS_REKEY",
                        "old_spi_out": rekey_res["old_spi_out"],
                        "new_spi_out": rekey_res["new_spi_out"],
                    }
                )

        return {
            "checked_tunnels": len(tunnels_state),
            "actions_taken": actions_taken,
            "metrics": dict(self.reconciler_metrics),
        }
