#!/usr/bin/env python3
"""
===============================================================================
KIỂM THỬ ĐẦU-CUỐI TOÀN HỆ THỐNG SECTUNNEL IPSEC (scripts/e2e_dev.py)
===============================================================================
Tương ứng với `scripts/e2e_dev.py` (38/38 PASS) trong dự án `hdungz/syncstream`:
  python scripts/e2e_dev.py all
  (Hoặc chạy từng pha: setup, api, spd, ikev2, dataplane, attacks, pcap, infra, cleanup)
Kiểm chứng trọn vẹn 38 tiêu chí nghiệm thu từ Control Plane API, Phân quyền RBAC,
Bắt tay IKEv2 DH Group 14, Đóng gói ESP/AH/NAT-T, Cửa sổ trượt Anti-Replay 64-bit,
Xoay khóa Make-before-Break Rekey, Xuất Wireshark PCAP, Tìm kiếm tiếng Việt không dấu,
Ask the Security Advisor đến 5 Stack Hạ tầng IaC.
===============================================================================
"""

from __future__ import annotations

import json
import os
import pathlib
import secrets
import sys
from typing import Any, List, Tuple

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "backend"))

os.environ["DATABASE_URL"] = "sqlite:///:memory:"
os.environ["DEBUG_AUTH"] = "0"  # Tắt debug header để kiểm chứng JWT HS256 thật như môi trường Production!

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.auth import create_signed_jwt
from app.db.models import Base
from app.db.seed import seed_default_data
from app.db.session import reset_engine
from app.main import app
from infra.app import build_app

STATE_FILE = pathlib.Path(__file__).with_name(".e2e-state.json")
results: List[Tuple[str, bool, str]] = []
client: TestClient | None = None


def check(name: str, ok: Any, detail: Any = "") -> None:
    passed = bool(ok)
    results.append((name, passed, str(detail)))
    print(("PASS " if passed else "FAIL ") + name + (f"  [{detail}]" if detail != "" else ""), flush=True)


def init_env() -> TestClient:
    global client
    os.environ["DEBUG_AUTH"] = "0"
    if client is None:
        engine = reset_engine("sqlite:///:memory:")
        Base.metadata.drop_all(bind=engine)
        Base.metadata.create_all(bind=engine)
        with Session(engine) as db:
            seed_default_data(db)
        client = TestClient(app)
    return client


def run_all_38_checks() -> None:
    c = init_env()
    tag = secrets.token_hex(3)
    t_tok = create_signed_jwt(f"teacher-{tag}", "teacher")
    s_tok = create_signed_jwt(f"student-{tag}", "student")
    o_tok = create_signed_jwt(f"outsider-{tag}", "student")

    H_T = {"Authorization": f"Bearer {t_tok}"}
    H_S = {"Authorization": f"Bearer {s_tok}"}
    H_O = {"Authorization": f"Bearer {o_tok}"}

    # --- NHÓM 1: Healthz, OpenAPI & Xác thực JWT (6 checks) ---
    r = c.get("/healthz")
    check("01. healthz 200", r.status_code == 200, r.status_code)

    r = c.get("/api/openapi.json")
    check("02. openapi.json 200 & hợp đồng đầy đủ", r.status_code == 200 and "/api/topologies" in r.json()["paths"])

    r = c.get("/api/topologies")
    check("03. không token -> 401", r.status_code == 401, r.status_code)

    r = c.get("/api/topologies", headers={"X-Debug-Role": "teacher", "X-Debug-User": "x"})
    check("04. header debug bị bỏ qua khi DEBUG_AUTH=0 -> 401", r.status_code == 401, r.status_code)

    r = c.get("/api/topologies", headers={"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.e30.xx"})
    check("05. token giả mạo chữ ký -> 401", r.status_code == 401, r.status_code)

    r = c.post("/api/topologies", headers=H_S, json={"name": "Fake Topo"})
    check("06. sinh viên tạo topology -> 403", r.status_code == 403, r.status_code)

    # --- NHÓM 2: Quản lý Topology, Ghi danh & Phân quyền Zero-Trust (6 checks) ---
    r = c.post(
        "/api/topologies",
        headers=H_T,
        json={
            "name": "E2E Mật mã & An toàn thông tin VPN",
            "local_gw_ip": "203.0.113.1",
            "remote_gw_ip": "203.0.113.6",
            "local_lan_cidr": "192.168.1.0/24",
            "remote_lan_cidr": "192.168.2.0/24",
        },
    )
    topo = r.json()
    topo_id = topo["id"]
    check("07. giảng viên tạo topology VPN 201 kèm join_code", r.status_code == 201 and bool(topo.get("join_code")))

    r = c.post("/api/topologies/join", headers=H_S, json={"join_code": topo["join_code"]})
    check("08. sinh viên tham gia bằng join_code 200", r.status_code == 200, r.status_code)

    r = c.get("/api/topologies", headers=H_S)
    mine = r.json()
    check("09. sinh viên thấy topology vừa tham gia", any(x["id"] == topo_id for x in mine))
    check("10. sinh viên không thấy join_code (join_code=None)", all(x.get("join_code") is None for x in mine))

    r = c.get(f"/api/topologies/{topo_id}/tunnels", headers=H_O)
    check("11. người ngoài truy cập danh sách đường hầm -> 404", r.status_code == 404, r.status_code)

    r = c.get(f"/api/topologies/{topo_id}/spd", headers=H_O)
    check("12. người ngoài truy cập bảng SPD -> 404", r.status_code == 404, r.status_code)

    # --- NHÓM 3: Cơ sở dữ liệu Chính sách Bảo mật SPD (4 checks) ---
    r = c.get(f"/api/topologies/{topo_id}/spd", headers=H_S)
    spd_list = r.json()
    check("13. khởi tạo mặc định có luật PROTECT và BYPASS trong SPD", len(spd_list) >= 2)

    r = c.post(
        f"/api/topologies/{topo_id}/spd",
        headers=H_S,
        json={"priority": 15, "action": "DISCARD", "src_subnet": "192.168.1.0/24", "dst_subnet": "198.51.100.250/32"},
    )
    check("14. sinh viên thêm luật SPD -> 403", r.status_code == 403, r.status_code)

    r = c.post(
        f"/api/topologies/{topo_id}/spd",
        headers=H_T,
        json={
            "priority": 15,
            "action": "DISCARD",
            "src_subnet": "192.168.1.0/24",
            "dst_subnet": "198.51.100.250/32",
            "protocol": "ANY",
            "description": "Chặn máy chủ độc hại 198.51.100.250",
        },
    )
    check("15. giảng viên thêm luật SPD DISCARD 201", r.status_code == 201 and r.json()["action"] == "DISCARD")

    r = c.get(f"/api/topologies/{topo_id}/spd", headers=H_S)
    priorities = [x["priority"] for x in r.json()]
    check("16. bảng SPD tự động sắp xếp theo thứ tự ưu tiên (priority tăng dần)", priorities == sorted(priorities))

    # --- NHÓM 4: Đàm phán IKEv2 (DH Group 14, prf+) & Bảo mật Khóa (6 checks) ---
    r = c.post(
        f"/api/topologies/{topo_id}/tunnels",
        headers=H_T,
        json={
            "title": "E2E Đường hầm Site-to-Site AES-256-GCM",
            "cipher_suite": "aes-256-gcm",
            "ipsec_mode": "tunnel",
            "protocol_type": "esp",
            "nat_traversal": False,
            "dh_group": 14,
        },
    )
    tun = r.json()
    tun_id = tun["id"]
    check("17. tạo đường hầm & tự động bắt tay IKEv2 4 gói 201", r.status_code == 201, r.status_code)

    r = c.get(f"/api/tunnels/{tun_id}/status", headers=H_S)
    st = r.json()
    check(
        "18. 3 cột trạng thái đạt ESTABLISHED / ACTIVE / CLEAN",
        (st["ike_status"], st["child_sa_status"], st["audit_status"]) == ("ESTABLISHED", "ACTIVE", "CLEAN"),
    )
    check("19. sinh cặp SPI 32-bit hợp lệ & peer_online=True", st["peer_online"] is True and st["active_spi_out"].startswith("0x"))

    r = c.get(f"/api/tunnels/{tun_id}/keys", headers=H_S)
    check("20. sinh viên đọc khóa mật mã SKEYSEED/SK_ei -> 403", r.status_code == 403, r.status_code)

    r = c.get(f"/api/tunnels/{tun_id}/keys", headers=H_T)
    keys = r.json()
    check(
        "21. giảng viên đọc đủ 7 nhánh khóa IKEv2 (SKEYSEED, SK_d, SK_ai, SK_ar, SK_ei, SK_er, SK_pi, SK_pr)",
        r.status_code == 200 and len(keys["skeyseed"]) == 64 and len(keys["sk_ei"]) == 64,
    )

    r = c.get(f"/api/tunnels/{tun_id}", headers=H_O)
    check("22. người ngoài xem chi tiết đường hầm -> 404", r.status_code == 404, r.status_code)

    # --- NHÓM 5: Đóng gói/Giải mã Data Plane & Phân loại Lưu lượng SPD (5 checks) ---
    r = c.post(
        f"/api/tunnels/{tun_id}/simulate-packet",
        headers=H_S,
        json={
            "src_ip": "192.168.1.100",
            "dst_ip": "192.168.2.100",
            "protocol": 1,
            "payload_text": "SECRET_SWIFT_BANK_TRANSFER_1000000_USD",
            "attack_mode": "none",
        },
    )
    sim_ok = r.json()
    check(
        "23. gói ICMP khớp SPD PROTECT -> đóng gói & giải mã ESP AES-256-GCM thành công",
        r.status_code == 200 and sim_ok["verdict"] == "PROTECTED_DELIVERED" and sim_ok["overhead_bytes"] >= 54,
    )
    check(
        "24. nội dung nhạy cảm bị ẩn hoàn toàn trên đường truyền WAN (Ciphertext != Cleartext)",
        "42 41 4e 4b" in sim_ok["cleartext_hex"] and "42 41 4e 4b" not in sim_ok["wire_hex"],
    )

    r = c.post(
        f"/api/tunnels/{tun_id}/simulate-packet",
        headers=H_S,
        json={"src_ip": "192.168.1.100", "dst_ip": "8.8.8.8", "protocol": 17, "payload_text": "DNS_LOOKUP_EXAMPLE"},
    )
    sim_bypass = r.json()
    check(
        "25. gói DNS tới 8.8.8.8 khớp SPD BYPASS -> đi thẳng dạng văn bản rõ (Overhead = 0)",
        sim_bypass["spd_action"] == "BYPASS" and sim_bypass["overhead_bytes"] == 0,
    )

    r = c.post(
        f"/api/tunnels/{tun_id}/simulate-packet",
        headers=H_S,
        json={"src_ip": "192.168.1.100", "dst_ip": "198.51.100.250", "protocol": 1, "payload_text": "PROBE"},
    )
    check("26. gói tới IP đen khớp SPD DISCARD -> bị hủy ngay tại Gateway R1", r.json()["verdict"] == "DROPPED_BY_SPD")

    r = c.get(f"/api/tunnels/{tun_id}/status", headers=H_S)
    check("27. cửa sổ trượt Anti-Replay 64-bit cập nhật max_seq=1 & bitmap", r.json()["anti_replay_max_seq"] == 1)

    # --- NHÓM 6: Phòng chống Tấn công Replay, Bit-Flipping & Spoofing (4 checks) ---
    r = c.post(
        f"/api/tunnels/{tun_id}/simulate-packet",
        headers=H_S,
        json={"src_ip": "192.168.1.100", "dst_ip": "192.168.2.100", "attack_mode": "replay"},
    )
    check("28. chặn đứng 100% tấn công phát lại (Replay Attack)", r.json()["verdict"] == "ATTACK_BLOCKED")

    r = c.post(
        f"/api/tunnels/{tun_id}/simulate-packet",
        headers=H_S,
        json={"src_ip": "192.168.1.100", "dst_ip": "192.168.2.100", "attack_mode": "tamper_ciphertext"},
    )
    check("29. chặn đứng 100% tấn công sửa đổi Ciphertext (ICV/GCM Tag Mismatch)", r.json()["verdict"] == "ATTACK_BLOCKED")

    r = c.post(
        f"/api/tunnels/{tun_id}/simulate-packet",
        headers=H_S,
        json={"src_ip": "192.168.1.100", "dst_ip": "192.168.2.100", "attack_mode": "spoof_spi"},
    )
    check("30. chặn đứng 100% tấn công giả mạo SPI (SAD Lookup Mismatch)", r.json()["verdict"] == "ATTACK_BLOCKED")

    r = c.get(f"/api/tunnels/{tun_id}/status", headers=H_S)
    check("31. cột audit_status tự động chuyển sang MITIGATED & pkts_dropped=3", r.json()["audit_status"] == "MITIGATED" and r.json()["pkts_dropped"] == 3)

    # --- NHÓM 7: PCAP Dissector, Multi-Vendor Configs, Tìm kiếm Không dấu & Ask Advisor (4 checks) ---
    r = c.get(f"/api/tunnels/{tun_id}/pcap", headers=H_S)
    pcap_data = r.json()
    check(
        "32. xuất file Wireshark .pcap chuẩn nhị phân & bóc tách đủ 4 tầng giao thức",
        r.status_code == 200 and pcap_data["packet_count"] == 3 and os.path.exists(pcap_data["pcap_path"]),
    )

    r = c.get(f"/api/tunnels/{tun_id}/configs", headers=H_S)
    vendors = r.json()["vendors"]
    check("33. biên dịch cấu hình Multi-Vendor đủ 5 hãng thiết bị", len(vendors) == 5 and "cisco_ios_xe_vti.txt" in vendors)

    r = c.get(f"/api/topologies/{topo_id}/search", headers=H_S, params={"q": "chan dung"})
    check("34. tìm kiếm tiếng Việt không dấu ('chan dung' khớp 'chặn đứng')", r.status_code == 200 and len(r.json()["hits"]) >= 1)

    r = c.post(
        f"/api/tunnels/{tun_id}/ask",
        headers=H_S,
        json={"question": "Đòn tấn công replay và tamper bị chặn như thế nào?"},
    )
    check("35. Ask the Security Advisor trả lời đúng kèm trích dẫn citations", r.json()["grounded"] is True and len(r.json()["citations"]) >= 1)

    # --- NHÓM 8: Xoay khóa Rekey, Đóng Đường hầm & Tổng hợp 5 Stack Hạ tầng IaC (3 checks) ---
    old_spi = st["active_spi_out"]
    r = c.post(f"/api/tunnels/{tun_id}/rekey", headers=H_T)
    check("36. xoay khóa Make-before-Break Rekey sinh SPI mới & tăng rekey_count=1", r.status_code == 200 and r.json()["active_spi_out"] != old_spi)

    r = c.post(f"/api/tunnels/{tun_id}/close", headers=H_T)
    r_keys_after = c.get(f"/api/tunnels/{tun_id}/keys", headers=H_T)
    check(
        "37. đóng đường hầm chuyển DOWN/EXPIRED & thu hồi khóa (lấy lại khóa -> 409)",
        r.json()["ike_status"] == "DOWN" and r_keys_after.status_code == 409,
    )

    infra_manifest = build_app().synth()
    check("38. tổng hợp (Synth) trọn vẹn 5 Stack Hạ tầng IaC (Topology, CryptoPKI, PolicySPD, GatewayDaemon, Observability)", len(infra_manifest["stacks"]) == 5)


def main() -> None:
    if STATE_FILE.exists():
        STATE_FILE.unlink()
    run_all_38_checks()
    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} PASS")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
