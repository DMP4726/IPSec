"""
===============================================================================
BỘ KIỂM THỬ HỢP ĐỒNG REST API, PHÂN QUYỀN RBAC, SPD/SAD & TÌM KIẾM KHÔNG DẤU
(backend/tests/test_api.py)
===============================================================================
"""

from __future__ import annotations

from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.auth import create_signed_jwt
from app.main import app

pytestmark = pytest.mark.usefixtures("fresh_database")

client = TestClient(app)
T = {"X-Debug-Role": "teacher"}
S = {"X-Debug-Role": "student"}


def first_topology(headers):
    return client.get("/api/topologies", headers=headers).json()[0]


def tunnel_by_title(topology_id: str, part: str):
    rows = client.get(f"/api/topologies/{topology_id}/tunnels", headers=S).json()
    return next(r for r in rows if part in r["title"])


def test_healthz_and_openapi():
    assert client.get("/healthz").status_code == 200
    spec = client.get("/api/openapi.json")
    assert spec.status_code == 200
    assert "/api/topologies" in spec.json()["paths"]
    assert "/api/tunnels/{tunnel_id}/simulate-packet" in spec.json()["paths"]


def test_jwt_authentication_and_unauthorized_rejection():
    # Không có token và không có debug header -> 401
    assert client.get("/api/topologies").status_code == 401
    # Token giả mạo chữ ký -> 401
    assert (
        client.get("/api/topologies", headers={"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.e30.bad_sig"}).status_code
        == 401
    )
    # Token JWT hợp lệ -> 200
    valid_jwt = create_signed_jwt("teacher", "teacher")
    assert client.get("/api/topologies", headers={"Authorization": f"Bearer {valid_jwt}"}).status_code == 200


def test_join_code_only_visible_to_teacher():
    assert first_topology(T)["join_code"] == "IPSEC6"
    assert first_topology(S)["join_code"] is None


def test_student_cannot_create_topology_spd_or_tunnel():
    assert client.post("/api/topologies", json={"name": "Topo X"}, headers=S).status_code == 403
    tid = first_topology(S)["id"]
    assert client.post(f"/api/topologies/{tid}/spd", json={"priority": 5, "action": "PROTECT"}, headers=S).status_code == 403
    assert client.post(f"/api/topologies/{tid}/tunnels", json={"title": "Tunnel X"}, headers=S).status_code == 403


def test_outsider_gets_404_zero_trust():
    outsider = {"X-Debug-Role": "student", "X-Debug-User": f"outsider-{uuid4()}"}
    tid = first_topology(S)["id"]
    assert client.get(f"/api/topologies/{tid}/tunnels", headers=outsider).status_code == 404
    assert client.get(f"/api/topologies/{tid}/spd", headers=outsider).status_code == 404


def test_teacher_creates_topology_and_student_joins_idempotently():
    created = client.post("/api/topologies", json={"name": "Mạng VPN Chi nhánh Đà Nẵng"}, headers=T)
    assert created.status_code == 201
    topo = created.json()

    new_student = {"X-Debug-Role": "student", "X-Debug-User": f"sv-{uuid4()}"}
    for _ in range(2):
        joined = client.post("/api/topologies/join", json={"join_code": topo["join_code"].lower()}, headers=new_student)
        assert joined.status_code == 200
        assert joined.json()["my_role"] == "student"


def test_established_tunnel_has_summary_audit_logs_and_pcap():
    tid = first_topology(S)["id"]
    tun = tunnel_by_title(tid, "AES-256-GCM")
    detail = client.get(f"/api/tunnels/{tun['id']}", headers=S).json()
    assert detail["executive_summary"]
    assert detail["status"]["ike_status"] == "ESTABLISHED"
    assert detail["status"]["child_sa_status"] == "ACTIVE"
    assert len(detail["audit_events"]) >= 4

    pcap_res = client.get(f"/api/tunnels/{tun['id']}/pcap", headers=S)
    assert pcap_res.status_code == 200
    assert pcap_res.json()["packet_count"] == 3


def test_keys_endpoint_teacher_only_and_idle_tunnel_409():
    tid = first_topology(S)["id"]
    active_tun = tunnel_by_title(tid, "AES-256-GCM")
    idle_tun = tunnel_by_title(tid, "Giao thức xác thực AH")

    # Sinh viên xem khóa bí mật -> 403 Forbidden
    assert client.get(f"/api/tunnels/{active_tun['id']}/keys", headers=S).status_code == 403
    # Quản trị viên xem khóa trên đường hầm ACTIVE -> 200 OK
    keys = client.get(f"/api/tunnels/{active_tun['id']}/keys", headers=T)
    assert keys.status_code == 200
    assert len(keys.json()["skeyseed"]) == 64

    # Đường hầm IDLE chưa đàm phán IKEv2 -> 409 Conflict
    assert client.get(f"/api/tunnels/{idle_tun['id']}/keys", headers=T).status_code == 409


def test_packet_simulation_protect_bypass_and_attack_mitigation():
    tid = first_topology(S)["id"]
    tun = tunnel_by_title(tid, "AES-256-GCM")

    # 1. Gói ICMP hợp lệ khớp SPD PROTECT
    ok_pkt = client.post(
        f"/api/tunnels/{tun['id']}/simulate-packet",
        headers=S,
        json={
            "src_ip": "192.168.1.100",
            "dst_ip": "192.168.2.100",
            "protocol": 1,
            "payload_text": "CONFIDENTIAL_PING_2026",
            "attack_mode": "none",
        },
    )
    assert ok_pkt.status_code == 200
    assert ok_pkt.json()["verdict"] == "PROTECTED_DELIVERED"
    assert ok_pkt.json()["overhead_bytes"] > 0

    # 2. Gói DNS ra 8.8.8.8 khớp SPD BYPASS (Cleartext)
    bypass_pkt = client.post(
        f"/api/tunnels/{tun['id']}/simulate-packet",
        headers=S,
        json={"src_ip": "192.168.1.100", "dst_ip": "8.8.8.8", "protocol": 17, "payload_text": "DNS_QUERY"},
    )
    assert bypass_pkt.status_code == 200
    assert bypass_pkt.json()["spd_action"] == "BYPASS"
    assert bypass_pkt.json()["overhead_bytes"] == 0

    # 3. Gói tấn công Replay Attack bị chặn
    replay_pkt = client.post(
        f"/api/tunnels/{tun['id']}/simulate-packet",
        headers=S,
        json={"src_ip": "192.168.1.100", "dst_ip": "192.168.2.100", "attack_mode": "replay"},
    )
    assert replay_pkt.status_code == 200
    assert replay_pkt.json()["verdict"] == "ATTACK_BLOCKED"
    assert replay_pkt.json()["audit_status"] == "MITIGATED"


def test_rekey_and_close_tunnel_lifecycle():
    tid = first_topology(T)["id"]
    created = client.post(
        f"/api/topologies/{tid}/tunnels",
        headers=T,
        json={"title": "Tunnel Rekey Lifecycle Test", "cipher_suite": "aes-256-gcm"},
    )
    assert created.status_code == 201
    tun_id = created.json()["id"]
    old_spi = created.json()["status"]["active_spi_out"]

    # Xoay khóa Rekey
    rekeyed = client.post(f"/api/tunnels/{tun_id}/rekey", headers=T)
    assert rekeyed.status_code == 200
    assert rekeyed.json()["rekey_count"] == 1
    assert rekeyed.json()["active_spi_out"] != old_spi

    # Đóng đường hầm
    closed = client.post(f"/api/tunnels/{tun_id}/close", headers=T)
    assert closed.status_code == 200
    assert closed.json()["ike_status"] == "DOWN"
    assert closed.json()["child_sa_status"] == "EXPIRED"


def test_search_vietnamese_without_diacritics_and_ask_advisor():
    tid = first_topology(S)["id"]
    # Tìm kiếm không dấu "tan cong phat lai" -> trúng "tấn công phát lại"
    res = client.get(f"/api/topologies/{tid}/search", params={"q": "tan cong phat lai"}, headers=S)
    assert res.status_code == 200
    hits = res.json()["hits"]
    assert len(hits) >= 1
    assert "phát lại" in hits[0]["snippet"].lower()

    tun = tunnel_by_title(tid, "AES-256-GCM")
    ok_ask = client.post(
        f"/api/tunnels/{tun['id']}/ask",
        headers=S,
        json={"question": "Cửa sổ trượt Anti-Replay chặn tấn công phát lại thế nào?"},
    ).json()
    assert ok_ask["grounded"] is True and len(ok_ask["citations"]) >= 1

    no_ask = client.post(
        f"/api/tunnels/{tun['id']}/ask",
        headers=S,
        json={"question": "kubernetes helm chart pod autoscaler"},
    ).json()
    assert no_ask == {"grounded": False, "answer": None, "citations": []}


def test_ikev2_wire_trace_and_full_7_attack_security_audit_endpoints():
    tid = first_topology(S)["id"]
    tun = tunnel_by_title(tid, "AES-256-GCM")

    trace = client.get(f"/api/tunnels/{tun['id']}/ike-wire-trace", headers=S)
    assert trace.status_code == 200
    assert len(trace.json()["messages"]) == 4
    assert "SecTunnel Global VPN Root CA" in trace.json()["x509_ca_subject"]

    audit = client.post(f"/api/tunnels/{tun['id']}/run-security-audit", headers=S)
    assert audit.status_code == 200
    assert audit.json()["total_scenarios"] == 7
    assert audit.json()["all_defenses_verified"] is True


def test_dedicated_web_demo_ui_and_live_experiment_runner_endpoints():
    home = client.get("/")
    assert home.status_code == 200
    assert "SecTunnel" in home.text

    tid = first_topology(S)["id"]
    tun = tunnel_by_title(tid, "AES-256-GCM")
    pcap_dl = client.get(f"/api/tunnels/{tun['id']}/pcap/download", headers=S)
    assert pcap_dl.status_code == 200
    assert pcap_dl.content[:4] == b"\xd4\xc3\xb2\xa1"  # Chuẩn magic number libpcap little-endian

    e3_live = client.post("/api/experiments/run/e3", headers=S)
    assert e3_live.status_code == 200
    assert e3_live.json()["all_defenses_verified"] is True

    slides_res = client.get("/slides")
    assert slides_res.status_code == 200
    assert "UET-VNU DEFENSE DECK" in slides_res.text

    for code, expected_verdict in [
        ("E3-01", "ATTACK_BLOCKED"),
        ("E3-02", "ATTACK_BLOCKED"),
        ("E3-03", "ATTACK_BLOCKED"),
        ("E3-04", "CHALLENGE_ISSUED"),
        ("E3-05", "DROPPED_PMTU_EXCEEDED"),
        ("E3-06", "IKEV2_PROTECTED"),
        ("E3-07", "VERIFIED"),
    ]:
        sc_res = client.post(f"/api/tunnels/{tun['id']}/audit-scenario/{code}", headers=S)
        assert sc_res.status_code == 200
        assert sc_res.json()["scenario_id"] == code
        assert sc_res.json()["verdict"] == expected_verdict

    def_hist = client.get(f"/api/tunnels/{tun['id']}/defense-history", headers=S)
    assert def_hist.status_code == 200
    dh_data = def_hist.json()
    assert dh_data["total_attacks_blocked"] >= 7
    assert dh_data["unique_attack_types_seen"] >= 7
    assert len(dh_data["accumulated_knowledge"]) >= 7
    first_kb = dh_data["accumulated_knowledge"][0]
    assert "attack_method" in first_kb and "attack_mechanism" in first_kb
    assert "mitigation_measure" in first_kb and "lesson_learned" in first_kb



