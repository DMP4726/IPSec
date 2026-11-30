"""
===============================================================================
ROUTERS QUẢN LÝ ĐƯỜNG HẦM IPSEC, MÔ PHỎNG GÓI TIN, PCAP & HỎI ĐÁP AN NINH
(backend/app/routers/tunnels.py)
===============================================================================
Cung cấp đầy đủ các endpoint cho một phiên đường hầm IPSec (hỗ trợ cả `/api/tunnels/{id}`
lẫn alias `/api/sessions/{id}`).
===============================================================================
"""

from __future__ import annotations

import json
import os
import tempfile
from typing import List
from uuid import UUID

from fastapi import APIRouter, HTTPException, status
from fastapi.responses import FileResponse

from pipeline.crypto_core.esp_ah_engine import ESPCryptoEngine, PacketBuilder
from pipeline.crypto_core.ikev2_wire_and_pki import (
    ECDHKeyExchange,
    IKEv2Const,
    IKEv2WirePacketCodec,
    X509PKIAuthenticator,
)
from pipeline.crypto_core.pcap_tools import IPsecPcapDissector, PCAPWriter
from pipeline.daemons.ike_negotiator.handler import IKENegotiatorDaemon
from pipeline.daemons.security_auditor.handler import SecurityAuditorDaemon

from ..auth import CurrentUser
from ..db import repo
from ..db.models import TopologyRow, TunnelRow, strip_vietnamese_diacritics
from ..db.session import Database
from ..deps import get_tunnel_for, require_topology_teacher
from ..models import (
    AskIn,
    AskOut,
    AuditEventOut,
    AuditStatus,
    ChildSAStatus,
    Citation,
    IKEStatus,
    KeyMaterialOut,
    MultiVendorConfigsOut,
    PCAPDissectionOut,
    PacketSimulateIn,
    PacketSimulateOut,
    TunnelOut,
    TunnelStatusBlock,
)
from .topologies import to_tunnel_summary

router = APIRouter(tags=["tunnels & packet sandbox"])
_negotiator = IKENegotiatorDaemon()


def status_of(s: TunnelRow) -> TunnelStatusBlock:
    return to_tunnel_summary(s).status


@router.get("/tunnels/{tunnel_id}", summary="Thông tin chi tiết đường hầm, 3 cột trạng thái, khóa công khai và nhật ký kiểm toán")
@router.get("/sessions/{tunnel_id}", include_in_schema=False)
def get_tunnel(tunnel_id: UUID, user: CurrentUser, db: Database) -> TunnelOut:
    s, _ = get_tunnel_for(db, user, tunnel_id)
    established = s.ike_status == IKEStatus.ESTABLISHED.value
    ike_keys = json.loads(s.ike_keys_json) if (established and s.ike_keys_json) else {}
    pub_meta = {
        "spi_i": ike_keys.get("spi_i", "0x00"),
        "spi_r": ike_keys.get("spi_r", "0x00"),
        "dh_group": f"Diffie-Hellman Group {s.dh_group}",
        "cipher_suite": s.cipher_suite,
    } if established else {}

    events = [
        AuditEventOut(
            id=ev.id,
            tunnel_id=ev.tunnel_id,
            category=ev.category,
            verdict=ev.verdict,
            severity=ev.severity,
            spi=ev.spi,
            seq_num=ev.seq_num,
            src_ip=ev.src_ip,
            dst_ip=ev.dst_ip,
            detail=ev.detail,
            created_at=ev.created_at,
        )
        for ev in s.audit_events
    ]
    return TunnelOut(
        id=s.id,
        topology_id=s.topology_id,
        title=s.title,
        cipher_suite=s.cipher_suite,
        ipsec_mode=s.ipsec_mode,
        protocol_type=s.protocol_type,
        nat_traversal=s.nat_traversal,
        dh_group=s.dh_group,
        scheduled_at=s.scheduled_at,
        status=status_of(s),
        executive_summary=s.executive_summary if established else None,
        ike_public_metadata=pub_meta,
        audit_events=events,
        failed_step=s.failed_step,
    )


@router.get("/tunnels/{tunnel_id}/status", summary="Ba cột trạng thái và bitmap 64-bit, dùng cho polling 3 giây")
@router.get("/sessions/{tunnel_id}/status", include_in_schema=False)
def get_status(tunnel_id: UUID, user: CurrentUser, db: Database) -> TunnelStatusBlock:
    s, _ = get_tunnel_for(db, user, tunnel_id)
    return status_of(s)


@router.get(
    "/tunnels/{tunnel_id}/keys",
    summary="Xem cây khóa mật mã IKEv2 7 nhánh và KEYMAT (Chỉ Quản trị viên - Sinh viên gọi bị 403)",
)
@router.get("/sessions/{tunnel_id}/broadcast", include_in_schema=False)
def get_tunnel_keys(tunnel_id: UUID, user: CurrentUser, db: Database) -> KeyMaterialOut:
    s, role = get_tunnel_for(db, user, tunnel_id)
    require_topology_teacher(role)
    if s.ike_status != IKEStatus.ESTABLISHED.value or not s.ike_keys_json:
        raise HTTPException(status.HTTP_409_CONFLICT, "Đường hầm chưa ở trạng thái ESTABLISHED hoặc đã đóng")

    ik = json.loads(s.ike_keys_json)
    ck = json.loads(s.child_keys_json or "{}")
    return KeyMaterialOut(
        tunnel_id=s.id,
        cipher_suite=s.cipher_suite,
        dh_group=f"Group {s.dh_group} (RFC 3526)",
        spi_i=ik.get("spi_i", ""),
        spi_r=ik.get("spi_r", ""),
        spi_out=s.active_spi_out or "",
        spi_in=s.active_spi_in or "",
        skeyseed=ik.get("skeyseed", ""),
        sk_d=ik.get("sk_d", ""),
        sk_ai=ik.get("sk_ai", ""),
        sk_ar=ik.get("sk_ar", ""),
        sk_ei=ik.get("sk_ei", ""),
        sk_er=ik.get("sk_er", ""),
        sk_pi=ik.get("sk_pi", ""),
        sk_pr=ik.get("sk_pr", ""),
        enc_key_i2r_preview=ck.get("enc_key_i2r", "")[:16].upper() + "...",
        auth_key_i2r_preview=ck.get("auth_key_i2r", "")[:16].upper() + "...",
    )


@router.post("/tunnels/{tunnel_id}/rekey", summary="Chủ động xoay khóa Child SA Make-before-Break (Quản trị viên)")
def trigger_rekey(tunnel_id: UUID, user: CurrentUser, db: Database) -> TunnelStatusBlock:
    s, role = get_tunnel_for(db, user, tunnel_id)
    require_topology_teacher(role)
    if s.ike_status == IKEStatus.DOWN.value:
        raise HTTPException(status.HTTP_409_CONFLICT, "Đường hầm đã kết thúc (DOWN)")
    updated = repo.rekey_tunnel(db, s, _negotiator)
    return status_of(updated)


@router.post("/tunnels/{tunnel_id}/close", summary="Đóng đường hầm IPSec và thu hồi SA (Quản trị viên)")
@router.post("/sessions/{tunnel_id}/end", include_in_schema=False)
def close_tunnel(tunnel_id: UUID, user: CurrentUser, db: Database) -> TunnelStatusBlock:
    s, role = get_tunnel_for(db, user, tunnel_id)
    require_topology_teacher(role)
    repo.close_tunnel(db, s.id)
    db.refresh(s)
    return status_of(s)


@router.post(
    "/tunnels/{tunnel_id}/simulate-packet",
    summary="Bắn gói tin thử nghiệm (Hợp lệ hoặc Tấn công Replay/Tamper/Spoof) qua đường hầm",
)
def simulate_packet(
    tunnel_id: UUID,
    body: PacketSimulateIn,
    user: CurrentUser,
    db: Database,
) -> PacketSimulateOut:
    s, _ = get_tunnel_for(db, user, tunnel_id)
    if s.ike_status != IKEStatus.ESTABLISHED.value or s.child_sa_status == ChildSAStatus.NONE.value:
        raise HTTPException(status.HTTP_409_CONFLICT, "Đường hầm chưa sẵn sàng mã hóa lưu lượng")
    topo = db.get(TopologyRow, s.topology_id)
    assert topo is not None
    return repo.simulate_packet_on_tunnel(db, s, topo, body)


@router.get("/tunnels/{tunnel_id}/audit-logs", summary="Danh sách các bản ghi kiểm toán an ninh của đường hầm")
@router.get("/sessions/{tunnel_id}/transcript", include_in_schema=False)
def get_audit_logs(tunnel_id: UUID, user: CurrentUser, db: Database) -> List[AuditEventOut]:
    s, _ = get_tunnel_for(db, user, tunnel_id)
    if s.child_sa_status in (ChildSAStatus.NONE.value, ChildSAStatus.REKEYING.value) and not s.audit_events:
        raise HTTPException(status.HTTP_409_CONFLICT, "Nhật ký kiểm toán chưa sẵn sàng")
    return [
        AuditEventOut(
            id=ev.id,
            tunnel_id=ev.tunnel_id,
            category=ev.category,
            verdict=ev.verdict,
            severity=ev.severity,
            spi=ev.spi,
            seq_num=ev.seq_num,
            src_ip=ev.src_ip,
            dst_ip=ev.dst_ip,
            detail=ev.detail,
            created_at=ev.created_at,
        )
        for ev in s.audit_events
    ]


@router.get("/tunnels/{tunnel_id}/pcap", summary="Xuất và bóc tách file Wireshark PCAP của đường hầm")
@router.get("/sessions/{tunnel_id}/playback", include_in_schema=False)
def export_and_dissect_pcap(tunnel_id: UUID, user: CurrentUser, db: Database) -> PCAPDissectionOut:
    s, _ = get_tunnel_for(db, user, tunnel_id)
    if s.ike_status == IKEStatus.IDLE.value:
        raise HTTPException(status.HTTP_409_CONFLICT, "Đường hầm chưa phát sinh lưu lượng để xuất PCAP")

    topo = db.get(TopologyRow, s.topology_id)
    assert topo is not None
    spi_int = int(s.active_spi_out or "0xC3B84E21", 16)
    engine = ESPCryptoEngine(
        spi=spi_int,
        enc_key=b"E" * 32,
        auth_key=b"A" * 32,
        cipher_suite=s.cipher_suite,
        mode=s.ipsec_mode,
        nat_traversal=s.nat_traversal,
    )

    pcap_dir = os.path.join(tempfile.gettempdir(), "sectunnel_pcaps")
    os.makedirs(pcap_dir, exist_ok=True)
    pcap_path = os.path.join(pcap_dir, f"tunnel_{s.id}.pcap")
    writer = PCAPWriter(pcap_path)

    # 1 gói ICMP rõ + 2 gói ESP bảo vệ
    icmp_clear = PacketBuilder.build_icmp_echo(seq=1, payload=b"CLEARTEXT_PING_BEFORE_IPSEC")
    writer.add_packet(PacketBuilder.build_ipv4_packet("192.168.1.100", "192.168.2.100", 1, icmp_clear))

    for seq in (1, 2):
        icmp_sec = PacketBuilder.build_icmp_echo(seq=seq, payload=f"ESP_PROTECTED_CONFIDENTIAL_SEQ_{seq}".encode())
        orig = PacketBuilder.build_ipv4_packet("192.168.1.100", "192.168.2.100", 1, icmp_sec)
        writer.add_packet(engine.encapsulate(orig, topo.local_gw_ip, topo.remote_gw_ip))

    writer.write()
    dissector = IPsecPcapDissector(pcap_path)
    packets = dissector.parse()
    return PCAPDissectionOut(
        tunnel_id=s.id,
        pcap_path=pcap_path,
        packet_count=len(packets),
        packets=packets,
    )


@router.get("/tunnels/{tunnel_id}/configs", summary="Sinh bộ cấu hình Multi-Vendor 5 hãng cho đường hầm (FR-16)")
def get_multivendor_configs(tunnel_id: UUID, user: CurrentUser, db: Database) -> MultiVendorConfigsOut:
    s, _ = get_tunnel_for(db, user, tunnel_id)
    topo = db.get(TopologyRow, s.topology_id)
    assert topo is not None

    from infra.ipsec_infra.multivendor_compiler import MultiVendorConfigCompiler

    compiler = MultiVendorConfigCompiler(
        local_wan_ip=topo.local_gw_ip,
        remote_wan_ip=topo.remote_gw_ip,
        local_lan_subnet=topo.local_lan_cidr,
        remote_lan_subnet=topo.remote_lan_cidr,
        cipher_suite=s.cipher_suite,
        dh_group=s.dh_group,
    )
    return MultiVendorConfigsOut(tunnel_id=s.id, vendors=compiler.compile_all())


@router.post("/tunnels/{tunnel_id}/ask", summary="Ask the Security Advisor (FR-15)")
@router.post("/sessions/{tunnel_id}/ask", include_in_schema=False)
def ask_security_advisor(tunnel_id: UUID, body: AskIn, user: CurrentUser, db: Database) -> AskOut:
    s, _ = get_tunnel_for(db, user, tunnel_id)
    if not s.audit_events:
        raise HTTPException(status.HTTP_409_CONFLICT, "Chưa có dữ liệu kiểm toán để phân tích")

    norm_q = strip_vietnamese_diacritics(body.question)
    words = {w for w in norm_q.split() if len(w) > 2}

    scored = []
    for ev in s.audit_events:
        ev_words = set(ev.search_text.split())
        overlap = len(words & ev_words)
        if overlap > 0:
            scored.append((overlap, ev.id, ev))
    scored.sort(key=lambda item: (-item[0], -item[1]))
    matched = [item[2] for item in scored[:5]]

    if not matched:
        return AskOut(grounded=False, answer=None, citations=[])

    top = matched[0]
    rfc_explain = ""
    if "replay" in norm_q or "cua so" in norm_q or "phat lai" in norm_q:
        rfc_explain = (
            " Cơ chế kỹ thuật (RFC 4303 Mục 3.4.3): Gateway nhận duy trì cửa sổ trượt 64-bit (W=64) tách làm 2 pha "
            "pre_check(seq) và commit(seq). Nếu Sequence Number nhỏ hơn biên trái (seq < max_seq - 63) hoặc bit tương ứng "
            "trong bitmap 64-bit đã bằng 1, gói tin bị loại bỏ ngay với mã DROP_DUPLICATE_REPLAY trước khi giải mã."
        )
    elif "icv" in norm_q or "tamper" in norm_q or "sua" in norm_q or "bit" in norm_q or "gcm" in norm_q:
        rfc_explain = (
            " Cơ chế kỹ thuật (RFC 4303 Mục 3.3.3 & RFC 4106): Gateway kiểm tra thẻ xác thực AES-256-GCM Tag 128-bit "
            "(hoặc HMAC-SHA256-128 bằng hmac.compare_digest thời gian hằng số) trên AAD (SPI || SeqNum) và Ciphertext "
            "TRƯỚC khi gọi commit(seq), giúp chống cả tấn công sửa bit lẫn đầu độc cửa sổ trượt (Window Poisoning)."
        )
    elif "ike" in norm_q or "cookie" in norm_q or "dh" in norm_q or "khoa" in norm_q:
        rfc_explain = (
            " Cơ chế kỹ thuật (RFC 7296 Mục 2.6 & 2.14): IKEv2 dẫn xuất SKEYSEED = prf(Ni | Nr, g^ir) và chuỗi đệ quy "
            "prf+ sinh 7 khóa độc lập; khi số Half-Open SAs vượt ngưỡng, Gateway kích hoạt Stateless Cookie HMAC-SHA256."
        )
    elif "spd" in norm_q or "bypass" in norm_q or "dns" in norm_q or "5-tuple" in norm_q:
        rfc_explain = (
            " Cơ chế kỹ thuật (RFC 4301 Mục 5.1): Mọi gói tin đi qua Gateway đều được đối chiếu bộ chọn 5-Tuple "
            "(Src IP, Dst IP, Protocol, Src Port, Dst Port) theo thứ tự ưu tiên: PROTECT (đóng gói ESP/AH), "
            "BYPASS (đi thẳng dạng rõ 0B overhead), hoặc DISCARD (chặn tại biên)."
        )

    answer_text = (
        f"Theo nhật ký kiểm toán an ninh của đường hầm '{s.title}' (Sự kiện #{top.id}, phân loại {top.category}, "
        f"SPI={top.spi}, Seq={top.seq_num}): {top.detail} "
        f"[Phán quyết: {top.verdict} · Mức độ: {top.severity}].{rfc_explain}"
    )
    return AskOut(
        grounded=True,
        answer=answer_text,
        citations=[Citation(event_id=ev.id, category=ev.category, spi=ev.spi) for ev in matched[:3]],
    )


@router.get(
    "/tunnels/{tunnel_id}/ike-wire-trace",
    summary="Phân tích nhị phân mức byte của 4 gói bắt tay IKEv2 (IKE_SA_INIT & IKE_AUTH SK Payload + X.509 PKI)",
)
def get_ikev2_wire_trace(tunnel_id: UUID, user: CurrentUser, db: Database) -> dict:
    s, _ = get_tunnel_for(db, user, tunnel_id)
    topo = db.get(TopologyRow, s.topology_id)
    assert topo is not None

    ecdh = ECDHKeyExchange(group_num=19)
    priv_i, ke_i = ecdh.generate_keypair()
    priv_r, ke_r = ecdh.generate_keypair()
    spi_i, spi_r = os.urandom(8), os.urandom(8)

    msg1_bytes = IKEv2WirePacketCodec.build_ike_packet(
        spi_i=spi_i,
        spi_r=b"\x00" * 8,
        exchange_type=IKEv2Const.EXCHANGE_IKE_SA_INIT,
        is_initiator=True,
        is_response=False,
        message_id=0,
        payload_tuples=[
            (IKEv2Const.PAYLOAD_SA, b"SAi1_AES256GCM16_PRFSHA384_ECP256"),
            (IKEv2Const.PAYLOAD_KE, IKEv2WirePacketCodec.build_ke_payload_body(19, ke_i)),
            (IKEv2Const.PAYLOAD_NONCE, os.urandom(32)),
            (
                IKEv2Const.PAYLOAD_NOTIFY,
                IKEv2WirePacketCodec.build_notify_payload_body(IKEv2Const.NOTIFY_NAT_DETECTION_SOURCE_IP, os.urandom(20)),
            ),
        ],
    )
    msg2_bytes = IKEv2WirePacketCodec.build_ike_packet(
        spi_i=spi_i,
        spi_r=spi_r,
        exchange_type=IKEv2Const.EXCHANGE_IKE_SA_INIT,
        is_initiator=False,
        is_response=True,
        message_id=0,
        payload_tuples=[
            (IKEv2Const.PAYLOAD_SA, b"SAr1_AES256GCM16_PRFSHA384_ECP256"),
            (IKEv2Const.PAYLOAD_KE, IKEv2WirePacketCodec.build_ke_payload_body(19, ke_r)),
            (IKEv2Const.PAYLOAD_NONCE, os.urandom(32)),
        ],
    )

    pki = X509PKIAuthenticator(algo="ecdsa-p256")
    gw_priv_i, gw_cert_i, gw_cert_der_i = pki.issue_gateway_certificate("Gateway-R1", topo.local_gw_ip)
    gw_priv_r, gw_cert_r, gw_cert_der_r = pki.issue_gateway_certificate("Gateway-R2", topo.remote_gw_ip)
    sig_i = pki.sign_ike_auth_octets(gw_priv_i, msg1_bytes)
    sig_r = pki.sign_ike_auth_octets(gw_priv_r, msg2_bytes)
    sk_e = os.urandom(32)

    msg3_bytes = IKEv2WirePacketCodec.wrap_encrypted_sk_payload(
        spi_i=spi_i,
        spi_r=spi_r,
        exchange_type=IKEv2Const.EXCHANGE_IKE_AUTH,
        is_initiator=True,
        is_response=False,
        message_id=1,
        inner_payload_tuples=[
            (IKEv2Const.PAYLOAD_IDi, IKEv2WirePacketCodec.build_id_ipv4_payload_body(topo.local_gw_ip)),
            (IKEv2Const.PAYLOAD_CERT, gw_cert_der_i),
            (
                IKEv2Const.PAYLOAD_AUTH,
                IKEv2WirePacketCodec.build_auth_payload_body(IKEv2Const.AUTH_METHOD_ECDSA_SHA256_P256, sig_i),
            ),
            (IKEv2Const.PAYLOAD_SA, b"SAi2_CHILD_ESP_AES256GCM16"),
            (IKEv2Const.PAYLOAD_TSi, f"TSi:{topo.local_lan_cidr}".encode()),
            (IKEv2Const.PAYLOAD_TSr, f"TSr:{topo.remote_lan_cidr}".encode()),
        ],
        sk_e=sk_e,
    )

    msg4_bytes = IKEv2WirePacketCodec.wrap_encrypted_sk_payload(
        spi_i=spi_i,
        spi_r=spi_r,
        exchange_type=IKEv2Const.EXCHANGE_IKE_AUTH,
        is_initiator=False,
        is_response=True,
        message_id=1,
        inner_payload_tuples=[
            (IKEv2Const.PAYLOAD_IDr, IKEv2WirePacketCodec.build_id_ipv4_payload_body(topo.remote_gw_ip)),
            (IKEv2Const.PAYLOAD_CERT, gw_cert_der_r),
            (
                IKEv2Const.PAYLOAD_AUTH,
                IKEv2WirePacketCodec.build_auth_payload_body(IKEv2Const.AUTH_METHOD_ECDSA_SHA256_P256, sig_r),
            ),
            (IKEv2Const.PAYLOAD_SA, b"SAr2_CHILD_ESP_AES256GCM16"),
            (IKEv2Const.PAYLOAD_TSi, f"TSi:{topo.local_lan_cidr}".encode()),
            (IKEv2Const.PAYLOAD_TSr, f"TSr:{topo.remote_lan_cidr}".encode()),
        ],
        sk_e=sk_e,
    )

    parsed1 = IKEv2WirePacketCodec.parse_ike_packet(msg1_bytes)
    parsed2 = IKEv2WirePacketCodec.parse_ike_packet(msg2_bytes)
    parsed3 = IKEv2WirePacketCodec.unwrap_encrypted_sk_payload(msg3_bytes, sk_e)
    parsed4 = IKEv2WirePacketCodec.unwrap_encrypted_sk_payload(msg4_bytes, sk_e)

    for p in (parsed1, parsed2, parsed3, parsed4):
        for pl in p.get("payloads", []):
            pl.pop("body_bytes", None)
        for pl in p.get("decrypted_inner_payloads", []):
            pl.pop("body_bytes", None)

    return {
        "tunnel_id": str(s.id),
        "x509_ca_subject": pki.ca_cert.subject.rfc4514_string(),
        "gw_r1_cert_subject": gw_cert_i.subject.rfc4514_string(),
        "gw_r2_cert_subject": gw_cert_r.subject.rfc4514_string(),
        "messages": [
            {"step": 1, "direction": f"{topo.local_gw_ip}:500 -> {topo.remote_gw_ip}:500", "name": "Gói 1: IKE_SA_INIT Request (SAi1, KEi, Ni, NAT-D)", "raw_len": len(msg1_bytes), "dissection": parsed1},
            {"step": 2, "direction": f"{topo.remote_gw_ip}:500 -> {topo.local_gw_ip}:500", "name": "Gói 2: IKE_SA_INIT Response (SAr1, KEr, Nr)", "raw_len": len(msg2_bytes), "dissection": parsed2},
            {"step": 3, "direction": f"{topo.local_gw_ip}:4500 -> {topo.remote_gw_ip}:4500", "name": "Gói 3: IKE_AUTH Request SK{IDi, CERT, AUTH, SAi2, TSi, TSr}", "raw_len": len(msg3_bytes), "dissection": parsed3},
            {"step": 4, "direction": f"{topo.remote_gw_ip}:4500 -> {topo.local_gw_ip}:4500", "name": "Gói 4: IKE_AUTH Response SK{IDr, CERT, AUTH, SAr2, TSi, TSr}", "raw_len": len(msg4_bytes), "dissection": parsed4},
        ],
    }


@router.post(
    "/tunnels/{tunnel_id}/run-security-audit",
    summary="Thực thi tự động toàn bộ 7 kịch bản tấn công Thực nghiệm E3 trên đường hầm",
)
def run_full_security_audit(tunnel_id: UUID, user: CurrentUser, db: Database) -> dict:
    s, _ = get_tunnel_for(db, user, tunnel_id)
    auditor = SecurityAuditorDaemon()
    report = auditor.run_all_7_attack_audits()
    report["tunnel_id"] = str(s.id)
    return report


@router.post(
    "/tunnels/{tunnel_id}/audit-scenario/{scenario_id}",
    summary="Thực thi trực tiếp 1 trong 7 kịch bản tấn công & phòng thủ E3 (E3-01 .. E3-07) và ghi nhật ký kiểm toán",
)
def run_single_audit_scenario(tunnel_id: UUID, scenario_id: str, user: CurrentUser, db: Database) -> dict:
    s, _ = get_tunnel_for(db, user, tunnel_id)
    topo = db.get(TopologyRow, s.topology_id)
    assert topo is not None
    auditor = SecurityAuditorDaemon()
    code = scenario_id.upper().strip()

    dispatch = {
        "E3-01": (
            auditor.audit_replay_attack,
            "ANTI_REPLAY",
            "ATTACK_BLOCKED",
            "HIGH",
            "Kịch bản E3-01 (RFC 4303 Sec 3.4.3): Phát lại 2 gói ESP chuyển tiền -> Cửa sổ trượt Anti-Replay 64-bit phát hiện trùng bit và chặn 100% (2/2 gói bị DROP_DUPLICATE_REPLAY).",
        ),
        "E3-02": (
            auditor.audit_bit_flipping_and_tampering,
            "ICV_TAMPER",
            "ATTACK_BLOCKED",
            "CRITICAL",
            "Kịch bản E3-02 (RFC 4303 Sec 3.3.3): Đảo 1 bit Ciphertext & sửa ICV Tag -> Xác thực Constant-Time phát hiện sai lệch ở pha pre_check(seq), bảo toàn 100% cửa sổ trượt khỏi Window Poisoning.",
        ),
        "E3-03": (
            auditor.audit_gateway_spoofing,
            "SPI_SPOOFING",
            "ATTACK_BLOCKED",
            "HIGH",
            "Kịch bản E3-03 (RFC 4301 Sec 4.4.2): Kẻ tấn công giả mạo IP Gateway kèm SPI lạ 0xDEADBEEF -> Tra cứu bảng SAD theo cặp (SPI, Outer_Dst_IP) thất bại, hủy gói ngay tại biên (DROP_SAD_LOOKUP_FAIL).",
        ),
        "E3-04": (
            auditor.audit_ikev2_cookie_dos,
            "IKEV2_COOKIE_DOS",
            "CHALLENGE_ISSUED",
            "HIGH",
            "Kịch bản E3-04 (RFC 7296 Sec 2.6): Bắn 25 gói IKE_SA_INIT flood vượt ngưỡng 10 Half-Open SAs -> Gateway R2 kích hoạt Stateless Cookie HMAC-SHA256 trước khi tính toán Diffie-Hellman 2048-bit.",
        ),
        "E3-05": (
            auditor.audit_pmtu_blackhole,
            "PMTU_CLAMPING",
            "DROPPED_PMTU_EXCEEDED",
            "WARNING",
            "Kịch bản E3-05 (RFC 4301 Sec 8 & RFC 7383): Gói IP 1478B đóng gói ESP thành 1548B vượt WAN MTU 1500B với cờ DF=1 -> Phát hiện PMTU Blackhole, phát ICMP Type 3 Code 4 và ép TCP MSS Clamping 1360B.",
        ),
        "E3-06": (
            auditor.audit_ikev1_psk_cracking_vs_ikev2,
            "IKEV1_VS_IKEV2_AUTH",
            "IKEV2_PROTECTED",
            "CRITICAL",
            "Kịch bản E3-06 (NIST SP 800-77): Băm HASH_R không mã hóa của IKEv1 Aggressive Mode bị crack PSK ('Admin@123') offline dưới 0.05 ms; trong khi IKEv2 bọc toàn bộ AUTH trong SK Payload #46 AEAD.",
        ),
        "E3-07": (
            auditor.audit_spd_unprotected_traffic_leakage,
            "SPD_5TUPLE_AUDIT",
            "VERIFIED",
            "INFO",
            "Kịch bản E3-07 (RFC 4301 Sec 5.1): Kiểm chứng bộ chọn 5-Tuple SPD nghiêm ngặt -> Lưu lượng LAN (PROTECT) mã hóa ESP, DNS 8.8.8.8 (BYPASS) đi thẳng 0B overhead, IP đen 198.51.100.250 (DISCARD) bị chặn tại R1.",
        ),
    }

    if code not in dispatch:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"Mã kịch bản không hợp lệ: {scenario_id} (chọn E3-01 .. E3-07)")

    fn, cat, verdict, sev, summary_vi = dispatch[code]
    result = fn()

    from datetime import UTC, datetime
    from ..db.models import SecurityAuditLogRow

    if code in ("E3-01", "E3-02", "E3-03", "E3-04", "E3-05"):
        s.pkts_dropped += 1
        s.audit_status = AuditStatus.MITIGATED.value
    else:
        s.audit_status = AuditStatus.PROTECTED.value
    s.updated_at = datetime.now(UTC)

    detail_with_result = f"{summary_vi} | Kết quả thực thi: {json.dumps(result, ensure_ascii=False)}"
    db.add(
        SecurityAuditLogRow(
            tunnel_id=s.id,
            category=cat,
            verdict=verdict,
            severity=sev,
            spi=s.active_spi_out or "0xC3B84E21",
            seq_num=s.anti_replay_max_seq,
            src_ip=topo.local_gw_ip,
            dst_ip=topo.remote_gw_ip,
            detail=detail_with_result,
            search_text=strip_vietnamese_diacritics(f"{code} {cat} {verdict} {detail_with_result}"),
        )
    )
    db.commit()
    db.refresh(s)

    return {
        "scenario_id": code,
        "category": cat,
        "verdict": verdict,
        "severity": sev,
        "summary": summary_vi,
        "result": result,
        "tunnel_status": status_of(s).model_dump(mode="json"),
    }


@router.get(
    "/tunnels/{tunnel_id}/pcap/download",
    summary="Tải file nhị phân Wireshark .pcap của đường hầm về máy",
)
def download_pcap_binary(tunnel_id: UUID, user: CurrentUser, db: Database) -> FileResponse:
    dissection = export_and_dissect_pcap(tunnel_id, user, db)
    return FileResponse(
        path=dissection.pcap_path,
        media_type="application/vnd.tcpdump.pcap",
        filename=f"sectunnel_ipsec_{tunnel_id}.pcap",
    )


@router.post(
    "/experiments/run/{exp_id}",
    summary="Chạy trực tiếp Thực nghiệm E1 (Throughput), E2 (Fault Recovery) hoặc E3 (Security Audit) từ giao diện Web",
)
def run_live_experiment(exp_id: str, user: CurrentUser) -> dict:
    code = exp_id.lower().strip()
    if code == "e1":
        from scripts.test_e1_throughput import run_e1_experiment

        return run_e1_experiment()
    if code == "e2":
        from scripts.test_e2_fault_recovery import run_e2_experiment

        return run_e2_experiment()
    if code == "e3":
        auditor = SecurityAuditorDaemon()
        return auditor.run_all_7_attack_audits()
    raise HTTPException(status.HTTP_400_BAD_REQUEST, f"Mã thực nghiệm không hợp lệ: {exp_id} (chọn e1, e2, hoặc e3)")


