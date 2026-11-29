"""Unit tests chuyên sâu cho Lõi Mật mã IPSec (`pipeline/crypto_core`) và Daemons (`pipeline/daemons`)."""

from __future__ import annotations

import os
import tempfile

import pytest

from pipeline.crypto_core.esp_ah_engine import (
    AHCryptoEngine,
    AntiReplayWindow,
    ESPCryptoEngine,
    PacketBuilder,
)
from pipeline.crypto_core.ikev2_math import (
    IKEv2StatelessCookie,
    compute_dh_keypair,
    compute_dh_shared_secret,
    derive_child_sa_keymat,
    derive_ikev2_keys,
)
from pipeline.crypto_core.pcap_tools import IPsecPcapDissector, PCAPWriter
from pipeline.daemons.esp_processor.handler import ESPPacketProcessorDaemon
from pipeline.daemons.ike_negotiator.handler import IKENegotiatorDaemon
from pipeline.daemons.rekey_reconciler.handler import RekeyAndDPDReconciler
from pipeline.daemons.security_auditor.handler import SecurityAuditorDaemon


def test_ikev2_dh_group14_and_prf_plus_key_derivation():
    priv_i, pub_i, ke_i = compute_dh_keypair()
    priv_r, pub_r, ke_r = compute_dh_keypair()
    assert len(ke_i) == 256 and len(ke_r) == 256

    k_i = compute_dh_shared_secret(pub_r, priv_i)
    k_r = compute_dh_shared_secret(pub_i, priv_r)
    assert k_i == k_r and len(k_i) == 256

    # Kiểm tra chặn Small Subgroup Attack (KE <= 1 hoặc KE >= p-1)
    with pytest.raises(ValueError, match="Small Subgroup"):
        compute_dh_shared_secret(1, priv_i)

    spi_i, spi_r = os.urandom(8), os.urandom(8)
    ni, nr = os.urandom(32), os.urandom(32)
    kh = derive_ikev2_keys(spi_i, spi_r, ni, nr, k_i)
    assert len(kh.skeyseed) == 32
    assert len({kh.sk_d, kh.sk_ai, kh.sk_ar, kh.sk_ei, kh.sk_er, kh.sk_pi, kh.sk_pr}) == 7

    child_keys = derive_child_sa_keymat(kh.sk_d, ni, nr)
    assert child_keys["enc_key_i2r"] != child_keys["enc_key_r2i"]


def test_stateless_cookie_dos_challenge():
    guard = IKEv2StatelessCookie(half_open_threshold=5)
    spi = b"\x11" * 8
    nonce = b"\x22" * 32
    cookie = guard.generate("198.51.100.10", spi, nonce)
    assert guard.verify(cookie, "198.51.100.10", spi, nonce) is True
    assert guard.verify(cookie, "198.51.100.99", spi, nonce) is False
    assert guard.verify(b"\x00" * 16, "198.51.100.10", spi, nonce) is False


@pytest.mark.parametrize("suite", ["aes-256-cbc-sha256", "aes-256-gcm", "chacha20-poly1305"])
@pytest.mark.parametrize("mode", ["tunnel", "transport"])
@pytest.mark.parametrize("nat_t", [False, True])
def test_esp_encapsulation_decapsulation_all_suites_modes_and_natt(suite: str, mode: str, nat_t: bool):
    key_enc = os.urandom(32)
    key_auth = os.urandom(32)
    salt = os.urandom(4)
    sender = ESPCryptoEngine(
        spi=0x12345678,
        enc_key=key_enc,
        auth_key=key_auth,
        cipher_suite=suite,
        mode=mode,
        salt=salt,
        nat_traversal=nat_t,
    )
    receiver = ESPCryptoEngine(
        spi=0x12345678,
        enc_key=key_enc,
        auth_key=key_auth,
        cipher_suite=suite,
        mode=mode,
        salt=salt,
        nat_traversal=nat_t,
    )

    icmp = PacketBuilder.build_icmp_echo(seq=7, payload=b"CONFIDENTIAL_CRYPTO_PAYLOAD_2026")
    orig_ip = PacketBuilder.build_ipv4_packet("192.168.1.100", "192.168.2.100", 1, icmp)

    wire_pkt = sender.encapsulate(orig_ip, "203.0.113.1", "203.0.113.6")
    dec = receiver.decapsulate(wire_pkt)

    assert dec["seq"] == 1
    assert dec["nat_traversal"] is nat_t
    assert dec["mode"] == mode
    if mode == "tunnel":
        assert dec["decapsulated_bytes"] == orig_ip
    else:
        assert dec["original_ip_info"]["payload"] == icmp


def test_ah_zero_mutable_fields_survives_router_ttl_and_tos_changes():
    key_auth = os.urandom(32)
    sender = AHCryptoEngine(spi=0xAABBCCDD, auth_key=key_auth, mode="tunnel")
    receiver = AHCryptoEngine(spi=0xAABBCCDD, auth_key=key_auth, mode="tunnel")

    icmp = PacketBuilder.build_icmp_echo(seq=1, payload=b"AH_AUTHENTICATED_PACKET")
    orig_ip = PacketBuilder.build_ipv4_packet("192.168.1.10", "192.168.2.20", 1, icmp)

    ah_pkt = bytearray(sender.encapsulate(orig_ip, "203.0.113.1", "203.0.113.6"))

    # Giả lập Router trung gian trên Internet thay đổi ToS (Byte 1) và giảm TTL (Byte 8)
    ah_pkt[1] = 0x28  # DSCP Expedited Forwarding
    ah_pkt[8] = 59    # TTL giảm từ 64 xuống 59

    # AH vẫn xác thực thành công nhờ zero hóa các trường khả biến!
    dec = receiver.decapsulate(bytes(ah_pkt))
    assert dec["decapsulated_bytes"] == orig_ip

    # Nhưng nếu kẻ tấn công tạo gói AH thứ 2 và đổi 1 bit ở Source IP (trường bất biến) -> AH lập tức phát hiện!
    ah_pkt2 = bytearray(sender.encapsulate(orig_ip, "203.0.113.1", "203.0.113.6"))
    ah_pkt2[15] ^= 0x01
    with pytest.raises(ValueError, match="ICV_MISMATCH_DETECTED"):
        receiver.decapsulate(bytes(ah_pkt2))


def test_anti_replay_window_prevents_poisoning_when_icv_fails():
    key_enc = os.urandom(32)
    key_auth = os.urandom(32)
    sender = ESPCryptoEngine(spi=0x55556666, enc_key=key_enc, auth_key=key_auth, cipher_suite="aes-256-cbc-sha256")
    receiver = ESPCryptoEngine(spi=0x55556666, enc_key=key_enc, auth_key=key_auth, cipher_suite="aes-256-cbc-sha256")

    icmp = PacketBuilder.build_icmp_echo(seq=1, payload=b"NORMAL_PACKET")
    orig_ip = PacketBuilder.build_ipv4_packet("192.168.1.100", "192.168.2.100", 1, icmp)

    pkt1 = sender.encapsulate(orig_ip)
    pkt2 = sender.encapsulate(orig_ip)

    # Nhận gói 1 bình thường -> max_seq = 1
    receiver.decapsulate(pkt1)
    assert receiver.anti_replay.max_seq == 1

    # Kẻ tấn công lấy gói 1, sửa Sequence Number thành 999999 (để cố tình đẩy trượt cửa sổ)
    poison_pkt = bytearray(pkt1)
    poison_pkt[24:28] = (999999).to_bytes(4, "big")
    with pytest.raises(ValueError, match="ICV_MISMATCH_DETECTED"):
        receiver.decapsulate(bytes(poison_pkt))

    # Cửa sổ trượt KHÔNG BỊ ĐẦU ĐỘC (max_seq vẫn bằng 1) và gói hợp lệ số 2 vẫn được nhận!
    assert receiver.anti_replay.max_seq == 1
    dec2 = receiver.decapsulate(pkt2)
    assert dec2["seq"] == 2


def test_rekey_reconciler_and_pcap_dissector_roundtrip():
    neg = IKENegotiatorDaemon()
    reconciler = RekeyAndDPDReconciler(neg, soft_lifetime_bytes=1000, hard_lifetime_bytes=5000, dpd_timeout_seconds=30.0)

    now = 1_700_000_000.0
    tunnels = [
        {"id": "t1", "ike_status": "ESTABLISHED", "child_sa_status": "ACTIVE", "bytes_encrypted": 1500, "last_dpd_ack_at": now},
        {"id": "t2", "ike_status": "INIT_DONE", "child_sa_status": "NONE", "bytes_encrypted": 0, "state_updated_at": now - 25.0, "last_dpd_ack_at": now},
        {"id": "t3", "ike_status": "ESTABLISHED", "child_sa_status": "ACTIVE", "bytes_encrypted": 100, "last_dpd_ack_at": now - 45.0},
    ]

    report = reconciler.reconcile_all(tunnels, current_ts=now)
    assert report["metrics"]["rekeyed_tunnels"] == 1
    assert report["metrics"]["stuck_init_repaired"] == 1
    assert report["metrics"]["dpd_dead_peers_detected"] == 1
    assert tunnels[0]["child_sa_status"] == "ACTIVE" and tunnels[0]["rekey_count"] == 1
    assert tunnels[1]["ike_status"] == "ESTABLISHED"
    assert tunnels[2]["ike_status"] == "DOWN" and tunnels[2]["peer_online"] is False

    # Kiểm tra xuất và đọc file PCAP
    proc = ESPPacketProcessorDaemon()
    flow = proc.process_flow()
    with tempfile.TemporaryDirectory() as tmp:
        pcap_file = os.path.join(tmp, "test.pcap")
        writer = PCAPWriter(pcap_file)
        writer.add_packet(flow["original_packet_bytes"])
        writer.add_packet(flow["wire_packet_bytes"])
        writer.write()

        dissector = IPsecPcapDissector(pcap_file)
        parsed = dissector.parse()
        assert len(parsed) == 2
        assert "icmp" in parsed[0]["layers"]
        assert "esp" in parsed[1]["layers"]


def test_security_auditor_7_scenarios():
    auditor = SecurityAuditorDaemon()
    res = auditor.run_all_7_attack_audits()
    assert res["total_scenarios"] == 7
    assert res["all_defenses_verified"] is True


def test_ikev2_wire_packet_codec_ecdh_x509_pki_and_esn64():
    from pipeline.crypto_core.ikev2_wire_and_pki import (
        ECDHKeyExchange,
        ESN64Authenticator,
        IKEv2Const,
        IKEv2WirePacketCodec,
        X509PKIAuthenticator,
    )

    # 1. Kiểm thử ECDH Group 19 (NIST P-256) và Group 20 (NIST P-384)
    for grp in (19, 20):
        ecdh = ECDHKeyExchange(group_num=grp)
        priv_i, ke_i = ecdh.generate_keypair()
        priv_r, ke_r = ecdh.generate_keypair()
        sec_i = ecdh.compute_shared_secret(priv_i, ke_r)
        sec_r = ecdh.compute_shared_secret(priv_r, ke_i)
        assert sec_i == sec_r and len(sec_i) == (32 if grp == 19 else 48)

    # 2. Kiểm thử đóng gói nhị phân IKEv2 IKE_SA_INIT (Header 28B + Chuỗi Payloads)
    spi_i, spi_r = os.urandom(8), os.urandom(8)
    ke_body = IKEv2WirePacketCodec.build_ke_payload_body(19, ke_i)
    nonce_i = os.urandom(32)
    nat_notify = IKEv2WirePacketCodec.build_notify_payload_body(
        IKEv2Const.NOTIFY_NAT_DETECTION_SOURCE_IP,
        os.urandom(20),
    )
    wire_init = IKEv2WirePacketCodec.build_ike_packet(
        spi_i=spi_i,
        spi_r=b"\x00" * 8,
        exchange_type=IKEv2Const.EXCHANGE_IKE_SA_INIT,
        is_initiator=True,
        is_response=False,
        message_id=0,
        payload_tuples=[
            (IKEv2Const.PAYLOAD_SA, b"SA_PROPOSAL_AES256GCM_SHA384_ECP256"),
            (IKEv2Const.PAYLOAD_KE, ke_body),
            (IKEv2Const.PAYLOAD_NONCE, nonce_i),
            (IKEv2Const.PAYLOAD_NOTIFY, nat_notify),
        ],
    )
    parsed_init = IKEv2WirePacketCodec.parse_ike_packet(wire_init)
    assert parsed_init["exchange_type"] == 34
    assert len(parsed_init["payloads"]) == 4

    # 3. Kiểm thử X.509v3 PKI (Root CA -> Gateway Certificate -> Ký & Xác thực IKE_AUTH)
    pki = X509PKIAuthenticator(algo="ecdsa-p256")
    gw_priv, gw_cert, gw_cert_der = pki.issue_gateway_certificate("Gateway-R1", "203.0.113.1")
    signed_octets = wire_init + os.urandom(32)
    signature = pki.sign_ike_auth_octets(gw_priv, signed_octets)
    assert pki.verify_ike_auth_signature(gw_cert_der, signature, signed_octets) is True
    assert pki.verify_ike_auth_signature(gw_cert_der, signature, signed_octets + b"X") is False

    # 4. Kiểm thử bọc & giải mã SK Encrypted Payload (#46) của gói IKE_AUTH
    sk_ei = os.urandom(32)
    wire_auth = IKEv2WirePacketCodec.wrap_encrypted_sk_payload(
        spi_i=spi_i,
        spi_r=spi_r,
        exchange_type=IKEv2Const.EXCHANGE_IKE_AUTH,
        is_initiator=True,
        is_response=False,
        message_id=1,
        inner_payload_tuples=[
            (IKEv2Const.PAYLOAD_IDi, IKEv2WirePacketCodec.build_id_ipv4_payload_body("203.0.113.1")),
            (IKEv2Const.PAYLOAD_CERT, gw_cert_der),
            (
                IKEv2Const.PAYLOAD_AUTH,
                IKEv2WirePacketCodec.build_auth_payload_body(IKEv2Const.AUTH_METHOD_ECDSA_SHA256_P256, signature),
            ),
        ],
        sk_e=sk_ei,
    )
    unwrapped = IKEv2WirePacketCodec.unwrap_encrypted_sk_payload(wire_auth, sk_ei)
    assert len(unwrapped["decrypted_inner_payloads"]) == 3

    # 5. Kiểm thử 64-bit Extended Sequence Numbers (ESN - RFC 4303 Sec 2.2.1)
    seq_64 = (1 << 33) + 42  # Vượt ngưỡng 32-bit (4.29 tỷ gói)
    wire_hdr, esn_aad = ESN64Authenticator.build_esn_aad(0xC3B84E21, seq_64)
    assert len(wire_hdr) == 8 and len(esn_aad) == 12
    icv_high_2 = ESN64Authenticator.compute_esn_hmac_icv(b"A" * 32, wire_hdr, b"CIPHERTEXT", 2)
    icv_high_0 = ESN64Authenticator.compute_esn_hmac_icv(b"A" * 32, wire_hdr, b"CIPHERTEXT", 0)
    assert icv_high_2 != icv_high_0

