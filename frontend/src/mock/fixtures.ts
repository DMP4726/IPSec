/**
 * Dữ liệu mẫu (Mock Fixtures) cho chế độ `npm run dev:mock` không cần Backend.
 * Đầy đủ 3 kiểu đường hầm: ESTABLISHED/ACTIVE, REKEYING, và IDLE.
 */

import type { SPDRuleOut, TopologyOut, TunnelOut } from "../api/schema";

export const MOCK_TOPOLOGIES: TopologyOut[] = [
  {
    id: "11111111-2222-3333-4444-555555555555",
    name: "Mật mã & An toàn thông tin — Hạ tầng IPSec VPN Doanh nghiệp",
    join_code: "IPSEC6",
    my_role: "teacher",
    local_gw_ip: "203.0.113.1",
    remote_gw_ip: "203.0.113.6",
    local_lan_cidr: "192.168.1.0/24",
    remote_lan_cidr: "192.168.2.0/24",
    created_at: "2026-11-28T08:00:00Z",
  },
];

export const MOCK_SPD_RULES: SPDRuleOut[] = [
  {
    id: "spd-10",
    topology_id: "11111111-2222-3333-4444-555555555555",
    priority: 10,
    action: "PROTECT",
    src_subnet: "192.168.1.0/24",
    dst_subnet: "192.168.2.0/24",
    protocol: "ANY",
    description: "Bảo vệ toàn bộ lưu lượng nội bộ LAN A <-> LAN B qua đường hầm ESP AES-256-GCM",
  },
  {
    id: "spd-20",
    topology_id: "11111111-2222-3333-4444-555555555555",
    priority: 20,
    action: "DISCARD",
    src_subnet: "192.168.1.0/24",
    dst_subnet: "198.51.100.250/32",
    protocol: "ANY",
    description: "Chặn tuyệt đối lưu lượng tới máy chủ trong danh sách đen",
  },
  {
    id: "spd-100",
    topology_id: "11111111-2222-3333-4444-555555555555",
    priority: 100,
    action: "BYPASS",
    src_subnet: "0.0.0.0/0",
    dst_subnet: "0.0.0.0/0",
    protocol: "ANY",
    description: "Lưu lượng ra Internet công cộng (DNS 8.8.8.8) đi thẳng dạng rõ (Split-Tunnel)",
  },
];

export const MOCK_TUNNELS: TunnelOut[] = [
  {
    id: "aaaaaaaa-bbbb-cccc-dddd-000000000001",
    topology_id: "11111111-2222-3333-4444-555555555555",
    title: "Tuần 9: Đường hầm Site-to-Site AES-256-GCM & Cửa sổ trượt Anti-Replay 64-bit",
    cipher_suite: "aes-256-gcm",
    ipsec_mode: "tunnel",
    protocol_type: "esp",
    nat_traversal: false,
    dh_group: 14,
    scheduled_at: "2026-11-28T09:00:00Z",
    status: {
      ike_status: "ESTABLISHED",
      child_sa_status: "ACTIVE",
      audit_status: "PROTECTED",
      updated_at: "2026-11-28T09:15:00Z",
      established_at: "2026-11-28T09:00:02Z",
      peer_online: true,
      active_spi_out: "0xC3B84E21",
      active_spi_in: "0xD4C95F32",
      rekey_count: 1,
      anti_replay_max_seq: 5,
      anti_replay_bitmap_bin: "0000000000000000000000000000000000000000000000000000000000011111",
      pkts_encrypted: 5,
      bytes_encrypted: 420,
      pkts_decrypted: 5,
      bytes_decrypted: 420,
      pkts_dropped: 2,
    },
    executive_summary:
      "Đường hầm IKEv2 đã hoàn tất bắt tay 4 gói với Diffie-Hellman Group 14 (2048-bit MODP). Cặp Child SA ESP sử dụng AES-256-GCM (AEAD RFC 4106) đang bảo vệ lưu lượng 192.168.1.0/24 <-> 192.168.2.0/24.",
    ike_public_metadata: {
      spi_i: "0xA1B2C3D4E5F60718",
      spi_r: "0x9988776655443322",
      dh_group: "Group 14 (2048-bit MODP - RFC 3526)",
      cipher_suite: "aes-256-gcm",
    },
    audit_events: [
      {
        id: 1,
        tunnel_id: "aaaaaaaa-bbbb-cccc-dddd-000000000001",
        category: "IKEV2_AUTH",
        verdict: "ACCEPTED",
        severity: "INFO",
        spi: "0xC3B84E21",
        seq_num: 0,
        src_ip: "203.0.113.1",
        dst_ip: "203.0.113.6",
        detail: "Hoàn tất bắt tay IKEv2 4 gói (IKE_SA_INIT + IKE_AUTH) và dẫn xuất prf+ 7 khóa.",
        created_at: "2026-11-28T09:00:02Z",
      },
      {
        id: 2,
        tunnel_id: "aaaaaaaa-bbbb-cccc-dddd-000000000001",
        category: "ANTI_REPLAY",
        verdict: "DROPPED",
        severity: "HIGH",
        spi: "0xC3B84E21",
        seq_num: 2,
        src_ip: "203.0.113.1",
        dst_ip: "203.0.113.6",
        detail: "Chặn tấn công phát lại (Replay Attack): Cửa sổ trượt 64-bit phát hiện Seq=2 trùng lặp.",
        created_at: "2026-11-28T09:05:10Z",
      },
    ],
  },
];
