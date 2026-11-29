/**
 * Hợp đồng kiểu dữ liệu TypeScript sinh từ `backend/app/models.py` (SRS v1.1 mục 6).
 */

export type Role = "teacher" | "student";
export type IKEStatus = "IDLE" | "INIT_DONE" | "ESTABLISHED" | "REKEYING" | "DOWN";
export type ChildSAStatus = "NONE" | "ACTIVE" | "REKEYING" | "EXPIRED" | "FAILED";
export type AuditStatus = "CLEAN" | "PROTECTED" | "UNDER_ATTACK" | "MITIGATED";
export type SPDAction = "PROTECT" | "BYPASS" | "DISCARD";

export interface TopologyOut {
  id: string;
  name: string;
  join_code: string | null;
  my_role: Role;
  local_gw_ip: string;
  remote_gw_ip: string;
  local_lan_cidr: string;
  remote_lan_cidr: string;
  created_at: string;
}

export interface SPDRuleOut {
  id: string;
  topology_id: string;
  priority: number;
  action: SPDAction;
  src_subnet: string;
  dst_subnet: string;
  protocol: string;
  description: string;
}

export interface TunnelStatusBlock {
  ike_status: IKEStatus;
  child_sa_status: ChildSAStatus;
  audit_status: AuditStatus;
  updated_at: string;
  established_at: string | null;
  peer_online: boolean;
  active_spi_out: string | null;
  active_spi_in: string | null;
  rekey_count: number;
  anti_replay_max_seq: number;
  anti_replay_bitmap_bin: string;
  pkts_encrypted: number;
  bytes_encrypted: number;
  pkts_decrypted: number;
  bytes_decrypted: number;
  pkts_dropped: number;
}

export interface AuditEventOut {
  id: number;
  tunnel_id: string;
  category: string;
  verdict: string;
  severity: string;
  spi: string;
  seq_num: number;
  src_ip: string;
  dst_ip: string;
  detail: string;
  created_at: string;
}

export interface TunnelOut {
  id: string;
  topology_id: string;
  title: string;
  cipher_suite: string;
  ipsec_mode: string;
  protocol_type: string;
  nat_traversal: boolean;
  dh_group: number;
  scheduled_at: string;
  status: TunnelStatusBlock;
  executive_summary: string | null;
  ike_public_metadata: Record<string, string>;
  audit_events: AuditEventOut[];
}
