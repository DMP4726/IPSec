"""
===============================================================================
ĐỊNH NGHĨA 5 STACK HẠ TẦNG BẢO MẬT MẠNG (infra/ipsec_infra/stacks.py)
===============================================================================
Tương ứng với 5 stack CDK trong `hdungz/syncstream`:
  1. `TopologyStack`: Mạng LAN A, LAN B, WAN, NAT-T Gateway, MTU & MSS Clamping.
  2. `CryptoPKIStack`: Cấu hình IKEv2, Diffie-Hellman Group 14/19, Stateless Cookie,
     AEAD Cipher Suites và Soft/Hard Lifetime.
  3. `PolicySPDStack`: Bảng luật phân loại lưu lượng 5-tuple (`PROTECT`/`BYPASS`/`DISCARD`).
  4. `GatewayDaemonStack`: Liên kết các tiến trình Daemon và Multi-Vendor Configs.
  5. `ObservabilityStack`: Dashboard metrics và Alarms cho Thực nghiệm E1, E2, E3.
===============================================================================
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List

from .config import InfraConfig
from .multivendor_compiler import MultiVendorConfigCompiler


class BaseStack:
    def __init__(self, app: "SecTunnelInfraApp", stack_id: str, description: str):
        self.app = app
        self.stack_id = stack_id
        self.description = description
        self.tags: Dict[str, str] = dict(app.tags)
        self.resources: Dict[str, Any] = {}
        self.outputs: Dict[str, Any] = {}
        app.register_stack(self)

    def to_template(self) -> Dict[str, Any]:
        return {
            "StackId": self.stack_id,
            "Description": self.description,
            "Tags": self.tags,
            "Resources": self.resources,
            "Outputs": self.outputs,
        }


class TopologyStack(BaseStack):
    """Stack 1: Hạ tầng mạng LAN/WAN, NAT-Traversal và chống phân mảnh PMTU."""

    def __init__(self, app: "SecTunnelInfraApp", stack_id: str, cfg: InfraConfig, description: str):
        super().__init__(app, stack_id, description)
        self.resources = {
            "IntranetLanA": {"CidrBlock": cfg.local_lan_cidr, "GatewayLanIp": "192.168.1.1"},
            "IntranetLanB": {"CidrBlock": cfg.remote_lan_cidr, "GatewayLanIp": "192.168.2.1"},
            "UntrustedWanLink": {
                "GatewayR1WanIp": cfg.local_wan_ip,
                "GatewayR2WanIp": cfg.remote_wan_ip,
                "PathMtuBytes": cfg.wan_mtu,
                "TcpMssClampingBytes": cfg.tcp_mss_clamp,
                "NatTraversalPort": 4500,
            },
            "VirtualTunnelInterface": {
                "InterfaceName": "Tunnel100 / st0.0",
                "LocalVtiCidr": cfg.tunnel_vti_local,
                "RemoteVtiIp": cfg.tunnel_vti_remote,
            },
        }
        self.outputs = {
            "GatewayR1Wan": cfg.local_wan_ip,
            "GatewayR2Wan": cfg.remote_wan_ip,
            "EffectiveTunnelMtu": cfg.wan_mtu - 80,
        }


class CryptoPKIStack(BaseStack):
    """Stack 2: Hồ sơ mật mã IKEv2, Diffie-Hellman, AEAD Ciphers và Stateless Cookie."""

    def __init__(self, app: "SecTunnelInfraApp", stack_id: str, cfg: InfraConfig, description: str):
        super().__init__(app, stack_id, description)
        self.resources = {
            "IKEv2Proposal": {
                "Version": "IKEv2 (RFC 7296)",
                "Encryption": cfg.ike_cipher,
                "PRF": f"PRF_HMAC_{cfg.ike_prf.upper()}",
                "DiffieHellmanGroup": f"Group {cfg.dh_group} (2048-bit MODP - RFC 3526)",
                "StatelessCookieThreshold": 10,
            },
            "ESPTransformSet": {
                "PrimaryAEAD": "AES-256-GCM (RFC 4106 - 128-bit ICV Tag)",
                "FallbackAEAD": "ChaCha20-Poly1305 (RFC 7634)",
                "LegacyComparison": "AES-256-CBC + HMAC-SHA256-128 (RFC 3602 / RFC 4868)",
                "AntiReplayWindowBits": 64,
                "PerfectForwardSecrecyGroup": cfg.pfs_group,
                "SoftLifetimeSeconds": cfg.soft_lifetime_sec,
                "HardLifetimeSeconds": cfg.hard_lifetime_sec,
            },
        }
        self.outputs = {
            "PrimaryCipherSuite": cfg.esp_cipher,
            "AntiReplayWindowSize": 64,
        }


class PolicySPDStack(BaseStack):
    """Stack 3: Cơ sở dữ liệu Chính sách Bảo mật (SPD) chuẩn RFC 4301."""

    def __init__(self, app: "SecTunnelInfraApp", stack_id: str, cfg: InfraConfig, description: str):
        super().__init__(app, stack_id, description)
        self.resources = {
            "SPDRules": [
                {
                    "RuleId": "SPD-10-PROTECT-INTRANET",
                    "Priority": 10,
                    "Action": "PROTECT",
                    "SrcSubnet": cfg.local_lan_cidr,
                    "DstSubnet": cfg.remote_lan_cidr,
                    "Protocol": "ANY",
                },
                {
                    "RuleId": "SPD-20-DISCARD-BLACKLIST",
                    "Priority": 20,
                    "Action": "DISCARD",
                    "SrcSubnet": cfg.local_lan_cidr,
                    "DstSubnet": "198.51.100.250/32",
                    "Protocol": "ANY",
                },
                {
                    "RuleId": "SPD-100-BYPASS-PUBLIC-INTERNET",
                    "Priority": 100,
                    "Action": "BYPASS",
                    "SrcSubnet": "0.0.0.0/0",
                    "DstSubnet": "0.0.0.0/0",
                    "Protocol": "ANY",
                },
            ]
        }
        self.outputs = {"TotalSPDRules": 3}


class GatewayDaemonStack(BaseStack):
    """Stack 4: Tiến trình Daemons và Bộ biên dịch Cấu hình 5 hãng (Multi-Vendor)."""

    def __init__(self, app: "SecTunnelInfraApp", stack_id: str, cfg: InfraConfig, description: str):
        super().__init__(app, stack_id, description)
        self.compiler = MultiVendorConfigCompiler(
            local_wan_ip=cfg.local_wan_ip,
            remote_wan_ip=cfg.remote_wan_ip,
            local_lan_subnet=cfg.local_lan_cidr,
            remote_lan_subnet=cfg.remote_lan_cidr,
            tunnel_vti_local=cfg.tunnel_vti_local,
            cipher_suite=cfg.esp_cipher,
            ike_prf=cfg.ike_prf,
            dh_group=cfg.dh_group,
            dpd_interval=cfg.dpd_interval_sec,
            dpd_timeout=cfg.dpd_timeout_sec,
        )
        self.resources = {
            "Daemons": [
                "pipeline.daemons.ike_negotiator.handler",
                "pipeline.daemons.esp_processor.handler",
                "pipeline.daemons.rekey_reconciler.handler",
                "pipeline.daemons.security_auditor.handler",
            ],
            "SupportedVendors": [
                "Cisco IOS-XE VTI",
                "Juniper JunOS SRX",
                "Fortinet FortiGate FortiOS",
                "Linux StrongSwan swanctl",
                "Linux Kernel Native XFRM",
            ],
        }
        self.outputs = {"VendorConfigsCount": 5}


class ObservabilityStack(BaseStack):
    """Stack 5: Hệ thống Giám sát và Cảnh báo cho 3 Thực nghiệm E1, E2, E3."""

    def __init__(self, app: "SecTunnelInfraApp", stack_id: str, description: str):
        super().__init__(app, stack_id, description)
        self.resources = {
            "DashboardWidgets": [
                "E1_CryptoThroughput_MBps_Gbps",
                "E1_EncapsulationOverhead_Bytes",
                "E2_MakeBeforeBreak_Rekey_ZeroLoss",
                "E2_DPD_Reconciler_RepairedTunnels",
                "E3_AntiReplay_SlidingWindow_Drops",
                "E3_ICV_Integrity_Mismatch_Drops",
                "E3_IKEv2_StatelessCookie_DoS_Shield",
            ],
            "SecurityAlarms": [
                {"AlarmName": "HighReplayAttackRate", "Metric": "replay_blocked", "Threshold": 1},
                {"AlarmName": "CryptographicICVMismatch", "Metric": "icv_failed", "Threshold": 1},
                {"AlarmName": "DPDPeerUnreachable", "Metric": "dpd_timeout_count", "Threshold": 3},
            ],
        }
        self.outputs = {"DashboardName": "SecTunnel-IPSec-Security-Observability"}


class SecTunnelInfraApp:
    """Ứng dụng tổng hợp (Synthesizer) toàn bộ 5 Stack Hạ tầng SecTunnel."""

    def __init__(self):
        self.tags: Dict[str, str] = {}
        self.stacks: List[BaseStack] = []

    def add_tag(self, key: str, value: str) -> None:
        self.tags[key] = value

    def register_stack(self, stack: BaseStack) -> None:
        self.stacks.append(stack)

    def synth(self, out_dir: str | None = None) -> Dict[str, Any]:
        target_dir = out_dir or os.path.join(os.path.dirname(os.path.dirname(__file__)), "cdk.out")
        os.makedirs(target_dir, exist_ok=True)

        manifest: Dict[str, Any] = {"version": "1.1.0", "stacks": {}}
        for st in self.stacks:
            st.tags.update(self.tags)
            tpl = st.to_template()
            manifest["stacks"][st.stack_id] = tpl
            stack_file = os.path.join(target_dir, f"{st.stack_id}.template.json")
            with open(stack_file, "w", encoding="utf-8") as f:
                json.dump(tpl, f, indent=2, ensure_ascii=False)

            if isinstance(st, GatewayDaemonStack):
                cfg_dir = os.path.join(target_dir, "multivendor_configs")
                st.compiler.export_to_directory(cfg_dir)

        manifest_path = os.path.join(target_dir, "manifest.json")
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2, ensure_ascii=False)
        return manifest
