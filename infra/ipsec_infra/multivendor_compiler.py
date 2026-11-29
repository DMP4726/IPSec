"""
===============================================================================
BỘ BIÊN DỊCH CẤU HÌNH ĐA HÃNG (MULTI-VENDOR VPN CONFIG COMPILER)
(infra/ipsec_infra/multivendor_compiler.py)
===============================================================================
Biên dịch một đặc tả chính sách IPSec duy nhất sang 5 nền tảng thiết bị thực tế:
  1. Cisco IOS-XE (Route-based VTI - Virtual Tunnel Interface + TCP MSS 1360)
  2. Juniper JunOS (SRX Firewall Route-based `st0.0` + Security Zones)
  3. Fortinet FortiOS (FortiGate CLI `phase1-interface` & `phase2-interface`)
  4. Linux StrongSwan (`swanctl.conf` IKEv2 hiện đại)
  5. Linux Kernel Native XFRM (`ip xfrm state` & `ip xfrm policy` script)
===============================================================================
"""

from __future__ import annotations

import os
from typing import Dict


class MultiVendorConfigCompiler:
    """Bộ sinh cấu hình tự động cho 5 nền tảng VPN doanh nghiệp."""

    def __init__(
        self,
        local_wan_ip: str = "203.0.113.1",
        remote_wan_ip: str = "203.0.113.6",
        local_lan_subnet: str = "192.168.1.0/24",
        remote_lan_subnet: str = "192.168.2.0/24",
        tunnel_vti_local: str = "10.255.255.1/30",
        psk: str = "EnterpriseSecureKey_2026!GlobalDefense",
        cipher_suite: str = "aes-256-gcm",
        ike_prf: str = "sha384",
        dh_group: int = 14,
        dpd_interval: int = 10,
        dpd_timeout: int = 30,
    ):
        self.local_wan_ip = local_wan_ip
        self.remote_wan_ip = remote_wan_ip
        self.local_lan_subnet = local_lan_subnet
        self.remote_lan_subnet = remote_lan_subnet
        self.tunnel_vti_local = tunnel_vti_local
        self.psk = psk
        self.cipher_suite = cipher_suite
        self.ike_prf = ike_prf
        self.dh_group = dh_group
        self.dpd_interval = dpd_interval
        self.dpd_timeout = dpd_timeout

    def compile_cisco_ios_xe_vti(self) -> str:
        vti_ip = self.tunnel_vti_local.split("/")[0]
        dst_net = self.remote_lan_subnet.split("/")[0]
        return f"""! ==================================================================
! CISCO IOS-XE ROUTE-BASED IPSEC VTI (RFC 7296 / RFC 4303 / RFC 4106)
! Gateway: Local {self.local_wan_ip} <---> Remote {self.remote_wan_ip}
! ==================================================================
crypto ikev2 proposal SECTUNNEL-IKEV2-PROP
 encryption {self.cipher_suite}
 prf {self.ike_prf}
 group {self.dh_group}
exit
!
crypto ikev2 policy SECTUNNEL-IKEV2-POL
 proposal SECTUNNEL-IKEV2-PROP
exit
!
crypto ikev2 keyring SECTUNNEL-KEYRING
 peer REMOTE-BRANCH-GW
  address {self.remote_wan_ip}
  pre-shared-key {self.psk}
 exit
exit
!
crypto ikev2 profile SECTUNNEL-IKEV2-PROF
 match identity remote address {self.remote_wan_ip} 255.255.255.255
 identity local address {self.local_wan_ip}
 authentication remote pre-share
 authentication local pre-share
 keyring local SECTUNNEL-KEYRING
 dpd {self.dpd_interval} {self.dpd_timeout} periodic
exit
!
crypto ipsec transform-set TS-SECTUNNEL esp-gcm 256
 mode tunnel
exit
!
crypto ipsec profile SECTUNNEL-VTI-PROF
 set transform-set TS-SECTUNNEL
 set ikev2-profile SECTUNNEL-IKEV2-PROF
 set pfs group{self.dh_group}
 set security-association replay window-size 64
exit
!
interface Tunnel100
 description SecTunnel IPsec VTI to Remote Branch
 ip address {vti_ip} 255.255.255.252
 ip tcp adjust-mss 1360
 tunnel source {self.local_wan_ip}
 tunnel mode ipsec ipv4
 tunnel destination {self.remote_wan_ip}
 tunnel protection ipsec profile SECTUNNEL-VTI-PROF
exit
!
ip route {dst_net} 255.255.255.0 Tunnel100
"""

    def compile_juniper_junos(self) -> str:
        return f"""# ==================================================================
# JUNIPER JUNOS SRX ROUTE-BASED IPSEC VPN (st0.0)
# ==================================================================
set security ike proposal IKE-PROP-ENT authentication-method pre-shared-keys
set security ike proposal IKE-PROP-ENT dh-group group{self.dh_group}
set security ike proposal IKE-PROP-ENT encryption-algorithm {self.cipher_suite}
set security ike policy IKE-POL-ENT mode main
set security ike policy IKE-POL-ENT proposals IKE-PROP-ENT
set security ike policy IKE-POL-ENT pre-shared-key ascii-text "{self.psk}"
set security ike gateway GW-REMOTE ike-policy IKE-POL-ENT
set security ike gateway GW-REMOTE address {self.remote_wan_ip}
set security ike gateway GW-REMOTE external-interface ge-0/0/0.0
set security ike gateway GW-REMOTE version v2-only
set security ike gateway GW-REMOTE dead-peer-detection interval {self.dpd_interval} threshold 3
set security ipsec proposal IPSEC-PROP-ENT protocol esp
set security ipsec proposal IPSEC-PROP-ENT encryption-algorithm {self.cipher_suite}
set security ipsec policy IPSEC-POL-ENT perfect-forward-secrecy keys group{self.dh_group}
set security ipsec policy IPSEC-POL-ENT proposals IPSEC-PROP-ENT
set security ipsec vpn VPN-REMOTE bind-interface st0.0
set security ipsec vpn VPN-REMOTE ike gateway GW-REMOTE
set security ipsec vpn VPN-REMOTE ike ipsec-policy IPSEC-POL-ENT
set interfaces st0.0 family inet address {self.tunnel_vti_local}
set interfaces st0.0 family inet mtu 1420
set routing-options static route {self.remote_lan_subnet} next-hop st0.0
"""

    def compile_fortinet_fortios(self) -> str:
        return f"""# ==================================================================
# FORTINET FORTIGATE FORTIOS CLI (IKEv2 Phase1/Phase2)
# ==================================================================
config vpn ipsec phase1-interface
    edit "SECTUNNEL_P1"
        set interface "wan1"
        set ike-version 2
        set proposal aes256gcm
        set dhgrp {self.dh_group}
        set remote-gw {self.remote_wan_ip}
        set psksecret "{self.psk}"
        set dpd on-idle
        set dpd-retryinterval {self.dpd_interval}
    next
end
config vpn ipsec phase2-interface
    edit "SECTUNNEL_P2"
        set phase1name "SECTUNNEL_P1"
        set proposal aes256gcm
        set pfs enable
        set dhgrp {self.dh_group}
        set replay enable
        set src-subnet {self.local_lan_subnet}
        set dst-subnet {self.remote_lan_subnet}
    next
end
"""

    def compile_strongswan_swanctl(self) -> str:
        return f"""# ==================================================================
# LINUX STRONGSWAN SWANCTL.CONF (IKEv2 RFC 7296)
# ==================================================================
connections {{
    sectunnel-enterprise {{
        version = 2
        local_addrs = {self.local_wan_ip}
        remote_addrs = {self.remote_wan_ip}
        proposals = aes256gcm16-sha384-modp2048
        dpd_delay = {self.dpd_interval}s
        local {{
            auth = psk
            id = {self.local_wan_ip}
        }}
        remote {{
            auth = psk
            id = {self.remote_wan_ip}
        }}
        children {{
            lan-to-lan {{
                local_ts = {self.local_lan_subnet}
                remote_ts = {self.remote_lan_subnet}
                esp_proposals = aes256gcm16-modp2048
                replay_window = 64
                mode = tunnel
                start_action = start
                dpd_action = restart
            }}
        }}
    }}
}}
secrets {{
    ike-sectunnel {{
        id-remote = {self.remote_wan_ip}
        secret = "{self.psk}"
    }}
}}
"""

    def compile_linux_xfrm_script(self) -> str:
        return f"""#!/bin/bash
# ==================================================================
# LINUX KERNEL NATIVE IPSEC XFRM PROVISIONING (ip xfrm state & policy)
# ==================================================================
set -e
sysctl -w net.ipv4.ip_forward=1
ip xfrm state flush
ip xfrm policy flush

# Outbound & Inbound SAD (AES-256-GCM RFC 4106 + 64-bit Replay Window)
ip xfrm state add src {self.local_wan_ip} dst {self.remote_wan_ip} \\
    proto esp spi 0xc3b84e21 reqid 1 mode tunnel replay-window 64 \\
    aead 'rfc4106(gcm(aes))' 0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2053414c54 128

ip xfrm state add src {self.remote_wan_ip} dst {self.local_wan_ip} \\
    proto esp spi 0xd4c95f32 reqid 1 mode tunnel replay-window 64 \\
    aead 'rfc4106(gcm(aes))' 0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2053414c54 128

# Outbound & Inbound SPD Policies
ip xfrm policy add src {self.local_lan_subnet} dst {self.remote_lan_subnet} dir out \\
    tmpl src {self.local_wan_ip} dst {self.remote_wan_ip} proto esp mode tunnel reqid 1

ip xfrm policy add src {self.remote_lan_subnet} dst {self.local_lan_subnet} dir in \\
    tmpl src {self.remote_wan_ip} dst {self.local_wan_ip} proto esp mode tunnel reqid 1
"""

    def compile_all(self) -> Dict[str, str]:
        return {
            "cisco_ios_xe_vti.txt": self.compile_cisco_ios_xe_vti(),
            "juniper_junos.txt": self.compile_juniper_junos(),
            "fortinet_fortigate.txt": self.compile_fortinet_fortios(),
            "strongswan_swanctl.conf": self.compile_strongswan_swanctl(),
            "linux_xfrm_setup.sh": self.compile_linux_xfrm_script(),
        }

    def export_to_directory(self, out_dir: str) -> Dict[str, str]:
        os.makedirs(out_dir, exist_ok=True)
        compiled = self.compile_all()
        written: Dict[str, str] = {}
        for filename, content in compiled.items():
            full_path = os.path.join(out_dir, filename)
            with open(full_path, "w", encoding="utf-8") as f:
                f.write(content)
            written[filename] = full_path
        return written
