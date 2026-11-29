"""Cấu hình toàn cục cho 5 Stack Hạ tầng SecTunnel IPSec."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class InfraConfig:
    project: str = "sectunnel-ipsec"
    stage: str = "dev"
    prefix: str = "SecTunnel-dev"
    local_wan_ip: str = "203.0.113.1"
    remote_wan_ip: str = "203.0.113.6"
    local_lan_cidr: str = "192.168.1.0/24"
    remote_lan_cidr: str = "192.168.2.0/24"
    tunnel_vti_local: str = "10.255.255.1/30"
    tunnel_vti_remote: str = "10.255.255.2"
    wan_mtu: int = 1500
    tcp_mss_clamp: int = 1360
    ike_version: int = 2
    ike_cipher: str = "aes-256-gcm"
    ike_prf: str = "sha384"
    dh_group: int = 14
    esp_cipher: str = "aes-256-gcm"
    pfs_group: int = 14
    soft_lifetime_sec: int = 28800
    hard_lifetime_sec: int = 36000
    dpd_interval_sec: int = 10
    dpd_timeout_sec: int = 30


CONFIG = InfraConfig()
