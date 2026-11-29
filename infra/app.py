#!/usr/bin/env python3
"""
Điểm vào Hạ tầng IaC của SecTunnel (IPSec).
Mỗi stack được khởi tạo theo thứ tự phụ thuộc:
  Topology -> CryptoPKI -> PolicySPD -> GatewayDaemon -> Observability.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from ipsec_infra.config import CONFIG
from ipsec_infra.stacks import (
    CryptoPKIStack,
    GatewayDaemonStack,
    ObservabilityStack,
    PolicySPDStack,
    SecTunnelInfraApp,
    TopologyStack,
)


def build_app() -> SecTunnelInfraApp:
    app = SecTunnelInfraApp()
    app.add_tag("project", CONFIG.project)
    app.add_tag("stage", CONFIG.stage)

    TopologyStack(
        app,
        f"{CONFIG.prefix}-Topology",
        cfg=CONFIG,
        description="SecTunnel - Intranet LAN A/B, WAN Link, NAT-T 4500, MTU & TCP MSS Clamping",
    )
    CryptoPKIStack(
        app,
        f"{CONFIG.prefix}-CryptoPKI",
        cfg=CONFIG,
        description="SecTunnel - IKEv2 Proposal, DH Group 14 (2048-bit), AES-256-GCM AEAD, Stateless Cookie",
    )
    PolicySPDStack(
        app,
        f"{CONFIG.prefix}-PolicySPD",
        cfg=CONFIG,
        description="SecTunnel - Security Policy Database (5-Tuple Selectors: PROTECT, BYPASS, DISCARD)",
    )
    GatewayDaemonStack(
        app,
        f"{CONFIG.prefix}-GatewayDaemon",
        cfg=CONFIG,
        description="SecTunnel - Event-Driven Daemons & Multi-Vendor Config Compiler (5 Platforms)",
    )
    ObservabilityStack(
        app,
        f"{CONFIG.prefix}-Observability",
        description="SecTunnel - Security Audit Dashboard & Alarms cho Thực nghiệm E1, E2, E3",
    )
    return app


if __name__ == "__main__":
    app = build_app()
    manifest = app.synth()
    print(f"[OK] Đã tổng hợp (Synth) thành công {len(manifest['stacks'])} Stack Hạ tầng IPSec:")
    for name in manifest["stacks"]:
        print(f"  - {name}")
