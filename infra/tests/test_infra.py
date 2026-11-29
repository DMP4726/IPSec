"""Unit tests kiểm chứng 5 Stack Hạ tầng IaC và Bộ biên dịch Multi-Vendor (`infra/tests/test_infra.py`)."""

from __future__ import annotations

import os
import tempfile

from infra.app import build_app
from infra.ipsec_infra.multivendor_compiler import MultiVendorConfigCompiler


def test_synth_all_5_stacks_and_multivendor_outputs():
    app = build_app()
    with tempfile.TemporaryDirectory() as tmp:
        manifest = app.synth(out_dir=tmp)
        assert len(manifest["stacks"]) == 5
        expected_stacks = {
            "SecTunnel-dev-Topology",
            "SecTunnel-dev-CryptoPKI",
            "SecTunnel-dev-PolicySPD",
            "SecTunnel-dev-GatewayDaemon",
            "SecTunnel-dev-Observability",
        }
        assert set(manifest["stacks"].keys()) == expected_stacks

        # Kiểm tra 5 file cấu hình Multi-Vendor đã được sinh ra
        cfg_dir = os.path.join(tmp, "multivendor_configs")
        assert os.path.isfile(os.path.join(cfg_dir, "cisco_ios_xe_vti.txt"))
        assert os.path.isfile(os.path.join(cfg_dir, "juniper_junos.txt"))
        assert os.path.isfile(os.path.join(cfg_dir, "fortinet_fortigate.txt"))
        assert os.path.isfile(os.path.join(cfg_dir, "strongswan_swanctl.conf"))
        assert os.path.isfile(os.path.join(cfg_dir, "linux_xfrm_setup.sh"))


def test_multivendor_compiler_syntax_completeness():
    compiler = MultiVendorConfigCompiler()
    configs = compiler.compile_all()
    assert "ip tcp adjust-mss 1360" in configs["cisco_ios_xe_vti.txt"]
    assert "replay window-size 64" in configs["cisco_ios_xe_vti.txt"]
    assert "set interfaces st0.0" in configs["juniper_junos.txt"]
    assert "config vpn ipsec phase1-interface" in configs["fortinet_fortigate.txt"]
    assert "replay_window = 64" in configs["strongswan_swanctl.conf"]
    assert "ip xfrm state add" in configs["linux_xfrm_setup.sh"]
