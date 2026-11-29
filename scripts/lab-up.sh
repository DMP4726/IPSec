#!/bin/bash
# Khởi động môi trường Lab SecTunnel IPSec (Control Plane API + Daemons)
set -e
echo "[+] Khởi động SecTunnel IPSec Control Plane & Cryptographic Daemons..."
python infra/app.py
python scripts/e2e_dev.py all
echo "[OK] Môi trường SecTunnel IPSec đã sẵn sàng!"
