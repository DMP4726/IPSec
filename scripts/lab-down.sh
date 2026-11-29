#!/bin/bash
# Tạm dừng và dọn dẹp tài nguyên tạm của Lab SecTunnel IPSec
set -e
rm -f scripts/.e2e-state.json backend/sectunnel_dev.db
echo "[OK] Đã dọn dẹp trạng thái tạm và dừng Lab SecTunnel IPSec."
