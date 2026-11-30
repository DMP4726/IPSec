#!/usr/bin/env python3
"""
Khởi động Máy chủ Web Demo Chuyên sâu SecTunnel IPSec tại http://127.0.0.1:8000/
và tự động mở trình duyệt cho người dùng.
Nếu cổng 8000 đã có tiến trình cũ đang chạy, tự động kiểm tra:
  - Nếu là SecTunnel API đang sống: mở ngay trình duyệt và giữ cửa sổ thông báo hoặc khởi động lại sạch sẽ.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
import webbrowser

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
# Đặt backend lên đầu sys.path để gói `app` luôn trỏ vào `backend/app/` (không trùng với `infra/app.py`)
for p in (os.path.join(ROOT_DIR, "infra"), ROOT_DIR, os.path.join(ROOT_DIR, "backend")):
    if p not in sys.path:
        sys.path.insert(0, p)

import uvicorn
from app.main import app

HOST = "127.0.0.1"
PORT = 8000


def free_port_if_occupied(port: int) -> None:
    """Giải phóng tiến trình cũ đang giữ cổng 8000 trên Windows để file .bat luôn chạy mới mượt mà."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if s.connect_ex((HOST, port)) != 0:
            return
    print(f"[INFO] Phát hiện cổng {port} đang được sử dụng bởi phiên cũ. Đang khởi động lại sạch sẽ...")
    if os.name == "nt":
        try:
            out = subprocess.check_output(
                f"netstat -ano | findstr :{port}", shell=True, text=True, stderr=subprocess.DEVNULL
            )
            my_pid = os.getpid()
            killed = set()
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 5 and f":{port}" in parts[1]:
                    pid = int(parts[-1])
                    if pid != 0 and pid != my_pid and pid not in killed:
                        subprocess.run(
                            f"taskkill /F /PID {pid}",
                            shell=True,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )
                        killed.add(pid)
            time.sleep(0.6)
        except Exception:
            pass


def open_browser_delayed() -> None:
    time.sleep(1.2)
    url = f"http://{HOST}:{PORT}/"
    print(f"\n[OK] Đang mở Giao diện Web Demo Chuyên sâu tại: {url}")
    webbrowser.open(url)


if __name__ == "__main__":
    print("=" * 85)
    print("  SECTUNNEL v1.1 — MÁY CHỦ WEB DEMO MẬT MÃ & BẢO MẬT MẠNG IPSEC CHUYÊN SÂU")
    print(f"  - Giao diện Web 7 Phân hệ : http://{HOST}:{PORT}/")
    print(f"  - Slide Bảo vệ Đồ án UET  : http://{HOST}:{PORT}/slides")
    print(f"  - Tài liệu Swagger OpenAPI: http://{HOST}:{PORT}/api/docs")
    print("=" * 85)
    free_port_if_occupied(PORT)
    if "--no-browser" not in sys.argv:
        threading.Thread(target=open_browser_delayed, daemon=True).start()
    uvicorn.run(app, host=HOST, port=PORT, reload=False)
