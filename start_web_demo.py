#!/usr/bin/env python3
"""
Khởi động Máy chủ Web Demo Chuyên sâu SecTunnel IPSec tại http://127.0.0.1:8000/
và tự động mở trình duyệt cho người dùng.
"""

from __future__ import annotations

import os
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


def open_browser_delayed() -> None:
    time.sleep(1.2)
    url = "http://127.0.0.1:8000/"
    print(f"\n[OK] Đang mở Giao diện Web Demo Chuyên sâu tại: {url}")
    webbrowser.open(url)


if __name__ == "__main__":
    print("=" * 85)
    print("  SECTUNNEL v1.1 — MÁY CHỦ WEB DEMO MẬT MÃ & BẢO MẬT MẠNG IPSEC CHUYÊN SÂU")
    print("  - Giao diện Web 7 Phân hệ : http://127.0.0.1:8000/")
    print("  - Tài liệu Swagger OpenAPI: http://127.0.0.1:8000/api/docs")
    print("=" * 85)
    threading.Thread(target=open_browser_delayed, daemon=True).start()
    uvicorn.run(app, host="127.0.0.1", port=8000, reload=False)
