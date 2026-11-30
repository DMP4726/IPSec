@echo off
chcp 65001 >nul
title SECTUNNEL v1.1 - MO SLIDE BAO VE DO AN VA WEB DEMO UET-VNU
cd /d "%~dp0"
if exist "ThuMuc_DuAn_IPSec\Slide_BaoVe_DoAn_IPSec_UET.pptx" (
    start "" "ThuMuc_DuAn_IPSec\Slide_BaoVe_DoAn_IPSec_UET.pptx"
)
start "" "http://127.0.0.1:8000/slides"
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" start_web_demo.py
) else (
    uv run --with fastapi --with uvicorn --with sqlalchemy --with httpx --with cryptography --with pydantic python start_web_demo.py
)
pause
