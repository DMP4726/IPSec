@echo off
chcp 65001 >nul
title SECTUNNEL v1.1 - HE THONG MAT MA VA BAO MAT MANG IPSEC TOAN DIEN
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" run_master_demo.py
) else (
    uv run --with fastapi --with uvicorn --with sqlalchemy --with httpx --with pytest --with cryptography --with pydantic python run_master_demo.py
)
pause
