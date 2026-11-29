@echo off
chcp 65001 >nul
title SECTUNNEL v1.1 - WEB DEMO MAT MA VA BAO MAT MANG IPSEC CHUYEN SAU
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" start_web_demo.py
) else (
    uv run --with fastapi --with uvicorn --with sqlalchemy --with httpx --with cryptography --with pydantic python start_web_demo.py
)
pause
