@echo off
chcp 65001 > nul
title CHUONG TRINH CHAY THUC NGHIEM IPSEC ESP - BAO VE LUU LUONG ICMP
cd /d "%~dp0"

echo ===============================================================================
echo   CHƯƠNG TRÌNH DEMO THỰC THI GIAO THỨC BẢO MẬT IPSEC (RFC 4301 / RFC 4303)
echo ===============================================================================
echo.
echo Đang khởi chạy giao diện tương tác Python...
python run_demo.py
pause
