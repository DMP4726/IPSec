@echo off
chcp 65001 > nul
echo Đang mở Web Dashboard Mô phỏng IPSec trên trình duyệt...
start "" "%~dp0web_dashboard.html"
