@echo off
chcp 65001 > nul
echo Đang mở Web Dashboard Mô phỏng IPSec trên trình duyệt...
start "" "%~dp0Demo_IPSec_ICMP\web_dashboard.html"
