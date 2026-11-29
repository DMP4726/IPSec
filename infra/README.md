# SecTunnel infra (Python IaC — 5 Security Stacks & Multi-Vendor Compiler)

Hạ tầng mạng, khóa PKI, chính sách SPD, tiến trình Gateway Daemon và hệ thống Giám sát của SecTunnel được định nghĩa hoàn toàn bằng code Python trong `infra/ipsec_infra/`, tương ứng với cấu trúc CDK của SyncStream.

## Lệnh thường dùng

```bash
cd infra
python app.py                   # Tổng hợp (Synth) 5 Stack JSON + Biên dịch 5 bộ cấu hình Multi-Vendor
pytest tests -q                 # Kiểm thử tính đúng đắn của 5 Stack và cấu hình thiết bị mạng
```

## 5 Stack Hạ tầng Bảo mật

| Stack | Nội dung | Trạng thái |
|---|---|---|
| `SecTunnel-dev-Topology` | Định nghĩa mạng LAN A (`192.168.1.0/24`), LAN B (`192.168.2.0/24`), WAN (`203.0.113.0/24`), NAT-T Gateway, Path MTU (`1500B`) và TCP MSS Clamping (`1360B`) | Đã Synth |
| `SecTunnel-dev-CryptoPKI` | Quản lý tham số IKEv2 (`AES-256-GCM`, `PRF-HMAC-SHA384/256`, `DH Group 14/19`), khóa Pre-Shared Key, Stateless Cookie Secret và vòng đời Soft/Hard Lifetime | Đã Synth |
| `SecTunnel-dev-PolicySPD` | Cơ sở dữ liệu Chính sách Bảo mật tĩnh (5-tuple selectors: `PROTECT`, `BYPASS`, `DISCARD`) | Đã Synth |
| `SecTunnel-dev-GatewayDaemon` | Khai báo các tiến trình `ike-negotiator`, `esp-processor`, `rekey-reconciler`, `security-auditor` và bộ biên dịch Multi-Vendor (Cisco IOS-XE, Juniper JunOS, Fortinet FortiOS, StrongSwan, Linux XFRM) | Đã Synth |
| `SecTunnel-dev-Observability` | Dashboard theo dõi thực nghiệm E1/E2/E3 và các ngưỡng cảnh báo (`ReplayDetected`, `ICVMismatch`, `DPDDeadPeer`, `CookieChallengeActivated`) | Đã Synth |
