# SecTunnel Web (IPSec Cryptographic & VPN Visualizer)

React 18 + Vite + TypeScript strict. Giao diện tiếng Việt dành cho Quản trị viên Bảo mật (`teacher`) và Kiểm toán viên / Sinh viên (`student`), bám sát hợp đồng REST API tại `/api` (`backend/openapi.json`).

## Chạy cục bộ

```sh
cd frontend
npm ci
npm run dev:mock
```

Hoặc mở trực tiếp giao diện Dashboard & Trình soi gói tin Wireshark Web 100% độc lập không cần Node.js tại:
- [`ThuMuc_DuAn_IPSec/Demo_IPSec_ICMP/web_dashboard.html`](../ThuMuc_DuAn_IPSec/Demo_IPSec_ICMP/web_dashboard.html)
- [`ThuMuc_DuAn_IPSec/Demo_IPSec_ICMP/soi_goi_tin.html`](../ThuMuc_DuAn_IPSec/Demo_IPSec_ICMP/soi_goi_tin.html)

## Màn hình chính

| Màn hình | Đường dẫn | Chức năng |
|---|---|---|
| Đăng nhập | `/login` | Chọn vai trò Quản trị viên Bảo mật (`teacher`) hoặc Kiểm toán viên / Sinh viên (`student`) |
| Danh sách Topology | `/` | Lưới thẻ không gian mạng VPN, hiển thị Gateway IPs, LAN CIDRs và `join_code` (chỉ cho Quản trị viên) |
| Chi tiết Topology & SPD | `/topologies/ipsec` | Bảng Chính sách Bảo mật SPD 5-tuple (`PROTECT`, `BYPASS`, `DISCARD`) và danh sách đường hầm với 3 cột trạng thái độc lập (`ike_status`, `child_sa_status`, `audit_status`) |
| Đường hầm đang hoạt động | `/tunnels/active` | Trực quan hóa sơ đồ Tô-pô, Bắt tay IKEv2 DH Group 14, Cửa sổ trượt Anti-Replay 64-bit, Bắn gói tin ICMP/DNS & Mô phỏng 7 đòn tấn công, Trình soi gói tin Wireshark Web 3-pane và Ask the Security Advisor |
