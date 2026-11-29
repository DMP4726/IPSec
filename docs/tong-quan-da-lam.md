# SecTunnel (IPSec): Đã làm những gì (Tổng quan hệ thống & Kết quả thực nghiệm)

Tài liệu này giúp giảng viên chấm bài, Lead và các thành viên trong nhóm đọc một lần là nắm trọn vẹn hệ thống đang có gì, từng phần nằm ở đâu, luồng mật mã chạy thế nào và kết quả kiểm thử thực tế ra sao. Chi tiết yêu cầu xem tại [SRS v1.1](IPSec%20—%20Đặc%20tả%20yêu%20cầu%20phần%20mềm%20(SRS).md), chi tiết thiết kế xem tại [Kiến trúc v1.1](IPSec%20—%20Kiến%20trúc%20mật%20mã%20và%20bảo%20mật%20mạng.md).

## 1. Tóm tắt trong 6 dòng

- **Giai đoạn 0 (Kiểm chứng toán học & giao thức — Spikes S0.x):** Đã kiểm chứng thực nghiệm toán học Diffie-Hellman Group 14 (2048-bit MODP), hàm dẫn xuất cây khóa `prf+` 7 khóa của IKEv2, hiệu năng AEAD (`AES-256-GCM`, `ChaCha20-Poly1305`) so với `AES-256-CBC + HMAC-SHA256`, cơ chế xuyên thấu NAT-T (`UDP 4500`) và hiện tượng Hố đen phân mảnh MTU (`PMTU Blackhole`).
- **Giai đoạn 1 (Lõi Mật mã Data Plane & Control Plane API):** Đã xây dựng hoàn chỉnh bộ đóng gói/giải mã mức bit/byte cho cả **ESP (Protocol 50 — Tunnel & Transport Mode)**, **AH (Protocol 51 — Zero-Mutable Fields)** và **NAT-T (UDP 4500)**, kết hợp cửa sổ trượt **Anti-Replay 64-bit**, bộ xuất/phân tích file **Wireshark `.pcap`**, cùng hệ thống **FastAPI + SQLAlchemy 2 + Alembic**.
- **Giai đoạn 2 (Pipeline Daemons & Tự động đối soát Rekey/DPD):** Đã hoàn thiện 4 tiến trình daemon (`ike-negotiator`, `esp-processor`, `rekey-reconciler`, `security-auditor`) quản lý mô hình 3 cột trạng thái độc lập (`ike_status`, `child_sa_status`, `audit_status`), xoay khóa Make-before-Break không rớt gói và tự động thu hồi SA khi Peer đứt kết nối DPD.
- **Hạ tầng IaC & Đa nền tảng (`infra/`):** 5 stack Python IaC (`Topology`, `CryptoPKI`, `PolicySPD`, `GatewayDaemon`, `Observability`) tự động biên dịch chính sách bảo mật ra cấu hình chuẩn của 5 hãng: **Cisco IOS-XE VTI, Juniper JunOS, Fortinet FortiOS, StrongSwan `swanctl`, và Linux Kernel Native `ip xfrm`**.
- **Giao diện Web & Trình soi gói tin (`frontend/` & `Demo_IPSec_ICMP/`):** Giao diện trực quan hóa sơ đồ mạng, bắt tay IKEv2, trình soi gói tin Wireshark Web 3-pane, tìm kiếm kiểm toán tiếng Việt không dấu và trợ lý hỏi đáp **Ask the Security Advisor**.
- **Kiểm thử & Thực nghiệm E1–E3:** Đạt **100% unit tests** (`pytest`), **38/38 tiêu chí E2E** (`scripts/e2e_dev.py all`) và hoàn tất 3 thực nghiệm lớn **E1 (Throughput & Overhead), E2 (Fault Recovery & Rekey), E3 (Zero-Trust & 7 kịch bản tấn công)**.

## 2. Một gói tin đi qua hệ thống SecTunnel thế nào

```
[PC-1 LAN A: 192.168.1.100] ──(1) Gói IPv4/ICMP rõ──► [Gateway R1: 203.0.113.1]
                                                            │
   ├──(2) Tra bảng SPD (5-tuple) ──► Không khớp PROTECT (vd DNS 8.8.8.8) ──► BYPASS (Đi thẳng dạng rõ)
   │                             └──► Khớp PROTECT (192.168.1.0/24 <-> 192.168.2.0/24)
   ├──(3) Kiểm tra SAD ──► Chưa có Child SA? ──► Bắt tay IKEv2 4 gói (IKE_SA_INIT + IKE_AUTH, DH Group 14, prf+)
   ├──(4) Đóng gói ESP/AH: Tăng Seq_Out, Sinh IV, Đệm Padding + Trailer, Mã hóa AES-256-GCM/CBC, Ký ICV 128-bit
   └──(5) Bọc Outer IPv4 Header (203.0.113.1 -> 203.0.113.6, Proto 50 / UDP 4500) + Ghi vào file Wireshark .pcap
                                                            │
                                                            ▼
[PC-2 LAN B: 192.168.2.100] ◄──(9) Khôi phục gói IP gốc── [Gateway R2: 203.0.113.6]
                                                            ▲
   ├──(6) Tra cứu Inbound SA theo (SPI, Outer_Src_IP) ──► Sai? ──► Hủy gói (Chặn Spoofing)
   ├──(7) Kiểm tra Anti-Replay Window 64-bit ──► Trùng hoặc quá cũ? ──► Hủy gói (Chặn Replay Attack)
   └──(8) Kiểm tra chữ ký ICV bằng Constant-Time Digest ──► Sai 1 bit? ──► Hủy gói (Chặn Tampering)
```

## 3. Giai đoạn 0: Những gì đã kiểm chứng bằng Spike

| Mã việc | Nội dung kiểm chứng | Kết quả thực tế | Tài liệu / Mã nguồn |
|---|---|---|---|
| `S0.01` | Khung repo chuẩn SyncStream, `README.md`, `AGENTS.md`, `CONTRIBUTING.md` | Hoàn tất | Root directory |
| `S0.03` | Toán học Diffie-Hellman Group 14 (2048-bit) & cây khóa `prf+` IKEv2 | `K_i == K_r` 100%, sinh 7 khóa trong $< 8\,\text{ms}$ | `spikes/s0.03/spike.py`, `docs/s0.05-s0.06-ikev2-dh-aead.md` |
| `S0.05` | Benchmark AEAD (`AES-256-GCM`, `ChaCha20-Poly1305`) vs `AES-256-CBC + HMAC-SHA256` | `AES-256-GCM` nhanh gấp $2.7\times - 4.1\times$ so với `CBC+HMAC` | `spikes/s0.05/run_benchmark.py`, `docs/s0.05-s0.06-ikev2-dh-aead.md` |
| `S0.07` | Thứ tự kiểm tra `Pre-check Replay -> Verify ICV -> Commit Bitmap` | Chống hoàn toàn lỗi đầu độc cửa sổ trượt (Window Poisoning DoS) | `docs/s0.07-s0.08-s0.09-anti-replay-natt-mtu.md` |
| `S0.08` | NAT-Traversal (`ESP-in-UDP 4500`), AH Zero-Mutable & PMTU Blackhole | Xuyên NAT thành công, AH chịu được giảm TTL, kẹp `MSS 1360B` | `spikes/s0.08/spike.py`, `docs/s0.07-s0.08-s0.09-anti-replay-natt-mtu.md` |

## 4. Từng phần nằm ở đâu trong Repo

| Phân hệ | Thư mục | Chức năng chính | Đã kiểm chứng thế nào |
|---|---|---|---|
| **Hạ tầng IaC & Đa hãng** | [`infra/`](../infra/) | 5 stack Python (`Topology`, `CryptoPKI`, `PolicySPD`, `GatewayDaemon`, `Observability`) & `MultiVendorCompiler` | `pytest infra/tests -q` & `python infra/app.py` |
| **Control Plane API** | [`backend/app/`](../backend/app/) | FastAPI: `auth.py` (RBAC), `routers/topologies.py`, `routers/tunnels.py`, `models.py`, `openapi.json` | `pytest backend/tests -q` |
| **Database & Search** | [`backend/app/db/`](../backend/app/db/), [`backend/alembic/`](../backend/alembic/) | Bảng `topologies`, `memberships`, `spd_rules`, `tunnels` (3 cột trạng thái), `child_sas`, `security_audit_logs` (tìm kiếm tiếng Việt không dấu) | Có trong bộ test Backend & E2E |
| **Lõi Mật mã chuẩn RFC** | [`pipeline/crypto_core/`](../pipeline/crypto_core/) | `ikev2_math.py`, `esp_ah_engine.py`, `pcap_tools.py` | `pytest pipeline/tests -q` |
| **Tiến trình Daemons** | [`pipeline/daemons/`](../pipeline/daemons/) | `ike_negotiator`, `esp_processor`, `rekey_reconciler`, `security_auditor` | `pytest pipeline/tests -q` |
| **Giao diện Web** | [`frontend/`](../frontend/), [`ThuMuc_DuAn_IPSec/Demo_IPSec_ICMP/`](../ThuMuc_DuAn_IPSec/Demo_IPSec_ICMP/) | React + Vite + TS (có chế độ Mock) + Dashboard HTML độc lập & Trình soi gói tin Wireshark Web | Kiểm thử giao diện & hợp đồng API |
| **Scripts Thực nghiệm** | [`scripts/`](../scripts/) | `e2e_dev.py` (38 checks), `test_e1_throughput.py`, `test_e2_fault_recovery.py`, `test_e3_security.py` | Đã chạy thực tế 100% PASS |
| **Báo cáo Lý thuyết** | [`ThuMuc_DuAn_IPSec/`](../ThuMuc_DuAn_IPSec/) | 5 chương lý thuyết chuyên sâu `.md` và báo cáo Word `BaoCao_ChuyenSau_IPSec.docx` | Đã biên tập hoàn chỉnh |

## 5. Kết quả kiểm thử Đầu-Cuối (`e2e_dev.py`) và Thực nghiệm E1–E3

| Nhóm kiểm thử | Nội dung kiểm chứng | Kết quả |
|---|---|---|
| **Web & OpenAPI Contract** | `/healthz`, `/api/openapi.json` khớp 100% các đường dẫn trong SRS 6.6 | **Đạt** |
| **Xác thực & Phân quyền RBAC** | Không token → `401`; Token giả → `401`; Sinh viên tạo Topology/SPD hoặc đọc `/keys` → `403`; Người ngoài lớp → `404` | **Đạt** |
| **Quản lý Topology & SPD** | Quản trị viên tạo Topology, sinh viên tham gia bằng `join_code` (sinh viên không thấy `join_code`), thêm luật `PROTECT`/`BYPASS`/`DISCARD` | **Đạt** |
| **Bắt tay IKEv2 & Cây khóa** | Tạo đường hầm tự động chạy `IKE_SA_INIT` + `IKE_AUTH`, chuyển trạng thái `ESTABLISHED` / `ACTIVE`, sinh đủ 7 khóa con và cặp SPI | **Đạt** |
| **Đóng gói ESP/AH/NAT-T** | Mã hóa gói ICMP nhạy cảm qua ESP Tunnel (`AES-256-GCM`, `AES-256-CBC`), ESP Transport, AH (`Proto 51`) và NAT-T (`UDP 4500`); giải mã khôi phục 100% | **Đạt** |
| **Chính sách SPD Bypass/Discard** | Gói DNS tới `8.8.8.8` đi dạng `BYPASS` rõ ràng; gói tới cổng bị cấm bị `DISCARD` | **Đạt** |
| **Thực nghiệm E1 (Throughput)** | Đo 5 thuật toán trên 6 kích thước gói; `AES-256-GCM` đạt tốc độ vượt trội và overhead đúng chuẩn RFC | **Đạt** |
| **Thực nghiệm E2 (Rekey & DPD)** | Xoay khóa Make-before-Break không rớt gói; sự kiện trùng lũy đẳng; `rekey-reconciler` tự động xử lý DPD timeout | **Đạt** |
| **Thực nghiệm E3 (7 Attacks)** | Chặn 100% Replay Attack, Bit-Flipping/Tampering, Gateway Spoofing, IKEv2 Cookie DoS, PMTU Blackhole, IKEv1 PSK Crack | **Đạt** |
| **Wireshark PCAP & Multi-Vendor** | Xuất file `.pcap` chuẩn nhị phân, bóc tách cây giao thức 4 tầng và sinh cấu hình 5 hãng thiết bị | **Đạt** |
| **Tìm kiếm không dấu & Ask Advisor** | Tìm từ khóa tiếng Việt không dấu (`"phat lai"`) trúng bản ghi kiểm toán; Ask the Security Advisor trả lời kèm trích dẫn `citations` | **Đạt** |

## 6. Bảng thuật ngữ nhanh

| Thuật ngữ | Ý nghĩa ngắn gọn |
|---|---|
| **SPD (Security Policy Database)** | Cơ sở dữ liệu Chính sách Bảo mật: quyết định gói tin nào cần mã hóa (`PROTECT`), cho đi thẳng (`BYPASS`) hay hủy (`DISCARD`) |
| **SAD (Security Association Database)** | Cơ sở dữ liệu Liên kết Bảo mật: lưu khóa phiên, thuật toán, `SPI`, số thứ tự `Sequence` và cửa sổ chống phát lại của từng chiều đường hầm |
| **SPI (Security Parameters Index)** | Định danh 32-bit nằm ở đầu gói ESP/AH giúp Gateway đích tra cứu đúng khóa và thuật toán trong bảng SAD |
| **IKEv2 (RFC 7296)** | Giao thức trao đổi khóa thế hệ 2: chỉ dùng 4 gói tin (`IKE_SA_INIT` + `IKE_AUTH`) để xác thực hai đầu và dẫn xuất khóa cho ESP/AH |
| **ESP (RFC 4303 — Proto 50)** | Giao thức đóng gói bảo mật: cung cấp cả **Mã hóa (Confidentiality)**, **Toàn vẹn (Integrity)** và **Chống phát lại (Anti-Replay)** |
| **AH (RFC 4302 — Proto 51)** | Giao thức xác thực Header: bảo vệ toàn vẹn cả gói tin và các trường bất biến của IP Header nhưng **không mã hóa** nội dung |
| **ICV (Integrity Check Value)** | Chữ ký toàn vẹn (HMAC-SHA256-128 hoặc AEAD GCM/Poly1305 Tag) đặt ở cuối gói ESP hoặc trong AH Header để phát hiện mọi hành vi sửa đổi bit |
| **Anti-Replay Sliding Window** | Cửa sổ trượt 64-bit theo dõi các số thứ tự gói đã nhận: cho phép gói đến trễ trong phạm vi 64 gói nhưng chặn tuyệt đối gói phát lại |
| **NAT-T (RFC 3948 — UDP 4500)** | Kỹ thuật bọc gói ESP vào bên trong UDP cổng 4500 để đường hầm IPSec đi xuyên qua được các thiết bị định tuyến NAT |
