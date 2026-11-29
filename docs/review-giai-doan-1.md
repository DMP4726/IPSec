# Review Giai đoạn 1 & 2 (S1.01–S2.08) trước khi đóng gói nghiệm thu

Hoàn tất rà soát và kiểm thử tích hợp toàn bộ các phân hệ của **SecTunnel (IPSec Enterprise Cryptographic & VPN Platform)**. Mọi thành phần từ lõi toán học mật mã, tiến trình daemon, REST API, cơ sở dữ liệu, 5 stack hạ tầng IaC, giao diện Web đến 3 bài thực nghiệm định lượng E1–E3 đều đã vượt qua bộ kiểm thử tự động.

## 1. Thay đổi theo hạng mục công việc

| Mã việc | Phân hệ | Nội dung triển khai |
|---|---|---|
| `S0.01–S0.09` | `docs/`, `spikes/` | Hoàn thiện SRS v1.1, Kiến trúc v1.1, quy tắc `AGENTS.md`, `CONTRIBUTING.md` và 3 spike kiểm chứng toán học Diffie-Hellman Group 14 (`s0.03`), benchmark AEAD vs CBC (`s0.05`), NAT-T & PMTU Blackhole (`s0.08`) |
| `S1.01–S1.04` | `pipeline/crypto_core/` | Lõi toán học `ikev2_math.py` (RFC 3526 2048-bit MODP, `SKEYSEED`, `prf+` 7 khóa, Stateless Cookie DoS), `esp_ah_engine.py` (ESP Tunnel/Transport, AH Zero-Mutable ICV, NAT-T UDP 4500, AES-256-GCM/CBC, ChaCha20-Poly1305, 64-bit Anti-Replay Sliding Window), và `pcap_tools.py` (PCAP Writer & 4-layer Dissector) |
| `S1.05–S1.08` | `backend/` | Control Plane FastAPI + SQLAlchemy 2 + Alembic migrations (`0001_initial.py`, `0002_audit_and_rekey.py`), mô hình 3 cột trạng thái độc lập (`ike_status`, `child_sa_status`, `audit_status`), phân quyền RBAC (`teacher`/`admin` vs `student`/`auditor`), tìm kiếm tiếng Việt không dấu và `openapi.json` |
| `S2.01–S2.05` | `pipeline/daemons/` | 4 daemon xử lý sự kiện: `ike_negotiator` (máy trạng thái bắt tay IKEv2 & Child SA), `esp_processor` (phân loại SPD 5-tuple & đóng gói/giải mã), `rekey_reconciler` (Make-before-Break Rekey & DPD dead peer recovery), `security_auditor` (phân tích 7 kịch bản tấn công) |
| `S2.06–S2.08` | `infra/`, `frontend/`, `scripts/` | 5 Stack hạ tầng IaC Python (`Topology`, `CryptoPKI`, `PolicySPD`, `GatewayDaemon`, `Observability`) kèm bộ biên dịch cấu hình 5 hãng (`Cisco`, `Juniper`, `Fortinet`, `StrongSwan`, `Linux XFRM`), giao diện Web React + Vite + TS (có chế độ Mock), và bộ script kiểm thử `e2e_dev.py`, `test_e1/e2/e3` |

## 2. Kết quả kiểm tra tự động

| Phân hệ | Cách kiểm tra | Kết quả |
|---|---|---|
| **Backend API & DB** | `pytest backend/tests -q` | Đạt 100% (RBAC, SPD, Tunnel lifecycle, Packet simulation, Search không dấu, Ask Advisor) |
| **Crypto Core & Daemons** | `pytest pipeline/tests -q` | Đạt 100% (DH Group 14, `prf+`, ESP Tunnel/Transport, AH mutable fields, NAT-T 4500, Anti-Replay 64-bit, Rekey Reconciler) |
| **Hạ tầng IaC & Multi-Vendor** | `pytest infra/tests -q && python infra/app.py` | 5 stack synth thành công, xuất đủ 5 file cấu hình thiết bị mạng chuẩn cú pháp |
| **Thực nghiệm E1 (Throughput)** | `python scripts/test_e1_throughput.py` | Đo 5 thuật toán $\times$ 6 kích thước gói; `AES-256-GCM` vượt trội so với `AES-256-CBC+HMAC` |
| **Thực nghiệm E2 (Fault Recovery)** | `python scripts/test_e2_fault_recovery.py` | Make-before-Break Rekey `0%` rớt gói; sự kiện trùng lũy đẳng; DPD Reconciler phục hồi SA kẹt |
| **Thực nghiệm E3 (Zero-Trust & Attacks)** | `python scripts/test_e3_security.py` | Chặn 100% cả 7 kịch bản tấn công (Replay, Bit-Flipping, Spoofing, Cookie DoS, PMTU, IKEv1 Crack, SPD Leak) |
| **E2E Toàn hệ thống** | `python scripts/e2e_dev.py all` | **38/38 tiêu chí PASS** |

## 3. Các quyết định kỹ thuật quan trọng đã chốt

1. **Tách `AntiReplayWindow` thành `pre_check(seq)` và `commit(seq)`:** Đảm bảo gói tin giả mạo có `Seq` cao nhưng sai `ICV` không bao giờ làm trượt cửa sổ Anti-Replay (chống tấn công Anti-Replay Window Poisoning DoS).
2. **Đồng bộ câu lệnh `FINALIZE_CHILD_SA_SQL`:** Giữ nguyên văn logic chốt trạng thái Child SA và thu hồi SA cũ giữa `backend/app/db/repo.py` và `pipeline/daemons/ike_negotiator/handler.py`.
3. **Tương thích ngược 100% với kho tài liệu và công cụ CLI cũ:** Toàn bộ các file trong `ThuMuc_DuAn_IPSec/` (5 chương báo cáo Markdown, file Word `.docx`, `Demo_IPSec_ICMP/` và `CongCu_BoTro/`) vẫn được giữ nguyên và hoạt động trơn tru.
