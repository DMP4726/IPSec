# Quy tắc cho AI agent làm việc trong repo SecTunnel (IPSec)

File này dành cho mọi AI agent viết code, sửa cấu hình mật mã hoặc chạy lệnh kiểm thử trong repo (Antigravity, Claude Code, Codex, Cursor, Copilot…). Người dùng agent phải bảo agent đọc file này trước khi làm. Quy tắc ở đây **ưu tiên hơn** thói quen mặc định của agent.

Nguyên tắc chung: **làm đúng việc được giao, bám sát chuẩn RFC và hợp đồng dữ liệu trong `docs/`, kiểm tra bằng test thật trước khi báo xong, không làm suy yếu tham số mật mã hay tắt cơ chế xác thực/chống phát lại.** Không chắc thì dừng lại và hỏi, đừng đoán.

## 0. Đọc tài liệu trước khi làm (bắt buộc)

Trước khi sửa code mật mã, API, daemon hay sinh cấu hình hạ tầng VPN, agent **phải đọc hết** hai file:

1. [`docs/IPSec — Đặc tả yêu cầu phần mềm (SRS).md`](docs/IPSec%20—%20Đặc%20tả%20yêu%20cầu%20phần%20mềm%20(SRS).md): yêu cầu FR/NFR, luồng nghiệp vụ, **hợp đồng dữ liệu & giao thức** (mục 6: 3 cột trạng thái SA, máy trạng thái sự kiện IKE/ESP, cấu trúc gói tin byte-level, JSON schema, danh sách REST API), thực nghiệm E1–E3, CHANGELOG.
2. [`docs/IPSec — Kiến trúc mật mã và bảo mật mạng.md`](docs/IPSec%20—%20Kiến%20trúc%20mật%20mã%20và%20bảo%20mật%20mạng.md): kiến trúc tổng thể Control Plane & Data Plane, state machine đàm phán IKEv2 & Rekey, bảng 15 quyết định kiến trúc (chọn gì, loại gì, tại sao), mô hình mạng & phân quyền, chịu lỗi & Reconciler, hiệu năng mật mã, phân công.

Quy tắc khi dùng hai file này:

- Đây là **nguồn sự thật** cho thiết kế. Code phải khớp với chúng tới từng tên trường, trạng thái và độ dài byte; việc được giao mà trái với tài liệu thì **dừng lại và hỏi Lead**, không tự chọn một bên.
- Khi trả lời hay lập kế hoạch, dẫn đúng mục (ví dụ "SRS 6.1", "Kiến trúc 4.3", "RFC 4303 mục 3.4.3") để người dùng kiểm được.
- Đọc thêm [`docs/tong-quan-da-lam.md`](docs/tong-quan-da-lam.md) để biết cái gì **đã làm và đã vượt qua bộ test**, tránh làm lại hoặc phá vỡ tương thích.

## 1. Bối cảnh kỹ thuật bắt buộc phải biết

- Dự án phục vụ môn **Mật mã và An toàn thông tin**, triển khai đầy đủ cả **Data Plane** (đóng gói/giải mã gói tin IPv4, ICMP, UDP NAT-T, ESP Protocol 50, AH Protocol 51 ở mức bit/byte) lẫn **Control Plane** (bắt tay IKEv2 RFC 7296, quản lý SPD/SAD, Rekey/DPD Reconciler, REST API, Web Visualizer).
- Hạ tầng mạng & cấu hình VPN được định nghĩa bằng code Python trong `infra/` (5 stack: `Topology`, `CryptoPKI`, `PolicySPD`, `GatewayDaemon`, `Observability`). Không sửa tay các file cấu hình sinh tự động trong `Generated_VPN_Configs/`; phải sửa trong stack rồi chạy `python app.py synth`.
- Mọi phép toán mật mã trong `pipeline/crypto_core/` và `backend/` phải sử dụng thuật toán chuẩn (`cryptography` hazmat primitives, `hmac`, `hashlib`, toán học lũy thừa modulo `pow(g, a, p)` trên số nguyên tố 2048-bit RFC 3526), tuyệt đối **không giả lập bằng chuỗi cố định** hay bỏ qua bước kiểm tra chữ ký ICV.

## 2. Nguyên tắc an toàn mật mã (quan trọng nhất)

1. **Xác thực trước khi giải mã (Encrypt-then-MAC / AEAD):** Trong `esp-processor` và `ESPCryptoEngine`, bên nhận bắt buộc kiểm tra theo đúng thứ tự chuẩn RFC 4303:
   - (1) Tra cứu Inbound SA theo cặp `(SPI, Outer_Dst_IP)` trong SAD.
   - (2) Kiểm tra số thứ tự `Sequence Number` qua cửa sổ trượt **Anti-Replay 64-bit** (chưa cập nhật bitmap nếu bước 3 thất bại).
   - (3) Tính và đối chiếu mã toàn vẹn **ICV** bằng `hmac.compare_digest` (chống tấn công Timing Side-Channel) hoặc xác thực thẻ **AES-GCM Tag 128-bit**.
   - (4) Chỉ khi ICV khớp 100% mới cập nhật chính thức Anti-Replay Bitmap và tiến hành giải mã Ciphertext.
2. **Bảo vệ trường bất biến trong AH (RFC 4302):** Khi tính ICV cho gói tin AH (IP Protocol 51), phải đặt các trường khả biến (Mutable fields) của Outer IPv4 Header (`ToS/DSCP`, `Flags`, `Fragment Offset`, `TTL`, `Header Checksum`) về `0x00` trước khi đưa vào HMAC-SHA256.
3. **Không làm lộ khóa bí mật:** Không bao giờ trả raw `enc_key`, `auth_key`, `psk` hay `sk_ei`/`sk_er` trong các API công khai cho vai trò `auditor`/`student`; chỉ hiển thị `spi`, thuật toán, độ dài khóa và fingerprint băm rút gọn.
4. **Chính sách SPD nghiêm ngặt (Interesting Traffic):** Gói tin đi qua Gateway bắt buộc phải khớp bộ chọn 5-tuple của SPD (`PROTECT`, `BYPASS`, `DISCARD`). Lưu lượng không khớp chính sách `PROTECT` tuyệt đối không được tự động mã hóa ngầm, và phải được ghi nhận rõ trong thực nghiệm E3.

## 3. Hợp đồng dữ liệu và trạng thái (SRS mục 6)

1. Không tự ý đổi hợp đồng dùng chung khi chưa được duyệt:
   - Schema API (`backend/app/models.py`, `backend/openapi.json`).
   - Schema Database (`backend/app/db/models.py`, migrations trong `backend/alembic/versions/`).
   - Ba cột trạng thái độc lập của phiên đường hầm (`ike_status`, `child_sa_status`, `audit_status` theo SRS 6.1).
2. Câu lệnh SQL chốt trạng thái đường hầm và thu hồi SA hết hạn (`FINALIZE_CHILD_SA_SQL`) dùng chung giữa `backend/app/db/repo.py` và `pipeline/daemons/ike_negotiator/handler.py`. Sửa một bên thì bắt buộc sửa cả bên kia.
3. Khi sửa bất kỳ endpoint hay model nào trong `backend/app/`, phải sinh lại file đặc tả OpenAPI:
   ```bash
   cd backend && python -c "import json; from app.main import app; print(json.dumps(app.openapi(), ensure_ascii=False, indent=2))" > openapi.json
   ```

## 4. Git và GitHub

1. Không push thẳng vào `main`, không force push. Mỗi việc một nhánh theo [`CONTRIBUTING.md`](CONTRIBUTING.md) (ví dụ `s1.04-esp-gcm-engine`, `s2.03-rekey-reconciler`).
2. Commit message tiếng Việt, bắt đầu bằng mã việc: `S1.04: bổ sung đóng gói ESP AES-256-GCM và kiểm thử ICV`.
3. Không commit file `.env`, khóa riêng `.pem`, hay file trạng thái tạm `scripts/.e2e-state.json`.

## 5. Kiểm tra trước khi báo "xong"

Chạy đúng phần mình sửa và **dán kết quả thật** (số test đạt/trượt). Không có kết quả chạy thật thì không được nói "đã test".

| Phần | Lệnh kiểm tra |
|---|---|
| Backend API & DB | `pytest backend/tests -q` |
| Pipeline Daemons & Crypto Core | `pytest pipeline/tests -q` |
| Hạ tầng & Multi-Vendor Synth | `pytest infra/tests -q && python infra/app.py` |
| Thực nghiệm E1 (Hiệu năng mật mã) | `python scripts/test_e1_throughput.py` |
| Thực nghiệm E2 (Chịu lỗi & Reconciler) | `python scripts/test_e2_fault_recovery.py` |
| Thực nghiệm E3 (An ninh & Tấn công) | `python scripts/test_e3_security.py` |
| Kiểm thử đầu-cuối (E2E 38 checks) | `python scripts/e2e_dev.py all` |

Test trượt thì báo nguyên văn lỗi; không sửa test cho "qua" khi chưa hiểu vì sao trượt. Không tắt test, không thêm `skip`.

## 6. Kết thúc mỗi phiên, agent báo cho người dùng

1. Đã tạo hoặc sửa file nào, vì sao (dẫn mục SRS / Kiến trúc tương ứng).
2. Đã chạy những lệnh kiểm tra nào, kết quả thực tế (`X/X passed`).
3. Những điểm nào chưa làm hoặc cần người dùng xác nhận thêm.
