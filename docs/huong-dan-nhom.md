# Hướng dẫn bắt đầu cho thành viên — Dự án SecTunnel (IPSec)

Nền tảng SecTunnel (IPSec Control Plane, Cryptographic Pipeline Daemons, 5 Stack Hạ tầng IaC, Web Visualizer và bộ thực nghiệm E1–E3) đã được thiết lập đồng bộ. Mỗi thành viên làm phần việc của mình theo bảng phân công, bám sát mẫu và hợp đồng dữ liệu có sẵn.

## 1. Môi trường phát triển trên máy

Yêu cầu: **Python 3.11 / 3.12+** (có gói `fastapi`, `sqlalchemy`, `httpx`, `pytest`, `cryptography`, `pydantic`) và **Node.js 20+** (nếu phát triển giao diện React `frontend/`).

Kiểm tra nhanh toàn bộ hệ thống ngay sau khi clone repo:

```bash
# 1. Chạy toàn bộ Unit Test cho Backend API, Crypto Core, Daemons và Infra
pytest -q

# 2. Chạy kiểm thử đầu-cuối (E2E - 38 tiêu chí nghiệm thu)
python scripts/e2e_dev.py all

# 3. Chạy 3 Thực nghiệm Mật mã & An toàn thông tin (E1, E2, E3)
python scripts/test_e1_throughput.py
python scripts/test_e2_fault_recovery.py
python scripts/test_e3_security.py
```

## 2. Repo và quy trình làm việc

- Đọc kỹ [`AGENTS.md`](../AGENTS.md) và [`CONTRIBUTING.md`](../CONTRIBUTING.md) trước khi sửa code.
- Hai tài liệu thiết kế gốc trong `docs/` là nguồn sự thật duy nhất:
  - [`docs/IPSec — Đặc tả yêu cầu phần mềm (SRS).md`](IPSec%20—%20Đặc%20tả%20yêu%20cầu%20phần%20mềm%20(SRS).md)
  - [`docs/IPSec — Kiến trúc mật mã và bảo mật mạng.md`](IPSec%20—%20Kiến%20trúc%20mật%20mã%20và%20bảo%20mật%20mạng.md)
- Mỗi hạng mục công việc làm trên một nhánh riêng (`s1.05-esp-engine`, `s2.03-rekey-reconciler`), chạy đủ test rồi mới mở PR.

## 3. Đã có sẵn để dùng ngay

| Thành phần | Vị trí trong Repo | Cách chạy / Sử dụng |
|---|---|---|
| **Control Plane REST API** | `backend/app/` | `cd backend && uvicorn app.main:app --reload --port 8000` (Swagger UI: `http://localhost:8000/api/docs`) |
| **Đặc tả OpenAPI Contract** | `backend/openapi.json` | Hợp đồng REST API chuẩn OpenAPI 3.1 cho Frontend và E2E script |
| **Lõi Mật mã IPSec** | `pipeline/crypto_core/` | `ikev2_math.py` (DH Group 14, `prf+`), `esp_ah_engine.py` (ESP/AH/NAT-T, Anti-Replay 64-bit), `pcap_tools.py` |
| **Tiến trình Daemon** | `pipeline/daemons/` | `ike_negotiator`, `esp_processor`, `rekey_reconciler`, `security_auditor` |
| **5 Stack Hạ tầng IaC** | `infra/ipsec_infra/` | `python infra/app.py` (sinh templates + 5 file cấu hình Cisco, Juniper, Fortinet, StrongSwan, Linux XFRM) |
| **Giao diện Web & Wireshark Viewer** | `frontend/` & `ThuMuc_DuAn_IPSec/Demo_IPSec_ICMP/` | `cd frontend && npm run dev:mock` hoặc mở trực tiếp `web_dashboard.html` và `soi_goi_tin.html` |
| **Kho Lý thuyết 5 Chương & Word** | `ThuMuc_DuAn_IPSec/` | `Chuong1_TongQuan.md` .. `Chuong4_UngDung.md`, `BaoCao_ChuyenSau_IPSec.docx` |

## 4. Bắt đầu theo vai trò

- **Frontend:** Có thể phát triển giao diện ở chế độ Mock độc lập (`npm run dev:mock`) hoặc nối thẳng vào FastAPI local (`http://localhost:8000/api`). Khi gọi API local mà chưa qua đăng nhập JWT, truyền header `X-Debug-Role: teacher` (Quản trị viên) hoặc `X-Debug-Role: student` (Kiểm toán viên/Sinh viên).
- **Backend:** Khi sửa schema API trong `backend/app/models.py`, nhớ chạy lệnh cập nhật lại `backend/openapi.json` (xem mục 3 trong `AGENTS.md`). Lưu ý câu lệnh `FINALIZE_CHILD_SA_SQL` phải giữ đồng bộ với `pipeline/daemons/ike_negotiator/handler.py`.
- **Crypto & Pipeline:** Tuyệt đối giữ đúng thứ tự kiểm tra gói tin chiều nhận (`SAD Lookup -> Anti-Replay Pre-check -> Constant-Time ICV Verify -> Bitmap Commit -> Decrypt`).
- **Infra:** Sửa cấu hình mạng/thuật toán trong `infra/ipsec_infra/config.py`, sau đó chạy `python infra/app.py` và `pytest infra/tests -q`.
