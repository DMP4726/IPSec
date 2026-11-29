# Quy ước làm việc nhóm — Dự án SecTunnel (IPSec)

## Nhánh (Branches)

- Nhánh `main` luôn ở trạng thái chạy qua toàn bộ bộ test (`pytest`, `e2e_dev.py`, `test_e1/e2/e3`). Không push thẳng vào `main`.
- Mỗi hạng mục công việc trong bảng kế hoạch sử dụng một nhánh riêng, đặt tên theo mã việc: `s0.03-ikev2-dh14-spike`, `s1.05-esp-ah-core`, `s2.04-rekey-reconciler`, `s3.02-attack-audit`.

## Commit

- Mỗi thành viên tự commit phần mình phụ trách bằng tài khoản GitHub cá nhân.
- Commit message viết bằng tiếng Việt ngắn gọn, rõ nghĩa, bắt đầu bằng mã việc:
  - `S1.05: hoàn thiện đóng gói ESP Tunnel/Transport và AH ICV zero-mutable`
  - `S2.04: reconciler tự động rekey Child SA và phát hiện DPD dead peer`
  - `S3.03: kịch bản thực nghiệm E3 chống Replay, Bit-flipping và Cookie DoS`

## Pull Request (PR)

- Mở PR vào `main`, tiêu đề ghi rõ mã việc và tên hạng mục.
- Nội dung mô tả PR bắt buộc có:
  1. Đã làm gì (tham chiếu mục nào trong SRS v1.1 và Kiến trúc v1.1).
  2. Đã kiểm thử thế nào (dán kết quả chạy `pytest` và script thực nghiệm liên quan).
  3. Đáp ứng tiêu chí nghiệm thu nào (FR-xx / NFR-xx).
- Cần ít nhất 1 thành viên review và CI GitHub Actions (`pr.yml`) xanh toàn bộ trước khi merge. Lead duyệt các PR đụng tới `pipeline/crypto_core/`, `infra/` và hợp đồng dữ liệu `backend/app/models.py`.

## Bí mật & Khóa mật mã

- Không commit khóa bí mật thật, file `.env`, chứng chỉ `.pem`/`.key` cá nhân, file trạng thái `scripts/.e2e-state.json` hay thư mục build tạm.
- Các khóa dùng trong bài Lab và unit test chỉ là khóa kiểm thử chuẩn RFC (Test Vectors) hoặc sinh ngẫu nhiên trong bộ nhớ qua `os.urandom` / `secrets`.

## Dùng AI Agent

- Thành viên sử dụng AI Agent (Antigravity, Claude Code, Cursor, Codex…) bắt buộc yêu cầu Agent đọc file [`AGENTS.md`](AGENTS.md) và hai tài liệu trong [`docs/`](docs/) trước khi thực hiện tác vụ.
- Người dùng Agent chịu trách nhiệm kiểm tra kết quả thực thi và tính đúng đắn toán học của thuật toán mật mã trước khi mở PR.
