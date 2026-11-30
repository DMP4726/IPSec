# CHƯƠNG 3: THIẾT KẾ VÀ HIỆN THỰC HÓA HỆ THỐNG SECTUNNEL v1.1 (CONTROL PLANE, DATA PLANE & ANTI-REPLAY)

## 3.1 Kiến trúc phần mềm 5 tầng và mô hình 3 cột trạng thái đường hầm độc lập

Khi bắt đầu triển khai mã nguồn cho hệ thống SecTunnel, bài toán kiến trúc đầu tiên nhóm phải giải quyết là làm sao tách bạch luồng điều khiển đàm phán khóa (vốn diễn ra theo sự kiện bất đồng bộ và cần lưu trữ cơ sở dữ liệu) khỏi luồng đóng gói gói tin tốc độ cao ở mặt phẳng dữ liệu. Nếu gộp tất cả vào một file script đơn lẻ, khi đường hầm thực hiện xoay khóa định kỳ (Rekey) hoặc khi một gói tin tấn công bị chặn, trạng thái của phiên rất dễ bị ghi đè lẫn nhau.

Chúng tôi tổ chức mã nguồn thành 5 tầng độc lập, giao tiếp qua hợp đồng dữ liệu cứng định nghĩa trong `backend/app/models.py` và `backend/openapi.json`:

1. **Tầng Lõi Mật mã và Giao thức mức Byte (`pipeline/crypto_core/`):** Chứa các hàm toán học thuần túy không phụ thuộc vào cơ sở dữ liệu hay web framework, gồm `ikev2_math.py` (MODP Group 14, `prf+`, Stateless Cookie), `ikev2_wire_and_pki.py` (đóng gói nhị phân IKEv2 Header 28 bytes, `SK Payload #46`, ECDH Group 19/20, chứng chỉ số X.509v3 Root CA/Gateway Certs, và số thứ tự mở rộng 64-bit ESN), `esp_ah_engine.py` (bộ phân loại SPD 5-tuple, cửa sổ trượt Anti-Replay 64-bit, đóng gói ESP Tunnel/Transport và AH Zero-Mutable), cùng `pcap_tools.py` (ghi file nhị phân `.pcap` và bóc tách 4 tầng giao thức).
2. **Tầng Tiến trình Xử lý Sự kiện (`pipeline/daemons/`):** Gồm 4 daemon chuyên trách: `ike_negotiator` (điều phối máy trạng thái bắt tay 4 gói IKEv2 và sinh Child SA), `esp_processor` (tiếp nhận gói tin từ máy trạm, tra bảng SPD và gọi động cơ ESP/AH), `rekey_reconciler` (quét định kỳ các đường hầm chạm ngưỡng Soft/Hard Lifetime hoặc mất kết nối DPD để xoay khóa và tự phục hồi), và `security_auditor` (chạy kiểm toán tự động 7 kịch bản tấn công).
3. **Tầng Control Plane REST API và Cơ sở dữ liệu (`backend/app/`):** Sử dụng FastAPI kết hợp SQLAlchemy 2.0 và Alembic Migrations (`0001_initial.py`, `0002_audit_and_rekey.py`). Cung cấp xác thực JWT HS256, phân quyền Zero-Trust RBAC giữa hai vai trò `teacher` (Quản trị viên bảo mật) và `student` (Kiểm toán viên / Sinh viên), tìm kiếm toàn văn tiếng Việt không dấu trên bảng `security_audit_logs` và trợ lý phân tích `Ask the Security Advisor`.
4. **Tầng Hạ tầng Định nghĩa bằng Code (`infra/ipsec_infra/`):** Mô hình hóa hạ tầng bảo mật mạng thành 5 stack Python (`TopologyStack`, `CryptoPKIStack`, `PolicySPDStack`, `GatewayDaemonStack`, `ObservabilityStack`) và bộ biên dịch `MultiVendorConfigCompiler` xuất tự động cấu hình ra 5 nền tảng thiết bị thực tế.
5. **Tầng Trực quan hóa và Kiểm định Tự động (`web_demo/`, `frontend/`, `scripts/`, `spikes/`):** Bao gồm giao diện mô phỏng đồ họa hạt mạng 60FPS kết hợp trình soi gói tin Wireshark Web 3-Pane, cùng bộ kiểm thử `e2e_dev.py` (38 checks) và 3 script thực nghiệm `test_e1_throughput.py`, `test_e2_fault_recovery.py`, `test_e3_security.py`.

Điểm cốt lõi trong thiết kế cơ sở dữ liệu tại bảng `tunnels` (`backend/app/db/models.py`) là chúng tôi không dùng một cột `status` duy nhất mà tách thành **3 cột trạng thái độc lập** kèm theo cờ tín hiệu `peer_online`:

| Cột trạng thái trong bảng `tunnels` | Tập giá trị hợp lệ (CheckConstraint) | Ý nghĩa kỹ thuật và lý do tách cột độc lập |
| :--- | :--- | :--- |
| **`ike_status`** | `IDLE` $\to$ `INIT_DONE` $\to$ `ESTABLISHED` $\leftrightarrow$ `REKEYING` $\to$ `DOWN` | Phản ánh trạng thái của kênh điều khiển IKEv2 Phase 1. Khi tín hiệu DPD bị trễ tạm thời, chỉ có cờ `peer_online` chuyển về `False`, kênh IKE vẫn giữ `ESTABLISHED` cho tới khi quá hạn 30 giây mới đóng về `DOWN`. |
| **`child_sa_status`** | `NONE` $\to$ `ACTIVE` $\leftrightarrow$ `REKEYING` $\to$ `ACTIVE` \| `EXPIRED` \| `FAILED` | Phản ánh trạng thái của cặp khóa mã hóa dữ liệu ESP/AH (Phase 2). Một đường hầm có thể đang `ESTABLISHED` ở cột IKE nhưng đang `REKEYING` ở cột Child SA để sinh cặp `SPI` mới. |
| **`audit_status`** | `CLEAN` $\to$ `PROTECTED` $\to$ `UNDER_ATTACK` $\to$ `MITIGATED` | Phản ánh trạng thái an ninh tức thời của Data Plane. Khi chặn một gói Replay hay Bit-Flipping, cột này chuyển sang `MITIGATED` để cảnh báo trên SOC Dashboard mà không làm ảnh hưởng tới trạng thái `ACTIVE` của khóa Child SA. |

![Hình 3.1: Kiến trúc phần mềm 5 tầng của SecTunnel v1.1](../artifacts/figures/fig_architecture.png)

## 3.2 Thuật toán cửa sổ trượt Anti-Replay 64-bit và bài toán chống đầu độc cửa sổ (Window Poisoning DoS)

Trong giao thức ESP (RFC 4303 Section 3.4.3) và AH (RFC 4302), mỗi gói tin đi ra từ bên gửi được gán một số thứ tự 32-bit `seq_out` tăng dần từ 1 (`self.seq_out += 1`). Tuy nhiên, trên mạng IP thực tế, các gói tin có thể đi qua các nhánh định tuyến ECMP khác nhau hoặc được phân loại vào các hàng đợi QoS khác nhau, dẫn tới việc gói số `#5` có thể đến đích trước gói số `#4`. Nếu bên nhận chỉ chấp nhận gói tin có `seq > max_seq`, gói số `#4` đến trễ vài mili-giây sẽ bị hủy oan.

Để vừa cho phép các gói tin đến xáo trộn thứ tự (out-of-order packets) trong một biên độ hợp lý, vừa chặn tuyệt đối các gói tin bị kẻ tấn công phát lại (duplicate replay) hoặc quá cũ, lớp `AntiReplayWindow` trong `pipeline/crypto_core/esp_ah_engine.py` duy trì một cửa sổ trượt kích thước $W = 64$ gói tin chỉ bằng hai biến số nguyên: `self.max_seq` (số thứ tự cao nhất hợp lệ đã nhận được, đóng vai trò lề phải của cửa sổ) và `self.bitmap` (số nguyên 64-bit đóng vai trò mảng bitmask, trong đó bit ở vị trí `diff = max_seq - seq` bằng `1` nếu gói `seq` đã từng xuất hiện, và bằng `0` nếu chưa nhận).

Khi viết code cho cửa sổ trượt này, nhóm phát hiện ra một cạm bẫy thiết kế cực kỳ nguy hiểm mà nhiều đồ án cài đặt IPSec thường mắc phải: **lỗ hổng Anti-Replay Window Poisoning DoS**.

Hãy xét điều gì xảy ra nếu hàm giải mã `decapsulate()` đọc 8 bytes đầu của ESP Header (`spi, seq = struct.unpack("!II", esp_data[:8])`), rồi gọi ngay hàm cập nhật cửa sổ trượt `check_and_update(seq)` **trước khi** kiểm tra chữ ký toàn vẹn `ICV` (hoặc thẻ `AES-GCM Tag`):
1. Giả sử hai Gateway đang truyền dữ liệu bình thường ở gói số `seq = 1` (`self.max_seq = 1`, `self.bitmap = 0b1`).
2. Kẻ tấn công MITM đứng trên đường WAN bắt lấy gói ESP số 1 này. Dù không biết khóa mã hóa hay khóa HMAC, kẻ tấn công biết rõ vị trí của trường `Sequence Number` nằm ở byte thứ 24..28 của gói IPv4 (ngay sau 20 bytes Outer IPv4 Header và 4 bytes SPI) ở dạng cleartext.
3. Kẻ tấn công ghi đè 4 bytes đó thành một con số khổng lồ là `seq = 999999` (`0x000F423F`) rồi bơm gói tin giả mạo này vào Gateway R2.
4. Nếu Gateway R2 cập nhật cửa sổ trượt trước khi kiểm tra chữ ký ICV, thấy `999999 > max_seq (1)`, cửa sổ trượt sẽ lập tức dịch bit và nhảy vọt `self.max_seq` lên `999999`! Ngay bước tiếp theo, bước kiểm tra HMAC/GCM Tag phát hiện chữ ký ICV không khớp và hủy gói tin giả đó, nhưng **trạng thái `self.max_seq = 999999` đã bị ghi bẩn vào bộ nhớ SAD**!
5. Hệ quả là toàn bộ các gói tin thật tiếp theo của người dùng (`seq = 2, 3, 4, ..., 999935`) khi tới Gateway R2 sẽ có độ lệch `diff = 999999 - seq >= 64`, bị kết luận là `"DROP_OUTSIDE_WINDOW: Quá cũ, nằm ngoài lề trái cửa sổ 64 gói"` và bị hủy sạch 100%! Kẻ tấn công chỉ tốn duy nhất 1 gói tin rác không cần biết khóa đã làm tê liệt hoàn toàn đường hầm VPN.

Để triệt tiêu lỗ hổng này theo đúng tinh thần của RFC 4303 Section 3.4.3, chúng tôi tách lớp `AntiReplayWindow` thành hai pha riêng biệt là `pre_check(seq)` (chỉ đọc trạng thái để lọc sớm gói trùng mà không tốn CPU tính mật mã) và `commit(seq)` (chỉ cập nhật `max_seq` và `bitmap` **sau khi** chữ ký ICV hoặc thẻ AEAD đã xác thực thành công 100%):

```python
class AntiReplayWindow:
    def __init__(self, window_size: int = 64):
        self.window_size = window_size
        self.max_seq = 0
        self.bitmap = 0

    def pre_check(self, seq: int) -> Tuple[bool, str]:
        """Bước 1: Chỉ đọc kiểm tra Sequence Number TRƯỚC KHI xác thực ICV (Không sửa bitmap)."""
        if seq <= 0:
            return False, "REJECT_ZERO_SEQ: Sequence number không hợp lệ (<= 0)"
        if self.max_seq == 0 or seq > self.max_seq:
            return True, f"ACCEPT_NEW (seq={seq})"
        diff = self.max_seq - seq
        if diff >= self.window_size:
            return False, f"DROP_OUTSIDE_WINDOW (seq={seq}, max={self.max_seq})"
        if (self.bitmap & (1 << diff)) != 0:
            return False, f"DROP_DUPLICATE_REPLAY: Seq={seq} đã được xử lý trước đó"
        return True, f"ACCEPT_OUT_OF_ORDER (seq={seq}, diff={diff})"

    def commit(self, seq: int) -> Tuple[bool, str]:
        """Bước 2: Chính thức dịch bit và cập nhật max_seq SAU KHI ICV/AEAD đã khớp 100%."""
        ok, msg = self.pre_check(seq)
        if not ok:
            return False, msg
        if self.max_seq == 0:
            self.max_seq = seq
            self.bitmap = 1
        elif seq > self.max_seq:
            diff = seq - self.max_seq
            if diff < self.window_size:
                self.bitmap = ((self.bitmap << diff) | 1) & ((1 << self.window_size) - 1)
            else:
                self.bitmap = 1
            self.max_seq = seq
        else:
            diff = self.max_seq - seq
            self.bitmap |= (1 << diff)
        return True, msg
```

Chúng tôi đã viết riêng một bài unit test `test_anti_replay_window_prevents_poisoning_when_icv_fails()` trong `pipeline/tests/test_crypto_and_daemons.py` để tái hiện chính xác đòn tấn công sửa `poison_pkt[24:28] = (999999).to_bytes(4, "big")`. Kết quả chạy test xác nhận gói tin giả bị chặn ở bước `ICV_MISMATCH_DETECTED`, biến `receiver.anti_replay.max_seq` giữ nguyên ở `1`, và gói tin hợp lệ số `2` ngay sau đó được giải mã bình thường.

![Hình 3.2: Trạng thái cửa sổ trượt 64-bit sau khi nhận seq 1, 3, 5 và phản ứng với gói phát lại](../artifacts/figures/fig_antireplay.png)

## 3.3 Các vấn đề kỹ thuật phát sinh trong quá trình lập trình và cách xử lý

Trong quá trình phát triển và tích hợp 5 tầng của SecTunnel trên môi trường Windows với Python 3.12, nhóm đã trực tiếp gặp và xử lý 4 lỗi kỹ thuật thực tế:

1. **Lỗi không khớp định dạng UUID có dấu gạch ngang và không gạch ngang trong câu lệnh Raw SQL trên SQLite:**
   Để đảm bảo việc chốt trạng thái Child SA mới và tăng bộ đếm `rekey_count` diễn ra nguyên tử (atomic), nhóm dùng chung câu lệnh `FINALIZE_CHILD_SA_SQL` bằng `sqlalchemy.text()` giữa `backend/app/db/repo.py` và `pipeline/daemons/ike_negotiator/handler.py`. Khi chạy bài test `test_rekey_and_close_tunnel_lifecycle()`, lệnh `UPDATE tunnels SET ... WHERE id = :tunnel_id` chạy xong không báo lỗi nhưng cột `rekey_count` trong DB vẫn bằng `0` (`0 rows affected`). Khi bật log SQL lên kiểm tra, nhóm phát hiện kiểu `Mapped[UUID]` của SQLAlchemy 2.0 khi lưu xuống backend SQLite được chuyển thành chuỗi hex 32 ký tự **không có dấu gạch ngang** (`tun.id.hex`, ví dụ `'aaaaaaaaabbbbccccdddd000000000001'`), trong khi nếu truyền tham số `:tunnel_id` bằng `str(tun.id)` vào câu lệnh `text()` thô, SQLite sẽ so sánh với chuỗi 36 ký tự có dấu gạch ngang nên điều kiện `WHERE` không khớp! Nhóm đã xử lý triệt để bằng cách truyền `tun.id.hex if db.bind.dialect.name == "sqlite" else tun.id`, giúp cả SQLite lẫn PostgreSQL đều cập nhật chuẩn xác 100%.
2. **Xung đột tên module `app` giữa `backend/app/` và `infra/app.py` khi khởi chạy máy chủ `uvicorn`:**
   Trong cấu trúc repo kiểu SyncStream, thư mục `backend/` chứa gói ứng dụng FastAPI mang tên `app` (`backend/app/main.py`), đồng thời thư mục `infra/` cũng có file điểm vào `infra/app.py` để synth 5 stack hạ tầng. Khi viết script khởi chạy máy chủ Web Demo `start_web_demo.py`, ban đầu nhóm chèn `os.path.join(ROOT_DIR, "infra")` vào vị trí `sys.path.insert(0, ...)` sau `backend`. Hệ quả là `infra` bị đẩy lên đầu danh sách `sys.path[0]`, khiến câu lệnh `from app.main import app` nạp nhầm file `infra/app.py` và văng lỗi `ModuleNotFoundError: No module named 'app.main'; 'app' is not a package`. Nhóm đã chuẩn hóa lại thứ tự nạp trong `start_web_demo.py` sao cho `os.path.join(ROOT_DIR, "backend")` luôn được chèn sau cùng vào `sys.path.insert(0, ...)`, tức luôn giữ vị trí ưu tiên số 0.
3. **Lỗi ký tự `&` trong lệnh `title` của file Windows Batch (`.bat`):**
   Khi viết file `mo_web_demo_chuyen_sau.bat` với dòng `title SECTUNNEL v1.1 - WEB DEMO MAT MA & BAO MAT MANG IPSEC`, trình thông dịch `cmd.exe` của Windows coi ký tự `&` không được escape là toán tử nối hai câu lệnh độc lập, dẫn đến việc nó cố tìm và thực thi một chương trình tên là `BAO` và báo lỗi `'BAO' is not recognized as an internal or external command`. Nhóm đã thay thế toàn bộ ký tự `&` trong các file `.bat` bằng chữ `VA`.
4. **Đánh giá hằng số thời gian khởi tạo `dataclass` của `Settings` trong kiểm thử E2E:**
   Ở bước kiểm thử số 04 trong `scripts/e2e_dev.py` (`"04. header debug bị bỏ qua khi DEBUG_AUTH=0 -> 401"`), khi chạy đơn lẻ file `e2e_dev.py` thì đạt `PASS`, nhưng khi chạy nối tiếp ngay sau Thực nghiệm E3 trong cùng một tiến trình Python (`run_master_demo.py --auto`), bước 04 lại trả về `200` thay vì `401`. Nguyên nhân là trong `backend/app/db/config.py`, ban đầu thuộc tính `debug_auth: bool = os.environ.get("DEBUG_AUTH", "1") == "1"` được gán làm giá trị mặc định ngay tại thời điểm định nghĩa class (class definition time). Khi Thực nghiệm E3 được import trước với `DEBUG_AUTH="1"`, giá trị mặc định của class `Settings` đã bị khóa cứng là `True`, nên dù sau đó `e2e_dev.py` có đổi `os.environ["DEBUG_AUTH"] = "0"` thì `Settings()` vẫn trả về `True`. Nhóm đã chuyển việc đọc `os.environ.get()` vào bên trong thân hàm `get_settings()` để đọc biến môi trường động theo từng request, giúp toàn bộ 38/38 bước E2E chạy đúng trong mọi kịch bản.
