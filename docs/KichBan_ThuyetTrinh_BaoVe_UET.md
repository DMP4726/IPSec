# Kịch bản Thuyết trình Bảo vệ Đồ án & Bộ Câu hỏi Phản biện Hội đồng UET - ĐHQGHN

> **Học phần:** Mật mã và An toàn thông tin — Khoa Công nghệ Thông tin, Trường Đại học Công nghệ, ĐHQGHN (UET-VNU)
> **Đề tài:** Nghiên cứu, Thiết kế và Triển khai Nền tảng Mật mã & Bảo mật Mạng IPSec Đa tầng (**SecTunnel v1.1**)
> **File Slide PowerPoint:** [`Slide_BaoVe_DoAn_IPSec_UET.pptx`](../Slide_BaoVe_DoAn_IPSec_UET.pptx) (20 Slides)
> **Web Slide Deck Trình chiếu Trực tiếp:** `http://127.0.0.1:8000/slides` (hoặc mở trực tiếp [`web_demo/slides_uet.html`](../web_demo/slides_uet.html))
> **Sân chơi Demo Mật mã 60FPS:** `http://127.0.0.1:8000/`

---

## PHẦN 1: KỊCH BẢN LỜI DẪN THUYẾT TRÌNH TỪNG SLIDE (10 – 12 PHÚT)

### Slide 01 — Trang bìa & Tổng quan Quy mô Đồ án (40 giây)
- *"Kính chào thầy/cô trong hội đồng chấm đồ án học phần Mật mã và An toàn thông tin. Hôm nay em xin trình bày đề tài: Nghiên cứu, thiết kế và triển khai nền tảng mật mã và bảo mật mạng IPSec đa tầng SecTunnel v1.1."*
- *"Khác với các bài lab chỉ dừng ở việc cấu hình lệnh trên phần mềm mô phỏng, đồ án của em xây dựng trọn vẹn một hệ thống phần mềm 5 tầng từ lõi toán học mật mã mức bit/byte theo đúng các chuẩn IETF RFC 4301, 4302, 4303, 7296, cho tới hệ thống Daemons, REST API, 5 Stack hạ tầng IaC biên dịch ra 5 hãng VPN lớn và bộ kiểm thử tự động đạt 38/38 tiêu chí E2E và 34/34 Unit Tests."*

### Slide 02 — Đặt vấn đề & 3 Bài toán Kỹ thuật Trọng tâm (45 giây)
- *"Xuất phát điểm của đề tài là 4 lỗ hổng cốt tử của giao thức IPv4 nguyên bản (RFC 791): không mã hóa, checksum 16-bit không chống được sửa đổi chủ đích, dễ bị giả mạo IP nguồn và không chống được tấn công phát lại (Replay Attack)."*
- *"Để giải quyết khoảng cách giữa công thức toán học trên lớp và cách hệ thống mạng vận hành thực tế, em đặt ra 3 bài toán thực nghiệm định lượng E1, E2, E3: (E1) Đo đạc và chứng minh ưu thế của mật mã xác thực 1 lượt AEAD so với CBC+HMAC truyền thống; (E2) Giải quyết bài toán xoay khóa không rớt gói Make-before-Break Rekey và tự phục hồi lỗi DPD; (E3) Phòng thủ tuyệt đối trước 7 kịch bản tấn công mạng và mật mã."*

### Slide 03 — Cơ sở Lý thuyết Toán học Mật mã Áp dụng (60 giây)
- *"Về toán học mật mã, ở pha trao đổi khóa IKE_SA_INIT, hệ thống triển khai cả nhóm số nguyên tố an toàn 2048-bit MODP Group 14 (RFC 3526) với phép lũy thừa modulo $g^{ab} \bmod p$, có kiểm tra điều kiện $1 < KE < p-1$ để chống tấn công nhóm con nhỏ (Small Subgroup Attack), lẫn nhóm đường cong Elliptic ECDH Group 19 (NIST P-256) và Group 20 (P-384)."*
- *"Từ khóa chung $K$, hệ thống tính hạt giống `SKEYSEED = prf(Ni | Nr, K)` bằng HMAC-SHA256 và dùng hàm đệ quy `prf+` mở rộng ra 224 bytes, tách thành 7 khóa 256-bit độc lập: `SK_d` để sinh khóa mã hóa dữ liệu, `SK_ai/ar` để xác thực gói IKE, `SK_ei/er` để mã hóa gói IKE và `SK_pi/pr` để ký xác thực danh tính."*

### Slide 04 — Phân tích Baseline & Đối chiếu Hệ thống Đề xuất (45 giây)
- *"Bảng trên Slide 4 đối chiếu hệ thống đề xuất của em với 2 Baseline: (1) IPv4/Static Lab và (2) Legacy IPSec dùng IKEv1 + AES-CBC."*
- *"Hệ thống SecTunnel v1.1 vượt trội ở cả 8 tiêu chí: rút gọn bắt tay từ 9 gói (IKEv1) xuống 4 gói (IKEv2 hoàn tất trong 26.68 ms), khắc phục triệt để lỗi lộ băm PSK của IKEv1 Aggressive Mode bằng bọc mã hóa `SK{...}` và chứng chỉ số X.509v3 ECDSA, nâng thông lượng từ 95.2 MB/s (AES-CBC) lên 656.84 MB/s (AES-256-GCM) và tách 2 pha kiểm tra cửa sổ trượt 64-bit."*

### Slide 05 & Slide 06 — Kiến trúc 5 Tầng & Hợp đồng 3 Cột Trạng thái (60 giây)
- *"Kiến trúc mã nguồn được tổ chức thành 5 tầng tách biệt: `infra/`, `backend/`, `pipeline/daemons/`, `pipeline/crypto_core/` và `web_demo/`."*
- *"Điểm thiết kế quan trọng ở Slide 6 là mỗi đường hầm được quản lý bởi 3 cột trạng thái độc lập: `ike_status`, `child_sa_status` và `audit_status`. Nhờ tách 3 cột này và dùng chung câu lệnh SQL nguyên tử `FINALIZE_CHILD_SA_SQL`, khi đường hầm đang xoay khóa (`REKEYING`) hoặc vừa chặn một đòn tấn công (`MITIGATED`), hệ thống không bao giờ bị ghi đè mất trạng thái của kênh IKE."*

### Slide 07 đến Slide 10 — Đi sâu 4 Module Lõi Mật mã (2 phút)
- **Slide 07 (IKEv2 Wire Codec & X.509 PKI):** *"Em đã cài đặt bộ đóng gói nhị phân mức byte cho Header 28-byte của IKEv2 và `SK Payload #46`, tích hợp cơ quan cấp phát chứng chỉ gốc nội bộ `SecTunnel Root CA` để ký và thẩm tra chứng chỉ X.509v3 cho từng Gateway."*
- **Slide 08 (ESP Engine & Quy trình 4 bước giải mã):** *"Ở chiều nhận gói ESP, hệ thống tuân thủ nghiêm ngặt thứ tự: (1) Tra cứu SAD -> (2) `pre_check` Anti-Replay -> (3) Kiểm tra chữ ký ICV bằng thời gian hằng số `hmac.compare_digest` hoặc GCM Tag -> (4) Chỉ khi ICV khớp 100% mới `commit` vào Bitmap và giải mã."*
- **Slide 09 (AH Zero-Mutable, NAT-T 4500 & ESN 64-bit):** *"Đối với giao thức AH (Protocol 51), hàm `_zero_mutable_ipv4_header()` tự động đặt 5 trường khả biến (`ToS`, `Flags`, `FragOffset`, `TTL`, `Checksum`) về `0x00` trước khi tính HMAC, giúp gói tin đi qua nhiều Router bị giảm TTL vẫn xác thực thành công. Đồng thời hỗ trợ bọc `ESP-in-UDP 4500` xuyên NAT và số thứ tự mở rộng 64-bit ESN."*
- **Slide 10 (Chống đầu độc cửa sổ Anti-Replay 64-bit):** *"Slide 10 giải thích tại sao phải tách `pre_check(seq)` và `commit(seq)`: Nếu cập nhật cửa sổ trước khi kiểm tra ICV, kẻ tấn công chỉ cần sửa `Seq = 999.999` trên 1 gói giả là đẩy trượt cửa sổ, làm rớt toàn bộ gói thật của người dùng. Kiến trúc của em chặn đứng hoàn toàn lỗ hổng Window Poisoning DoS này."*

### Slide 11 đến Slide 13 — Daemons, 5 Stack IaC & Control Plane API (1.5 phút)
- *"Slide 11, 12, 13 trình bày bộ phân loại SPD 5-tuple (`PROTECT`, `BYPASS`, `DISCARD`), tiến trình `RekeyAndDPDReconciler`, 5 Stack hạ tầng IaC tự động biên dịch ra cấu hình của 5 hãng (Cisco IOS-XE, Juniper JunOS, Fortinet FortiOS, StrongSwan, Linux XFRM), cùng tính năng tìm kiếm tiếng Việt không dấu và trợ lý `Ask the Security Advisor` có trích dẫn nguồn."*

### Slide 14 đến Slide 17 — Số liệu Thực nghiệm Định lượng E1, E2, E3 & 38 E2E Checks (2 phút)
- **Slide 14 (Thực nghiệm E1):** *"Số liệu đo thực tế trên máy: Ở gói chuẩn WAN 1420B, `AES-256-GCM` đạt 78.65 MB/s (trễ 17.22 us), nhanh gấp 2.02 lần `AES-256-CBC+SHA256` (38.97 MB/s, trễ 34.75 us). Ở gói Jumbo 9000B, `AES-256-GCM` đạt 656.84 MB/s (5.51 Gbps), nhanh gấp 6.90 lần `CBC+HMAC` và tiết kiệm 12 bytes overhead mỗi gói. Khi bắn Burst 5.000 gói liên tục, hệ thống nhận đủ 5.000/5.000 gói với tốc độ 34.121 PPS."*
- **Slide 15 (Thực nghiệm E2):** *"Khi xoay khóa Make-before-Break Rekey ngay tại gói thứ 100 trong luồng 200 gói, cả 200/200 gói đều tới đích an toàn (0% packet loss). Cửa sổ 64-bit nhận đủ 10/10 gói đến xáo trộn thứ tự, và Reconciler tự động sửa lỗi kẹt `INIT_DONE` cũng như thu hồi SA khi mất DPD quá 30 giây."*
- **Slide 16 & 17 (Thực nghiệm E3 & 38 E2E Checks):** *"Tất cả 7 kịch bản tấn công trong E3 đều bị chặn đứng 100%, đồng thời chứng minh IKEv1 Aggressive Mode lộ băm PSK bị bẻ khóa từ điển trong 0.011 ms. Toàn bộ 38/38 tiêu chí E2E và 34/34 Unit Tests đều PASS."*

### Slide 18 đến Slide 20 — Trình diễn Live Demo & Kết luận Hậu lượng tử (3 phút)
- Chuyển sang tab trình duyệt `http://127.0.0.1:8000/` thực hiện 5 bước Demo trực tiếp theo Slide 19 và kết thúc ở Slide 20 với định hướng lai ghép hậu lượng tử **ML-KEM (CRYSTALS-Kyber) theo RFC 9370**.

---

## PHẦN 2: BỘ CÂU HỎI PHẢN BIỆN HỘI ĐỒNG UET THƯỜNG HỎI & CÂU TRẢ LỜI MẪU

1. **Câu hỏi 1:** *"Tại sao trong giao thức AH (RFC 4302) em phải đặt các trường `TTL`, `ToS`, `Flags/Fragment Offset` và `Header Checksum` về `0` khi tính ICV, và tại sao AH lại không đi qua được thiết bị NAT?"*
   - **Trả lời:** Vì các trường đó là **Mutable Fields** (trường khả biến): mỗi Router trung gian trên Internet khi chuyển tiếp gói tin đều giảm `TTL` đi 1 và tính lại `Header Checksum`. Nếu không zero hóa chúng khi ký và khi kiểm tra, chữ ký HMAC sẽ luôn bị lệch ở đầu nhận. Còn các trường bất biến (**Immutable Fields**) như `Source IP` và `Destination IP` được giữ nguyên trong HMAC của AH; chính vì AH ký trực tiếp lên `Source IP` nên khi đi qua thiết bị NAT (vốn sửa `Source IP` nội bộ thành IP công cộng), chữ ký AH sẽ bị vỡ ngay lập tức. Đó là lý do trong thực tế doanh nghiệp dùng **ESP kết hợp NAT-Traversal (bọc UDP cổng 4500 theo RFC 3948)**.

2. **Câu hỏi 2:** *"Hãy giải thích rõ lỗ hổng Anti-Replay Window Poisoning DoS mà em nhắc tới ở Thực nghiệm E3-02?"*
   - **Trả lời:** Theo chuẩn RFC 4303 mục 3.4.3, cửa sổ trượt Anti-Replay 64-bit chỉ được phép cập nhật đỉnh cửa sổ `max_seq` và `bitmap` **sau khi** gói tin đã vượt qua bước xác thực chữ ký ICV/AEAD Tag. Nếu lập trình viên gộp bước kiểm tra và cập nhật bitmap làm một và gọi trước khi kiểm tra ICV, kẻ tấn công chỉ cần bắt 1 gói ESP trên đường truyền, sửa trường `Sequence Number` (không được mã hóa) thành một số cực lớn như `999.999` rồi gửi tới Gateway. Nếu cập nhật sớm, `max_seq` sẽ nhảy lên `999.999` trước khi bước kiểm tra ICV phát hiện gói bị sửa. Khi đó mọi gói tin thật của người dùng có `Seq = 10, 11, 12...` sẽ bị coi là cũ hơn lề trái cửa sổ (`999.999 - 64`) và bị hủy toàn bộ! Trong `pipeline/crypto_core/esp_ah_engine.py`, em tách thành `pre_check(seq)` (chỉ đọc) trước bước kiểm tra ICV và `commit(seq)` (ghi bitmap) sau bước kiểm tra ICV nên triệt tiêu 100% đòn tấn công này.

3. **Câu hỏi 3:** *"Tại sao ở Thực nghiệm E1, thuật toán `AES-256-GCM` lại vừa có Overhead nhỏ hơn (+56B so với +68B), vừa nhanh gấp tới 6.9 lần so với `AES-256-CBC + HMAC-SHA256`?"*
   - **Trả lời:** Có 2 nguyên nhân toán học và kiến trúc phần cứng:
     - **Về Overhead (+56B vs +68B):** `AES-CBC` yêu cầu khối mã hóa 16 bytes (nên Padding phải căn chỉnh theo bội số 16-byte) và phải gửi kèm `Initialization Vector (IV)` dài đủ 16 bytes trên mỗi gói tin. Trong khi đó `AES-GCM` bản chất là mã hóa dòng (`AES-CTR`) nên chỉ cần căn chỉnh Padding theo biên 4-byte của ESP Trailer, và `Explicit IV` gửi trên đường dây chỉ dài 8 bytes (ghép với 4 bytes `Salt` lấy từ lúc bắt tay IKEv2 để tạo thành Nonce 12 bytes).
     - **Về Tốc độ (5.51 Gbps vs 0.80 Gbps):** `AES-CBC + HMAC-SHA256` phải duyệt bộ nhớ 2 lượt độc lập, trong đó chiều mã hóa của CBC bị phụ thuộc dây chuyền tuần tự ($C_i = E_K(P_i \oplus C_{i-1})$) không song song hóa được. Ngược lại, `AES-GCM` mã hóa các khối Counter hoàn toàn song song bằng tập lệnh phần cứng `AES-NI` và tính thẻ xác thực `GHASH` bằng tập lệnh nhân không nhớ `PCLMULQDQ` ngay trong cùng 1 lượt đọc dữ liệu.
