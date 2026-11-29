# SecTunnel (IPSec) — Đặc tả yêu cầu phần mềm (SRS)

Nov 28, 2026 · @sectunnel-team

SecTunnel là nền tảng mô phỏng, điều phối và kiểm nghiệm giao thức bảo mật **IPSec (Internet Protocol Security — RFC 4301, RFC 4302, RFC 4303, RFC 7296, RFC 3948)** dành cho học phần **Mật mã và An toàn thông tin**. Hệ thống biến các khái niệm toán học mật mã và kiến trúc bảo mật Tầng Mạng (Layer 3 OSI) thành một hệ thống phần mềm hoàn chỉnh: tự động đàm phán khóa **IKEv2** bằng toán học Diffie-Hellman 2048-bit và hàm dẫn xuất `prf+`, tra cứu chính sách **SPD (Security Policy Database)**, đóng gói/giải mã lưu lượng **ESP/AH** ở mức từng bit/byte, chống tấn công phát lại bằng cửa sổ trượt **Anti-Replay 64-bit**, tự động thay khóa định kỳ (**Rekey & DPD Reconciler**), kết xuất file **Wireshark PCAP** chuẩn và biên dịch cấu hình đa nhà cung cấp. **Phiên bản 1.1**: tách bạch 3 cột trạng thái SA độc lập, bổ sung AEAD (`AES-256-GCM`, `ChaCha20-Poly1305`), NAT-Traversal (`ESP-in-UDP 4500`) và bộ 3 thực nghiệm mật mã E1–E3. Kiến trúc triển khai chi tiết xem tại [IPSec — Kiến trúc mật mã và bảo mật mạng](IPSec%20—%20Kiến%20trúc%20mật%20mã%20và%20bảo%20mật%20mạng.md).

## 1. Đặt vấn đề

Giao thức IPv4 nguyên bản (RFC 791) được thiết kế từ thập niên 1980 với mục tiêu duy nhất là định tuyến gói tin hiệu quả, hoàn toàn thiếu vắng các cơ chế bảo mật nội tại: dữ liệu truyền ở dạng văn bản rõ (Cleartext) dễ dàng bị nghe lén (Sniffing), địa chỉ IP nguồn có thể bị giả mạo (IP Spoofing), nội dung gói tin có thể bị sửa đổi trên đường truyền (Bit-Flipping / Tampering), và kẻ tấn công có thể bắt rồi phát lại các gói tin hợp lệ (Replay Attack).

Khi học và triển khai IPSec trong môn **Mật mã và An toàn thông tin**, sinh viên và kỹ sư thường gặp khoảng cách lớn giữa lý thuyết mật mã (công thức Diffie-Hellman $K = g^{ab} \bmod p$, cấu trúc khối AES-CBC/GCM, hàm băm HMAC-SHA256) và cách hệ điều hành/router vận hành thực tế (SPD, SAD, SPI, IKEv2 State Machine, PMTU Blackhole).

SecTunnel giải quyết trọn vẹn bài toán này bằng một kiến trúc 3 tầng (Control Plane API, Cryptographic Pipeline Daemons, và Interactive Web Visualizer / Multi-Vendor Infra). Ngoài các yêu cầu chức năng cốt lõi, nhóm đặt **ba bài toán kỹ thuật mật mã và độ tin cậy mạng** làm trọng tâm chứng minh bằng thực nghiệm (mục 8):

- **Hiệu năng mật mã và chi phí đóng gói (Overhead & Throughput — Thực nghiệm E1).** Khi lưu lượng mạng tăng đột biến ở nhiều kích thước gói tin (từ gói VoIP 64B, gói ICMP/DNS 512B, gói chuẩn WAN IPsec 1420B đến Jumbo Frame 9000B), việc mã hóa 2 lượt truyền thống (`AES-CBC + HMAC-SHA256`) tạo nútắt cổ chai CPU so với mật mã xác thực 1 lượt (`AES-256-GCM` AEAD và `ChaCha20-Poly1305`). Hệ thống phải đo đạc chính xác thông lượng (MB/s, Gbps), độ trễ ($\mu s$/gói) và tỷ lệ byte overhead của từng chế độ (`Transport Mode`, `Tunnel Mode`, `NAT-T UDP 4500`).
- **Tự động duy trì đường hầm, chống mất đồng bộ SA và phục hồi lỗi (Fault Tolerance & Reconciler — Thực nghiệm E2).** Gói tin IKE có thể đến trùng, đến sai thứ tự, hoặc bị rớt trên mạng WAN; khóa phiên Child SA có giới hạn vòng đời (Lifetime theo giây hoặc số byte) cần thay khóa không gián đoạn (Make-before-Break Rekey); hoặc Gateway đối tác bị sập đột ngột (Blackhole Peer). Hệ thống phải có `rekey-reconciler` và `dpd-monitor` tự động phát hiện và khôi phục mà không làm rò rỉ gói tin dạng rõ.
- **Đảm bảo 4 trụ cột an ninh mật mã & Zero-Trust SPD trước 7 kịch bản tấn công (Cryptographic Security — Thực nghiệm E3).** Hệ thống phải chặn đứng 100% các đòn tấn công: Phát lại gói tin (Replay Attack trong/ngoài cửa sổ trượt 64-bit), Đảo bit Ciphertext/Header/ICV (Tampering), Giả mạo IP Gateway & Chiếm đoạt SPI (Spoofing), Tấn công cạn kiệt tài nguyên IKEv2 Half-Open Flood (bằng Stateless Cookie Challenge), Bẻ khóa từ điển IKEv1 Aggressive Mode PSK, Hố đen phân mảnh MTU, và Rò rỉ lưu lượng ngoài bộ chọn SPD (Unprotected Traffic Leakage).

## 2. Mô tả tổng quan

SecTunnel gồm bốn thành phần tích hợp chặt chẽ:
1. **Control Plane API & Database (`backend/`):** Quản lý danh sách Gateway Peers, Cơ sở dữ liệu Chính sách Bảo mật (SPD), Cơ sở dữ liệu Liên kết Bảo mật (SAD), lịch sử bắt tay IKEv2, Sandbox đóng gói/giải mã gói tin trực tiếp và Nhật ký Kiểm toán An ninh (Security Audit Logs).
2. **Cryptographic Pipeline & Daemons (`pipeline/`):** Thực thi toán học trao đổi khóa IKEv2, dẫn xuất cây khóa `SKEYSEED -> {SK_d, SK_ai, SK_ar, SK_ei, SK_er, SK_pi, SK_pr}`, đóng gói/bóc tách gói tin IPv4/ICMP/UDP/ESP/AH, kiểm tra Anti-Replay Window, xuất file `.pcap` chuẩn libpcap và chạy tiến trình đối soát `rekey-reconciler`.
3. **Infrastructure as Code & Multi-Vendor Compiler (`infra/`):** Định nghĩa 5 stack hạ tầng bảo mật mạng và biên dịch chính sách thống nhất ra cấu hình thực tế của 5 nền tảng: Cisco IOS-XE VTI, Juniper JunOS, Fortinet FortiOS, StrongSwan `swanctl.conf` và Linux Kernel Native `ip xfrm`.
4. **Interactive Web Dashboard & Packet Dissector (`frontend/`):** Giao diện trực quan hóa sơ đồ mạng, luồng bắt tay IKEv2, trình soi gói tin 3-pane kiểu Wireshark và bảng điều khiển bắn gói tin/tấn công thời gian thực.

### 2.1 Tác nhân

| Tác nhân | Hành động chính |
| --- | --- |
| Quản trị viên Bảo mật (`admin` / `teacher`) | Khởi tạo VPN Topology, cấu hình chính sách SPD (`PROTECT`, `BYPASS`, `DISCARD`), kích hoạt bắt tay IKEv2, ép Rekey/Flush SAD, xuất cấu hình Multi-Vendor và file PCAP |
| Chuyên viên Kiểm toán / Sinh viên (`auditor` / `student`) | Quan sát trạng thái đường hầm, gửi gói tin thử nghiệm (ICMP Ping, DNS, TCP), chạy các kịch bản mô phỏng tấn công (Replay, Bit-Flipping, Spoofing, DoS Cookie), soi cấu trúc byte gói tin ESP/AH nhưng không được xem raw secret keys hay xóa chính sách SPD |
| Tiến trình Đối soát (`rekey-reconciler` & `dpd-monitor`) | Tác nhân tự động chạy nền định kỳ: kiểm tra hạn sử dụng (Soft/Hard Lifetime) của IKE SA và Child SA để xoay khóa mới (Rekey), gửi gói thăm dò DPD `INFORMATIONAL`, thu hồi SA mồ côi và đồng bộ trạng thái |
| Lõi Đóng gói Mật mã (`esp-processor` & `ah-processor`) | Tác nhân Data Plane: tra cứu SPD cho mỗi gói tin đi ra, đóng gói ESP/AH, kiểm tra Anti-Replay Window và xác thực ICV cho mỗi gói tin đi vào |

### 2.2 Ràng buộc

- **Chuẩn giao thức bắt buộc:** Tuân thủ nghiêm ngặt cấu trúc byte và thuật toán của IETF RFC 4301 (Kiến trúc IPSec), RFC 4302 (AH), RFC 4303 (ESP), RFC 7296 (IKEv2), RFC 3526 (DH MODP Group 14 2048-bit), RFC 4106 (AES-GCM-ESP), RFC 7634 (ChaCha20-Poly1305) và RFC 3948 (NAT-T UDP Encapsulation).
- **Tính xác thực của mật mã:** Mọi phép mã hóa (`AES-256-CBC`, `AES-256-GCM`, `ChaCha20-Poly1305`) và xác thực (`HMAC-SHA256-128`, `Poly1305`, `GHASH`) phải là mật mã thực thi thật bằng thư viện chuẩn `cryptography` và `hmac`/`hashlib` của Python 3.12, tạo ra bản mã và file nhị phân `.pcap` mà phần mềm **Wireshark** đọc và giải mã được.
- **Không phụ thuộc hạ tầng trả phí khi chấm bài:** Toàn bộ hệ thống (Backend FastAPI, SQLite/PostgreSQL, Pipeline Daemons, Infra Synth, Web UI và bộ kiểm thử E1–E3) phải chạy độc lập 100% trên máy cục bộ hoặc CI container mà không cần kết nối dịch vụ đám mây bên ngoài.

### 2.3 Giả định

- Sơ đồ mạng mặc định mô phỏng kết nối Site-to-Site VPN giữa Trụ sở chính **LAN A (`192.168.1.0/24`, Gateway R1 WAN `203.0.113.1`)** và Chi nhánh **LAN B (`192.168.2.0/24`, Gateway R2 WAN `203.0.113.6`)**, cùng các dịch vụ Internet công cộng ngoài phạm vi VPN (`8.8.8.8`, `1.1.1.1`).
- Khóa Pre-Shared Key (PSK) hoặc chứng chỉ RSA/ECDSA được cấu hình sẵn trên hai đầu Gateway thông qua `CryptoPKIStack`.
- Khi đường hầm gặp thiết bị NAT ở giữa, hệ thống tự động phát hiện qua payload `NAT_DETECTION_SOURCE_IP` / `NAT_DETECTION_DESTINATION_IP` trong bước `IKE_SA_INIT` và chuyển sang bọc ESP trong UDP cổng `4500` (RFC 3948).

## 3. Yêu cầu chức năng

SecTunnel v1.1 có **16 yêu cầu chức năng: 14 Must, 1 Should, 1 Could**. 14 yêu cầu Must tạo thành nền tảng cốt lõi bắt buộc vượt qua 100% kiểm thử tự động.

| Mã | Nhóm | Yêu cầu | Ưu tiên |
| --- | --- | --- | --- |
| FR-01 | Phân quyền | Xác thực vai trò người dùng (`admin`/`teacher` và `auditor`/`student`); kiểm soát quyền tạo/xóa chính sách SPD và ẩn khóa mật mã thô đối với vai trò kiểm toán/sinh viên | Must |
| FR-02 | Chính sách SPD | Quản trị viên tạo, xem và sắp xếp thứ tự ưu tiên các luật trong **SPD (Security Policy Database)** với bộ chọn 5-tuple (`src_subnet`, `dst_subnet`, `protocol`, `src_port`, `dst_port`) và hành động (`PROTECT`, `BYPASS`, `DISCARD`) | Must |
| FR-03 | Phân loại lưu lượng | Bộ phân loại gói tin (`SPD Classifier`) tự động đối chiếu mọi gói tin IPv4 đi qua Gateway với bảng SPD: chỉ lưu lượng khớp luật `PROTECT` ("Interesting Traffic") mới được đưa vào đường hầm; lưu lượng khớp `BYPASS` đi thẳng dạng rõ; lưu lượng khớp `DISCARD` bị hủy ngay | Must |
| FR-04 | Bắt tay IKEv2 | Thực thi tiến trình bắt tay 4 gói tin **IKEv2 (RFC 7296)** gồm 2 gói `IKE_SA_INIT` và 2 gói `IKE_AUTH`, tính toán khóa chung Diffie-Hellman Group 14 (2048-bit MODP) và dẫn xuất đầy đủ 7 khóa con từ `SKEYSEED` bằng hàm `prf+` | Must |
| FR-05 | Chống DoS IKEv2 | Khi số lượng phiên IKE Half-Open vượt ngưỡng an toàn, Responder tự động kích hoạt cơ chế **Stateless Cookie Challenge (RFC 7296 mục 2.6)** bằng `HMAC-SHA256(Secret, IP_i | SPI_i | Ni)` trước khi cấp phát bộ nhớ và tính lũy thừa Diffie-Hellman | Must |
| FR-06 | Quản lý SAD | Khởi tạo và lưu trữ cặp **Inbound/Outbound Child SA** trong bảng **SAD (Security Association Database)** với `SPI` 32-bit duy nhất, thuật toán, khóa phiên, bộ đếm byte/gói, trạng thái Anti-Replay Bitmap và thời hạn Soft/Hard Lifetime | Must |
| FR-07 | Đóng gói ESP | Đóng gói và giải mã gói tin theo giao thức **ESP (IP Protocol 50 — RFC 4303)** ở cả 2 chế độ **Tunnel Mode** (bọc toàn bộ gói IP gốc + thêm Outer IP Header) và **Transport Mode** (giữ nguyên IP Header gốc, chỉ mã hóa payload L4), hỗ trợ `AES-256-CBC + HMAC-SHA256-128`, `AES-256-GCM` (AEAD) và `ChaCha20-Poly1305` | Must |
| FR-08 | Đóng gói AH | Đóng gói và xác thực gói tin theo giao thức **AH (IP Protocol 51 — RFC 4302)**, tự động zero hóa các trường khả biến (`ToS`, `Flags/FragOffset`, `TTL`, `Header Checksum`) của IPv4 Header khi tính và kiểm tra mã toàn vẹn ICV | Must |
| FR-09 | Xuyên thấu NAT | Hỗ trợ cơ chế **NAT-Traversal (NAT-T — RFC 3948)**: đóng gói khung ESP bên trong gói tin `UDP Port 4500` và phân biệt lưu lượng điều khiển IKEv2 qua 4 byte `Non-ESP Marker (0x00000000)` | Must |
| FR-10 | Chống phát lại | Thực thi thuật toán cửa sổ trượt **64-bit Anti-Replay Sliding Window (RFC 4303 mục 3.4.3)**: chấp nhận gói tin mới hoặc gói tin đến trễ hợp lệ trong phạm vi cửa sổ $W=64$, chặn đứng 100% gói tin trùng lặp hoặc cũ hơn lề trái cửa sổ | Must |
| FR-11 | Kiểm tra toàn vẹn | Xác thực chữ ký **ICV (Integrity Check Value)** bằng `hmac.compare_digest` (hoặc AEAD Auth Tag) **trước khi** giải mã và trước khi cập nhật trạng thái Anti-Replay Bitmap; hủy ngay mọi gói tin bị đảo dù chỉ 1 bit | Must |
| FR-12 | Xuất & Soi PCAP | Ghi lại toàn bộ lưu lượng (cả gói ICMP/DNS rõ và gói ESP/AH/NAT-T đã bảo vệ) ra định dạng file nhị phân **`.pcap` chuẩn libpcap**, đồng thời cung cấp bộ giải mã cây giao thức `IPsecPcapDissector` (Layer 2 -> Layer 3 -> Layer 4 ESP/AH -> Inner Packet) | Must |
| FR-13 | Tìm kiếm & Kiểm toán | Ghi nhận mọi sự kiện đóng gói, giải mã và các đòn tấn công bị chặn vào bảng `security_audit_logs`; hỗ trợ tìm kiếm toàn văn (Full-text Search) theo mã sự kiện, SPI, IP nguồn/đích hoặc loại tấn công | Must |
| FR-14 | Đối soát & Rekey | Tiến trình `rekey-reconciler` và `dpd-monitor` tự động xoay khóa **Child SA Rekey (Make-before-Break)** khi chạm ngưỡng Soft Lifetime, thu hồi SA hết hạn Hard Lifetime, phát hiện Peer mất kết nối qua DPD và khôi phục trạng thái SA bị kẹt | Must |
| FR-15 | Trợ lý Phân tích Bảo mật | **Ask the Security Advisor:** Người dùng đặt câu hỏi tự nhiên về gói tin, lỗi bắt tay IKE, lỗ hổng cấu hình hoặc nhật ký tấn công của phiên; hệ thống truy xuất các bản ghi kiểm toán và thông số SA liên quan nhất kèm trích dẫn mốc thời gian/SPI chính xác | Should |
| FR-16 | Sinh cấu hình Đa hãng | Tự động biên dịch chính sách SPD và thông số IKEv2/ESP của đường hầm sang file cấu hình chuẩn của 5 nền tảng: **Cisco IOS-XE VTI**, **Juniper JunOS**, **Fortinet FortiOS**, **Linux StrongSwan (`swanctl.conf`)** và **Linux Kernel Native (`ip xfrm`)** | Could |

## 4. Yêu cầu phi chức năng

18 yêu cầu phi chức năng dưới đây đều được **kiểm chứng định lượng bằng script thực nghiệm tự động** (`test_e1_throughput.py`, `test_e2_fault_recovery.py`, `test_e3_security.py`, `e2e_dev.py`).

| Mã | Nhóm | Yêu cầu | Chỉ tiêu nghiệm thu | Cách kiểm chứng |
| --- | --- | --- | --- | --- |
| NFR-01 | Hiệu năng | Độ trễ đóng gói/giải mã gói đơn thấp | Trung bình $\le 150\,\mu\text{s}$/gói ở kích thước chuẩn WAN `1420 Bytes` với `AES-256-GCM` | Chạy `test_e1_throughput.py` trên 2.000 vòng lặp |
| NFR-02 | Hiệu năng | Thông lượng mã hóa AEAD vượt trội so với CBC+HMAC | `AES-256-GCM` đạt thông lượng $\ge 1.5\times$ so với `AES-256-CBC + HMAC-SHA256` ở gói `1420B` và `9000B` | So sánh bảng kết quả thực nghiệm E1 |
| NFR-03 | Hiệu năng | Tốc độ đàm phán IKEv2 + DH Group 14 | Toàn bộ bắt tay 4 gói `IKE_SA_INIT` + `IKE_AUTH` và dẫn xuất 7 khóa hoàn tất trong $\le 50\,\text{ms}$ | Đo thời gian thực thi trong `ike_negotiator` |
| NFR-04 | Mở rộng | Chịu tải luồng gói tin dồn dập (Burst Traffic — E1) | Xử lý liên tục 5.000 gói tin đa kích thước (`64B`..`9000B`) qua đường hầm mà không rớt gói hợp lệ nào (`0% packet loss`), bộ đếm byte/pkt khớp tuyệt đối | Script `test_e1_throughput.py` |
| NFR-05 | Mở rộng | Quản lý đồng thời nhiều đường hầm Site-to-Site | Hỗ trợ $\ge 20$ Child SA hoạt động song song với bảng tra cứu SAD theo chỉ mục băm `(SPI, Dst_IP)` độ phức tạp $O(1)$ | Unit test `pipeline/tests/test_crypto_and_daemons.py` |
| NFR-06 | Mở rộng | Tối ưu hóa Overhead đóng gói và chống phân mảnh | Tính toán chính xác độ tăng kích thước gói (`+54B`..`+73B` cho ESP Tunnel, `+8B` cho NAT-T) và cảnh báo `ICMP Type 3 Code 4 (DF=1)` kèm `TCP MSS Clamping 1360B` khi vượt Path MTU | Thực nghiệm E1 & Spike `s0.08` |
| NFR-07 | Mở rộng | Hiệu năng Control Plane REST API | Phản hồi các endpoint `/api/tunnels`, `/api/spd`, `/api/packets/simulate`, `/api/tunnels/{id}/status` với độ trễ $p95 \le 50\,\text{ms}$ | Bộ test `backend/tests/test_api.py` |
| NFR-08 | Chịu lỗi | Không làm mất gói tin khi xoay khóa (Zero-Downtime Rekey) | Khi `rekey-reconciler` tạo Child SA mới, cả SA cũ (`REKEYING`) và SA mới (`ACTIVE`) cùng nhận được gói tin trong cửa sổ chuyển giao trước khi SA cũ chuyển sang `EXPIRED` | Thực nghiệm E2 (`test_e2_fault_recovery.py`) |
| NFR-09 | Chịu lỗi | Tính lũy đẳng (Idempotency) trước sự kiện trùng/lệch thứ tự | Gửi trùng thông điệp `IKE_SA_INIT`, `IKE_AUTH` hoặc `CREATE_CHILD_SA` chỉ tạo đúng 1 SA; sự kiện cũ hơn mốc `state_updated_at` bị bỏ qua an toàn | Thực nghiệm E2(b) |
| NFR-10 | Chịu lỗi | Tự động phát hiện Peer chết (DPD) và đối soát SA kẹt | Khi Peer không phản hồi 3 gói `DPD R-U-THERE` liên tiếp hoặc SA quá hạn Hard Lifetime, `rekey-reconciler` tự động chuyển trạng thái về `DOWN`/`REKEYED` và khôi phục đường hầm | Thực nghiệm E2(c) |
| NFR-11 | Quan sát | Đồng bộ trạng thái 3 cột theo thời gian thực | API `/api/tunnels/{id}/status` trả về 3 cột trạng thái (`ike_status`, `child_sa_status`, `audit_status`) kèm thống kê gói tin/byte và trạng thái cửa sổ trượt 64-bit | Kiểm thử API & Giao diện Web |
| NFR-12 | Bảo mật | Chặn tuyệt đối 100% gói tin phát lại (Anti-Replay) | 100% gói tin có `seq = 0`, `seq` trùng lặp đã nhận, hoặc `seq` nằm bên trái cửa sổ trượt 64-bit đều bị hủy (`DROP_DUPLICATE_REPLAY` / `DROP_OUTSIDE_WINDOW`) | Thực nghiệm E3(a) |
| NFR-13 | Bảo mật | Chặn tuyệt đối 100% gói tin bị sửa đổi hoặc giả mạo SPI | 100% gói tin bị đảo 1 bit ở Ciphertext, ESP Header, ICV, cắt ngắn độ dài hoặc sai cặp `(SPI, Gateway_IP)` đều bị hủy trước khi giải mã | Thực nghiệm E3(b, c) |
| NFR-14 | Bảo mật | Phòng chống tấn công cạn kiệt tài nguyên IKEv2 & Lộ PSK | Chặn 100% botnet flood `IKE_SA_INIT` giả mạo IP nhờ Stateless Cookie; khóa PSK và danh tính `IDi`/`IDr` được mã hóa hoàn toàn trong `IKE_AUTH` (khắc phục triệt để lỗ hổng IKEv1 Aggressive Mode) | Thực nghiệm E3(d, e) |
| NFR-15 | Bảo mật | Thực thi nghiêm ngặt chính sách SPD (Zero-Trust Selector) | Mọi gói tin không khớp luật `PROTECT` trong SPD đều không được đi vào SA; phân tách rõ lưu lượng `PROTECT`, `BYPASS` và `DISCARD` | Thực nghiệm E3(f) |
| NFR-16 | Tương thích | File PCAP tương thích 100% với chuẩn Wireshark | File `.pcap` xuất ra có Global Header `0xa1b2c3d4`, khung Ethernet II (`0x0800`), IPv4 Header với Checksum RFC 1071 chính xác, đọc được trực tiếp bằng Wireshark và `IPsecPcapDissector` | Kiểm thử `e2e_dev.py` |
| NFR-17 | Vận hành | Hạ tầng định nghĩa bằng code (IaC) tái tạo được 100% | Chạy `python infra/app.py` tổng hợp (synth) trọn vẹn 5 stack JSON/YAML và 5 bộ cấu hình Multi-Vendor không lỗi, có unit test kiểm chứng | `pytest infra/tests -q` |
| NFR-18 | Chất lượng | Độ chính xác của Trợ lý Phân tích Bảo mật & Giải thích Gói tin | Mọi câu trả lời từ `/api/tunnels/{id}/ask` đều trích dẫn đúng ID sự kiện kiểm toán hoặc SPI có thật trong cơ sở dữ liệu; câu hỏi ngoài phạm vi trả về `grounded = false` | Kiểm thử `backend/tests/test_api.py` |

## 5. Luồng nghiệp vụ và giao thức chính

### 5.1 Thiết lập đường hầm IKEv2 (4 gói tin chuẩn RFC 7296)

1. **Khởi tạo chính sách:** Quản trị viên tạo đường hầm VPN (ví dụ `SiteA-to-SiteB`) và khai báo luật SPD `PROTECT` cho dải mạng `192.168.1.0/24 <-> 192.168.2.0/24`. Đường hầm khởi đầu ở trạng thái `ike_status = IDLE`, `child_sa_status = NONE`, `audit_status = CLEAN`.
2. **Bước 1 — `IKE_SA_INIT` (Gói 1 & 2):**
   - Khi có gói tin đầu tiên khớp SPD ("Interesting Traffic") hoặc quản trị viên bấm khởi tạo, Initiator (Router 1) sinh `SPI_I` (8 bytes), `Nonce_I` (32 bytes), khóa riêng Diffie-Hellman $a$ (256-bit) và tính khóa công khai $KE_i = g^a \bmod p$ (2048-bit MODP Group 14), gửi Gói 1: `HDR, SAi1, KEi, Ni, NAT_D`.
   - Nếu Responder (Router 2) đang bị quá tải Half-Open SA, Responder trả về `HDR, N(COOKIE)` bắt Initiator gửi lại Gói 1 kèm Cookie mà không tốn CPU tính toán DH.
   - Khi hợp lệ, Responder sinh `SPI_R`, `Nonce_R`, khóa riêng $b$, tính $KE_r = g^b \bmod p$ và trả về Gói 2: `HDR, SAr1, KEr, Nr, NAT_D`.
   - Cả hai bên tính khóa bí mật chung $K = (g^b)^a \bmod p = (g^a)^b \bmod p$, sau đó tính `SKEYSEED = prf(Ni | Nr, K)` và mở rộng bằng `prf+` thành 7 khóa độc lập: `SK_d` (dẫn xuất Child SA), `SK_ai`/`SK_ar` (xác thực IKE), `SK_ei`/`SK_er` (mã hóa IKE), `SK_pi`/`SK_pr` (xác thực danh tính). Trạng thái chuyển sang `ike_status = INIT_DONE`.
3. **Bước 2 — `IKE_AUTH` (Gói 3 & 4):**
   - Toàn bộ payload từ bước này được mã hóa bằng `SK_ei`/`SK_er` và bảo vệ toàn vẹn bằng `SK_ai`/`SK_ar`.
   - Initiator gửi Gói 3: `HDR, SK{IDi, AUTH, SAi2, TSi, TSr}` trong đó `AUTH = prf(prf(PSK, "Key Pad for IKEv2"), InitiatorSignedOctets)`.
   - Responder xác thực chữ ký `AUTH`, đối chiếu bộ chọn lưu lượng `TSi`/`TSr` với SPD, tạo cặp Child SA (Inbound `SPI_In` và Outbound `SPI_Out`), dẫn xuất khóa `KEYMAT = prf+(SK_d, Ni | Nr)` cho ESP/AH, rồi trả về Gói 4: `HDR, SK{IDr, AUTH, SAr2, TSi, TSr}`.
   - Khi hoàn tất, trạng thái chuyển sang `ike_status = ESTABLISHED`, `child_sa_status = ACTIVE`.

### 5.2 Xử lý gói tin Outbound & Inbound (Data Plane ESP / AH)

1. **Chiều đi (Outbound Encapsulation tại Gateway R1):**
   - Gói tin IP gốc (ví dụ `192.168.1.100 -> 192.168.2.100`, ICMP Echo Request) đi vào R1.
   - R1 tra bảng SPD theo thứ tự `priority` tăng dần:
     - Nếu khớp `DISCARD`: hủy gói tin, ghi log kiểm toán `SPD_DISCARD`.
     - Nếu khớp `BYPASS` (hoặc không khớp luật `PROTECT` nào, ví dụ đi tới DNS `8.8.8.8`): định tuyến gói tin đi thẳng ra WAN ở dạng văn bản rõ (`CLEARTEXT_BYPASS`).
     - Nếu khớp `PROTECT`: tra cứu Outbound Child SA đang `ACTIVE` trong SAD.
   - R1 tăng bộ đếm `seq_out = seq_out + 1`, sinh `IV` ngẫu nhiên (16B cho AES-CBC hoặc 8B Explicit Nonce cho AES-GCM), tính `Padding` căn chỉnh khối cùng `Pad Length` (1B) và `Next Header` (`4` cho Tunnel Mode IP-in-IP, hoặc giao thức tầng 4 cho Transport Mode).
   - Thực thi mã hóa `AES-256-CBC` / `AES-256-GCM` / `ChaCha20-Poly1305`, tính `ICV` (16 bytes), gắn `Outer IPv4 Header` (`203.0.113.1 -> 203.0.113.6`, `Protocol = 50` hoặc `UDP 4500` nếu bật NAT-T) và truyền lên đường WAN.
2. **Chiều đến (Inbound Decapsulation tại Gateway R2):**
   - R2 nhận gói tin từ WAN, kiểm tra giao thức (`Proto 50`, `Proto 51` hoặc `UDP 4500`).
   - Đọc `SPI` và `Sequence Number` từ 8 byte đầu của ESP Header. Tra cứu Inbound Child SA theo `(SPI, Outer_Src_IP)`. Nếu không tồn tại, hủy gói ngay (`DROP_SAD_LOOKUP_FAIL`) và chuyển `audit_status = ALERT`.
   - Kiểm tra sơ bộ `Sequence Number` với cửa sổ trượt **Anti-Replay 64-bit**. Nếu `seq <= 0`, quá cũ ngoài cửa sổ, hoặc bit tương ứng trong `bitmap` đã bật `1`, hủy gói ngay (`DROP_REPLAY_ATTACK`) và ghi cảnh báo.
   - Xác thực toàn vẹn `ICV` trên `(ESP Header + IV + Ciphertext)` bằng khóa `auth_key` (hoặc thẻ AEAD Tag). Nếu sai lệch dù chỉ 1 bit, hủy gói ngay (`DROP_ICV_MISMATCH`) mà không giải mã.
   - Khi ICV hợp lệ, chính thức cập nhật `AntiReplayWindow.bitmap`, giải mã Ciphertext, cắt bỏ `Padding` theo `Pad Length`, khôi phục gói tin IP nội bộ `192.168.1.100 -> 192.168.2.100` và chuyển tiếp vào LAN B.

### 5.3 Xoay khóa tự động (Rekey) và Đối soát (Reconciler)

1. Mỗi Child SA có `soft_lifetime_bytes` / `soft_lifetime_seconds` và `hard_lifetime_bytes` / `hard_lifetime_seconds`.
2. Khi lưu lượng hoặc thời gian vượt ngưỡng **Soft Lifetime**, tiến trình `rekey-reconciler` đặt `child_sa_status = REKEYING`, thực hiện trao đổi `CREATE_CHILD_SA` (có thể kèm khóa Diffie-Hellman mới nếu bật **PFS — Perfect Forward Secrecy**) để sinh cặp SPI mới và khóa `KEYMAT` mới.
3. Ngay khi SA mới sẵn sàng, chiều gửi (Outbound) chuyển ngay sang SA mới (`ACTIVE`), trong khi SA cũ được giữ thêm một khoảng đệm ngắn để nhận nốt các gói tin đang bay trên mạng (Make-before-Break), sau đó xóa sạch khỏi SAD.
4. Nếu có sự cố mất gói thông báo khiến hai đầu lệch trạng thái hoặc Peer mất kết nối quá 3 chu kỳ DPD (`30 giây`), `rekey-reconciler` tự động dọn SA lỗi, ghi metric `reconciler_fixed_tunnels` và tái khởi động bắt tay IKEv2 khi có lưu lượng mới.

## 6. Hợp đồng dữ liệu và giao tiếp

Đây là hợp đồng v1.1 thống nhất giữa `backend/`, `pipeline/` và `frontend/`. Mọi thay đổi phải cập nhật đồng bộ trong `backend/app/models.py` và `backend/openapi.json`.

### 6.1 Ba cột trạng thái đường hầm độc lập

Mỗi đường hầm (`TunnelSession`) có **ba cột trạng thái độc lập**, tương tự mô hình 3 cột trạng thái chuẩn của SyncStream. Mỗi lần cập nhật đều có điều kiện kiểm tra trạng thái hiện tại và mốc thời gian `state_updated_at` để đảm bảo tính lũy đẳng khi sự kiện đến trùng hoặc sai thứ tự:

| Cột | Giá trị và chuyển tiếp | Do ai cập nhật |
| --- | --- | --- |
| `ike_status` | `IDLE` → `INIT_DONE` (xong `IKE_SA_INIT`) → `ESTABLISHED` (xong `IKE_AUTH`) → `REKEYING` → `ESTABLISHED`; hoặc → `DOWN` (khi quản trị viên đóng tunnel hoặc DPD phát hiện mất kết nối). Cột `peer_online` (`bool`) cho biết trạng thái tín hiệu DPD tức thời | `ike-negotiator`, API đóng đường hầm, `dpd-monitor`, `rekey-reconciler` |
| `child_sa_status` | `NONE` → `ACTIVE` (cặp ESP/AH SA sẵn sàng mã hóa) → `REKEYING` (chạm ngưỡng Soft Lifetime, đang tạo SA kế nhiệm) → `ACTIVE` (SA mới thay thế); hoặc → `EXPIRED` / `FAILED` | `ike-negotiator`, `esp-processor`, `rekey-reconciler` |
| `audit_status` | `CLEAN` (chưa có bất thường) → `PROTECTED` (đang mã hóa lưu lượng hợp lệ) → `UNDER_ATTACK` (phát hiện và chặn gói Replay / Tampering / Spoofing / Cookie DoS) → `MITIGATED` (đã cô lập đòn tấn công và ghi nhận báo cáo kiểm toán) | `esp-processor`, `ah-processor`, `security-auditor` |

### 6.2 Sự kiện giao thức và cách xử lý

| Sự kiện | Xử lý |
| --- | --- |
| `IKE_SA_INIT_REQUEST` | Kiểm tra ngưỡng Half-Open SA; nếu vượt ngưỡng và thiếu Cookie hợp lệ → trả `COOKIE_CHALLENGE`; nếu hợp lệ → tính DH Group 14, dẫn xuất `SKEYSEED`, chuyển `ike_status` → `INIT_DONE` |
| `IKE_AUTH_REQUEST` | Giải mã bằng `SK_ei`, kiểm tra HMAC `SK_ai` và chữ ký `AUTH`; nếu đúng → sinh Child SA (`SPI_In`, `SPI_Out`), đặt `ike_status` → `ESTABLISHED`, `child_sa_status` → `ACTIVE`, `peer_online` → `true` |
| `ESP_PACKET_OUTBOUND` | Tra cứu SPD: khớp `PROTECT` → mã hóa ESP/AH, tăng `seq_out`, `pkts_encrypted`, `bytes_encrypted`, đặt `audit_status` → `PROTECTED` (nếu đang `CLEAN`) |
| `ESP_PACKET_INBOUND` | Tra cứu SAD → Kiểm tra Anti-Replay Window → Kiểm tra ICV → Giải mã → Tăng `pkts_decrypted`, `bytes_decrypted`. Nếu lỗi bước nào → hủy gói, tăng `pkts_dropped`, ghi `security_audit_logs`, đặt `audit_status` → `UNDER_ATTACK` rồi `MITIGATED` |
| `DPD_HEARTBEAT_TIMEOUT` | `peer_online` → `false`; sau 3 lần timeout liên tiếp (30 giây) → `rekey-reconciler` đặt `ike_status` → `DOWN`, `child_sa_status` → `EXPIRED` |
| `SA_SOFT_LIFETIME_REACHED` | `child_sa_status` → `REKEYING` → chạy `CREATE_CHILD_SA` tạo SPI mới → chốt `FINALIZE_CHILD_SA_SQL` đưa `child_sa_status` về `ACTIVE` với SPI mới |

### 6.3 Cấu trúc gói tin mức Byte (Wire Format Contract)

1. **Gói tin ESP Tunnel Mode (RFC 4303 — IP Protocol 50):**
   ```
   +-----------------------------------------------------------------------+
   | Outer IPv4 Header (20 Bytes): Src=203.0.113.1, Dst=203.0.113.6, P=50  |
   +-----------------------------------+-----------------------------------+
   | ESP SPI (4 Bytes, Big-Endian)     | ESP Sequence Number (4 Bytes)     |
   +-----------------------------------+-----------------------------------+
   | Initialization Vector - IV (16B cho AES-CBC / 8B cho AES-GCM)         |
   +-----------------------------------------------------------------------+
   | Encrypted Payload:                                                    |
   |   - Inner IPv4 Header (20B: 192.168.1.100 -> 192.168.2.100, Proto=1)  |
   |   - Inner L4 ICMP/TCP/UDP Header + Application Data                   |
   |   - ESP Padding (0..255 Bytes: 0x01, 0x02, 0x03...)                   |
   |   - Pad Length (1 Byte)           | Next Header (1 Byte: 4 = IPv4)    |
   +-----------------------------------------------------------------------+
   | Integrity Check Value - ICV (16 Bytes: HMAC-SHA256-128 / GCM Tag)     |
   +-----------------------------------------------------------------------+
   ```
2. **Gói tin AH Tunnel/Transport Mode (RFC 4302 — IP Protocol 51):**
   ```
   +-----------------------------------------------------------------------+
   | Outer IPv4 Header (20B, Mutable fields zeroed during ICV calculation) |
   +-----------------+-----------------+-----------------------------------+
   | Next Header(1B) | Payload Len(1B) | Reserved (2 Bytes = 0x0000)       |
   +-----------------+-----------------+-----------------------------------+
   | AH SPI (4 Bytes)                  | AH Sequence Number (4 Bytes)      |
   +-----------------------------------+-----------------------------------+
   | Integrity Check Value - ICV (16 Bytes, padded to 32/64-bit boundary)  |
   +-----------------------------------------------------------------------+
   | Protected Payload (Inner IPv4 hoặc L4 Packet - Không mã hóa)          |
   +-----------------------------------------------------------------------+
   ```

### 6.4 Cấu trúc lưu trữ Artifact & PCAP

```
artifacts/
    pcaps/{tunnel_id}/
        traffic_capture.pcap        ← File PCAP chuẩn libpcap (chứa cả Cleartext & ESP/AH)
        dissection_report.json      ← Cây phân tích gói tin 4 tầng từ IPsecPcapDissector
    configs/{tunnel_id}/
        cisco_ios_xe_vti.txt        ← Cấu hình Cisco IOS-XE Route-based VTI
        juniper_junos.txt           ← Cấu hình Juniper SRX st0.0
        fortinet_fortigate.txt      ← Cấu hình FortiOS phase1/phase2
        strongswan_swanctl.conf     ← Cấu hình Linux StrongSwan IKEv2
        linux_xfrm_setup.sh         ← Script Linux Kernel ip xfrm state & policy
    benchmarks/
        e1_crypto_throughput.json   ← Số liệu thực nghiệm E1
        e2_fault_recovery.json      ← Số liệu thực nghiệm E2
        e3_security_audit.json      ← Số liệu thực nghiệm E3
```

### 6.5 Định dạng JSON Kiểm toán và Hỏi đáp Bảo mật

Mỗi bản ghi kiểm toán trong `security_audit_logs` và `dissection_report.json`:

```json
{
  "event_id": 14,
  "tunnel_id": "6f1c2e0a-...",
  "category": "ANTI_REPLAY",
  "verdict": "DROPPED",
  "severity": "HIGH",
  "spi": "0xC3B84E21",
  "seq_num": 2,
  "src_ip": "203.0.113.1",
  "dst_ip": "203.0.113.6",
  "detail": "Phát hiện tấn công phát lại (Replay Attack): Sequence Number 2 đã được xử lý trong bitmap 64-bit (RFC 4303 Sec 3.4.3)."
}
```

Endpoint **Ask the Security Advisor (FR-15)** nhận câu hỏi và trả về câu trả lời có dẫn nguồn từ các sự kiện kiểm toán/gói tin thực tế:

```json
{
  "grounded": true,
  "answer": "Gói tin ESP có Sequence Number 2 bị hủy bởi cơ chế Cửa sổ trượt Anti-Replay 64-bit do trùng bit đã nhận trước đó...",
  "citations": [
    { "event_id": 14, "spi": "0xC3B84E21", "category": "ANTI_REPLAY" }
  ]
}
```

### 6.6 Danh sách REST API

Mọi API có tiền tố `/api`, hỗ trợ xác thực qua Bearer JWT hoặc header kiểm thử `X-Debug-Role` (`admin`/`teacher` hoặc `auditor`/`student`).

| Method | Đường dẫn | Vai trò | Chức năng |
| --- | --- | --- | --- |
| POST | `/api/topologies` | Quản trị viên (`admin`/`teacher`) | Tạo không gian mạng / Topology VPN mới kèm mã tham gia `join_code` |
| POST | `/api/topologies/join` | Kiểm toán / Sinh viên (`auditor`/`student`) | Tham gia không gian lab bằng `join_code` |
| GET | `/api/topologies` | Người đã đăng nhập | Danh sách các không gian mạng VPN của tôi |
| GET | `/api/topologies/{id}/spd` | Thành viên | Xem danh sách luật trong bảng Chính sách Bảo mật (SPD) |
| POST | `/api/topologies/{id}/spd` | Quản trị viên | Thêm luật SPD mới (`PROTECT`, `BYPASS`, `DISCARD`) |
| GET | `/api/topologies/{id}/tunnels` | Thành viên | Danh sách các đường hầm IPSec trong Topology |
| POST | `/api/topologies/{id}/tunnels` | Quản trị viên | Tạo đường hầm IPSec mới và tự động thực thi bắt tay IKEv2 khởi tạo SA |
| GET | `/api/tunnels/{id}` | Thành viên | Thông tin chi tiết đường hầm, 3 cột trạng thái, thông số IKEv2/Child SA, thống kê byte/gói |
| GET | `/api/tunnels/{id}/status` | Thành viên | 3 cột trạng thái, bitmap Anti-Replay 64-bit và `updated_at` (dùng cho polling 3 giây) |
| GET | `/api/tunnels/{id}/keys` | Quản trị viên | Xem thông số khóa phiên dẫn xuất (`SKEYSEED`, `SK_d`, `SK_ei`, `SPI`) — sinh viên gọi trả về `403` |
| POST | `/api/tunnels/{id}/rekey` | Quản trị viên | Chủ động xoay khóa Child SA mới (Make-before-Break Rekey) |
| POST | `/api/tunnels/{id}/close` | Quản trị viên | Đóng đường hầm (`IKE INFORMATIONAL Delete`), thu hồi SA; gọi lại lũy đẳng |
| POST | `/api/tunnels/{id}/simulate-packet` | Thành viên | Bắn gói tin qua Gateway (ICMP/DNS/TCP, hợp lệ hoặc tấn công Replay/Tamper/Spoof) và nhận kết quả đóng gói/giải mã mức byte |
| GET | `/api/tunnels/{id}/pcap` | Thành viên | Xuất và lấy dữ liệu bóc tách file Wireshark `.pcap` của đường hầm |
| GET | `/api/tunnels/{id}/configs` | Thành viên | Sinh bộ cấu hình Multi-Vendor 5 nền tảng cho đường hầm |
| GET | `/api/topologies/{id}/search?q=` | Thành viên | Tìm kiếm toàn văn (hỗ trợ tiếng Việt không dấu) trong nhật ký kiểm toán & phân tích gói tin |
| POST | `/api/tunnels/{id}/ask` | Thành viên | Ask the Security Advisor (FR-15) |

## 7. Ngoài phạm vi v1.1

Các mục dưới đây được giới hạn chủ động để đảm bảo hệ thống chạy xuyên suốt, tin cậy 100% trên mọi máy tính mà không cần phần cứng chuyên dụng:
- Không can thiệp vào trình điều khiển NDIS/WFP mức Kernel của Windows máy chủ thật (sử dụng User-space Cryptographic Packet Engine xuất file `.pcap` chuẩn và sinh script `ip xfrm` cho Linux container).
- Không triển khai giao thức IKEv1 lỗi thời trong luồng vận hành chính (chỉ giữ bộ mô phỏng IKEv1 trong `ike_handshake_visualizer.py` và kịch bản bẻ khóa PSK Aggressive Mode trong Thực nghiệm E3 để làm đối chứng khoa học).
- Không triển khai phần cứng HSM/Smartcard vật lý.

## 8. Thực nghiệm, tiêu chí nghiệm thu và kịch bản demo

SecTunnel đạt nghiệm thu xuất sắc khi toàn bộ 16 yêu cầu chức năng (FR-01 đến FR-16) qua kiểm thử tự động, ba thực nghiệm mật mã & an toàn thông tin **E1–E3** có số liệu đo đạc thực tế và bằng chứng JSON/PCAP.

### 8.1 Ba thực nghiệm Mật mã & An toàn thông tin

| | E1 — Hiệu năng Mật mã, AEAD vs CBC & Overhead | E2 — Chịu lỗi, Rekey không gián đoạn & DPD Reconciler | E3 — Kiểm thử An ninh, Zero-Trust SPD & 7 Kịch bản Tấn công |
| --- | --- | --- | --- |
| **Kịch bản** | Đo đạc thực tế 5 tổ hợp thuật toán (`AES-128-CBC+SHA256`, `AES-256-CBC+SHA256`, `AES-128-GCM`, `AES-256-GCM`, `ChaCha20-Poly1305`) trên 6 kích thước gói (`64B`, `128B`, `512B`, `1024B`, `1420B`, `9000B`) với 2.000 vòng lặp/cấu hình; so sánh Overhead byte giữa Transport Mode, Tunnel Mode và NAT-T UDP 4500 | (a) Chạy luồng gói tin liên tục khi Child SA chạm ngưỡng Soft Lifetime để kích hoạt Make-before-Break Rekey. (b) Gửi trùng và đảo thứ tự thông điệp `IKE_SA_INIT`, `IKE_AUTH` và gói tin ESP trong phạm vi cửa sổ trượt 64-bit. (c) Giả lập đứt kết nối Peer (3 chu kỳ DPD timeout) và SA mồ côi để `rekey-reconciler` tự động dọn và khôi phục | Thực thi tự động 7 đòn tấn công vào đường hầm đang hoạt động: (1) Replay Attack (trong & ngoài cửa sổ 64-bit), (2) Bit-Flipping Ciphertext/Header/ICV & Truncation, (3) Gateway IP Spoofing & SPI Hijacking, (4) IKEv2 Half-Open Flood & Stateless Cookie DoS, (5) PMTU Blackhole (`DF=1`, пакет 1500B), (6) Bẻ khóa từ điển IKEv1 Aggressive Mode PSK, (7) Rò rỉ lưu lượng ngoài SPD (`8.8.8.8`) |
| **Metric** | Thông lượng (`MB/s`, `Gbps`), Độ trễ trung bình ($\mu\text{s}$/gói), Tốc độ xử lý gói (`PPS`), Số byte Overhead và tỷ lệ `% overhead` | Thời gian chuyển khóa Rekey, tỷ lệ rớt gói trong lúc Rekey (`0%`), số SA sinh ra khi gửi sự kiện trùng (`1`), thời gian `rekey-reconciler` phát hiện và sửa SA kẹt | Tỷ lệ chặn tấn công thành công (`Mitigation Rate %`), mã lỗi trả về (`DROP_DUPLICATE_REPLAY`, `ICV_MISMATCH`, `DROP_SAD_LOOKUP_FAIL`, `COOKIE_REQUIRED`), thời gian bẻ khóa IKEv1 PSK yếu |
| **Kết quả mong đợi** | `AES-256-GCM` nhanh gấp $1.5\times - 3\times$ so với `AES-256-CBC+HMAC`; độ trễ gói `1420B` $< 150\,\mu\text{s}$; overhead khớp chính xác công thức toán học RFC 4303 | `0` gói tin hợp lệ bị mất trong quá trình Rekey; gói đến xáo trộn trong phạm vi 64 gói vẫn được chấp nhận đúng; sự kiện trùng không tạo SA thứ hai; Reconciler thu hồi SA lỗi chính xác | Chặn đứng **100%** các đòn tấn công Replay, Bit-Flipping, Spoofing và DoS Flood; chứng minh IKEv1 Aggressive Mode bị bẻ khóa PSK trong $< 5\,\text{ms}$ trong khi IKEv2 bảo vệ danh tính tuyệt đối; phân quyền API chặn `401`/`403`/`404` chuẩn Zero-Trust |
| **Bằng chứng** | File `artifacts/benchmarks/e1_crypto_throughput.json` & bảng biểu đồ ASCII từ `scripts/test_e1_throughput.py` | File `artifacts/benchmarks/e2_fault_recovery.json` & log trạng thái từ `scripts/test_e2_fault_recovery.py` | File `artifacts/benchmarks/e3_security_audit.json`, file `.pcap` và log từ `scripts/test_e3_security.py` |
| **Yêu cầu** | FR-07, FR-08, FR-09, NFR-01, NFR-02, NFR-03, NFR-04, NFR-06 | FR-04, FR-06, FR-14, NFR-08, NFR-09, NFR-10, NFR-11 | FR-01, FR-02, FR-03, FR-05, FR-10, FR-11, NFR-12, NFR-13, NFR-14, NFR-15 |

### 8.2 Kịch bản demo chức năng (D1–D4)

| # | Kịch bản | Thao tác | Kết quả mong đợi | Yêu cầu |
| --- | --- | --- | --- | --- |
| D1 | Chu trình đường hầm IPSec trọn vẹn từ A–Z | Quản trị viên tạo Topology, thêm luật SPD `PROTECT 192.168.1.0/24 <-> 192.168.2.0/24`, khởi tạo đường hầm IKEv2; gửi gói ICMP Ping chứa dữ liệu nhạy cảm và gói DNS ra `8.8.8.8`; xuất và mở file `.pcap` | Bắt tay IKEv2 4 gói thành công, sinh 7 khóa con; gói ICMP được mã hóa ESP `AES-256`, ẩn hoàn toàn IP nội bộ và nội dung; gói DNS tới `8.8.8.8` đi dạng `BYPASS` rõ ràng; giải mã tại R2 khôi phục 100% gói ICMP gốc | FR-01 đến FR-12, NFR-01, NFR-11, NFR-16 |
| D2 | Kiểm thử Tấn công & Tìm kiếm Kiểm toán | Bắn gói tin hợp lệ rồi bấm phát lại gói đó (Replay), sửa 1 byte Ciphertext (Tampering) và giả mạo SPI; sau đó tìm kiếm từ khóa `"phat lai"` hoặc `"tamper"` trong nhật ký kiểm toán | Cả 3 đòn tấn công bị hủy ngay lập tức tại tầng Anti-Replay và ICV; trạng thái `audit_status` báo cảnh báo; tìm kiếm không dấu trả về đúng sự kiện kèm trích dẫn | FR-10, FR-11, FR-13, NFR-12, NFR-13 |
| D3 | Ask the Security Advisor | Hỏi 5 câu về nguyên nhân gói bị drop, thông số khóa DH, sự khác biệt Transport vs Tunnel và 2 câu ngoài phạm vi | Câu trả lời chuẩn xác kèm mã sự kiện kiểm toán `citations`; câu ngoài phạm vi trả về `grounded = false` | FR-15, NFR-18 |
| D4 | Biên dịch Hạ tầng & Multi-Vendor Configs | Chạy `python infra/app.py` và gọi API `/api/tunnels/{id}/configs` | Sinh trọn vẹn 5 stack hạ tầng và 5 file cấu hình Cisco IOS-XE, Juniper JunOS, Fortinet FortiOS, StrongSwan, Linux XFRM | FR-16, NFR-17 |

## 9. Vấn đề kỹ thuật đã kiểm chứng bằng Spike (S0.x)

Toàn bộ các rủi ro toán học mật mã và tương thích giao thức đã được kiểm chứng thực nghiệm trước khi đóng băng thiết kế v1.1:

| # | Điểm cần xác nhận | Cách thử & Spike | Kết luận & Thiết kế áp dụng |
| --- | --- | --- | --- |
| 1 | Toán học Diffie-Hellman Group 14 (2048-bit) và hàm `prf+` của IKEv2 dẫn xuất khóa đồng nhất 100% ở hai đầu Initiator/Responder | `spikes/s0.03/spike.py`: chạy lũy thừa modulo `pow(2, priv, RFC3526_P)` với khóa riêng 256-bit ngẫu nhiên và kiểm tra `K_i == K_r`, dẫn xuất 224 bytes `KEYMAT` | Đạt 100%, thời gian tính toán $< 8\,\text{ms}$. Đưa trực tiếp vào `pipeline/crypto_core/ikev2_math.py` |
| 2 | Căn chỉnh Padding của ESP (RFC 4303) khi ghép Inner IPv4 Packet với `Pad Length` (1B) và `Next Header` (1B) cho cả khối 16-byte (AES-CBC) và 4-byte (AES-GCM/ChaCha20) | `spikes/s0.05/run_benchmark.py`: kiểm thử với mọi độ dài payload từ `1` đến `1500` byte | Công thức `pad_len = (block_align - ((len(payload) + 2) % block_align)) % block_align` với chuỗi đệm `0x01, 0x02...` giải mã khôi phục chính xác tuyệt đối 100% |
| 3 | Xử lý các trường khả biến (Mutable fields) của IPv4 Header khi tính chữ ký giao thức AH (RFC 4302) | Zero hóa `ToS`, `Flags/FragOffset`, `TTL` và `Header Checksum` trong bản sao header khi tính HMAC, giữ nguyên `TTL=64` trên đường truyền và giảm `TTL` qua mỗi hop | Bên nhận zero hóa lại các trường khả biến và xác thực ICV khớp 100% kể cả khi Router trung gian thay đổi `TTL` và `Checksum` |
| 4 | Hiện tượng Hố đen MTU (PMTU Blackhole) khi gói tin 1500B có cờ `DF=1` đi vào đường hầm ESP và cơ chế NAT-T `UDP 4500` | `spikes/s0.08/spike.py`: thử đóng gói gói 1300B, 1420B, 1500B qua WAN MTU 1500 và qua NAT-T | Gói `1500B (DF=1)` sau khi bọc ESP tăng lên `1556B..1573B` vượt MTU 1500 → Gateway phải trả `ICMP Type 3 Code 4 (Fragmentation Needed, MTU=1420)` và kẹp `TCP MSS = 1360B` |
| 5 | Tìm kiếm tiếng Việt có dấu và không dấu trên nhật ký kiểm toán an ninh | Chuẩn hóa Unicode NFD bỏ dấu kết hợp chỉ mục tìm kiếm trong `backend/app/db/repo.py` | Truy vấn `"tan cong phat lai"` tìm trúng `"Tấn công phát lại"` với điểm xếp hạng chính xác |

## 10. CHANGELOG v1.0 → v1.1

| # | Thay đổi | Lý do | Tác động |
| --- | --- | --- | --- |
| 1 | Chuẩn hóa kiến trúc toàn dự án theo mô hình 5 tầng (`infra/`, `backend/`, `pipeline/`, `frontend/`, `spikes/`, `scripts/`, `docs/`) | Đồng bộ chuẩn kỹ thuật phần mềm hiện đại như SyncStream, tách bạch rõ Control Plane, Data Plane và IaC | Toàn bộ cấu trúc thư mục gốc và CI/CD `.github/workflows/` |
| 2 | Tách trạng thái đường hầm thành 3 cột độc lập (`ike_status`, `child_sa_status`, `audit_status`) + cờ `peer_online` | Phân biệt rõ lỗi bắt tay IKE, quá trình xoay khóa Child SA và cảnh báo tấn công Data Plane; mất tín hiệu DPD tạm thời không hủy ngay đường hầm | SRS mục 6.1, `backend/app/db/models.py`, `pipeline/daemons/` |
| 3 | Bổ sung mật mã xác thực 1 lượt AEAD (`AES-256-GCM` RFC 4106, `ChaCha20-Poly1305` RFC 7634) bên cạnh `AES-256-CBC + HMAC-SHA256` | Chuẩn mật mã hiện đại NIST SP 800-77 Rev 1, tăng tốc độ mã hóa gấp $1.5\times - 3\times$ và loại bỏ lỗi Padding Oracle | `pipeline/crypto_core/esp_ah_engine.py`, Thực nghiệm E1 |
| 4 | Bổ sung giao thức **AH (IP Protocol 51 — RFC 4302)** và **NAT-Traversal (ESP-in-UDP 4500 — RFC 3948)** | Hoàn thiện trọn vẹn bộ giao thức IPSec (cả ESP, AH và xuyên thấu NAT) cho môn Mật mã & An toàn thông tin | FR-08, FR-09, `pipeline/crypto_core/` |
| 5 | Bổ sung tiến trình `rekey-reconciler` và `dpd-monitor` hỗ trợ xoay khóa Make-before-Break và thu hồi SA kẹt | Chứng minh khả năng chịu lỗi và duy trì kết nối liên tục khi khóa hết hạn hoặc sự kiện bị rớt | FR-14, NFR-08, NFR-09, NFR-10, Thực nghiệm E2 |
| 6 | Xây dựng hệ thống 3 thực nghiệm định lượng **E1 (Throughput & Overhead)**, **E2 (Fault Recovery & Rekey)**, **E3 (Zero-Trust & 7 Attacks)** cùng `e2e_dev.py` (38 checks) | Chứng minh mọi tuyên bố lý thuyết bằng số liệu thực nghiệm và kiểm thử tự động | SRS mục 8, `scripts/` |
