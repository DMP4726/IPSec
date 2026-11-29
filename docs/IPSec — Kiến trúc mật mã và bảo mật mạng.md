# SecTunnel (IPSec) — Kiến trúc mật mã và bảo mật mạng

Nov 28, 2026 · @sectunnel-team

**Phiên bản 1.1.** SecTunnel tách biệt rõ **Control Plane** (quản lý chính sách SPD, đàm phán khóa IKEv2, đối soát vòng đời SA, REST API và giao diện trực quan hóa) với **Data Plane** (phân loại gói tin 5-tuple, đóng gói/giải mã ESP & AH mức bit/byte, cửa sổ trượt Anti-Replay 64-bit, xác thực toàn vẹn ICV và kết xuất Wireshark PCAP). Tài liệu này triển khai [SecTunnel (IPSec) — Đặc tả yêu cầu phần mềm (SRS)](IPSec%20—%20Đặc%20tả%20yêu%20cầu%20phần%20mềm%20(SRS).md); mọi thay đổi so với v1.0 nằm ở SRS mục 10 và các điểm kiểm chứng toán học nằm ở SRS mục 9.

## 1. Kiến trúc tổng thể

Hệ thống vận hành theo ba luồng chính: **(1) Luồng đàm phán & thiết lập khóa (IKEv2 Control Plane)**, **(2) Luồng bảo vệ dữ liệu tốc độ cao (ESP/AH Data Plane)**, và **(3) Luồng đối soát, kiểm toán & trực quan hóa (Reconciler & Observability Plane)**.

```
[Máy trạm LAN A: 192.168.1.100] ──(Gói IPv4/ICMP/TCP rõ)──► [Gateway R1: 203.0.113.1]
                                                                  │
   ┌──────────────────────────────────────────────────────────────┴──────────────────────────────────────────────────────────────┐
   │ 1. SPD Classifier (5-tuple lookup) ──► BYPASS (đi thẳng dạng rõ, vd DNS 8.8.8.8) / DISCARD (hủy gói + ghi Audit Log)        │
   │                                    └──► PROTECT ("Interesting Traffic")                                                     │
   │ 2. SAD Lookup ──► Chưa có Child SA? ──► Gọi [IKEv2 Negotiator Daemon] (4 gói: IKE_SA_INIT + IKE_AUTH, DH Group 14, prf+)    │
   │               └──► Đã có Outbound SA (SPI) ──► [ESP/AH Crypto Processor] (Tăng Seq, Sinh IV, Mã hóa AES-GCM/CBC, Ký ICV)    │
   └──────────────────────────────────────────────────────────────┬──────────────────────────────────────────────────────────────┘
                                                                  │
                                      ═══ Đường hầm WAN Internet (ESP Proto 50 / AH Proto 51 / NAT-T UDP 4500) ═══
                                                                  │
   ┌──────────────────────────────────────────────────────────────▼──────────────────────────────────────────────────────────────┐
   │ [Gateway R2: 203.0.113.6]                                                                                                   │
   │ 1. SAD Inbound Lookup theo (SPI, Outer_Src_IP) ──► Sai SPI/IP? ──► DROP_SAD_LOOKUP_FAIL (Chặn Spoofing)                     │
   │ 2. Anti-Replay Sliding Window (64-bit Bitmap)  ──► Trùng/Quá cũ? ──► DROP_REPLAY_ATTACK (Chặn Replay)                       │
   │ 3. Cryptographic ICV Verification (Constant-Time) ──► Sai 1 bit? ──► DROP_ICV_MISMATCH (Chặn Bit-Flipping/Tampering)        │
   │ 4. Cập nhật Bitmap ──► Giải mã Ciphertext ──► Bóc ESP Trailer/Outer IP ──► Khôi phục Gói IPv4 Nội bộ ──► [LAN B: .2.100]    │
   └──────────────────────────────────────────────────────────────┬──────────────────────────────────────────────────────────────┘
                                                                  │
   ┌──────────────────────────────────────────────────────────────▼──────────────────────────────────────────────────────────────┐
   │ [Control Plane FastAPI + SQLite/PostgreSQL] ◄──► [Rekey & DPD Reconciler]  │  [PCAP Exporter & Dissector]  │  [Web UI]      │
   └─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

## 2. Luồng xử lý chi tiết theo từng Stage

- **Khởi tạo Topology và Chính sách SPD.** Quản trị viên đăng nhập vào Control Plane API, tạo không gian mạng (`Topology`) gồm hai cụm Gateway R1 (`203.0.113.1`, LAN `192.168.1.0/24`) và R2 (`203.0.113.6`, LAN `192.168.2.0/24`). Hệ thống tự động khởi tạo các luật SPD mặc định: ưu tiên 10 `PROTECT` cho lưu lượng `192.168.1.0/24 <-> 192.168.2.0/24`, ưu tiên 100 `BYPASS` cho lưu lượng DNS/ICMP ra Internet công cộng (`0.0.0.0/0`).
- **Phát hiện Interesting Traffic & Khởi động IKEv2.** Khi có gói tin khớp luật `PROTECT` mà chưa có Child SA `ACTIVE`, `ike-negotiator` thực thi máy trạng thái IKEv2 (RFC 7296). Nếu hệ thống phát hiện lưu lượng khởi tạo vượt ngưỡng Half-Open SA, Responder yêu cầu `Stateless Cookie = HMAC-SHA256(CookieSecret, IP_i | SPI_i | Ni)` trước khi tính toán Diffie-Hellman.
- **Trao đổi khóa Diffie-Hellman & Dẫn xuất cây khóa `prf+`.** Hai đầu tính toán trên số nguyên tố an toàn 2048-bit $p$ (RFC 3526 Group 14, phần tử sinh $g=2$):
  $$KE_i = g^a \bmod p,\quad KE_r = g^b \bmod p,\quad K = (KE_r)^a \bmod p = (KE_i)^b \bmod p$$
  Từ khóa chung $K$, cả hai bên tính hạt giống `SKEYSEED = prf(Ni | Nr, K)` và mở rộng bằng hàm đệ quy `prf+(SKEYSEED, Ni | Nr | SPI_i | SPI_r)` để tách thành 7 khóa riêng biệt (`SK_d`, `SK_ai`, `SK_ar`, `SK_ei`, `SK_er`, `SK_pi`, `SK_pr`).
- **Xác thực danh tính ẩn danh (`IKE_AUTH`) & Thiết lập Child SA.** Toàn bộ danh tính `IDi`, `IDr`, chữ ký `AUTH` và bộ chọn `TSi`/`TSr` ở gói 3 & 4 đều nằm trong payload `SK{...}` đã mã hóa bằng `SK_ei`/`SK_er`. Sau khi xác thực thành công, hai bên dùng `SK_d` sinh khóa `KEYMAT` cho cặp Child SA (Inbound & Outbound) và ghi vào bảng SAD với trạng thái `child_sa_status = ACTIVE`.
- **Đóng gói Data Plane (ESP / AH / NAT-T).**
  - Với **ESP Tunnel Mode**: bọc toàn bộ gói IP gốc (`192.168.1.100 -> 192.168.2.100`), thêm `Padding` tăng dần (`0x01, 0x02...`), `Pad Length` và `Next Header = 4` (IP-in-IP), mã hóa bằng `AES-256-GCM` (hoặc `AES-256-CBC` / `ChaCha20-Poly1305`), tính `ICV` 128-bit và đóng vào `Outer IPv4 Header` (`203.0.113.1 -> 203.0.113.6`, `Protocol = 50`).
  - Với **ESP Transport Mode**: giữ nguyên IP Header gốc, chèn ESP Header ngay sau IP Header và chỉ mã hóa phần payload tầng 4 (ICMP/TCP/UDP), đặt `Next Header = 1` (ICMP) hoặc `6` (TCP).
  - Với **AH Mode**: không mã hóa payload nhưng bảo vệ toàn vẹn cả Outer IP Header bằng cách zero hóa các trường khả biến (`ToS`, `Flags/Fragment Offset`, `TTL`, `Header Checksum`) trước khi tính `HMAC-SHA256-128`.
  - Với **NAT-Traversal (RFC 3948)**: bọc khung ESP bên trong `UDP Source=4500, Dest=4500` để đi xuyên qua thiết bị NAT mà không bị hỏng checksum cổng tầng 4.
- **Kiểm tra Chống phát lại & Xác thực Toàn vẹn chiều nhận.** Bên nhận kiểm tra theo thứ tự bất biến: `(1) SAD SPI+IP Lookup` → `(2) Anti-Replay Pre-check` → `(3) Constant-time ICV Check` → `(4) Anti-Replay Bitmap Commit & Decrypt`. Mọi gói tin vi phạm bị hủy tức khắc và đẩy vào `security-auditor`.
- **Xoay khóa định kỳ (Make-before-Break Rekey) & DPD.** Tiến trình `rekey-reconciler` kiểm tra các SA chạm ngưỡng Soft Lifetime để tạo Child SA mới song song với SA cũ trước khi hủy SA cũ, đồng thời `dpd-monitor` kiểm tra tín hiệu sống của Peer.

## 3. State Machine Đàm phán & Vòng đời Đường hầm

Không có bước nào nuốt lỗi mật mã: mọi sai lệch về chữ ký `AUTH`, `COOKIE`, `TSi/TSr` hoặc `ICV` đều dừng ngay ở trạng thái lỗi tương ứng kèm mã nguyên nhân (`failure_reason`) để phục vụ kiểm toán và khôi phục.

| Bước / Daemon | Nhiệm vụ chính | Chính sách Retry / Xử lý lỗi | Vì sao chạy lại an toàn (Idempotent) |
| --- | --- | --- | --- |
| `SPD_CLASSIFY` | Đối chiếu gói tin với danh sách luật SPD theo thứ tự `priority` | Không retry: khớp `DISCARD` thì hủy ngay; khớp `BYPASS` thì chuyển tiếp dạng rõ | Hàm thuần túy (Pure function) đọc bảng SPD, không làm thay đổi trạng thái SA |
| `IKE_SA_INIT` | Trao đổi `SAi1`, `KEi`, `Ni` và kiểm tra Stateless Cookie DoS | Nếu nhận `N(COOKIE)`: Initiator tự động gắn Cookie và gửi lại `IKE_SA_INIT` tối đa 2 lần | Khóa phiên chỉ được chốt khi hoàn tất `IKE_AUTH`; gói `IKE_SA_INIT` trùng `SPI_i` trả về cùng phản hồi |
| `IKE_AUTH` | Giải mã `SK{...}`, kiểm tra `AUTH` PSK/Cert, đối chiếu `TSi/TSr`, sinh Child SA | Sai `AUTH` → từ chối với `AUTHENTICATION_FAILED`, ghi Audit Log `CRITICAL`, không retry | Cặp `(tunnel_id, spi_out, spi_in)` là duy nhất; gọi lại với cùng thông điệp trả về SA hiện có |
| `ESP_ENCAP_DECAP` | Mã hóa chiều đi, kiểm tra Anti-Replay + ICV và giải mã chiều về | Gói lỗi Replay/ICV bị `DROP` ngay lập tức, không làm sập SA của các gói hợp lệ tiếp theo | Anti-Replay Bitmap chỉ được cập nhật **sau khi** ICV đã xác thực thành công |
| `REKEY_CHILD_SA` | Tạo cặp Child SA mới khi chạm ngưỡng Soft Lifetime (Make-before-Break) | Lỗi đàm phán Child SA mới: thử lại tối đa 3 lần trước khi chạm Hard Lifetime | Sử dụng câu lệnh nguyên tử `FINALIZE_CHILD_SA_SQL`: kích hoạt SA mới và đánh dấu `EXPIRED` cho SA cũ trong cùng 1 transaction |
| `RECONCILER_DPD` | Quét SA quá hạn Hard Lifetime, SA kẹt ở `INIT_DONE`/`REKEYING`, và kiểm tra DPD timeout | Chạy định kỳ; Peer mất tín hiệu 3 chu kỳ liên tiếp → đóng SA và tái khởi tạo khi có lưu lượng mới | Mọi cập nhật trạng thái trong DB đều có mệnh đề `WHERE status = ...` |

## 4. Quyết định kiến trúc (Architectural Decision Records)

Bảng dưới đây giải thích rõ lý do lựa chọn từng thành phần mật mã và giao thức, cũng như lý do loại bỏ các phương án cũ/kém an toàn (dùng để trả lời câu hỏi phản biện hội đồng):

| # | Quyết định | Phương án chọn | Phương án đã loại | Lý do kỹ thuật & mật mã | Liên quan |
| --- | --- | --- | --- | --- | --- |
| 1 | Giao thức trao đổi khóa | **IKEv2 (RFC 7296)** (4 gói tin) | IKEv1 Main Mode (9 gói); IKEv1 Aggressive Mode (6 gói) | IKEv2 rút gọn số gói từ 9 xuống 4, tích hợp sẵn Stateless Cookie chống DoS, hỗ trợ NAT-T mặc định, và mã hóa hoàn toàn danh tính + hash xác thực (chống bẻ khóa PSK offline ở IKEv1 Aggressive Mode) | FR-04, FR-05, NFR-03, NFR-14 |
| 2 | Nhóm toán học Diffie-Hellman | **MODP Group 14 (2048-bit, RFC 3526)** và **ECDH Group 19 (256-bit)** | DH Group 1 (768-bit), Group 2 (1024-bit), Group 5 (1536-bit) | Group 1 và 2 đã bị chứng minh không còn an toàn trước tấn công Logjam (Number Field Sieve) và bị NIST SP 800-77 Rev 1 cấm sử dụng | FR-04, NFR-14 |
| 3 | Thuật toán mã hóa ESP chính | **AES-256-GCM (AEAD — RFC 4106)** và **ChaCha20-Poly1305 (RFC 7634)**, giữ `AES-256-CBC` làm đối chứng | 3DES-CBC, DES-CBC, AES-ECB | AEAD gộp mã hóa và xác thực toàn vẹn vào 1 lượt duy nhất, song song hóa được trên phần cứng, nhanh gấp $1.5\times - 3\times$ so với CBC+HMAC và miễn nhiễm hoàn toàn với tấn công Padding Oracle | FR-07, NFR-01, NFR-02 |
| 4 | Thứ tự kiểm tra gói tin chiều nhận | **SAD Lookup → Anti-Replay Pre-check → ICV Verify → Bitmap Commit → Decrypt** | Giải mã trước rồi mới kiểm tra ICV; hoặc cập nhật Bitmap trước khi kiểm tra ICV | Nếu giải mã trước khi kiểm tra ICV sẽ dính lỗ hổng Chosen-Ciphertext / Padding Oracle; nếu cập nhật Bitmap trước khi kiểm tra ICV thì kẻ tấn công chỉ cần gửi 1 gói rác có `Seq = 999999` là đẩy trượt cửa sổ làm rớt toàn bộ gói hợp lệ (Anti-Replay DoS) | FR-10, FR-11, NFR-12, NFR-13 |
| 5 | Cấu trúc dữ liệu cửa sổ chống phát lại | **64-bit Integer Bitmask (`bitmap` + `max_seq`)** (RFC 4303 mục 3.4.3) | Lưu danh sách `list`/`set` các Sequence Number đã nhận | Phép dịch bit `bitmap << diff` và kiểm tra `(bitmap & (1 << diff))` tốn $O(1)$ thời gian ($\approx 0.1\,\mu\text{s}$) và đúng 8 bytes bộ nhớ cho mỗi SA | FR-10, NFR-01, NFR-12 |
| 6 | So sánh mã toàn vẹn ICV | **`hmac.compare_digest(recv_icv, expected_icv)`** | Toán tử so sánh chuỗi `recv_icv == expected_icv` | Toán tử `==` dừng ngay ở byte đầu tiên khác biệt, tạo kênh kề thời gian (Timing Side-Channel) cho phép kẻ tấn công đoán dần từng byte ICV; `compare_digest` chạy thời gian hằng số (Constant-Time) | FR-11, NFR-13 |
| 7 | Chế độ đóng gói VPN Site-to-Site | **ESP Tunnel Mode** (mặc định cho Gateway-to-Gateway) + hỗ trợ **Transport Mode** (Host-to-Host) | Chỉ cài đặt Transport Mode | Tunnel Mode bọc toàn bộ gói IP nội bộ bên trong Outer IP Header của hai Gateway, ẩn hoàn toàn sơ đồ mạng LAN (`192.168.1.x`, `192.168.2.x`) trước kẻ nghe lén trên WAN | FR-07, NFR-15 |
| 8 | Xác thực Header giao thức AH | **Zero hóa 5 trường khả biến của IPv4 Header trước khi băm HMAC-SHA256** | Tính HMAC trên nguyên văn IPv4 Header | Trên đường truyền Internet, mỗi Router trung gian đều giảm `TTL` đi 1 và tính lại `Header Checksum` (cũng như có thể đổi `ToS`/`DSCP`). Nếu không zero hóa các trường này khi tính ICV, gói AH sẽ luôn bị báo lỗi toàn vẹn ở đầu nhận | FR-08, SRS mục 9.3 |
| 9 | Đi xuyên qua thiết bị NAT | **ESP-in-UDP Port 4500 (RFC 3948)** kèm 4-byte `Non-ESP Marker` | Dùng AH qua NAT; hoặc sửa cổng TCP/UDP bên trong ESP | AH ký lên địa chỉ IP nguồn/đích nên NAT đổi IP là hỏng chữ ký AH; còn ESP mã hóa cổng TCP/UDP nên thiết bị NAT (PAT) không đọc được cổng. Bọc ESP vào UDP 4500 cho phép NAT dịch cổng UDP lớp ngoài mà không chạm vào ESP bên trong | FR-09, Spike `s0.08` |
| 10 | Xử lý gói tin lớn vượt MTU (PMTU) | **Phát hiện `DF=1` + Cảnh báo `ICMP Type 3 Code 4` + `TCP MSS Clamping 1360B`** | Bỏ qua cờ `DF` hoặc để phân mảnh gói ESP ở mọi router | Phân mảnh gói ESP ở tầng IP làm giảm mạnh thông lượng và dễ gây hố đen mạng (PMTU Blackhole) khi firewall chặn mảnh IP không có header L4. Kẹp `TCP MSS = 1360B` đảm bảo gói sau khi cộng ~73B ESP overhead vẫn $\le 1433\text{B} < 1500\text{B}$ | NFR-06, Thực nghiệm E3(e) |
| 11 | Cơ chế xoay khóa Child SA | **Make-before-Break Rekey với Soft/Hard Lifetime và PFS (Perfect Forward Secrecy)** | Xóa SA cũ rồi mới đàm phán SA mới (Break-before-Make) | Break-before-Make tạo khoảng trống vài chục ms làm rớt các gói tin đang truyền; Make-before-Break giữ SA cũ nhận gói đến trong khi chuyển chiều gửi sang SA mới ngay lập tức | FR-14, NFR-08 |
| 12 | Trạng thái phiên đường hầm | **3 cột trạng thái độc lập (`ike_status`, `child_sa_status`, `audit_status`)** | Gộp chung vào 1 cột `status` duy nhất | Một đường hầm có thể đang `ESTABLISHED` ở tầng IKE, đang `REKEYING` ở tầng Child SA, và vừa chặn một đòn tấn công `MITIGATED` ở tầng Kiểm toán. Tách 3 cột tránh ghi đè mất thông tin | SRS 6.1, NFR-11 |
| 13 | Định dạng xuất bản ghi bắt gói | **Binary libpcap `.pcap` (Magic `0xa1b2c3d4`, LinkType `ETHERNET`)** | Chỉ xuất file text log hoặc JSON | File `.pcap` nhị phân mở được trực tiếp trên phần mềm tiêu chuẩn công nghiệp **Wireshark** để hội đồng chấm thi kiểm chứng từng byte của gói ICMP và ESP | FR-12, NFR-16 |
| 14 | Quản lý hạ tầng & cấu hình thiết bị | **5 Stack Python IaC (`infra/`) + Multi-Vendor Config Compiler** | Viết tay từng file cấu hình rời rạc cho từng hãng | Một nguồn sự thật duy nhất (Single Policy Spec) biên dịch tự động ra Cisco IOS-XE, Juniper JunOS, Fortinet FortiOS, StrongSwan và Linux Kernel `ip xfrm`, loại bỏ 100% lỗi lệch thông số DH/Cipher giữa hai đầu VPN | FR-16, NFR-17 |
| 15 | Lưu trữ & Tìm kiếm Kiểm toán | **SQLAlchemy 2 + Bảng chỉ mục tìm kiếm không dấu (`search_text`)** | Chỉ lưu log trong bộ nhớ tạm (RAM) | Đảm bảo tính bền vững dữ liệu qua các lần khởi động, hỗ trợ truy vấn tiếng Việt có dấu/không dấu và cung cấp bằng chứng xác thực cho tính năng Ask the Security Advisor | FR-13, FR-15 |

## 5. Mô hình Mạng, Phân vùng Bảo mật và Quyền tối thiểu (Least Privilege)

### 5.1 Tô-pô Mạng Doanh nghiệp (Network Topology)

Môi trường mạng chuẩn của SecTunnel chia thành 3 phân vùng rõ rệt theo mô hình Defense-in-Depth:

| Phân vùng | Dải mạng / Địa chỉ | Thành phần đặt tại đây | Chính sách lưu lượng ra/vào |
| --- | --- | --- | --- |
| **Intranet LAN A (Trụ sở HQ)** | `192.168.1.0/24` (Host PC-1: `.1.100`, Gateway LAN: `.1.1`) | Máy trạm nội bộ, Máy chủ Tài chính/ERP | Mọi lưu lượng sang `192.168.2.0/24` bắt buộc khớp SPD `PROTECT` và đi qua đường hầm ESP |
| **Intranet LAN B (Chi nhánh)** | `192.168.2.0/24` (Host PC-2: `.2.100`, Gateway LAN: `.2.1`) | Máy trạm chi nhánh, Máy chủ Backup | Chỉ nhận lưu lượng từ LAN A sau khi Gateway R2 đã xác thực ICV và giải mã ESP thành công |
| **Untrusted Public WAN** | `203.0.113.0/24` (R1 WAN: `.113.1`, R2 WAN: `.113.6`, Internet DNS: `8.8.8.8`) | Đường truyền Internet công cộng, Thiết bị NAT, Kẻ tấn công MITM/Sniffer | Chỉ nhìn thấy Outer IP (`203.0.113.1 <-> 203.0.113.6`) và bản mã ESP (`Proto 50` / `UDP 4500`). Mọi gói ESP giả mạo hoặc sửa đổi đều bị chặn tại biên Gateway |

### 5.2 Ma trận Phân quyền (RBAC & Zero-Trust Access Control)

| Vai trò / Thành phần | Được phép | Không được phép (Trả về `401` / `403` / `404` trong Thực nghiệm E3) |
| --- | --- | --- |
| **Quản trị viên (`admin` / `teacher`)** | Tạo Topology, xem `join_code`, thêm/sửa luật SPD, khởi tạo/đóng đường hầm IKEv2, xoay khóa Rekey, xem khóa phiên dẫn xuất (`/api/tunnels/{id}/keys`), xuất cấu hình Multi-Vendor | — |
| **Kiểm toán viên / Sinh viên (`auditor` / `student`)** | Tham gia Topology bằng `join_code`, xem trạng thái 3 cột, bắn gói tin mô phỏng (`/simulate-packet`), tải PCAP, tìm kiếm Audit Log, hỏi đáp Ask the Security Advisor | Không xem được `join_code` (`null`); không tạo được Topology hay luật SPD (`403 Forbidden`); không đọc được khóa mật mã `/keys` (`403`); không đóng hoặc ép Rekey đường hầm (`403`) |
| **Người ngoài (`outsider`)** | Không thuộc Topology | Gọi bất kỳ API nào của Topology hoặc Tunnel đều nhận `404 Not Found` (ẩn sự tồn tại của hạ tầng mạng) |
| **Lõi `esp-processor`** | Đọc khóa Child SA từ SAD, cập nhật bộ đếm gói/byte và Anti-Replay Bitmap, ghi Audit Log | Không sửa đổi được bảng chính sách SPD; không đọc được khóa Master PSK của tầng IKE |

## 6. Hiệu năng Mật mã và Chi phí Đóng gói (Overhead Analysis)

### 6.1 Phân tích Toán học Byte Overhead của IPSec

Khi một gói tin IPv4 gốc có kích thước $L_{\text{orig}}$ đi vào đường hầm, kích thước trên đường dây $L_{\text{wire}}$ tăng thêm như sau:

| Chế độ & Thuật toán | Outer IP | UDP NAT-T | ESP/AH Header | IV / Nonce | Padding + Trailer (`PadLen` + `NextHdr`) | ICV / Auth Tag | Tổng Overhead tiêu chuẩn |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **ESP Transport + AES-256-GCM** | `0 B` | `0 B` | `8 B` | `8 B` | $0..3\text{ B} + 2\text{ B}$ | `16 B` | **+34 .. +37 Bytes** |
| **ESP Tunnel + AES-256-GCM** | `20 B` | `0 B` | `8 B` | `8 B` | $0..3\text{ B} + 2\text{ B}$ | `16 B` | **+54 .. +57 Bytes** |
| **ESP Tunnel + AES-256-CBC + SHA256** | `20 B` | `0 B` | `8 B` | `16 B` | $0..15\text{ B} + 2\text{ B}$ | `16 B` | **+62 .. +77 Bytes** |
| **ESP Tunnel + NAT-T (UDP 4500) + AES-CBC** | `20 B` | `8 B` | `8 B` | `16 B` | $0..15\text{ B} + 2\text{ B}$ | `16 B` | **+70 .. +85 Bytes** |
| **AH Tunnel + HMAC-SHA256-128** | `20 B` | `0 B` | `12 B` | `0 B` | `0 B` | `16 B` | **+48 Bytes** |

Thực nghiệm **E1** (`scripts/test_e1_throughput.py`) đo trực tiếp thông lượng và độ trễ của cả 5 tổ hợp thuật toán trên 6 mốc kích thước gói (`64B`..`9000B`) để xuất báo cáo định lượng.

## 7. Chịu lỗi, Phục hồi và Đối soát (Fault Tolerance & Reconciler)

### 7.1 Các tình huống sự cố và cơ chế tự bảo vệ

| Sự cố / Đòn tấn công | Hệ thống phản ứng | Kiểm chứng |
| --- | --- | --- |
| Thông điệp `IKE_SA_INIT` hoặc `IKE_AUTH` đến trùng 2 lần | Nhờ khóa duy nhất `(tunnel_id, spi_i, spi_r)` và điều kiện chuyển trạng thái tiến, lần gọi thứ 2 trả về đúng trạng thái hiện tại, không tạo SA trùng | E2(b) |
| Gói tin ESP đến xáo trộn thứ tự trên mạng WAN (ví dụ gói `#5` đến trước gói `#4`) | Cửa sổ trượt 64-bit tiến `max_seq` lên `5`, khi gói `#4` đến trễ (`diff = 1 < 64` và bit thứ `1` chưa bật), hệ thống chấp nhận gói `#4` và bật bit `1` | E2(b), E3(a) |
| Kẻ tấn công phát lại gói `#2` đã nhận hoặc gói quá cũ lệch $> 64$ vị trí | Cửa sổ trượt phát hiện bit đã bật hoặc `diff >= 64`, hủy gói ngay lập tức (`DROP_DUPLICATE_REPLAY` / `DROP_OUTSIDE_WINDOW`), không chạm tới bộ giải mã | E3(a) |
| Kẻ tấn công sửa 1 bit trong Ciphertext/Header/ICV rồi đẩy `Seq` lên cao | Bước kiểm tra `ICV` chạy **trước khi** commit `AntiReplayWindow.bitmap`, nên gói bị sửa bị hủy ở bước ICV và **không làm bẩn/trượt cửa sổ Anti-Replay** | E3(b) |
| Botnet tấn công DDoS gửi hàng loạt `IKE_SA_INIT` từ IP giả mạo | Responder bật chế độ `Stateless Cookie Challenge`, từ chối tính toán Diffie-Hellman 2048-bit cho đến khi Client gửi lại đúng `HMAC Cookie` | E3(d) |
| Chạm ngưỡng Soft Lifetime của Child SA trong khi đang truyền dữ liệu | `rekey-reconciler` đàm phán Child SA mới (Make-before-Break), giữ SA cũ nhận gói đang bay rồi thu hồi sạch sẽ, `0%` gói bị rớt | E2(a) |
| Peer sập nguồn hoặc đứt cáp WAN không gửi gói `DELETE` | `dpd-monitor` phát hiện quá 3 chu kỳ không có lưu lượng và không phản hồi DPD → `rekey-reconciler` chuyển tunnel sang `DOWN`, thu hồi SA mồ côi | E2(c) |

### 7.2 Tiến trình Đối soát (`rekey-reconciler`)

Module `pipeline/daemons/rekey_reconciler/handler.py` kiểm tra 4 trường hợp trong mỗi chu kỳ đối soát:
1. **SA chạm ngưỡng Soft Lifetime** (`bytes_encrypted >= soft_lifetime_bytes` hoặc sắp hết hạn thời gian): chuyển `child_sa_status` sang `REKEYING`, gọi `ike-negotiator` sinh cặp Child SA kế nhiệm với khóa `KEYMAT` mới và chốt về `ACTIVE`.
2. **SA vượt ngưỡng Hard Lifetime**: lập tức đánh dấu `EXPIRED` và thu hồi để đảm bảo không bao giờ dùng quá số lượng byte an toàn của một khóa AES.
3. **Đường hầm bị kẹt ở `INIT_DONE`** quá thời gian chờ mà chưa hoàn tất `IKE_AUTH`: thu hồi phiên Half-Open để giải phóng tài nguyên.
4. **Peer mất tín hiệu DPD** quá 30 giây: đặt `peer_online = false`, `ike_status = DOWN`, `child_sa_status = EXPIRED` và ghi metric `reconciler_repaired_count`.

## 8. Quan sát và Kiểm toán (Observability & Security Auditing)

Mọi hoạt động trên cả Control Plane và Data Plane đều ghi nhận đầy đủ chỉ số (Metrics) và nhật ký có cấu trúc (Structured Audit Logs):

| Nhóm | Metric / Dữ liệu | Nguồn | Dùng cho |
| --- | --- | --- | --- |
| **Mật mã & Thông lượng** | `throughput_mb_s`, `throughput_gbps`, `latency_us`, `pps`, `overhead_bytes` | `crypto_core`, Thực nghiệm E1 | NFR-01, NFR-02, NFR-04, NFR-06 |
| **Đường hầm & SA** | `active_sa_count`, `rekey_count`, `dpd_timeout_count`, `reconciler_repaired_count` | `ike-negotiator`, `rekey-reconciler` | NFR-05, NFR-08, NFR-10 |
| **An ninh & Phòng thủ** | `pkts_encrypted`, `pkts_decrypted`, `pkts_dropped`, `replay_blocked`, `icv_failed`, `spoof_blocked`, `cookie_challenges` | `esp-processor`, `ah-processor`, `security-auditor` | NFR-12, NFR-13, NFR-14, NFR-15, E3 |
| **Bắt gói & Pháp y số** | File nhị phân `.pcap` và cây phân tích JSON 4 tầng (`Ethernet -> IPv4 -> ESP/AH -> Inner Packet`) | `pcap-exporter`, `IPsecPcapDissector` | FR-12, NFR-16 |

## 9. Phân công và Tổ chức Mã nguồn

| Vai trò | Sở hữu thành phần | Ranh giới trách nhiệm |
| --- | --- | --- |
| **Lead & Crypto Architect** | `pipeline/crypto_core/` (DH Group 14, `prf+`, ESP/AH/NAT-T Engine, Anti-Replay 64-bit, PCAP Dissector), `pipeline/daemons/`, hợp đồng dữ liệu SRS mục 6, script thực nghiệm E1–E3 | Quản lý toàn bộ thuật toán mật mã chuẩn RFC và hợp đồng trạng thái |
| **Network & Security Infra** | `infra/` (5 stack Python IaC: `Topology`, `CryptoPKI`, `PolicySPD`, `GatewayDaemon`, `Observability`), bộ biên dịch cấu hình 5 hãng (`MultiVendorCompiler`), Docker Lab | Đảm bảo cấu hình sinh ra chuẩn cú pháp Cisco/Juniper/Fortinet/StrongSwan/Linux XFRM |
| **Backend Engineer** | `backend/` (FastAPI routers, RBAC Auth, SQLAlchemy models, Alembic migrations, Full-text search tiếng Việt không dấu, Ask the Security Advisor, OpenAPI spec) | Giữ đúng hợp đồng `models.py` và câu lệnh `FINALIZE_CHILD_SA_SQL` đồng bộ với Daemon |
| **Frontend & Visualization** | `frontend/` (React + Vite + TS, Mock mode, Sơ đồ Tô-pô, Trình soi gói tin Wireshark Web 3-pane, Bảng điều khiển bắn gói & tấn công), tài liệu báo cáo 5 chương `.md` & `.docx` | Gọi API theo đúng `openapi.json`, hỗ trợ chạy độc lập 100% ở chế độ Mock/Offline |
