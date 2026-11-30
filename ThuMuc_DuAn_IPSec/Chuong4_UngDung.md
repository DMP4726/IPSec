# CHƯƠNG 4: KẾT QUẢ THỰC NGHIỆM ĐỊNH LƯỢNG (E1, E2, E3), PHÂN TÍCH WIRESHARK PCAP VÀ BIÊN DỊCH ĐA NỀN TẢNG

Để đánh giá khách quan nền tảng SecTunnel v1.1 vừa xây dựng, chúng tôi thiết lập bộ 3 thực nghiệm định lượng tự động (**E1: Hiệu năng mật mã & Byte Overhead**, **E2: Chịu lỗi, Make-before-Break Rekey & DPD Reconciler**, **E3: Kiểm toán 7 kịch bản tấn công & Zero-Trust RBAC**) cùng kịch bản kiểm thử đầu-cuối 38 tiêu chí (`scripts/e2e_dev.py`). Toàn bộ số liệu dưới đây được trích xuất trực tiếp từ các file kết quả chạy thực tế trên máy thử nghiệm (Windows, CPython 3.12.10 64-bit, C-backend OpenSSL `cryptography 50.0.2`).

## 4.1 Thực nghiệm E1: Đo đạc thông lượng mật mã (CBC vs GCM vs ChaCha20), chịu tải Burst 5.000 gói và chi phí Byte Overhead

Trong kịch bản `scripts/test_e1_throughput.py`, chúng tôi tiến hành khởi tạo 3 động cơ `ESPCryptoEngine` tương ứng với 3 tổ hợp giải thuật: `aes-256-cbc-sha256`, `aes-256-gcm` (RFC 4106) và `chacha20-poly1305` (RFC 7634). Mỗi giải thuật được thử nghiệm đóng gói trên 6 mốc kích thước gói tin IP điển hình: `64 Bytes` (gói điều khiển nhỏ / VoIP RTP), `128 Bytes`, `512 Bytes` (gói DNS), `1024 Bytes`, `1420 Bytes` (kích thước MTU tối ưu cho đường hầm IPSec trên mạng WAN có MTU 1500) và `9000 Bytes` (Jumbo Frame dùng giữa các trung tâm dữ liệu). Mỗi cấu hình chạy 30 vòng khởi động bộ nhớ đệm (cache warmup) trước khi đo chính thức trên 600 vòng lặp bằng bộ đếm độ phân giải cao `time.perf_counter()`.

### 4.1.1 Bảng kết quả đo thông lượng (Throughput) và độ trễ (Latency) thực tế

Số liệu trích xuất từ `artifacts/benchmarks/e1_crypto_throughput.json`:

| Kích thước gói IP gốc | `AES-256-CBC + HMAC-SHA256` (MB/s \| Gbps \| Trễ $\mu\text{s}$) | `AES-256-GCM` (AEAD RFC 4106) (MB/s \| Gbps \| Trễ $\mu\text{s}$) | `ChaCha20-Poly1305` (RFC 7634) (MB/s \| Gbps \| Trễ $\mu\text{s}$) | Hệ số tăng tốc (`GCM` so với `CBC+HMAC`) |
| :--- | :--- | :--- | :--- | :--- |
| **64 Bytes** | `3.73 MB/s` \| `0.031 Gbps` \| `16.35 us` | **`6.54 MB/s`** \| `0.055 Gbps` \| **`9.33 us`** | `6.49 MB/s` \| `0.054 Gbps` \| `9.41 us` | **1.75x** nhanh hơn |
| **128 Bytes** | `6.69 MB/s` \| `0.056 Gbps` \| `18.24 us` | **`16.43 MB/s`** \| `0.138 Gbps` \| **`7.43 us`** | `10.94 MB/s` \| `0.092 Gbps` \| `11.16 us` | **2.46x** nhanh hơn |
| **512 Bytes** | `11.67 MB/s` \| `0.098 Gbps` \| `41.84 us` | **`57.63 MB/s`** \| `0.483 Gbps` \| **`8.47 us`** | `24.02 MB/s` \| `0.202 Gbps` \| `20.32 us` | **4.94x** nhanh hơn |
| **1024 Bytes** | `24.98 MB/s` \| `0.210 Gbps` \| `39.10 us` | **`109.78 MB/s`** \| `0.921 Gbps` \| **`8.90 us`** | `45.97 MB/s` \| `0.386 Gbps` \| `21.24 us` | **4.39x** nhanh hơn |
| **1420 Bytes (WAN)** | `38.97 MB/s` \| `0.327 Gbps` \| `34.75 us` | **`78.65 MB/s`** \| `0.660 Gbps` \| **`17.22 us`** | `57.14 MB/s` \| `0.479 Gbps` \| `23.70 us` | **2.02x** nhanh hơn |
| **9000 Bytes (Jumbo)** | `95.20 MB/s` \| `0.799 Gbps` \| `90.16 us` | **`656.84 MB/s`** \| **`5.510 Gbps`** \| **`13.07 us`** | `234.65 MB/s` \| `1.968 Gbps` \| `36.58 us` | **6.90x** nhanh hơn |

**Phân tích kết quả thực nghiệm E1:**
- Ở kích thước gói tin nhỏ (`64B` và `128B`), chi phí gọi hàm Python FFI xuống lớp C của OpenSSL và việc đóng gói `struct.pack` cho IPv4 header chiếm tỷ trọng lớn, nên `AES-256-GCM` và `ChaCha20-Poly1305` có tốc độ gần tương đương nhau (`6.54 MB/s` vs `6.49 MB/s`), cả hai đều có độ trễ dưới `10 micro-giây/gói` (so với `16.35 us` của `AES-CBC + HMAC-SHA256` do CBC phải gọi 2 context C-extension riêng biệt cho AES và HMAC và phải gọi `os.urandom(16)` mỗi gói).
- Khi kích thước gói tăng lên mốc chuẩn WAN `1420 Bytes` và đặc biệt là `9000 Bytes`, ưu thế 1 lượt duyệt bộ nhớ kết hợp tập lệnh phần cứng `AES-NI + PCLMULQDQ` của `AES-256-GCM` bộc lộ cực kỳ rõ rệt: tại `9000 Bytes`, `AES-256-GCM` đạt thông lượng **656.84 MB/s (tương đương băng thông mạng 5.510 Gbps)** với độ trễ chỉ **13.07 micro-giây/gói**, nhanh gấp **6.90 lần** so với `AES-256-CBC + HMAC-SHA256` (`95.20 MB/s`, trễ `90.16 us`).
- Trong bài kiểm thử chịu tải **Burst Processing 5.000 gói tin liên tục** (mỗi gói đi qua đủ chu trình: đóng gói ESP `AES-256-GCM` tại R1 $\to$ truyền qua bộ nhớ đệm $\to$ kiểm tra SPI, kiểm tra cửa sổ trượt 64-bit, xác thực thẻ GCM Tag và giải mã khôi phục gói IP gốc tại R2), hệ thống xử lý thành công tuyệt đối **5.000 / 5.000 gói (0% packet loss)** với tốc độ đạt **34.121 gói/giây (PPS)**.

![Hình 4.1: Thông lượng đóng gói ESP của ba thuật toán theo kích thước gói (thang log)](../artifacts/figures/fig_e1_throughput.png)

![Hình 4.2: Độ trễ trung bình trên mỗi gói tin](../artifacts/figures/fig_e1_latency.png)

### 4.1.2 Phân tích chi phí Byte Overhead thực tế giữa các chế độ đóng gói

Khi lấy một gói tin IPv4 gốc có kích thước chẵn $L_{\text{orig}} = 1400\text{ Bytes}$ đi qua 5 cấu hình đóng gói khác nhau, số byte tăng thêm trên đường dây ($\Delta L = L_{\text{wire}} - L_{\text{orig}}$) đo được từ thực nghiệm E1 khớp tuyệt đối tới từng byte với công thức lý thuyết:

1. **`esp_transport_aes_gcm` (+36 Bytes, gói trên dây = 1436B):** Giữ nguyên IPv4 Header 20B gốc (`0B` Outer IP) + `8B` ESP Header + `8B` Explicit IV + `2B` Padding (vì payload L4 dài $1380\text{B}$, cộng $2\text{B}$ Trailer thành $1382\text{B}$, cần đệm $2\text{B}$ để chia hết cho $4$) + `2B` ESP Trailer + `16B` GCM Tag $= 36\text{ Bytes}$.
2. **`ah_tunnel_sha256` (+48 Bytes, gói trên dây = 1448B):** Thêm `20B` Outer IPv4 Header + `28B` AH Header cố định (`1B NextHdr + 1B Len + 2B Reserved + 4B SPI + 4B Seq + 16B HMAC-SHA256-128 ICV`) $= 48\text{ Bytes}$.
3. **`esp_tunnel_aes_gcm` (+56 Bytes, gói trên dây = 1456B):** Thêm `20B` Outer IPv4 Header + `8B` ESP Header + `8B` Explicit IV + `2B` Padding (vì gói IP gốc $1400\text{B} + 2\text{B}\text{ Trailer} = 1402\text{B}$, cần đệm $2\text{B}$ để chia hết cho $4$) + `2B` Trailer + `16B` GCM Tag $= 56\text{ Bytes}$.
4. **`esp_tunnel_aes_cbc_sha256` (+68 Bytes, gói trên dây = 1468B):** Thêm `20B` Outer IPv4 Header + `8B` ESP Header + `16B` Random CBC IV + `6B` Padding (vì $1400\text{B} + 2\text{B}\text{ Trailer} = 1402\text{B}$, cần đệm $6\text{B}$ để lên bội số 16-byte là $1408\text{B}$) + `2B` Trailer + `16B` HMAC-SHA256-128 ICV $= 68\text{ Bytes}$.
5. **`esp_tunnel_natt_udp4500_cbc` (+76 Bytes, gói trên dây = 1476B):** Cộng thêm đúng `8 Bytes` UDP Header (`SrcPort=4500, DstPort=4500, Len, Checksum=0`) vào cấu hình số 4 để đi xuyên qua thiết bị NAT theo chuẩn RFC 3948 ($68 + 8 = 76\text{ Bytes}$).

---

![Hình 4.3: Byte overhead của các chế độ đóng gói với gói IP gốc 1400 Bytes](../artifacts/figures/fig_e1_overhead.png)

## 4.2 Thực nghiệm E2: Kiểm chứng khả năng xoay khóa Make-before-Break Rekey (0% rớt gói) và tiến trình đối soát DPD Reconciler

Trong kịch bản `scripts/test_e2_fault_recovery.py`, chúng tôi kiểm chứng 4 tính chất chịu lỗi của mặt phẳng điều khiển và mặt phẳng dữ liệu (kết quả lưu tại `artifacts/benchmarks/e2_fault_recovery.json`):

- **Kịch bản E2(a) — Xoay khóa Make-before-Break Rekey giữa luồng 200 gói tin đang truyền:** Đường hầm ban đầu được thiết lập với `SPI_v1 = 0xB084A05F`. Máy trạm gửi liên tục 200 gói ICMP qua đường hầm. Đúng tại thời điểm gói thứ `#100` vừa rời khỏi máy gửi, tiến trình `rekey-reconciler` kích hoạt giao dịch `CREATE_CHILD_SA` có bật Perfect Forward Secrecy (sinh cặp khóa Diffie-Hellman mới và dẫn xuất bộ khóa `KEYMAT_v2` mới cho `SPI_v2 = 0x74CE4EEC`). Nhờ bảng Inbound SAD tại Gateway nhận giữ đồng thời cả `SPI_v1` và `SPI_v2` trong cửa sổ chuyển giao, toàn bộ **200 / 200 gói tin (gồm 100 gói mang SPI cũ và 100 gói mang SPI mới) đều được xác thực và giải mã thành công (0% packet loss)**.
- **Kịch bản E2(b) — Tính lũy đẳng (Idempotency) khi sự kiện trùng và nhận gói ESP đến xáo trộn thứ tự:** Khi gọi hàm `negotiate_full_ikev2_tunnel("tunnel-e2-b")` lần thứ hai với cùng định danh đường hầm, daemon nhận diện phiên đã ở trạng thái `ESTABLISHED` nên trả về ngay SA hiện có với cờ `idempotent_replay = True`, tuyệt đối không sinh SA trùng lặp. Tiếp đó, khi 10 gói tin ESP (`seq = 1..10`) bị tráo thứ tự trên mạng WAN thành `[1, 5, 3, 2, 4, 10, 8, 7, 6, 9]`, cửa sổ trượt 64-bit tại đầu nhận dịch chuyển linh hoạt giữa các trạng thái `ACCEPT_NEW` (khi gặp gói `1, 5, 10`) và `ACCEPT_OUT_OF_ORDER` (khi gặp các gói đến trễ `3, 2, 4, 8, 7, 6, 9`), nhận đủ **10 / 10 gói** và sau gói cuối cùng, bitmap 64-bit đạt giá trị `0x3FF` (10 bit thấp nhất đều bật `1`).
- **Kịch bản E2(c) & E2(d) — Tự động phục hồi phiên kẹt `INIT_DONE` và thu hồi SA khi Peer sập nguồn (DPD Timeout):** Tiến trình `RekeyAndDPDReconciler` quét danh sách đường hầm: với đường hầm `tunnel-stuck-init` bị kẹt ở trạng thái `INIT_DONE` quá 20 giây do rớt gói thông báo, Reconciler tự động hoàn tất bước `IKE_AUTH` và kích hoạt Child SA mới (`new_spi_out = 0xD1F49BF1`). Với đường hầm `tunnel-dead-peer` không nhận được tín hiệu DPD `R-U-THERE ACK` sau `45.0 giây` (vượt ngưỡng `30.0 giây`), Reconciler tự động chuyển `ike_status = DOWN`, `peer_online = False` và đánh dấu `child_sa_status = EXPIRED` để thu hồi khóa.

---

## 4.3 Thực nghiệm E3: Kiểm toán an ninh trước 7 kịch bản tấn công thực tế và phân quyền Zero-Trust RBAC

Trong kịch bản `scripts/test_e3_security.py` và `pipeline/daemons/security_auditor/handler.py`, chúng tôi tự động hóa việc tấn công trực diện vào đường hầm IPSec và Control Plane API. Toàn bộ 10 hạng mục kiểm toán (7 đòn tấn công giao thức + 3 đòn tấn công phân quyền API) đều bị hệ thống chặn đứng 100%:

| Mã kịch bản | Đòn tấn công được thực thi trong code | Cơ chế phòng thủ kích hoạt & Kết quả thu được |
| :--- | :--- | :--- |
| **E3-01** | **Replay Attack (RFC 4303 Sec 3.4.3):** Bắt 2 gói ESP chuyển tiền hợp lệ (`Seq=1, 2`) và bơm phát lại lần thứ 2 vào Gateway R2 | Cửa sổ trượt 64-bit phát hiện bit thứ `diff` trong `bitmap` đã bật `1`, ném lỗi `DROP_DUPLICATE_REPLAY`, chặn **2/2 gói (Mitigation Rate: 100.0%)**. |
| **E3-02** | **Bit-Flipping Tampering & Window Poisoning (RFC 4303 Sec 3.3.3):** Đảo 1 byte tại vị trí offset 40 của Ciphertext và đảo 1 bit cuối của chữ ký ICV | `hmac.compare_digest` và `AESGCM.decrypt` phát hiện sai lệch thẻ xác thực 100%; nhờ `pre_check(seq)` chưa ghi bitmap, biến `max_seq` giữ nguyên ở `0` (`window_poisoning_prevented = True`). |
| **E3-03** | **Gateway Spoofing & SPI Hijacking (RFC 4301 Sec 4.4.2):** Ghi đè 4 bytes đầu của ESP Header thành `SPI = 0xDEADBEEF` | Bước tra cứu bảng SAD theo khóa kép `(SPI, Outer_Src_IP)` từ chối ngay gói tin với mã lỗi `DROP_SAD_LOOKUP_FAIL` trước khi chạm tới bộ giải mã. |
| **E3-04** | **IKEv2 Half-Open DoS Flood (RFC 7296 Sec 2.6):** Giả lập 25 kết nối `IKE_SA_INIT` đồng thời vượt ngưỡng `threshold = 10` mà không có Cookie | Responder từ chối cấp phát bộ nhớ và không tính Diffie-Hellman, trả về `status = COOKIE_REQUIRED` kèm thách thức 16-byte `5D5E30470090E48719C51FA4B9896BA9`. |
| **E3-05** | **PMTU Blackhole (RFC 4301 Sec 8):** Bơm gói ICMP có payload lớn (1450B) với cờ `DF = 1` (Don't Fragment) qua đường hầm có WAN MTU 1500B | Sau khi bọc ESP, kích thước gói tăng lên `1548 Bytes > 1500 Bytes`. Gateway R1 chặn gói với `DROPPED_PMTU_EXCEEDED`, báo `ICMP Type 3 Code 4` và kích hoạt kẹp `TCP MSS Clamping = 1360B`. |
| **E3-06** | **IKEv1 Aggressive Mode Offline PSK Dictionary Crack (NIST SP 800-77):** Bắt gói băm xác thực không mã hóa của IKEv1 Aggressive Mode và chạy từ điển | Bẻ khóa thành công mật khẩu `Admin@123` chỉ trong **0.011 ms**, làm đối chứng thực nghiệm giải thích tại sao SecTunnel v1.1 bắt buộc dùng IKEv2 bọc mã hóa `SK{...}` và X.509v3 PKI. |
| **E3-07** | **SPD Selector Leakage & Zero-Trust RBAC (`401 / 403 / 404`):** Bơm đồng thời gói LAN (`192.168.2.100`), gói DNS (`8.8.8.8`), gói IP đen (`198.51.100.250`) và gọi API với JWT giả / quyền Sinh viên | SPD phân tách chính xác `PROTECT`, `BYPASS` và `DISCARD`. API chặn 100% JWT giả mạo chữ ký (`HTTP 401`), chặn Sinh viên đọc cây khóa `/keys` (`HTTP 403`), và trả `HTTP 404` cho người ngoài Topology. |

---

## 4.4 Giải phẫu gói tin thực tế từ file nhị phân `.pcap` và biên dịch cấu hình Multi-Vendor 5 hãng

Bằng cách sử dụng lớp `PCAPWriter` và `IPsecPcapDissector` (`pipeline/crypto_core/pcap_tools.py`), mọi gói tin đi qua hệ thống đều được xuất ra file nhị phân `.pcap` chuẩn `libpcap` (24-byte Global Header bắt đầu bằng magic number `0xd4c3b2a1` ở định dạng little-endian). Khi đối chiếu trực tiếp khung Hex của một gói tin ICMP Ping chứa chuỗi nhạy cảm `"TOP_SECRET_BANK_SWIFT_TRANSFER_1000000_USD_2026"` trước và sau khi đi qua Gateway R1:

- **Trước khi vào đường hầm (Gói IPv4/ICMP Cleartext trong mạng LAN A — 75 Bytes):**
  ```
  0000  45 00 00 4b 03 e9 40 00 40 01 b1 b0 c0 a8 01 64  |E..K..@.@......d|
  0010  c0 a8 02 64 08 00 f2 49 12 34 00 01 54 4f 50 5f  |...d...I.4..TOP_|
  0020  53 45 43 52 45 54 5f 42 41 4e 4b 5f 53 57 49 46  |SECRET_BANK_SWIF|
  0030  54 5f 54 52 41 4e 53 46 45 52 5f 31 30 30 30 30  |T_TRANSFER_10000|
  0040  30 30 5f 55 53 44 5f 32 30 32 36                 |00_USD_2026|
  ```
  Ở dòng `0000` và `0010`, địa chỉ IP nguồn `c0 a8 01 64` (`192.168.1.100`), địa chỉ IP đích `c0 a8 02 64` (`192.168.2.100`), giao thức `01` (ICMP) và toàn bộ chuỗi ASCII `"TOP_SECRET_BANK_SWIFT_TRANSFER_1000000_USD_2026"` từ offset `001c` trở đi đều lộ rõ 100%. (Hex dump này được in ra từ chính `PacketBuilder` và `ESPCryptoEngine` với khóa kiểm thử cố định, nên checksum và ciphertext ở lần chạy khác sẽ khác nhưng cấu trúc và độ dài giữ nguyên.)

- **Sau khi đóng gói ESP Tunnel Mode `AES-256-GCM` trên đường truyền WAN (132 Bytes, +57 Bytes Overhead):**
  ```
  0000  45 00 00 84 03 e9 40 00 40 32 be 56 cb 00 71 01  |E.....@.@2.V..q.|
  0010  cb 00 71 06 c3 b8 4e 21 00 00 00 01 00 00 00 00  |..q...N!........|
  0020  00 00 00 01 95 ed 82 23 be cd b7 79 1d fd ec 69  |.......#...y...i|
  0030  d0 dc 37 67 9f 13 d1 ab 7c 14 e7 4f d7 39 cc c1  |..7g....|..O.9..|
  ...   (các dòng 0040..0070 là ciphertext, không còn ký tự ASCII đọc được)
  0080  fb fc 5c 4e                                      |..\N|
  ```
  - Offset `0000..0013` (20 Bytes Outer IPv4 Header): `Total Length = 00 84` (132), byte thứ 9 đổi từ `01` (ICMP) sang `32` (`0x32 = 50`, tức **IPsec ESP**). Địa chỉ nguồn và đích đổi thành `cb 00 71 01` (`203.0.113.1`) và `cb 00 71 06` (`203.0.113.6`).
  - Offset `0014..001b` (8 Bytes ESP Header): `SPI = c3 b8 4e 21` (`0xC3B84E21`) và `Sequence Number = 00 00 00 01`.
  - Offset `001c..0023` (8 Bytes Explicit IV): `00 00 00 00 00 00 00 01` (chính là bộ đếm `seq` đóng gói bằng `struct.pack("!Q", seq)`).
  - Offset `0024..0083` (96 Bytes): gồm 80 bytes Ciphertext (gói IP nội bộ 75 bytes + 3 bytes Padding `01 02 03` + `PadLen = 03` + `NextHeader = 04` IP-in-IP) và 16 bytes AES-GCM Auth Tag ở cuối. Toàn bộ phần này trông như chuỗi byte ngẫu nhiên, không còn dấu vết của chuỗi `"BANK"` hay địa chỉ `192.168.x.x`.
  - Kiểm tra số học: $75 + 3 + 2 = 80$ bytes ciphertext, tổng $20 + 8 + 8 + 80 + 16 = 132$ bytes, overhead $132 - 75 = 57$ bytes.

Cuối cùng, để đưa chính sách bảo mật từ mô phỏng Python vào vận hành trên thiết bị phần cứng thật mà không xảy ra lỗi gõ sai thông số giữa hai đầu đường hầm, lớp `MultiVendorConfigCompiler` trong `infra/ipsec_infra/multivendor_compiler.py` tự động biên dịch thông số của đường hầm ra 5 file cấu hình chuẩn cú pháp tại thư mục `infra/cdk.out/multivendor_configs/`:
1. **`cisco_ios_xe_vti.txt`**: Cấu hình Route-based Virtual Tunnel Interface (`interface Tunnel100`) trên router Cisco ISR/ASR dùng `crypto ikev2 proposal/profile`, `esp-gcm 256`, `set security-association replay window-size 64` và tự động gắn `ip tcp adjust-mss 1360`.
2. **`juniper_junos.txt`**: Cấu hình tường lửa Juniper SRX gắn đường hầm vào giao diện logic `st0.0` với `mtu 1420` và `version v2-only`.
3. **`fortinet_fortigate.txt`**: Cấu hình FortiOS CLI gồm `config vpn ipsec phase1-interface` và `phase2-interface` với `set proposal aes256gcm`, `set pfs enable`, `set dhgrp 14`.
4. **`strongswan_swanctl.conf`**: Cấu hình chuẩn hiện đại `swanctl.conf` cho máy chủ Linux (`proposals = aes256gcm16-sha384-modp2048`, `replay_window = 64`).
5. **`linux_xfrm_setup.sh`**: Kịch bản shell gọi trực tiếp hệ thống con XFRM trong nhân Linux (`ip xfrm state add ... aead 'rfc4106(gcm(aes))' ... replay-window 64` và `ip xfrm policy add ... dir out/in`).
