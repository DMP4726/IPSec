# CHƯƠNG 2: KIẾN TRÚC VÀ CÁC THÀNH PHẦN CỦA IPSEC

---

## TỔNG QUAN KIẾN TRÚC IPSEC

Kiến trúc IPSec (chuẩn hóa theo **RFC 4301** và **RFC 2401**) được thiết kế dưới dạng một khung kiến trúc phân tầng module hóa (Modular Framework). Thiết kế này cho phép tách biệt rõ ràng giữa giao thức bảo vệ, giải thuật mật mã, miền diễn giải DOI và cơ chế quản lý khóa:

```
                            ┌───────────────────────────────┐
                            │     Architecture (IPSec)      │
                            └───────────────┬───────────────┘
                                            │
                    ┌───────────────────────┴───────────────────────┐
                    ▼                                               ▼
         ┌─────────────────────┐                         ┌─────────────────────┐
         │    ESP Protocol     │                         │     AH Protocol     │
         │     (RFC 4303)      │                         │     (RFC 4302)      │
         └──────────┬──────────┘                         └──────────┬──────────┘
                    │        \                             /        │
                    │         \                           /         │
                    ▼          ▼                         ▼          ▼
         ┌──────────────────┐   ┌──────────────────────────────────────────────┐
         │    Encryption    │   │           Authentication Algorithm           │
         │    Algorithm     │   │      (HMAC-SHA256, SHA512, GMAC-GCM...)      │
         │ (AES, ChaCha20...)│   └──────────────────────┬───────────────────────┘
         └────────┬─────────┘                          │
                  │                                    │
                  └─────────────────┬──────────────────┘
                                    │
                                    ▼
                         ┌─────────────────────┐
                         │         DOI         │
                         │(Domain of Interp.)  │
                         └──────────┬──────────┘
                                    │
                                    ▼
                         ┌─────────────────────┐
                         │   Key Management    │
                         │ (IKEv1 / IKEv2 / SA)│
                         └─────────────────────┘
```

### Các Thành phần Trọng yếu trong Sơ đồ Kiến trúc:
1. **Giao thức Bảo mật (Protocols)**: 
   - **ESP Protocol (IP 50)**: Cung cấp cả mã hóa (Encryption) và xác thực (Authentication).
   - **AH Protocol (IP 51)**: Chỉ cung cấp xác thực (Authentication) và tính toàn vẹn, hoàn toàn không có mã hóa.
2. **Thuật toán Mật mã (Algorithms)**: 
   - **Thuật toán Mã hóa (Encryption Algorithms)**: AES-256, ChaCha20, 3DES (deprecated) phục vụ ESP.
   - **Thuật toán Xác thực (Authentication Algorithms)**: HMAC-SHA256, HMAC-SHA512, GMAC phục vụ cả ESP và AH.
3. **Miền diễn giải DOI (Domain of Interpretation - RFC 2407)**:
   - Đóng vai trò là "cầu nối từ điển chuẩn" xác định các định dạng định danh, bộ quy tắc tham số mật mã, cấu trúc khóa và các kiểu dữ liệu bảo mật được hệ thống chấp nhận trong quá trình đàm phán giữa các bên.
4. **Cơ chế Quản lý Khóa (Key Management)**:
   - Bao gồm việc tự động tạo, thương thảo, trao đổi và cập nhật khóa phiên an toàn thông qua giao thức IKE (Internet Key Exchange: IKEv1/IKEv2) và cơ sở dữ liệu SA (SADB).

> ⚠️ **NGUYÊN TẮC CỐT LÕI VỀ PHẠM VI BẢO VỆ**:
> **IPsec có khả năng bảo vệ tất cả các giao thức chạy trên nền IP (bao gồm cả TCP, UDP, ICMP, DNS...)**, nhưng **CHỈ KHI** lưu lượng đó được cấu hình để sử dụng IPsec (thông qua bộ lọc chính sách SPD / Crypto Access-List - được gọi là *"Interesting Traffic"*). Nếu một gói tin (dù là ICMP ping hay DNS query) không khớp với chính sách bảo mật đã định nghĩa, nó sẽ **KHÔNG ĐƯỢC BẢO VỆ** và được truyền đi dưới dạng văn bản rõ ràng (clear-text) hoặc bị hủy theo cấu hình tường lửa.


## 2.1 Encapsulating Security Payload (ESP)

Giao thức ESP (IP Protocol **50**) được định nghĩa chi tiết trong **RFC 4303**, là giao thức được sử dụng phổ biến nhất trong thực tế (chiếm >99% các triển khai VPN IPSec).

### 2.1.1 Hoạt động của ESP: Cách thức mã hóa và xác thực dữ liệu
ESP có khả năng cung cấp đồng thời:
- **Tính bảo mật (Confidentiality)**: Mã hóa dữ liệu gói tin.
- **Tính toàn vẹn (Integrity)**: Đảm bảo dữ liệu không bị thay đổi.
- **Tính xác thực nguồn gốc (Data Origin Authentication)**: Kiểm tra danh tính bên gửi.
- **Chống phát lại (Anti-Replay)**: Ngăn chặn tấn công Replay Attack.

#### Quy trình xử lý đóng gói ESP tại bên gửi:
1. **Xác định khối đệm (Padding Calculation)**: Thuật toán mã hóa khối (như AES có kích thước khối 128-bit = 16 bytes) đòi hỏi dữ liệu đầu vào phải là bội số của kích thước khối. ESP sẽ tính toán và bổ sung trường `Padding` cùng `Pad Length`.
2. **Mã hóa (Encryption)**: Toàn bộ Payload Data + Padding + Pad Length + Next Header được đưa vào thuật toán mã hóa (ví dụ: AES-256-CBC) sử dụng khóa mã hóa đối xứng (`Encryption Key`). Kết quả thu được là khối Ciphertext.
3. **Xác thực (Authentication)**: 
   - Mã băm xác thực được tính toán trên: `ESP Header (SPI + Sequence Number)` + `Ciphertext (IV + Payload + Padding + Trailer)`.
   - Kết quả băm (ICV - Integrity Check Value) được gắn vào cuối gói tin trong trường `Authentication Data`.
   *(Lưu ý: Đối với các chế độ xác thực mã hóa kết hợp hiện đại như AES-GCM (AEAD - Authenticated Encryption with Associated Data), quá trình mã hóa và tạo tag ICV được thực hiện song song trong cùng một bước).*

---

### 2.1.2 Các thành phần cấu trúc của gói tin ESP

Cấu trúc định dạng gói tin ESP chi tiết theo RFC 4303:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ ---
|               Security Parameters Index (SPI)                 |  | ESP Header
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  | (Clear-text)
|                      Sequence Number                          |  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ ---
|                    Payload Data (variable)                    |  |
~               [Bao gồm Initialization Vector (IV)]            ~  |
|                                                               |  | Được
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  | MÃ HÓA
|                    Padding (0-255 bytes)                      |  | (Encrypted)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  |
|          Pad Length           |          Next Header          |  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ ---
|                 Integrity Check Value (ICV)                   |    Được
~              (Authentication Data - variable)                 ~    XÁC THỰC
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

#### Phân tích chi tiết từng trường (Fields):

1. **ESP Header**:
   - **Security Parameters Index (SPI) [32 bits / 4 bytes]**: Giá trị nhận dạng duy nhất (kết hợp với địa chỉ IP đích và giao thức ESP) để trích xuất chính xác bản ghi Security Association (SA) trong SADB của máy nhận.
   - **Sequence Number [32 bits hoặc 64 bits trong ESN]**: Số thứ tự tăng dần từ 1, dùng để chống tấn công phát lại (Anti-Replay). Giá trị này không bao giờ được phép lặp lại trên cùng một khóa SA.

2. **Payload Data [Độ dài biến thiên]**:
   - Chứa dữ liệu gốc (TCP, UDP, ICMP payload trong Transport mode hoặc toàn bộ gói tin IP gốc trong Tunnel mode).
   - Thường chứa trường **IV (Initialization Vector)** ở đầu payload nếu thuật toán mã hóa yêu cầu (ví dụ AES-CBC).

3. **ESP Trailer**:
   - **Padding [0 đến 255 bytes]**:
     - Căn chỉnh độ dài dữ liệu payload thành bội số của kích thước khối mã hóa (Cipher block size).
     - Đảm bảo trường Pad Length và Next Header nằm đúng ranh giới 4-byte (32-bit alignment).
     - Ẩn giấu kích thước thực tế của gói tin nhằm chống phân tích lưu lượng (Traffic Analysis).
   - **Pad Length [8 bits / 1 byte]**: Cho biết số byte đã được đệm trong trường Padding.
   - **Next Header [8 bits / 1 byte]**: Xác định loại giao thức được chứa bên trong Payload Data (ví dụ: `6` cho TCP, `17` cho UDP, `1` cho ICMP, hoặc `4` cho IP-in-IP encapsulation).

4. **Authentication Data (ICV - Integrity Check Value)**:
   - **ICV [Độ dài biến thiên, thường là 96, 128 hoặc 256 bits]**: Chứa chữ ký băm mật mã HMAC (hoặc GCM Auth Tag). ICV được tính toán trên toàn bộ gói ESP (ngoại trừ chính trường ICV). Trường này nằm ở cuối cùng và được truyền dưới dạng rõ ràng (không mã hóa) để bên nhận kiểm tra tính toàn vẹn trước khi tiến hành giải mã.

---

## 2.2 IP Authentication Header (AH)

Giao thức AH (IP Protocol **51**) được định nghĩa trong **RFC 4302**.

### 2.2.1 Hoạt động của AH
AH được thiết kế để cung cấp:
- **Tính toàn vẹn dữ liệu (Data Integrity)** không suy chuyển.
- **Tính xác thực nguồn gốc dữ liệu (Data Origin Authentication)**.
- **Chống phát lại (Anti-Replay Protection)**.

> ⚠️ **ĐẶC ĐIỂM CỐT LÕI**: **AH HOÀN TOÀN KHÔNG CUNG CẤP TÍNH BẢO MẬT (NO ENCRYPTION)**. Toàn bộ dữ liệu truyền tải đều ở dạng văn bản rõ (clear-text). Bất kỳ ai bắt được gói tin đều có thể đọc được nội dung bên trong.

### 2.2.2 Cấu trúc gói tin AH
```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Next Header  |  Payload Len  |           RESERVED            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|               Security Parameters Index (SPI)                 |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Sequence Number                          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                 Integrity Check Value (ICV)                   |
~              (Authentication Data - variable)                 ~
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### 2.2.3 Cơ chế xác thực đặc biệt của AH và vấn đề NAT
Khác với ESP (chỉ xác thực phần bên trong ESP packet), AH xác thực **toàn bộ gói tin**, bao gồm cả **IP Header bên ngoài**.

Khi tính toán ICV cho IP Header, AH phân loại các trường trong IP Header thành:
1. **Các trường bất biến (Immutable Fields)**: Không thay đổi trong quá trình định tuyến qua mạng (ví dụ: `Source IP`, `Destination IP`, `Protocol`, `Version`). Các trường này được đưa vào thuật toán tính toán ICV.
2. **Các trường khả biến (Mutable Fields)**: Các trường có thể bị thay đổi bởi các router trên đường truyền (ví dụ: `TTL - Time to Live`, `Header Checksum`, `TOS/DSCP`). AH sẽ gán tạm thời các trường này bằng `0` trước khi tính ICV.

#### Vấn đề xung đột cốt tử giữa AH và NAT (Network Address Translation):
Khi gói tin AH đi qua thiết bị NAT (Router/Firewall thực hiện NAT/PAT):
- NAT bắt buộc phải sửa đổi trường `Source IP` hoặc `Destination IP` trong IP Header.
- Do `IP Address` là trường bất biến được đưa vào tính toán ICV của AH, khi gói tin đến đích, bên nhận tính lại ICV sẽ thấy không khớp với giá trị ICV ban đầu.
- **Hậu quả**: Gói tin AH bị Drop hoàn toàn. Do đó, **AH hoàn toàn không tương thích với NAT (Incompatible with NAT)**.

---

### 2.2.4 So sánh chuyên sâu giữa AH và ESP

| Tiêu chí So sánh | IP Authentication Header (AH) | Encapsulating Security Payload (ESP) |
| :--- | :--- | :--- |
| **Giao thức IP (IP Protocol)** | **51** | **50** |
| **RFC chuẩn hóa** | RFC 4302 | RFC 4303 |
| **Mã hóa dữ liệu (Confidentiality)** | ❌ **KHÔNG** (Dữ liệu hoàn toàn Clear-text) | ✔️ **CÓ** (AES-CBC, AES-GCM, 3DES, ChaCha20) |
| **Tính toàn vẹn (Integrity)** | ✔️ CÓ (HMAC-SHA256...) | ✔️ CÓ (HMAC-SHA256, GCM Auth Tag) |
| **Xác thực nguồn gốc (Authentication)** | ✔️ CÓ | ✔️ CÓ |
| **Chống phát lại (Anti-Replay)** | ✔️ CÓ (Dựa vào Sequence Number) | ✔️ CÓ (Dựa vào Sequence Number) |
| **Phạm vi bảo vệ** | Toàn bộ gói tin (Payload + IP Header) | Dữ liệu Payload + ESP Trailer (Không bảo vệ New IP Header) |
| **Khả năng tương thích NAT** | ❌ **KHÔNG THỂ hoạt động qua NAT** | ✔️ **HOẠT ĐỘNG TỐT** (qua NAT-Traversal UDP 4500) |
| **Mức độ phổ biến hiện nay** | Rất hiếm khi sử dụng (gần như bị loại bỏ) | **Tiêu chuẩn công nghiệp mặc định** |

---

## 2.3 Thuật toán Mật mã và Xác thực (Cryptographic Suite)

IPSec là một framework linh hoạt, cho phép cắm ghép (pluggable) các giải thuật mật mã tùy theo chính sách an ninh:

1. **Thuật toán mã hóa đối xứng (Symmetric Encryption)**:
   - **AES (Advanced Encryption Standard)**: Chuẩn mã hóa phổ biến nhất hiện nay. Hỗ trợ các độ dài khóa 128, 192, 256 bits. Các chế độ hoạt động:
     - `AES-CBC (Cipher Block Chaining)`: Cần kết hợp thêm HMAC độc lập.
     - `AES-GCM (Galois/Counter Mode)`: Thuật toán mã hóa xác thực kết hợp (AEAD), hiệu năng cực cao, tăng tốc trực tiếp trên CPU Intel/AMD thông qua chỉ lệnh phần cứng AES-NI.
   - **3DES (Triple DES)**: Đã lỗi thời (Deprecated), tốc độ chậm và độ dài khối nhỏ (64-bit), dễ bị tấn công Sweet32. Tuyệt đối không dùng trong hệ thống mới.
   - **ChaCha20-Poly1305**: Giải thuật stream cipher kết hợp Poly1305 authenticator, tối ưu cho các thiết bị nhúng và thiết bị di động không có phần cứng tăng tốc AES.

2. **Thuật toán hàm băm xác thực (Authentication / Integrity)**:
   - **SHA-2 (Secure Hash Algorithm 2)**: `HMAC-SHA-256`, `HMAC-SHA-384`, `HMAC-SHA-512`. Khuyến nghị tối thiểu sử dụng SHA-256.
   - **MD5 và SHA-1**: Đã bị bẻ gãy về mặt mật mã học (va chạm hàm băm), đã bị loại bỏ hoàn toàn trong các khuyến nghị an ninh hiện đại (RFC 8221).

---

## 2.4 Quản lý khóa và Cơ sở dữ liệu chính sách (DOI, SPD, SAD)

### 2.4.1 Cơ sở dữ liệu chính sách bảo mật (SPD - Security Policy Database)
- SPD là nơi người quản trị định nghĩa các chính sách: Lưu lượng nào cần được bảo mật, lưu lượng nào cho phép đi qua không mã hóa (Bypass), và lưu lượng nào bị chặn (Discard).
- SPD sử dụng các bộ lọc (Selectors) gồm: Địa chỉ IP nguồn/đích, Cổng nguồn/đích, và Giao thức giao vận.

### 2.4.2 Cơ sở dữ liệu thỏa thuận bảo mật (SAD - Security Association Database)
- Khi một kết nối IPSec được thiết lập thành công, các thông số bảo mật cụ thể sẽ được lưu trong **SAD** dưới dạng một bản ghi **SA (Security Association)**.
- Một bản ghi SA bao gồm:
  - Chỉ số SPI (Security Parameters Index).
  - Địa chỉ IP đích của tunnel.
  - Loại giao thức bảo mật (AH hoặc ESP).
  - Khóa mật mã (Keys: Encryption Key, Authentication Key).
  - Thuật toán mật mã đang dùng (AES-256, SHA-256...).
  - Thời gian tồn tại của khóa (Lifetime: tính theo giây hoặc số byte truyền dẫn).
  - Trạng thái của Cửa sổ trượt Anti-replay.

> 📌 **Lưu ý quan trọng**: Security Association (SA) là **đơn hướng (simplex / unidirectional)**. Do đó, để truyền thông 2 chiều giữa Router A và Router B, hệ thống bắt buộc phải thiết lập **ít nhất 2 SA**: một Inbound SA (nhận dữ liệu) và một Outbound SA (gửi dữ liệu).

### 2.4.3 Domain of Interpretation (DOI)
- Định nghĩa trong **RFC 2407**, DOI chỉ định định dạng định danh, các loại chính sách an ninh và các bộ tham số mật mã được phép sử dụng trong môi trường giao tiếp IPSec.
