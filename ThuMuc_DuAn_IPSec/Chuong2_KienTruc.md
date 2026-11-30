# CHƯƠNG 2: PHÂN TÍCH CƠ CHẾ MẬT MÃ HỌC TRONG IKEv2, ESP (CBC vs GCM / AEAD) VÀ AH

## 2.1 Cơ chế trao đổi khóa IKEv2 (RFC 7296), toán học Diffie-Hellman / ECDH và hàm dẫn xuất khóa `prf+`

Để hai Gateway VPN có thể mã hóa lưu lượng tốc độ cao bằng thuật toán đối xứng (như AES-256) trên một kênh truyền Internet không tin cậy, chúng phải giải quyết bài toán thiết lập và đồng bộ khóa phiên tự động thông qua giao thức **IKEv2 (Internet Key Exchange version 2 - RFC 7296)**. Trong hệ thống SecTunnel, toàn bộ toán học của pha này được cài đặt tại hai module `pipeline/crypto_core/ikev2_math.py` và `pipeline/crypto_core/ikev2_wire_and_pki.py`.

### 2.1.1 Toán học Diffie-Hellman MODP Group 14 (2048-bit) và lỗi lệch byte `0x00` khi cài đặt thực tế

Ở pha đầu tiên `IKE_SA_INIT` (2 gói tin trao đổi ban đầu), Initiator (Gateway R1) và Responder (Gateway R2) thống nhất nhóm toán học Diffie-Hellman để sinh khóa bí mật chung mà không bao giờ gửi khóa đó qua mạng. Nhóm tiêu chuẩn bắt buộc đối với hệ thống doanh nghiệp theo RFC 8221 là **MODP Group 14 (RFC 3526 Section 3)** sử dụng số nguyên tố an toàn (Safe Prime) $p$ dài 2048 bits ($p = 2q + 1$, trong đó $q$ cũng là số nguyên tố lớn 2047 bits) và phần tử sinh $g = 2$.

Trong hàm `compute_dh_keypair()`, mỗi bên rút ngẫu nhiên một số mũ bí mật 256 bits từ nguồn entropy của hệ điều hành `os.urandom(32)`, chuyển thành số nguyên lớn `priv` nằm trong khoảng $[2, p-2]$, rồi dùng hàm lũy thừa modulo nhanh (Modular Exponentiation - thuật toán bình phương và nhân có độ phức tạp $O(\log_2 a)$) tích hợp sẵn trong CPython `pow(DH_G, priv, DH_P)` để tính khóa công khai:

$$KE_i = g^a \bmod p, \quad KE_r = g^b \bmod p$$

Khi nhận được khóa công khai của đối phương trong payload `KE (#34)`, bên nhận tính khóa bí mật chia sẻ $K$:

$$K = (KE_r)^a \bmod p = (KE_i)^b \bmod p = g^{a \cdot b} \bmod p$$

Trong quá trình code và chạy thử nghiệm Spike `S0.03` (`spikes/s0.03/spike.py`), nhóm đã gặp hai vấn đề kỹ thuật rất đáng chú ý nếu không đọc kỹ đặc tả RFC:

1. **Lỗ hổng Small Subgroup Confinement Attack (RFC 6989):** Nếu kẻ tấn công MITM chặn gói `IKE_SA_INIT` và thay thế giá trị khóa công khai $KE_{\text{peer}}$ bằng các giá trị suy biến như $1$, $p-1$, hoặc $p$, phép tính $1^a \bmod p$ sẽ luôn ra kết quả cố định bằng $1$, khiến khóa chung $K$ bị đoán trước hoàn toàn. Do đó, trong hàm `compute_dh_shared_secret()`, trước khi gọi hàm `pow()`, chúng tôi bắt buộc đặt chốt chặn kiểm tra biên nghiêm ngặt:
   ```python
   if peer_public_int <= 1 or peer_public_int >= (DH_P - 1):
       raise ValueError("Khóa công khai Diffie-Hellman không hợp lệ (Vi phạm 1 < KE < p-1, nghi vấn Small Subgroup Attack)")
   ```
2. **Lỗi lệch độ dài mảng byte khi số nguyên lớn $K$ có các bit cao bằng 0:** Ban đầu khi chuyển số nguyên `shared_int` sang kiểu `bytes` để đưa vào hàm băm HMAC-SHA256, nhóm dùng công thức động `(shared_int.bit_length() + 7) // 8`. Cách viết này chạy đúng ở 99% trường hợp, nhưng cứ khoảng vài trăm lần chạy ngẫu nhiên lại có một lần số nguyên $K$ sinh ra nhỏ hơn $2^{2040}$ (tức là byte đầu tiên có giá trị `0x00`). Khi đó công thức theo `bit_length()` chỉ xuất ra 255 bytes thay vì đủ 256 bytes, trong khi chuẩn RFC 7296 Section 2.14 quy định chuỗi byte của $g^{ir}$ phải có độ dài cố định đúng bằng kích thước bit của mô-đun $p$ (2048 bits = 256 octets, có đệm các byte `0x00` ở đầu nếu thiếu). Nhóm đã sửa lại thành hằng số cứng `DH_BYTE_LEN = 256` và gọi `shared_int.to_bytes(256, byteorder="big")`, đảm bảo hai đầu dẫn xuất khóa đồng nhất 100% trên mọi tập test.

Bên cạnh MODP 2048-bit, để tăng tốc độ bắt tay cho các hệ thống tần suất cao, nhóm đã cài đặt thêm lớp `ECDHKeyExchange` hỗ trợ **ECDH Group 19 (NIST P-256 / `secp256r1`, độ dài KE chỉ 64 bytes gồm tọa độ $X \parallel Y$ không nén)** và **Group 20 (NIST P-384 / `secp384r1`, độ dài KE 96 bytes)** theo đúng RFC 5903.

### 2.1.2 Cơ chế dẫn xuất hạt giống `SKEYSEED` và mở rộng đệ quy `prf+` thành 7 nhánh khóa

Một sai lầm phổ biến khi tự cài đặt giao thức mật mã là dùng trực tiếp khóa chung Diffie-Hellman $K$ làm khóa mã hóa AES. Trên thực tế, các bit của $K = g^{ab} \bmod p$ không phân bố đều hoàn toàn trên không gian $\{0,1\}^{2048}$, và hệ thống cần nhiều khóa độc lập cho hai chiều gửi/nhận cũng như tách riêng khóa mã hóa và khóa xác thực.

Theo RFC 7296 Section 2.14, cả hai đầu trước hết gom hai chuỗi ngẫu nhiên `Nonce_i` (32 bytes) và `Nonce_r` (32 bytes) làm khóa cho hàm giả ngẫu nhiên `PRF_HMAC_SHA2_256` để nén khóa chung $K$ (256 bytes) thành hạt giống `SKEYSEED` dài 32 bytes (256 bits):

$$\text{SKEYSEED} = \text{prf}(N_i \parallel N_r, \, g^{ir}) = \text{HMAC-SHA256}(N_i \parallel N_r, \, K)$$

Từ hạt giống 32 bytes này, hệ thống cần 224 bytes vật liệu khóa để chia cho 7 khóa con (mỗi khóa 32 bytes). Vì đầu ra của một lần gọi HMAC-SHA256 chỉ có 32 bytes, IKEv2 định nghĩa hàm mở rộng khóa đệ quy phản hồi `prf+` (RFC 7296 Section 2.13) được cài đặt trong `ikev2_math.py` như sau:

```python
def prf_plus(key: bytes, seed: bytes, total_bytes: int) -> bytes:
    output = bytearray()
    prev_block = b""
    counter = 1
    while len(output) < total_bytes:
        block = hmac.new(key, prev_block + seed + bytes([counter]), hashlib.sha256).digest()
        output.extend(block)
        prev_block = block
        counter += 1
    return bytes(output[:total_bytes])
```

Với đầu vào $S = N_i \parallel N_r \parallel \text{SPI}_i \parallel \text{SPI}_r$ (dài $32 + 32 + 8 + 8 = 80\text{ bytes}$), hàm `prf_plus(skeyseed, S, 224)` chạy 7 vòng lặp ($T_1 \dots T_7$) để cắt ra đúng 7 khóa độc lập tuyến tính:
- `SK_d = keymat[0:32]`: Khóa dẫn xuất (Derivation Key) dùng riêng để sinh khóa phiên `KEYMAT` cho các cặp Child SA của giao thức ESP/AH ở tầng dữ liệu.
- `SK_ai = keymat[32:64]` và `SK_ar = keymat[64:96]`: Cặp khóa xác thực toàn vẹn (Integrity Key) cho các gói điều khiển IKE chiều Initiator $\to$ Responder và Responder $\to$ Initiator.
- `SK_ei = keymat[96:128]` và `SK_er = keymat[128:160]`: Cặp khóa mã hóa AES-256 cho payload `SK (#46)` của các gói điều khiển IKE từ gói thứ 3 trở đi.
- `SK_pi = keymat[160:192]` và `SK_pr = keymat[192:224]`: Cặp khóa đưa vào công thức băm danh tính `prf(SK_p, ID')` khi tạo chữ ký xác thực `AUTH` ở gói thứ 3 và thứ 4.

### 2.1.3 Phòng chống tấn công cạn kiệt CPU bằng Stateless Cookie (RFC 7296 Section 2.6) và bọc ẩn danh `IKE_AUTH`

Phép tính lũy thừa modulo 2048-bit $g^b \bmod p$ tốn khoảng vài mili-giây CPU. Nếu một mạng botnet thực hiện tấn công DDoS bằng cách bắn hàng chục nghìn gói tin `IKE_SA_INIT` đầu tiên với địa chỉ IP nguồn giả mạo (IP Spoofing), Gateway Responder sẽ cạn kiệt cả bộ nhớ lưu trạng thái Half-Open SA lẫn chu kỳ CPU để tính toán Diffie-Hellman.

Để giải quyết triệt để điểm yếu này, chúng tôi cài đặt lớp `IKEv2StatelessCookie`. Khi số lượng phiên đang chờ vượt ngưỡng `half_open_threshold = 10`, Responder hoàn toàn không cấp phát bộ nhớ và không gọi hàm Diffie-Hellman. Thay vào đó, Responder tính một mã băm 16 bytes cực nhẹ ($\approx 2\,\mu\text{s}$):

$$\text{Cookie} = \text{HMAC-SHA256}(\text{GatewaySecretSeed}, \, \text{IP}_i \parallel \text{SPI}_i \parallel N_i)[0..16]$$

Responder trả về ngay gói thông báo `HDR, N(COOKIE)` và quên luôn gói tin vừa nhận (0 bytes memory state). Chỉ khi máy khách thực sự sở hữu địa chỉ $\text{IP}_i$ đó, nó mới nhận được gói phản hồi và gửi lại gói `IKE_SA_INIT` lần 2 có đính kèm đúng 16 bytes `Cookie` này. Lúc đó Responder chỉ cần tính lại HMAC để đối chiếu bằng `hmac.compare_digest()`; nếu khớp mới bắt đầu tính toán Diffie-Hellman.

Sang pha thứ hai `IKE_AUTH` (Gói 3 và Gói 4), toàn bộ các trường nhạy cảm gồm định danh `IDi`/`IDr`, chứng chỉ số X.509v3 `CERT (#37)`, chữ ký xác thực `AUTH (#39)` và bộ chọn lưu lượng `TSi/TSr` đều được đóng gói bên trong `SK (Encrypted and Authenticated) Payload #46` (cài đặt trong hàm `IKEv2WirePacketCodec.wrap_encrypted_sk_payload()`). Thiết kế này khắc phục triệt để lỗ hổng nghiêm trọng nhất của giao thức cũ **IKEv1 Aggressive Mode**: trong IKEv1 Aggressive Mode, Responder gửi mã băm xác thực PSK hoàn toàn ở dạng không mã hóa ngay ở gói số 2, cho phép kẻ nghe lén bắt gói tin và chạy tấn công từ điển offline (Offline Dictionary Attack). Thực nghiệm E3-06 của nhóm chứng minh một khóa PSK yếu trong IKEv1 Aggressive Mode bị bẻ khóa chỉ sau **0.011 ms**, trong khi với IKEv2 kẻ nghe lén đứng trên đường WAN thậm chí không thể nhìn thấy danh tính hay chữ ký `AUTH` của hai đầu đường hầm.

---

## 2.2 Phân tích chuyên sâu cơ chế hoạt động của chế độ mã hóa CBC và GCM (AEAD) trong giao thức ESP (RFC 4303)

Trong mặt phẳng dữ liệu (Data Plane), giao thức **ESP (IP Protocol 50 - RFC 4303)** đảm nhận việc mã hóa và bảo vệ toàn vẹn cho từng gói tin đi qua đường hầm. Khi xây dựng lớp `ESPCryptoEngine` trong `pipeline/crypto_core/esp_ah_engine.py`, chúng tôi đã cài đặt đầy đủ cả hai trường phái mật mã đối xứng của IPSec để đối chiếu trực tiếp: mô hình **Encrypt-then-MAC 2 lượt truyền thống (`AES-256-CBC + HMAC-SHA256-128`)** và mô hình **Mật mã xác thực 1 lượt hiện đại AEAD (`AES-256-GCM` chuẩn RFC 4106 & `ChaCha20-Poly1305` chuẩn RFC 7634)**.

### 2.2.1 Cấu trúc toán học và luồng đóng gói của chế độ `AES-256-CBC + HMAC-SHA256-128`

Thuật toán AES-256 làm việc trên các khối dữ liệu kích thước cố định 128 bits (16 bytes) với khóa dài 256 bits (32 bytes, tương ứng 14 vòng biến đổi SubBytes, ShiftRows, MixColumns, AddRoundKey). Ở chế độ **CBC (Cipher Block Chaining - RFC 3602)**, mỗi khối văn bản rõ $P_i$ (16 bytes) phải được XOR với khối bản mã liền trước $C_{i-1}$ trước khi đưa vào hàm mã hóa khối $E_{K_{\text{enc}}}$:

$$C_1 = E_{K_{\text{enc}}}(P_1 \oplus \text{IV}), \quad C_i = E_{K_{\text{enc}}}(P_i \oplus C_{i-1}) \quad (i \ge 2)$$

Để hiểu tại sao chế độ CBC trong ESP lại phát sinh nhiều chi phí băng thông (overhead) và độ trễ xử lý, cần nhìn vào 4 ràng buộc kỹ thuật khi chúng tôi viết hàm `encapsulate()` cho nhánh CBC:

1. **Yêu cầu bắt buộc đối với Initialization Vector (IV 16 bytes):** Trong chế độ CBC, nếu hai gói tin sử dụng lại cùng một IV hoặc IV có thể đoán trước (ví dụ dùng bộ đếm tuần tự 1, 2, 3), kẻ tấn công có thể thực hiện tấn công lựa chọn bản rõ (Chosen-Plaintext Attack - như kiểu tấn công BEAST) để kiểm tra xem khối đầu tiên của gói tin có trùng với giá trị dự đoán hay không. Do đó, RFC 3602 bắt buộc mỗi gói ESP sử dụng AES-CBC phải sinh một `IV` ngẫu nhiên không đoán trước được dài đúng 16 bytes (`iv = os.urandom(16)`) và đính kèm nguyên văn 16 bytes này vào ngay sau 8 bytes ESP Header.
2. **Bài toán căn chỉnh Padding theo bội số 16-byte:** Vì phép mã hóa khối AES-CBC chỉ nhận đầu vào có độ dài chia hết cho 16 bytes, phần dữ liệu cần mã hóa — bao gồm `Original IPv4 Packet` (trong Tunnel Mode) + `Padding` + `Pad Length (1 byte)` + `Next Header (1 byte)` — phải được đệm sao cho tổng số byte là bội số của 16. Công thức tính độ dài đệm chính xác mà nhóm cài đặt là:
   ```python
   block_align = 16
   current_len = len(payload_to_protect) + 2  # +2 bytes cho PadLen và NextHeader
   pad_len = (block_align - (current_len % block_align)) % block_align
   padding = bytes([(i + 1) for i in range(pad_len)])
   esp_trailer = padding + struct.pack("!BB", pad_len, eff_next_header)
   ```
   Ví dụ, với một gói tin IP gốc dài 1400 bytes, khi cộng thêm 2 bytes Trailer sẽ thành 1402 bytes. Để chia hết cho 16 (bội số gần nhất là $1408 = 16 \times 88$), hệ thống phải chèn thêm $1408 - 1402 = 6\text{ bytes}$ đệm có giá trị `0x01 0x02 0x03 0x04 0x05 0x06`. Trong trường hợp xấu nhất (khi `len(payload) + 2` chia 16 dư 1), gói tin phải chịu tới **15 bytes padding**.
3. **Tính phụ thuộc tuần tự (Sequential Dependency) ở chiều mã hóa:** Từ công thức $C_i = E_{K_{\text{enc}}}(P_i \oplus C_{i-1})$, CPU không thể tính khối $C_2$ nếu chưa tính xong khối $C_1$. Điều này có nghĩa là dù vi xử lý hiện đại có các thanh ghi vector SIMD (AVX2/AVX-512) và tập lệnh phần cứng `AES-NI` có khả năng thực thi nhiều phép AES theo kiểu đường ống (pipelining), chiều mã hóa của AES-CBC vẫn bị khóa chặt vào thực thi tuần tự từng khối 16 bytes một.
4. **Duyệt bộ nhớ lượt thứ hai để tính chữ ký toàn vẹn HMAC-SHA256-128 (RFC 4868):** Bản thân AES-CBC chỉ cung cấp tính bí mật (Confidentiality), hoàn toàn không phát hiện được việc bản mã bị sửa đổi. Do đó sau khi mã hóa xong toàn bộ `ciphertext`, CPU phải đọc lại toàn bộ vùng nhớ gồm `ESP Header (8B) + IV (16B) + Ciphertext` một lần nữa để đẩy qua hàm băm `HMAC-SHA256` với một khóa thứ hai `auth_key` (32 bytes), rồi cắt lấy 128 bits đầu tiên (16 bytes) làm trường `ICV (Integrity Check Value)`:
   ```python
   auth_input = esp_header + iv + ciphertext
   icv = hmac.new(self.auth_key, auth_input, hashlib.sha256).digest()[:16]
   ```

### 2.2.2 Cấu trúc toán học và ưu thế vượt trội của chế độ `AES-256-GCM` (AEAD - RFC 4106)

Để loại bỏ nút thắt cổ chai của mô hình 2 lượt `CBC + HMAC`, chuẩn IETF RFC 4106 và RFC 8221 chuyển sang mô hình **AEAD (Authenticated Encryption with Associated Data)** với đại diện tiêu biểu nhất là **`AES-256-GCM` (Galois/Counter Mode)**.

Về mặt cấu trúc toán học, `AES-256-GCM` kết hợp hai cơ chế chạy song song trong cùng một lượt đọc dữ liệu:
1. **Mã hóa dòng bằng chế độ đếm Counter (`AES-CTR`):** Thay vì mã hóa trực tiếp từng khối văn bản rõ phụ thuộc vào khối trước như CBC, `AES-GCM` đưa một bộ đếm 128-bit `Counter_0, Counter_1, Counter_2...` vào hàm mã hóa khối AES để sinh ra một luồng khóa giả ngẫu nhiên (Keystream), sau đó chỉ việc XOR luồng khóa đó với văn bản rõ $P_i$:
   $$C_i = P_i \oplus E_{K_{\text{enc}}}(\text{Counter}_i)$$
   Vì giá trị của $\text{Counter}_1, \text{Counter}_2, \dots, \text{Counter}_n$ đã biết trước ngay từ đầu, CPU có thể đẩy đồng thời 4 đến 8 khối Counter vào đường ống phần cứng `AES-NI` để mã hóa **song song hoàn toàn (Fully Parallelizable)** ở cả chiều mã hóa lẫn chiều giải mã!
2. **Xác thực toàn vẹn bằng phép nhân đa thức trên trường hữu hạn Galois $GF(2^{128})$ (`GHASH`):** Ngay khi khối bản mã $C_i$ vừa được tạo ra còn nằm nóng trên thanh ghi CPU (CPU Registers / L1 Cache), nó được nhân ngay với khóa con băm $H = E_{K_{\text{enc}}}(0^{128})$ trong trường hữu hạn $GF(2^{128})$ theo đa thức bất khả quy $x^{128} + x^7 + x^2 + x + 1$. Trên các vi xử lý x86_64 và ARM64 hiện đại, phép nhân đa thức không nhớ (Carry-less Multiplication) này được thực thi chỉ trong 1 chu kỳ xung nhịp nhờ tập lệnh chuyên dụng `PCLMULQDQ`.

Khi cài đặt `AES-256-GCM` cho gói tin ESP theo chuẩn RFC 4106 trong `pipeline/crypto_core/esp_ah_engine.py`, chúng tôi thiết kế cấu trúc **Nonce 12 bytes (96 bits)** và **AAD (Additional Authenticated Data)** như sau:

```
+-----------------------------------+---------------------------------------------------+
|   Salt cố định từ KEYMAT (4B)     |   Explicit IV / Sequence Counter trên gói (8B)    |
|   (Ẩn trong SAD, không gửi qua dây)|   (Đặt ngay sau ESP Header trên đường truyền)    |
+-----------------------------------+---------------------------------------------------+
|<------------------------ Nonce 12 Bytes (96-bit) đưa vào AES-GCM -------------------->|
```

- **Tiết kiệm 50% kích thước IV trên đường truyền (8 bytes so với 16 bytes):** Khác với AES-CBC cần IV ngẫu nhiên 16 bytes, AES-GCM chỉ yêu cầu Nonce 12 bytes là **duy nhất (Unique / Never Reused)** cho mỗi lần gọi dưới cùng một khóa. RFC 4106 tận dụng đặc tính này cực kỳ thông minh: 4 bytes đầu tiên của Nonce là giá trị `Salt` được dẫn xuất sẵn từ hàm `derive_child_sa_keymat()` trong pha IKEv2 và lưu cố định trong bảng SAD ở hai đầu (không cần gửi trên đường dây). Mỗi gói tin ESP chỉ cần mang theo 8 bytes `Explicit IV` (được gán trực tiếp bằng bộ đếm `struct.pack("!Q", seq)`).
- **Giảm kích thước Padding từ biên 16-byte xuống biên 4-byte:** Vì `AES-CTR` là mã hóa dòng (stream cipher), nó có thể mã hóa dữ liệu có độ dài byte bất kỳ mà không cần đệm đủ khối 16 bytes của AES. Trong gói ESP dùng `AES-GCM`, trường `Padding` chỉ còn nhiệm vụ duy nhất là căn chỉnh sao cho trường `Pad Length` và `Next Header` nằm đúng biên 32-bit (4 bytes) theo yêu cầu của RFC 4303. Do đó `block_align = 4`, và độ dài padding tối đa chỉ từ **0 đến 3 bytes** (thay vì 0 đến 15 bytes như AES-CBC).
- **Bảo vệ chống giả mạo Header bằng AAD:** Phần `ESP Header` 8 bytes (`SPI` 4 bytes + `Sequence Number` 4 bytes) phải giữ ở dạng cleartext để Gateway nhận tra cứu khóa, nhưng không được phép bị kẻ tấn công sửa đổi. Chúng tôi truyền `aad = esp_header` vào hàm `aesgcm.encrypt(nonce_12, plaintext, aad)`. Nhờ vậy, 16 bytes `GCM Auth Tag` ở cuối gói tin bảo vệ đồng thời tính toàn vẹn của cả `SPI`, `Sequence Number` lẫn toàn bộ `Ciphertext`.

Đối với các thiết bị nhúng IoT, router nhánh dùng vi xử lý ARM/MIPS giá rẻ không được trang bị tập lệnh phần cứng `AES-NI`, nhóm cũng cài đặt đầy đủ thuật toán AEAD thứ hai là **`ChaCha20-Poly1305` (RFC 7634)**. Thuật toán này chỉ sử dụng ba phép toán số học cơ bản trên từ 32-bit là Cộng - Xoay bit - XOR (**ARX: Add-Rotate-XOR**), đạt tốc độ rất cao thuần túy bằng phần mềm và kháng hoàn toàn tấn công kênh kề thời gian (Cache-Timing Side-Channel) do không dùng bảng tra S-Box trong bộ nhớ như AES.

### 2.2.3 Phân tích rủi ro thực tế: Lỗ hổng Padding Oracle trong CBC vs Tính an toàn của AEAD

Một câu hỏi lý thuyết rất quan trọng trong môn Mật mã học là: *"Tại sao thứ tự kết hợp trong IPSec ESP bắt buộc phải là Encrypt-then-MAC (Mã hóa trước rồi mới tính HMAC trên bản mã) hoặc dùng AEAD, mà không được phép giải mã AES-CBC trước khi kiểm tra chữ ký ICV?"*

Trong quá trình viết hàm `decapsulate()` tại `pipeline/crypto_core/esp_ah_engine.py`, nếu lập trình viên mắc lỗi gọi hàm giải mã `_decrypt_aes_cbc()` và kiểm tra tính hợp lệ của các byte đệm `0x01, 0x02...` cùng `pad_len` **trước khi** kiểm tra chữ ký `HMAC-SHA256 ICV`, hệ thống sẽ lập tức trở thành một **Padding Oracle (Vaudenay Attack)**. Khi đó, kẻ tấn công có thể bắt một gói tin ESP, thay đổi từng byte cuối của khối bản mã $C_{i-1}$ để tác động trực tiếp lên các byte cuối của khối văn bản rõ $P_i = D_K(C_i) \oplus C_{i-1}$ sau khi giải mã. Dựa vào sự khác biệt trong thông báo lỗi hoặc thời gian phản hồi giữa lỗi `"PAD_CORRUPTED"` và lỗi `"ICV_MISMATCH"`, kẻ tấn công có thể khôi phục toàn bộ văn bản rõ $P_i$ từng byte một chỉ sau tối đa $256 \times 16 = 4096$ lần thử cho mỗi khối mà không cần biết khóa AES!

Để miễn nhiễm 100% với tấn công Padding Oracle và Timing Side-Channel, hàm `decapsulate()` của SecTunnel tuân thủ nghiêm ngặt quy tắc:
1. Kiểm tra chữ ký `ICV` trên bản mã bằng hàm so sánh thời gian hằng số `hmac.compare_digest(icv_received, expected_icv)` (hoặc để `AESGCM.decrypt()` xác thực thẻ `GHASH Tag` trước khi nhả bất kỳ byte văn bản rõ nào).
2. Nếu chữ ký `ICV` sai lệch dù chỉ 1 bit, hàm lập tức ném ngoại lệ `ValueError("ICV_MISMATCH_DETECTED")` và hủy gói tin ngay ở dạng ciphertext, tuyệt đối không gọi vào bộ giải mã AES và không chạm vào bước đọc `pad_len`.

### 2.2.4 Bảng tổng hợp đối chiếu kỹ thuật & số liệu thực tế giữa `AES-256-CBC + HMAC-SHA256` và `AES-256-GCM`

Dưới đây là bảng đối chiếu trực tiếp cả về cấu trúc lý thuyết lẫn kết quả đo thực nghiệm trên hệ thống SecTunnel (trích xuất từ `artifacts/benchmarks/e1_crypto_throughput.json`):

| Thông số kỹ thuật & Thực nghiệm | `AES-256-CBC + HMAC-SHA256-128` (RFC 3602 + 4868) | `AES-256-GCM` (AEAD - RFC 4106) | `ChaCha20-Poly1305` (AEAD - RFC 7634) |
| :--- | :--- | :--- | :--- |
| **Kích thước khóa cần cấp từ `KEYMAT`** | **64 Bytes** (`32B AES Enc Key` + `32B HMAC Auth Key`) | **36 Bytes** (`32B AES Key` + `4B Implicit Salt`) | **36 Bytes** (`32B ChaCha20 Key` + `4B Implicit Salt`) |
| **Kích thước IV / Nonce gửi trên gói ESP** | **16 Bytes** (Random IV bắt buộc không đoán trước) | **8 Bytes** (Explicit Sequence Counter IV) | **8 Bytes** (Explicit Sequence Counter IV) |
| **Căn chỉnh khối Padding (`block_align`)** | Bội số **16 Bytes** (Padding từ `0..15 Bytes`) | Bội số **4 Bytes** (Padding từ `0..3 Bytes`) | Bội số **4 Bytes** (Padding từ `0..3 Bytes`) |
| **Tổng Byte Overhead (Tunnel Mode, gói 1400B)** | **+68 Bytes** (`20B IP + 8B ESP + 16B IV + 6B Pad + 2B Trl + 16B ICV`) | **+56 Bytes** (`20B IP + 8B ESP + 8B IV + 2B Pad + 2B Trl + 16B Tag`) | **+56 Bytes** (Tiết kiệm 12 Bytes mỗi gói so với CBC) |
| **Số lượt duyệt bộ nhớ & Khả năng song song** | **2 lượt**; chiều mã hóa CBC bị khóa tuần tự từng khối 16B | **1 lượt duy nhất**; song song hóa toàn phần cả CTR và GHASH | **1 lượt duy nhất**; tối ưu bằng phép toán 32-bit ARX |
| **Thông lượng đo thực tế ở gói WAN `1420B`** | **38.97 MB/s** (`0.327 Gbps` • Trễ: `34.75 us/gói`) | **78.65 MB/s** (`0.660 Gbps` • Trễ: `17.22 us/gói` — **Nhanh gấp 2.02x**) | **57.14 MB/s** (`0.479 Gbps` • Trễ: `23.70 us/gói`) |
| **Thông lượng đo thực tế ở gói Jumbo `9000B`** | **95.20 MB/s** (`0.799 Gbps` • Trễ: `90.16 us/gói`) | **656.84 MB/s** (`5.510 Gbps` • Trễ: `13.07 us/gói` — **Nhanh gấp 6.90x**) | **234.65 MB/s** (`1.968 Gbps` • Trễ: `36.58 us/gói`) |

---

![Hình 2.1: Cấu trúc gói ESP Tunnel Mode với AES-256-GCM, đo từ gói thực tế 75 B thành 132 B](../artifacts/figures/fig_esp_layout.png)

## 2.3 Cơ chế xác thực của giao thức AH (RFC 4302) và bài toán xử lý các trường khả biến (Mutable Fields)

Khác với ESP chỉ bảo vệ toàn vẹn từ trường `ESP Header` trở vào trong, giao thức **AH (Authentication Header - IP Protocol 51, RFC 4302)** được thiết kế khi người dùng không cần mã hóa nội dung nhưng muốn ký xác thực toàn vẹn lên cả **Outer IPv4 Header** để chống giả mạo địa chỉ IP ở mức gói tin.

Khi cài đặt lớp `AHCryptoEngine` trong `pipeline/crypto_core/esp_ah_engine.py`, cấu trúc 28 bytes của AH Header được đóng gói bằng `struct.pack("!BBHII16s", next_hdr, 5, 0, self.spi, seq, icv)` trong đó trường `Payload Length = 5` (tính theo công thức chuẩn RFC 4302 Section 2.2: tổng số từ 32-bit của AH Header trừ đi 2, tức là $(28 / 4) - 2 = 5$).

Vấn đề hóc búa nhất khi code giao thức AH là: nếu bên gửi đưa nguyên văn 20 bytes của Outer IPv4 Header vào hàm `HMAC-SHA256`, thì khi gói tin đi qua chỉ một Router trung gian trên đường WAN, Router đó sẽ giảm trường `TTL` (Byte thứ 8) đi 1 đơn vị, có thể đánh dấu lại trường `ToS/DSCP` (Byte thứ 1) để phân loại QoS, và tính lại trường `Header Checksum` (Bytes 10..11). Khi tới Gateway đích, 20 bytes IPv4 Header lúc này đã khác với lúc xuất phát, dẫn tới chữ ký HMAC của AH luôn báo lỗi `ICV_MISMATCH`!

Để giải quyết bài toán này theo đúng RFC 4302 Section 3.3.3.1, chúng tôi cài đặt phương thức tĩnh `_zero_mutable_ipv4_header(ipv4_header_20b: bytes)`:

```python
@staticmethod
def _zero_mutable_ipv4_header(ipv4_header_20b: bytes) -> bytes:
    """Zero hóa các trường khả biến trong IPv4 Header 20 bytes theo RFC 4302 Sec 3.3.3.1."""
    hdr = bytearray(ipv4_header_20b[:20])
    hdr[1] = 0x00   # Type of Service (ToS / DSCP / ECN)
    hdr[6] = 0x00   # Flags & Fragment Offset (High byte)
    hdr[7] = 0x00   # Fragment Offset (Low byte)
    hdr[8] = 0x00   # Time to Live (TTL)
    hdr[10] = 0x00  # Header Checksum (High byte)
    hdr[11] = 0x00  # Header Checksum (Low byte)
    return bytes(hdr)
```

Nhờ bước chuẩn hóa (canonicalization) này, các trường bất biến (**Immutable Fields**) như `Version/IHL` (Byte 0), `Total Length` (Bytes 2..3), `Identification` (Bytes 4..5), `Protocol = 51` (Byte 9), `Source IP` (Bytes 12..15) và `Destination IP` (Bytes 16..19) vẫn được khóa chặt vào chữ ký `HMAC-SHA256-128` (cắt 16 bytes), trong khi các trường khả biến được đặt về `0x00` ở cả lúc ký và lúc thẩm tra. Trong unit test `test_ah_zero_mutable_fields_survives_router_ttl_and_tos_changes()`, chúng tôi đã mô phỏng Router trung gian sửa trực tiếp `ah_pkt[1] = 0x28` (DSCP) và giảm `ah_pkt[8] = 59` (TTL) trên gói tin AH đang bay; đầu nhận vẫn xác thực chữ ký AH khớp 100%, nhưng ngay khi thử đảo 1 bit ở byte thứ 15 (thuộc trường bất biến `Source IP`), động cơ AH lập tức bắt được và ném lỗi `ICV_MISMATCH_DETECTED`.
