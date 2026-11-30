# CHƯƠNG 1: ĐẶT VẤN ĐỀ, PHÂN TÍCH MỐI ĐE DỌA TẦNG MẠNG VÀ KIẾN TRÚC IPSEC (RFC 4301)

## 1.1 Phân tích các lỗ hổng kỹ thuật của giao thức IPv4 dưới góc độ mật mã học

Khi thiết kế gói tin IPv4 trong RFC 791, mục tiêu duy nhất của tầng mạng (Layer 3 OSI) là định tuyến gói tin dạng best-effort qua các nút mạng trung gian dựa trên header 20 bytes cố định. Nếu bóc tách cấu trúc 20 bytes này ở mức nhị phân, chúng ta thấy hoàn toàn không có trường dữ liệu nào dành cho mã xác thực thông điệp (MAC - Message Authentication Code), vector khởi tạo (IV - Initialization Vector) hay số thứ tự chống phát lại (Anti-Replay Sequence Number). Sự thiếu hụt này dẫn tới bốn lỗ hổng kỹ thuật trực tiếp mà bất kỳ nút trung gian nào nằm trên đường đi của gói tin (ISP router, switch bị ARP poisoning, hoặc điểm rẽ nhánh cáp) đều có thể khai thác.

Thứ nhất là lộ hoàn toàn dữ liệu dạng cleartext (Eavesdropping / Passive Sniffing). Nếu một giao thức tầng trên không tự mã hóa (như ICMP, DNS truy vấn UDP cổng 53, Telnet, hoặc các giao thức điều khiển công nghiệp Modbus/TCP), toàn bộ application payload nằm ngay sau header tầng 4 sẽ hiển thị nguyên văn trong khung hex khi bắt bằng Wireshark hoặc `tcpdump`. Ngay cả khi tầng ứng dụng sử dụng TLS/HTTPS để bảo vệ payload tầng 7, phần IPv4 header và TCP/UDP header vẫn nằm ở dạng cleartext. Kẻ nghe lén trên đường WAN vẫn thu thập được chính xác cặp địa chỉ `(Source IP, Destination IP)`, cổng dịch vụ, kích thước từng gói và tần suất truyền để thực hiện phân tích lưu lượng (Traffic Analysis), từ đó suy ngược ra sơ đồ tô-pô mạng nội bộ của tổ chức.

Thứ hai là cơ chế kiểm tra lỗi của IPv4 hoàn toàn không có tính chất mật mã. Trường `Header Checksum` dài 16 bits tại byte thứ 10 và 11 của IPv4 header được tính bằng thuật toán bù một của tổng các từ 16-bit (16-bit One's Complement Sum theo RFC 1071). Trong quá trình cài đặt hàm `calculate_checksum(data: bytes)` tại file `pipeline/crypto_core/esp_ah_engine.py`, có thể thấy hàm này chỉ là phép cộng số học không khóa:

```python
def calculate_checksum(data: bytes) -> int:
    if len(data) % 2 != 0:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        word = (data[i] << 8) + data[i + 1]
        total += word
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF
```

Vì phép tính này không phụ thuộc vào bất kỳ khóa bí mật (secret key) nào, một kẻ tấn công Man-in-the-Middle (MITM) đứng giữa đường truyền có thể sửa đổi trực tiếp các bit trong payload hoặc sửa trường `Source IP` (IP Spoofing), sau đó gọi lại đúng công thức bù một trên để ghi đè 2 bytes checksum mới chỉ trong vài micro-giây. Khi gói tin tới máy nhận, tầng IP kiểm tra checksum vẫn báo hợp lệ và đẩy dữ liệu đã bị đầu độc lên tầng trên.

Thứ ba là bài toán tấn công phát lại (Replay Attack). Giả sử dữ liệu bên trong gói tin đã được mã hóa bằng một khối cipher đối xứng tĩnh, kẻ tấn công không giải mã được plaintext nhưng vẫn có thể ghi lại (capture) toàn bộ luồng byte của gói tin trên đường dây và bơm (inject) lại gói tin đó vào mạng sau vài giây. Nếu tầng mạng không gắn kèm một số thứ tự đơn điệu tăng dần (monotonically increasing sequence number) được khóa chặt vào chữ ký toàn vẹn của từng gói, bên nhận sẽ giải mã gói tin phát lại ra cùng một plaintext hợp lệ và thực thi lặp lại lệnh nghiệp vụ.

## 1.2 Lý do lựa chọn bảo mật tại Tầng 3 (IPSec RFC 4301) và đối chiếu với TLS/WireGuard

Để khắc phục các điểm yếu của IPv4, việc đặt lớp bảo mật tại Tầng 3 (Network Layer) thông qua bộ giao thức IPSec (chuẩn hóa trong RFC 4301) giải quyết được bài toán mà các giao thức bảo mật tầng trên như TLS 1.3 (Tầng 4/7) hay SSH không làm được: bảo vệ trong suốt toàn bộ lưu lượng IP (Application Transparency) và che giấu sơ đồ mạng nội bộ (Topology Hiding).

Khi đặt IPSec ở chế độ đường hầm (Tunnel Mode) trên hai cổng bảo mật (Security Gateways R1 và R2), toàn bộ gói tin IPv4 gốc khởi phát từ máy trạm trong mạng LAN (ví dụ `192.168.1.100 -> 192.168.2.100`, bất kể bên trong là ICMP ping, UDP DNS, TCP hay OSPF) đều bị coi là phần payload thuần túy. Gateway R1 bọc toàn bộ gói IP nội bộ đó vào trong phần ciphertext của giao thức ESP (Encapsulating Security Payload - IP Protocol 50), rồi gắn một Outer IPv4 Header mới mang địa chỉ IP WAN công cộng của hai Gateway (`203.0.113.1 -> 203.0.113.6`). Nhờ cơ chế đóng gói IP-in-IP (`Next Header = 4`) này, các ứng dụng chạy trên máy trạm không cần sửa lại một dòng code socket nào, và kẻ nghe lén trên đường WAN chỉ nhìn thấy duy nhất hai địa chỉ IP của hai Gateway nói chuyện với nhau qua giao thức số 50.

Khi khảo sát để chọn đề tài cho bài tập lớn môn Mật mã và An toàn thông tin, nhóm đã đặt IPSec lên bàn cân so sánh kỹ thuật với hai giải pháp khác là TLS VPN (OpenVPN) và WireGuard:

| Đặc tính kỹ thuật | TLS / OpenVPN (User-space L4/L7) | WireGuard (Opinionated L3 Tunnel) | IPSec IKEv2 / ESP / AH (RFC 4301 / 7296) |
| :--- | :--- | :--- | :--- |
| **Vị trí xử lý trong ngăn xếp** | Chạy trên TCP/UDP ở tầng ứng dụng; dễ gặp hiện tượng TCP-over-TCP meltdown khi mất gói | Tầng 3 qua đóng gói UDP cố định | Tầng 3 nguyên bản (IP Protocol 50 cho ESP, Protocol 51 cho AH, hoặc UDP 4500 khi qua NAT) |
| **Tính linh hoạt thuật toán (Crypto Agility)** | Phụ thuộc phiên bản TLS cipher suites | Cố định cứng 1 bộ duy nhất (ChaCha20-Poly1305, Curve25519, BLAKE2s); không hỗ trợ AES-GCM phần cứng hay X.509 PKI | Kiến trúc phân tách hoàn toàn giữa khung giao thức và thuật toán: hỗ trợ AES-256-GCM, AES-256-CBC, ChaCha20-Poly1305, DH MODP 2048-bit, ECDH P-256/P-384, RSA/ECDSA X.509v3 và hậu lượng tử ML-KEM (RFC 9370) |
| **Quản lý chính sách theo luồng (Granular Policy)** | Định tuyến theo bảng route của TUN/TAP interface | Dựa trên `AllowedIPs` đơn giản theo khóa công khai | Cơ sở dữ liệu chính sách SPD 5-tuple độc lập (`src_ip`, `dst_ip`, `proto`, `src_port`, `dst_port`) với 3 hành động rõ ràng: `PROTECT`, `BYPASS`, `DISCARD` |
| **Tương thích thiết bị hạ tầng mạng** | Không hỗ trợ sẵn trên phần cứng ASIC của Router lõi | Hỗ trợ tốt trên Linux kernel nhưng thiếu chuẩn PKI doanh nghiệp trên Router công nghiệp | Chuẩn bắt buộc trên 100% thiết bị mạng doanh nghiệp (Cisco IOS-XE, Juniper JunOS, Fortinet FortiOS, Linux XFRM, StrongSwan) |

Chính tính chất Crypto Agility và cấu trúc chặt chẽ giữa ba cơ sở dữ liệu hạt nhân — **SPD (Security Policy Database)**, **SAD (Security Association Database)** và **PAD (Peer Authorization Database)** — khiến IPSec trở thành đối tượng nghiên cứu lý tưởng nhất để cài đặt, mổ xẻ và kiểm chứng các nguyên lý mật mã học ứng dụng.

## 1.3 Phạm vi bài toán và các nguyên tắc thiết kế hệ thống SecTunnel v1.1

Thay vì chỉ viết một script ngắn gọi hàm mã hóa chuỗi byte rời rạc hoặc chỉ cấu hình file text trên GNS3/Packet Tracer, mục tiêu của đồ án này là tự tay xây dựng từ đầu một nền tảng thực thi và kiểm nghiệm IPSec hoàn chỉnh bằng ngôn ngữ Python 3.12 mang tên **SecTunnel v1.1**.

Hệ thống được đặt ra năm yêu cầu kỹ thuật cụ thể phải đạt được và kiểm chứng bằng test tự động:

1. **Thực thi toán học mật mã thật 100% (No Mocked Crypto):** Ở mặt phẳng điều khiển (Control Plane), quá trình trao đổi khóa IKEv2 (RFC 7296) phải thực sự sinh số ngẫu nhiên mật mã từ `os.urandom`, tính lũy thừa modulo $g^a \bmod p$ trên trường nguyên tố 2048-bit chuẩn RFC 3526 (Group 14) và phép nhân điểm trên đường cong Elliptic P-256/P-384 chuẩn RFC 5903 (Group 19/20), dẫn xuất đúng hạt giống `SKEYSEED` và mở rộng đệ quy `prf+` ra đủ 7 khóa con 256-bit. Ở mặt phẳng dữ liệu (Data Plane), việc mã hóa và xác thực gói ESP/AH phải gọi trực tiếp C-backend OpenSSL thông qua nhánh `cryptography.hazmat` (`AESGCM`, `ChaCha20Poly1305`, `Cipher(algorithms.AES, modes.CBC)`) và thư viện `hmac`/`hashlib`.
2. **Đóng gói đúng định dạng nhị phân trên đường dây (Wire-format Compliance):** Từng gói tin IPv4, ICMP, UDP NAT-T (cổng 4500), ESP (Protocol 50), AH (Protocol 51) và IKEv2 (Header 28 bytes + chuỗi Generic Payload Headers) đều phải được đóng gói bằng `struct.pack` theo đúng thứ tự byte mạng (Big-Endian `!`). Kết quả xuất ra file nhị phân `.pcap` (magic number `0xa1b2c3d4`) phải mở và đọc được từng trường trên phần mềm Wireshark thật mà không báo lỗi `Malformed Packet`.
3. **Chứng minh nguyên tắc "Interesting Traffic" của bảng SPD (RFC 4301 mục 4.4.1):** IPSec bảo vệ được mọi giao thức chạy trên nền IP, nhưng chỉ khi gói tin đó khớp với bộ chọn lưu lượng (Traffic Selectors) có hành động `PROTECT` trong bảng SPD. Lưu lượng không khớp (ví dụ gói truy vấn DNS từ máy trạm LAN A ra máy chủ `8.8.8.8`) bắt buộc phải đi theo nhánh `BYPASS` ở dạng cleartext với `0 bytes` overhead, và lưu lượng nằm trong danh sách cấm phải bị hủy ngay tại biên bởi nhánh `DISCARD`.
4. **Kiến trúc phần mềm 5 tầng có khả năng chịu lỗi và tự đối soát (Fault-Tolerant Reconciler):** Tách biệt hệ thống thành 5 tầng rõ ràng (`infra/`, `backend/`, `pipeline/daemons/`, `pipeline/crypto_core/`, `web_demo/`). Trạng thái của mỗi đường hầm không gộp vào một biến đơn lẻ mà tách thành 3 cột độc lập trong cơ sở dữ liệu (`ike_status`, `child_sa_status`, `audit_status`), đi kèm tiến trình `RekeyAndDPDReconciler` tự động xoay khóa Child SA mới trước khi hủy SA cũ (Make-before-Break Rekey) để không làm rớt bất kỳ gói tin nào đang bay trên đường truyền.
5. **Đo đạc thực nghiệm định lượng qua 3 bài test E1, E2, E3:** Mọi nhận định về tốc độ giữa `AES-256-GCM`, `ChaCha20-Poly1305` và `AES-256-CBC + HMAC-SHA256`, độ tăng kích thước gói (byte overhead), khả năng chịu tải luồng 5.000 gói liên tục (Burst throughput) hay khả năng chống 7 kịch bản tấn công (Replay, Bit-Flipping, Window Poisoning, Gateway Spoofing, IKEv2 Half-Open DoS Flood, PMTU Blackhole, IKEv1 Aggressive Mode PSK Crack) đều phải có script chạy tự động và ghi kết quả đo thực tế ra file JSON.


---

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


---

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


---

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


---

# CHƯƠNG 5: KẾT LUẬN, ĐÁNH GIÁ HẠN CHẾ VÀ ĐỊNH HƯỚNG NÂNG CẤP HẬU LƯỢNG TỬ (POST-QUANTUM IPSEC)

## 5.1 Tổng kết các kết quả kỹ thuật đã hoàn thành trong đồ án

Qua quá trình nghiên cứu các đặc tả kỹ thuật của IETF (RFC 4301, RFC 4302, RFC 4303, RFC 7296, RFC 3526, RFC 5903, RFC 4106, RFC 7634, RFC 3948) và trực tiếp thiết kế, lập trình nền tảng **SecTunnel v1.1**, nhóm đã giải quyết trọn vẹn các mục tiêu đặt ra ban đầu:

1. **Làm chủ và cài đặt thành công toàn bộ chuỗi toán học mật mã của IPSec:**
   - Ở mặt phẳng điều khiển, hệ thống thực thi đầy đủ quá trình trao đổi khóa Diffie-Hellman trên cả nhóm số nguyên tố an toàn 2048-bit (MODP Group 14) lẫn nhóm đường cong Elliptic (ECDH Group 19 P-256 và Group 20 P-384), dẫn xuất hạt giống `SKEYSEED` và mở rộng khóa đệ quy qua hàm `prf+` thành 7 nhánh khóa 256-bit độc lập. Toàn bộ quá trình bắt tay 4 gói tin `IKEv2` kết hợp thẩm tra chứng chỉ số bất đối xứng **X.509v3 (`ECDSA-SHA256 P-256`)** hoàn tất trong **26.68 ms**.
   - Ở mặt phẳng dữ liệu, hệ thống đóng gói và giải mã chính xác tới từng bit cho cả giao thức **ESP (Protocol 50)** ở hai chế độ Tunnel/Transport, giao thức **AH (Protocol 51)** có xử lý chuẩn hóa 5 trường khả biến của IPv4 Header, cơ chế xuyên thấu **NAT-Traversal (`ESP-in-UDP 4500`)** và số thứ tự mở rộng **64-bit ESN**.
2. **Chứng minh bằng số liệu thực nghiệm ưu thế của mật mã AEAD và cơ chế phòng vệ chủ động:**
   - Thực nghiệm E1 chứng minh `AES-256-GCM` đạt thông lượng **656.84 MB/s (5.510 Gbps)** ở gói Jumbo 9000B và **78.65 MB/s (độ trễ 17.22 us/gói)** ở gói chuẩn WAN 1420B, nhanh gấp **2.02 đến 6.90 lần** so với mô hình 2 lượt `AES-256-CBC + HMAC-SHA256`, đồng thời giảm 12 bytes overhead trên mỗi gói tin và chịu tải luồng Burst 5.000 gói liên tục đạt **34.121 PPS (0% packet loss)**.
   - Thực nghiệm E2 chứng minh cơ chế xoay khóa **Make-before-Break Rekey** kết hợp tiến trình `RekeyAndDPDReconciler` giúp chuyển đổi cặp `SPI` mới ngay giữa luồng truyền 200 gói tin mà không làm rớt bất kỳ gói nào (**200/200 gói thành công**).
   - Thực nghiệm E3 chứng minh việc tách cửa sổ trượt 64-bit thành hai pha `pre_check(seq)` và `commit(seq)` chặn đứng 100% cả tấn công phát lại (Replay Attack) lẫn tấn công đầu độc cửa sổ trượt (Anti-Replay Window Poisoning DoS).
3. **Đảm bảo chất lượng phần mềm bằng kiểm thử tự động và công cụ trực quan hóa:**
   - Toàn bộ 5 tầng của hệ thống vượt qua **34/34 bài kiểm thử đơn vị (`pytest`)** trong 2.15 giây và **38/38 tiêu chí kiểm thử đầu-cuối (`scripts/e2e_dev.py`)**.
   - Cung cấp giao diện Web mô phỏng hạt mạng 60FPS kết hợp trình soi gói tin Wireshark Web 3-Pane và xuất file nhị phân `.pcap` mở trực tiếp trên phần mềm Wireshark.

## 5.2 Phân tích hạn chế thực tế của hệ thống hiện tại và hướng nâng cấp

Bên cạnh các kết quả đạt được, dưới góc nhìn kỹ thuật nghiêm túc, hệ thống SecTunnel v1.1 hiện tại vẫn còn hai giới hạn thực tế cần nêu rõ:

1. **Giới hạn về hiệu năng chuyển mạch gói tin ở tầng User-space Python:**
   Dù các phép toán mật mã nặng nhất (AES-GCM, ChaCha20-Poly1305, SHA-256, ECDH) đều được đẩy xuống thực thi bằng mã máy C/Assembly của thư viện OpenSSL (`cryptography.hazmat`) giúp đạt thông lượng 5.51 Gbps trên các gói lớn, nhưng phần phân tích cú pháp gói tin IPv4 (`struct.unpack`), tra cứu bảng SPD và cấp phát đối tượng byte cho từng gói vẫn chạy trên trình thông dịch CPython ở không gian người dùng (User-space). Trong môi trường sản xuất thực tế với hàng triệu gói tin nhỏ mỗi giây, việc copy bộ nhớ giữa Kernel-space và User-space sẽ gây nghẽn cổ chai. Để đưa vào vận hành trên máy chủ Linux thực tế, mặt phẳng dữ liệu cần được ủy thác xuống hệ thống con **Linux Kernel XFRM** (thông qua chính script `linux_xfrm_setup.sh` mà bộ biên dịch Multi-Vendor của nhóm đã sinh ra) hoặc tăng tốc bằng **eBPF / XDP** và **DPDK**.
2. **Thách thức từ máy tính lượng tử đối với bài toán trao đổi khóa bất đối xứng (Post-Quantum Threat):**
   Các thuật toán đối xứng 256-bit trong Data Plane của đồ án (`AES-256-GCM`, `ChaCha20-Poly1305`, `HMAC-SHA256`) chỉ chịu ảnh hưởng bởi thuật toán tìm kiếm Grover trên máy tính lượng tử (giảm độ phức tạp từ $2^{256}$ xuống $2^{128}$), nên vẫn hoàn toàn an toàn trong kỷ nguyên hậu lượng tử. Tuy nhiên, toàn bộ sự an toàn của pha trao đổi khóa `IKEv2` hiện đang dựa trên độ khó của bài toán Logarit rời rạc trên trường hữu hạn (`MODP Group 14` 2048-bit) và trên đường cong Elliptic (`ECDH Group 19/20` P-256/P-384), cũng như chữ ký số `RSA/ECDSA`. Một máy tính lượng tử chịu lỗi đủ lớn chạy **thuật toán Shor** có thể giải các bài toán này trong thời gian đa thức. Kẻ tấn công cấp quốc gia hiện nay có thể áp dụng chiến thuật **"Harvest Now, Decrypt Later"** (Bắt và lưu trữ toàn bộ file `.pcap` chứa cả 4 gói bắt tay `IKEv2` và luồng bản mã `ESP` ngày hôm nay, chờ khi có máy tính lượng tử sẽ giải ngược ra khóa riêng Diffie-Hellman $a, b$, tính lại `SKEYSEED` và giải mã toàn bộ lưu lượng).

**Định hướng nâng cấp lên Post-Quantum IKEv2 theo chuẩn IETF RFC 9242 & RFC 9370:**
Trong giai đoạn phát triển tiếp theo của dự án, nhóm định hướng tích hợp cơ chế trao đổi khóa lai ghép hậu lượng tử (**Hybrid Post-Quantum Key Exchange**) vừa được IETF chuẩn hóa trong **RFC 9370 (Multiple Key Exchanges in IKEv2)**:
- Giữ nguyên bước trao đổi `ECDH P-256` ở gói `IKE_SA_INIT`, nhưng bổ sung thêm một bước trao đổi trung gian `IKE_INTERMEDIATE` (RFC 9242) mang khóa đóng gói dựa trên mạng tinh thể (Lattice-based Key Encapsulation Mechanism) theo chuẩn **NIST FIPS 203 `ML-KEM-768` (CRYSTALS-Kyber-768)**.
- Khi đó, hạt giống khóa phiên được dẫn xuất từ cả hai bí mật:
  $$\text{SKEYSEED}_{\text{hybrid}} = \text{prf}(\text{SK}_{d,\text{classic}}, \, \text{SharedSecret}_{\text{ML-KEM}} \parallel N_i \parallel N_r)$$
- Do khóa công khai và bản mã của `ML-KEM-768` có kích thước lần lượt là `1.184 Bytes` và `1.088 Bytes` (lớn hơn nhiều so với `64 Bytes` của ECDH P-256), gói tin IKE sẽ vượt quá ngưỡng Path MTU 1500 bytes. Khi đó, cơ chế **Phân mảnh gói tin ở tầng IKEv2 (IKEv2 Fragmentation - RFC 7383)** mà nhóm đã khảo sát trong Thực nghiệm E3-05 sẽ đóng vai trò bắt buộc để truyền tải an toàn các gói bắt tay hậu lượng tử này qua hạ tầng Internet hiện hữu.

---

## TÀI LIỆU THAM KHẢO

1. **Kent, S., & Seo, K.** (2005). *Security Architecture for the Internet Protocol*. IETF Request for Comments (RFC) 4301.
2. **Kent, S.** (2005). *IP Authentication Header (AH)*. IETF Request for Comments (RFC) 4302.
3. **Kent, S.** (2005). *IP Encapsulating Security Payload (ESP)*. IETF Request for Comments (RFC) 4303.
4. **Kaufman, C., Hoffman, P., Nir, Y., Eronen, P., & Kivinen, T.** (2014). *Internet Key Exchange Protocol Version 2 (IKEv2)*. IETF Request for Comments (RFC) 7296.
5. **Kivinen, T., & Kojo, M.** (2003). *More Modular Exponential (MODP) Diffie-Hellman groups for Internet Key Exchange (IKE)*. IETF RFC 3526.
6. **Fu, D., & Solinas, J.** (2010). *Elliptic Curve Groups modulo a Prime (ECP Groups) for IKE and IKEv2*. IETF RFC 5903.
7. **Viega, J., & McGrew, D.** (2005). *The Use of Galois/Counter Mode (GCM) in IPsec Encapsulating Security Payload (ESP)*. IETF RFC 4106.
8. **Nir, Y., & Langley, A.** (2015). *ChaCha20, Poly1305, and Their Use in the Internet Key Exchange Protocol (IKE) and IPsec*. IETF RFC 7634.
9. **Huttunen, A., Swander, B., Volpe, V., DiBurro, L., & Stanners, M.** (2005). *UDP Encapsulation of IPsec ESP Packets (NAT-Traversal)*. IETF RFC 3948.
10. **Wouters, P., Migault, D., Mattsson, J., Nir, Y., & Salz, R.** (2017). *Cryptographic Algorithm Implementation Requirements and Usage Guidance for ESP and AH*. IETF RFC 8221.
11. **Tjhai, C., Tomlinson, M., Bartlett, N., Fluhrer, S., Van Geest, D., Garcia-Morchon, O., & Smyslov, V.** (2023). *Multiple Key Exchanges in the Internet Key Exchange Protocol Version 2 (IKEv2)*. IETF RFC 9370.
12. **Barker, E., Dang, Q., Frankel, S., Scarfone, K., & Wouters, P.** (2020). *Guide to IPsec VPNs*. NIST Special Publication 800-77 Revision 1.


---

# PHỤ LỤC A: CẤU HÌNH MULTI-VENDOR VPN SINH TỰ ĐỘNG TỪ HẠ TẦNG IaC

Dưới đây là trích đoạn cấu hình thực tế được trình biên dịch `infra/ipsec_infra/multivendor_compiler.py` sinh tự động khi chạy lệnh `python infra/app.py` từ một định nghĩa Topology duy nhất (`hq-hanoi-branch-hcm-v1`). Việc sinh tự động đảm bảo các tham số mật mã (`AES-256-GCM`, `MODP-2048 / DH Group 14`, `DPD 30s`, `Anti-Replay 64-bit`, dải mạng `10.10.0.0/16 <-> 10.20.0.0/16`) khớp tuyệt đối giữa các thiết bị khác hãng.

## 1. Cisco IOS-XE (Route-based VTI & IKEv2 Profile)
```text
! ==================================================================
! CISCO IOS-XE ROUTE-BASED IPSEC VTI (RFC 7296 / RFC 4303 / RFC 4106)
! Gateway: Local 203.0.113.1 <---> Remote 203.0.113.6
! ==================================================================
crypto ikev2 proposal SECTUNNEL-IKEV2-PROP
 encryption aes-256-gcm
 prf sha384
 group 14
exit
!
crypto ikev2 policy SECTUNNEL-IKEV2-POL
 proposal SECTUNNEL-IKEV2-PROP
exit
!
crypto ikev2 keyring SECTUNNEL-KEYRING
 peer REMOTE-BRANCH-GW
  address 203.0.113.6
  pre-shared-key EnterpriseSecureKey_2026!GlobalDefense
 exit
exit
!
crypto ikev2 profile SECTUNNEL-IKEV2-PROF
 match identity remote address 203.0.113.6 255.255.255.255
 identity local address 203.0.113.1
 authentication remote pre-share
 authentication local pre-share
 keyring local SECTUNNEL-KEYRING
 dpd 10 30 periodic
exit
!
crypto ipsec transform-set TS-SECTUNNEL esp-gcm 256
 mode tunnel
exit
!
crypto ipsec profile SECTUNNEL-VTI-PROF
 set transform-set TS-SECTUNNEL
 set ikev2-profile SECTUNNEL-IKEV2-PROF
 set pfs group14
 set security-association replay window-size 64
exit
!
interface Tunnel100
 description SecTunnel IPsec VTI to Remote Branch
 ip address 10.255.255.1 255.255.255.252
 ip tcp adjust-mss 1360
 tunnel source 203.0.113.1
 tunnel mode ipsec ipv4
 tunnel destination 203.0.113.6
 tunnel protection ipsec profile SECTUNNEL-VTI-PROF
exit
!
ip route 192.168.2.0 255.255.255.0 Tunnel100
```

## 2. StrongSwan Linux (`swanctl.conf` v5.9+)
```text
# ==================================================================
# LINUX STRONGSWAN SWANCTL.CONF (IKEv2 RFC 7296)
# ==================================================================
connections {
    sectunnel-enterprise {
        version = 2
        local_addrs = 203.0.113.1
        remote_addrs = 203.0.113.6
        proposals = aes256gcm16-sha384-modp2048
        dpd_delay = 10s
        local {
            auth = psk
            id = 203.0.113.1
        }
        remote {
            auth = psk
            id = 203.0.113.6
        }
        children {
            lan-to-lan {
                local_ts = 192.168.1.0/24
                remote_ts = 192.168.2.0/24
                esp_proposals = aes256gcm16-modp2048
                replay_window = 64
                mode = tunnel
                start_action = start
                dpd_action = restart
            }
        }
    }
}
secrets {
    ike-sectunnel {
        id-remote = 203.0.113.6
        secret = "EnterpriseSecureKey_2026!GlobalDefense"
    }
}
```

## 3. Fortinet FortiGate (`FortiOS 7.x CLI`)
```text
# ==================================================================
# FORTINET FORTIGATE FORTIOS CLI (IKEv2 Phase1/Phase2)
# ==================================================================
config vpn ipsec phase1-interface
    edit "SECTUNNEL_P1"
        set interface "wan1"
        set ike-version 2
        set proposal aes256gcm
        set dhgrp 14
        set remote-gw 203.0.113.6
        set psksecret "EnterpriseSecureKey_2026!GlobalDefense"
        set dpd on-idle
        set dpd-retryinterval 10
    next
end
config vpn ipsec phase2-interface
    edit "SECTUNNEL_P2"
        set phase1name "SECTUNNEL_P1"
        set proposal aes256gcm
        set pfs enable
        set dhgrp 14
        set replay enable
        set src-subnet 192.168.1.0/24
        set dst-subnet 192.168.2.0/24
    next
end
```

## 4. Juniper SRX (`JunOS Security Flow`)
```text
# ==================================================================
# JUNIPER JUNOS SRX ROUTE-BASED IPSEC VPN (st0.0)
# ==================================================================
set security ike proposal IKE-PROP-ENT authentication-method pre-shared-keys
set security ike proposal IKE-PROP-ENT dh-group group14
set security ike proposal IKE-PROP-ENT encryption-algorithm aes-256-gcm
set security ike policy IKE-POL-ENT mode main
set security ike policy IKE-POL-ENT proposals IKE-PROP-ENT
set security ike policy IKE-POL-ENT pre-shared-key ascii-text "EnterpriseSecureKey_2026!GlobalDefense"
set security ike gateway GW-REMOTE ike-policy IKE-POL-ENT
set security ike gateway GW-REMOTE address 203.0.113.6
set security ike gateway GW-REMOTE external-interface ge-0/0/0.0
set security ike gateway GW-REMOTE version v2-only
set security ike gateway GW-REMOTE dead-peer-detection interval 10 threshold 3
set security ipsec proposal IPSEC-PROP-ENT protocol esp
set security ipsec proposal IPSEC-PROP-ENT encryption-algorithm aes-256-gcm
set security ipsec policy IPSEC-POL-ENT perfect-forward-secrecy keys group14
set security ipsec policy IPSEC-POL-ENT proposals IPSEC-PROP-ENT
set security ipsec vpn VPN-REMOTE bind-interface st0.0
set security ipsec vpn VPN-REMOTE ike gateway GW-REMOTE
set security ipsec vpn VPN-REMOTE ike ipsec-policy IPSEC-POL-ENT
set interfaces st0.0 family inet address 10.255.255.1/30
set interfaces st0.0 family inet mtu 1420
set routing-options static route 192.168.2.0/24 next-hop st0.0
```

## 5. Linux Kernel XFRM (`ip xfrm state & policy`)
```text
#!/bin/bash
# ==================================================================
# LINUX KERNEL NATIVE IPSEC XFRM PROVISIONING (ip xfrm state & policy)
# ==================================================================
set -e
sysctl -w net.ipv4.ip_forward=1
ip xfrm state flush
ip xfrm policy flush

# Outbound & Inbound SAD (AES-256-GCM RFC 4106 + 64-bit Replay Window)
ip xfrm state add src 203.0.113.1 dst 203.0.113.6 \
    proto esp spi 0xc3b84e21 reqid 1 mode tunnel replay-window 64 \
    aead 'rfc4106(gcm(aes))' 0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2053414c54 128

ip xfrm state add src 203.0.113.6 dst 203.0.113.1 \
    proto esp spi 0xd4c95f32 reqid 1 mode tunnel replay-window 64 \
    aead 'rfc4106(gcm(aes))' 0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2053414c54 128

# Outbound & Inbound SPD Policies
ip xfrm policy add src 192.168.1.0/24 dst 192.168.2.0/24 dir out \
    tmpl src 203.0.113.1 dst 203.0.113.6 proto esp mode tunnel reqid 1

ip xfrm policy add src 192.168.2.0/24 dst 192.168.1.0/24 dir in \
    tmpl src 203.0.113.6 dst 203.0.113.1 proto esp mode tunnel reqid 1
```

# PHỤ LỤC B: NHẬT KÝ KIỂM THỬ TỰ ĐỘNG (34 PYTEST & 38 E2E CHECKS)

Toàn bộ mã nguồn SecTunnel v1.1 được kiểm chứng tự động qua hai tầng: bộ Unit/Integration Test (`pytest -v`, 34 bài kiểm thử) và kịch bản End-to-End 38 chốt kiểm tra (`python scripts/e2e_dev.py all`). Dưới đây là log kết quả chạy thực tế trên máy.

## B.1. Kết quả chạy 34 Unit & Integration Tests (`pytest -v`)
```text
﻿============================= test session starts =============================
platform win32 -- Python 3.12.10, pytest-9.2.0, pluggy-1.7.0 -- C:\Users\MSI\Desktop\IPSec\.venv\Scripts\python.exe
rootdir: C:\Users\MSI\Desktop\IPSec
configfile: pyproject.toml
plugins: anyio-4.16.0
collecting ... collected 34 items

backend/tests/test_api.py::test_healthz_and_openapi PASSED               [  2%]
backend/tests/test_api.py::test_jwt_authentication_and_unauthorized_rejection PASSED [  5%]
backend/tests/test_api.py::test_join_code_only_visible_to_teacher PASSED [  8%]
backend/tests/test_api.py::test_student_cannot_create_topology_spd_or_tunnel PASSED [ 11%]
backend/tests/test_api.py::test_outsider_gets_404_zero_trust PASSED      [ 14%]
backend/tests/test_api.py::test_teacher_creates_topology_and_student_joins_idempotently PASSED [ 17%]
backend/tests/test_api.py::test_established_tunnel_has_summary_audit_logs_and_pcap PASSED [ 20%]
backend/tests/test_api.py::test_keys_endpoint_teacher_only_and_idle_tunnel_409 PASSED [ 23%]
backend/tests/test_api.py::test_packet_simulation_protect_bypass_and_attack_mitigation PASSED [ 26%]
backend/tests/test_api.py::test_rekey_and_close_tunnel_lifecycle PASSED  [ 29%]
backend/tests/test_api.py::test_search_vietnamese_without_diacritics_and_ask_advisor PASSED [ 32%]
backend/tests/test_api.py::test_ikev2_wire_trace_and_full_7_attack_security_audit_endpoints PASSED [ 35%]
backend/tests/test_api.py::test_dedicated_web_demo_ui_and_live_experiment_runner_endpoints PASSED [ 38%]
pipeline/tests/test_crypto_and_daemons.py::test_ikev2_dh_group14_and_prf_plus_key_derivation PASSED [ 41%]
pipeline/tests/test_crypto_and_daemons.py::test_stateless_cookie_dos_challenge PASSED [ 44%]
pipeline/tests/test_crypto_and_daemons.py::test_esp_encapsulation_decapsulation_all_suites_modes_and_natt[False-tunnel-aes-256-cbc-sha256] PASSED [ 47%]
pipeline/tests/test_crypto_and_daemons.py::test_esp_encapsulation_decapsulation_all_suites_modes_and_natt[False-tunnel-aes-256-gcm] PASSED [ 50%]
pipeline/tests/test_crypto_and_daemons.py::test_esp_encapsulation_decapsulation_all_suites_modes_and_natt[False-tunnel-chacha20-poly1305] PASSED [ 52%]
pipeline/tests/test_crypto_and_daemons.py::test_esp_encapsulation_decapsulation_all_suites_modes_and_natt[False-transport-aes-256-cbc-sha256] PASSED [ 55%]
pipeline/tests/test_crypto_and_daemons.py::test_esp_encapsulation_decapsulation_all_suites_modes_and_natt[False-transport-aes-256-gcm] PASSED [ 58%]
pipeline/tests/test_crypto_and_daemons.py::test_esp_encapsulation_decapsulation_all_suites_modes_and_natt[False-transport-chacha20-poly1305] PASSED [ 61%]
pipeline/tests/test_crypto_and_daemons.py::test_esp_encapsulation_decapsulation_all_suites_modes_and_natt[True-tunnel-aes-256-cbc-sha256] PASSED [ 64%]
pipeline/tests/test_crypto_and_daemons.py::test_esp_encapsulation_decapsulation_all_suites_modes_and_natt[True-tunnel-aes-256-gcm] PASSED [ 67%]
pipeline/tests/test_crypto_and_daemons.py::test_esp_encapsulation_decapsulation_all_suites_modes_and_natt[True-tunnel-chacha20-poly1305] PASSED [ 70%]
pipeline/tests/test_crypto_and_daemons.py::test_esp_encapsulation_decapsulation_all_suites_modes_and_natt[True-transport-aes-256-cbc-sha256] PASSED [ 73%]
pipeline/tests/test_crypto_and_daemons.py::test_esp_encapsulation_decapsulation_all_suites_modes_and_natt[True-transport-aes-256-gcm] PASSED [ 76%]
pipeline/tests/test_crypto_and_daemons.py::test_esp_encapsulation_decapsulation_all_suites_modes_and_natt[True-transport-chacha20-poly1305] PASSED [ 79%]
pipeline/tests/test_crypto_and_daemons.py::test_ah_zero_mutable_fields_survives_router_ttl_and_tos_changes PASSED [ 82%]
pipeline/tests/test_crypto_and_daemons.py::test_anti_replay_window_prevents_poisoning_when_icv_fails PASSED [ 85%]
pipeline/tests/test_crypto_and_daemons.py::test_rekey_reconciler_and_pcap_dissector_roundtrip PASSED [ 88%]
pipeline/tests/test_crypto_and_daemons.py::test_security_auditor_7_scenarios PASSED [ 91%]
pipeline/tests/test_crypto_and_daemons.py::test_ikev2_wire_packet_codec_ecdh_x509_pki_and_esn64 PASSED [ 94%]
infra/tests/test_infra.py::test_synth_all_5_stacks_and_multivendor_outputs PASSED [ 97%]
infra/tests/test_infra.py::test_multivendor_compiler_syntax_completeness PASSED [100%]

============================== warnings summary ===============================
.venv\Lib\site-packages\fastapi\testclient.py:1
  C:\Users\MSI\Desktop\IPSec\.venv\Lib\site-packages\fastapi\testclient.py:1: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
    from starlette.testclient import TestClient as TestClient  # noqa

-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
======================== 34 passed, 1 warning in 2.89s ========================
```

## B.2. Kết quả chạy 38 Chốt Kiểm tra Đầu-Cuối (`scripts/e2e_dev.py all`)
```text
﻿.venv\Scripts\python.exe : C:\Users\MSI\Desktop\IPSec\.venv\Lib\site-packages\fastapi\testclient.py:1: 
StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
At line:1 char:503
+ ... erbose.txt; .venv\Scripts\python.exe scripts/e2e_dev.py all 2>&1 | Ou ...
+                 ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
    + CategoryInfo          : NotSpecified: (C:\Users\MSI\De...ttpx2` instead.:String) [], RemoteException
    + FullyQualifiedErrorId : NativeCommandError
 
  from starlette.testclient import TestClient as TestClient  # noqa
PASS 01. healthz 200  [200]
PASS 02. openapi.json 200 & hợp đồng đầy đủ
PASS 03. không token -> 401  [401]
PASS 04. header debug bị bỏ qua khi DEBUG_AUTH=0 -> 401  [401]
PASS 05. token giả mạo chữ ký -> 401  [401]
PASS 06. sinh viên tạo topology -> 403  [403]
PASS 07. giảng viên tạo topology VPN 201 kèm join_code
PASS 08. sinh viên tham gia bằng join_code 200  [200]
PASS 09. sinh viên thấy topology vừa tham gia
PASS 10. sinh viên không thấy join_code (join_code=None)
PASS 11. người ngoài truy cập danh sách đường hầm -> 404  [404]
PASS 12. người ngoài truy cập bảng SPD -> 404  [404]
PASS 13. khởi tạo mặc định có luật PROTECT và BYPASS trong SPD
PASS 14. sinh viên thêm luật SPD -> 403  [403]
PASS 15. giảng viên thêm luật SPD DISCARD 201
PASS 16. bảng SPD tự động sắp xếp theo thứ tự ưu tiên (priority tăng dần)
PASS 17. tạo đường hầm & tự động bắt tay IKEv2 4 gói 201  [201]
PASS 18. 3 cột trạng thái đạt ESTABLISHED / ACTIVE / CLEAN
PASS 19. sinh cặp SPI 32-bit hợp lệ & peer_online=True
PASS 20. sinh viên đọc khóa mật mã SKEYSEED/SK_ei -> 403  [403]
PASS 21. giảng viên đọc đủ 7 nhánh khóa IKEv2 (SKEYSEED, SK_d, SK_ai, SK_ar, SK_ei, SK_er, SK_pi, SK_pr)
PASS 22. người ngoài xem chi tiết đường hầm -> 404  [404]
PASS 23. gói ICMP khớp SPD PROTECT -> đóng gói & giải mã ESP AES-256-GCM thành công
PASS 24. nội dung nhạy cảm bị ẩn hoàn toàn trên đường truyền WAN (Ciphertext != Cleartext)
PASS 25. gói DNS tới 8.8.8.8 khớp SPD BYPASS -> đi thẳng dạng văn bản rõ (Overhead = 0)
PASS 26. gói tới IP đen khớp SPD DISCARD -> bị hủy ngay tại Gateway R1
PASS 27. cửa sổ trượt Anti-Replay 64-bit cập nhật max_seq=1 & bitmap
PASS 28. chặn đứng 100% tấn công phát lại (Replay Attack)
PASS 29. chặn đứng 100% tấn công sửa đổi Ciphertext (ICV/GCM Tag Mismatch)
PASS 30. chặn đứng 100% tấn công giả mạo SPI (SAD Lookup Mismatch)
PASS 31. cột audit_status tự động chuyển sang MITIGATED & pkts_dropped=3
PASS 32. xuất file Wireshark .pcap chuẩn nhị phân & bóc tách đủ 4 tầng giao thức
PASS 33. biên dịch cấu hình Multi-Vendor đủ 5 hãng thiết bị
PASS 34. tìm kiếm tiếng Việt không dấu ('chan dung' khớp 'chặn đứng')
PASS 35. Ask the Security Advisor trả lời đúng kèm trích dẫn citations
PASS 36. xoay khóa Make-before-Break Rekey sinh SPI mới & tăng rekey_count=1
PASS 37. đóng đường hầm chuyển DOWN/EXPIRED & thu hồi khóa (lấy lại khóa -> 409)
PASS 38. tổng hợp (Synth) trọn vẹn 5 Stack Hạ tầng IaC (Topology, CryptoPKI, PolicySPD, GatewayDaemon, Observability)

38/38 PASS
```