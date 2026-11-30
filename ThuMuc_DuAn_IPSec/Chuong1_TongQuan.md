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
