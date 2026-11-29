# CHƯƠNG 1: TỔNG QUAN VỀ GIAO THỨC BẢO MẬT IPSEC (INTERNET PROTOCOL SECURITY)

---

## 1.1 Khái quát về IPSec

### 1.1.1 Định nghĩa
**IPSec (Internet Protocol Security)** không phải là một giao thức đơn lẻ mà là một **bộ giao thức mở (open protocol suite)** và các tiêu chuẩn bảo mật được chuẩn hóa bởi **IETF (Internet Engineering Task Force)**. IPSec được thiết kế để bảo mật toàn diện cho các luồng truyền thông trên nền tảng mạng IP (bao gồm cả IPv4 và IPv6) thông qua việc sử dụng các dịch vụ mật mã học hiện đại.

Mục tiêu chính của IPSec là cung cấp khả năng bảo vệ ở tầng mạng (Network Layer - Layer 3), cho phép các thiết bị đầu cuối hoặc các cổng bảo mật (Security Gateways / Firewalls / Routers) thiết lập kết nối an toàn, bảo vệ dữ liệu truyền dẫn trước các hiểm họa đánh cắp dữ liệu (Eavesdropping), giả mạo (Spoofing), và can thiệp sửa đổi gói tin (Tampering / Man-in-the-Middle).

### 1.1.2 Lịch sử phát triển
- **Đầu thập niên 1990**: Kiến trúc mạng Internet bùng nổ, nhưng giao thức IPv4 nguyên bản hoàn toàn thiếu hụt các cơ chế bảo mật tích hợp. Viện Tiêu chuẩn An ninh Quốc gia Hoa Kỳ và nhiều nhóm nghiên cứu bắt đầu phát triển các giao thức bảo mật cấp mạng (như SP3, NLSP, swIPe).
- **Năm 1995 (RFC 1825 – 1829)**: Nhóm công tác IP Security Working Group của IETF công bố tài liệu chuẩn hóa đầu tiên định nghĩa kiến trúc bảo mật cho giao thức Internet.
- **Năm 1998 (RFC 2401 – 2412 - Phiên bản IPSec v2)**: Cập nhật toàn diện kiến trúc bảo mật IP, xác định cụ thể cơ chế trao đổi khóa IKE (Internet Key Exchange v1) dựa trên ISAKMP và Oakley.
- **Năm 2005 - nay (RFC 4301 – 4309 - Phiên bản IPSec v3)**: Tái cấu trúc chuẩn IPSec nhằm tăng cường hiệu năng, bổ sung thuật toán mã hóa AES-GCM, cập nhật **IKEv2 (RFC 5996, RFC 7296)** giúp đơn giản hóa quy trình bắt tay, giảm độ trễ đàm phán và tối ưu hóa tính năng chuyển vùng (MOBIKE).

Trong khi đối với **IPv4**, IPSec là một tính năng bổ sung tùy chọn (optional add-on), thì trong thiết kế ban đầu của **IPv6**, IPSec được quy định là một thành phần bắt buộc hỗ trợ (mandated implementation), tạo tiền đề vững chắc cho việc bảo mật mặc định trên mạng Internet thế hệ mới.

### 1.1.3 Vai trò của IPSec trong mô hình tham chiếu OSI
Trong mô hình tham chiếu **OSI 7 tầng**, IPSec hoạt động trực tiếp tại **Tầng 3 (Network Layer)**:

```
+------------------------------------+-------------------------------------+
|      Tầng Mô hình OSI              |    Giao thức Bảo mật Tương ứng      |
+------------------------------------+-------------------------------------+
| Tầng 7: Ứng dụng (Application)     | S/MIME, PGP, SSH, HTTPS             |
| Tầng 6: Trình bày (Presentation)   | (Định dạng & Nén dữ liệu)           |
| Tầng 5: Phiên (Session)            | SOCKS5, RPC Security                |
| Tầng 4: Giao vận (Transport)       | TLS / SSL, DTLS                     |
| Tầng 3: Mạng (Network)             | >>> IPSEC (AH / ESP / IKE) <<<      |
| Tầng 2: Liên kết dữ liệu (DataLink)| MACsec (802.1AE), L2TP, PPTP        |
| Tầng 1: Vật lý (Physical)          | Mã hóa đường truyền quang (OTN)     |
+------------------------------------+-------------------------------------+
```

#### Ưu thế chiến lược của việc hoạt động tại Tầng 3:
1. **Tính trong suốt đối với ứng dụng (Application Transparency)**:
   - Các ứng dụng ở tầng cao hơn (HTTP, FTP, DNS, VoIP, SMTP...) không cần phải sửa đổi mã nguồn hay có nhận thức về việc dữ liệu đang được bảo vệ bởi IPSec.
   - Khi ứng dụng gửi gói tin xuống socket TCP/UDP, hệ điều hành hoặc gateway sẽ tự động chặn và đóng gói bảo mật trước khi truyền ra dây mạng.
2. **Bảo vệ toàn diện mọi loại giao thức giao vận (Protocol Independence)**:
   - Không chỉ bảo vệ TCP, IPSec bảo vệ cả UDP, ICMP, OSPF, GRE, BGP và bất kỳ giao thức tầng 4 nào chạy trên IP.
3. **Tính trong suốt đối với người dùng (User Transparency)**:
   - Toàn bộ cơ chế xác thực, trao đổi khóa và mã hóa diễn ra tự động tại tầng kernel/router, loại bỏ rủi ro do thao tác sai của người dùng cuối.

---

## 1.2 Vì sao phải sử dụng IPSec?

### 1.2.1 Phân tích các lỗ hổng cố hữu của IPv4 truyền thống
Giao thức IPv4 (RFC 791) ra đời từ những năm 1980 trong môi trường mạng ARPANET - nơi các nút mạng đều được giả định là đáng tin cậy. Do đó, IPv4 hoàn toàn không tích hợp bất kỳ cơ chế an toàn thông tin nào:

1. **Gói tin dạng Clear-text (Dễ bị Eavesdropping/Sniffing)**:
   - Toàn bộ nội dung dữ liệu (Data Payload) truyền qua các router trung gian trên Internet đều ở dạng văn bản thuần. Bất kỳ kẻ tấn công nào kiểm soát một router hoặc nằm trên cùng đường truyền mạng (sử dụng ARP Spoofing, TAP, Port Mirroring) đều có thể trích xuất dữ liệu nhạy cảm (mật khẩu, tài liệu tài chính, email...).
2. **Thiếu cơ chế xác thực nguồn gốc (IP Address Spoofing)**:
   - Trường địa chỉ nguồn (`Source IP Address`) trong IP Header không có cơ chế ký số chứng thực. Kẻ tấn công có thể dễ dàng tạo ra các gói tin giả mạo địa chỉ nguồn (IP Spoofing) để thực hiện các cuộc tấn công từ chối dịch vụ (DDoS Amplification/Reflection), vượt qua các danh sách kiểm soát truy cập (Access Control List - ACL) dựa trên IP.
3. **Không có cơ chế kiểm tra tính toàn vẹn gói tin (Data Tampering)**:
   - Trường `Header Checksum` của IPv4 chỉ kiểm tra lỗi bit ngẫu nhiên xảy ra trên đường truyền cho phần Header, không bảo vệ phần Payload. Kẻ tấn công Man-in-the-Middle (MitM) có thể tự do sửa đổi dữ liệu payload, tính toán lại checksum hợp lệ mà máy đích không thể phát hiện.
4. **Dễ bị tấn công lặp lại (Replay Attacks)**:
   - IPv4 không gắn nhãn tuần tự mật mã trên các gói tin. Kẻ tấn công có thể bắt giữ một chuỗi gói tin hợp lệ (ví dụ: gói tin ủy nhiệm thanh toán tài chính) và phát lại (replay) nguyên vẹn chuỗi gói tin đó vào thời điểm sau để trục lợi.

### 1.2.2 Ba trụ cột an ninh thông tin được IPSec hiện thực hóa

Để khắc phục hoàn toàn các điểm yếu trên, IPSec cung cấp bộ ba dịch vụ cốt lõi (CIA Triad mở rộng) cùng cơ chế chống tấn công lặp lại:

```
                          KIẾN TRÚC AN NINH IPSEC
                                     │
      ┌──────────────────────────────┼──────────────────────────────┐
      ▼                              ▼                              ▼
 [CONFIDENTIALITY]             [INTEGRITY]                  [AUTHENTICATION]
 (Tính Bảo mật)               (Tính Toàn vẹn)               (Tính Xác thực)
  Mã hóa đối xứng              Hàm băm mật mã                Chứng chỉ số X.509
 (AES-CBC, AES-GCM)            (HMAC-SHA256)                 hoặc Pre-Shared Key
      │                              │                              │
      └──────────────────────────────┼──────────────────────────────┘
                                     ▼
                           [ANTI-REPLAY SERVICE]
                           (Chống phát lại gói tin)
                           Cửa sổ trượt Sequence
```

#### 1. Tính bảo mật (Confidentiality)
- Dữ liệu nguyên bản (Original IP Payload hoặc toàn bộ Original IP Packet) được mã hóa bằng các thuật toán mã hóa khối đối xứng (Symmetric Block Ciphers) hiện đại:
  - **AES (Advanced Encryption Standard)**: AES-128, AES-192, AES-256 (chế độ CBC hoặc GCM).
  - **ChaCha20-Poly1305**: Sử dụng trong các phiên bản IPSec hiện đại nhằm tăng tốc xử lý trên các thiết bị không có phần cứng tăng tốc AES-NI.
- Kẻ tấn công nghe lén trên đường truyền chỉ thấy các khối nhị phân giả ngẫu nhiên (ciphertext) không thể giải mã nếu không có khóa bí mật đối xứng.

#### 2. Tính toàn vẹn dữ liệu (Data Integrity)
- Đảm bảo dữ liệu không bị sửa đổi, chèn thêm hoặc cắt bớt trong quá trình truyền dẫn từ nguồn tới đích.
- IPSec sử dụng mã xác thực thông điệp dựa trên hàm băm mật mã: **HMAC (Hash-based Message Authentication Code)** như `HMAC-SHA256`, `HMAC-SHA384`, `HMAC-SHA512`.
- Bên gửi tính toán mã MAC dựa trên dữ liệu gói tin và khóa bí mật được chia sẻ. Bên nhận khi nhận gói tin sẽ tái tính toán mã MAC; nếu giá trị băm không khớp dù chỉ 1 bit, gói tin lập tức bị hủy bỏ (drop).

#### 3. Tính xác thực nguồn gốc dữ liệu (Data Origin Authentication)
- Xác nhận danh tính của bên gửi gói tin thực sự là thực thể hợp pháp đã được thiết lập thỏa thuận bảo mật trước đó.
- Ngăn chặn triệt để tấn công giả mạo địa chỉ IP (IP Spoofing) và tấn công MitM.
- Các cơ chế xác thực bao gồm:
  - **Pre-Shared Key (PSK)**: Khóa bí mật cấu hình tĩnh được chia sẻ giữa hai đầu hầm.
  - **RSA / ECDSA Digital Signatures**: Ký số bằng chứng chỉ số công cộng X.509 do hệ thống PKI (Public Key Infrastructure) cấp phát.

#### 4. Dịch vụ chống phát lại (Anti-Replay Protection)
- Mỗi gói tin IPSec được gán một trường số thứ tự tuần tự không lặp lại (**Sequence Number**) tăng dần từ 1.
- Bên nhận duy trì một cơ chế **Cửa sổ trượt (Sliding Window)** (thường có kích thước 32, 64 hoặc 1024 gói tin).
- Bất kỳ gói tin nào có Sequence Number nằm ngoài cửa sổ hoặc đã xuất hiện trước đó sẽ bị coi là gói tin bị phát lại trái phép và bị hủy ngay lập tức mà không cần xử lý thêm.

---
*Kết luận Chương 1*: Nhờ hoạt động tại Layer 3 và cung cấp đầy đủ các dịch vụ bảo mật toàn diện trên mọi loại lưu lượng mạng, IPSec trở thành tiêu chuẩn vàng nền tảng cho các mạng riêng ảo (VPN), bảo vệ các kết nối liên chi nhánh và kết nối đám mây trên toàn cầu.
