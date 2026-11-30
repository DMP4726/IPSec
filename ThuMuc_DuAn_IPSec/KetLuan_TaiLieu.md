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
