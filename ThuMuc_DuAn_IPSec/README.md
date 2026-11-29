# DỰ ÁN NGHIÊN CỨU VÀ TRIỂN KHAI GIAO THỨC BẢO MẬT IPSEC (INTERNET PROTOCOL SECURITY)

> **Tài liệu Kỹ thuật Chuyên sâu & Kịch bản Thực nghiệm Bảo mật Mạng Doanh nghiệp**  
> **Chuyên ngành**: An toàn Thông tin & Kỹ thuật Mạng Máy tính Cao cấp  
> **Phiên bản tài liệu**: 3.0 (Cập nhật chuẩn IETF RFC 4301 - RFC 7296 - RFC 8221)

---

## 📑 MỤC LỤC BỘ TÀI LIỆU

Dự án được cấu trúc thành các chuyên đề độc lập nhưng liên kết chặt chẽ từ cơ sở lý thuyết đến cấu trúc gói tin, quy trình vận hành, ứng dụng thực tế và bài Lab thực nghiệm:

| Tên File | Tiêu đề Chuyên đề | Tóm tắt Nội dung |
| :--- | :--- | :--- |
| 📄 [Chuong1_TongQuan.md](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/Chuong1_TongQuan.md) | **Tổng quan về IPSec** | Định nghĩa, lịch sử phát triển, vai trò của IPSec tại Tầng 3 (Network Layer) mô hình OSI; Phân tích các lỗ hổng cốt tử của IPv4 và các trụ cột an ninh (CIA Triad, Anti-Replay). |
| 📄 [Chuong2_KienTruc.md](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/Chuong2_KienTruc.md) | **Kiến trúc & Thành phần IPSec** | Đi sâu phân tích giao thức ESP (RFC 4303), AH (RFC 4302), cấu trúc chi tiết từng trường gói tin, thuật toán mật mã đối xứng, hàm băm toàn vẹn, cơ chế SAD, SPD và DOI. |
| 📄 [Chuong3_HoatDong.md](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/Chuong3_HoatDong.md) | **Nguyên lý Hoạt động & Vận hành** | So sánh Transport Mode vs Tunnel Mode (kèm sơ đồ text mô phỏng gói tin); Chi tiết quy trình 5 bước vận hành của IPSec và các pha đàm phán IKEv1/IKEv2 (Phase 1 Main Mode, Phase 2 Quick Mode, PFS). |
| 📄 [Chuong4_UngDung.md](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/Chuong4_UngDung.md) | **Ứng dụng Thực tế trong Hạ tầng Số** | Khảo sát triển khai IPSec trong VPN Doanh nghiệp (Site-to-Site & Remote Access), kiến trúc Zero Trust nội bộ, IoT/SCADA công nghiệp, mạng tài chính PCI-DSS và hạ tầng viễn thông di động 4G/5G. |
| 📄 [KetLuan_TaiLieu.md](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/KetLuan_TaiLieu.md) | **Kết luận & Tài liệu Tham khảo** | Tổng kết giá trị cốt lõi, đánh giá điểm mạnh/yếu, định hướng IPSec hậu lượng tử (Post-Quantum Cryptography); Danh mục các chuẩn RFC và giáo trình uy tín quốc tế. |
| 📁 [Demo_IPSec_ICMP/](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/Demo_IPSec_ICMP) | **Thư mục Lab Thực nghiệm** | Chứa kịch bản Lab, file cấu hình và tài liệu chứng minh bảo mật lưu lượng ICMP bằng Wireshark/Cisco IOS. |

---

## 🚀 HƯỚNG DẪN NHANH CHẠY BÀI LAB DEMO (QUICK START GUIDE)

Thư mục `Demo_IPSec_ICMP` cung cấp đầy đủ mã cấu hình và quy trình kiểm thử chứng minh việc sử dụng IPSec để bảo vệ lưu lượng kiểm tra đường truyền ICMP (Ping):

```
📁 Demo_IPSec_ICMP/
   ├── 📄 chay_demo.bat            # Script 1-click khởi chạy chương trình demo tương tác ngay lập tức
   ├── 📄 run_demo.py              # Chương trình chính (Interactive CLI, giả lập mã hóa, xuất PCAP, test tấn công)
   ├── 📄 ipsec_engine.py          # Module lõi mật mã (AES-256-CBC, HMAC-SHA256, Anti-Replay, Packet Builder)
   ├── 🌐 web_dashboard.html       # Giao diện đồ họa Web Dashboard trực quan hóa gói tin & kiểm thử tấn công
   ├── 📦 ipsec_demo_traffic.pcap  # File bắt gói tin chuẩn Wireshark (chứa cả gói ICMP plain-text và gói ESP mã hóa)
   ├── 📄 huong_dan_cau_hinh.txt   # Hướng dẫn chi tiết từng bước, topology, lệnh show và phân tích gói tin
   ├── 📄 router1_config.txt       # Cấu hình Cisco IOS cho Gateway Chi nhánh A (Router 1)
   └── 📄 router2_config.txt       # Cấu hình Cisco IOS cho Gateway Chi nhánh B (Router 2)
```

---

## ⚡ CÁCH CHẠY CHƯƠNG TRÌNH DEMO TỰ ĐỘNG VÀ TƯƠNG TÁC

Bạn có thể chạy thử nghiệm demo trực tiếp trên máy tính thông qua nhiều hình thức:

### Cách 1: Khởi chạy 1-Click (Khuyến nghị cho Windows)
- Bấm đúp vào file [chay_demo.bat](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/chay_demo.bat) hoặc [Demo_IPSec_ICMP/chay_demo.bat](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/Demo_IPSec_ICMP/chay_demo.bat).
- Menu tương tác trực quan sẽ hiển thị trên Terminal với các tùy chọn từ `[1]` đến `[6]`.

### Cách 2: Khởi chạy qua dòng lệnh Terminal
```bash
# Di chuyển vào thư mục demo
cd ThuMuc_DuAn_IPSec/Demo_IPSec_ICMP

# Chạy chế độ tương tác Menu
python run_demo.py

# Hoặc chạy tự động từ A-Z tất cả kịch bản (không cần bấm phím):
python run_demo.py --auto

# Hoặc chỉ tạo file PCAP cho Wireshark:
python run_demo.py --pcap
```

### Cách 3: Mở Web Dashboard đồ họa trực quan hóa
- Bấm đúp mở file [web_dashboard.html](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/Demo_IPSec_ICMP/web_dashboard.html) trên bất kỳ trình duyệt nào (Chrome, Edge, Firefox).
- Bạn có thể nhấn nút **"Bắn Gói ICMP Ping Hợp lệ"**, **"Thử nghiệm Tấn công Phát lại (Replay Attack)"**, hoặc **"Thử nghiệm Sửa đổi Gói tin (Data Tampering)"** để quan sát cơ chế phòng vệ theo thời gian thực!

### Cách 4: Phân tích file Wireshark PCAP
- Mở file [ipsec_demo_traffic.pcap](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/Demo_IPSec_ICMP/ipsec_demo_traffic.pcap) bằng phần mềm Wireshark.
- So sánh các gói tin ICMP ban đầu (lộ rõ nội dung) và các gói tin **ESP (IP Protocol 50)** (toàn bộ payload và IP nội bộ đã được mã hóa AES-256 an toàn tuyệt đối).

---

## 🛠️ TRIỂN KHAI TRÊN THIẾT BỊ MẠNG (CISCO IOS / PACKET TRACER / GNS3)

### 1. Sơ đồ Tô-pô Rút gọn
```
[PC-1 (LAN A)] ── [Router 1 (Gateway A)] ═══ (WAN Internet) ═══ [Router 2 (Gateway B)] ── [PC-2 (LAN B)]
192.168.1.100       203.0.113.1                 ESP Tunnel           203.0.113.6        192.168.2.100
```

### 2. Các bước triển khai chính:
1. **Nạp cấu hình**:
   - Nạp file [router1_config.txt](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/Demo_IPSec_ICMP/router1_config.txt) vào Router 1.
   - Nạp file [router2_config.txt](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/Demo_IPSec_ICMP/router2_config.txt) vào Router 2.
2. **Kích hoạt và kiểm tra lưu lượng ICMP**:
   ```cisco
   Router1# ping 192.168.2.1 source gigabitEthernet 0/0 repeat 50
   ```
3. **Xác thực trạng thái đường hầm**:
   ```cisco
   Router1# show crypto isakmp sa   ! Phải hiển thị trạng thái QM_IDLE ACTIVE
   Router1# show crypto ipsec sa    ! Kiểm tra các bộ đếm #pkts encrypt và #pkts decrypt tăng lên
   ```

Chi tiết xem tại tài liệu thực hành: [huong_dan_cau_hinh.txt](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/Demo_IPSec_ICMP/huong_dan_cau_hinh.txt).
