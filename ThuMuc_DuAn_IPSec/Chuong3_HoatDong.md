# CHƯƠNG 3: NGUYÊN LÝ HOẠT ĐỘNG VÀ QUY TRÌNH VẬN HÀNH IPSEC

---

## 3.1 Cách Vận Hành của IPSec

### 3.1.1 Các Chế độ Hoạt động (Operating Modes)

IPSec có thể triển khai ở hai chế độ hoạt động cơ bản: **Transport Mode (Chế độ Giao vận)** và **Tunnel Mode (Chế độ Đường hầm)**. Việc lựa chọn chế độ phụ thuộc vào mô hình kết nối (Host-to-Host hay Gateway-to-Gateway).

---

#### A. Transport Mode (Chế độ Giao vận)
- **Mục đích**: Được sử dụng chủ yếu cho kết nối trực tiếp **Đầu cuối - tới - Đầu cuối (Host-to-Host / End-to-End)**, ví dụ giữa hai máy chủ nội bộ hoặc giữa máy quản trị viên và máy chủ đích.
- **Đặc điểm**:
  - IPSec chỉ bảo vệ **phần Payload của gói tin IP** (tầng giao vận TCP/UDP hoặc ICMP) cùng với Header giao thức IPSec.
  - **Giữ nguyên IP Header ban đầu (Original IP Header)**. Địa chỉ IP nguồn và IP đích thực tế của hai máy chủ được giữ nguyên trên mạng truyền thông.
  - Không thể ẩn giấu địa chỉ IP thực tế của hai máy chủ truyền thông.
  - Thường không thể định tuyến qua NAT trừ khi có hỗ trợ đặc biệt.

##### Sơ đồ cấu trúc gói tin trong Transport Mode:

1. **Gói tin IP nguyên bản (Original IP Packet)**:
```
+-------------------+--------------------+
| Original IP Header| TCP/UDP/ICMP + Data|
+-------------------+--------------------+
```

2. **Khi áp dụng ESP trong Transport Mode**:
```
+-------------------+------------+--------------------+------------+-------------+
| Original IP Header| ESP Header | TCP/UDP/ICMP + Data| ESP Trailer| ESP Auth ICV|
+-------------------+------------+--------------------+------------+-------------+
                    |<--------------- ĐƯỢC MÃ HÓA --------------->|
|<------------------------ ĐƯỢC XÁC THỰC ------------------------>|
```

3. **Khi áp dụng AH trong Transport Mode**:
```
+-------------------+------------+--------------------+
| Original IP Header| AH Header  | TCP/UDP/ICMP + Data|
+-------------------+------------+--------------------+
|<----------------- ĐƯỢC XÁC THỰC (Toàn bộ) --------->|
   (Không mã hóa)
```

---

#### B. Tunnel Mode (Chế độ Đường hầm)
- **Mục đích**: Là chế độ mặc định và phổ biến nhất, dùng cho kết nối **Mạng - tới - Mạng (Gateway-to-Gateway / Site-to-Site)** hoặc **Từ xa - tới - Mạng (Host-to-Gateway / Remote Access VPN)**.
- **Đặc điểm**:
  - **Bảo vệ toàn bộ gói tin IP nguyên bản** (bao gồm cả Original IP Header và Payload).
  - IPSec tạo ra một **IP Header mới hoàn toàn (New IP Header / Outer IP Header)**, chứa địa chỉ IP công cộng (Public IP) của hai thiết bị Security Gateway (Router/Firewall).
  - Gói tin IP ban đầu với địa chỉ IP nội bộ (Private IP) được đóng gói và mã hóa hoàn toàn bên trong Payload của gói tin mới.
  - Che giấu hoàn toàn cấu trúc mạng bên trong và địa chỉ IP thực tế của các máy trạm nguồn/đích.

##### Sơ đồ cấu trúc gói tin trong Tunnel Mode:

1. **Khi áp dụng ESP trong Tunnel Mode**:
```
+---------------+------------+--------------------+--------------------+------------+-------------+
| New IP Header | ESP Header | Original IP Header | TCP/UDP/ICMP + Data| ESP Trailer| ESP Auth ICV|
+---------------+------------+--------------------+--------------------+------------+-------------+
                             |<------------------- ĐƯỢC MÃ HÓA ------------------>|
                |<------------------------- ĐƯỢC XÁC THỰC ----------------------->|
```

2. **Khi áp dụng AH trong Tunnel Mode**:
```
+---------------+------------+--------------------+--------------------+
| New IP Header | AH Header  | Original IP Header | TCP/UDP/ICMP + Data|
+---------------+------------+--------------------+--------------------+
|<----------------------- ĐƯỢC XÁC THỰC (Toàn bộ) -------------------->|
   (Không mã hóa)
```

---

### 3.1.2 Bảng So sánh Chi tiết: Transport Mode vs Tunnel Mode

| Tiêu chí | Transport Mode (Chế độ Giao vận) | Tunnel Mode (Chế độ Đường hầm) |
| :--- | :--- | :--- |
| **Mô hình triển khai** | Host-to-Host (Client-Server, Server-Server) | Gateway-to-Gateway (Site-to-Site) hoặc Host-to-Gateway |
| **Bảo vệ IP Header** | Không (Giữ nguyên IP Header ban đầu) | Có (Mã hóa toàn bộ Original IP Header) |
| **Tạo IP Header mới** | Không có New IP Header | Có thêm New IP Header (địa chỉ của Gateway) |
| **Bảo mật topo mạng** | Lộ rõ địa chỉ IP nguồn và đích thực tế | Ẩn hoàn toàn địa chỉ IP nguồn/đích mạng LAN |
| **Overhead (Kích thước bổ sung)** | Nhỏ hơn (ít tốn băng thông hơn ~20 bytes) | Lớn hơn do phải thêm một New IP Header (20 bytes IPv4) |
| **Mức độ phổ biến VPN** | Thường dùng cho L2TP/IPSec hoặc GRE over IPSec | Tiêu chuẩn mặc định của IPSec VPN độc lập |

---

## 3.2 Cách Thức Hoạt Động Cụ Thể của IPSec: Quy Trình 5 Bước

Quy trình thiết lập và truyền dữ liệu của IPSec diễn ra qua 5 giai đoạn liên tục và tuần tự:

```
[ BƯỚC 1: Nhận diện Interesting Traffic (Lưu lượng quan tâm) ]
                          │
                          ▼
[ BƯỚC 2: IKE Pha 1 (IKE Phase 1 / ISAKMP SA Negotiation) ]
    - Đàm phán chính sách bảo vệ kênh điều khiển
    - Trao đổi khóa Diffie-Hellman (DH)
    - Xác thực danh tính (PSK / Digital Certificate)
    ==> Thiết lập ISAKMP SA (IKE SA hai chiều)
                          │
                          ▼
[ BƯỚC 3: IKE Pha 2 (IKE Phase 2 / Quick Mode / Child SA) ]
    - Đàm phán chính sách bảo vệ dữ liệu người dùng (ESP/AH)
    - Thỏa thuận Proxy-ID (Traffic Selectors)
    - Tùy chọn trao đổi khóa bổ sung (PFS)
    ==> Thiết lập cặp IPSec SAs (Inbound SA + Outbound SA)
                          │
                          ▼
[ BƯỚC 4: Truyền Dữ Liệu An Toàn (Secure Data Transfer) ]
    - Mã hóa và ký số gói tin dựa trên Outbound SA
    - Giải mã và xác thực gói tin dựa trên Inbound SA
    - Kiểm tra Anti-Replay
                          │
                          ▼
[ BƯỚC 5: Kết Thúc Đường Hầm / Tái Tạo Khóa (Tunnel Termination / Re-keying) ]
    - Đếm Lifetime (thời gian hoặc số byte)
    - Tạo khóa mới (Re-keying) hoặc đóng tunnel
```

---

### 3.2.1 Bước 1: Nhận diện Lưu lượng Quan tâm (Interesting Traffic)
- Khi một máy trạm trong mạng LAN gửi gói tin ra ngoài, router kiểm tra gói tin đối chiếu với **Cơ sở dữ liệu chính sách bảo mật (SPD)** - trên thiết bị Cisco thường được cấu hình bằng **Crypto Access-List (ACL)**.
- Nếu thông tin gói tin (IP nguồn, IP đích, port) khớp với luật trong ACL:
  - Gói tin được đánh dấu là **"Interesting Traffic"**.
  - Router kích hoạt tiến trình IKE để thương lượng đường hầm IPSec nếu đường hầm chưa được thiết lập.
  - Nếu đường hầm đã sẵn sàng, gói tin được chuyển ngay tới tiến trình đóng gói mã hóa IPSec.

---

### 3.2.2 Bước 2: Đàm phán IKE Pha 1 (IKE Phase 1 Negotiation)
Mục tiêu của Pha 1 là xây dựng một **kênh truyền thông an toàn, được mã hóa (Secure Management Channel)** giữa hai gateway để bảo vệ quá trình đàm phán Pha 2 sau đó.

Giao thức sử dụng: **ISAKMP (Internet Security Association and Key Management Protocol)** qua cổng **UDP 500** (hoặc **UDP 4500** nếu có NAT-T).

Hai bên tiến hành đàm phán để thống nhất **5 tham số bảo mật (HAGLE)**:
1. **H - Hash**: Thuật toán băm xác thực thông điệp (SHA-256, SHA-384, MD5).
2. **A - Authentication**: Phương thức xác thực thực thể (Pre-Shared Key - PSK, RSA Signature, ECDSA).
3. **G - Group**: Nhóm trao đổi khóa Diffie-Hellman (DH Group 14 [2048-bit], Group 19 [256-bit ECP], Group 21 [521-bit ECP]).
4. **L - Lifetime**: Thời gian sống của IKE SA (thường là 86400 giây = 24 giờ).
5. **E - Encryption**: Thuật toán mã hóa kênh đàm phán (AES-256-CBC, AES-128-GCM).

#### Hai chế độ hoạt động trong IKEv1 Pha 1:
- **Main Mode (Chế độ Chính)**:
  - Sử dụng **6 thông điệp bắt tay** (3 cặp trao đổi).
  - Cung cấp khả năng **bảo vệ định danh (Identity Protection)**: Thông tin danh tính của hai thiết bị chỉ được truyền đi sau khi kênh trao đổi khóa DH đã mã hóa hoàn toàn.
  - Khuyến nghị bắt buộc cho các địa chỉ IP tĩnh.
- **Aggressive Mode (Chế độ Rút gọn)**:
  - Chỉ sử dụng **3 thông điệp bắt tay**.
  - Tốc độ nhanh hơn nhưng danh tính của hai bên được gửi dưới dạng văn bản rõ ở bước đầu tiên (không an toàn bằng Main Mode). Thường chỉ dùng khi một đầu có IP động mà không thể dùng Main Mode.

*(Lưu ý: Trong **IKEv2 (RFC 7296)**, Pha 1 được tinh gọn thành cặp bản tin `IKE_SA_INIT` và `IKE_AUTH`, giảm số bước bắt tay xuống còn 4 bản tin nhưng vẫn bảo vệ được danh tính).*

---

### 3.2.3 Bước 3: Đàm phán IKE Pha 2 (IKE Phase 2 / Quick Mode)
Sau khi kênh IKE SA an toàn đã được thiết lập, hai bên tiến hành đàm phán các thông số thực tế để bảo vệ dữ liệu người dùng:

- Trong IKEv1, bước này gọi là **Quick Mode** (gồm 3 thông điệp mã hóa qua kênh IKE Phase 1).
- Trong IKEv2, bước này gọi là tạo **Child SA**.

#### Các nội dung đàm phán trong Pha 2:
1. **Bộ chuyển đổi bảo mật (Transform Set)**:
   - Giao thức: ESP hoặc AH.
   - Thuật toán mã hóa payload: ví dụ `esp-aes-256` hoặc `esp-gcm-256`.
   - Thuật toán kiểm tra toàn vẹn: ví dụ `esp-sha256-hmac`.
2. **Chế độ hoạt động**: Tunnel Mode hay Transport Mode.
3. **Bộ chọn lưu lượng (Traffic Selectors / Proxy-ID)**: Dải mạng LAN cục bộ và dải mạng LAN từ xa được phép truyền qua tunnel (ví dụ: `192.168.1.0/24` <---> `192.168.2.0/24`).
4. **Perfect Forward Secrecy (PFS)** *(Tùy chọn nâng cao)*:
   - Nếu bật PFS, một chu trình trao đổi khóa Diffie-Hellman hoàn toàn mới sẽ được thực hiện riêng cho Pha 2.
   - **Lợi ích an ninh**: Đảm bảo rằng dù khóa IKE Pha 1 có bị lộ trong tương lai thì kẻ tấn công cũng không thể suy ra khóa giải mã của các phiên truyền dữ liệu trong Pha 2.

**Kết quả của Pha 2**: Thiết lập thành công hai bản ghi thỏa thuận bảo mật đơn hướng (**IPSec SAs: Inbound SA & Outbound SA**) lưu vào bảng SADB của mỗi router.

---

### 3.2.4 Bước 4: Truyền Dữ Liệu An Toàn (Secure Data Transfer)
Khi các SA đã kích hoạt, lưu lượng người dùng bắt đầu được vận chuyển:

```
[Client A] ---> (Plain ICMP/TCP) ---> [Router 1 (Gateway A)]
                                             │
                       [Mã hóa ESP + Thêm New IP Header + Tính ICV]
                                             │
                                             ▼
                                  [Mạng Internet Công cộng]
                                     (ESP Encrypted Packet)
                                             │
                                             ▼
                                      [Router 2 (Gateway B)]
                                             │
                       [Kiểm tra Anti-Replay + Xác thực ICV + Giải mã ESP]
                                             │
[Client B] <--- (Plain ICMP/TCP) <-----------┘
```

1. **Tại Gateway gửi (Router 1)**:
   - Tra cứu bảng SPD -> Khớp chính sách IPSec.
   - Tra cứu bảng SAD -> Lấy Outbound SA tương ứng (khóa mã hóa AES, khóa HMAC, SPI).
   - Đóng gói dữ liệu vào khung ESP, thực hiện mã hóa và gắn mã ICV.
   - Gắn thêm New IP Header (Source IP: Router 1, Dest IP: Router 2) và chuyển tiếp qua Internet.
2. **Tại Gateway nhận (Router 2)**:
   - Đọc trường SPI trong ESP Header của gói tin nhận được.
   - Tra cứu bảng SAD -> Tìm Inbound SA tương ứng với SPI đó.
   - Kiểm tra Sequence Number với Cửa sổ trượt (Anti-Replay Window) -> Nếu trùng hoặc quá cũ, lập tức hủy gói.
   - Tính toán lại ICV đối chiếu với Auth Data -> Nếu khớp, chứng minh dữ liệu còn nguyên vẹn và xác thực nguồn gốc.
   - Sử dụng khóa đối xứng trong SA để giải mã Payload.
   - Bỏ New IP Header và ESP Header/Trailer, trích xuất gói tin IP gốc và định tuyến vào mạng LAN đích.

---

### 3.2.5 Bước 5: Kết Thúc và Tái Sinh Khóa (Termination & Re-keying)
- **Cơ chế Lifetime**: Mỗi SA đều có giới hạn tồn tại theo thời gian (ví dụ: 3600 giây) hoặc theo dung lượng dữ liệu (ví dụ: 4.600.000 Kbytes).
- **Tái tạo khóa (Re-keying)**: Trước khi SA hết hạn một khoảng thời gian nhất định (Soft Lifetime), hai router sẽ tự động thực hiện lại quá trình đàm phán khóa mới mà không làm gián đoạn luồng truyền dữ liệu của người dùng.
- **Phát hiện mất kết nối (Dead Peer Detection - DPD)**: Sử dụng các bản tin Keep-Alive chu kỳ để kiểm tra trạng thái hoạt động của đối tác; nếu đối tác sập nguồn hoặc mất mạng, router sẽ chủ động xóa SA giải phóng tài nguyên.
- **Đóng đường hầm**: Khi nhận được bản tin ISAKMP Delete Payload hoặc hết hạn Lifetime mà không thể re-key, SA sẽ bị xóa khỏi SADB và đường hầm chính thức đóng lại.
