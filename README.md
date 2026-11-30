# SecTunnel v1.1 — Nền tảng Mật mã & Bảo mật Mạng IPSec (UET - VNU)

Hệ thống mô phỏng, kiểm nghiệm định lượng và quản trị đường hầm **IPSec VPN (IKEv2 · ESP Protocol 50 · AH Protocol 51 · NAT-T UDP 4500 · Cửa sổ trượt Anti-Replay 64-bit)** theo kiến trúc 5 phân tầng, phục vụ học phần **Mật mã và An toàn thông tin** tại Trường Đại học Công nghệ — ĐHQGHN (UET - VNU).

---

## 1. Cấu trúc Kiến trúc 5 Phân tầng của Dự án

```text
IPSec/
├── infra/                      # [Tầng 1] Hạ tầng dạng mã (IaC 5 Stacks) & Multi-Vendor Compiler (5 hãng)
│   ├── app.py                  # Điểm vào tổng hợp (synth) 5 stack hạ tầng sang infra/cdk.out/
│   ├── ipsec_infra/            # Định nghĩa Topology, CryptoPKI, PolicySPD, GatewayDaemon, Observability
│   └── tests/                  # Kiểm thử tự động tổng hợp hạ tầng & biên dịch cấu hình
├── pipeline/                   # [Tầng 2 & 3] Lõi Mật mã (Crypto Core) & 4 Tiến trình Daemon
│   ├── crypto_core/
│   │   ├── ikev2_math.py       # Toán học DH MODP Group 14 (2048-bit RFC 3526), SKEYSEED, chuỗi prf+ 7 khóa, Cookie
│   │   ├── ikev2_wire_and_pki.py # 28-byte IKEv2 Wire Header, SK Payload #46 AEAD, ECDH P-256/P-384, X.509v3 PKI
│   │   ├── esp_ah_engine.py    # Đóng gói bit/byte ESP (GCM/ChaCha20/CBC), AH Zero-Mutable, Anti-Replay 64-bit 2 pha
│   │   └── pcap_tools.py       # Xuất file nhị phân Wireshark .pcap & bộ bóc tách 4 tầng (Ethernet/IPv4/ESP/ICMP)
│   ├── daemons/                # 4 Daemon: ike_negotiator, esp_processor, rekey_reconciler, security_auditor
│   └── tests/                  # 19 bài kiểm thử đơn vị cho toán học mật mã & các tiến trình daemon
├── backend/                    # [Tầng 4] Control Plane REST API (FastAPI + SQLAlchemy SQLite WAL)
│   ├── app/                    # Quản lý 3 cột trạng thái SA (SRS 6.1), RBAC Zero-Trust, Tìm kiếm không dấu, Advisor
│   ├── openapi.json            # Đặc tả hợp đồng OpenAPI 3.1.0 tự động sinh từ FastAPI
│   └── tests/                  # Kiểm thử REST API, phân quyền RBAC và 7 kịch bản kiểm toán E3-01..E3-07
├── web_demo/                   # [Tầng 5] Giao diện Web Thực nghiệm & Slide Bảo vệ Tương tác
│   ├── index.html              # Phòng Lab 7 Học phần (Phong cách học thuật tối giản + Mô phỏng Canvas 60fps)
│   └── slides_uet.html         # Bộ 20 Slide thuyết trình bảo vệ đồ án tương tác trực tiếp trên trình duyệt
├── ThuMuc_DuAn_IPSec/          # [Hồ sơ Nộp Đồ án] Báo cáo Word (.docx), 5 Chương Markdown & Slide PowerPoint (.pptx)
│   ├── BaoCao_ChuyenSau_IPSec.docx         # Báo cáo Word hoàn chỉnh (457 đoạn, 7 bảng, 6 biểu đồ PNG, Phụ lục A & B)
│   ├── Slide_BaoVe_DoAn_IPSec_UET.pptx     # Bộ 20 Slide PowerPoint chuẩn bảo vệ đồ án UET-VNU
│   ├── BaoCao_BTL_IPSec_UET_HoanChinh.md   # Bản Markdown gộp toàn văn báo cáo
│   └── Chuong1_TongQuan.md .. KetLuan_TaiLieu.md # 5 chương báo cáo gốc
├── docs/                       # Tài liệu Đặc tả Yêu cầu (SRS), Kiến trúc Mật mã (15 ADRs) & Kịch bản Thuyết trình
├── scripts/                    # Kịch bản Thực nghiệm E1, E2, E3, 38 chốt E2E (`e2e_dev.py`) & Trình xuất Word/Slide
├── artifacts/                  # Số liệu JSON thực nghiệm (`benchmarks/`), 6 biểu đồ PNG (`figures/`), log (`logs/`)
├── start_web_demo.py           # Máy chủ khởi chạy Web Demo (`http://127.0.0.1:8000/`) tự động giải phóng cổng cũ
└── run_master_demo.py          # Trình điều phối chạy liên hoàn toàn bộ 7 pha từ CLI
```

---

## 2. Hướng dẫn Khởi chạy Nhanh (Quick Start)

### Cách 1: Bấm chạy 1-Click trên Windows (Khuyên dùng khi thuyết trình)
- **Mở Phòng Lab Web Demo 7 Học phần:** Nháy đúp file [mo_web_demo_chuyen_sau.bat](file:///c:/Users/MSI/Desktop/IPSec/mo_web_demo_chuyen_sau.bat) → Tự động mở `http://127.0.0.1:8000/`.
- **Mở đồng thời PowerPoint + Slide Web + Web Demo:** Nháy đúp file [mo_slide_thuyet_trinh_uet.bat](file:///c:/Users/MSI/Desktop/IPSec/mo_slide_thuyet_trinh_uet.bat).
- **Chạy Menu điều phối 7 pha trên Terminal:** Nháy đúp file [chay_toan_bo_he_thong.bat](file:///c:/Users/MSI/Desktop/IPSec/chay_toan_bo_he_thong.bat).

### Cách 2: Chạy bằng lệnh Python trong Terminal
```powershell
# 1. Khởi động máy chủ Web Demo (http://127.0.0.1:8000/) & Slide (http://127.0.0.1:8000/slides)
.venv\Scripts\python.exe start_web_demo.py

# 2. Chạy toàn bộ bộ kiểm thử Unit & Integration Tests (Pytest)
.venv\Scripts\pytest.exe -q

# 3. Chạy kiểm thử đầu-cuối 38 chốt nghiệm thu (E2E Checks)
.venv\Scripts\python.exe scripts\e2e_dev.py all

# 4. Chạy 3 bài thực nghiệm định lượng E1 (Throughput), E2 (Rekey/DPD), E3 (7 Kịch bản Tấn công)
.venv\Scripts\python.exe scripts\test_e1_throughput.py
.venv\Scripts\python.exe scripts\test_e2_fault_recovery.py
.venv\Scripts\python.exe scripts\test_e3_security.py
```

---

## 3. Tóm tắt Kết quả Thực nghiệm Định lượng (E1 – E3)

- **Thực nghiệm E1 (Hiệu năng mật mã):**
  - Đàm phán `IKEv2` 4 gói + `DH MODP-2048 (Group 14)` + dẫn xuất 7 khóa `prf+`: **`26.68 ms`**.
  - Thông lượng gói chuẩn WAN (`1420 Bytes`): **`AES-256-GCM`** đạt **`78.65 MB/s`** (`17.22 μs/pkt`), **`ChaCha20-Poly1305`** đạt **`57.14 MB/s`** (`23.70 μs/pkt`), **`AES-256-CBC+HMAC-SHA256`** đạt **`38.97 MB/s`** (`34.75 μs/pkt`) → `AES-256-GCM` nhanh gấp **`2.02 lần`** `CBC+SHA256`.
  - Thông lượng gói Jumbo (`9000 Bytes`): **`AES-256-GCM`** đạt **`656.84 MB/s`** (`5.510 Gbps`), nhanh gấp **`6.90 lần`** `AES-256-CBC+SHA256` (`95.20 MB/s`).
  - Truyền tải Burst `5.000 gói liên tục`: đạt **`34.121 PPS`**, tỷ lệ giao gói **`5000/5000 (0% packet loss)`**.
- **Thực nghiệm E2 (Chịu lỗi & Xoay khóa Reconciler):**
  - Xoay khóa `Make-before-Break Child SA Rekey` tại gói `#100`: nhận đủ **`200/200 gói (0% loss)`**.
  - Gói đến xáo trộn (`Out-of-Order`) trong cửa sổ trượt 64-bit: nhận đủ **`10/10 gói`**.
  - Tự động phục hồi SA bị kẹt `INIT_DONE` và thu hồi `Dead Peer (DPD)` sau `45.0s > 30.0s`.
- **Thực nghiệm E3 (Kiểm toán 7 Kịch bản Tấn công `E3-01` → `E3-07`):**
  - Chặn 100% `Replay Attack` (`E3-01`), `Bit-Flipping & Window Poisoning` (`E3-02`), `Gateway SPI Spoofing` (`E3-03`), `IKEv2 Half-Open DoS Flood` bằng `Stateless Cookie` (`E3-04`), `PMTU Blackhole 1548B > 1500B` (`E3-05`), chứng minh bẻ khóa `IKEv1 Aggressive Mode PSK` trong `0.011 ms` so với `IKEv2 SK AEAD` (`E3-06`), và kiểm chứng bộ chọn 5-Tuple `SPD` nghiêm ngặt (`E3-07`).

---

## 4. Hồ sơ Báo cáo & Slide Bảo vệ Đồ án

Toàn bộ tài liệu nộp báo cáo và slide thuyết trình được đặt gọn tại thư mục [ThuMuc_DuAn_IPSec/](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec):
1. **Báo cáo Word hoàn chỉnh:** [ThuMuc_DuAn_IPSec/BaoCao_ChuyenSau_IPSec.docx](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/BaoCao_ChuyenSau_IPSec.docx)
2. **Slide PowerPoint 20 trang:** [ThuMuc_DuAn_IPSec/Slide_BaoVe_DoAn_IPSec_UET.pptx](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/Slide_BaoVe_DoAn_IPSec_UET.pptx)
3. **Kịch bản thuyết trình & trả lời câu hỏi hội đồng:** [docs/KichBan_ThuyetTrinh_BaoVe_UET.md](file:///c:/Users/MSI/Desktop/IPSec/docs/KichBan_ThuyetTrinh_BaoVe_UET.md)
