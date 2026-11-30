# Hồ sơ Báo cáo Bài tập lớn & Slide Bảo vệ Đồ án IPSec (UET - VNU)

Thư mục này lưu trữ toàn bộ **Báo cáo Word (`.docx`)**, **Slide Thuyết trình PowerPoint (`.pptx`)** và **5 Chương Markdown nguồn** của đề tài:
> **"Nghiên cứu, Xây dựng và Kiểm nghiệm Nền tảng IPSec VPN (SecTunnel v1.1: IKEv2 · ESP/AH · AES-256-GCM · Anti-Replay 64-bit)"**

---

## Danh mục Tệp Tài liệu trong Thư mục

| Tệp | Mô tả chi tiết |
|---|---|
| [BaoCao_ChuyenSau_IPSec.docx](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/BaoCao_ChuyenSau_IPSec.docx) | **Báo cáo Word chính thức để in/nộp (`~348 KB`)**: Gồm Trang bìa chuẩn UET-VNU, Mục lục, Danh mục hình vẽ/bảng biểu, toàn văn 5 Chương, 6 biểu đồ PNG độ phân giải cao nhúng trực tiếp, Phụ lục A (cấu hình 5 hãng thiết bị) và Phụ lục B (nhật ký kiểm thử tự động). |
| [Slide_BaoVe_DoAn_IPSec_UET.pptx](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/Slide_BaoVe_DoAn_IPSec_UET.pptx) | **Bộ 20 Slide PowerPoint bảo vệ đồ án**: Trình bày đầy đủ từ cơ sở lý thuyết, kiến trúc 5 tầng, toán học `DH Group 14` & `prf+`, giải phẫu gói tin `ESP/AH`, cửa sổ trượt 64-bit 2 pha đến bảng số liệu thực nghiệm `E1–E3`. |
| [BaoCao_BTL_IPSec_UET_HoanChinh.md](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/BaoCao_BTL_IPSec_UET_HoanChinh.md) | Bản gộp Markdown toàn văn của báo cáo (gồm cả 5 chương và 2 phụ lục) để đọc nhanh trên GitHub hoặc IDE. |
| [Chuong1_TongQuan.md](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/Chuong1_TongQuan.md) | **Chương 1:** Tổng quan về hệ thống giao thức IPSec, đối chiếu chuẩn RFC với mã nguồn & phân tích lỗ hổng `IKEv1 Aggressive Mode`. |
| [Chuong2_KienTruc.md](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/Chuong2_KienTruc.md) | **Chương 2:** Kiến trúc mật mã 5 tầng, quản lý cơ sở dữ liệu `SPD/SAD` và phân tích chuyên sâu chế độ `AES-256-CBC` vs `AES-256-GCM`. |
| [Chuong3_HoatDong.md](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/Chuong3_HoatDong.md) | **Chương 3:** Cơ chế bắt tay `IKEv2`, giải phẫu bit/byte gói tin `ESP/AH`, cửa sổ trượt `Anti-Replay 64-bit` 2 pha (`pre_check`/`commit`) và `NAT-T UDP 4500`. |
| [Chuong4_UngDung.md](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/Chuong4_UngDung.md) | **Chương 4:** Cài đặt thực tế hệ thống `SecTunnel v1.1`, kinh nghiệm xử lý 3 lỗi kỹ thuật khi lập trình và kết quả thực nghiệm định lượng `E1`, `E2`, `E3`. |
| [KetLuan_TaiLieu.md](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/KetLuan_TaiLieu.md) | **Kết luận & Tài liệu tham khảo:** Tổng kết đóng góp, hạn chế thực tế, hướng phát triển hậu lượng tử `ML-KEM-768 (RFC 9370)` và 13 tài liệu chuẩn IETF/NIST. |
| [CongCu_BoTro/](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/CongCu_BoTro) | **Bộ công cụ bổ trợ độc lập (CLI Tools):** Gồm `attack_simulation_suite.py`, `crypto_benchmark.py`, `ike_handshake_visualizer.py`, `multi_vendor_vpn_generator.py`, `pcap_dissector.py`. |
| [Demo_IPSec_ICMP/](file:///c:/Users/MSI/Desktop/IPSec/ThuMuc_DuAn_IPSec/Demo_IPSec_ICMP) | **Mô-đun Lab thực hành ICMP & Cisco IOS:** Gồm `ipsec_engine.py`, `run_demo.py`, `ipsec_demo_traffic.pcap`, cấu hình `router1_config.txt`, `router2_config.txt` và `huong_dan_cau_hinh.txt`. |

---

## Cách Biên dịch lại Báo cáo Word & Slide từ Mã nguồn

Khi cần chỉnh sửa nội dung trong các file `Chuong1..4.md` hoặc cập nhật số liệu biểu đồ, chạy các lệnh sau từ thư mục gốc `C:\Users\MSI\Desktop\IPSec`:

```powershell
# 1. Sinh lại 6 biểu đồ PNG từ số liệu thực nghiệm
.venv\Scripts\python.exe scripts\make_report_figures.py

# 2. Biên dịch lại file Word BaoCao_ChuyenSau_IPSec.docx
.venv\Scripts\python.exe scripts\build_report_docx.py

# 3. Sinh lại file PowerPoint Slide_BaoVe_DoAn_IPSec_UET.pptx
.venv\Scripts\python.exe scripts\generate_uet_slides_pptx.py
```
