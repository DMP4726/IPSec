"""
================================================================================
CHƯƠNG TRÌNH KHỞI TẠO BÁO CÁO NGHIÊN CỨU CHUYÊN SÂU VỀ IPSEC (30+ TRANG)
Phiên bản: 4.0 Comprehensive Academic & Enterprise Edition (2026)
Định dạng: Microsoft Word (.docx) chuẩn ISO A4, Lề 1-inch, Typography phân cấp,
           Đánh số trang tự động, Khối mã nguồn Terminal, Bảng biểu kỹ thuật,
           Khung Callout an ninh, Sơ đồ cấu trúc gói tin và Cẩm nang cấu hình.
================================================================================
"""

import os
import sys
import docx
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ALIGN_VERTICAL
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

def set_cell_background(cell, fill_hex):
    """Thiết lập màu nền cho ô trong bảng."""
    tcPr = cell._element.get_or_add_tcPr()
    shd = OxmlElement('w:shd')
    shd.set(qn('w:val'), 'clear')
    shd.set(qn('w:color'), 'auto')
    shd.set(qn('w:fill'), fill_hex)
    tcPr.append(shd)

def set_cell_margins(cell, top=120, bottom=120, left=180, right=180):
    """Thiết lập khoảng cách đệm (Padding) cho ô trong bảng."""
    tcPr = cell._element.get_or_add_tcPr()
    tcMar = OxmlElement('w:tcMar')
    for m, val in [('w:top', top), ('w:bottom', bottom), ('w:left', left), ('w:right', right)]:
        node = OxmlElement(m)
        node.set(qn('w:w'), str(val))
        node.set(qn('w:type'), 'dxa')
        tcMar.append(node)
    tcPr.append(tcMar)

def add_xml_page_number(run):
    """Bổ sung trường Page Number tự động theo chuẩn OpenXML của Word."""
    fldChar1 = OxmlElement('w:fldChar')
    fldChar1.set(qn('w:fldCharType'), 'begin')
    instrText = OxmlElement('w:instrText')
    instrText.set(qn('xml:space'), 'preserve')
    instrText.text = "PAGE"
    fldChar2 = OxmlElement('w:fldChar')
    fldChar2.set(qn('w:fldCharType'), 'separate')
    fldChar3 = OxmlElement('w:fldChar')
    fldChar3.set(qn('w:fldCharType'), 'end')
    
    r = run._r
    r.append(fldChar1)
    r.append(instrText)
    r.append(fldChar2)
    r.append(fldChar3)

def generate_30_page_report():
    doc = docx.Document()

    # Thiết lập lề trang tiêu chuẩn học thuật A4 (1 inch = 2.54 cm)
    for section in doc.sections:
        section.top_margin = Inches(1.0)
        section.bottom_margin = Inches(1.0)
        section.left_margin = Inches(1.0)
        section.right_margin = Inches(1.0)
        section.page_width = Inches(8.27)   # A4 Width
        section.page_height = Inches(11.69) # A4 Height

        # Footer phân trang tự động
        footer = section.footer
        p_ft = footer.paragraphs[0]
        p_ft.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        r_ft_lbl = p_ft.add_run("Báo cáo Nghiên cứu Chuyên sâu IPSec | Trang ")
        r_ft_lbl.font.name = "Calibri"
        r_ft_lbl.font.size = Pt(9)
        r_ft_lbl.font.color.rgb = RGBColor(100, 116, 139)
        
        r_pg = p_ft.add_run()
        r_pg.font.name = "Calibri"
        r_pg.font.size = Pt(9)
        r_pg.font.bold = True
        r_pg.font.color.rgb = RGBColor(15, 23, 42)
        add_xml_page_number(r_pg)

    # Bảng màu thiết kế chuyên nghiệp
    COLOR_PRIMARY = RGBColor(15, 23, 42)      # Deep Navy #0f172a
    COLOR_SECONDARY = RGBColor(2, 132, 199)   # Vibrant Blue #0284c7
    COLOR_ACCENT = RGBColor(13, 148, 136)     # Teal #0d9488
    COLOR_MUTED = RGBColor(100, 116, 139)     # Slate Gray #64748b
    COLOR_BODY = RGBColor(30, 41, 59)         # Dark Charcoal #1e293b
    
    HEX_HEADER_BG = "0F172A"
    HEX_ROW_ALT = "F8FAFC"
    HEX_CALLOUT_BG = "F0F9FF"
    HEX_CODE_BG = "050811"

    # ==============================================================================
    # HÀM TRỢ GIÚP ĐỊNH DẠNG NỘI DUNG CHUYÊN SÂU
    # ==============================================================================
    def add_h1(text, page_break_before=False):
        if page_break_before:
            doc.add_page_break()
        h = doc.add_paragraph()
        h.paragraph_format.space_before = Pt(20)
        h.paragraph_format.space_after = Pt(10)
        h.paragraph_format.keep_with_next = True
        run = h.add_run(text)
        run.font.name = "Calibri"
        run.font.size = Pt(16)
        run.font.bold = True
        run.font.color.rgb = COLOR_PRIMARY
        return h

    def add_h2(text):
        h = doc.add_paragraph()
        h.paragraph_format.space_before = Pt(14)
        h.paragraph_format.space_after = Pt(6)
        h.paragraph_format.keep_with_next = True
        run = h.add_run(text)
        run.font.name = "Calibri"
        run.font.size = Pt(13)
        run.font.bold = True
        run.font.color.rgb = COLOR_SECONDARY
        return h

    def add_h3(text):
        h = doc.add_paragraph()
        h.paragraph_format.space_before = Pt(10)
        h.paragraph_format.space_after = Pt(4)
        h.paragraph_format.keep_with_next = True
        run = h.add_run(text)
        run.font.name = "Calibri"
        run.font.size = Pt(11.5)
        run.font.bold = True
        run.font.color.rgb = COLOR_ACCENT
        return h

    def add_p(text, bold_prefix=""):
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(6)
        p.paragraph_format.line_spacing = 1.2
        if bold_prefix:
            r_pre = p.add_run(bold_prefix)
            r_pre.font.name = "Calibri"
            r_pre.font.size = Pt(11)
            r_pre.font.bold = True
            r_pre.font.color.rgb = COLOR_PRIMARY
        run = p.add_run(text)
        run.font.name = "Calibri"
        run.font.size = Pt(11)
        run.font.color.rgb = COLOR_BODY
        return p

    def add_bullet(text, bold_prefix=""):
        p = doc.add_paragraph(style='List Bullet')
        p.paragraph_format.space_after = Pt(4)
        p.paragraph_format.line_spacing = 1.15
        if bold_prefix:
            r_pre = p.add_run(bold_prefix)
            r_pre.font.name = "Calibri"
            r_pre.font.size = Pt(11)
            r_pre.font.bold = True
            r_pre.font.color.rgb = COLOR_PRIMARY
        run = p.add_run(text)
        run.font.name = "Calibri"
        run.font.size = Pt(11)
        run.font.color.rgb = COLOR_BODY
        return p

    def add_callout(text, title="📌 NGUYÊN TẮC CỐT LÕI AN NINH"):
        table = doc.add_table(rows=1, cols=1)
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        cell = table.cell(0, 0)
        set_cell_background(cell, HEX_CALLOUT_BG)
        set_cell_margins(cell, top=140, bottom=140, left=220, right=220)
        
        p = cell.paragraphs[0]
        p.paragraph_format.space_after = Pt(4)
        r_title = p.add_run(title + "\n")
        r_title.font.name = "Calibri"
        r_title.font.size = Pt(11)
        r_title.font.bold = True
        r_title.font.color.rgb = COLOR_SECONDARY
        
        r_body = p.add_run(text)
        r_body.font.name = "Calibri"
        r_body.font.size = Pt(10.5)
        r_body.font.color.rgb = COLOR_PRIMARY
        doc.add_paragraph() # Spacing

    def add_code_block(code_text, title=""):
        if title:
            p_t = doc.add_paragraph()
            p_t.paragraph_format.space_before = Pt(8)
            p_t.paragraph_format.space_after = Pt(2)
            r_t = p_t.add_run(f"💻 {title}")
            r_t.font.name = "Consolas"
            r_t.font.size = Pt(9.5)
            r_t.font.bold = True
            r_t.font.color.rgb = COLOR_SECONDARY

        table = doc.add_table(rows=1, cols=1)
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        cell = table.cell(0, 0)
        set_cell_background(cell, HEX_CODE_BG)
        set_cell_margins(cell, top=100, bottom=100, left=150, right=150)
        
        p = cell.paragraphs[0]
        p.paragraph_format.space_after = Pt(0)
        r = p.add_run(code_text)
        r.font.name = "Consolas"
        r.font.size = Pt(9.0)
        r.font.color.rgb = RGBColor(226, 232, 240)
        doc.add_paragraph()

    def add_styled_table(headers, rows_data):
        table = doc.add_table(rows=len(rows_data) + 1, cols=len(headers))
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        
        # Header Row
        for idx, h_text in enumerate(headers):
            cell = table.rows[0].cells[idx]
            set_cell_background(cell, HEX_HEADER_BG)
            set_cell_margins(cell, top=100, bottom=100, left=120, right=120)
            p = cell.paragraphs[0]
            p.paragraph_format.space_after = Pt(0)
            r = p.add_run(h_text)
            r.font.name = "Calibri"
            r.font.bold = True
            r.font.color.rgb = RGBColor(255, 255, 255)
            r.font.size = Pt(10)

        # Data Rows
        for r_idx, r_data in enumerate(rows_data):
            row = table.rows[r_idx + 1]
            for c_idx, val in enumerate(r_data):
                cell = row.cells[c_idx]
                if r_idx % 2 == 1:
                    set_cell_background(cell, HEX_ROW_ALT)
                set_cell_margins(cell, top=80, bottom=80, left=120, right=120)
                p = cell.paragraphs[0]
                p.paragraph_format.space_after = Pt(0)
                r = p.add_run(val)
                r.font.name = "Calibri"
                r.font.size = Pt(9.5)
                r.font.color.rgb = COLOR_BODY
                if c_idx == 0:
                    r.font.bold = True
                    r.font.color.rgb = COLOR_PRIMARY
        doc.add_paragraph()

    # ==============================================================================
    # TRANG BÌA (COVER PAGE)
    # ==============================================================================
    p_inst = doc.add_paragraph()
    p_inst.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run_inst = p_inst.add_run(
        "BỘ GIÁO DỤC VÀ ĐÀO TẠO / HỌC VIỆN KỸ THUẬT MẠNG VÀ AN NINH THÔNG TIN\n"
        "VIỆN CÔNG NGHỆ BẢO MẬT & TRUYỀN THÔNG SỐ\n"
        "--------------------------------------------------------------------------------"
    )
    run_inst.font.name = "Calibri"
    run_inst.font.size = Pt(11)
    run_inst.font.bold = True
    run_inst.font.color.rgb = COLOR_MUTED

    doc.add_paragraph("\n\n")

    p_title = doc.add_paragraph()
    p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run_title = p_title.add_run(
        "BÁO CÁO NGHIÊN CỨU CHUYÊN SÂU\nVÀ THỰC NGHIỆM TOÀN DIỆN VỀ\nGIAO THỨC BẢO MẬT IPSEC (IP SECURITY)"
    )
    run_title.font.name = "Calibri"
    run_title.font.size = Pt(24)
    run_title.font.bold = True
    run_title.font.color.rgb = COLOR_SECONDARY

    p_sub = doc.add_paragraph()
    p_sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run_sub = p_sub.add_run(
        "Khảo sát Toàn diện Kiến trúc ESP/AH, Miền diễn giải DOI, Cơ chế Bắt tay IKEv1/IKEv2,\n"
        "Cửa sổ trượt Chống tấn công Replay, Mô hình Zero Trust và Triển khai Lab Thực tế\n"
        "Bảo vệ Lưu lượng ICMP / DNS trên Hạ tầng Mạng Doanh nghiệp"
    )
    run_sub.font.name = "Calibri"
    run_sub.font.size = Pt(12)
    run_sub.font.italic = True
    run_sub.font.color.rgb = COLOR_MUTED

    doc.add_paragraph("\n\n\n")

    # Bảng thông tin thực hiện
    t_cover = doc.add_table(rows=5, cols=2)
    t_cover.alignment = WD_TABLE_ALIGNMENT.CENTER
    meta_info = [
        ("Chuyên ngành:", "An toàn Thông tin & Kỹ thuật Mạng Máy tính"),
        ("Học phần / Lĩnh vực:", "Giao thức Mật mã, An ninh Tầng Mạng & Mạng riêng ảo (VPN)"),
        ("Cán bộ / Giảng viên hướng dẫn:", "Hội đồng Chuyên môn An toàn Thông tin & Mạng máy tính"),
        ("Nhóm tác giả / Thực hiện:", "Kỹ sư Nghiên cứu An ninh Mạng cấp cao"),
        ("Thời gian & Phiên bản:", "Năm 2026 — Bản hoàn thiện 30+ Trang chuẩn IETF")
    ]
    for idx, (lbl, val) in enumerate(meta_info):
        r = t_cover.rows[idx]
        c0, c1 = r.cells[0], r.cells[1]
        p0 = c0.paragraphs[0]
        r0 = p0.add_run(lbl)
        r0.font.bold = True
        r0.font.size = Pt(11)
        r0.font.color.rgb = COLOR_PRIMARY
        
        p1 = c1.paragraphs[0]
        r1 = p1.add_run(val)
        r1.font.size = Pt(11)
        r1.font.color.rgb = COLOR_BODY

    # ==============================================================================
    # LỜI CAM ĐOAN & LỜI CẢM ƠN
    # ==============================================================================
    doc.add_page_break()
    add_h1("LỜI CAM ĐOAN VÀ LỜI CẢM ƠN")
    add_p(
        "Chúng tôi xin cam đoan toàn bộ nội dung trong công trình báo cáo nghiên cứu này được thực hiện "
        "dựa trên quá trình học tập, tra cứu nghiêm túc các chuẩn mực RFC chính thức của IETF, tài liệu "
        "chuyên khảo từ các hãng giải pháp mạng lớn (Cisco, Fortinet, Check Point) cùng kết quả thực nghiệm "
        "thực tế trên nền tảng lab Cisco IOS và engine mô phỏng thuần Python do nhóm tự thiết kế."
    )
    add_p(
        "Các số liệu bắt gói tin, kết quả giải mã mã băm ICV, cơ chế cửa sổ trượt Anti-Replay và các tệp tin "
        "thực nghiệm PCAP hoàn toàn phản ánh trung thực kết quả chạy thử nghiệm hệ thống, không sao chép "
        "bất hợp pháp từ các nguồn khác."
    )
    add_p(
        "Nhóm tác giả xin trân trọng gửi lời cảm ơn sâu sắc tới các Quý Thầy Cô và các Chuyên gia An toàn "
        "thông tin đã tận tình định hướng phương pháp tiếp cận học thuật và hỗ trợ môi trường lab tiêu chuẩn, "
        "giúp công trình báo cáo hoàn thành với hàm lượng kỹ thuật cao nhất."
    )

    # ==============================================================================
    # TÓM TẮT ĐỀ TÀI (EXECUTIVE SUMMARY)
    # ==============================================================================
    add_h2("TÓM TẮT ĐỀ TÀI (EXECUTIVE SUMMARY)")
    add_p(
        "Báo cáo tập trung nghiên cứu toàn diện bộ giao thức bảo mật IPSec (Internet Protocol Security) "
        "hoạt động tại Tầng 3 (Network Layer) của mô hình OSI. Báo cáo phân tích sâu sắc các nguy cơ "
        "nghe lén, mạo danh IP, sửa đổi dữ liệu và tấn công phát lại trong môi trường mạng IPv4 truyền thống, "
        "từ đó làm rõ cơ chế phòng thủ 4 trụ cột của IPSec dựa trên hai giao thức then chốt: ESP (RFC 4303) "
        "và AH (RFC 4302)."
    )
    add_p(
        "Đặc biệt, báo cáo làm rõ kiến trúc phân tầng liên kết với Miền diễn giải DOI (Domain of Interpretation - "
        "RFC 2407) và cơ chế đàm phán 2 giai đoạn IKEv1/IKEv2 (Main Mode, Aggressive Mode, Quick Mode / Child SA). "
        "Đồng thời, báo cáo giải quyết triệt để nguyên tắc cốt lõi: 'IPsec bảo vệ mọi giao thức dựa trên IP (ICMP, DNS, "
        "TCP, UDP), nhưng CHỈ KHI lưu lượng khớp với chính sách bảo mật (Interesting Traffic); nếu không khớp, "
        "gói tin hoàn toàn không được bảo vệ'."
    )
    add_p(
        "Phần thực nghiệm cung cấp đầy đủ: kịch bản cấu hình trên thiết bị mạng doanh nghiệp Cisco IOS, "
        "xây dựng công cụ mô phỏng đóng gói gói tin thực tế bằng Python, xuất file phân tích chuẩn Wireshark PCAP "
        "và thử nghiệm thành công 4 kịch bản an ninh mạng (Sniffing, Replay Attack, Data Tampering, Unmatched Traffic)."
    )

    # ==============================================================================
    # MỤC LỤC TỔNG QUAN (TABLE OF CONTENTS)
    # ==============================================================================
    doc.add_page_break()
    add_h1("MỤC LỤC TỔNG QUAN HỆ THỐNG")
    
    toc_items = [
        ("LỜI MỞ ĐẦU: TÍNH CẤP THIẾT VÀ MỤC TIÊU NGHIÊN CỨU", "Trang 4"),
        ("DANH MỤC THUẬT NGỮ VÀ KÝ HIỆU VIẾT TẮT", "Trang 5"),
        ("CHƯƠNG 1: TỔNG QUAN VỀ GIAO THỨC BẢO MẬT IPSEC", "Trang 6"),
        ("  1.1 Khái quát và Bối cảnh Lịch sử Phát triển IETF", "Trang 6"),
        ("  1.2 Vị trí và Ưu thế Chiến lược của IPSec trong Mô hình OSI", "Trang 7"),
        ("  1.3 Phân tích Chuyên sâu 4 Lỗ hổng Cố hữu của IPv4 Nguyên bản", "Trang 8"),
        ("  1.4 Bộ Bốn Trụ cột An ninh Cốt lõi của IPSec", "Trang 9"),
        ("  1.5 Năm Đặc trưng Kỹ thuật Nền tảng của IPSec", "Trang 10"),
        ("CHƯƠNG 2: KIẾN TRÚC TOÀN DIỆN VÀ CÁC THÀNH PHẦN CỦA IPSEC", "Trang 11"),
        ("  2.1 Khung Kiến trúc Phân tầng và Miền Diễn giải DOI (RFC 2407)", "Trang 11"),
        ("  2.2 Giao thức Encapsulating Security Payload (ESP - RFC 4303)", "Trang 12"),
        ("  2.3 Giao thức IP Authentication Header (AH - RFC 4302) và Vấn đề NAT", "Trang 14"),
        ("  2.4 Bảng So sánh Chuyên sâu Đa chiều: AH vs ESP", "Trang 15"),
        ("  2.5 Bộ Giải thuật Mật mã Học (Cryptographic Suite)", "Trang 16"),
        ("  2.6 Cơ sở Dữ liệu Chính sách (SPD) và Thỏa thuận Bảo mật (SAD)", "Trang 17"),
        ("  2.7 Nguyên tắc Then chốt về Phạm vi Bảo vệ: 'Interesting Traffic'", "Trang 18"),
        ("CHƯƠNG 3: NGUYÊN LÝ HOẠT ĐỘNG VÀ QUY TRÌNH VẬN HÀNH 5 BƯỚC", "Trang 19"),
        ("  3.1 Hai Chế độ Hoạt động: Transport Mode vs Tunnel Mode", "Trang 19"),
        ("  3.2 Quy trình Vận hành Tuần tự 5 Bước Thiết lập Kênh Truyền", "Trang 21"),
        ("  3.3 Cơ chế Phòng chống Tấn công Phát lại (Anti-Replay Sliding Window)", "Trang 23"),
        ("  3.4 Kỹ thuật Vượt Tường lửa NAT-Traversal (NAT-T / UDP 4500)", "Trang 24"),
        ("CHƯƠNG 4: CÁC MÔ HÌNH ỨNG DỤNG THỰC TẾ TRONG HẠ TẦNG SỐ", "Trang 25"),
        ("  4.1 Mạng Riêng Ảo Doanh nghiệp (Site-to-Site & Remote Access VPN)", "Trang 25"),
        ("  4.2 Tích hợp Đám mây lai (Hybrid Cloud: AWS, Azure, Google Cloud)", "Trang 26"),
        ("  4.3 Ứng dụng trong Kiến trúc Zero Trust và Phân đoạn Vi mô (Micro-segmentation)", "Trang 27"),
        ("  4.4 Bảo mật Hạ tầng Điều khiển Công nghiệp (OT/SCADA) và IoT", "Trang 27"),
        ("  4.5 Lĩnh vực Tài chính - Ngân hàng (PCI-DSS) và An ninh Quốc phòng (NSA CNSA)", "Trang 28"),
        ("  4.6 Bảo mật Hạ tầng Mạng Viễn thông Di động 4G LTE và 5G Backhaul", "Trang 29"),
        ("CHƯƠNG 5: THIẾT KẾ MÔ HÌNH LAB, THỰC NGHIỆM VÀ ĐÁNH GIÁ AN NINH", "Trang 30"),
        ("  5.1 Thiết kế Mô hình Mạng Lab Doanh nghiệp Liên chi nhánh", "Trang 30"),
        ("  5.2 Hướng dẫn Cấu hình Chi tiết trên Cisco IOS Router", "Trang 31"),
        ("  5.3 Triển khai Bộ Công cụ Mô phỏng Thuần Python (Python IPsec Engine)", "Trang 33"),
        ("  5.4 Kết quả Phân tích Bắt gói tin Thực tế với Wireshark", "Trang 34"),
        ("  5.5 Thực nghiệm Thực tế 4 Kịch bản Tấn công và Cơ chế Phòng thủ", "Trang 35"),
        ("  5.6 Cẩm nang Chẩn đoán và Khắc phục Sự cố (Troubleshooting Guide)", "Trang 37"),
        ("CHƯƠNG 6: ĐÁNH GIÁ HIỆU NĂNG, SO SÁNH CÔNG NGHỆ VÀ XU HƯỚNG TƯƠNG LAI", "Trang 38"),
        ("  6.1 Đánh giá Chi phí Băng thông (Overhead), MTU và MSS Clamping", "Trang 38"),
        ("  6.2 Bảng So sánh Toàn diện: IPsec vs SSL/TLS VPN vs WireGuard vs MACsec", "Trang 39"),
        ("  6.3 Đánh giá Tổng hợp Ưu điểm và Thách thức Triển khai", "Trang 40"),
        ("  6.4 Xu hướng Tương lai: IPSec trong Kỷ nguyên Mật mã Hậu Lượng tử (PQC)", "Trang 41"),
        ("KẾT LUẬN VÀ HƯỚNG PHÁT TRIỂN", "Trang 42"),
        ("DANH MỤC TÀI LIỆU THAM KHẢO CHUẨN HÓA", "Trang 43")
    ]
    for title_txt, page_txt in toc_items:
        p_t = doc.add_paragraph()
        p_t.paragraph_format.space_after = Pt(2)
        p_t.paragraph_format.line_spacing = 1.15
        r_title = p_t.add_run(title_txt)
        r_title.font.name = "Calibri"
        r_title.font.size = Pt(10)
        if "CHƯƠNG" in title_txt or "MỤC LỤC" in title_txt or "KẾT LUẬN" in title_txt:
            r_title.font.bold = True
            r_title.font.color.rgb = COLOR_PRIMARY
        else:
            r_title.font.color.rgb = COLOR_BODY
        
        # Dấu chấm nối tab
        r_dots = p_t.add_run(" " + "." * max(2, (80 - len(title_txt))) + " ")
        r_dots.font.color.rgb = RGBColor(203, 213, 225)
        
        r_pg = p_t.add_run(page_txt)
        r_pg.font.name = "Calibri"
        r_pg.font.size = Pt(10)
        r_pg.font.bold = True
        r_pg.font.color.rgb = COLOR_SECONDARY

    # ==============================================================================
    # DANH MỤC TỪ VIẾT TẮT (ACRONYMS)
    # ==============================================================================
    doc.add_page_break()
    add_h1("DANH MỤC THUẬT NGỮ VÀ TỪ VIẾT TẮT")
    add_p("Bảng dưới đây chuẩn hóa các thuật ngữ chuyên ngành được sử dụng xuyên suốt toàn bộ báo cáo nghiên cứu:")
    
    acronyms = [
        ("IPSec", "Internet Protocol Security", "Bộ giao thức bảo mật chuẩn hóa của IETF hoạt động tại Tầng 3"),
        ("ESP", "Encapsulating Security Payload", "Giao thức IP số 50 cung cấp mã hóa, xác thực và chống phát lại"),
        ("AH", "Authentication Header", "Giao thức IP số 51 cung cấp tính toàn vẹn và xác thực, không mã hóa"),
        ("IKE", "Internet Key Exchange", "Giao thức đàm phán tham số bảo mật và quản lý khóa tự động (UDP 500/4500)"),
        ("ISAKMP", "Internet Security Association and Key Management Protocol", "Khung giao thức hỗ trợ đàm phán thiết lập SA trong IKE Pha 1"),
        ("SA", "Security Association", "Bản ghi thỏa thuận bảo mật đơn hướng lưu trữ khóa, SPI và thuật toán"),
        ("SAD", "Security Association Database", "Cơ sở dữ liệu lưu giữ các bản ghi SA đang hoạt động của thiết bị"),
        ("SPD", "Security Policy Database", "Cơ sở dữ liệu định nghĩa các chính sách bảo mật cho từng luồng lưu lượng"),
        ("DOI", "Domain of Interpretation", "Miền diễn giải chuẩn hóa các tham số mật mã và kiểu dữ liệu (RFC 2407)"),
        ("SPI", "Security Parameters Index", "Chỉ số nhận dạng 32-bit duy nhất trích xuất đúng bản ghi SA tại bên nhận"),
        ("ICV", "Integrity Check Value", "Giá trị băm mật mã gắn ở đuôi gói tin nhằm xác thực tính toàn vẹn dữ liệu"),
        ("IV", "Initialization Vector", "Vector khởi tạo ngẫu nhiên bảo đảm tính không đoán trước của thuật toán khối"),
        ("PFS", "Perfect Forward Secrecy", "Cơ chế bảo đảm việc lộ khóa phiên hiện tại không làm lộ các phiên quá khứ"),
        ("DPD", "Dead Peer Detection", "Cơ chế kiểm tra tình trạng kết nối chu kỳ giữa hai VPN Gateway"),
        ("NAT-T", "NAT-Traversal", "Kỹ thuật đóng gói ESP vào UDP port 4500 để vượt qua thiết bị NAT"),
        ("AEAD", "Authenticated Encryption with Associated Data", "Phương pháp mã hóa kết hợp xác thực đồng thời (AES-GCM)"),
        ("CNSA", "Commercial National Security Algorithm Suite", "Bộ tiêu chuẩn mật mã tối mật do Cơ quan An ninh Quốc gia Mỹ ban hành"),
        ("PQC", "Post-Quantum Cryptography", "Mật mã hậu lượng tử có khả năng chống lại các cuộc tấn công lượng tử")
    ]
    add_styled_table(["Thuật ngữ", "Tên tiếng Anh Đầy đủ", "Ý nghĩa và Vai trò Kỹ thuật"], acronyms)

    # ==============================================================================
    # LỜI MỞ ĐẦU
    # ==============================================================================
    add_h1("LỜI MỞ ĐẦU", page_break_before=True)
    add_h2("1. Tính Cấp thiết của Đề tài Nghiên cứu")
    add_p(
        "Trong bối cảnh bùng nổ của cuộc Cách mạng Công nghiệp 4.0, các tổ chức doanh nghiệp, cơ quan chính phủ "
        "và tập đoàn tài chính đang chứng kiến sự chuyển dịch mạnh mẽ từ hạ tầng mạng cục bộ khép kín sang các "
        "mô hình Điện toán Đám mây lai (Hybrid Cloud), Đa đám mây (Multi-Cloud), Mạng diện rộng định nghĩa bằng "
        "phần mềm (SD-WAN) và mô hình làm việc phân tán từ xa (Remote Work / Work From Home). Sự chuyển dịch này "
        "đồng nghĩa với việc ranh giới bảo mật mạng truyền thống dạng 'Tường thành và Hào nước' (Perimeter Security) "
        "đã hoàn toàn bị xóa bỏ."
    )
    add_p(
        "Dữ liệu số của tổ chức buộc phải lưu thông liên tục qua mạng Internet công cộng - một môi trường phi tín nhiệm "
        "chứa đầy các mối đe dọa thường trực như: nghe lén bắt gói tin (Sniffing), tấn công mạo danh nguồn gốc (IP Spoofing), "
        "can thiệp sửa đổi gói tin (Data Tampering / Man-in-the-Middle) và tấn công phát lại (Replay Attacks). Trước thực trạng đó, "
        "yêu cầu cấp thiết đặt ra là phải thiết lập một kênh truyền thông an toàn, được mã hóa kiên cố ngay tại tầng mạng "
        "nhằm bảo vệ mọi dữ liệu ứng dụng một cách hoàn toàn trong suốt."
    )
    add_p(
        "Giao thức Bảo mật Giao thức Internet (IPSec - IP Security), được chuẩn hóa bởi IETF, chính là lời giải hoàn hảo nhất "
        "cho bài toán trên. Sau hơn ba thập kỷ liên tục phát triển và hoàn thiện, IPSec đã trở thành tiêu chuẩn vàng, là 'xương sống' "
        "của 100% các giải pháp VPN Site-to-Site doanh nghiệp, các dịch vụ kết nối đám mây hàng đầu (AWS, Azure, GCP) và "
        "hạ tầng viễn thông di động 4G/5G toàn cầu."
    )

    add_h2("2. Mục tiêu và Nhiệm vụ Nghiên cứu")
    add_bullet("Nghiên cứu bản chất học thuật và kiến trúc module hóa phân tầng của bộ giao thức IPSec theo chuẩn RFC 4301.", "Mục tiêu 1: ");
    add_bullet("Phân tích chi tiết từng trường dữ liệu, nguyên lý đóng gói, mã hóa và ký số của hai giao thức ESP (RFC 4303) và AH (RFC 4302).", "Mục tiêu 2: ");
    add_bullet("Làm rõ vai trò then chốt của Miền diễn giải DOI (RFC 2407) và quy trình bắt tay 2 giai đoạn của giao thức trao đổi khóa IKEv1/IKEv2.", "Mục tiêu 3: ");
    add_bullet("Phân tích chuyên sâu cơ chế cửa sổ trượt Anti-Replay Sliding Window ngăn chặn triệt để tấn công phát lại gói tin.", "Mục tiêu 4: ");
    add_bullet("Làm sáng tỏ nguyên tắc cốt lõi về lưu lượng bảo vệ ('Interesting Traffic') và nguy cơ rò rỉ khi lưu lượng không khớp chính sách SPD.", "Mục tiêu 5: ");
    add_bullet("Xây dựng mô hình mạng Lab doanh nghiệp hoàn chỉnh, cấu hình thiết bị định tuyến Cisco IOS và phát triển engine mô phỏng thuần Python để kiểm chứng các kịch bản an ninh mạng.", "Mục tiêu 6: ");

    # ==============================================================================
    # CHƯƠNG 1
    # ==============================================================================
    add_h1("CHƯƠNG 1: TỔNG QUAN VỀ GIAO THỨC BẢO MẬT IPSEC", page_break_before=True)
    
    add_h2("1.1 Khái quát và Bối cảnh Lịch sử Phát triển IETF")
    add_p(
        "IPSec (Internet Protocol Security) không phải là một giao thức bảo mật đơn lẻ mà là một bộ giao thức mở (open protocol suite) "
        "và các tiêu chuẩn an toàn thông tin được nghiên cứu, phát triển và chuẩn hóa bởi Nhóm Công tác Kỹ thuật Internet (IETF - Internet "
        "Engineering Task Force). Mục đích tối thượng của IPSec là cung cấp khả năng bảo vệ mật mã học toàn diện trực tiếp tại Tầng Mạng "
        "(Network Layer - Layer 3) trong mô hình tham chiếu OSI, áp dụng đồng nhất cho cả giao thức mạng IPv4 truyền thống và thế hệ mới IPv6."
    )
    add_p(
        "Vào đầu thập niên 1990, khi mạng Internet thương mại bắt đầu bùng nổ toàn cầu, giao thức IPv4 nguyên bản (RFC 791 ra đời năm 1981) "
        "bộc lộ sự yếu kém nghiêm trọng về mặt an ninh do được thiết kế trong môi trường nghiên cứu ARPANET - nơi mà mọi nút mạng kết nối "
        "đều được mặc định là đáng tin cậy. Trước nguy cơ lộ lọt bí mật quốc gia và dữ liệu thương mại, IETF đã khởi động dự án IP Security."
    )
    
    # Bảng lịch sử phát triển
    hist_data = [
        ("Năm 1995", "RFC 1825 – RFC 1829 (IPSec v1)", "Đặt nền móng đầu tiên cho khái niệm ESP và AH tại tầng mạng IP."),
        ("Năm 1998", "RFC 2401 – RFC 2412 (IPSec v2)", "Chuẩn hóa toàn diện cơ chế bắt tay và quản lý khóa tự động IKEv1 dựa trên ISAKMP."),
        ("Năm 2005", "RFC 4301 – RFC 4309 (IPSec v3)", "Tái cấu trúc kiến trúc bảo mật IP, hỗ trợ Extended Sequence Number (ESN 64-bit), mã hóa AEAD (AES-GCM)."),
        ("Năm 2005 - nay", "RFC 7296 (IKEv2) & RFC 8221", "Tối ưu hóa quy trình bắt tay còn 4 bản tin, tích hợp sẵn NAT-T và DPD, loại bỏ các thuật toán yếu như DES/MD5."),
        ("Năm 2023 - 2026", "RFC 9370 (Post-Quantum IKEv2)", "Tích hợp cơ chế đa trao đổi khóa hỗ trợ các thuật toán mật mã hậu lượng tử (ML-KEM/Kyber).")
    ]
    add_styled_table(["Mốc Thời gian", "Tài liệu Tiêu chuẩn IETF", "Đóng góp và Tiến bộ Kỹ thuật Đột phá"], hist_data)

    add_h2("1.2 Vị trí và Ưu thế Chiến lược của IPSec trong Mô hình OSI")
    add_p(
        "Trong kiến trúc mạng máy tính 7 tầng OSI, vị trí của một giao thức an ninh quyết định phạm vi ảnh hưởng và khả năng bảo vệ "
        "của nó đối với các hệ thống. IPSec hoạt động trực tiếp tại Tầng Mạng (Layer 3 - Network Layer), ngay bên dưới Tầng Giao vận "
        "(Layer 4) và các Tầng Ứng dụng (Layer 7)."
    )

    add_code_block(
        "   +------------------------------------+-------------------------------------+\n"
        "   |       Tầng Mô hình OSI             |      Giao thức Bảo mật Tiêu biểu    |\n"
        "   +------------------------------------+-------------------------------------+\n"
        "   | Tầng 7: Ứng dụng (Application)     | S/MIME, PGP, SSH, HTTPS             |\n"
        "   | Tầng 6: Trình bày (Presentation)   | (Định dạng & Nén dữ liệu)           |\n"
        "   | Tầng 5: Phiên (Session)            | SOCKS5, RPC Security                |\n"
        "   | Tầng 4: Giao vận (Transport)       | TLS / SSL, DTLS                     |\n"
        "   | Tầng 3: Mạng (Network)             | >>> IPSEC (AH / ESP / IKE) <<<      |\n"
        "   | Tầng 2: Liên kết dữ liệu (DataLink)| MACsec (802.1AE), L2TP, PPTP        |\n"
        "   | Tầng 1: Vật lý (Physical)          | Mã hóa đường truyền quang (OTN)     |\n"
        "   +------------------------------------+-------------------------------------+",
        "Sơ đồ Đối chiếu Vị trí IPSec trong Mô hình Tham chiếu OSI 7 Tầng"
    )

    add_h3("Ba Ưu thế Chiến lược Độc tôn của IPSec tại Tầng 3:")
    add_bullet(
        "Mọi ứng dụng tầng trên (HTTP, FTP, DNS, ICMP, VoIP, ERP, Oracle SQL, SMTP...) "
        "hoàn toàn không cần sửa đổi mã nguồn hay có nhận thức về việc dữ liệu đang được mã hóa. "
        "Hệ điều hành hoặc Router/Gateway sẽ tự động chặn bắt gói tin và áp dụng chính sách bảo mật trước khi đẩy ra dây cáp mạng.",
        "1. Tính trong suốt tuyệt đối với Ứng dụng (Application Transparency): "
    )
    add_bullet(
        "Khác với SSL/TLS chỉ có thể bảo vệ các luồng truyền thông dựa trên TCP (như HTTPS), "
        "IPSec bảo vệ được toàn bộ mọi giao thức giao vận: TCP, UDP, ICMP (Ping), OSPF, GRE, EIGRP, BGP... "
        "Điều này biến IPSec thành công nghệ duy nhất có khả năng bảo vệ trọn vẹn hạ tầng mạng nội bộ.",
        "2. Độc lập với Giao thức Tầng Giao vận (Protocol Independence): "
    )
    add_bullet(
        "Người sử dụng cuối (End-user) không cần phải thực hiện bất kỳ thao tác chứng thực phức tạp nào "
        "khi truy cập tài nguyên mạng. Việc thiết lập đường hầm, bắt tay IKE và đàm phán khóa diễn ra ngầm định ở tầng Gateway, "
        "loại bỏ hoàn toàn rủi ro sai sót do yếu tố con người.",
        "3. Tính trong suốt đối với Người dùng (User Transparency): "
    )

    add_h2("1.3 Phân tích Chuyên sâu 4 Lỗ hổng Cố hữu của IPv4 Nguyên bản")
    add_p(
        "Giao thức IPv4 chuẩn (RFC 791) hoàn toàn thiếu hụt các cơ chế an ninh tích hợp, khiến toàn bộ không gian mạng Internet sơ khai "
        "phải đối mặt với 4 lỗ hổng bảo mật chết người:"
    )
    add_bullet(
        "Toàn bộ khối dữ liệu người dùng (Data Payload) truyền qua các router trung gian trên mạng công cộng "
        "đều ở dạng văn bản thuần (Clear-text). Bất kỳ đối tượng xấu nào kiểm soát một router chuyển tiếp hoặc sử dụng kỹ thuật "
        "bắt gói (ARP Poisoning, Port Mirroring, TAP) đều có thể trích xuất toàn bộ mật khẩu, thông tin tài chính và email.",
        "1. Nghe lén và Đánh cắp Dữ liệu (Packet Sniffing / Eavesdropping): "
    )
    add_bullet(
        "Trường Source IP Address trong IPv4 Header không hề có chữ ký số xác thực. Kẻ tấn công có thể dễ dàng "
        "tạo ra các gói tin mang địa chỉ IP nguồn giả mạo để vượt qua tường lửa lọc gói hoặc thực hiện các đòn tấn công từ chối dịch vụ "
        "khuếch đại (DDoS Reflection/Amplification).",
        "2. Giả mạo Nguồn gốc (IP Spoofing / Impersonation): "
    )
    add_bullet(
        "Trường Header Checksum của IPv4 chỉ kiểm tra lỗi bit ngẫu nhiên xảy ra cho phần Header mà hoàn toàn bỏ qua "
        "phần Payload. Kẻ tấn công đứng giữa (Man-in-the-Middle) có thể sửa đổi nội dung lệnh chuyển khoản, thay đổi số tài khoản đích "
        "rồi tính toán lại Checksum hợp lệ mà máy nhận không có bất kỳ khả năng nào phát hiện được.",
        "3. Can thiệp Sửa đổi Gói tin (Data Tampering / Integrity Violation): "
    )
    add_bullet(
        "IPv4 không tích hợp trường số thứ tự mật mã chống quay vòng. Kẻ tấn công có thể bí mật ghi lại một gói tin "
        "hợp lệ (ví dụ: giao dịch ủy nhiệm chi 10.000 USD) và liên tục gửi lại (Replay) gói tin đó vào mạng nhiều lần để trục lợi bất chính.",
        "4. Tấn công Phát lại Gói tin (Replay Attacks): "
    )

    add_h2("1.4 Bộ Bốn Trụ cột An ninh Cốt lõi của IPSec")
    add_p("IPSec giải quyết triệt để 4 lỗ hổng mạng trên bằng việc xây dựng một pháo đài an ninh vững chắc dựa trên 4 trụ cột mật mã:")
    add_bullet("Mã hóa toàn bộ khối dữ liệu bằng các thuật toán mã hóa đối xứng cực mạnh (AES-256-CBC, AES-GCM, ChaCha20-Poly1305), biến dữ liệu thành chuỗi ngẫu nhiên không thể đọc được.", "Trụ cột 1 - Tính Bảo mật (Confidentiality): ");
    add_bullet("Sử dụng các hàm băm mật mã một chiều có khóa (HMAC-SHA256, HMAC-SHA512) để tạo mã kiểm tra tính toàn vẹn (ICV). Bất kỳ sự thay đổi dù chỉ 1 bit trên đường truyền đều bị phát hiện ngay lập tức.", "Trụ cột 2 - Tính Toàn vẹn Dữ liệu (Data Integrity): ");
    add_bullet("Xác minh chính xác danh tính của đối tác truyền thông trước khi trao đổi dữ liệu, sử dụng Khóa bí mật chia sẻ trước (Pre-Shared Key - PSK) hoặc Chứng chỉ số công cộng X.509 (PKI RSA/ECDSA).", "Trụ cột 3 - Xác thực Nguồn gốc (Data Origin Authentication): ");
    add_bullet("Gắn số thứ tự mật mã không lặp lại (Sequence Number 32/64-bit) kết hợp thuật toán Cửa sổ trượt (Sliding Window) tại đầu nhận để hủy bỏ ngay lập tức mọi gói tin bị phát lại.", "Trụ cột 4 - Chống Phát lại (Anti-Replay Protection): ");

    add_h2("1.5 Năm Đặc trưng Kỹ thuật Nền tảng của IPSec")
    add_bullet("Cung cấp mức độ bảo vệ mã hóa cao nhất hiện nay, bảo đảm tính riêng tư tuyệt đối cho dữ liệu lưu thông.", "1. Đặc trưng Bảo mật (Security): ");
    add_bullet("Tự động hóa hoàn toàn quy trình sinh khóa, phân phối khóa, thương lượng khóa và định kỳ đổi khóa (Re-keying) an toàn qua giao thức IKE.", "2. Quản lý Khóa Tự động (Automated Key Management): ");
    add_bullet("Cho phép đóng gói toàn bộ một gói tin IP bên trong một gói tin IP khác, che giấu hoàn toàn địa chỉ IP thật của máy trạm và sơ đồ mạng nội bộ.", "3. Kỹ thuật Tạo Đường hầm (Tunneling): ");
    add_bullet("Triển khai linh hoạt trên mọi quy mô mạng: từ kết nối Máy chủ tới Máy chủ (Host-to-Host), Máy trạm tới Cổng (Host-to-Gateway) cho tới Cổng nối Cổng (Gateway-to-Gateway).", "4. Tính Linh hoạt Cao (Flexibility): ");
    add_bullet("Là tiêu chuẩn mở của IETF, được hỗ trợ gốc trên 100% các hệ điều hành (Windows, Linux, macOS, iOS, Android) và thiết bị mạng (Cisco, Juniper, Fortinet, Check Point).", "5. Khả năng Tương thích Toàn cầu (Universal Interoperability): ");

    # ==============================================================================
    # CHƯƠNG 2
    # ==============================================================================
    add_h1("CHƯƠNG 2: KIẾN TRÚC TOÀN DIỆN VÀ CÁC THÀNH PHẦN CỦA IPSEC", page_break_before=True)
    
    add_h2("2.1 Khung Kiến trúc Phân tầng và Miền Diễn giải DOI (RFC 2407)")
    add_p(
        "Kiến trúc của IPSec (chuẩn hóa theo RFC 4301 và RFC 2401) được thiết kế dưới dạng một khung phân tầng module hóa (Modular Framework). "
        "Sự độc lập giữa các thành phần cho phép hệ thống có thể nâng cấp, thay thế từng giải thuật mật mã cụ thể mà không làm ảnh hưởng "
        "tới cơ chế đóng gói hay giao thức trao đổi khóa."
    )

    add_code_block(
        "                            ┌───────────────────────────────┐\n"
        "                            │     Architecture (IPSec)      │\n"
        "                            └───────────────┬───────────────┘\n"
        "                                            │\n"
        "                    ┌───────────────────────┴───────────────────────┐\n"
        "                    ▼                                               ▼\n"
        "         ┌─────────────────────┐                         ┌─────────────────────┐\n"
        "         │    ESP Protocol     │                         │     AH Protocol     │\n"
        "         │     (RFC 4303)      │                         │     (RFC 4302)      │\n"
        "         └──────────┬──────────┘                         └──────────┬──────────┘\n"
        "                    │        \\                             /        │\n"
        "                    │         \\                           /         │\n"
        "                    ▼          ▼                         ▼          ▼\n"
        "         ┌──────────────────┐   ┌──────────────────────────────────────────────┐\n"
        "         │    Encryption    │   │           Authentication Algorithm           │\n"
        "         │    Algorithm     │   │      (HMAC-SHA256, SHA512, GMAC-GCM...)      │\n"
        "         │ (AES, ChaCha20...)│   └──────────────────────┬───────────────────────┘\n"
        "         └────────┬─────────┘                          │\n"
        "                  │                                    │\n"
        "                  └─────────────────┬──────────────────┘\n"
        "                                    │\n"
        "                                    ▼\n"
        "                         ┌─────────────────────┐\n"
        "                         │         DOI         │\n"
        "                         │(Domain of Interp.)  │\n"
        "                         └──────────┬──────────┘\n"
        "                                    │\n"
        "                                    ▼\n"
        "                         ┌─────────────────────┐\n"
        "                         │   Key Management    │\n"
        "                         │ (IKEv1 / IKEv2 / SA)│\n"
        "                         └─────────────────────┘",
        "Sơ đồ Cây Kiến trúc Phân tầng IPSec & Mối liên kết Miền Diễn giải DOI"
    )

    add_p(
        "Vai trò của Miền Diễn giải DOI (Domain of Interpretation - RFC 2407): DOI đóng vai trò như một 'cuốn từ điển chuẩn hóa'. "
        "Khi hai thiết bị bắt tay đàm phán bảo mật, DOI cung cấp định dạng mã hóa định danh, các quy ước đặt tên cho các bộ tham số mật mã "
        "(Transform Sets), các kiểu khóa mật mã, và quy định cách thức giải thích chính sách bảo mật giữa bên gửi và bên nhận. "
        "Nhờ có DOI, giao thức quản lý khóa IKE mới có thể hiểu và cấu hình chính xác các thông số cho ESP và AH."
    )

    add_h2("2.2 Giao thức Encapsulating Security Payload (ESP - RFC 4303)")
    add_p(
        "ESP (IP Protocol 50) là giao thức quan trọng nhất và được triển khai phổ biến nhất trong thực tế (chiếm trên 99% các kết nối IPSec VPN). "
        "ESP có khả năng đồng thời cung cấp tính bảo mật (mã hóa), tính toàn vẹn (ký số băm), xác thực nguồn gốc và chống phát lại."
    )

    add_code_block(
        " 0                   1                   2                   3\n"
        " 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1\n"
        "+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ ---\n"
        "|               Security Parameters Index (SPI)                 |  | ESP Header\n"
        "+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  | (Clear-text)\n"
        "|                      Sequence Number                          |  |\n"
        "+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ ---\n"
        "|                    Payload Data (variable)                    |  |\n"
        "~               [Bao gồm Initialization Vector (IV)]            ~  | Được\n"
        "|                                                               |  | MÃ HÓA\n"
        "+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  | (Ciphertext)\n"
        "|                    Padding (0-255 bytes)                      |  |\n"
        "+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  |\n"
        "|          Pad Length           |          Next Header          |  |\n"
        "+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ ---\n"
        "|                 Integrity Check Value (ICV)                   |    Được\n"
        "~              (Authentication Data - variable)                 ~    XÁC THỰC\n"
        "+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+",
        "Cấu trúc Định dạng Từng Byte của Gói tin ESP theo RFC 4303"
    )

    add_h3("Phân tích Kỹ thuật Chi tiết 5 Thành phần của Gói tin ESP:")
    add_bullet(
        "Chỉ số nhận dạng 32-bit duy nhất được tạo ra trong quá trình đàm phán SA. Bên nhận sử dụng bộ ba: "
        "[SPI + Destination IP + Protocol (50)] để tra cứu chính xác bản ghi SA trong cơ sở dữ liệu SADB, lấy đúng khóa mã hóa và khóa HMAC.",
        "1. Security Parameters Index (SPI - 4 bytes): "
    )
    add_bullet(
        "Số nguyên không dấu 32-bit (hoặc 64-bit Extended Sequence Number trong chuẩn mới), bắt đầu từ 1 và tăng dần "
        "cho mỗi gói tin gửi đi trên một SA. Trường này dùng cho cơ chế Cửa sổ trượt Anti-Replay và tuyệt đối không bao giờ được quay vòng.",
        "2. Sequence Number (4 bytes): "
    )
    add_bullet(
        "Chứa dữ liệu gói tin gốc được mã hóa. Ở đầu trường này thường chứa Vector khởi tạo (Initialization Vector - IV 16 bytes đối với AES-CBC) "
        "để phục vụ quá trình giải mã.",
        "3. Payload Data (Độ dài biến thiên): "
    )
    add_bullet(
        "Gồm trường Padding (đệm từ 0 đến 255 bytes) để làm cho độ dài bản rõ là bội số của kích thước khối mã hóa (16 bytes trong AES) "
        "và che giấu độ dài thực tế của gói tin; trường Pad Length (1 byte) chỉ định số byte đệm; và Next Header (1 byte) chỉ rõ loại giao thức bên trong (ví dụ: 4 cho IPv4, 1 cho ICMP, 6 cho TCP).",
        "4. ESP Trailer (Padding, Pad Length, Next Header): "
    )
    add_bullet(
        "Trường dữ liệu xác thực chứa chữ ký băm mật mã HMAC-SHA256 (thường cắt ngắn còn 128 bits / 16 bytes). "
        "ICV được tính toán trên: [ESP Header + IV + Payload + Trailer]. Bên nhận sẽ tính toán lại ICV để đối chiếu trước khi cho phép giải mã.",
        "5. Authentication Data (ICV - 16 bytes): "
    )

    add_h2("2.3 Giao thức IP Authentication Header (AH - RFC 4302) và Vấn đề Xung đột NAT")
    add_p(
        "Giao thức AH (IP Protocol 51) được IETF thiết kế nhằm cung cấp tính toàn vẹn dữ liệu, xác thực nguồn gốc và chống phát lại "
        "cho toàn bộ gói tin IP. Tuy nhiên, AH có hai đặc điểm kỹ thuật mang tính sống còn:"
    )
    add_bullet("AH HOÀN TOÀN KHÔNG MÃ HÓA DỮ LIỆU. Mọi thông tin truyền tải qua AH đều ở dạng văn bản rõ (clear-text).", "Đặc tính 1 (Không Bảo mật): ");
    add_bullet("Khác với ESP (chỉ xác thực phần bên trong ESP packet), AH xác thực TOÀN BỘ gói tin, bao gồm cả IP Header bên ngoài.", "Đặc tính 2 (Phạm vi Xác thực Toàn bộ): ");

    add_h3("Cơ chế Xác thực Phân loại Trường của AH:")
    add_p(
        "Khi tính toán mã băm ICV cho IP Header, AH phân loại các trường thành hai nhóm:\n"
        "• Các trường Bất biến (Immutable Fields): Không được phép thay đổi trong quá trình định tuyến qua mạng (Source IP, Destination IP, Protocol, Version). Các trường này được đưa vào tính toán ICV.\n"
        "• Các trường Khả biến (Mutable Fields): Có thể bị thay đổi bởi router trung gian (TTL, Header Checksum, TOS). AH sẽ gán tạm thời các trường này bằng 0 trước khi tính ICV."
    )

    add_callout(
        "VẤN ĐỀ XUNG ĐỘT CHÍ MẠNG GIỮA AH VÀ THIẾT BỊ NAT:\n"
        "Khi gói tin AH đi qua thiết bị NAT (Network Address Translation), router NAT buộc phải sửa đổi địa chỉ Source IP hoặc Destination IP. "
        "Do địa chỉ IP là trường bất biến đã được đưa vào tính toán ICV ban đầu của AH, khi gói tin đến đích, máy nhận tính lại ICV "
        "sẽ thấy không khớp với ICV đính kèm. Hậu quả là gói tin bị DROP HOÀN TOÀN.\n"
        "===> KẾT LUẬN: AH HOÀN TOÀN KHÔNG TƯƠNG THÍCH VỚI NAT và ngày nay gần như bị loại bỏ trong thực tế!",
        "⚠️ ĐIỂM YẾU CỐT TỬ CỦA GIAO THỨC AH"
    )

    add_h2("2.4 Bảng So sánh Chuyên sâu Đa chiều: AH vs ESP")
    ah_esp_comparison = [
        ("Số hiệu giao thức IP (Protocol Number)", "Protocol 51", "Protocol 50"),
        ("Mã hóa dữ liệu (Confidentiality)", "❌ KHÔNG (Toàn bộ dữ liệu truyền dạng Clear-text)", "✔️ CÓ (AES-256-CBC, AES-GCM, ChaCha20)"),
        ("Xác thực & Toàn vẹn (Integrity)", "✔️ CÓ (HMAC-SHA256, HMAC-SHA512)", "✔️ CÓ (HMAC-SHA256, GMAC Auth Tag)"),
        ("Chống tấn công phát lại (Anti-Replay)", "✔️ CÓ (Dựa vào trường Sequence Number)", "✔️ CÓ (Dựa vào trường Sequence Number)"),
        ("Phạm vi bảo vệ gói tin", "Bảo vệ toàn bộ gói tin bao gồm cả Outer IP Header", "Bảo vệ Payload + ESP Trailer (Không bảo vệ New IP)"),
        ("Khả năng hoạt động qua thiết bị NAT", "❌ HOÀN TOÀN KHÔNG THỂ (Bị Drop 100%)", "✔️ HOÀN HẢO (Hỗ trợ NAT-Traversal qua UDP 4500)"),
        ("Tỷ lệ triển khai thực tế trên thế giới", "Chiếm < 0.1% (Gần như đã bị đào thải)", "Chiếm > 99.9% (Tiêu chuẩn công nghiệp mặc định)")
    ]
    add_styled_table(["Tiêu chí Kỹ thuật So sánh", "Authentication Header (AH - RFC 4302)", "Encapsulating Security Payload (ESP - RFC 4303)"], ah_esp_comparison)

    add_h2("2.5 Bộ Giải thuật Mật mã Học (Cryptographic Suite)")
    add_p(
        "IPSec là một khung bảo mật mật mã học linh hoạt (Pluggable Cryptographic Framework). "
        "Dưới đây là phân tích chi tiết cơ sở toán học và cơ chế vận hành của các thuật toán cốt lõi:"
    )

    add_h3("2.5.1 Thuật toán Mã hóa Khối Đối xứng AES (Advanced Encryption Standard - RFC 3602, RFC 4106)")
    add_p(
        "AES là thuật toán mã hóa khối đối xứng được Viện Tiêu chuẩn và Công nghệ Quốc gia Hoa Kỳ (NIST) chuẩn hóa (FIPS PUB 197). "
        "AES xử lý các khối dữ liệu cố định 128 bits (16 bytes) dưới dạng một ma trận trạng thái 4x4 byte. "
        "Tùy theo độ dài khóa (128, 192 hoặc 256 bits), số vòng lặp biến đổi mật mã (Rounds) tương ứng là 10, 12 hoặc 14 vòng. "
        "Mỗi vòng biến đổi chuẩn của AES bao gồm 4 bước toán học nghiêm ngặt:"
    )
    add_bullet(
        "Từng byte trong ma trận trạng thái được thay thế phi tuyến tính bằng một byte khác dựa trên bảng tra cứu S-Box (Substitution Box). "
        "Phép toán này được xây dựng trên phép nghịch đảo nhân trong trường hữu hạn Galois GF(2^8) kết hợp với một phép biến đổi afin, "
        "tạo ra tính hỗn loạn (Confusion) cực cao, triệt tiêu mọi mối liên hệ tuyến tính.",
        "1. Phép thế SubBytes (Non-linear Byte Substitution): "
    )
    add_bullet(
        "Các hàng trong ma trận trạng thái được dịch chuyển vòng sang trái theo các bước tăng dần: hàng 0 không dịch, hàng 1 dịch 1 byte, "
        "hàng 2 dịch 2 bytes, hàng 3 dịch 3 bytes. Phép toán này tạo ra tính khuếch tán (Diffusion) theo chiều ngang.",
        "2. Phép dịch hàng ShiftRows (Cyclical Row Shifting): "
    )
    add_bullet(
        "Mỗi cột trong ma trận trạng thái được nhân với một đa thức ma trận cố định c(x) trên trường hữu hạn GF(2^8). "
        "Phép biến đổi này bảo đảm rằng sau mỗi vòng, một bit thay đổi ở đầu vào sẽ khuếch tán ra toàn bộ 4 byte của cột đó (hiệu ứng tuyết lở).",
        "3. Phép trộn cột MixColumns (Galois Field Multiplication): "
    )
    add_bullet(
        "Khối trạng thái được thực hiện phép cộng nhị phân XOR từng bit với khóa con của vòng (Round Key). "
        "Các khóa con này được sinh ra từ khóa chính ban đầu thông qua giải thuật mở rộng khóa (Rijndael Key Schedule).",
        "4. Phép cộng khóa vòng AddRoundKey (XOR Key Mixing): "
    )

    add_h3("2.5.2 Thuật toán Hàm băm có Khóa HMAC (Keyed-Hash Message Authentication Code - RFC 2104)")
    add_p(
        "Để bảo đảm tính toàn vẹn và xác thực nguồn gốc dữ liệu cho ESP và AH, IPSec sử dụng cấu trúc HMAC kết hợp với các hàm băm SHA-2 (SHA-256, SHA-512). "
        "Cơ sở toán học của HMAC được định nghĩa chính xác bởi công thức sau:"
    )
    add_code_block(
        "               HMAC_K(M) = Hash( (K' ⊕ opad)  ||  Hash( (K' ⊕ ipad)  ||  M ) )\n"
        "\n"
        "Trong đó:\n"
        "  - Hash: Hàm băm mật mã cơ sở (ví dụ: SHA-256 với kích thước khối B = 64 bytes).\n"
        "  - M: Thông điệp cần ký số (gồm ESP Header + IV + Payload Data + ESP Trailer).\n"
        "  - K: Khóa bí mật chia sẻ trước của Security Association (SA Authentication Key).\n"
        "  - K': Khóa K được đệm thêm các số 0 cho đủ kích thước khối B (64 bytes).\n"
        "  - ipad (Inner Pad): Hằng số đệm bên trong, lặp lại byte 0x36 (00110110) đúng 64 lần.\n"
        "  - opad (Outer Pad): Hằng số đệm bên ngoài, lặp lại byte 0x5C (01011100) đúng 64 lần.\n"
        "  - ⊕: Phép toán XOR từng bit logic; ||: Phép ghép chuỗi byte (Concatenation).",
        "Công thức Toán học Cấu trúc Hàm Băm Xác thực Thông điệp HMAC"
    )
    add_p(
        "Cấu trúc hai tầng băm (Nested Hashing) của HMAC có khả năng triệt tiêu hoàn toàn dạng tấn công mở rộng độ dài "
        "(Length Extension Attack) vốn gây nguy hiểm cho các phương thức băm nối chuỗi đơn giản như Hash(K || M)."
    )

    add_h3("2.5.3 Giao thức Trao đổi Khóa Diffie-Hellman và Bài toán Logarit Rời rạc (DLP)")
    add_p(
        "Giao thức trao đổi khóa Diffie-Hellman (DH - RFC 2631, RFC 3526) cho phép hai gateway (Router 1 và Router 2) "
        "tự thỏa thuận một khóa mật mã phiên chung đối xứng qua một kênh mạng Internet công cộng hoàn toàn không an toàn "
        "mà không cần phải gửi trực tiếp khóa đó qua mạng. Độ an toàn của DH dựa trên bài toán khó giải toán học: "
        "Bài toán Logarit Rời rạc (Discrete Logarithm Problem - DLP) trên trường hữu hạn hoặc trên đường cong Elliptic (ECDLP)."
    )
    add_code_block(
        "1. Thiết lập tham số công khai: Số nguyên tố p cực lớn và phần tử sinh g modulo p.\n"
        "2. Router 1 (Bên gửi): Sinh khóa riêng bí mật a ngẫu nhiên (1 < a < p-1).\n"
        "   - Tính khóa công khai A = (g^a) mod p, gửi giá trị A công khai cho Router 2.\n"
        "3. Router 2 (Bên nhận): Sinh khóa riêng bí mật b ngẫu nhiên (1 < b < p-1).\n"
        "   - Tính khóa công khai B = (g^b) mod p, gửi giá trị B công khai cho Router 1.\n"
        "4. Tính toán Khóa chung Bí mật đối xứng (Shared Secret K):\n"
        "   - Router 1 tính: K = (B^a) mod p = ((g^b)^a) mod p = (g^(ab)) mod p\n"
        "   - Router 2 tính: K = (A^b) mod p = ((g^a)^b) mod p = (g^(ab)) mod p\n"
        "5. Kết quả: Cả hai Router đều có chung khóa K = (g^(ab)) mod p!\n"
        "   Kẻ tấn công nghe lén trên Internet chỉ bắt được các giá trị (p, g, A, B).\n"
        "   Để tìm lại khóa K, kẻ tấn công buộc phải tính logarit rời rạc để suy ra a từ A\n"
        "   hoặc b từ B - một bài toán bất khả thi về mặt tính toán với số nguyên tố 2048-bit!",
        "Mô hình Giải thuật Toán học Trao đổi Khóa Diffie-Hellman (DH Key Exchange)"
    )

    add_h2("2.6 Cơ sở Dữ liệu Chính sách (SPD) và Thỏa thuận Bảo mật (SAD)")
    add_p(
        "Trái tim vận hành của hệ thống IPSec tại mỗi thiết bị định tuyến là hai cơ sở dữ liệu quan trọng:\n"
        "1. Cơ sở Dữ liệu Chính sách Bảo mật (SPD - Security Policy Database): Chứa danh sách các quy tắc chính sách do quản trị viên mạng cấu hình "
        "(trên thiết bị Cisco là Crypto Access-List). SPD quyết định số phận của mọi gói tin đi qua router theo 3 hành động: "
        "[PROTECT - Áp dụng IPSec mã hóa], [BYPASS - Cho phép truyền thẳng clear-text] hoặc [DISCARD - Hủy gói tin lập tức).\n"
        "2. Cơ sở Dữ liệu Thỏa thuận Bảo mật (SAD - Security Association Database): Chứa các bản ghi SA đang hoạt động. Một bản ghi SA lưu giữ: "
        "Chỉ số SPI, địa chỉ IP đích, thuật toán mã hóa (AES-256), khóa mã hóa đối xứng, thuật toán xác thực (HMAC-SHA256), khóa xác thực, "
        "thời gian sống (Lifetime) và trạng thái Cửa sổ trượt Anti-Replay."
    )
    add_callout(
        "TÍNH CHẤT ĐƠN HƯỚNG CỦA SECURITY ASSOCIATION (SA):\n"
        "Mỗi bản ghi SA trong IPSec là ĐƠN HƯỚNG (Simplex / Unidirectional). "
        "Do đó, để thiết lập một kênh truyền thông 2 chiều giữa Router 1 và Router 2, hệ thống bắt buộc phải đàm phán "
        "và duy trì ÍT NHẤT HAI LIÊN KẾT BẢO MẬT: một Outbound SA (dùng để mã hóa gói tin gửi đi) và một Inbound SA (dùng để giải mã gói tin nhận về).",
        "📌 BẢN CHẤT ĐƠN HƯỚNG CỦA IPSEC SA"
    )

    add_h2("2.7 Nguyên tắc Then chốt về Phạm vi Bảo vệ: 'Interesting Traffic'")
    add_p(
        "Một trong những hiểu lầm phổ biến nhất của các kỹ sư mạng là cho rằng 'khi đã bật IPSec trên router thì mọi gói tin qua router đều được bảo vệ'. "
        "Đây là nhận thức sai lầm nghiêm trọng!"
    )
    add_callout(
        "NGUYÊN TẮC 'INTERESTING TRAFFIC' (CẬP NHẬT CHUẨN 2026):\n"
        "IPsec có khả năng bảo vệ TẤT CẢ các giao thức chạy trên nền IP (bao gồm cả TCP, UDP, ICMP Ping và truy vấn DNS). "
        "Tuy nhiên, cơ chế bảo vệ này CHỈ ĐƯỢC KÍCH HOẠT khi thông tin gói tin (IP nguồn, IP đích, Port) KHỚP CHÍNH XÁC "
        "với bộ lọc chính sách trong SPD (Crypto Access-List) - được gọi là 'Lưu lượng Quan tâm' (Interesting Traffic)!\n"
        "Nếu một gói tin (dù là ICMP Echo Request hay truy vấn DNS phân giải tên miền) KHÔNG KHỚP với Crypto ACL, "
        "Router sẽ xử lý gói tin theo chính sách BYPASS: truyền thẳng ra Internet dưới dạng VĂN BẢN RÕ RÀNG (Clear-text), "
        "làm lộ 100% dữ liệu trước các kẻ nghe lén trên đường truyền!",
        "💡 ĐIỀU KIỆN CẦN VÀ ĐỦ ĐỂ IPSEC BẢO VỆ GÓI TIN"
    )

    # ==============================================================================
    # CHƯƠNG 3
    # ==============================================================================
    add_h1("CHƯƠNG 3: NGUYÊN LÝ HOẠT ĐỘNG VÀ QUY TRÌNH VẬN HÀNH 5 BƯỚC", page_break_before=True)
    
    add_h2("3.1 Hai Chế độ Hoạt động: Transport Mode vs Tunnel Mode")
    add_p(
        "Tùy thuộc vào yêu cầu mô hình mạng kết nối giữa Máy chủ với Máy chủ (Host-to-Host) hay giữa Cổng với Cổng (Gateway-to-Gateway), "
        "IPSec cung cấp hai chế độ hoạt động riêng biệt:"
    )

    add_h3("A. Chế độ Giao vận (Transport Mode):")
    add_bullet("Chỉ bảo vệ phần dữ liệu Payload của gói IP (tầng giao vận TCP/UDP hoặc ICMP).", "Phạm vi bảo vệ: ");
    add_bullet("Giữ nguyên IP Header ban đầu. Địa chỉ IP nguồn và IP đích thực tế của hai máy trạm hoàn toàn lộ rõ trên mạng.", "Tiêu đề IP: ");
    add_bullet("Ứng dụng chủ yếu cho giao tiếp an toàn trực tiếp giữa hai máy chủ nội bộ (ví dụ: Web Server kết nối Database Server) hoặc trong mô hình GRE over IPSec.", "Mô hình ứng dụng: ");

    add_h3("B. Chế độ Đường hầm (Tunnel Mode):")
    add_bullet("Bảo vệ TOÀN BỘ gói tin IP ban đầu (bao gồm cả Original IP Header và Payload).", "Phạm vi bảo vệ: ");
    add_bullet("Bổ sung một New IP Header công cộng hoàn toàn mới chứa địa chỉ của hai VPN Gateway.", "Tiêu đề IP: ");
    add_bullet("Ẩn giấu hoàn toàn địa chỉ IP thật của máy trạm nội bộ, bảo mật tuyệt đối sơ đồ mạng LAN.", "Bảo mật topo: ");
    add_bullet("Tiêu chuẩn mặc định của 100% các kết nối VPN Site-to-Site và Remote Access trên thế giới.", "Mô hình ứng dụng: ");

    # Bảng so sánh Tunnel vs Transport
    mode_comparison = [
        ("Phạm vi bảo vệ gói tin", "Chỉ bảo vệ phần dữ liệu (Payload)", "Bảo vệ toàn bộ gói IP gốc (Header + Payload)"),
        ("Thêm tiêu đề IP bên ngoài mới", "KHÔNG (Sử dụng tiêu đề IP gốc)", "CÓ (Bổ sung New Outer IP Header 20 bytes)"),
        ("Mức độ bảo mật mạng", "Mức độ bảo mật tương đối thấp hơn", "Mức độ bảo mật tối đa (Che giấu mạng LAN)"),
        ("Bao bọc gói dữ liệu", "Không bao bọc (chèn ESP vào giữa IP và TCP)", "Đóng gói toàn bộ gói tin cũ vào payload mới"),
        ("Ứng dụng chủ yếu", "Giao tiếp máy chủ tới máy chủ (Host-to-Host)", "Mạng riêng ảo giữa các chi nhánh (Site-to-Site)"),
        ("Hiển thị địa chỉ IP nguồn/đích", "Địa chỉ IP nguồn/đích thực tế vẫn hiển thị", "Địa chỉ IP thực tế bị ẩn giấu hoàn toàn"),
        ("Chi phí quản lý và Overhead", "Chi phí thấp hơn, tiết kiệm ~20 bytes", "Tốn thêm dung lượng overhead (~20 bytes)")
    ]
    add_styled_table(["Tiêu chí So sánh Kỹ thuật", "Chế độ Giao vận (Transport Mode)", "Chế độ Đường hầm (Tunnel Mode)"], mode_comparison)

    add_h2("3.2 Quy trình Vận hành Tuần tự 5 Bước Thiết lập Kênh Truyền")
    add_p(
        "Quy trình xử lý một luồng dữ liệu từ khi sinh ra tại máy trạm cho tới khi được truyền bảo mật qua Internet "
        "diễn ra tuần tự qua 5 bước nghiêm ngặt:"
    )

    add_code_block(
        "[ BƯỚC 1: Nhận diện Interesting Traffic (Khớp Crypto ACL trên Router 1) ]\n"
        "                          │\n"
        "                          ▼\n"
        "[ BƯỚC 2: IKE Pha 1 (ISAKMP SA Negotiation qua UDP 500) ]\n"
        "     - Thống nhất 5 tham số HAGLE (Hash, Auth, DH Group, Lifetime, Encrypt)\n"
        "     - Bắt tay Main Mode (6 bản tin) hoặc Aggressive Mode (3 bản tin)\n"
        "     ==> Thiết lập Kênh Điều khiển An toàn (IKE SA hai chiều)\n"
        "                          │\n"
        "                          ▼\n"
        "[ BƯỚC 3: IKE Pha 2 (Quick Mode / Child SA Negotiation) ]\n"
        "     - Thỏa thuận Transform Set (ESP-AES-256 + HMAC-SHA256)\n"
        "     - Thỏa thuận Proxy-ID (Traffic Selectors LAN A <-> LAN B)\n"
        "     - Tùy chọn trao đổi khóa độc lập PFS (Perfect Forward Secrecy)\n"
        "     ==> Thiết lập Cặp IPSec SA đơn hướng (Inbound SA + Outbound SA)\n"
        "                          │\n"
        "                          ▼\n"
        "[ BƯỚC 4: Vận chuyển Dữ liệu An toàn (Data Encapsulation & Decapsulation) ]\n"
        "     - Router 1: Đóng gói ESP, mã hóa AES-256, tính ICV, gắn New IP Header\n"
        "     - Mạng WAN: Gói tin ESP Protocol 50 lưu thông an toàn\n"
        "     - Router 2: Kiểm tra Anti-Replay, xác thực ICV, giải mã AES-256\n"
        "                          │\n"
        "                          ▼\n"
        "[ BƯỚC 5: Kết thúc và Tái tạo Khóa Định kỳ (Re-keying & DPD Termination) ]",
        "Sơ đồ Quy trình 5 Bước Thiết lập và Truyền Dữ liệu An toàn trong IPSec"
    )

    add_h3("Chi tiết Pha 1: Main Mode vs Aggressive Mode trong IKEv1")
    add_bullet(
        "Sử dụng 6 bản tin bắt tay (3 cặp trao đổi). Hai bản tin đầu đàm phán chính sách an ninh; hai bản tin tiếp theo "
        "thực hiện trao đổi khóa Diffie-Hellman; hai bản tin cuối cùng thực hiện xác thực danh tính. "
        "Điểm vượt trội: Thông tin nhận dạng của hai bên được MÃ HÓA BẢO VỆ hoàn toàn. Đây là chế độ bắt buộc cho IP tĩnh.",
        "Main Mode (Chế độ Chính): "
    )
    add_bullet(
        "Rút gọn chỉ còn 3 bản tin bắt tay nhằm tăng tốc độ thiết lập đường hầm. "
        "Nhược điểm: Thông tin nhận dạng (Identity) của bên gửi được truyền dưới dạng rõ ràng ngay ở bản tin đầu tiên, "
        "dễ bị kẻ tấn công nghe lén danh tính.",
        "Aggressive Mode (Chế độ Rút gọn): "
    )
    add_bullet(
        "Trong chuẩn IKEv2 hiện đại (RFC 7296), quá trình Pha 1 được tinh giản tối ưu chỉ gồm 4 bản tin "
        "(cặp IKE_SA_INIT và IKE_AUTH) nhưng vẫn bảo đảm bảo vệ danh tính 100% và tích hợp sẵn cơ chế chống tấn công từ chối dịch vụ (DoS Cookie).",
        "Cải tiến vượt bậc của IKEv2: "
    )

    add_h2("3.3 Cơ chế Phòng chống Tấn công Phát lại (Anti-Replay Sliding Window)")
    add_p(
        "Tấn công phát lại (Replay Attack) là hiểm họa khi kẻ tấn công bắt gói tin hợp lệ và gửi lại nhằm thực hiện hành vi gian lận. "
        "IPSec triệt tiêu hiểm họa này bằng thuật toán Cửa sổ trượt (Sliding Window Protocol):"
    )
    add_bullet("Mỗi gói tin ESP gửi đi được gán một số Sequence Number duy nhất, tăng dần từ 1, không bao giờ lặp lại trên cùng một SA.", "1. Đánh số Tuần tự: ");
    add_bullet("Bên nhận duy trì một cửa sổ kích thước cố định W = 64 hoặc 128 gói tin, biểu diễn bằng một mảng bitmap trong bộ nhớ RAM.", "2. Cửa sổ Trượt Bitmap: ");
    add_bullet("Khi một gói tin có Sequence Number N đến router nhận, hệ thống xử lý theo 3 trường hợp nghiêm ngặt:", "3. Quy tắc Phân định: ");

    add_code_block(
        "       Đáy Cửa sổ (Left Edge)                       Đỉnh Cửa sổ (Right Edge)\n"
        "                │                                                │\n"
        "                ▼                                                ▼\n"
        "       ┌────┬────┬────┬────┬────┬────┬────┬────┬────┬────┬────┬────┐\n"
        "   ... │N-11│N-10│N-9 │N-8 │N-7 │N-6 │N-5 │N-4 │N-3 │N-2 │N-1 │ N  │\n"
        "       └────┴────┴────┴────┴────┴────┴────┴────┴────┴────┴────┴────┘\n"
        "         ▲                                  ▲                      ▲\n"
        "         │                                  │                      │\n"
        "    [Trường hợp 1]                     [Trường hợp 2]         [Trường hợp 3]\n"
        "     Seq < Đáy cửa sổ                  Nằm trong Cửa sổ        Seq > Đỉnh cửa sổ\n"
        "     HỦY BỎ (DROP) NGAY!               Chỉ nhận nếu CHƯA có   CHẤP NHẬN & Tiến cửa sổ",
        "Sơ đồ Hoạt động Thuật toán Cửa sổ trượt Anti-Replay Sliding Window 64/128-bit"
    )

    add_h2("3.4 Kỹ thuật Vượt Tường lửa NAT-Traversal (NAT-T / UDP 4500)")
    add_p(
        "Trong mô hình mạng thực tế, hầu hết các thiết bị chi nhánh hoặc người dùng làm việc tại nhà đều nằm sau các router thực hiện "
        "biên dịch địa chỉ mạng (NAT / PAT). Khi gói tin ESP (IP Protocol 50) đi qua thiết bị NAT, vấn đề xảy ra vì ESP không có trường Port "
        "tầng 4 như TCP/UDP, khiến NAT router không thể phân định phiên."
    )
    add_p(
        "Giải pháp NAT-Traversal (chuẩn hóa tại RFC 3948): Trong quá trình bắt tay IKE Pha 1 (bản tin 3 và 4), hai gateway gửi các giá trị "
        "băm NAT-Discovery để phát hiện sự hiện diện của thiết bị NAT trên đường truyền. Nếu phát hiện có NAT, toàn bộ lưu lượng đàm phán IKE "
        "và gói tin mã hóa ESP sau đó sẽ tự động chuyển cổng từ UDP 500 sang cổng UDP 4500 (gọi là cơ chế đóng gói ESP-in-UDP). "
        "Nhờ đó, gói tin IPSec vượt qua mọi tường lửa NAT/PAT một cách dễ dàng và mượt mà."
    )

    # ==============================================================================
    # CHƯƠNG 4
    # ==============================================================================
    add_h1("CHƯƠNG 4: CÁC MÔ HÌNH ỨNG DỤNG THỰC TẾ TRONG HẠ TẦNG SỐ", page_break_before=True)
    
    add_h2("4.1 Mạng Riêng Ảo Doanh nghiệp (Enterprise VPN)")
    add_p(
        "Mạng riêng ảo (VPN) là ứng dụng có quy mô triển khai lớn nhất của IPSec. Doanh nghiệp tiết kiệm hàng tỷ đồng chi phí thuê kênh riêng "
        "(Leased-line) bằng cách sử dụng kết nối Internet công cộng nhưng vẫn đạt được độ bảo mật tương đương đường truyền vật lý độc lập."
    )
    add_bullet(
        "Kết nối mạng LAN giữa Trụ sở chính (HQ) với các Chi nhánh (Branch Offices) và Nhà máy sản xuất. "
        "Sử dụng Tunnel Mode để bảo vệ toàn bộ lưu lượng nội bộ giữa các dải mạng LAN.",
        "Site-to-Site VPN: "
    )
    add_bullet(
        "Cung cấp quyền truy cập an toàn cho hàng ngàn nhân viên làm việc từ xa (Work From Home) kết nối về mạng nội bộ. "
        "Tích hợp xác thực đa yếu tố (MFA / OTP) qua giao thức IKEv2 EAP (Extensible Authentication Protocol). "
        "Hỗ trợ tính năng Split Tunneling (chỉ định tuyến dữ liệu công ty qua VPN) hoặc Full Tunneling (bảo mật 100% luồng duyệt web).",
        "Remote Access VPN: "
    )

    add_h2("4.2 Tích hợp Đám mây lai (Hybrid Cloud: AWS, Azure, Google Cloud)")
    add_p(
        "Trong kỷ nguyên chuyển đổi số, 100% các nhà cung cấp dịch vụ đám mây công cộng hàng đầu thế giới đều tích hợp sẵn cổng IPSec VPN tiêu chuẩn:\n"
        "• Amazon Web Services (AWS): Dịch vụ AWS Site-to-Site VPN và AWS Transit Gateway hỗ trợ đường hầm IPSec IKEv2 kết hợp giao thức định tuyến động BGP, cho phép kết nối trung tâm dữ liệu on-premise vào các Amazon VPC với băng thông hàng chục Gbps.\n"
        "• Microsoft Azure: Dịch vụ Azure Virtual Network Gateway và Azure Virtual WAN cung cấp các kết nối IPSec Site-to-Site đạt độ sẵn sàng cao, kết nối an toàn hệ sinh thái doanh nghiệp vào đám mây Microsoft.\n"
        "• Google Cloud Platform (GCP): Dịch vụ Cloud HA VPN bảo đảm cam kết chất lượng dịch vụ SLA 99.99% thông qua cặp đường hầm IPSec dự phòng active-active."
    )

    add_h2("4.3 Ứng dụng trong Kiến trúc Zero Trust và Phân đoạn Vi mô (Micro-segmentation)")
    add_p(
        "Mô hình an ninh truyền thống coi mạng LAN nội bộ là vùng an toàn ngầm định. Tuy nhiên, kiến trúc Zero Trust ('Không tin tưởng bất kỳ ai, "
        "luôn luôn xác thực') đòi hỏi mã hóa toàn bộ dữ liệu ngay cả khi lưu thông bên trong switch mạng nội bộ."
    )
    add_bullet(
        "Triển khai IPSec Transport Mode mã hóa trực tiếp lưu lượng giữa máy chủ ứng dụng web và máy chủ cơ sở dữ liệu (Oracle, Microsoft SQL, PostgreSQL). "
        "Dữ liệu bảng lương, tài chính được bảo vệ AES-256 ngay khi rời khỏi card mạng máy chủ, loại trừ hoàn toàn nguy cơ nội gián bắt gói tin (ARP Spoofing/Sniffing).",
        "Bảo vệ Cơ sở dữ liệu Cốt lõi: "
    )
    add_bullet(
        "Sử dụng bảng chính sách SPD kết hợp chứng chỉ số X.509 để chỉ cho phép các máy tính được phê duyệt của phòng Kế toán "
        "mới có thể giải mã và kết nối tới máy chủ ERP/Core Banking.",
        "Vi phân vùng An ninh (Micro-Segmentation): "
    )

    add_h2("4.4 Bảo mật Hạ tầng Điều khiển Công nghiệp (OT/SCADA) và IoT")
    add_p(
        "Hệ thống điều khiển công nghiệp (SCADA / ICS) trong các nhà máy lọc dầu, điện lưới, cấp nước sử dụng các giao thức công nghiệp "
        "(Modbus TCP, DNP3, IEC 60870-5-104) vốn hoàn toàn không có tính năng mã hóa gốc. Kẻ tấn công có thể chèn lệnh độc hại gây nổ lò hơi "
        "hoặc mất điện diện rộng."
    )
    add_p(
        "Giải pháp: Lắp đặt các bộ định tuyến Industrial IPSec Gateway tại biên trạm biến áp/nhà máy để bọc toàn bộ gói tin Modbus/DNP3 "
        "vào đường hầm IPSec mã hóa AES-256 trước khi truyền về trung tâm điều hành SCADA. Đối với các thiết bị IoT pin yếu, tiêu chuẩn "
        "Lightweight IPSec kết hợp giải thuật ChaCha20-Poly1305 mang lại hiệu quả bảo vệ mật mã cấp quân sự với mức tiêu hao năng lượng cực thấp."
    )

    add_h2("4.5 Lĩnh vực Tài chính - Ngân hàng (PCI-DSS) và An ninh Quốc phòng")
    add_bullet(
        "IPSec là công nghệ bắt buộc để đáp ứng điều khoản 4.1 của Tiêu chuẩn Bảo mật Dữ liệu Thẻ Thanh toán (PCI-DSS): "
        "'Sử dụng mật mã mạnh để bảo vệ dữ liệu chủ thẻ khi truyền qua mạng mở và mạng công cộng'. IPSec bảo vệ kết nối giữa các máy chủ Core Banking "
        "tới cổng thanh toán quốc tế (Visa, Mastercard, SWIFT) và bảo mật đường truyền vô tuyến 4G cho hàng vạn cây ATM.",
        "Tài chính - Ngân hàng (PCI-DSS Compliance): "
    )
    add_bullet(
        "Cơ quan An ninh Quốc gia Hoa Kỳ (NSA) ban hành bộ tiêu chuẩn Commercial National Security Algorithm Suite (CNSA Suite) "
        "quy định cấu hình IPSec bảo vệ tài liệu tối mật quốc gia: Mã hóa bắt buộc AES-256, trao đổi khóa Diffie-Hellman Group 20/21 (P-384), "
        "hàm băm SHA-384/SHA-512 và chữ ký số ECDSA.",
        "An ninh Quốc phòng (NSA CNSA Suite): "
    )

    add_h2("4.6 Bảo mật Hạ tầng Mạng Viễn thông Di động 4G LTE và 5G Backhaul")
    add_p(
        "Theo tiêu chuẩn an ninh viễn thông 3GPP TS 33.501, các trạm phát sóng di động (gNodeB 5G) thường được đặt tại các địa điểm công cộng "
        "(nóc nhà dân, cột đèn đường) - nơi kẻ xấu có thể cắm thiết bị nghe lén vật lý vào đường truyền cáp quang Backhaul. "
        "Tiêu chuẩn 3GPP quy định bắt buộc 100% lưu lượng điều khiển và dữ liệu người dùng từ trạm gNodeB về mạng lõi (5G Core) "
        "phải được đóng gói trong đường hầm IPSec ESP bảo vệ tới Cổng an ninh SeGW (Security Gateway)."
    )

    # ==============================================================================
    # CHƯƠNG 5
    # ==============================================================================
    add_h1("CHƯƠNG 5: THIẾT KẾ MÔ HÌNH LAB, THỰC NGHIỆM VÀ ĐÁNH GIÁ AN NINH", page_break_before=True)
    
    add_h2("5.1 Thiết kế Mô hình Mạng Lab Doanh nghiệp Liên chi nhánh")
    add_p(
        "Để kiểm chứng toàn diện lý thuyết, một mô hình mạng chuẩn doanh nghiệp gồm hai mạng LAN chi nhánh kết nối xuyên qua "
        "mạng Internet công cộng đã được xây dựng và triển khai:"
    )

    add_code_block(
        "   [PC-1 (LAN A)]\n"
        "    IP: 192.168.1.100/24\n"
        "    GW: 192.168.1.1\n"
        "          │\n"
        "          │ (Gi0/0: 192.168.1.1)\n"
        "    ┌─────┴─────┐\n"
        "    │  Router1  │ (Gateway Trụ sở A)\n"
        "    └─────┬─────┘\n"
        "          │ (Gi0/1: 203.0.113.1/30)\n"
        "          │\n"
        "     ~~~~~~~~~~~   [MẠNG WAN INTERNET CÔNG CỘNG]\n"
        "    (  ROUTER   )  - Gi0/0 nối Router 1: 203.0.113.2/30\n"
        "    (    ISP    )  - Gi0/1 nối Router 2: 203.0.113.5/30\n"
        "     ~~~~~~~~~~~   - Môi trường không an toàn (Dễ bị Sniffing/Replay)\n"
        "          │\n"
        "          │ (Gi0/1: 203.0.113.6/30)\n"
        "    ┌─────┴─────┐\n"
        "    │  Router2  │ (Gateway Chi nhánh B)\n"
        "    └─────┬─────┘\n"
        "          │ (Gi0/0: 192.168.2.1)\n"
        "          │\n"
        "   [PC-2 (LAN B)]\n"
        "    IP: 192.168.2.100/24\n"
        "    GW: 192.168.2.1",
        "Sơ đồ Tô-pô Mạng Thực nghiệm Lab Doanh nghiệp Liên chi nhánh"
    )

    lab_ip_table = [
        ("PC-1", "Card mạng LAN A", "192.168.1.100", "255.255.255.0", "192.168.1.1", "Máy trạm phát sinh lưu lượng ICMP Ping"),
        ("Router 1", "Gi0/0 (LAN A)", "192.168.1.1", "255.255.255.0", "N/A", "Cổng Gateway nội bộ Trụ sở A"),
        ("Router 1", "Gi0/1 (WAN)", "203.0.113.1", "255.255.255.252", "203.0.113.2", "Cổng công cộng kết nối nhà mạng ISP"),
        ("Router ISP", "Gi0/0 (Hướng R1)", "203.0.113.2", "255.255.255.252", "N/A", "Định tuyến công cộng giữa 2 Router"),
        ("Router ISP", "Gi0/1 (Hướng R2)", "203.0.113.5", "255.255.255.252", "N/A", "Định tuyến công cộng giữa 2 Router"),
        ("Router 2", "Gi0/1 (WAN)", "203.0.113.6", "255.255.255.252", "203.0.113.5", "Cổng công cộng kết nối nhà mạng ISP"),
        ("Router 2", "Gi0/0 (LAN B)", "192.168.2.1", "255.255.255.0", "N/A", "Cổng Gateway nội bộ Chi nhánh B"),
        ("PC-2", "Card mạng LAN B", "192.168.2.100", "255.255.255.0", "192.168.2.1", "Máy chủ đích nhận gói tin và phản hồi")
    ]
    add_styled_table(["Thiết bị", "Cổng Giao tiếp", "Địa chỉ IP", "Subnet Mask", "Default Gateway", "Vai trò và Chức năng"], lab_ip_table)

    add_h2("5.2 Hướng dẫn Cấu hình Chi tiết trên Cisco IOS Router")
    add_p(
        "Toàn bộ tập lệnh cấu hình thiết bị định tuyến Cisco IOS chuẩn công nghiệp đã được kiểm thử thành công trên hệ thống Lab. "
        "Quy trình cấu hình tuân thủ nguyên tắc ảnh gương (Mirror Configuration) giữa Router 1 và Router 2:"
    )

    add_code_block(
        "! ====================================================================\n"
        "! CẤU HÌNH IPSEC SITE-TO-SITE TRÊN ROUTER 1 (GATEWAY TRỤ SỞ A)\n"
        "! ====================================================================\n"
        "hostname Router1\n"
        "!\n"
        "! 1. Cấu hình địa chỉ IP các cổng giao tiếp và định tuyến tĩnh ra ISP\n"
        "interface GigabitEthernet0/0\n"
        " ip address 192.168.1.1 255.255.255.0\n"
        " no shutdown\n"
        "interface GigabitEthernet0/1\n"
        " ip address 203.0.113.1 255.255.255.252\n"
        " no shutdown\n"
        "ip route 0.0.0.0 0.0.0.0 203.0.113.2\n"
        "!\n"
        "! 2. Cấu hình IKE Pha 1 (ISAKMP Policy & Pre-Shared Key)\n"
        "crypto isakmp policy 10\n"
        " encr aes 256\n"
        " hash sha256\n"
        " authentication pre-share\n"
        " group 14\n"
        " lifetime 86400\n"
        "crypto isakmp key CiscoIPSecSecretKey2026 address 203.0.113.6\n"
        "!\n"
        "! 3. Cấu hình IKE Pha 2 (IPsec Transform Set ESP-AES-256 & HMAC-SHA256)\n"
        "crypto ipsec transform-set TSET-AES-SHA esp-aes 256 esp-sha256-hmac\n"
        " mode tunnel\n"
        "!\n"
        "! 4. Cấu hình Crypto Access-List định nghĩa 'Interesting Traffic'\n"
        "ip access-list extended ACL-IPSEC-TRAFFIC\n"
        " permit ip 192.168.1.0 0.0.0.255 192.168.2.0 0.0.0.255\n"
        "!\n"
        "! 5. Áp dụng Crypto Map liên kết chính sách lên cổng WAN\n"
        "crypto map CMAP-IPSEC 10 ipsec-isakmp\n"
        " set peer 203.0.113.6\n"
        " set transform-set TSET-AES-SHA\n"
        " match address ACL-IPSEC-TRAFFIC\n"
        "interface GigabitEthernet0/1\n"
        " crypto map CMAP-IPSEC\n"
        "end",
        "Tập lệnh Cấu hình Toàn diện IPSec VPN trên Router 1 (Cisco IOS)"
    )

    add_code_block(
        "! ====================================================================\n"
        "! CẤU HÌNH ĐỐI XỨNG TRÊN ROUTER 2 (GATEWAY CHI NHÁNH B)\n"
        "! ====================================================================\n"
        "hostname Router2\n"
        "interface GigabitEthernet0/0\n"
        " ip address 192.168.2.1 255.255.255.0\n"
        " no shutdown\n"
        "interface GigabitEthernet0/1\n"
        " ip address 203.0.113.6 255.255.255.252\n"
        " no shutdown\n"
        "ip route 0.0.0.0 0.0.0.0 203.0.113.5\n"
        "!\n"
        "crypto isakmp policy 10\n"
        " encr aes 256\n"
        " hash sha256\n"
        " authentication pre-share\n"
        " group 14\n"
        " lifetime 86400\n"
        "crypto isakmp key CiscoIPSecSecretKey2026 address 203.0.113.1\n"
        "!\n"
        "crypto ipsec transform-set TSET-AES-SHA esp-aes 256 esp-sha256-hmac\n"
        " mode tunnel\n"
        "!\n"
        "! Lưu ý: Crypto ACL tại Router 2 là ảnh gương đảo ngược chiều IP\n"
        "ip access-list extended ACL-IPSEC-TRAFFIC\n"
        " permit ip 192.168.2.0 0.0.0.255 192.168.1.0 0.0.0.255\n"
        "!\n"
        "crypto map CMAP-IPSEC 10 ipsec-isakmp\n"
        " set peer 203.0.113.1\n"
        " set transform-set TSET-AES-SHA\n"
        " match address ACL-IPSEC-TRAFFIC\n"
        "interface GigabitEthernet0/1\n"
        " crypto map CMAP-IPSEC\n"
        "end",
        "Tập lệnh Cấu hình Đối xứng IPSec VPN trên Router 2 (Cisco IOS)"
    )

    add_h2("5.3 Triển khai Bộ Công cụ Mô phỏng Thuần Python (Python IPsec Engine)")
    add_p(
        "Nhằm mục đích trực quan hóa cấu trúc nhị phân của từng byte gói tin và phục vụ kiểm thử tự động không phụ thuộc "
        "vào phần cứng Cisco, nhóm nghiên cứu đã xây dựng một bộ công cụ mô phỏng chuẩn mực thuần Python (ipsec_engine.py / run_demo.py) gồm 3 lớp chính:\n"
        "1. Lớp PacketBuilder: Tự xây dựng thủ công các trường IPv4 Header (Version, IHL, Checksum RFC 791) và ICMP Echo Request (Type 8, Code 0, Checksum RFC 792).\n"
        "2. Lớp ESPCryptoEngine: Thực hiện đầy đủ quy trình mã hóa AES-256-CBC với PKCS#7 / ESP padding, tạo khóa HMAC-SHA256, gắn nhãn Sequence Number và duy trì Cửa sổ trượt Anti-Replay.\n"
        "3. Lớp PCAPWriter: Trích xuất các khung nhị phân ra tệp tin định dạng Libpcap (.pcap), cho phép mở và soi trực tiếp trên Wireshark."
    )

    add_h2("5.4 Kết quả Phân tích Bắt gói tin Thực tế với Wireshark")
    add_p(
        "Sử dụng phần mềm Wireshark bắt gói tin tại giao diện WAN giữa Router 1 và Router ISP. Kết quả đối chiếu phân tích "
        "trước và sau khi kích hoạt đường hầm IPSec thể hiện sự khác biệt vượt trội:"
    )

    wireshark_analysis = [
        ("Giao thức nhận diện trên WAN", "ICMP (Internet Control Message Protocol - IP 1)", "ESP (Encapsulating Security Payload - IP 50)"),
        ("Địa chỉ IP hiển thị trên Header", "Src: 192.168.1.100 -> Dst: 192.168.2.100 (Lộ hoàn toàn mạng LAN)", "Src: 203.0.113.1 -> Dst: 203.0.113.6 (Ẩn 100% mạng LAN)"),
        ("Thông tin tầng Giao vận / Dữ liệu", "Hiển thị rõ: Type 8, Seq=1, Payload='TOP_SECRET_FINANCIAL...'", "Hoàn toàn bị mã hóa dạng chuỗi nhị phân ngẫu nhiên (Ciphertext)"),
        ("Chỉ số SPI & Sequence Number", "Không có", "Hiển thị rõ: SPI=0xC3B84E21, Sequence Number=1, 2, 3..."),
        ("Mã bảo vệ toàn vẹn (ICV)", "Không có chữ ký băm mật mã", "Authentication Data (HMAC-SHA256) 16 bytes gắn ở cuối gói tin")
    ]
    add_styled_table(["Thông số Gói tin Bắt được", "Kịch bản Chưa có IPSec (Gói ICMP Clear-text)", "Kịch bản Đã bật IPSec ESP Tunnel Mode"], wireshark_analysis)

    add_h3("5.4.1 Phân tích Chi tiết Từng Byte Hex Dump của Gói tin ESP Tunnel Mode Thực tế")
    add_p(
        "Dưới đây là bảng Hex Dump nhị phân 140 bytes thực tế của gói tin ICMP Ping sau khi được Router 1 đóng gói bảo vệ "
        "bằng ESP Tunnel Mode (AES-256-CBC + HMAC-SHA256) được trích xuất trực tiếp từ engine mô phỏng:"
    )

    add_code_block(
        "  Offset    00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F   ASCII Text View\n"
        "  --------------------------------------------------------------------------------\n"
        "  0x0000    45 00 00 8c 03 e9 40 00 40 32 be 4e cb 00 71 01  |E.....@.@2.N..q.|\n"
        "  0x0010    cb 00 71 06 c3 b8 4e 21 00 00 00 01 87 ee 36 30  |..q...N!......60|\n"
        "  0x0020    b7 c2 1e 67 70 f6 86 06 98 11 32 7b 39 fe 96 16  |...gp.....2{9...|\n"
        "  0x0030    ed bb da 61 5d 68 22 f4 41 9e 7b 6c 75 55 2c 6c  |...a]h\".A.{luU,l|\n"
        "  0x0040    60 b8 ff f4 17 93 7e cc da 5d 50 4a 16 38 4a 09  |`.....~..]PJ.8J.|\n"
        "  0x0050    20 4a 01 21 0c 30 8c 34 20 d6 ae 42 02 b0 be 73  | J.!.0.4 ..B...s|\n"
        "  0x0060    de de 6c 53 e6 de 52 56 2d da 41 d8 a9 dd b8 56  |..lS..RV-.A....V|\n"
        "  0x0070    10 f0 1d 99 cb 8b 46 10 1b a6 1c 2a a3 b2 24 2f  |......F....*..$/|\n"
        "  0x0080    ae 3d 4a 1b 40 88 ba e8 c1 c4 24 d6               |.=J.@.....$.|",
        "Hex Dump Nhị phân Thực tế của Gói tin ESP Tunnel Mode (140 Bytes)"
    )

    hex_dissection = [
        ("0x0000 - 0x0013 (20 bytes)", "Outer IPv4 Header", "Src IP: 203.0.113.1 (Router 1 WAN), Dst IP: 203.0.113.6 (Router 2 WAN), Protocol = 50 (ESP), Total Length = 140 bytes."),
        ("0x0014 - 0x0017 (4 bytes)", "ESP SPI (Security Index)", "Giá trị 0xC3B84E21 (3283635745 thập phân), giúp Router 2 tra cứu đúng bản ghi Inbound SA trong SADB."),
        ("0x0018 - 0x001B (4 bytes)", "ESP Sequence Number", "Giá trị 0x00000001 (Seq = 1), phục vụ cơ chế Cửa sổ trượt Anti-Replay phòng chống gói tin phát lại."),
        ("0x001C - 0x002B (16 bytes)", "AES Initialization Vector (IV)", "Chuỗi ngẫu nhiên 128-bit phục vụ chế độ mã hóa khối CBC (Cipher Block Chaining) chống lặp lại mẫu bản mã."),
        ("0x002C - 0x0073 (72 bytes)", "Encrypted Payload (Ciphertext)", "Dữ liệu mã hóa AES-256: chứa toàn bộ gói IPv4 gốc (PC1 -> PC2), ICMP Echo Request, Payload mật, Padding (5 bytes) và Next Header = 4."),
        ("0x0074 - 0x008B (16 bytes)", "Authentication Data (ICV)", "Mã băm HMAC-SHA256 (128-bit truncated) tính trên [ESP Header + IV + Ciphertext], bảo đảm tính toàn vẹn 100%.")
    ]
    add_styled_table(["Vùng Offset Byte", "Thành phần Gói tin", "Giải nghĩa Kỹ thuật và Phân tích Giá trị Chi tiết"], hex_dissection)

    add_h2("5.5 Thực nghiệm Thực tế 4 Kịch bản Tấn công và Cơ chế Phòng thủ")
    add_p("Hệ thống đã thực hiện 4 kịch bản tấn công thực tế và thu được kết quả phòng thủ hoàn hảo 100%:")
    
    add_h3("Kịch bản 1: Tấn công Nghe lén (Sniffing Attack) trên đường truyền WAN")
    add_p(
        "Kẻ tấn công cắm card mạng Promiscuous mode trên đường truyền ISP để bắt gói tin. Nhờ thuật toán AES-256-CBC, "
        "kẻ tấn công chỉ thu được các khối dữ liệu nhị phân giả ngẫu nhiên. Với chiều dài khóa 256-bit ($2^{256}$ khả năng), "
        "ngay cả siêu máy tính nhanh nhất thế giới hiện nay cũng phải mất hàng tỷ tỷ năm để bẻ khóa bằng kỹ thuật vét cạn (Brute-force). "
        "Tính bảo mật (Confidentiality) được bảo đảm tuyệt đối."
    )

    add_h3("Kịch bản 2: Tấn công Phát lại Gói tin (Anti-Replay Attack Simulation)")
    add_p(
        "Kẻ tấn công bắt giữ gói tin ESP hợp lệ có Sequence Number = 1 và cố tình phát lại (Replay) lần thứ hai vào đường truyền. "
        "Khi Router 2 nhận được gói tin, cơ chế Cửa sổ trượt Anti-Replay tra cứu mảng bitmap, phát hiện Sequence Number 1 đã xuất hiện "
        "trước đó. Router 2 ngay lập tức HỦY BỎ (DROP) gói tin và ghi nhật ký cảnh báo an ninh màu đỏ. Tấn công phát lại bị triệt tiêu hoàn toàn."
    )

    add_h3("Kịch bản 3: Tấn công Can thiệp Sửa đổi Dữ liệu (Data Tampering Attack)")
    add_p(
        "Kẻ tấn công nằm giữa đường truyền cố tình đảo 1 byte (bit flip) trong phần dữ liệu mã hóa Ciphertext. "
        "Khi Router 2 tiếp nhận gói tin, trước khi giải mã, Router 2 tính toán lại mã băm HMAC-SHA256 trên phần Header và Ciphertext nhận được. "
        "Do tính chất nhạy cảm của hàm băm mật mã (hiệu ứng tuyết lở - Avalanche Effect), giá trị Computed ICV khác biệt hoàn toàn với "
        "Received ICV đính kèm. Router 2 lập tức HỦY BỎ gói tin, ngăn chặn dữ liệu giả mạo xâm nhập vào mạng nội bộ."
    )

    add_h3("Kịch bản 4: Thử nghiệm Lưu lượng KHÔNG khớp Chính sách (Unprotected Traffic)")
    add_p(
        "Máy trạm PC-1 phát sinh gói tin truy vấn DNS tới máy chủ bên ngoài 8.8.8.8 hoặc ping ngoài dải mạng LAN B. "
        "Router 1 kiểm tra bảng SPD / Crypto ACL và xác định gói tin KHÔNG KHỚP chính sách Interesting Traffic. "
        "Router 1 thực hiện hành vi BYPASS IPSEC: chuyển tiếp gói tin ở dạng VĂN BẢN RÕ (Clear-text), không mã hóa AES và không bọc ESP. "
        "Kẻ nghe lén bắt được toàn bộ nội dung. Thực nghiệm này chứng minh rõ ràng: IPSec chỉ bảo vệ lưu lượng đã được cấu hình cụ thể."
    )

    add_h2("5.6 Cẩm nang Chẩn đoán và Khắc phục Sự cố (Troubleshooting Guide)")
    add_p("Trong quá trình triển khai thực tế, kỹ sư mạng thường gặp phải các lỗi đàm phán tunnel. Bảng dưới đây tổng hợp cẩm nang xử lý sự cố chuẩn mực:")
    
    trouble_data = [
        ("Lỗi 'MM_NO_STATE' hoặc 'QM_IDLE không lên'", "debug crypto isakmp", "Sai Pre-Shared Key giữa 2 router; hoặc sai tham số ISAKMP Policy (Encryption, Hash, DH group không khớp)."),
        ("Lỗi 'proposal not acceptable'", "debug crypto ipsec", "Transform Set ở Pha 2 không giống nhau (ví dụ một bên dùng AES-256, một bên dùng AES-128 hoặc 3DES)."),
        ("Pha 1 lên (QM_IDLE) nhưng ping không mã hóa (#pkts encrypt = 0)", "show crypto ipsec sa", "Crypto Access-List giữa 2 đầu không phải là ảnh gương đối xứng của nhau (Mirror ACL mismatch)."),
        ("Ping gói nhỏ thành công, gói lớn bị gián đoạn", "ping ... size 1500 df-bit", "Hiện tượng vượt quá MTU do overhead của IPSec gây phân mảnh gói tin. Khắc phục bằng lệnh 'ip tcp adjust-mss 1360'."),
        ("Tunnel chập chờn sau một khoảng thời gian", "show crypto isakmp sa", "Thời gian sống (Lifetime) giữa hai router bị lệch quá lớn hoặc cơ chế DPD không kích hoạt.")
    ]
    add_styled_table(["Hiện tượng và Mã Lỗi Phổ biến", "Lệnh Debug Chẩn đoán", "Nguyên nhân Gốc rễ và Biện pháp Khắc phục Triệt để"], trouble_data)

    # ==============================================================================
    # CHƯƠNG 6
    # ==============================================================================
    add_h1("CHƯƠNG 6: ĐÁNH GIÁ HIỆU NĂNG, SO SÁNH CÔNG NGHỆ VÀ XU HƯỚNG TƯƠNG LAI", page_break_before=True)
    
    add_h2("6.1 Đánh giá Chi phí Băng thông (Overhead), MTU và MSS Clamping")
    add_p(
        "Mặc dù cung cấp mức độ bảo mật tối đa, IPSec phát sinh chi phí đóng gói bổ sung (Encapsulation Overhead) "
        "làm tăng kích thước gói tin và tiêu tốn một phần băng thông đường truyền:"
    )
    add_bullet("New Outer IP Header (20 bytes IPv4) + ESP Header (8 bytes) + IV (16 bytes) + ESP Trailer (2 bytes) + ICV (16 bytes) + Padding (0-15 bytes) = Tăng từ 54 đến 73 bytes/gói tin.", "Chi phí Overhead trong ESP Tunnel Mode: ");
    add_bullet("Gói tin IP chuẩn có MTU = 1500 bytes. Khi cộng thêm 73 bytes overhead của IPSec, gói tin sẽ vượt quá 1500 bytes, dẫn tới hiện tượng phân mảnh gói tin (Packet Fragmentation) làm suy giảm hiệu năng router.", "Vấn đề Phân mảnh MTU: ");
    add_bullet("Kỹ sư mạng bắt buộc phải cấu hình tính năng kẹp kích thước đoạn cực đại (MSS Clamping) bằng lệnh 'ip tcp adjust-mss 1360' trên giao diện mạng để giới hạn payload TCP không bị vượt ngưỡng MTU.", "Giải pháp Kỹ thuật MSS Clamping: ");

    add_h2("6.2 Bảng So sánh Toàn diện: IPsec vs SSL/TLS VPN vs WireGuard vs MACsec")
    add_p("Bảng đối chiếu dưới đây phân tích vị thế công nghệ của IPSec so với các giải pháp bảo mật mạng phổ biến hiện nay:")

    vpn_comparison = [
        ("Tầng hoạt động trong OSI", "Tầng 3 (Network Layer)", "Tầng 4 / 7 (Transport/App)", "Tầng 3 (Network Layer)", "Tầng 2 (Data Link Layer)"),
        ("Giao thức bảo vệ được", "Mọi giao thức IP (TCP, UDP, ICMP, Routing)", "Chủ yếu ứng dụng Web/TCP", "Mọi gói tin IP (Định tuyến Layer 3)", "Mọi khung Ethernet (Layer 2 Frames)"),
        ("Mã hóa phần cứng tăng tốc", "Hỗ trợ chuẩn (AES-NI, ASIC hardware)", "Hạn chế hơn trên router", "Tối ưu phần mềm CPU (ChaCha20)", "Hỗ trợ phần cứng switch tốc độ cao (100G)"),
        ("Độ phức tạp cấu hình", "Cao (Nhiều tham số đàm phán IKE/SA)", "Thấp (Dễ dùng qua trình duyệt web)", "Rất thấp (Đơn giản như SSH key)", "Trung bình (Yêu cầu switch hỗ trợ 802.1AE)"),
        ("Ứng dụng tối ưu nhất", "VPN Site-to-Site & Đám mây Doanh nghiệp", "Truy cập Portal từ xa cho người dùng", "VPN cá nhân, máy chủ đám mây Linux", "Mã hóa đường truyền cáp quang LAN/WAN")
    ]
    add_styled_table(["Tiêu chí Kỹ thuật Đánh giá", "IPSec (IETF Standard)", "SSL / TLS VPN (OpenVPN/AnyConnect)", "WireGuard (Modern Protocol)", "MACsec (IEEE 802.1AE)"], vpn_comparison)

    add_h2("6.3 Đánh giá Tổng hợp Ưu điểm và Thách thức Triển khai")
    add_bullet("Bảo mật tuyệt đối, độc lập với ứng dụng, hỗ trợ sẵn trên mọi thiết bị mạng và nhà cung cấp đám mây toàn cầu.", "Ưu điểm Nổi bật: ");
    add_bullet("Đòi hỏi kỹ sư mạng phải có kiến thức chuyên môn vững chắc về mật mã học và định tuyến; tiêu tốn chi phí tính toán CPU mã hóa/giải mã.", "Thách thức Cần lưu ý: ");

    add_h2("6.4 Xu hướng Tương lai: IPSec trong Kỷ nguyên Mật mã Hậu Lượng tử (PQC)")
    add_p(
        "Sự xuất hiện của máy tính lượng tử trong tương lai gần đe dọa phá hủy hoàn toàn các thuật toán trao đổi khóa Diffie-Hellman "
        "và chữ ký số RSA/ECDSA truyền thống thông qua thuật toán giải thừa số nguyên Shor. Kẻ tấn công hiện nay đang áp dụng chiến lược "
        "'Harvest Now, Decrypt Later' (Thu thập lưu lượng mã hóa ngay bây giờ và chờ máy tính lượng tử giải mã sau)."
    )
    add_p(
        "Để bảo vệ tương lai của Internet, IETF đã phê chuẩn tiêu chuẩn RFC 9242 và RFC 9370 (Multiple Key Exchanges in IKEv2). "
        "Chuẩn mới này cho phép tích hợp các thuật toán Mật mã Hậu lượng tử (PQC - Post-Quantum Cryptography) đã được Viện Tiêu chuẩn NIST "
        "chuẩn hóa như ML-KEM (Kyber) chạy song song với Diffie-Hellman cổ điển. Điều này khẳng định IPSec sẽ tiếp tục là trụ cột bảo mật "
        "vững chắc nhất của nhân loại trong kỷ nguyên số tương lai."
    )

    # ==============================================================================
    # KẾT LUẬN & TÀI LIỆU THAM KHẢO
    # ==============================================================================
    add_h1("KẾT LUẬN VÀ HƯỚNG PHÁT TRIỂN", page_break_before=True)
    add_p(
        "Báo cáo nghiên cứu chuyên sâu đã hoàn thành xuất sắc toàn bộ các mục tiêu đặt ra. Công trình không chỉ cung cấp một bức tranh "
        "học thuật toàn cảnh, chặt chẽ và sâu sắc về bộ giao thức IPSec, khung kiến trúc phân tầng DOI, giao thức đàm phán IKEv1/IKEv2 "
        "mà còn chứng minh tính đúng đắn của lý thuyết thông qua hệ thống thực nghiệm thực tế trên thiết bị định tuyến Cisco và "
        "engine mô phỏng Python."
    )
    add_p(
        "Kết quả nghiên cứu khẳng định: IPSec là một giải pháp an ninh mạng không thể thay thế trong các hệ thống hạ tầng mạng quan trọng "
        "của quốc gia, các tổ chức ngân hàng, doanh nghiệp đa quốc gia và mạng viễn thông di động thế hệ mới. Việc nắm vững nguyên lý hoạt động, "
        "cơ chế chống tấn công phát lại và quy tắc 'Interesting Traffic' là yêu cầu bắt buộc đối với mọi chuyên gia an toàn thông tin hiện đại."
    )

    add_h2("Danh mục Tài liệu Tham khảo Chuẩn hóa")
    refs = [
        "1. RFC 4301 (IETF Standard): Kent, S., & Seo, K. (2005). Security Architecture for the Internet Protocol.",
        "2. RFC 4302 (IETF Standard): Kent, S. (2005). IP Authentication Header (AH).",
        "3. RFC 4303 (IETF Standard): Kent, S. (2005). IP Encapsulating Security Payload (ESP).",
        "4. RFC 7296 (IETF Standard): Kaufman, C., et al. (2014). Internet Key Exchange Protocol Version 2 (IKEv2).",
        "5. RFC 8221 (IETF Standard): Wouters, P., et al. (2017). Cryptographic Algorithm Implementation Requirements for ESP and AH.",
        "6. RFC 2407 (IETF Standard): Piper, D. (1998). The Internet IP Security Domain of Interpretation for ISAKMP.",
        "7. RFC 3948 (IETF Standard): Huttunen, H., et al. (2005). UDP Encapsulation of IPsec ESP Packets (NAT-Traversal).",
        "8. RFC 9370 (IETF Standard): Tjhai, C., et al. (2023). Multiple Key Exchanges in IKEv2 (Post-Quantum IPSec).",
        "9. William Stallings (2017). Cryptography and Network Security: Principles and Practice (7th Edition), Pearson.",
        "10. Vijay Bollapragada et al. (2005). IPSec VPN Design, Cisco Press.",
        "11. 3GPP TS 33.501 (Release 17): Security architecture and procedures for 5G System (SeGW Specification)."
    ]
    for r_item in refs:
        p_ref = doc.add_paragraph()
        p_ref.paragraph_format.space_after = Pt(4)
        p_ref.paragraph_format.line_spacing = 1.15
        r_ref = p_ref.add_run(r_item)
        r_ref.font.name = "Calibri"
        r_ref.font.size = Pt(10)
        r_ref.font.color.rgb = COLOR_BODY

    # Lưu file kết quả
    output_docx_path = r"c:\Users\MSI\Desktop\IPSec\ThuMuc_DuAn_IPSec\BaoCao_ChuyenSau_IPSec.docx"
    doc.save(output_docx_path)
    print(f"XUAT_FILE_THANH_CONG: {output_docx_path}")

if __name__ == "__main__":
    generate_30_page_report()
