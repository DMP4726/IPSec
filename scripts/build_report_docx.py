#!/usr/bin/env python3
"""Ghép 5 chương Markdown + 6 biểu đồ PNG + Phụ lục cấu hình & log test thành báo cáo Word (.docx) hoàn chỉnh.
Đồng bộ cả 2 vị trí:
  1) BaoCao_BTL_IPSec_UET_HoanChinh.docx (thư mục gốc)
  2) ThuMuc_DuAn_IPSec/BaoCao_ChuyenSau_IPSec.docx (thư mục dự án)
"""
import os
import re
import shutil

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, Cm, Inches, RGBColor

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC = os.path.join(ROOT, "ThuMuc_DuAn_IPSec")
CHAPTERS = [
    "Chuong1_TongQuan.md",
    "Chuong2_KienTruc.md",
    "Chuong3_HoatDong.md",
    "Chuong4_UngDung.md",
    "KetLuan_TaiLieu.md",
]
OUT_ROOT = os.path.join(ROOT, "BaoCao_BTL_IPSec_UET_HoanChinh.docx")
OUT_SUBDIR = os.path.join(SRC, "BaoCao_ChuyenSau_IPSec.docx")
OUT_MD = os.path.join(ROOT, "BaoCao_BTL_IPSec_UET_HoanChinh.md")

TEX = [
    (r"\\parallel", "||"),
    (r"\\bmod", "mod"),
    (r"\\cdot", "·"),
    (r"\\oplus", "⊕"),
    (r"\\leq?", "≤"),
    (r"\\geq?", "≥"),
    (r"\\to", "→"),
    (r"\\leftrightarrow", "↔"),
    (r"\\times", "×"),
    (r"\\mu", "μ"),
    (r"\\dots", "…"),
    (r"\\approx", "≈"),
    (r"\\text\{([^}]*)\}", r"\1"),
    (r"\\quad", "  "),
    (r"\\,", " "),
    (r"\\ge", "≥"),
]


def untex(s):
    s = re.sub(r"\$\$(.+?)\$\$", r"\1", s, flags=re.S)
    s = re.sub(r"\$([^$\n]+)\$", r"\1", s)
    for pat, rep in TEX:
        s = re.sub(pat, rep, s)
    s = s.replace("{", "").replace("}", "").replace("\\", "")
    return s


def set_font(run, mono=False, size=None, bold=None, italic=None, color=None):
    run.font.name = "Consolas" if mono else "Times New Roman"
    run._element.rPr.rFonts.set(qn("w:eastAsia"), run.font.name)
    if size:
        run.font.size = Pt(size)
    if bold is not None:
        run.bold = bold
    if italic is not None:
        run.italic = italic
    if color is not None:
        run.font.color.rgb = color


def add_inline(par, text, size=13):
    text = untex(text)
    for tok in re.split(r"(\*\*[^*]+\*\*|`[^`]+`)", text):
        if not tok:
            continue
        if tok.startswith("**") and tok.endswith("**"):
            set_font(par.add_run(tok[2:-2]), size=size, bold=True)
        elif tok.startswith("`") and tok.endswith("`"):
            set_font(par.add_run(tok[1:-1]), mono=True, size=size - 2)
        else:
            set_font(par.add_run(tok), size=size)


def shade(cell, color):
    tcPr = cell._element.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), color)
    tcPr.append(shd)


def add_table(doc, rows):
    ncol = max(len(r) for r in rows)
    t = doc.add_table(rows=len(rows), cols=ncol)
    t.style = "Table Grid"
    for i, r in enumerate(rows):
        for j in range(ncol):
            cell = t.cell(i, j)
            cell.text = ""
            p = cell.paragraphs[0]
            add_inline(p, r[j] if j < len(r) else "", size=10)
            if i == 0:
                shade(cell, "D9E2F3")
                for run in p.runs:
                    run.bold = True
            elif i % 2 == 1:
                shade(cell, "F8FAFC")
    doc.add_paragraph()


def add_code(doc, lines):
    for ln in lines:
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.left_indent = Cm(0.5)
        set_font(p.add_run(ln if ln else " "), mono=True, size=8.5)
    doc.add_paragraph()


def resolve_image_path(rel_path):
    candidates = [
        os.path.normpath(os.path.join(SRC, rel_path)),
        os.path.normpath(os.path.join(ROOT, rel_path.lstrip("./\\"))),
        os.path.normpath(os.path.join(ROOT, "artifacts", "figures", os.path.basename(rel_path))),
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


def add_figure(doc, caption, img_path):
    resolved = resolve_image_path(img_path)
    if resolved and os.path.isfile(resolved):
        p_img = doc.add_paragraph()
        p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_img.paragraph_format.space_before = Pt(6)
        p_img.paragraph_format.space_after = Pt(2)
        run = p_img.add_run()
        run.add_picture(resolved, width=Inches(5.8))
    p_cap = doc.add_paragraph()
    p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_cap.paragraph_format.space_after = Pt(10)
    set_font(
        p_cap.add_run(caption),
        size=11,
        bold=True,
        italic=True,
        color=RGBColor(0x1E, 0x3A, 0x5F),
    )


def render_md(doc, text):
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        ln = lines[i]
        if ln.strip().startswith("```"):
            i += 1
            block = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                block.append(lines[i].rstrip())
                i += 1
            add_code(doc, block)
            i += 1
            continue
        img_m = re.match(r"^\s*!\[([^\]]*)\]\(([^)]+)\)\s*$", ln)
        if img_m:
            add_figure(doc, img_m.group(1), img_m.group(2))
            i += 1
            continue
        if (
            ln.strip().startswith("|")
            and i + 1 < len(lines)
            and re.match(r"^\s*\|[\s:\-|]+\|\s*$", lines[i + 1])
        ):
            rows = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                if not re.match(r"^\s*\|[\s:\-|]+\|\s*$", lines[i]):
                    cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                    rows.append(cells)
                i += 1
            add_table(doc, rows)
            continue
        m = re.match(r"^(#{1,4})\s+(.*)", ln)
        if m:
            lvl = len(m.group(1))
            h = doc.add_heading(level=min(lvl, 3))
            run = h.add_run(untex(m.group(2)))
            set_font(
                run,
                size={1: 18, 2: 15, 3: 13}[min(lvl, 3)],
                bold=True,
                color=RGBColor(0, 0x2B, 0x5B),
            )
            i += 1
            continue
        if ln.strip() in ("---", ""):
            i += 1
            continue
        if ln.strip().startswith("$$"):
            buf = [ln.strip()]
            while (
                not (len(buf) > 1 and buf[-1].endswith("$$"))
                and i + 1 < len(lines)
                and len(buf) < 5
                and not (len(buf) == 1 and ln.strip().count("$$") == 2)
            ):
                i += 1
                buf.append(lines[i].strip())
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            set_font(p.add_run(untex(" ".join(buf))), mono=True, size=11, italic=True)
            i += 1
            continue
        bm = re.match(r"^(\s*)([-*]|\d+\.)\s+(.*)", ln)
        if bm:
            p = doc.add_paragraph(
                style="List Bullet" if bm.group(2) in "-*" else "List Number"
            )
            add_inline(p, bm.group(3))
            i += 1
            continue
        if ln.startswith(">"):
            ln = ln.lstrip("> ")
        p = doc.add_paragraph()
        p.paragraph_format.first_line_indent = Cm(0.8)
        p.paragraph_format.space_after = Pt(6)
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        add_inline(p, ln.strip())
        i += 1


def build_appendices_markdown():
    lines = [
        "# PHỤ LỤC A: CẤU HÌNH MULTI-VENDOR VPN SINH TỰ ĐỘNG TỪ HẠ TẦNG IaC",
        "",
        "Dưới đây là trích đoạn cấu hình thực tế được trình biên dịch `infra/ipsec_infra/multivendor_compiler.py` sinh tự động khi chạy lệnh `python infra/app.py` từ một định nghĩa Topology duy nhất (`hq-hanoi-branch-hcm-v1`). Việc sinh tự động đảm bảo các tham số mật mã (`AES-256-GCM`, `MODP-2048 / DH Group 14`, `DPD 30s`, `Anti-Replay 64-bit`, dải mạng `10.10.0.0/16 <-> 10.20.0.0/16`) khớp tuyệt đối giữa các thiết bị khác hãng.",
        "",
    ]
    cfg_dir = os.path.join(SRC, "Generated_VPN_Configs")
    cfg_files = [
        ("1. Cisco IOS-XE (Route-based VTI & IKEv2 Profile)", "1_Cisco_IOS_XE_HQ_Router.cfg"),
        ("2. StrongSwan Linux (`swanctl.conf` v5.9+)", "2_StrongSwan_Linux_swanctl.conf"),
        ("3. Fortinet FortiGate (`FortiOS 7.x CLI`)", "3_FortiGate_FortiOS_CLI.conf"),
        ("4. Juniper SRX (`JunOS Security Flow`)", "4_Juniper_SRX_JunOS.conf"),
        ("5. Linux Kernel XFRM (`ip xfrm state & policy`)", "5_Linux_Kernel_ip_xfrm.sh"),
    ]
    for title, fname in cfg_files:
        lines.append(f"## {title}")
        fpath = os.path.join(cfg_dir, fname)
        if os.path.isfile(fpath):
            with open(fpath, encoding="utf-8") as f:
                content = f.read().strip()
            lines.append("```text")
            lines.extend(content.splitlines())
            lines.append("```")
        lines.append("")

    lines.extend([
        "# PHỤ LỤC B: NHẬT KÝ KIỂM THỬ TỰ ĐỘNG (34 PYTEST & 38 E2E CHECKS)",
        "",
        "Toàn bộ mã nguồn SecTunnel v1.1 được kiểm chứng tự động qua hai tầng: bộ Unit/Integration Test (`pytest -v`, 34 bài kiểm thử) và kịch bản End-to-End 38 chốt kiểm tra (`python scripts/e2e_dev.py all`). Dưới đây là log kết quả chạy thực tế trên máy.",
        "",
        "## B.1. Kết quả chạy 34 Unit & Integration Tests (`pytest -v`)",
    ])
    pytest_log = os.path.join(ROOT, "artifacts", "logs", "pytest_verbose.txt")
    if os.path.isfile(pytest_log):
        with open(pytest_log, encoding="utf-8") as f:
            lines.append("```text")
            lines.extend(f.read().strip().splitlines())
            lines.append("```")

    lines.extend([
        "",
        "## B.2. Kết quả chạy 38 Chốt Kiểm tra Đầu-Cuối (`scripts/e2e_dev.py all`)",
    ])
    e2e_log = os.path.join(ROOT, "artifacts", "logs", "e2e_38_checks.txt")
    if os.path.isfile(e2e_log):
        with open(e2e_log, encoding="utf-8") as f:
            lines.append("```text")
            lines.extend(f.read().strip().splitlines())
            lines.append("```")

    return "\n".join(lines)


def add_toc_and_lists(doc):
    h = doc.add_heading(level=1)
    r = h.add_run("MỤC LỤC TỔNG QUAN & DANH MỤC HÌNH VẼ, BẢNG BIỂU")
    set_font(r, size=18, bold=True, color=RGBColor(0, 0x2B, 0x5B))

    toc_rows = [
        ["Phần / Chương", "Nội dung chính", "Trọng tâm kỹ thuật & thực nghiệm"],
        ["Chương 1", "Tổng quan về hệ thống giao thức IPSec & bài toán thực tế", "Mô hình 5-Tier SecTunnel v1.1, đối chiếu RFC 4301/4302/4303/7296 với mã nguồn, phân tích lỗ hổng IKEv1 Aggressive Mode (crack PSK 0.011 ms)."],
        ["Chương 2", "Kiến trúc mật mã trong IPSec, quản lý SPD/SAD & so sánh CBC vs GCM", "Phân tích toán học AES-256-CBC+HMAC-SHA256 và AES-256-GCM (GHASH GF(2^128)), cấu trúc SPD 5-tuple, SAD, sơ đồ kiến trúc 5 tầng."],
        ["Chương 3", "Cơ chế hoạt động IKEv2, đóng gói bit/byte ESP/AH & chống tấn công", "Toán học DH MODP-2048, chuỗi prf+ 7 khóa, cấu trúc 28B IKEv2 Wire, giải phẫu 112B ESP packet, Anti-Replay 64-bit 2 pha (pre_check/commit), NAT-T UDP 4500."],
        ["Chương 4", "Cài đặt hệ thống SecTunnel v1.1 và đánh giá thực nghiệm E1 – E3", "Đo đạc hiệu năng 200 vòng lặp (E1: GCM 78.65 MB/s WAN, 656.84 MB/s Jumbo 9KB, 34,121 PPS), chịu lỗi Rekey 0% loss (E2), 7 kịch bản tấn công (E3)."],
        ["Kết luận & TLTK", "Tổng kết đóng góp, hạn chế thực tế, hướng phát triển & 13 tài liệu chuẩn", "Định hướng tích hợp TUN/TAP thật và lai ghép hậu lượng tử ML-KEM-768 (RFC 9370)."],
        ["Phụ lục A & B", "Cấu hình Multi-Vendor 5 hãng & Log kiểm thử thực tế (34 Pytest + 38 E2E)", "Cisco IOS-XE, StrongSwan, FortiGate, Juniper SRX, Linux XFRM & toàn văn log chạy test."],
    ]
    add_table(doc, toc_rows)

    fig_rows = [
        ["Ký hiệu", "Tên hình vẽ / Biểu đồ thực nghiệm", "Tệp nguồn"],
        ["Hình 2.1", "Kiến trúc 5 phân tầng của hệ thống SecTunnel v1.1 tách biệt Control Plane và Data Plane", "artifacts/figures/fig_architecture.png"],
        ["Hình 3.1", "Cấu trúc đóng gói byte-level của gói tin ESP Tunnel Mode (AES-256-GCM vs AES-256-CBC)", "artifacts/figures/fig_esp_layout.png"],
        ["Hình 3.2", "Cơ chế cửa sổ trượt Anti-Replay 64-bit hai pha (pre_check và commit) chống Window Poisoning", "artifacts/figures/fig_antireplay.png"],
        ["Hình 4.1", "Biểu đồ so sánh thông lượng (MB/s) giữa AES-256-GCM, ChaCha20-Poly1305 và AES-256-CBC+SHA256", "artifacts/figures/fig_e1_throughput.png"],
        ["Hình 4.2", "Biểu đồ độ trễ xử lý trung bình mỗi gói tin (micro-giây) của 3 bộ mật mã trên 5 kích thước", "artifacts/figures/fig_e1_latency.png"],
        ["Hình 4.3", "Biểu đồ chi phí Header & Padding Overhead (Bytes và %) của 5 chế độ đóng gói IPSec", "artifacts/figures/fig_e1_overhead.png"],
    ]
    add_table(doc, fig_rows)
    doc.add_page_break()


def main():
    doc = Document()
    for s in doc.sections:
        s.left_margin, s.right_margin = Cm(3), Cm(2)
        s.top_margin = s.bottom_margin = Cm(2.5)

    cover_lines = [
        ("ĐẠI HỌC QUỐC GIA HÀ NỘI", 14, True),
        ("TRƯỜNG ĐẠI HỌC CÔNG NGHỆ (UET - VNU)", 14, True),
        ("KHOA CÔNG NGHỆ THÔNG TIN", 13, False),
        ("", 12, False),
        ("BÁO CÁO BÀI TẬP LỚN", 20, True),
        ("HỌC PHẦN: MẬT MÃ VÀ AN TOÀN THÔNG TIN", 14, True),
        ("", 12, False),
        ("ĐỀ TÀI:", 13, True),
        ("NGHIÊN CỨU, XÂY DỰNG VÀ KIỂM NGHIỆM NỀN TẢNG IPSEC VPN", 16, True),
        ("(SECTUNNEL v1.1: IKEv2 • ESP/AH • AES-256-GCM • ANTI-REPLAY 64-BIT)", 13, True),
        ("", 12, False),
        ("Ngôn ngữ & Công cụ: Python 3.11+, FastAPI, SQLAlchemy, Cryptography Hazmat, Wireshark PCAP", 11, False),
        ("Kiểm chứng thực nghiệm: 34/34 Pytest Unit Tests • 38/38 E2E Checks • E1/E2/E3 Benchmarks", 11, False),
        ("", 12, False),
        ("Sinh viên thực hiện: ........................................", 13, False),
        ("Mã sinh viên: ........................................", 13, False),
        ("Lớp / Khóa: An toàn thông tin — UET VNU", 13, False),
        ("Giảng viên hướng dẫn: ........................................", 13, False),
        ("", 12, False),
        ("Hà Nội, Năm 2026", 13, True),
    ]
    for txt, sz, b in cover_lines:
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        set_font(p.add_run(txt), size=sz, bold=b)
    doc.add_page_break()

    add_toc_and_lists(doc)

    full_md_parts = []
    for name in CHAPTERS:
        cpath = os.path.join(SRC, name)
        with open(cpath, encoding="utf-8") as f:
            content = f.read()
            full_md_parts.append(content)
            render_md(doc, content)
        doc.add_page_break()

    appendix_md = build_appendices_markdown()
    full_md_parts.append(appendix_md)
    render_md(doc, appendix_md)

    doc.save(OUT_ROOT)
    shutil.copyfile(OUT_ROOT, OUT_SUBDIR)

    with open(OUT_MD, "w", encoding="utf-8") as f:
        f.write("\n\n---\n\n".join(full_md_parts))

    print(f"[OK] Saved root DOCX  : {OUT_ROOT} ({os.path.getsize(OUT_ROOT):,} bytes)")
    print(f"[OK] Synced subdir DOCX: {OUT_SUBDIR} ({os.path.getsize(OUT_SUBDIR):,} bytes)")
    print(f"[OK] Saved combined MD: {OUT_MD} ({os.path.getsize(OUT_MD):,} bytes)")
    print(f"[STATS] Paragraphs={len(doc.paragraphs)}, Tables={len(doc.tables)}, InlineShapes(Figures)={len(doc.inline_shapes)}")


if __name__ == "__main__":
    main()
