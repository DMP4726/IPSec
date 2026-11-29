#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================================
CHƯƠNG TRÌNH THỰC THI DEMO BẢO MẬT LƯU LƯỢNG ICMP BẰNG IPSEC ESP TUNNEL MODE
Phiên bản: 3.0 Production Ready
Tác giả: Chuyên gia An toàn thông tin & Kỹ sư Mạng cấp cao
Mục đích: Cung cấp kịch bản chạy thử nghiệm tương tác hoàn chỉnh, xuất file PCAP
          cho Wireshark, mô phỏng các pha IKE và phòng chống tấn công MITM/Replay.
================================================================================
"""

import os
import sys
import time
import argparse
import webbrowser
from ipsec_engine import (
    PacketBuilder,
    ESPCryptoEngine,
    PCAPWriter,
    calculate_checksum
)

# Thiết lập mã hóa UTF-8 cho console Windows
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8')

# Thiết lập mã màu ANSI cho giao diện dòng lệnh chuyên nghiệp
class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    RESET = '\033[0m'

# Bật hỗ trợ màu ANSI trên Windows Terminal
if sys.platform == "win32":
    os.system('color')

def format_hex(data: bytes, bytes_per_line: int = 16) -> str:
    """Định dạng chuỗi byte sang bảng hiển thị Hex Dump chuẩn."""
    lines = []
    for i in range(0, len(data), bytes_per_line):
        chunk = data[i:i + bytes_per_line]
        hex_str = ' '.join(f"{b:02x}" for b in chunk)
        ascii_str = ''.join(chr(b) if 32 <= b <= 126 else '.' for b in chunk)
        lines.append(f"  {i:04x}   {hex_str:<48}  |{ascii_str}|")
    return '\n'.join(lines)

def print_banner():
    """Hiển thị Banner giới thiệu hệ thống."""
    print(f"""{Colors.CYAN}{Colors.BOLD}
================================================================================
  [+] IPSEC ESP DEMO ENGINE (RFC 4301, RFC 4303) - SECURING ICMP TRAFFIC
  [+] HE THONG MO PHONG & DONG GOI IPSEC - PHONG CHONG REPLAY / MITM
================================================================================{Colors.RESET}""")
    print(f"{Colors.YELLOW}[*] Live Packet Encapsulation: AES-256-CBC Encryption + HMAC-SHA256 Integrity{Colors.RESET}")
    print(f"{Colors.GREEN}[*] Tuong thich Wireshark (.pcap export) & Anti-Replay Sliding Window Simulator{Colors.RESET}\n")

# Cấu hình môi trường mạng mẫu
CONFIG = {
    "LAN_A_HOST": "192.168.1.100",
    "ROUTER1_LAN": "192.168.1.1",
    "ROUTER1_WAN": "203.0.113.1",
    "ROUTER2_WAN": "203.0.113.6",
    "ROUTER2_LAN": "192.168.2.1",
    "LAN_B_HOST": "192.168.2.100",
    "SPI": 0xC3B84E21,
    "AES_KEY": bytes.fromhex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
    "AUTH_KEY": bytes.fromhex("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
}

def demo_lifecycle_step_by_step():
    """Kịch bản 1: Phân tích từng bước chi tiết chu trình đóng gói và giải mã IPSec."""
    print(f"\n{Colors.HEADER}{Colors.BOLD}--- [KỊCH BẢN 1: CHU TRÌNH ĐÓNG GÓI & GIẢI MÃ IPSEC CHI TIẾT] ---{Colors.RESET}\n")
    time.sleep(0.5)

    # BƯỚC 1: TẠO GÓI TIN ICMP PING GỐC
    print(f"{Colors.BLUE}{Colors.BOLD}[BƯỚC 1] Máy trạm PC-1 tạo gói tin ICMP Echo Request nguyên bản{Colors.RESET}")
    payload_msg = b"TOP_SECRET_FINANCIAL_TRANSACTION_PAYMENT_2026"
    icmp_raw = PacketBuilder.build_icmp_echo(seq=1, id_val=0x55aa, payload=payload_msg)
    original_ip = PacketBuilder.build_ipv4_packet(
        src_ip=CONFIG["LAN_A_HOST"],
        dst_ip=CONFIG["LAN_B_HOST"],
        protocol=1,  # ICMP
        payload=icmp_raw
    )
    print(f"  + Nguồn (Source IP):       {CONFIG['LAN_A_HOST']}")
    print(f"  + Đích (Destination IP):   {CONFIG['LAN_B_HOST']}")
    print(f"  + Giao thức Tầng 4:        ICMP (Type 8: Echo Request, Seq=1)")
    print(f"  + Nội dung Payload nhạy cảm: '{payload_msg.decode()}'")
    print(f"  + Tổng kích thước IP gốc:  {len(original_ip)} bytes")
    print(f"{Colors.YELLOW}  [!] Hex Dump gói tin IP/ICMP ban đầu:{Colors.RESET}")
    print(format_hex(original_ip))
    print()
    time.sleep(1)

    # BƯỚC 2: TRA CỨU SPD VÀ BẬT ĐƯỜNG HẦM TẠI ROUTER 1
    print(f"{Colors.BLUE}{Colors.BOLD}[BƯỚC 2] Router 1 nhận diện 'Interesting Traffic' và tra cứu SPD/SADB{Colors.RESET}")
    print(f"  + Khớp chính sách: Permitted traffic from {CONFIG['LAN_A_HOST']}/24 to {CONFIG['LAN_B_HOST']}/24")
    print(f"  + Trích xuất SA: SPI = {hex(CONFIG['SPI'])} (Current Outbound SA)")
    print(f"  + Thuật toán bảo vệ: AES-256-CBC Encryption + HMAC-SHA256 (128-bit ICV)")
    print()
    time.sleep(1)

    # BƯỚC 3: ĐÓNG GÓI ESP TUNNEL MODE
    print(f"{Colors.BLUE}{Colors.BOLD}[BƯỚC 3] Tiến trình đóng gói ESP tại Router 1 (Gateway Chi nhánh A){Colors.RESET}")
    engine_r1 = ESPCryptoEngine(spi=CONFIG["SPI"], enc_key=CONFIG["AES_KEY"], auth_key=CONFIG["AUTH_KEY"])
    
    encapsulated_ip = engine_r1.encapsulate(
        original_ip_packet=original_ip,
        outer_src_ip=CONFIG["ROUTER1_WAN"],
        outer_dst_ip=CONFIG["ROUTER2_WAN"],
        next_header=4  # IPv4 Encapsulation
    )
    print(f"  + Bổ sung ESP Header:   SPI={hex(CONFIG['SPI'])}, Seq=1")
    print(f"  + Sinh ngẫu nhiên IV:   16 bytes AES Initialization Vector")
    print(f"  + Tính toán ESP Trailer: Thêm đệm (Padding) căn chỉnh bội số 16-byte, Next Header = 4")
    print(f"  + Mã hóa Payload:       AES-256-CBC")
    print(f"  + Ký số toàn vẹn ICV:   HMAC-SHA256 trên (ESP Header + IV + Ciphertext)")
    print(f"  + Thêm New IP Header:   Src={CONFIG['ROUTER1_WAN']}, Dst={CONFIG['ROUTER2_WAN']}, Proto=50 (ESP)")
    print(f"  + Kích thước gói sau mã hóa: {len(encapsulated_ip)} bytes (Tăng {len(encapsulated_ip) - len(original_ip)} bytes overhead)")
    print(f"{Colors.GREEN}  [✓] Hex Dump gói tin sau khi mã hóa ESP trên mạng Internet:{Colors.RESET}")
    print(format_hex(encapsulated_ip))
    print()
    time.sleep(1)

    # BƯỚC 4: KẺ TẤN CÔNG BẮT GÓI TRÊN MẠNG CÔNG CỘNG
    print(f"{Colors.RED}{Colors.BOLD}[BƯỚC 4] Góc nhìn của Kẻ nghe lén (Sniffer / Man-in-the-Middle) trên đường truyền WAN:{Colors.RESET}")
    print(f"  - Địa chỉ IP nhìn thấy được:  {CONFIG['ROUTER1_WAN']} ---> {CONFIG['ROUTER2_WAN']}")
    print(f"  - Giao thức nhận dạng:        Protocol 50 (ESP - Encapsulating Security Payload)")
    print(f"  - Dữ liệu ICMP gốc:           {Colors.RED}HOÀN TOÀN BỊ MÃ HÓA KHÔNG THỂ ĐỌC!{Colors.RESET}")
    print(f"  - IP mạng LAN gốc:            {Colors.RED}BỊ ẨN GIẤU 100% BÊN TRONG CIPHERTEXT!{Colors.RESET}")
    print()
    time.sleep(1)

    # BƯỚC 5: GIẢI MÃ TẠI ROUTER 2
    print(f"{Colors.BLUE}{Colors.BOLD}[BƯỚC 5] Router 2 (Gateway Chi nhánh B) nhận gói tin và giải mã:{Colors.RESET}")
    engine_r2 = ESPCryptoEngine(spi=CONFIG["SPI"], enc_key=CONFIG["AES_KEY"], auth_key=CONFIG["AUTH_KEY"])
    try:
        dec_result = engine_r2.decapsulate(encapsulated_ip)
        print(f"  + Tra cứu Inbound SA:  SPI={dec_result['spi']} -> {Colors.GREEN}Tìm thấy SA hợp lệ{Colors.RESET}")
        print(f"  + Kiểm tra Anti-Replay: Seq={dec_result['seq']} -> {Colors.GREEN}{dec_result['anti_replay_status']}{Colors.RESET}")
        print(f"  + Kiểm tra mã băm ICV: {dec_result['icv']} -> {Colors.GREEN}Chính xác (Toàn vẹn tuyệt đối){Colors.RESET}")
        print(f"  + Giải mã AES-256-CBC: Thành công! Pad Length loại bỏ = {dec_result['pad_len']} bytes")
        print(f"  + Bóc tách New IP Header: Khôi phục gói tin IP nội bộ:")
        
        orig_info = dec_result["original_ip_info"]
        print(f"    - IP nguồn: {orig_info['src_ip']} (PC-1)")
        print(f"    - IP đích:   {orig_info['dst_ip']} (PC-2)")
        print(f"    - Protocol: {orig_info['protocol']} (ICMP)")
        
        icmp_info = PacketBuilder.parse_icmp(orig_info["payload"])
        print(f"    - Nội dung ICMP phục hồi: '{icmp_info['payload'].decode()}'")
        print(f"{Colors.GREEN}{Colors.BOLD}  ===> [KẾT LUẬN] CHU TRÌNH BẢO MẬT IPSEC THÀNH CÔNG VÀ CHÍNH XÁC 100%!{Colors.RESET}\n")
    except Exception as e:
        print(f"{Colors.RED}[!] Lỗi giải mã: {e}{Colors.RESET}\n")

def demo_export_pcap():
    """Kịch bản 2: Bắn chuỗi ICMP Ping và xuất file PCAP chuẩn cho Wireshark."""
    print(f"\n{Colors.HEADER}{Colors.BOLD}--- [KỊCH BẢN 2: BẮN LUỒNG ICMP PING VÀ XUẤT FILE WIRESHARK PCAP] ---{Colors.RESET}\n")
    
    pcap_filename = os.path.join(os.path.dirname(__file__), "ipsec_demo_traffic.pcap")
    pcap = PCAPWriter(pcap_filename)
    
    engine_r1 = ESPCryptoEngine(spi=CONFIG["SPI"], enc_key=CONFIG["AES_KEY"], auth_key=CONFIG["AUTH_KEY"])
    engine_r2 = ESPCryptoEngine(spi=CONFIG["SPI"], enc_key=CONFIG["AES_KEY"], auth_key=CONFIG["AUTH_KEY"])
    
    print(f"[*] Đang khởi tạo luồng dữ liệu truyền dẫn gồm 2 giai đoạn:")
    print(f"    1. Gói tin ICMP Clear-text (Trước khi bật IPSec)")
    print(f"    2. Gói tin ESP Encapsulated (Sau khi bật IPSec)")
    print()

    # Tạo 2 gói tin ICMP rõ ràng (Chưa bật IPSec)
    for seq in range(1, 3):
        msg = f"UNENCRYPTED_PING_MESSAGE_SEQ_{seq}".encode()
        icmp_pkt = PacketBuilder.build_icmp_echo(seq=seq, payload=msg)
        ip_plain = PacketBuilder.build_ipv4_packet(CONFIG["LAN_A_HOST"], CONFIG["LAN_B_HOST"], 1, icmp_pkt)
        pcap.add_packet(ip_plain)
        print(f"  [Gói #{len(pcap.packets)}] Đã thêm ICMP Plain-text Seq={seq} (Lộ thông tin nội dung)")

    # Tạo 5 gói tin ICMP được bọc mã hóa ESP (Đã bật IPSec)
    for seq in range(1, 6):
        msg = f"ENCRYPTED_CONFIDENTIAL_ICMP_DATA_SEQ_{seq}".encode()
        icmp_pkt = PacketBuilder.build_icmp_echo(seq=seq, payload=msg)
        ip_orig = PacketBuilder.build_ipv4_packet(CONFIG["LAN_A_HOST"], CONFIG["LAN_B_HOST"], 1, icmp_pkt)
        
        # Mã hóa sang ESP
        ip_esp = engine_r1.encapsulate(ip_orig, CONFIG["ROUTER1_WAN"], CONFIG["ROUTER2_WAN"])
        pcap.add_packet(ip_esp)
        print(f"  [Gói #{len(pcap.packets)}] Đã thêm ESP (Proto 50) Encapsulated ICMP Seq={seq} (Bảo mật AES-256)")

    # Ghi file
    pcap.write()
    print(f"\n{Colors.GREEN}{Colors.BOLD}[✓] ĐÃ XUẤT FILE PCAP THÀNH CÔNG TẠI:{Colors.RESET}")
    print(f"    {os.path.abspath(pcap_filename)}")
    print(f"{Colors.YELLOW}[*] Bạn có thể mở trực tiếp file này bằng Wireshark để phân tích chi tiết gói tin ESP và ICMP!{Colors.RESET}\n")

def demo_test_anti_replay():
    """Kịch bản 3: Thử nghiệm phòng chống tấn công Replay Attack."""
    print(f"\n{Colors.HEADER}{Colors.BOLD}--- [KỊCH BẢN 3: THỰC NGHIỆM PHÒNG CHỐNG TẤN CÔNG PHÁT LẠI (REPLAY ATTACK)] ---{Colors.RESET}\n")
    engine = ESPCryptoEngine(spi=CONFIG["SPI"], enc_key=CONFIG["AES_KEY"], auth_key=CONFIG["AUTH_KEY"])
    
    # Tạo 1 gói tin hợp lệ
    icmp_pkt = PacketBuilder.build_icmp_echo(seq=1, payload=b"TRANSFER_MONEY_$1,000,000")
    ip_orig = PacketBuilder.build_ipv4_packet(CONFIG["LAN_A_HOST"], CONFIG["LAN_B_HOST"], 1, icmp_pkt)
    
    print("[1] Router 1 gửi gói tin ESP hợp lệ (Seq=1)...")
    esp_packet = engine.encapsulate(ip_orig, CONFIG["ROUTER1_WAN"], CONFIG["ROUTER2_WAN"])
    
    print("[2] Router 2 nhận và xử lý gói tin lần đầu tiên:")
    res = engine.decapsulate(esp_packet)
    print(f"    {Colors.GREEN}[✓] Kết quả: HỢP LỆ! Dữ liệu được chấp nhận và giải mã thành công.{Colors.RESET}")
    print()

    print(f"{Colors.RED}[3] Kẻ tấn công Man-in-the-Middle bắt gói tin này và cố tình PHÁT LẠI (REPLAY) lần thứ 2:{Colors.RESET}")
    try:
        engine.decapsulate(esp_packet)
        print(f"{Colors.RED}[X] LỖI AN NINH: Gói tin bị phát lại nhưng vẫn được chấp nhận!{Colors.RESET}")
    except ValueError as err:
        print(f"    {Colors.GREEN}{Colors.BOLD}[✓] CƠ CHẾ PHÒNG VỆ KÍCH HOẠT:{Colors.RESET} {err}")
        print(f"    ===> {Colors.GREEN}Gói tin phát lại bị HỦY BỎ (DROP) ngay lập tức tại tầng Anti-Replay!{Colors.RESET}\n")

def demo_test_integrity_attack():
    """Kịch bản 4: Thử nghiệm phòng chống tấn công can thiệp sửa đổi gói tin (Data Tampering)."""
    print(f"\n{Colors.HEADER}{Colors.BOLD}--- [KỊCH BẢN 4: THỰC NGHIỆM PHÒNG CHỐNG TẤN CÔNG SỬA ĐỔI GÓI TIN (DATA TAMPERING)] ---{Colors.RESET}\n")
    engine = ESPCryptoEngine(spi=CONFIG["SPI"], enc_key=CONFIG["AES_KEY"], auth_key=CONFIG["AUTH_KEY"])
    
    icmp_pkt = PacketBuilder.build_icmp_echo(seq=2, payload=b"ORIGINAL_APPROVED_COMMAND")
    ip_orig = PacketBuilder.build_ipv4_packet(CONFIG["LAN_A_HOST"], CONFIG["LAN_B_HOST"], 1, icmp_pkt)
    
    print("[1] Router 1 đóng gói gói tin ESP hợp lệ...")
    esp_packet = bytearray(engine.encapsulate(ip_orig, CONFIG["ROUTER1_WAN"], CONFIG["ROUTER2_WAN"]))
    
    print(f"{Colors.RED}[2] Kẻ tấn công sửa đổi 1 byte trong Ciphertext trên đường truyền (Tampering 1 bit)...{Colors.RESET}")
    # Đổi byte ở vị trí 35 (nằm trong khối dữ liệu mã hóa)
    esp_packet[35] = esp_packet[35] ^ 0xFF

    print("[3] Router 2 nhận gói tin bị sửa đổi và kiểm tra tính toàn vẹn:")
    try:
        engine.decapsulate(bytes(esp_packet))
        print(f"{Colors.RED}[X] LỖI: Gói tin bị can thiệp nhưng không phát hiện được!{Colors.RESET}")
    except ValueError as err:
        print(f"    {Colors.GREEN}{Colors.BOLD}[✓] CƠ CHẾ KIỂM TRA TOÀN VẸN KÍCH HOẠT:{Colors.RESET} {err}")
        print(f"    ===> {Colors.GREEN}Mã xác thực ICV (HMAC-SHA256) không khớp! Gói tin lập tức bị HỦY BỎ (DROP)!{Colors.RESET}\n")

def demo_test_unprotected_traffic():
    """Kịch bản 5: Thử nghiệm lưu lượng KHÔNG thuộc diện bảo vệ của IPsec (Interesting Traffic vs Unprotected Traffic)."""
    print(f"\n{Colors.HEADER}{Colors.BOLD}--- [KỊCH BẢN 5: THỬ NGHIỆM LƯU LƯỢNG KHÔNG ĐƯỢC CẤU HÌNH BẢO VỆ IPSEC] ---{Colors.RESET}\n")
    print(f"{Colors.YELLOW}[*] NGUYÊN TẮC CỐT LÕI (2026): IPsec bảo vệ mọi giao thức IP (ICMP, DNS, TCP, UDP),{Colors.RESET}")
    print(f"{Colors.YELLOW}    nhưng CHỈ KHI lưu lượng khớp với chính sách ACL/SPD ('Interesting Traffic').{Colors.RESET}")
    print(f"{Colors.YELLOW}    Nếu không khớp với dải mạng được định nghĩa, gói tin sẽ KHÔNG được bảo vệ!{Colors.RESET}\n")
    time.sleep(0.8)

    print(f"[1] Máy trạm PC-1 (192.168.1.100) gửi gói tin DNS Query (hoặc ICMP) tới máy chủ 8.8.8.8...")
    dns_payload = b"\xaa\xbb\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
    udp_dns = PacketBuilder.build_ipv4_packet("192.168.1.100", "8.8.8.8", 17, dns_payload)
    
    print(f"[2] Router 1 kiểm tra Cơ sở dữ liệu chính sách bảo mật (SPD / Crypto ACL):")
    print(f"    - Chính sách IPsec hiện tại: Permit 192.168.1.0/24 <---> 192.168.2.0/24")
    print(f"    - Gói tin hướng tới đích:   8.8.8.8 (Ngoài phạm vi VPN)")
    print(f"    {Colors.RED}===> KẾT QUẢ: KHÔNG KHỚP (Unmatched Selector / Not Interesting Traffic)!{Colors.RESET}\n")
    time.sleep(0.8)

    print(f"[3] Xử lý của Router 1:")
    print(f"    {Colors.YELLOW}[!] HÀNH ĐỘNG: BYPASS IPSEC! Gói tin không đưa vào kênh đóng gói ESP.{Colors.RESET}")
    print(f"    {Colors.RED}[!] Toàn bộ gói tin truyền qua mạng WAN ở dạng VĂN BẢN RÕ (CLEAR-TEXT)!{Colors.RESET}")
    print(f"    - Kẻ nghe lén (Sniffer) trên đường truyền WAN bắt được toàn bộ IP thật và nội dung:")
    print(format_hex(udp_dns))
    print(f"\n{Colors.GREEN}{Colors.BOLD}===> [KẾT LUẬN] Minh chứng: Dữ liệu chỉ được mã hóa khi cấu hình chính sách IPsec bao phủ!{Colors.RESET}\n")

def open_web_dashboard():
    """Mở giao diện Web Dashboard mô phỏng trong trình duyệt."""
    html_path = os.path.join(os.path.dirname(__file__), "web_dashboard.html")
    if os.path.exists(html_path):
        print(f"[*] Đang mở Dashboard trực quan hóa tại trình duyệt: {html_path}")
        webbrowser.open(f"file://{os.path.abspath(html_path)}")
    else:
        print(f"[!] Chưa tìm thấy file web_dashboard.html")

def main_menu():
    """Menu tương tác chính."""
    while True:
        print_banner()
        print(f"{Colors.BOLD}VUI LÒNG CHỌN CHỨC NĂNG THỰC NGHIỆM:{Colors.RESET}")
        print("  [1] Chạy toàn bộ chu trình Đóng gói & Giải mã IPSec chi tiết (Step-by-step)")
        print("  [2] Bắn luồng ICMP Ping & Xuất file Wireshark PCAP (.pcap)")
        print("  [3] Thử nghiệm tấn công phát lại gói tin (Anti-Replay Attack)")
        print("  [4] Thử nghiệm tấn công can thiệp sửa đổi gói tin (Data Tampering Attack)")
        print("  [5] Thử nghiệm lưu lượng KHÔNG được cấu hình bảo vệ (Unprotected DNS/ICMP Traffic)")
        print("  [6] Chạy tất cả kịch bản tự động từ A-Z")
        print("  [7] Mở giao diện Web Dashboard đồ họa tương tác (Browser GUI)")
        print("  [0] Thoát chương trình")
        print()
        
        choice = input(f"{Colors.CYAN}Nhập lựa chọn của bạn [0-7]: {Colors.RESET}").strip()
        if choice == '1':
            demo_lifecycle_step_by_step()
            input(f"\n{Colors.YELLOW}Nhấn Enter để tiếp tục...{Colors.RESET}")
        elif choice == '2':
            demo_export_pcap()
            input(f"\n{Colors.YELLOW}Nhấn Enter để tiếp tục...{Colors.RESET}")
        elif choice == '3':
            demo_test_anti_replay()
            input(f"\n{Colors.YELLOW}Nhấn Enter để tiếp tục...{Colors.RESET}")
        elif choice == '4':
            demo_test_integrity_attack()
            input(f"\n{Colors.YELLOW}Nhấn Enter để tiếp tục...{Colors.RESET}")
        elif choice == '5':
            demo_test_unprotected_traffic()
            input(f"\n{Colors.YELLOW}Nhấn Enter để tiếp tục...{Colors.RESET}")
        elif choice == '6':
            demo_lifecycle_step_by_step()
            demo_export_pcap()
            demo_test_anti_replay()
            demo_test_integrity_attack()
            demo_test_unprotected_traffic()
            input(f"\n{Colors.YELLOW}Nhấn Enter để tiếp tục...{Colors.RESET}")
        elif choice == '7':
            open_web_dashboard()
            time.sleep(1)
        elif choice == '0':
            print(f"\n{Colors.GREEN}[*] Cảm ơn bạn đã sử dụng chương trình IPSec Demonstration Suite! Tạm biệt.{Colors.RESET}")
            sys.exit(0)
        else:
            print(f"{Colors.RED}[!] Lựa chọn không hợp lệ, vui lòng chọn lại!{Colors.RESET}")
            time.sleep(1)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Chương trình chạy Demo Giao thức bảo mật IPSec")
    parser.add_argument("--auto", action="store_true", help="Chạy tự động tất cả các kịch bản không cần bấm phím")
    parser.add_argument("--pcap", action="store_true", help="Chỉ xuất file PCAP cho Wireshark rồi thoát")
    args = parser.parse_args()

    if args.auto:
        print_banner()
        demo_lifecycle_step_by_step()
        demo_export_pcap()
        demo_test_anti_replay()
        demo_test_integrity_attack()
        demo_test_unprotected_traffic()
    elif args.pcap:
        demo_export_pcap()
    else:
        main_menu()
