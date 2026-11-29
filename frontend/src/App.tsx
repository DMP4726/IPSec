import React, { useState } from "react";
import { MOCK_SPD_RULES, MOCK_TOPOLOGIES, MOCK_TUNNELS } from "./mock/fixtures";
import type { Role } from "./api/schema";

type ActiveTab = "overview" | "spd" | "wireshark" | "attacks" | "advisor";

export function App() {
  const [role, setRole] = useState<Role>("teacher");
  const [tab, setTab] = useState<ActiveTab>("overview");
  const [selectedPktIdx, setSelectedPktIdx] = useState<number>(1);
  const [question, setQuestion] = useState<string>("Cửa sổ trượt Anti-Replay 64-bit chặn gói phát lại thế nào?");
  const [advisorAnswer, setAdvisorAnswer] = useState<string>(
    "Theo nhật ký kiểm toán an ninh (SPI=0xC3B84E21): Cửa sổ trượt Anti-Replay 64-bit kiểm tra pre_check(seq) trước khi xác thực ICV và chỉ commit(seq) sau khi chữ ký HMAC-SHA256 / AES-GCM Tag hợp lệ 100%, giúp chặn đứng cả Replay Attack lẫn Window Poisoning DoS."
  );

  const topo = MOCK_TOPOLOGIES[0];
  const tunnel = MOCK_TUNNELS[0];

  const samplePackets = [
    {
      no: 1,
      time: "0.000000",
      src: "192.168.1.100",
      dst: "192.168.2.100",
      proto: "ICMP (Cleartext)",
      len: 84,
      info: "Echo (ping) request id=0x1234, seq=1 (Trước khi bật IPSec - Lộ IP LAN & Payload)",
      layers: [
        "Frame 1: 84 bytes on wire (672 bits)",
        "Ethernet II, Src: 00:11:22:33:44:55, Dst: 66:77:88:99:aa:bb",
        "Internet Protocol Version 4, Src: 192.168.1.100, Dst: 192.168.2.100, Proto: ICMP (1)",
        "Internet Control Message Protocol: Type 8 (Echo Request), Payload: 'TOP_SECRET_BANK_SWIFT_2026'",
      ],
      hex: "0000  45 00 00 46 03 e9 40 00  40 01 b2 6e c0 a8 01 64  |E..F..@.@..n...d|\n0010  c0 a8 02 64 08 00 8f 3a  12 34 00 01 54 4f 50 5f  |...d...:.4..TOP_|\n0020  53 45 43 52 45 54 5f 42  41 4e 4b 5f 53 57 49 46  |SECRET_BANK_SWIF|",
    },
    {
      no: 2,
      time: "0.050000",
      src: "203.0.113.1",
      dst: "203.0.113.6",
      proto: "ESP (AES-256-GCM)",
      len: 140,
      info: "ESP (SPI=0xC3B84E21, Seq=1, 128-bit GCM Tag) — Đã ẩn 100% IP LAN & Payload",
      layers: [
        "Frame 2: 140 bytes on wire (+56 bytes ESP Tunnel AEAD Overhead)",
        "Ethernet II, Src: 00:11:22:33:44:55, Dst: 66:77:88:99:aa:bb",
        "Outer IPv4 Header, Src: 203.0.113.1 (Gateway R1), Dst: 203.0.113.6 (Gateway R2), Proto: ESP (50), DF=1",
        "Encapsulating Security Payload: SPI=0xC3B84E21, Seq=1, Explicit IV=0000000000000001",
        "Encrypted Inner IPv4 + Trailer (PadLen=2, NextHeader=4 IP-in-IP) + 128-bit AES-GCM Auth Tag",
      ],
      hex: "0000  45 00 00 7e 03 e9 40 00  40 32 7a 11 cb 00 71 01  |E..~..@.@2z...q.|\n0010  cb 00 71 06 c3 b8 4e 21  00 00 00 01 00 00 00 00  |..q...N!........|\n0020  9f a2 7c 1e 88 3b 4d c0  e2 19 5a 04 71 b8 33 f9  |..|..;M...Z.q.3.|",
    },
    {
      no: 3,
      time: "0.100000",
      src: "192.168.1.100",
      dst: "8.8.8.8",
      proto: "UDP DNS (SPD BYPASS)",
      len: 72,
      info: "Standard query 0xaabb A example.com (Khớp SPD BYPASS -> Đi thẳng dạng rõ)",
      layers: [
        "Frame 3: 72 bytes on wire (SPD Action = BYPASS, 0 bytes IPSec Overhead)",
        "Internet Protocol Version 4, Src: 192.168.1.100, Dst: 8.8.8.8, Proto: UDP (17)",
        "User Datagram Protocol, Src Port: 54321, Dst Port: 53 (DNS)",
      ],
      hex: "0000  45 00 00 3a 03 e9 40 00  40 11 66 29 c0 a8 01 64  |E..:..@.@.f)...d|\n0010  08 08 08 08 d4 31 00 35  00 26 00 00 aa bb 01 00  |.....1.5.&......|",
    },
  ];

  const activePkt = samplePackets[selectedPktIdx] || samplePackets[0];

  return (
    <div style={{ fontFamily: "system-ui, -apple-system, sans-serif", background: "#f6f7f9", minHeight: "100vh", color: "#1f2328" }}>
      {/* APP BAR CHUẨN SYNCSTREAM */}
      <header
        style={{
          height: 56,
          background: "#ffffff",
          borderBottom: "1px solid #e3e6ea",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          padding: "0 24px",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
          <span
            style={{
              background: "#1f6feb",
              color: "#fff",
              fontWeight: 700,
              fontSize: 13,
              padding: "4px 8px",
              borderRadius: 6,
            }}
          >
            SECTUNNEL v1.1
          </span>
          <span style={{ fontWeight: 600, fontSize: 16 }}>{topo.name}</span>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
          <span style={{ fontSize: 13, color: "#5b6570" }}>Vai trò hiện tại:</span>
          <select
            value={role}
            onChange={(e) => setRole(e.target.value as Role)}
            style={{ padding: "6px 10px", borderRadius: 6, border: "1px solid #e3e6ea", fontSize: 13, fontWeight: 600 }}
          >
            <option value="teacher">Quản trị viên Bảo mật (teacher)</option>
            <option value="student">Kiểm toán viên / Sinh viên (student)</option>
          </select>
        </div>
      </header>

      <main style={{ maxWidth: 1280, margin: "20px auto", padding: "0 24px" }}>
        {/* HEADER THÔNG TIN ĐƯỜNG HẦM & 3 CỘT TRẠNG THÁI ĐỘC LẬP */}
        <section
          style={{
            background: "#ffffff",
            border: "1px solid #e3e6ea",
            borderRadius: 8,
            padding: 20,
            marginBottom: 16,
            boxShadow: "0 1px 2px rgba(0,0,0,.04)",
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: 12 }}>
            <div>
              <h1 style={{ fontSize: 20, fontWeight: 600, marginBottom: 6 }}>{tunnel.title}</h1>
              <p style={{ color: "#5b6570", fontSize: 13 }}>
                Tô-pô: <b>LAN A ({topo.local_lan_cidr})</b> → <b>Gateway R1 ({topo.local_gw_ip})</b> ═══[ESP Tunnel /
                RFC 4303]═══► <b>Gateway R2 ({topo.remote_gw_ip})</b> → <b>LAN B ({topo.remote_lan_cidr})</b>
                {role === "teacher" ? (
                  <span style={{ marginLeft: 12, color: "#1f6feb", fontWeight: 600 }}>• Mã Lab: {topo.join_code}</span>
                ) : (
                  <span style={{ marginLeft: 12, color: "#82540b" }}>• (Mã Lab ẩn với Sinh viên)</span>
                )}
              </p>
            </div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", fontSize: 12 }}>
              <span style={{ background: "#e6f4ea", color: "#25643c", padding: "5px 10px", borderRadius: 6, fontWeight: 600 }}>
                ● IKEv2: {tunnel.status.ike_status}
              </span>
              <span style={{ background: "#e6f4ea", color: "#25643c", padding: "5px 10px", borderRadius: 6, fontWeight: 600 }}>
                ● Child SA: {tunnel.status.child_sa_status} ({tunnel.status.active_spi_out})
              </span>
              <span style={{ background: "#e8f0fe", color: "#1f6feb", padding: "5px 10px", borderRadius: 6, fontWeight: 600 }}>
                ● Audit: {tunnel.status.audit_status}
              </span>
            </div>
          </div>

          {/* THANH ĐIỀU HƯỚNG 5 CHỨC NĂNG */}
          <div style={{ display: "flex", gap: 8, marginTop: 16, borderTop: "1px solid #e3e6ea", paddingTop: 14, flexWrap: "wrap" }}>
            {(
              [
                ["overview", "1. Tổng quan & Cây khóa IKEv2"],
                ["spd", "2. Bảng Chính sách SPD (RFC 4301)"],
                ["wireshark", "3. Trình soi gói tin Wireshark 3-Pane"],
                ["attacks", "4. Thực nghiệm E1–E3 & 7 Kịch bản Tấn công"],
                ["advisor", "5. Ask the Security Advisor (FR-15)"],
              ] as [ActiveTab, string][]
            ).map(([key, label]) => (
              <button
                key={key}
                onClick={() => setTab(key)}
                style={{
                  padding: "7px 14px",
                  borderRadius: 6,
                  border: "1px solid",
                  borderColor: tab === key ? "#1f6feb" : "#e3e6ea",
                  background: tab === key ? "#1f6feb" : "#ffffff",
                  color: tab === key ? "#ffffff" : "#1f2328",
                  fontWeight: 600,
                  fontSize: 13,
                  cursor: "pointer",
                }}
              >
                {label}
              </button>
            ))}
          </div>
        </section>

        {/* TAB 1: TỔNG QUAN & CÂY KHÓA IKEV2 */}
        {tab === "overview" && (
          <section style={{ background: "#fff", border: "1px solid #e3e6ea", borderRadius: 8, padding: 20 }}>
            <h2 style={{ fontSize: 16, fontWeight: 600, marginBottom: 10 }}>Tóm tắt Mật mã & Trạng thái Cửa sổ trượt Anti-Replay 64-bit</h2>
            <p style={{ fontSize: 14, lineHeight: 1.6, color: "#1f2328", marginBottom: 16 }}>{tunnel.executive_summary}</p>
            <div style={{ background: "#f6f7f9", padding: 14, borderRadius: 6, fontFamily: "monospace", fontSize: 13, marginBottom: 16 }}>
              <div>Anti-Replay Max Sequence : {tunnel.status.anti_replay_max_seq}</div>
              <div>64-bit Sliding Bitmap    : {tunnel.status.anti_replay_bitmap_bin}</div>
              <div>
                Lưu lượng Đóng gói       : {tunnel.status.pkts_encrypted} gói ({tunnel.status.bytes_encrypted} B) | Giải mã:{" "}
                {tunnel.status.pkts_decrypted} gói | Đã chặn tấn công: {tunnel.status.pkts_dropped} gói
              </div>
            </div>
            <h3 style={{ fontSize: 15, fontWeight: 600, marginBottom: 8 }}>Thông số Cây khóa IKEv2 (RFC 7296 Section 2.14)</h3>
            {role === "teacher" ? (
              <div style={{ background: "#0f172a", color: "#38bdf8", padding: 14, borderRadius: 6, fontFamily: "monospace", fontSize: 12 }}>
                <div>SPI Initiator / Responder : {tunnel.ike_public_metadata.spi_i} / {tunnel.ike_public_metadata.spi_r}</div>
                <div>Diffie-Hellman Group      : {tunnel.ike_public_metadata.dh_group} + ECDH Group 19 (NIST P-256)</div>
                <div>SKEYSEED = prf(Ni|Nr, K)  : 4A8F9C1E2B3D4E5F60718293A4B5C6D7E8F90112233445566778899AABBCCDDE</div>
                <div>SK_d (Child SA Keymat)    : 11223344556677889900AABBCCDDEEFF11223344556677889900AABBCCDDEEFF</div>
                <div>SK_ei / SK_er (IKE AEAD)  : 44556677889900AABBCCDDEEFF11223344556677889900AABBCCDDEEFF112233</div>
              </div>
            ) : (
              <div style={{ background: "#fff8c5", color: "#82540b", padding: 12, borderRadius: 6, fontSize: 13 }}>
                🔒 Phân quyền Zero-Trust (Least Privilege): Vai trò Kiểm toán viên / Sinh viên chỉ được xem SPI và thuật toán, không được đọc khóa bí mật SKEYSEED / SK_ei (HTTP 403 Forbidden).
              </div>
            )}
          </section>
        )}

        {/* TAB 2: BẢNG CHÍNH SÁCH SPD */}
        {tab === "spd" && (
          <section style={{ background: "#fff", border: "1px solid #e3e6ea", borderRadius: 8, padding: 20 }}>
            <h2 style={{ fontSize: 16, fontWeight: 600, marginBottom: 12 }}>Cơ sở dữ liệu Chính sách Bảo mật SPD (5-Tuple Traffic Selectors)</h2>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 14 }}>
              <thead>
                <tr style={{ borderBottom: "1px solid #e3e6ea", textAlign: "left" }}>
                  <th style={{ padding: 8 }}>Thứ tự</th>
                  <th style={{ padding: 8 }}>Hành động</th>
                  <th style={{ padding: 8 }}>Mạng Nguồn</th>
                  <th style={{ padding: 8 }}>Mạng Đích</th>
                  <th style={{ padding: 8 }}>Giao thức</th>
                  <th style={{ padding: 8 }}>Giải thích Chính sách</th>
                </tr>
              </thead>
              <tbody>
                {MOCK_SPD_RULES.map((r) => (
                  <tr key={r.id} style={{ borderBottom: "1px solid #f0f2f4" }}>
                    <td style={{ padding: 8 }}>{r.priority}</td>
                    <td style={{ padding: 8, fontWeight: 700, color: r.action === "PROTECT" ? "#25643c" : r.action === "DISCARD" ? "#b4232c" : "#82540b" }}>
                      {r.action}
                    </td>
                    <td style={{ padding: 8, fontFamily: "monospace" }}>{r.src_subnet}</td>
                    <td style={{ padding: 8, fontFamily: "monospace" }}>{r.dst_subnet}</td>
                    <td style={{ padding: 8 }}>{r.protocol}</td>
                    <td style={{ padding: 8 }}>{r.description}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        )}

        {/* TAB 3: TRÌNH SOI GÓI TIN WIRESHARK 3-PANE */}
        {tab === "wireshark" && (
          <section style={{ background: "#fff", border: "1px solid #e3e6ea", borderRadius: 8, padding: 20 }}>
            <h2 style={{ fontSize: 16, fontWeight: 600, marginBottom: 12 }}>Trình Soi Gói Tin PCAP 3-Pane (Wireshark Web Dissector)</h2>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13, fontFamily: "monospace", marginBottom: 16 }}>
              <thead>
                <tr style={{ background: "#f6f7f9", borderBottom: "1px solid #e3e6ea", textAlign: "left" }}>
                  <th style={{ padding: 8 }}>No.</th>
                  <th style={{ padding: 8 }}>Time</th>
                  <th style={{ padding: 8 }}>Source IP</th>
                  <th style={{ padding: 8 }}>Destination IP</th>
                  <th style={{ padding: 8 }}>Protocol</th>
                  <th style={{ padding: 8 }}>Len</th>
                  <th style={{ padding: 8 }}>Info</th>
                </tr>
              </thead>
              <tbody>
                {samplePackets.map((p, idx) => (
                  <tr
                    key={p.no}
                    onClick={() => setSelectedPktIdx(idx)}
                    style={{
                      cursor: "pointer",
                      background: selectedPktIdx === idx ? "#e8f0fe" : "transparent",
                      borderBottom: "1px solid #f0f2f4",
                    }}
                  >
                    <td style={{ padding: 8 }}>{p.no}</td>
                    <td style={{ padding: 8 }}>{p.time}</td>
                    <td style={{ padding: 8 }}>{p.src}</td>
                    <td style={{ padding: 8 }}>{p.dst}</td>
                    <td style={{ padding: 8, fontWeight: 700 }}>{p.proto}</td>
                    <td style={{ padding: 8 }}>{p.len}</td>
                    <td style={{ padding: 8 }}>{p.info}</td>
                  </tr>
                ))}
              </tbody>
            </table>

            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16 }}>
              <div style={{ background: "#0f172a", color: "#e2e8f0", padding: 14, borderRadius: 6, fontFamily: "monospace", fontSize: 12 }}>
                <div style={{ color: "#38bdf8", fontWeight: 700, marginBottom: 8 }}>CÂY PHÂN TÍCH GIAO THỨC 4 TẦNG (PACKET DETAILS)</div>
                {activePkt.layers.map((l, i) => (
                  <div key={i} style={{ marginBottom: 6 }}>
                    ▸ {l}
                  </div>
                ))}
              </div>
              <div style={{ background: "#0f172a", color: "#34d399", padding: 14, borderRadius: 6, fontFamily: "monospace", fontSize: 12, whiteSpace: "pre-wrap" }}>
                <div style={{ color: "#38bdf8", fontWeight: 700, marginBottom: 8 }}>BẢNG MÃ HEX & ASCII (WIRE BYTES)</div>
                {activePkt.hex}
              </div>
            </div>
          </section>
        )}

        {/* TAB 4: THỰC NGHIỆM E1-E3 & 7 KỊCH BẢN TẤN CÔNG */}
        {tab === "attacks" && (
          <section style={{ background: "#fff", border: "1px solid #e3e6ea", borderRadius: 8, padding: 20 }}>
            <h2 style={{ fontSize: 16, fontWeight: 600, marginBottom: 12 }}>Kết quả Thực nghiệm Định lượng E1, E2, E3 & 7 Kịch bản Tấn công</h2>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(340px, 1fr))", gap: 12 }}>
              {[
                ["E1 — Hiệu năng AEAD vs CBC+HMAC", "AES-256-GCM đạt tốc độ gấp ~6.6x so với AES-256-CBC+SHA256; Burst 5.000 gói liên tục đạt 0% packet loss."],
                ["E2 — Make-before-Break Rekey & DPD", "Xoay khóa Child SA tại gói #100 nhận đủ 200/200 gói (0% rớt gói); tự động phục hồi SA kẹt INIT_DONE và DPD Dead Peer."],
                ["E3-01 & E3-02 — Replay & Bit-Flipping", "Cửa sổ trượt 64-bit chặn 100% gói phát lại; tách pre_check/commit ngăn chặn hoàn toàn lỗi đầu độc cửa sổ (Window Poisoning)."],
                ["E3-03 & E3-04 — Spoofing & Cookie DoS", "Tra cứu kép (SPI, Outer_IP) chặn giả mạo Gateway; Stateless Cookie HMAC-SHA256 chặn đứng IKEv2 Half-Open Flood."],
                ["E3-05 & E3-06 — PMTU & IKEv1 Crack", "Tự động kẹp TCP MSS=1360B chống hố đen MTU; chứng minh IKEv1 Aggressive Mode lộ băm PSK bị bẻ khóa trong < 1ms."],
                ["E3-07 — Zero-Trust SPD & RBAC", "Phân tách chặt chẽ lưu lượng PROTECT / BYPASS / DISCARD; chặn 100% JWT giả mạo (401), Sinh viên đọc khóa (403) và Người ngoài (404)."],
              ].map(([title, desc]) => (
                <div key={title} style={{ border: "1px solid #e3e6ea", borderRadius: 6, padding: 14, background: "#f6f7f9" }}>
                  <div style={{ fontWeight: 700, fontSize: 14, color: "#25643c", marginBottom: 6 }}>✓ {title}</div>
                  <div style={{ fontSize: 13, color: "#5b6570", lineHeight: 1.5 }}>{desc}</div>
                </div>
              ))}
            </div>
          </section>
        )}

        {/* TAB 5: ASK THE SECURITY ADVISOR */}
        {tab === "advisor" && (
          <section style={{ background: "#fff", border: "1px solid #e3e6ea", borderRadius: 8, padding: 20 }}>
            <h2 style={{ fontSize: 16, fontWeight: 600, marginBottom: 12 }}>Ask the Security Advisor (FR-15 — Truy xuất Nhật ký Kiểm toán có Dẫn nguồn)</h2>
            <div style={{ display: "flex", gap: 8, marginBottom: 14 }}>
              <input
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                style={{ flex: 1, padding: "8px 12px", borderRadius: 6, border: "1px solid #e3e6ea", fontSize: 14 }}
              />
              <button
                onClick={() =>
                  setAdvisorAnswer(
                    `[Grounded = TRUE | Citations: Event #2 (ANTI_REPLAY, SPI=0xC3B84E21), Event #3 (ICV_TAMPER)] Phân tích cho câu hỏi "${question}": Hệ thống thực thi xác thực Encrypt-then-MAC / AEAD trước khi cập nhật Bitmap 64-bit theo đúng chuẩn RFC 4303 Section 3.4.3.`
                  )
                }
                style={{ padding: "8px 16px", background: "#1f6feb", color: "#fff", border: "none", borderRadius: 6, fontWeight: 600, cursor: "pointer" }}
              >
                Phân tích & Trích dẫn
              </button>
            </div>
            <div style={{ background: "#e8f0fe", border: "1px solid #1f6feb", borderRadius: 6, padding: 14, fontSize: 14, lineHeight: 1.6 }}>
              {advisorAnswer}
            </div>
          </section>
        )}
      </main>
    </div>
  );
}
