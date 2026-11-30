#!/usr/bin/env python3
"""Vẽ các hình cho báo cáo từ số liệu đo thật trong artifacts/benchmarks/*.json."""
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUT = os.path.join(ROOT, "artifacts", "figures")
os.makedirs(OUT, exist_ok=True)
e1 = json.load(open(os.path.join(ROOT, "artifacts", "benchmarks", "e1_crypto_throughput.json"), encoding="utf-8"))
M = e1["benchmark_matrix"]
SIZES = ["64", "128", "512", "1024", "1420", "9000"]
SUITES = [("aes-256-cbc-sha256", "AES-256-CBC + HMAC-SHA256", "#c0392b"),
          ("aes-256-gcm", "AES-256-GCM", "#16a085"),
          ("chacha20-poly1305", "ChaCha20-Poly1305", "#2c3e50")]
plt.rcParams["font.family"] = "DejaVu Sans"


def save(fig, name):
    fig.savefig(os.path.join(OUT, name), dpi=170, bbox_inches="tight")
    plt.close(fig)


# Hình: thông lượng
fig, ax = plt.subplots(figsize=(8, 4.2))
w = 0.26
for k, (key, label, col) in enumerate(SUITES):
    vals = [M[key][s]["throughput_mb_s"] for s in SIZES]
    bars = ax.bar([i + (k - 1) * w for i in range(6)], vals, w, label=label, color=col)
    for b, v in zip(bars, vals):
        if key == "aes-256-gcm":
            ax.text(b.get_x() + b.get_width() / 2, v * 1.08, f"{v:g}", ha="center", fontsize=7)
ax.set_yscale("log")
ax.set_xticks(range(6))
ax.set_xticklabels([s + " B" for s in SIZES])
ax.set_ylabel("Thông lượng (MB/s, thang log)")
ax.set_xlabel("Kích thước gói IP gốc")
ax.set_title("E1: thông lượng đóng gói ESP theo thuật toán")
ax.legend(fontsize=8)
ax.grid(axis="y", alpha=0.3)
save(fig, "fig_e1_throughput.png")

# Hình: độ trễ
fig, ax = plt.subplots(figsize=(8, 4.0))
for key, label, col in SUITES:
    ax.plot(SIZES, [M[key][s]["latency_us"] for s in SIZES], marker="o", label=label, color=col)
ax.set_ylabel("Độ trễ trung bình (µs/gói)")
ax.set_xlabel("Kích thước gói IP gốc (Bytes)")
ax.set_title("E1: độ trễ đóng gói trên mỗi gói tin")
ax.legend(fontsize=8)
ax.grid(alpha=0.3)
save(fig, "fig_e1_latency.png")

# Hình: overhead
ov = e1["overhead_comparison_bytes"]
labels = ["ESP Transport\nAES-GCM", "AH Tunnel\nSHA256", "ESP Tunnel\nAES-GCM", "ESP Tunnel\nCBC+SHA256", "ESP Tunnel NAT-T\nCBC+SHA256"]
vals = [ov["esp_transport_aes_gcm"], ov["ah_tunnel_sha256"], ov["esp_tunnel_aes_gcm"], ov["esp_tunnel_aes_cbc_sha256"], ov["esp_tunnel_natt_udp4500_cbc"]]
fig, ax = plt.subplots(figsize=(8, 3.8))
bars = ax.bar(labels, vals, color=["#16a085", "#8e44ad", "#16a085", "#c0392b", "#d35400"])
for b, v in zip(bars, vals):
    ax.text(b.get_x() + b.get_width() / 2, v + 1, f"+{v} B", ha="center", fontsize=9)
ax.set_ylabel("Byte tăng thêm trên mỗi gói")
ax.set_title("E1: chi phí overhead với gói IP gốc 1400 Bytes")
ax.set_ylim(0, max(vals) + 15)
save(fig, "fig_e1_overhead.png")

# Hình: cấu trúc gói ESP thật (132 byte)
segs = [("Outer IPv4\n20 B", 20, "#2980b9"), ("ESP Hdr\n8 B", 8, "#8e44ad"), ("Explicit IV\n8 B", 8, "#d35400"),
        ("Ciphertext 80 B\n(IP gốc 75 + Pad 3 + PadLen + NextHdr)", 80, "#16a085"), ("GCM Tag\n16 B", 16, "#c0392b")]
fig, ax = plt.subplots(figsize=(9, 2.2))
x = 0
for lab, n, col in segs:
    ax.add_patch(Rectangle((x, 0), n, 1, color=col, ec="white", lw=2))
    ax.text(x + n / 2, 0.5, lab, ha="center", va="center", color="white", fontsize=7.5 if n > 10 else 6.5)
    x += n
ax.set_xlim(0, x)
ax.set_ylim(0, 1.5)
ax.text(0, 1.2, "Gói ESP Tunnel + AES-256-GCM đo thực tế: 75 B → 132 B (+57 B)", fontsize=9)
ax.axis("off")
save(fig, "fig_esp_layout.png")

# Hình: kiến trúc 5 tầng
tiers = [("Tầng 5: Web Demo, frontend, scripts E1-E3, E2E", "#c0392b"),
         ("Tầng 4: pipeline/crypto_core (DH, prf+, ESP/AH, NAT-T, Anti-Replay, PCAP)", "#d35400"),
         ("Tầng 3: pipeline/daemons (ike_negotiator, esp_processor, rekey_reconciler, security_auditor)", "#16a085"),
         ("Tầng 2: backend (FastAPI, SQLAlchemy, Alembic, JWT/RBAC)", "#2980b9"),
         ("Tầng 1: infra (5 stack IaC + biên dịch cấu hình 5 hãng VPN)", "#2c3e50")]
fig, ax = plt.subplots(figsize=(9, 3.6))
for i, (t, c) in enumerate(tiers):
    ax.add_patch(FancyBboxPatch((0.2, i * 0.9 + 0.1), 9.6, 0.7, boxstyle="round,pad=0.02", fc=c, ec="none"))
    ax.text(5, i * 0.9 + 0.45, t, ha="center", va="center", color="white", fontsize=8.5)
ax.set_xlim(0, 10)
ax.set_ylim(0, 4.6)
ax.axis("off")
save(fig, "fig_architecture.png")

# Hình: cửa sổ trượt Anti-Replay (minh họa trạng thái sau khi nhận seq 1, 3, 5)
fig, ax = plt.subplots(figsize=(9, 2.6))
max_seq = 5
got = {5, 3, 1}
for i in range(12):
    seq = max_seq - i
    seen = seq in got
    ax.add_patch(Rectangle((i, 0), 0.92, 1, fc="#16a085" if seen else "#ecf0f1", ec="#7f8c8d"))
    ax.text(i + 0.46, 0.62, f"#{seq}" if seq > 0 else "-", ha="center", fontsize=8)
    ax.text(i + 0.46, 0.25, "1" if seen else "0", ha="center", fontsize=9, fontweight="bold")
ax.text(0, 1.35, "max_seq = 5 (lề phải)", fontsize=8)
ax.text(11.9, 1.35, "... tiếp tục tới lề trái, tổng cộng 64 ô", fontsize=8, ha="right")
ax.annotate("Nhận lại seq 3: bit đã bật → DROP_DUPLICATE_REPLAY", xy=(2.46, 0), xytext=(2.0, -0.7),
            arrowprops=dict(arrowstyle="->", color="#c0392b"), color="#c0392b", fontsize=8)
ax.set_xlim(-0.2, 12)
ax.set_ylim(-1, 1.7)
ax.axis("off")
save(fig, "fig_antireplay.png")
print("OK", os.listdir(OUT))

