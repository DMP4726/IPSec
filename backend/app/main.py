"""
===============================================================================
SECTUNNEL IPSEC CONTROL PLANE REST API (backend/app/main.py)
===============================================================================
Điểm vào FastAPI theo chuẩn SRS v1.1 mục 6.6.
Khởi tạo tự động schema SQLAlchemy và nạp dữ liệu mẫu (Seed Data) khi khởi chạy.
===============================================================================
"""

from __future__ import annotations

from contextlib import asynccontextmanager
import os
import pathlib

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse

from .db.seed import seed_default_data
from .db.session import get_engine
from .routers import topologies, tunnels


@asynccontextmanager
async def lifespan(app: FastAPI):
    engine = get_engine()
    from sqlalchemy.orm import Session

    with Session(engine) as db:
        seed_default_data(db)
    yield


app = FastAPI(
    title="SecTunnel IPSec Cryptographic & VPN Control Plane API",
    version="1.1.0",
    description=(
        "Hợp đồng REST API chuẩn SRS v1.1 mục 6.6 cho học phần Mật mã và An toàn thông tin: "
        "Quản lý Topology, SPD Policies (RFC 4301), Bắt tay IKEv2 (RFC 7296), Đóng gói/Giải mã "
        "ESP/AH/NAT-T (RFC 4303/4302/3948), Cửa sổ trượt Anti-Replay 64-bit, Xuất Wireshark PCAP "
        "và Trợ lý Kiểm toán An ninh (Ask the Security Advisor)."
    ),
    openapi_url="/api/openapi.json",
    docs_url="/api/docs",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(topologies.router, prefix="/api")
app.include_router(tunnels.router, prefix="/api")


@app.get("/healthz", include_in_schema=False)
def healthz() -> dict:
    return {"ok": True, "service": "sectunnel-ipsec-api", "version": "1.1.0"}


NO_CACHE_HEADERS = {
    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
    "Pragma": "no-cache",
    "Expires": "0",
}


@app.get("/", include_in_schema=False)
@app.get("/demo", include_in_schema=False)
def serve_web_demo():
    root_dir = pathlib.Path(__file__).resolve().parent.parent.parent
    demo_html = root_dir / "web_demo" / "index.html"
    if demo_html.exists():
        return FileResponse(str(demo_html), media_type="text/html; charset=utf-8", headers=NO_CACHE_HEADERS)
    return HTMLResponse("<h1>SecTunnel IPSec Web Demo đang khởi tạo...</h1>")


@app.get("/slides", include_in_schema=False)
def serve_uet_slides():
    root_dir = pathlib.Path(__file__).resolve().parent.parent.parent
    slides_html = root_dir / "web_demo" / "slides_uet.html"
    if slides_html.exists():
        return FileResponse(str(slides_html), media_type="text/html; charset=utf-8", headers=NO_CACHE_HEADERS)
    return HTMLResponse("<h1>Slide bảo vệ UET đang khởi tạo...</h1>")


