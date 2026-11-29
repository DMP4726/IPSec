"""Xác thực người dùng (JWT Bearer Token & Debug Header) cho SecTunnel API."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import hmac
import json
from typing import Annotated

from fastapi import Depends, Header, HTTPException, status

from .db.config import get_settings
from .models import Role


@dataclasses.dataclass(frozen=True)
class UserClaims:
    id: str
    username: str
    role: Role


def create_signed_jwt(user_sub: str, role: str) -> str:
    """Tạo JWT HS256 chuẩn cho môi trường kiểm thử E2E/Production khi không bật DEBUG_AUTH."""
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=")
    payload = base64.urlsafe_b64encode(
        json.dumps({"sub": user_sub, "username": user_sub, "role": role}).encode()
    ).rstrip(b"=")
    signing_input = header + b"." + payload
    sig = base64.urlsafe_b64encode(
        hmac.new(get_settings().jwt_secret.encode(), signing_input, hashlib.sha256).digest()
    ).rstrip(b"=")
    return (signing_input + b"." + sig).decode()


def _verify_jwt(token: str) -> UserClaims:
    parts = token.split(".")
    if len(parts) != 3:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Token không đúng định dạng JWT")
    signing_input = f"{parts[0]}.{parts[1]}".encode()
    expected_sig = base64.urlsafe_b64encode(
        hmac.new(get_settings().jwt_secret.encode(), signing_input, hashlib.sha256).digest()
    ).rstrip(b"=").decode()

    if not hmac.compare_digest(parts[2], expected_sig):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Chữ ký JWT không hợp lệ hoặc đã bị giả mạo")

    pad = "=" * ((4 - len(parts[1]) % 4) % 4)
    data = json.loads(base64.urlsafe_b64decode(parts[1] + pad))
    role_str = data.get("role", "student")
    return UserClaims(
        id=str(data.get("sub", "student")),
        username=str(data.get("username", data.get("sub", "student"))),
        role=Role.TEACHER if role_str == "teacher" else Role.STUDENT,
    )


def get_current_user(
    authorization: Annotated[str | None, Header()] = None,
    x_debug_role: Annotated[str | None, Header()] = None,
    x_debug_user: Annotated[str | None, Header()] = None,
) -> UserClaims:
    settings = get_settings()

    if authorization:
        if not authorization.startswith("Bearer "):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Header Authorization phải bắt đầu bằng Bearer")
        return _verify_jwt(authorization[7:].strip())

    if settings.debug_auth and (x_debug_role or x_debug_user):
        role_val = Role.TEACHER if (x_debug_role or "").lower() == "teacher" else Role.STUDENT
        sub_val = x_debug_user or (role_val.value)
        return UserClaims(id=sub_val, username=sub_val, role=role_val)

    raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Thiếu thông tin xác thực (Yêu cầu Bearer Token)")


def require_teacher(user: Annotated[UserClaims, Depends(get_current_user)]) -> UserClaims:
    if user.role != Role.TEACHER:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Thao tác này chỉ dành cho Quản trị viên Bảo mật (teacher)")
    return user


CurrentUser = Annotated[UserClaims, Depends(get_current_user)]
Teacher = Annotated[UserClaims, Depends(require_teacher)]
