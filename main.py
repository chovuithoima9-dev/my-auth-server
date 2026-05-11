"""
Auth Server Cá Nhân — phiên bản nâng cấp.

So với bản cũ:
  - Lưu user vào users.json (mật khẩu hash bằng PBKDF2)
  - Sinh JWT thật (HS256, có hạn), không phải chuỗi giả
  - Kiểm tra x-api-key header (chặn server bị dùng trộm khi URL lộ)
  - Trả đúng tier "PAYGATE_TIER_TWO" mà NAVTools nhận diện
  - Trả lỗi đúng định dạng {"detail": "<CODE>"} khớp api_auth.py của NAVTools
  - Log đẹp, có timestamp, đếm số request

Endpoint NAVTools cần:
  POST /api/v1/auth/login      body  {username,password,machine_id}
  POST /api/v1/auth/register   body  {username,password,email,machine_id}
  GET  /api/v1/auth/me         header Bearer JWT
  POST /api/v1/auth/heartbeat  body  {machine_id} + Bearer JWT
"""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import secrets
import sys
import time

# Đảm bảo console Windows in được emoji/dấu tiếng Việt (cp1252 → utf-8)
for _stream_name in ("stdout", "stderr"):
    _s = getattr(sys, _stream_name, None)
    if _s and hasattr(_s, "buffer") and getattr(_s, "encoding", "").lower() != "utf-8":
        try:
            setattr(sys, _stream_name, io.TextIOWrapper(_s.buffer, encoding="utf-8", line_buffering=True))
        except Exception:
            pass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse

# ============================================================
#  CẤU HÌNH (đọc từ biến môi trường, có giá trị mặc định an toàn)
# ============================================================
HERE = Path(__file__).resolve().parent
USERS_FILE = HERE / "users.json"

# x-api-key NAVTools gửi lên — phải khớp với NAVTOOLS_CLIENT_API_KEY trong .bat
EXPECTED_API_KEY = os.environ.get("AUTH_SERVER_API_KEY", "fake-key-bypass-2024")

# Khoá ký JWT — KHI DEPLOY CLOUD HÃY ĐẶT BIẾN MÔI TRƯỜNG NÀY
JWT_SECRET = os.environ.get("AUTH_SERVER_JWT_SECRET", "change-me-in-production")
JWT_ALGORITHM = "HS256"
JWT_EXPIRY_HOURS = int(os.environ.get("AUTH_SERVER_JWT_EXPIRY_HOURS", "168"))  # 7 ngày

# Có ràng buộc 1 tài khoản chỉ chạy trên 1 máy không?
# False = thoải mái dùng nhiều máy (cá nhân). True = chặt chẽ như backend gốc.
ENFORCE_MACHINE_BIND = os.environ.get("AUTH_SERVER_BIND_MACHINE", "false").lower() == "true"

# Tier mà NAVTools chấp nhận (xem AccountTier trong constants.py decompile)
DEFAULT_TIER = "PAYGATE_TIER_TWO"

PORT = int(os.environ.get("PORT", "8899"))


# ============================================================
#  STORAGE — users.json
# ============================================================
def _hash_password(password: str, salt: str | None = None) -> str:
    """PBKDF2-SHA256 100k vòng, lưu dạng salt$hash."""
    if salt is None:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000
    )
    return f"{salt}${digest.hex()}"


def _verify_password(password: str, stored: str) -> bool:
    try:
        salt, _ = stored.split("$", 1)
    except ValueError:
        return False
    return hmac.compare_digest(_hash_password(password, salt), stored)


def load_users() -> dict[str, dict[str, Any]]:
    if not USERS_FILE.exists():
        return {}
    try:
        return json.loads(USERS_FILE.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        print(f"⚠ users.json bị hỏng — bỏ qua, dùng kho rỗng")
        return {}


def save_users(users: dict[str, dict[str, Any]]) -> None:
    USERS_FILE.write_text(
        json.dumps(users, indent=2, ensure_ascii=False), encoding="utf-8"
    )


def ensure_default_user() -> None:
    """Tạo user admin/admin nếu users.json rỗng — để chạy ngay lần đầu."""
    users = load_users()
    if users:
        return
    users["admin"] = {
        "username": "admin",
        "password_hash": _hash_password("admin"),
        "email": "admin@local",
        "tier": DEFAULT_TIER,
        "is_active": True,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=3650)).isoformat(),
        "machine_id": None,
    }
    save_users(users)
    print("✓ Tạo user mặc định: admin / admin")


# ============================================================
#  JWT
# ============================================================
def make_token(username: str) -> str:
    payload = {
        "sub": username,
        "iat": int(time.time()),
        "exp": int(time.time()) + JWT_EXPIRY_HOURS * 3600,
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_token(token: str) -> str | None:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return payload.get("sub")
    except jwt.PyJWTError:
        return None


# ============================================================
#  FASTAPI APP
# ============================================================
app = FastAPI(title="My Personal Auth Server", version="2.0")


def err(code: str, status: int = 400) -> HTTPException:
    """Trả lỗi đúng format NAVTools mong đợi: {"detail": "<CODE>"}."""
    return HTTPException(status_code=status, detail=code)


async def check_api_key(x_api_key: str | None = Header(default=None)) -> None:
    if not EXPECTED_API_KEY:
        return  # nếu chưa set thì cho qua (dev mode)
    if x_api_key != EXPECTED_API_KEY:
        raise err("INVALID_API_KEY", status=401)


async def get_current_user(
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise err("INVALID_TOKEN", status=401)
    username = decode_token(authorization[7:])
    if not username:
        raise err("INVALID_TOKEN", status=401)
    users = load_users()
    user = users.get(username)
    if not user:
        raise err("USER_NOT_FOUND", status=401)
    if not user.get("is_active", True):
        raise err("ACCOUNT_DISABLED", status=403)
    return user


def _user_to_response(user: dict[str, Any], extra: dict[str, Any] | None = None) -> dict[str, Any]:
    body = {
        "username": user["username"],
        "email": user.get("email", ""),
        "is_active": user.get("is_active", True),
        "is_admin": user.get("is_admin", False),
        "machine_id": user.get("machine_id") or "",
        "tier": user.get("tier", DEFAULT_TIER),
        "expires_at": user.get("expires_at", ""),
        "created_at": user.get("created_at", ""),
    }
    if extra:
        body.update(extra)
    return body


# ============================================================
#  ENDPOINTS
# ============================================================
@app.post("/api/v1/auth/login", dependencies=[Depends(check_api_key)])
async def login(request: Request):
    body = await _read_body(request)
    username = (body.get("username") or "").strip()
    password = body.get("password") or ""
    machine_id = body.get("machine_id") or ""

    users = load_users()
    user = users.get(username)
    if not user:
        print(f"✗ LOGIN fail (no user): {username}")
        raise err("USER_NOT_FOUND", status=404)

    if not _verify_password(password, user.get("password_hash", "")):
        print(f"✗ LOGIN fail (wrong pass): {username}")
        raise err("WRONG_PASSWORD", status=401)

    if not user.get("is_active", True):
        raise err("ACCOUNT_DISABLED", status=403)

    expires_at = user.get("expires_at")
    if expires_at:
        try:
            if datetime.fromisoformat(expires_at) < datetime.now(timezone.utc):
                raise err("ACCOUNT_EXPIRED", status=403)
        except ValueError:
            pass

    if ENFORCE_MACHINE_BIND:
        bound = user.get("machine_id")
        if bound and bound != machine_id:
            raise err("MACHINE_MISMATCH", status=403)
        if not bound:
            user["machine_id"] = machine_id
            save_users(users)

    token = make_token(username)
    print(f"✓ LOGIN ok: {username}  (tier={user.get('tier')})")
    return _user_to_response(user, extra={"access_token": token, "token_type": "bearer"})


@app.post("/api/v1/auth/register", dependencies=[Depends(check_api_key)])
async def register(request: Request):
    body = await _read_body(request)
    username = (body.get("username") or "").strip()
    password = body.get("password") or ""
    email = body.get("email") or ""
    machine_id = body.get("machine_id") or ""

    if not username or not password:
        raise err("INVALID_INPUT", status=400)

    users = load_users()
    if username in users:
        raise err("USERNAME_EXISTS", status=409)

    now = datetime.now(timezone.utc)
    users[username] = {
        "username": username,
        "password_hash": _hash_password(password),
        "email": email,
        "tier": DEFAULT_TIER,
        "is_active": True,
        "created_at": now.isoformat(),
        "expires_at": (now + timedelta(days=30)).isoformat(),
        "machine_id": machine_id if ENFORCE_MACHINE_BIND else None,
    }
    save_users(users)
    print(f"✓ REGISTER: {username}")
    return {"message": "OK", "username": username}


@app.get("/api/v1/auth/me", dependencies=[Depends(check_api_key)])
async def me(user: dict[str, Any] = Depends(get_current_user)):
    return _user_to_response(user)


@app.post("/api/v1/auth/heartbeat", dependencies=[Depends(check_api_key)])
async def heartbeat(
    request: Request,
    user: dict[str, Any] = Depends(get_current_user),
):
    body = await _read_body(request)
    machine_id = body.get("machine_id") or ""

    if ENFORCE_MACHINE_BIND:
        bound = user.get("machine_id")
        if bound and bound != machine_id:
            raise err("MACHINE_MISMATCH", status=403)

    return {"status": "OK", "alive": True, "tier": user.get("tier", DEFAULT_TIER)}


@app.get("/")
async def root():
    return {
        "service": "My Personal Auth Server",
        "status": "ok",
        "endpoints": [
            "POST /api/v1/auth/login",
            "POST /api/v1/auth/register",
            "GET  /api/v1/auth/me",
            "POST /api/v1/auth/heartbeat",
        ],
    }


@app.get("/health")
async def health():
    return {"status": "ok", "users_count": len(load_users())}


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE"])
async def catch_all(path: str, request: Request):
    print(f"📡 {request.method} /{path} (không khớp endpoint nào)")
    return {"status": "ok"}


# ============================================================
#  HELPERS
# ============================================================
async def _read_body(request: Request) -> dict[str, Any]:
    """Đọc body bất kể là JSON hay form-urlencoded."""
    ct = request.headers.get("content-type", "")
    if "json" in ct:
        try:
            return await request.json()
        except Exception:
            return {}
    try:
        form = await request.form()
        return dict(form)
    except Exception:
        return {}


@app.exception_handler(HTTPException)
async def http_exc(_: Request, exc: HTTPException):
    """NAVTools đọc resp.json()['detail'] — giữ format này nguyên vẹn."""
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})


# ============================================================
#  CHẠY SERVER (chỉ khi gọi trực tiếp `python main.py`)
# ============================================================
if __name__ == "__main__":
    ensure_default_user()
    print("=" * 60)
    print("  🚀 My Personal Auth Server")
    print(f"  http://127.0.0.1:{PORT}")
    print(f"  users.json: {USERS_FILE}")
    print(f"  API key required: {'YES' if EXPECTED_API_KEY else 'NO (dev mode)'}")
    print(f"  JWT secret: {'CUSTOM' if JWT_SECRET != 'change-me-in-production' else '⚠ DEFAULT — đổi trước khi deploy!'}")
    print(f"  Bind 1 user / 1 máy: {ENFORCE_MACHINE_BIND}")
    print("=" * 60)
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=PORT)
else:
    # Khi cloud chạy bằng `uvicorn main:app` thì __main__ không được vào.
    ensure_default_user()
