# My Personal Auth Server

Server FastAPI cá nhân thay thế `workspace.navtools.vn` để mở khoá NAVTools.

## Cài & chạy local

```
pip install -r requirements.txt
python main.py
```

Mở trình duyệt: http://127.0.0.1:8899/health → thấy JSON là OK.

Lần đầu chạy sẽ tự tạo user `admin` / `admin` trong `users.json`.

## Quản lý user

```
python manage_users.py list
python manage_users.py add tuan 123456 tuan@email.com
python manage_users.py passwd admin matkhau-moi
python manage_users.py extend tuan 30          # +30 ngày
python manage_users.py disable tuan
python manage_users.py delete tuan
python manage_users.py reset_machine tuan
```

## Biến môi trường

Xem `.env.example`. 4 biến quan trọng:

| Biến | Bắt buộc đổi khi deploy? | Mặc định |
|---|---|---|
| `AUTH_SERVER_API_KEY` | Nên đổi | `fake-key-bypass-2024` |
| `AUTH_SERVER_JWT_SECRET` | **BẮT BUỘC** | `change-me-in-production` |
| `AUTH_SERVER_JWT_EXPIRY_HOURS` | không | `168` (7 ngày) |
| `AUTH_SERVER_BIND_MACHINE` | không | `false` |

`AUTH_SERVER_API_KEY` phải khớp `NAVTOOLS_CLIENT_API_KEY` đặt trong file `.bat` chạy NAVTools.

## API (NAVTools cần)

| Method | Path | Headers | Body |
|---|---|---|---|
| POST | `/api/v1/auth/login` | `x-api-key` | `{username,password,machine_id}` |
| POST | `/api/v1/auth/register` | `x-api-key` | `{username,password,email,machine_id}` |
| GET  | `/api/v1/auth/me` | `x-api-key`, `Authorization: Bearer <jwt>` | — |
| POST | `/api/v1/auth/heartbeat` | `x-api-key`, `Authorization: Bearer <jwt>` | `{machine_id}` |

Lỗi trả về dạng `{"detail": "<CODE>"}`. Code: `USER_NOT_FOUND`, `WRONG_PASSWORD`, `ACCOUNT_DISABLED`, `ACCOUNT_EXPIRED`, `MACHINE_MISMATCH`, `USERNAME_EXISTS`, `INVALID_API_KEY`, `INVALID_TOKEN`.

## Deploy lên Render

Xem `../HUONG_DAN_DEPLOY_CLOUD.md`. Tóm tắt:

1. Push thư mục này lên GitHub (nhớ giữ `.gitignore` để KHÔNG đẩy `users.json`)
2. Render → New Web Service → chọn repo → Free plan
3. Đặt 2 biến môi trường: `AUTH_SERVER_API_KEY`, `AUTH_SERVER_JWT_SECRET`
4. Build: `pip install -r requirements.txt`
5. Start: `uvicorn main:app --host 0.0.0.0 --port $PORT`

⚠ Render free tier dùng disk ephemeral — `users.json` sẽ mất sau mỗi lần restart. Hai cách xử lý:
- Dùng "Persistent Disk" (trả phí)
- Hoặc tạo user qua biến môi trường khi khởi động (xem `ensure_default_user`)
