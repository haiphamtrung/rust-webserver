# 🦀 Rust Webserver

Webserver nhỏ gọn viết bằng [Rust](https://www.rust-lang.org/) + [axum](https://github.com/tokio-rs/axum) + [tokio](https://github.com/tokio-rs/tokio), kèm **API console** web (vanilla JS) để tương tác trực tiếp. JWT auth với refresh token rotation + logout/revoke, user & token store bền trong SQLite.

[![CI](https://github.com/haiphamtrung/rust-webserver/actions/workflows/ci.yml/badge.svg)](https://github.com/haiphamtrung/rust-webserver/actions/workflows/ci.yml)

## Tính năng

- JWT HS256: access + refresh token, rotation dùng 1 lần, logout thu hồi qua `jti`
- User + token store bền trong **SQLite** (Argon2 password hash), sống qua restart
- API console tại `/`: đăng nhập, hello/echo/refresh/logout, log tương tác
- Static files + SPA fallback; 404 JSON cho `/api/*` lạ
- An toàn concurrency: N request refresh song song cùng token chỉ 1 thắng
- 3 lớp test: 27 integration + 22 smoke + 24 E2E (Playwright)

## Chạy local

Yêu cầu: [rustup](https://rustup.rs/) (toolchain stable, đã pin trong `rust-toolchain.toml`).

```bash
# chạy dev (tự tạo data/app.db, seed user admin lần đầu)
cargo run

# build release + chạy
cargo build --release
JWT_SECRET="your-secret-at-least-16-chars" ./target/release/rust-webserver
```

Server mặc định chạy tại `http://localhost:3000` — mở trình duyệt vào đó là dùng được API console.

### Biến môi trường

| Env | Mặc định | Ý nghĩa |
|---|---|---|
| `PORT` | `3000` | Port bind |
| `JWT_SECRET` | dev secret + cảnh báo | Secret ký JWT (≥ 16 ký tự) — **bắt buộc đặt khi production** |
| `TOKEN_TTL_SECS` | `3600` | Thời hạn access token (giây) |
| `REFRESH_TTL_SECS` | `604800` | Thời hạn refresh token (giây) |
| `ADMIN_USER` / `ADMIN_PASS` | `admin` / `ChaoRust2024!` | User seed lần đầu (chỉ khi DB chưa có user) |
| `DATABASE_URL` | `data/app.db` | File SQLite (users + token store) |

## Docker

```bash
docker build -t rust-webserver .
docker run -p 3000:3000 -e JWT_SECRET="your-secret-at-least-16-chars" rust-webserver
```

Image multi-stage (build với `rust:1-slim`, chạy với `debian:slim`, non-root user).

## Endpoints

| Endpoint | Auth | Mô tả |
|---|---|---|
| `GET /` | — | API console (`public/index.html`) |
| `GET /health` | — | Health check: uptime + số request |
| `POST /api/login` | — | `{username, password}` → cặp token |
| `POST /api/auth/refresh` | — | `{refresh_token}` → cặp token mới (rotation: token dùng 1 lần) |
| `POST /api/auth/logout` | — | `{refresh_token}` → thu hồi token (`jti`) |
| `GET /api/hello` | 🔒 access token | Lời chào kèm username từ claims |
| `POST /api/echo` | 🔒 access token | Echo `{message}` + timestamp |

🔒 = cần header `Authorization: Bearer <access_token>`. Refresh token không dùng được ở route 🔒 và ngược lại (401 "sai loại token"). `/api/*` không khớp → 404 JSON.

### Ví dụ curl đầy đủ

```bash
BASE=http://localhost:3000

# 1. Health check
curl $BASE/health
# {"status":"ok","uptime_secs":42,"request_count":7}

# 2. Login — lấy cặp token
RESP=$(curl -s -X POST $BASE/api/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"ChaoRust2024!"}')
ACCESS=$(echo "$RESP"  | python3 -c 'import sys,json; print(json.load(sys.stdin)["access_token"])')
REFRESH=$(echo "$RESP" | python3 -c 'import sys,json; print(json.load(sys.stdin)["refresh_token"])')

# 2b. Login sai -> 401 {"error":"sai tên đăng nhập hoặc mật khẩu"}
curl -s -X POST $BASE/api/login -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"wrong"}'

# 3. Protected route với access token
curl $BASE/api/hello -H "Authorization: Bearer $ACCESS"
# {"message":"Xin chào admin từ Rust webserver!"}

# 3b. Không token / token rác -> 401
curl -s $BASE/api/hello
curl -s $BASE/api/hello -H "Authorization: Bearer fake.token.here"

# 4. Echo
curl -s -X POST $BASE/api/echo \
  -H "Authorization: Bearer $ACCESS" -H "Content-Type: application/json" \
  -d '{"message":"xin chào"}'
# {"echo":"xin chào","received_at_unix":1797082991}

# 5. Refresh — rotation: token cũ chết, nhận cặp mới
NEW=$(curl -s -X POST $BASE/api/auth/refresh \
  -H "Content-Type: application/json" \
  -d "{\"refresh_token\":\"$REFRESH\"}")
ACCESS=$(echo "$NEW" | python3 -c 'import sys,json; print(json.load(sys.stdin)["access_token"])')
REFRESH=$(echo "$NEW" | python3 -c 'import sys,json; print(json.load(sys.stdin)["refresh_token"])')

# 5b. Dùng lại refresh token cũ -> 401 "refresh token đã được sử dụng"
curl -s -X POST $BASE/api/auth/refresh -H "Content-Type: application/json" \
  -d "{\"refresh_token\":\"$REFRESH\"}"

# 6. Logout — thu hồi refresh token hiện tại
curl -s -X POST $BASE/api/auth/logout \
  -H "Content-Type: application/json" \
  -d "{\"refresh_token\":\"$REFRESH\"}"
# {"status":"logged_out"}

# 6b. Token đã logout dùng refresh -> 401 "refresh token đã bị thu hồi"
curl -s -X POST $BASE/api/auth/refresh -H "Content-Type: application/json" \
  -d "{\"refresh_token\":\"$REFRESH\"}"
```

## 3 lớp test

Repo có 3 lớp test chạy theo thứ tự tăng dần độ thật:

### Lớp 1 — Integration tests (in-process, < 3s)

```bash
cargo test          # 27 tests
```

Gọi router qua `tower oneshot`, không mở port/process. DB in-memory riêng cho mỗi test. Cover: JWT (hết hạn, sai chữ ký, hết hạn, rotation), concurrency race, SQLite persistence.

### Lớp 2 — Smoke test (binary thật qua HTTP)

```bash
./verify.sh         # 22 case, exit code 0 nếu tất cả pass
```

Tự build, chạy binary thật trên port 3100 (DB riêng `data/verify-app.db`, xóa trước mỗi chạy), gọi từng endpoint bằng curl, in bảng ✔/✘.

### Lớp 3 — E2E với trình duyệt thật (Playwright)

```bash
# lần đầu: cài công cụ
pip install playwright && python3 -m playwright install chromium

# server phải đang chạy tại port 3000
python3 tests_e2e.py  # 24 case, exit code chuẩn
```

Điều khiển Chromium headless thật: điền form, click nút, kiểm tra log/UI, mobile viewport, keyboard focus. Cover trọn flow người dùng: login → hello/echo → refresh → logout → login lại, kể cả xác nhận rotation/revoke ở tầng API.

### Chạy cả 3 lớp

```bash
cargo test && ./verify.sh && python3 tests_e2e.py
```

Ngoài ra giữ chuẩn lint trước khi commit:

```bash
cargo fmt --check && cargo clippy --all-targets -- -D warnings
```

## Tài liệu

- [SPEC.md](SPEC.md) — nguồn sự thật về hành vi hệ thống (đọc trước khi sửa code)
- [GLOSSARY.md](GLOSSARY.md) — thuật ngữ domain
- CI (`.github/workflows/ci.yml`): job `check` (fmt → clippy → test → verify.sh) + job `build` matrix ubuntu/windows (release binary → artifact `rust-webserver-linux-x86_64.tar.gz` / `rust-webserver-windows-x86_64.zip`); chạy cả khi push tag `v*`.
- Binary Windows: tải `rust-webserver-windows-x86_64.zip` từ [Release v0.1.0](https://github.com/haiphamtrung/rust-webserver/releases/tag/v0.1.0), giải nén, chạy `rust-webserver.exe` rồi mở http://localhost:3000.

## Lưu ý production

User + token store đã ở SQLite bền (Argon2 hash mật khẩu). Với multi-instance, SQLite single-writer không đủ — chuyển PostgreSQL/Redis và dùng atomic op (SETNX/Lua) thay Mutex process-wide. Đổi mật khẩu admin sau lần seed: env chỉ áp dụng khi DB trống, sửa trực tiếp bảng `users` sau đó.
