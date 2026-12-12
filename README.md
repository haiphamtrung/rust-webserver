# 🦀 Rust Webserver

Webserver nhỏ gọn viết bằng [Rust](https://www.rust-lang.org/) + [axum](https://github.com/tokio-rs/axum) + [tokio](https://github.com/tokio-rs/tokio), có JWT auth với refresh token rotation và logout/revoke.

[![CI](https://img.shields.io/badge/CI-pending%20remote-blue)](#ci)
<!-- Sau khi push lên GitHub, thay badge trên bằng:
[![CI](https://github.com/<OWNER>/<REPO>/actions/workflows/ci.yml/badge.svg)](https://github.com/<OWNER>/<REPO>/actions/workflows/ci.yml)
-->

## Tính năng

- JWT HS256 (access + refresh token, rotation dùng 1 lần, logout thu hồi qua `jti`)
- User + token store bền trong **SQLite** (Argon2 password hash), sống qua restart
- Static files + SPA fallback, 404 JSON cho `/api/*` lạ
- An toàn concurrency: refresh song song cùng token chỉ 1 request thắng
- 25 integration tests + 21 smoke test end-to-end, CI fmt/clippy/test/verify

## Chạy local

Yêu cầu: [rustup](https://rustup.rs/) (toolchain stable, đã pin trong `rust-toolchain.toml`).

```bash
# chạy dev
cargo run

# build release + chạy
cargo build --release
JWT_SECRET="your-secret-at-least-16-chars" ./target/release/rust-webserver
```

Server mặc định chạy tại `http://localhost:3000`.

### Biến môi trường

| Env | Mặc định | Ý nghĩa |
|---|---|---|
| `PORT` | `3000` | Port bind |
| `JWT_SECRET` | dev secret + cảnh báo | Secret ký JWT (≥ 16 ký tự) — **bắt buộc đặt khi production** |
| `TOKEN_TTL_SECS` | `3600` | Thời hạn access token (giây) |
| `REFRESH_TTL_SECS` | `604800` | Thời hạn refresh token (giây) |
| `ADMIN_USER` / `ADMIN_PASS` | `admin` / `ChaoRust2024!` | User seed lần đầu (chỉ khi DB chưa có user) |
| `DATABASE_URL` | `data/app.db` | File SQLite (users + token store) |

### Test & verify

```bash
cargo test        # 25 integration tests (in-process)
./verify.sh       # 21 smoke tests trên binary thật (port 3100, exit code chuẩn)
cargo fmt --check && cargo clippy --all-targets -- -D warnings
```

## Docker

```bash
# build image
docker build -t rust-webserver .

# chạy (production: luôn đặt JWT_SECRET)
docker run -p 3000:3000 -e JWT_SECRET="your-secret-at-least-16-chars" rust-webserver
```

Image multi-stage (build với `rust:1-slim`, chạy với `debian:slim`, non-root user).

## Endpoints

| Endpoint | Auth | Mô tả |
|---|---|---|
| `GET /` | — | Trang chủ tĩnh (`public/index.html`) |
| `GET /health` | — | Health check: uptime + số request |
| `POST /api/login` | — | `{username, password}` → cặp token `{access_token, refresh_token, ...}` |
| `POST /api/auth/refresh` | — | `{refresh_token}` → cặp token mới (rotation: token dùng 1 lần) |
| `POST /api/auth/logout` | — | `{refresh_token}` → thu hồi token (`jti`) |
| `GET /api/hello` | 🔒 access token | Lời chào kèm username từ claims |
| `POST /api/echo` | 🔒 access token | Echo `{message}` + timestamp |

🔒 = cần header `Authorization: Bearer <access_token>`. Refresh token không dùng được ở route 🔒 và ngược lại. `/api/*` không khớp → 404 JSON.

Ví dụ nhanh:

```bash
# login
TOKEN=$(curl -s -X POST localhost:3000/api/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"ChaoRust2024!"}' | python3 -c 'import sys,json; print(json.load(sys.stdin)["access_token"])')

# gọi protected route
curl localhost:3000/api/hello -H "Authorization: Bearer $TOKEN"
```

## Tài liệu

- [SPEC.md](SPEC.md) — nguồn sự thật về hành vi hệ thống (đọc trước khi sửa code)
- [GLOSSARY.md](GLOSSARY.md) — thuật ngữ domain
- CI (`.github/workflows/ci.yml`): job `check` (fmt → clippy → test → verify.sh) + job `build` (release binary → artifact `rust-webserver-linux-x86_64`)

## Lưu ý production

User + token store đã ở SQLite bền (Argon2 hash mật khẩu). Với multi-instance, SQLite single-writer không đủ — chuyển PostgreSQL/Redis và dùng atomic op (SETNX/Lua) thay Mutex process-wide.
