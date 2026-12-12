# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-12

### Added
- Webserver Rust + axum + tokio với JWT auth (HS256): access + refresh token, rotation dùng 1 lần, logout thu hồi qua `jti`.
- User + token store bền trong SQLite (Argon2 password hash), sống qua restart.
- API console tại `/`: đăng nhập, hello/echo/refresh/logout, log tương tác (vanilla JS, không localStorage).
- Static files + SPA fallback; 404 JSON cho `/api/*` lạ.
- Rate limiting `/api/login`: 5 lần sai/60s mỗi IP → 429 + `Retry-After` (SPEC §5.1); cấu hình qua `LOGIN_MAX_FAILS`/`LOGIN_WINDOW_SECS` (≤0 tắt).
- CI GitHub Actions (`ci.yml`): fmt + clippy + test + verify.sh; build release matrix ubuntu + windows (tarball/zip kèm artifact); chạy cả khi push tag `v*`.
- `scripts/setup-remote.sh` idempotent cho máy không cấu hình remote.

### Security
- Refresh token rotation phát hiện reuse → thu hồi cả family.
- Không verify credential khi IP đang bị rate-limit chặn (SPEC §5.1).

[0.1.0]: https://github.com/haiphamtrung/rust-webserver/releases/tag/v0.1.0
