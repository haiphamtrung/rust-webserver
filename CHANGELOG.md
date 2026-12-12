# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- IoT Phase 1 — quản lý thiết bị: admin tạo/liệt kê/xem/xoá device qua `/api/admin/devices/*` (JWT), token device SHA-256 hash hiển thị 1 lần, rotate token thu hồi ngay (SPEC §10–§13).
- Thu nhận telemetry: `POST /api/device/telemetry` (header `X-Device-Token`), body giới hạn 16KB; upsert `device_state` + ghi `device_telemetry` + cập nhật `last_seen` (ADR 0003).
- Online/offline suy ra từ `last_seen` qua `DEVICE_OFFLINE_SECS` (mặc định 60s).
- UI console: card "Thiết bị IoT" — tạo device (token 1 lần), danh sách online/offline, xem state, rotate/xoá token.
- Docs: GLOSSARY nhóm IoT, SPEC Phần II §10–§18, ADR 0001–0003, `docs/iot-draft-spec.md`.
- verify.sh: 11 case smoke IoT Phase 1 (tổng 37 case); `LOGIN_WINDOW_SECS=3` khi verify.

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
