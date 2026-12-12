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
- IoT Phase 2 — command polling + ack theo ADR 0002 (SPEC §12): admin gửi lệnh qua `POST /api/admin/devices/:id/commands`, device poll lấy lệnh pending qua `GET /api/device/commands`, ack kết quả qua `POST /api/device/commands/:cmd_id/ack`; vòng đời `pending → delivered → acked/failed`, lazy expire sau `COMMAND_TTL_SECS` (mặc định 300s), xoá device cascade lệnh.
- UI console: form gửi lệnh (chọn device + action) và danh sách lệnh theo status (pending/delivered/acked/failed/expired) trong card "Thiết bị IoT".
- verify.sh: 10 case smoke IoT Phase 2 (tổng 47 case); `COMMAND_TTL_SECS=1` khi verify.
- IoT Phase 3 — telemetry history + retention (SPEC §14–§15, ADR 0003): endpoint `GET /api/admin/devices/:id/history` (JWT admin; filter `?key=`, `?limit=` mặc định 500 tối đa 5000, mới nhất trước); task purge nền tokio mỗi 1 giờ xoá telemetry quá `TELEMETRY_RETENTION_SECS` (mặc định 2592000 = 30 ngày, 0 = tắt).
- UI console: nút "Đồ thị" trong card device — vẽ polyline telemetry theo từng key trên canvas, có trục thời gian + giá trị min/max.
- verify.sh: 4 case smoke IoT Phase 3 history (tổng 51 case).

## [0.1.1] - 2026-12-12

### Added
- IoT Phase 2 — command polling + ack theo ADR 0002 (SPEC §12): admin gửi lệnh qua `POST /api/admin/devices/:id/commands`, device poll qua `GET /api/device/commands`, ack qua `POST /api/device/commands/:cmd_id/ack`; vòng đời `pending → delivered → acked/failed`, lazy expire sau `COMMAND_TTL_SECS` (mặc định 300s); xoá device cascade lệnh.
- UI console: form gửi lệnh + danh sách lệnh theo status trong card "Thiết bị IoT".
- IoT Phase 3 — telemetry history + retention (SPEC §14–§15): `GET /api/admin/devices/:id/history` (filter `?key=`, `?limit=` mặc định 500 tối đa 5000, mới nhất trước); task purge nền tokio mỗi 1 giờ theo `TELEMETRY_RETENTION_SECS` (mặc định 2592000, 0 = tắt).
- UI console: nút "Đồ thị" trong card device — polyline telemetry theo từng key trên canvas.
- verify.sh: 14 case smoke mới Phase 2+3 (tổng 51 case).

### Fixed
- `create_device` dùng `last_insert_rowid()` thay `conn.execute()` (bug id luôn = 1).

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
