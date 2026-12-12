# SPEC — Rust Webserver

Nguồn sự thật của hành vi hệ thống. Mọi test (integration test + verify.sh) phải đối chiếu với tài liệu này. Thay đổi hành vi ⇒ sửa SPEC trước, rồi mới sửa code/test.

## 1. Endpoints

### Public (không cần xác thực)

| Endpoint | Mô tả |
|---|---|
| `GET /` | Trang chủ tĩnh từ `public/index.html` |
| `GET /health` | Health check: `{"status":"ok","uptime_secs":<u64>,"request_count":<usize>}` |
| `POST /api/login` | Đăng nhập, trả **cặp token** (access + refresh) |
| `POST /api/auth/refresh` | Đổi refresh token lấy cặp token mới (rotation) |
| `POST /api/auth/logout` | Thu hồi (revoke) refresh token đang gửi lên |

### Protected (cần JWT trong header `Authorization: Bearer <token>`)

| Endpoint | Mô tả |
|---|---|
| `GET /api/hello` | `{"message":"Xin chào <sub> từ Rust webserver!"}` — `<sub>` là username từ claims |
| `POST /api/echo` | Nhận `{"message":"..."}`, trả `{"echo":"...","received_at_unix":<u64>}` |

### Cặp token từ login / refresh

- `POST /api/login` đúng → `200` `{"access_token":"...","refresh_token":"...","token_type":"Bearer","access_expires_in":<TTL>,"refresh_expires_in":<TTL>}`.
- `POST /api/auth/refresh` nhận body `{"refresh_token":"..."}` → `200` cùng format cặp token ở trên.

## 2. Quy tắc xác thực

1. Request tới protected route **không có** header `Authorization: Bearer ...` → `401` JSON `{"error":"thiếu header Authorization: Bearer <token>"}`.
2. Token sai chữ ký / sai định dạng / **đã hết hạn** → `401` JSON `{"error":"token không hợp lệ hoặc đã hết hạn"}`.
3. Token hợp lệ → claims (`sub`, `role`, `exp`) được attach vào request extensions; handler dùng được.
4. `POST /api/login` đúng user/password → `200` cặp token (xem §1).
5. `POST /api/login` sai → `401` JSON `{"error":"sai tên đăng nhập hoặc mật khẩu"}`.
6. **Phân biệt loại token** qua claim `typ`:
   - Refresh token KHÔNG được dùng ở protected route (`/api/hello`, `/api/echo`) → `401` `{"error":"sai loại token, cần access token"}`.
   - Access token KHÔNG được dùng ở `/api/auth/refresh` → `401` `{"error":"sai loại token, cần refresh token"}`.
7. **Rotation — refresh token dùng một lần**: mỗi refresh token chỉ đổi được đúng 1 lần.
   - Dùng lần 2 → `401` `{"error":"refresh token đã được sử dụng"}`.
   - Refresh token hết hạn → `401` `{"error":"token không hợp lệ hoặc đã hết hạn"}`.
   - Refresh token giả/sai chữ ký → `401` cùng thông báo hết hạn.
   - **Concurrency**: N request refresh cùng một token gửi song song phải an toàn — đúng **1** request thành công (200), N-1 còn lại `401` "đã được sử dụng". Không được phát hành 2 cặp token cho cùng một jti.
   - **Cross-endpoint race (refresh vs logout)**: refresh và logout phải chia sẻ một lock chung (`jti_lock`) cho thao tác check-and-insert jti. Kết quả hợp lệ duy nhất: đúng một trong hai thắng — refresh thắng (200, token vào `used`) hoặc logout thắng (200, token vào `revoked`); KHÔNG được cả hai cùng 200. Nếu logout đến sau refresh thắng → `401` "đã được sử dụng".
8. **Logout / revoke (`POST /api/auth/logout`)** — nhận body `{"refresh_token":"..."}`:
   - Refresh token hợp lệ (chữ ký OK, chưa hết hạn, `typ=refresh`, chưa thu hồi) → `200` `{"status":"logged_out"}`; `jti` được ghi vào danh sách thu hồi, mọi lần dùng token đó về sau (refresh lẫn logout lại) đều bị từ chối.
   - Dùng token đã thu hồi để refresh → `401` `{"error":"refresh token đã bị thu hồi"}`.
   - Dùng token đã thu hồi để logout lại → `401` cùng thông báo trên.
   - Access token đưa vào logout → `401` `{"error":"sai loại token, cần refresh token"}`.
   - Token hết hạn/giả → `401` thông báo hết hạn/sai loại như cũ.
   - **Access token KHÔNG thu hồi ngay** (stateless): vẫn hợp lệ đến khi hết hạn tự nhiên. Đây là trade-off có ý thức — thu hồi access token tức thời đòi denylist mọi access token (đắt) hoặc TTL ngắn. Ghi vào SPEC để không bị coi là bug.

## 3. JWT

- Thuật toán: **HS256**, secret từ env `JWT_SECRET` (≥ 16 ký tự; thiếu ⇒ dùng dev secret + in cảnh báo stderr).
- Claims: `sub` (username), `role` (mặc định `"user"`), `exp` (unix timestamp), `typ` (`"access"` hoặc `"refresh"`), `jti` (id duy nhất, chỉ refresh token cần — dùng để chặn token đã dùng).
- TTL access: env `TOKEN_TTL_SECS`, mặc định **3600** (1 giờ).
- TTL refresh: env `REFRESH_TTL_SECS`, mặc định **604800** (7 ngày).
- `leeway = 0` khi kiểm tra `exp` (đã chốt từ trước).
- **Token store (bền, SQLite)**: hai bảng `used_jti(jti TEXT PK, used_at INTEGER)` và `revoked_jti(jti TEXT PK, revoked_at INTEGER)` trong cùng file DB. Sống qua restart server.
  - Kiểm tra `revoked` trước `used` (giữ nguyên thứ tự thông báo lỗi SPEC §2.7/§2.8).
  - **Bất biến concurrency được giữ nguyên**: thao tác check-and-insert trên một jti phải atomic — dùng `Mutex<()>` chung quanh SQLite transaction (SQLite single-writer; một lock process-wide là đủ cho 1 instance).
  - Refresh token đã thu hồi KHÔNG được dùng lại để refresh (SPEC §2.8); token đã dùng để refresh cũng không logout được nữa.
- `role` hiện chưa có route nào tiêu thụ — giữ trong token, chưa enforce.

## 4. Route `/api/*` không tồn tại

- `GET|POST /api/<bất kỳ>` không khớp route → **404 JSON** `{"error":"không tìm thấy endpoint /api/..."}` (KHÔNG fallback sang trang HTML).
- Route không phải `/api` không khớp → fallback static: serve file trong `public/`, không thấy thì trả `public/index.html` (200).

## 5. User & đăng nhập (SQLite)

- User lưu trong SQLite (file `data/app.db`, override bằng env `DATABASE_URL`), bảng `users(username TEXT PK, password_hash TEXT)`.
- Mật khẩu hash **Argon2** (`argon2` crate, chuẩn PHC: salt ngẫu nhiên nhúng trong hash). Không bao giờ lưu/so sánh plaintext.
- Seed mặc định khi DB chưa có user: `admin` / `ChaoRust2024!`, override bằng env `ADMIN_USER` / `ADMIN_PASS` (chỉ dùng cho seed lần đầu).
- Login: tra `users` theo username, verify Argon2; sai/thiếu → `401` `{"error":"sai tên đăng nhập hoặc mật khẩu"}` (một thông báo chung, không lộ user có tồn tại hay không).

### 5.1. Rate limiting `/api/login`

- Đếm số lần đăng nhập **sai** theo IP nguồn (per-IP), cửa sổ trượt đơn giản: mỗi IP giữ `{số lần sai, thời điểm lần sai gần nhất}`.
- Mặc định **5 lần sai** trong cửa sổ **60 giây** → lần thứ 6 trở đi trả `429` JSON `{"error":"quá nhiều lần đăng nhập sai, thử lại sau <n>s"}` (kèm header `Retry-After: <n>`), **không kiểm tra user/password** trong lúc bị chặn.
- Đăng nhập **thành công** → xóa bộ đếm của IP đó.
- Hết cửa sổ 60s không có lần sai mới → bộ đếm tự coi như 0 ở lần check kế tiếp.
- IP lấy từ `ConnectInfo` (axum) — peer address của TCP connection. Sau reverse proxy cần cấu hình forward trước (ghi chú: hiện chưa có proxy header support, trade-off có ý thức).
- Override bằng env: `LOGIN_MAX_FAILS` (mặc định 5), `LOGIN_WINDOW_SECS` (mặc định 60). Giá trị ≤ 0 tắt limiter (chỉ dùng cho test/dev).
- Scope: chỉ áp dụng `/api/login`; các endpoint khác không giới hạn (refresh/logout đã có tự nhiên qua token).

## 6. Cấu hình môi trường

| Env | Mặc định | Ý nghĩa |
|---|---|---|
| `PORT` | `3000` | Port bind (0.0.0.0) |
| `JWT_SECRET` | dev secret + cảnh báo | Secret ký JWT (≥ 16 ký tự) |
| `TOKEN_TTL_SECS` | `3600` | Thời hạn token (giây) |
| `ADMIN_USER` | `admin` | Username seed lần đầu |
| `ADMIN_PASS` | `ChaoRust2024!` | Password seed lần đầu (chỉ áp dụng khi DB chưa có user) |
| `REFRESH_TTL_SECS` | `604800` | Thời hạn refresh token (giây) |
| `DATABASE_URL` | `data/app.db` | Đường dẫn file SQLite |
| `LOGIN_MAX_FAILS` | `5` | Số lần login sai tối đa trong cửa sổ (≤ 0 = tắt) |
| `LOGIN_WINDOW_SECS` | `60` | Cửa sổ đếm lần sai (giây) |

Khi bind port thất bại (vd port đã chiếm), server in thông báo thân thiện kèm gợi ý `PORT=<port-khác>` rồi thoát với exit code 1 (không panic).

## 6.1. Dữ liệu SQLite

- File tự tạo (kèm thư mục cha) khi server khởi động; schema `CREATE TABLE IF NOT EXISTS`.
- Ghi log tại stderr khi mở/seed DB thất bại → server panic (fail fast, không chạy mà không có store).

## 7. Observability

- Mọi request được đếm (`request_count` trong `/health`).
- Mọi request được log qua `TraceLayer`. CORS mở hoàn toàn (`CorsLayer::permissive`).

## 7.1. Front-end (public/)

- Trang chủ `public/index.html` là **bảng điều khiển API** (vanilla HTML/CSS/JS, không build step), gọi cùng origin.
- Chức năng: form đăng nhập (lưu token trong bộ nhớ trang, KHÔNG localStorage), hiển thị token + hạn (decode payload phía client), nút Hello/Echo/Refresh/Logout, log tương tác (aria-live).
- Không thay đổi hành vi API nào ở §1–§7; front-end chỉ là consumer.
- Yêu cầu UX tối thiểu (theo quy tắc ưu tiên CRITICAL/HIGH): label gắn với input, lỗi hiện gần field, button disabled + spinner khi đang gọi API, focus ring rõ, target ≥ 44px, tương phản ≥ 4.5:1, tôn trọng `prefers-reduced-motion`, responsive mobile-first.

## 8. Remote, CI thật và badge

### 8.1 Remote
- Remote chuẩn: `origin = https://github.com/haiphamtrung/rust-webserver.git`.
- Nhánh làm việc: `main`; push trực tiếp, chưa dùng branch bảo vệ (repo cá nhân).
- Push qua HTTPS dùng fine-grained PAT truyền thẳng vào URL (`https://x-access-token:<PAT>@github.com/...`) — không lưu vào `.git/config`, không commit. PAT cần quyền `Contents: Read and write` và `Workflows: Read and write` (file `ci.yml` nằm trong `.github/workflows/`).
- Secret không được nhúng vào remote URL lưu trong repo hay commit.

### 8.2 CI thật
- Workflow `ci.yml` chạy trên GitHub Actions mỗi push/PR tới `main`, và mỗi tag `v*` (build release artifact):
  - job `check`: fmt → clippy → test → verify.sh (tuân thủ §8 nghĩa vụ verification);
  - job `build`: `cargo build --release`, đóng gói tarball kèm `public/`, upload artifact (không dùng secret nên không cần cấu hình gì thêm).
- E2E Playwright chưa vào CI (cần trình duyệt + server; giữ chạy local theo README).

### 8.3 Badge README
- Khi repo đã push: badge CI phải là badge thật
  `https://github.com/haiphamtrung/rust-webserver/actions/workflows/ci.yml/badge.svg`.
- Badge placeholder (`CI-pending-remote`) chỉ được dùng trước khi có remote hoạt động; README kèm comment hướng dẫn thay.

### 8.4 Release
- Version ứng dụng lấy từ `Cargo.toml` (`rust-webserver`), hiện tại `0.1.0`.
- Phát hành phiên bản = tạo tag annotated `v<major>.<minor>.<patch>` trên commit của `main` (ví dụ `v0.1.0`) + GitHub Release cùng tên tag, mô tả release notes (highlights từ CHANGELOG).
- `ci.yml` chạy khi push tag `v*` (job `build` là matrix `ubuntu-latest` + `windows-latest`, đóng gói `rust-webserver-linux-x86_64.tar.gz` / `rust-webserver-windows-x86_64.zip`); artifact của run tag được đính kèm vào GitHub Release qua API `POST /repos/<owner>/<repo>/releases/<id>/assets` (PAT quyền `Contents: Read and write`).
- Binary chỉ dùng tokio/axum thuần (không syscall Unix-specific) nên build được trên Windows; `verify.sh` là bash chỉ chạy trên Linux/runner ubuntu.
- `CHANGELOG.md` được cập nhật liên tục: mỗi release có mục riêng theo chuẩn Keep a Changelog, phiên bản chưa phát hành nằm ở đầu.
- Không phát hành lại tag đã có; hotfix = bump version + tag mới.

## 9. Nghĩa vụ verification

- **Lưới chính**: integration tests trong `cargo test` (tests/), chạy in-process qua `build_app()` — không phụ thuộc port/process thật.
- **Smoke test**: `./verify.sh` — build, chạy binary thật, test qua HTTP, in bảng ✔/✘ từng case, **exit code ≠ 0 nếu bất kỳ case fail**.
- Test token hết hạn: tự tạo token có `exp` quá khứ bằng cùng secret — không sleep, không phụ thuộc đồng hồ.
- Smoke test front-end: `GET /` phải trả trang chứa form đăng nhập (`id="login-form"`).
- Rate limit: sau N lần login sai liên tiếp từ cùng IP phải nhận `429` + `Retry-After`; login đúng giữa chừng phải reset bộ đếm.
- **CI** (`.github/workflows/ci.yml`): mỗi push/PR chạy 2 job:
  - `check`: 4 bước fail-fast: `cargo fmt --check` → `cargo clippy --all-targets -- -D warnings` → `cargo test` → `./verify.sh`.
  - `build`: `cargo build --release` → upload binary `rust-webserver` vào artifact GitHub Actions (tên `rust-webserver-linux-x86_64`, kèm SHA ngắn của commit). Yêu cầu tối thiểu với contributor: không được push code làm hỏng bất kỳ bước nào. Toolchain: stable (rust-toolchain.toml).
- **Docker** (`Dockerfile` + `.dockerignore`): multi-stage — build với `rust:1-slim`, chạy với `debian:slim` (cần libc + thư mục `public/`); non-root user; `PORT` expose 3000; env `JWT_SECRET` bắt buộc đặt khi chạy production (server tự cảnh báo + fallback dev secret). Build: `docker build -t rust-webserver .`; chạy: `docker run -p 3000:3000 -e JWT_SECRET=... rust-webserver`.

---

# Phần II — Server quản lý IoT (§10–§18)

Lớp IoT bổ sung trên nền §1–§9. Thuật ngữ theo `GLOSSARY.md` (nhóm IoT); lý do kiến trúc theo `docs/adr/`.

## 10. Model thiết bị

- Admin tạo **Device** qua UI (`POST /api/admin/devices`, JWT user): tên duy nhất, ví dụ `cam-bien-nha-ga-01`.
- Mỗi Device có **Device token** random, hiển thị **một lần duy nhất** lúc tạo/rotate; server chỉ lưu hash SHA-256 (token là secret so sánh equality, không cần KDF như password).
- Không có provisioning tự đăng ký — device chỉ hoạt động sau khi admin cấp token.
- Device token scope = chính device đó: không đọc/ghi dữ liệu device khác.

### 10.1. Xoá device & rotate token

- Xoá device (`DELETE /api/admin/devices/{id}`) là **hard cascade**: xoá luôn `device_state`, telemetry history và mọi command của device đó. Không soft-delete.
- Rotate token (`POST /api/admin/devices/{id}/rotate-token`): cấp token mới (hiển thị một lần) + **thu hồi token cũ ngay lập tức** — request device dùng token cũ bị 401. Token cũ không được restore.
- Device đã xoá không thể gửi telemetry; token của nó chết theo.
- Device admin-facing: `GET /api/admin/devices` (danh sách + trạng thái), `GET /api/admin/devices/{id}/state` (device state hiện tại).

## 11. Telemetry (device → server)

- `POST /api/device/telemetry` — header `X-Device-Token`, body JSON:

```json
{ "ts": 1734000000, "values": { "temp": 27.5, "hum": 80 } }
```

- `values`: object key → số; key tự do, không cần enum cảm biến.
- `ts` là thời điểm device đo (Unix giây); server ghi nhận thêm thời điểm nhận.
- Server cập nhật **Device state** (per-device, giá trị mới nhất từng key) và ghi một hàng **Telemetry history** cho mỗi key.
- `last_seen` của device cập nhật mỗi lần nhận telemetry hợp lệ.
- **Bảo vệ đầu vào**: body tối đa **16KB** (vượt → 413); validate schema chặt (ts phải số, values phải object số) → lỗi 400. **Không** rate limit theo device — device token hợp lệ đã là danh tính, tần suất gửi dự đoán được. Login limiter (§5.1) chỉ áp dụng `/api/login`, không đổi.
- Token thiếu/sai → `401` JSON `{"error":"device token không hợp lệ"}`.

## 12. Command (server → device, polling)

- Admin gửi lệnh: `POST /api/admin/devices/{id}/commands` (JWT user) — body `{ "action": "...", "params": {...} }`.
- Device poll: `GET /api/device/commands` (X-Device-Token) — nhận danh sách command pending, đánh dấu delivered. Chu kỳ gợi ý trên device: ~10s.
- Device ack: `POST /api/device/commands/{cmd_id}/ack` — body `{ "ok": true|false, "result": "..." }`.
- Vòng đời: pending → delivered → acked | failed | expired.
- Lệnh không được device nhận/ack trước hạn `COMMAND_TTL_SECS` (mặc định 300s) ⇒ expired.

## 13. Trạng thái online/offline

- Device coi là **online** nếu `last_seen` trong `DEVICE_OFFLINE_SECS` (mặc định 60s); ngược lại offline.
- Trạng thái là derived (tính lúc query) — không có cron, không có sự kiện nền.
- Trạng thái derived là nguồn cho UI; riêng alerting offline/online dùng task nền mô tả ở §19 (Phase 4).

## 14. Lưu trữ & purge

- SQLite (WAL). Bảng mới: `devices` (id, name UNIQUE, token_hash, last_seen_at), `device_telemetry` (device_id, key, value REAL, ts, received_at — history), `device_state` (device_id, key, value, updated_at — PK (device_id,key)), `device_commands` (Phase 2).
- Purge định kỳ (task nền tokio) xoá `device_telemetry` quá `TELEMETRY_RETENTION_SECS` (mặc định 30 ngày = 2592000). Phase 3.

## 15. UI dashboard (vanilla JS, không build step)

- Trang `/devices`: danh sách device + trạng thái online/offline + last_seen.
- Chi tiết device: **Device state** hiện tại, đồ thị **Telemetry history** (canvas thuần), form gửi command, nút rotate token, nút xoá device.
- Màn hình hiển thị token một lần lúc tạo/rotate device (không hiển thị lại được).
- Phase 1: danh sách + state + tạo/rotate/xoá device. Phase 2: command. Phase 3: đồ thị.

## 16. Nghĩa vụ verification (bổ sung)

- Integration test: CRUD device; telemetry hợp lệ/lỗi schema/body >16KB; token sai → 401; token device cũ sau rotate → 401; xoá device cascade sạch bảng liên quan; command polling + ack + expired (Phase 2).
- verify.sh: thêm case device gửi telemetry + admin xem state (Phase 1), gửi command + device poll/ack (Phase 2).
- verify.sh: thêm case offline detection → alert record xuất hiện + Telegram gửi best-effort (Phase 4).

## 17. Thứ tự triển khai (tracer-bullet)

1. **Phase 1**: device CRUD + token (hiển thị 1 lần, rotate) + telemetry in + device state + UI tối thiểu (`/devices` xem state). Mỗi bước end-to-end verify được qua verify.sh.
2. **Phase 2**: command polling + ack (vòng đời pending→delivered→acked/expired).
3. **Phase 3**: đồ thị telemetry history + purge retention task.
4. **Phase 4**: alerting offline/online (task nền + Telegram webhook + badge UI).

## 18. Cấu hình môi trường (bổ sung)

| Env | Mặc định | Ý nghĩa |
|---|---|---|
| `DEVICE_OFFLINE_SECS` | `60` | Ngưỡng coi device offline (không có last_seen trong khoảng này) |
| `COMMAND_TTL_SECS` | `300` | Hạn command chờ device nhận/ack, quá hạn → expired (Phase 2) |
| `TELEMETRY_RETENTION_SECS` | `2592000` | Telemetry history giữ 30 ngày rồi purge (Phase 3) |
| `ALERT_CHECK_SECS` | `30` | Chu kỳ task nền quét thay đổi online↔offline (Phase 4) |
| `TELEGRAM_BOT_TOKEN` | _rỗng_ | Token bot Telegram để gửi cảnh báo; rỗng = tắt gửi Telegram |
| `TELEGRAM_CHAT_ID` | _rỗng_ | Chat id nhận cảnh báo; rỗng = tắt gửi Telegram |

## 19. Alerting offline/online (Phase 4)

- Task nền (tokio, chu kỳ `ALERT_CHECK_SECS`, mặc định 30s) so sánh trạng thái derived (§13) với
  trạng thái đã ghi nhận lần cuối của từng device.
- Chỉ cảnh báo khi **chuyển trạng thái** (online→offline hoặc offline→online), không spam
  lặp lại mỗi chu kỳ khi trạng thái giữ nguyên.
- Device chưa từng gửi telemetry (chưa có last_seen) coi là offline nhưng **không** alert
  lần đầu — chỉ alert sau khi đã online ít nhất một lần (tránh flood lúc server mới start).
- Mỗi lần chuyển trạng thái ghi một hàng `device_alerts` (device_id, kind offline|online,
  ts) và log ra stdout.
- Nếu cấu hình đủ `TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID`: gửi message qua Telegram Bot API
  (`sendMessage`, HTTPS) **best-effort** — lỗi mạng/Telegram chỉ log, không retry, không
  chặn pipeline. Thiếu một trong hai env ⇒ chế độ offline-only (chỉ ghi DB + log).
- Trạng thái "lần cuối" lưu in-memory; khởi động lại server coi như tất cả device chưa
  alert — chu kỳ đầu sau restart chỉ thiết lập baseline (không alert), nhất quán với quy tắc
  ở trên.
- UI: device offline có badge `OFFLINE`, vừa chuyển offline/online trong phiên hiện tại có
  thể đánh dấu thêm (client-side).
