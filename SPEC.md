# SPEC — Rust Webserver

Nguồn sự thật của hành vi hệ thống. Mọi test (integration test + verify.sh) phải đối chiếu với tài liệu này. Thay đổi hành vi ⇒ sửa SPEC trước, rồi mới sửa code/test.

## 1. Endpoints

### Public (không cần xác thực)

| Endpoint | Mô tả |
|---|---|
| `GET /` | Trang chủ tĩnh từ `public/index.html` |
| `GET /health` | Health check: `{"status":"ok","uptime_secs":<u64>,"request_count":<usize>}` |
| `POST /api/login` | Đăng nhập, trả JWT |

### Protected (cần JWT trong header `Authorization: Bearer <token>`)

| Endpoint | Mô tả |
|---|---|
| `GET /api/hello` | `{"message":"Xin chào <sub> từ Rust webserver!"}` — `<sub>` là username từ claims |
| `POST /api/echo` | Nhận `{"message":"..."}`, trả `{"echo":"...","received_at_unix":<u64>}` |

## 2. Quy tắc xác thực

1. Request tới protected route **không có** header `Authorization: Bearer ...` → `401` JSON `{"error":"thiếu header Authorization: Bearer <token>"}`.
2. Token sai chữ ký / sai định dạng / **đã hết hạn** → `401` JSON `{"error":"token không hợp lệ hoặc đã hết hạn"}`.
3. Token hợp lệ → claims (`sub`, `role`, `exp`) được attach vào request extensions; handler dùng được.
4. `POST /api/login` đúng user/password → `200` `{"token":"...","token_type":"Bearer","expires_in":<TTL>}`.
5. `POST /api/login` sai → `401` JSON `{"error":"sai tên đăng nhập hoặc mật khẩu"}`.

## 3. JWT

- Thuật toán: **HS256**, secret từ env `JWT_SECRET` (≥ 16 ký tự; thiếu ⇒ dùng dev secret + in cảnh báo stderr).
- Claims: `sub` (username), `role` (mặc định `"user"`), `exp` (unix timestamp).
- TTL: env `TOKEN_TTL_SECS`, mặc định **3600** (1 giờ).
- `role` hiện chưa có route nào tiêu thụ — giữ trong token, chưa enforce.

## 4. Route `/api/*` không tồn tại

- `GET|POST /api/<bất kỳ>` không khớp route → **404 JSON** `{"error":"không tìm thấy endpoint /api/..."}` (KHÔNG fallback sang trang HTML).
- Route không phải `/api` không khớp → fallback static: serve file trong `public/`, không thấy thì trả `public/index.html` (200).

## 5. Đăng nhập demo

- User mặc định `admin` / `secret123`, override bằng env `DEMO_USER` / `DEMO_PASS`.
- Hardcoded trong code — **không phải** xác thực production; production phải dùng DB + hash mật khẩu.

## 6. Cấu hình môi trường

| Env | Mặc định | Ý nghĩa |
|---|---|---|
| `PORT` | `3000` | Port bind (0.0.0.0) |
| `JWT_SECRET` | dev secret + cảnh báo | Secret ký JWT (≥ 16 ký tự) |
| `TOKEN_TTL_SECS` | `3600` | Thời hạn token (giây) |
| `DEMO_USER` | `admin` | Username demo |
| `DEMO_PASS` | `secret123` | Password demo |

## 7. Observability

- Mọi request được đếm (`request_count` trong `/health`).
- Mọi request được log qua `TraceLayer`. CORS mở hoàn toàn (`CorsLayer::permissive`).

## 8. Nghĩa vụ verification

- **Lưới chính**: integration tests trong `cargo test` (tests/), chạy in-process qua `build_app()` — không phụ thuộc port/process thật.
- **Smoke test**: `./verify.sh` — build, chạy binary thật, test qua HTTP, in bảng ✔/✘ từng case, **exit code ≠ 0 nếu bất kỳ case fail**.
- Test token hết hạn: tự tạo token có `exp` quá khứ bằng cùng secret — không sleep, không phụ thuộc đồng hồ.
- Chạy local; CI để sau.
