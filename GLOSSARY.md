# GLOSSARY

Thuật ngữ của project. Chỉ định nghĩa, không chứa chi tiết triển khai.

- **Public route**: endpoint không đòi xác thực (`/`, `/health`, `POST /api/login`).
- **Protected route**: endpoint nằm sau nhóm `/api` (trừ login), đòi JWT hợp lệ trong header `Authorization: Bearer`.
- **Seed user**: tài khoản admin mặc định được tạo tự động vào SQLite lần đầu server chạy (password hash Argon2); đổi qua env `ADMIN_USER`/`ADMIN_PASS`, chỉ áp dụng khi DB chưa có user.
- **Password hash**: bản digest Argon2 của mật khẩu, lưu trong SQLite; so sánh bằng verify, không bao giờ lưu/so sánh plaintext.
- **Token**: JWT HS256 có thời hạn, gồm hai loại: access token và refresh token.
- **Access token**: token ngắn hạn dùng để gọi protected route (`/api/hello`, `/api/echo`). Claim `typ="access"`.
- **Refresh token**: token dài hạn, chỉ dùng để đổi lấy cặp token mới tại `/api/auth/refresh`. Claim `typ="refresh"`, có `jti` riêng.
- **Rotation**: chính sách mỗi refresh token chỉ đổi được đúng một lần; lần đổi sinh cặp token mới và vô hiệu hoá token cũ.
- **Used token**: refresh token đã từng được dùng để đổi — mọi lần dùng lại đều bị từ chối.
- **Revoke (thu hồi)**: đánh dấu refresh token vô hiệu ngay khi logout; token đã thu hồi bị từ chối cả khi refresh lẫn logout lại.
- **Revoked token**: refresh token đã bị thu hồi bởi logout — không thể dùng cho bất cứ việc gì.
- **Stateless access token**: access token không được kiểm tra thu hồi tại server; chỉ có hiệu lực đến khi hết hạn tự nhiên.
- **Token store**: cặp bảng SQLite `used_jti`/`revoked_jti` lưu jti token đã dùng/đã thu hồi — sống qua restart server.
- **Login limiter**: bộ đếm số lần đăng nhập sai theo IP trong cửa sổ thời gian; vượt ngưỡng trả 429 thay vì kiểm tra credential.
- **429 (Too Many Requests)**: mã trả về khi IP bị giới hạn tốc độ bởi login limiter, kèm `Retry-After`.
- **Claims**: thông tin mang trong token — `sub` (username), `role` (vai trò), `exp` (điểm hết hạn).
- **Dev secret**: secret JWT tạm dùng khi `JWT_SECRET` chưa đặt; kèm cảnh báo, cấm dùng production.
- **Smoke test**: chạy thử binary thật qua HTTP theo các case của SPEC, nhằm xác minh server "sống" hoạt động end-to-end.
- **Integration test**: test gọi router in-process (không mở port), là lưới kiểm thử chính.
- **404 endpoint**: hành vi quy định cho `/api/*` không khớp route nào — trả 404 JSON, không rơi về trang HTML.

## IoT

- **Device**: thiết bị IoT kết nối tới server, xác thực bằng **Device token**, gửi **Telemetry** và nhận **Command**.
- **Device token**: khoá bí mật do admin cấp cho từng **Device**, là danh tính duy nhất của nó khi gọi API — tách bạch với JWT của user.
- **Telemetry**: dữ liệu cảm biến một **Device** gửi lên tại một thời điểm (giá trị + thời điểm đo).
- **Command**: lệnh điều khiển server sinh ra, chuyển xuống **Device** để thực thi.
- **Device state**: giá trị telemetry mới nhất của từng cảm biến thuộc một **Device** — ảnh chụp hiện tại, đối lập với lịch sử.
- **Telemetry history**: toàn bộ **Telemetry** đã ghi, có thời hạn — nguồn vẽ đồ thị, bị purge theo chu kỳ.
