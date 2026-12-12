# GLOSSARY

Thuật ngữ của project. Chỉ định nghĩa, không chứa chi tiết triển khai.

- **Public route**: endpoint không đòi xác thực (`/`, `/health`, `POST /api/login`).
- **Protected route**: endpoint nằm sau nhóm `/api` (trừ login), đòi JWT hợp lệ trong header `Authorization: Bearer`.
- **Demo user**: cặp user/password cứng dùng cho môi trường demo (`admin`/`secret123`), không phải tài khoản production.
- **Token**: JWT HS256 có thời hạn, gồm hai loại: access token và refresh token.
- **Access token**: token ngắn hạn dùng để gọi protected route (`/api/hello`, `/api/echo`). Claim `typ="access"`.
- **Refresh token**: token dài hạn, chỉ dùng để đổi lấy cặp token mới tại `/api/auth/refresh`. Claim `typ="refresh"`, có `jti` riêng.
- **Rotation**: chính sách mỗi refresh token chỉ đổi được đúng một lần; lần đổi sinh cặp token mới và vô hiệu hoá token cũ.
- **Used token**: refresh token đã từng được dùng để đổi — mọi lần dùng lại đều bị từ chối.
- **Revoke (thu hồi)**: đánh dấu refresh token vô hiệu ngay khi logout; token đã thu hồi bị từ chối cả khi refresh lẫn logout lại.
- **Revoked token**: refresh token đã bị thu hồi bởi logout — không thể dùng cho bất cứ việc gì.
- **Stateless access token**: access token không được kiểm tra thu hồi tại server; chỉ có hiệu lực đến khi hết hạn tự nhiên.
- **Claims**: thông tin mang trong token — `sub` (username), `role` (vai trò), `exp` (điểm hết hạn).
- **Dev secret**: secret JWT tạm dùng khi `JWT_SECRET` chưa đặt; kèm cảnh báo, cấm dùng production.
- **Smoke test**: chạy thử binary thật qua HTTP theo các case của SPEC, nhằm xác minh server "sống" hoạt động end-to-end.
- **Integration test**: test gọi router in-process (không mở port), là lưới kiểm thử chính.
- **404 endpoint**: hành vi quy định cho `/api/*` không khớp route nào — trả 404 JSON, không rơi về trang HTML.
