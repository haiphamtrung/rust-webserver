# GLOSSARY

Thuật ngữ của project. Chỉ định nghĩa, không chứa chi tiết triển khai.

- **Public route**: endpoint không đòi xác thực (`/`, `/health`, `POST /api/login`).
- **Protected route**: endpoint nằm sau nhóm `/api` (trừ login), đòi JWT hợp lệ trong header `Authorization: Bearer`.
- **Demo user**: cặp user/password cứng dùng cho môi trường demo (`admin`/`secret123`), không phải tài khoản production.
- **Token**: JWT HS256 do `/api/login` cấp, chứa claims sub/role/exp, có thời hạn.
- **Claims**: thông tin mang trong token — `sub` (username), `role` (vai trò), `exp` (điểm hết hạn).
- **Dev secret**: secret JWT tạm dùng khi `JWT_SECRET` chưa đặt; kèm cảnh báo, cấm dùng production.
- **Smoke test**: chạy thử binary thật qua HTTP theo các case của SPEC, nhằm xác minh server "sống" hoạt động end-to-end.
- **Integration test**: test gọi router in-process (không mở port), là lưới kiểm thử chính.
- **404 endpoint**: hành vi quy định cho `/api/*` không khớp route nào — trả 404 JSON, không rơi về trang HTML.
