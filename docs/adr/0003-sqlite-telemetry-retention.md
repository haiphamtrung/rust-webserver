# Telemetry lưu trên SQLite, purge sau 30 ngày

Quy mô ~vài trăm device gửi mỗi 10–30s nằm gọn trong SQLite (WAL) cùng stack hiện có. **Telemetry history** lưu dạng hàng (device_id, key, value, ts) để query đồ thị theo key; purge tự động xoá dữ liệu quá 30 ngày. **Device state** lưu bản mới nhất per-device, không purge.

## Considered Options
- SQLite + purge 30 ngày (chọn): zero-ops, cùng DB với user/token store; đủ throughput cho vài trăm device.
- Postgres + TimescaleDB: hợp hàng nghìn device/lịch sử vĩnh viễn, nhưng thêm hạ tầng vận hành — chưa đáng.
- Chỉ lưu device state, không lưu history: đơn giản nhất, nhưng mất khả năng vẽ đồ thị lịch sử.