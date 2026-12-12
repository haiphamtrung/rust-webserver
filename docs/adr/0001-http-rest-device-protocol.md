# Giao tiếp device qua HTTP REST, không dùng MQTT

Server quản lý IoT giao tiếp với thiết bị qua HTTP REST trên cùng stack axum, thay vì broker MQTT. Lý do: quy mô dự kiến ~trăm device, HTTP giữ nguyên stack + auth + verify hiện có, không thêm hạ tầng broker. Khi cần nghìn device hoặc pub/sub real-time 2 chiều, MQTT mới đáng đưa vào.

## Considered Options
- HTTP REST (chọn): reuse axum/JWT/SQLite/verify.sh, chạy được với `curl`/ESP32 HTTP client.
- MQTT: hợp nghìn device + pub/sub, nhưng thêm broker (mosquitto) + client library + đường verify riêng.
- WebSocket/TCP custom: real-time, nhưng tự viết protocol khi chưa có nhu cầu.