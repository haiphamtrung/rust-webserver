# Lệnh xuống device qua polling, không qua webhook

Device IoT không giữ kết nối thường trực và thường không có public IP. Server giữ **Command** ở trạng thái pending; device tự poll `GET /api/device/commands` theo chu kỳ rồi ack kết quả. Lệnh đi theo vòng đời pending → delivered → acked/expired.

## Considered Options
- Polling (chọn): device chỉ cần client HTTP outbound; độ trễ bằng poll interval (10s).
- Webhook (server POST tới device): độ trễ thấp, nhưng đòi device public IP/tunnel và cơ chế retry riêng.
- WebSocket long-poll: real-time, nhưng thêm kết nối maintained + xử lý reconnect cho vài trăm device là không đáng.