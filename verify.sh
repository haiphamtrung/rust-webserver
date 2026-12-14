#!/usr/bin/env bash
# verify.sh — smoke test end-to-end theo SPEC.md
# Chạy: ./verify.sh  (exit code 0 nếu tất cả pass, khác 0 nếu có fail)
set -u
cd "$(dirname "$0")"

# Tìm cargo kể cả khi không có trong PATH
if ! command -v cargo > /dev/null 2>&1; then
  [ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
fi
command -v cargo > /dev/null 2>&1 || { echo "✘ không tìm thấy cargo"; exit 1; }

PORT="${PORT:-3100}"                     # port riêng để không đụng server đang chạy
BASE="http://localhost:$PORT"
export PORT
export JWT_SECRET="${JWT_SECRET:-smoke-test-secret-0123456789}"
export ADMIN_USER=admin ADMIN_PASS="ChaoRust2024!"
export DATABASE_URL="${DATABASE_URL:-$PWD/data/verify-app.db}"
export LOGIN_WINDOW_SECS=15                 # rút ngắn cửa sổ rate-limit để verify không phải sleep 60s.
#                                      # >= 15s: chuỗi login sai case 16b (Argon2 mỗi
#                                      # request ~0.26s) phải CHẠY XONG trong cửa sổ kể cả khi
#                                      # 8 verify song song làm máy chậm gấp nhiều lần; cửa sổ
#                                      # 3s từng khiến bộ đếm reset giữa chừng -> flaky.
export COMMAND_TTL_SECS=1                   # command hết hạn sau 1s để verify case expired nhanh
export ALERT_CHECK_SECS=1                   # task alerting quét mỗi 1s để verify nhanh
export DEVICE_OFFLINE_SECS=5                # ngưỡng offline để verify case alert nhanh (5s cho dư trễ máy bận, xem scripts/flaky-check.sh)
export COMMAND_TTL_SECS=5                   # TTL command 5s — ack phải xảy ra trong vòng TTL kể cả khi máy quá tải
rm -f "$DATABASE_URL"

PASS=0; FAIL=0
SERVER_PID=""

cleanup() { [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null; wait "$SERVER_PID" 2>/dev/null; }
trap cleanup EXIT

# --- check helper: PASS/FAIL theo điều kiện ---
check() { # check "<tên case>" <điều kiện: 0=true>
  local name="$1"; local ok="$2"
  if [ "$ok" = "0" ]; then
    printf '✔ %-55s\n' "$name"; PASS=$((PASS+1))
  else
    printf '✘ %-55s\n' "$name"; FAIL=$((FAIL+1))
  fi
}

echo "=== Build ==="
# Log theo PID để chạy song song nhiều instance không ghi đè nhau (scripts/flaky-check.sh).
BUILD_LOG="/tmp/verify_build.$$.log"
SERVER_LOG="/tmp/verify_server.$$.log"
if ! cargo build -q 2> "$BUILD_LOG"; then
  echo "✘ build thất bại:"; cat "$BUILD_LOG"; rm -f "$BUILD_LOG"; exit 1
fi
rm -f "$BUILD_LOG"

echo "=== Start server (port $PORT) ==="
# Thử bind tối đa 5 lần: port có thể còn bận do instance song song trước
# đó chưa kịp giải phóng (TIME_WAIT — hay gặp khi chạy qua flaky-check.sh).
SERVER_PID=""
# Khi máy quá tải (8 verify song song), một attempt có thể cần nhiều lần thử:
# vòng bind chỉ là 5 lần x sleep 1 (~5s), không đủ nếu port cũ còn kẹt do
# instance trước chưa kịp chết hẳn -> nhân đôi số attempt lên 10.
for attempt in $(seq 1 10); do
  # Trước mỗi attempt: chờ port thật sự trống (không ai LISTEN) tối đa 10s.
  # Máy busy (8 verify song song) làm server cũ của attempt trước chưa kịp
  # giải phóng -> bind ngay sẽ dính "Address already in use". Dùng bash /dev/tcp
  # probe LISTEN (khác với TIME_WAIT — TIME_WAIT không chặn bind mới có SO_REUSEADDR).
  for w in $(seq 1 50); do
    (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && { exec 3>&- 3<&-; { sleep 0.2; continue; }; }
    break
  done
  ./target/debug/rust-webserver > "$SERVER_LOG" 2>&1 &
  SERVER_PID=$!
  ok=0
  for i in $(seq 1 50); do
    curl -sf "$BASE/health" > /dev/null 2>&1 && { ok=1; break; }
    kill -0 "$SERVER_PID" 2>/dev/null || break   # server chết (bind lỗi) -> thử lại
    sleep 0.2
  done
  [ "$ok" = "1" ] && break
  kill "$SERVER_PID" 2>/dev/null; wait "$SERVER_PID" 2>/dev/null
  sleep 1
done
if [ "$ok" != "1" ]; then
  echo "✘ server không khởi động được — xem $SERVER_LOG"; cat "$SERVER_LOG"; rm -f "$SERVER_LOG"; exit 1
fi

echo
echo "=== Smoke tests (theo SPEC.md) ==="

# 1. GET /health public
body=$(curl -s "$BASE/health")
echo "$body" | grep -q '"status":"ok"'; check "GET /health -> 200 status:ok" $?

# 2. GET / trang chủ tĩnh (SPEC §7.1: phải là API console có form đăng nhập)
code=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/")
[ "$code" = "200" ]; check "GET / -> 200 (static index.html)" $?
html=$(curl -s "$BASE/")
echo "$html" | grep -q 'id="login-form"' && echo "$html" | grep -q 'id="refresh-btn"'; check "GET / -> API console (login-form + refresh-btn)" $?

# 3. POST /api/login sai mật khẩu -> 401 (lần sai 1/5 trong cửa sổ 60s — SPEC §5.1)
code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE/api/login" -H "Content-Type: application/json" -d '{"username":"admin","password":"wrong"}')
[ "$code" = "401" ]; check "POST /api/login sai mật khẩu -> 401" $?

# 4. POST /api/login đúng -> cặp token
resp=$(curl -s -X POST "$BASE/api/login" -H "Content-Type: application/json" -d '{"username":"admin","password":"ChaoRust2024!"}')
TOKEN=$(echo "$resp" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("access_token",""))')
REFRESH=$(echo "$resp" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("refresh_token",""))')
[ -n "$TOKEN" ] && [ -n "$REFRESH" ]; check "POST /api/login đúng -> nhận cặp token" $?

# 5. Protected không token -> 401
body=$(curl -s "$BASE/api/hello")
echo "$body" | grep -q "thiếu header"; check "GET /api/hello không token -> 401 + error" $?

# 6. Protected token giả -> 401
code=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/api/hello" -H "Authorization: Bearer fake.token.here")
[ "$code" = "401" ]; check "GET /api/hello token giả -> 401" $?

# 7. Protected token hết hạn -> 401 (tự tạo token exp quá khứ)
EXPIRED=$(python3 - "$JWT_SECRET" <<'PYEOF'
import sys, json, hmac, hashlib, base64, time
secret = sys.argv[1].encode()
def b64(d): return base64.urlsafe_b64encode(d).rstrip(b"=")
header = b64(json.dumps({"alg":"HS256","typ":"JWT"}).encode())
claims = b64(json.dumps({"sub":"admin","role":"user","exp":int(time.time())-60}).encode())
sig = b64(hmac.new(secret, header+b"."+claims, hashlib.sha256).digest())
print((header+b"."+claims+b"."+sig).decode())
PYEOF
)
body=$(curl -s "$BASE/api/hello" -H "Authorization: Bearer $EXPIRED")
echo "$body" | grep -q "hết hạn\|không hợp lệ"; check "GET /api/hello token hết hạn -> 401" $?

# 8. Protected token hợp lệ -> 200 + username
body=$(curl -s "$BASE/api/hello" -H "Authorization: Bearer $TOKEN")
echo "$body" | grep -q "Xin chào admin"; check "GET /api/hello token hợp lệ -> 200 + tên user" $?

# 9. POST /api/echo với token
body=$(curl -s -X POST "$BASE/api/echo" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"message":"hello"}')
echo "$body" | grep -q '"echo":"hello"'; check "POST /api/echo token hợp lệ -> echo đúng" $?

# 10. /api/* lạ -> 404 JSON (SPEC §4)
code=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/api/khong-ton-tai")
[ "$code" = "404" ]; check "GET /api/* lạ -> 404 JSON" $?

# 11. Route không phải /api lạ -> fallback HTML 200
code=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/trang-chu-bat-ky")
[ "$code" = "200" ]; check "GET route lạ (non-API) -> fallback 200" $?

# 12. POST /api/auth/refresh đúng -> cặp token mới
resp=$(curl -s -X POST "$BASE/api/auth/refresh" -H "Content-Type: application/json" -d "{\"refresh_token\":\"$REFRESH\"}")
NEW_REFRESH=$(echo "$resp" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("refresh_token",""))')
[ -n "$NEW_REFRESH" ] && [ "$NEW_REFRESH" != "$REFRESH" ]; check "POST /api/auth/refresh đúng -> cặp token mới" $?

# 13. Dùng lại refresh token cũ (rotation) -> 401
body=$(curl -s -X POST "$BASE/api/auth/refresh" -H "Content-Type: application/json" -d "{\"refresh_token\":\"$REFRESH\"}")
echo "$body" | grep -q "đã được sử dụng"; check "refresh token dùng lần 2 -> 401 rotation" $?

# 13b. Logout rồi dùng token đó để refresh -> 401 đã thu hồi (SPEC §2.8)
#      Lưu ý: $REFRESH đã bị case 13 dùng (rotation) -> phải login lại lấy token tươi
PAIR2=$(curl -s -X POST "$BASE/api/login" -H "Content-Type: application/json" -d '{"username":"admin","password":"ChaoRust2024!"}')
FRESH_RT=$(echo "$PAIR2" | python3 -c 'import sys,json; print(json.load(sys.stdin)["refresh_token"])')
body=$(curl -s -X POST "$BASE/api/auth/logout" -H "Content-Type: application/json" -d "{\"refresh_token\":\"$FRESH_RT\"}")
echo "$body" | grep -q '"status":"logged_out"'; check "POST /api/auth/logout -> logged_out" $?
body=$(curl -s -X POST "$BASE/api/auth/refresh" -H "Content-Type: application/json" -d "{\"refresh_token\":\"$FRESH_RT\"}")
echo "$body" | grep -q "đã bị thu hồi"; check "token đã logout dùng refresh -> 401 thu hồi" $?
body=$(curl -s -X POST "$BASE/api/auth/logout" -H "Content-Type: application/json" -d "{\"refresh_token\":\"$FRESH_RT\"}")
echo "$body" | grep -q "đã bị thu hồi"; check "logout lại token đã thu hồi -> 401" $?

# 13c. Logout token khác (vẫn sống) vẫn OK — thu hồi không lan man
NEW2=$(curl -s -X POST "$BASE/api/auth/refresh" -H "Content-Type: application/json" -d "{\"refresh_token\":\"$NEW_REFRESH\"}" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("refresh_token",""))')
body=$(curl -s -X POST "$BASE/api/auth/logout" -H "Content-Type: application/json" -d "{\"refresh_token\":\"$NEW2\"}")
echo "$body" | grep -q '"status":"logged_out"'; check "logout token khác không bị ảnh hưởng" $?

# 14. Refresh token hết hạn -> 401
EXPIRED_RT=$(python3 - "$JWT_SECRET" <<'PYEOF'
import sys, json, hmac, hashlib, base64, time
secret = sys.argv[1].encode()
def b64(d): return base64.urlsafe_b64encode(d).rstrip(b"=")
header = b64(json.dumps({"alg":"HS256","typ":"JWT"}).encode())
claims = b64(json.dumps({"sub":"admin","role":"user","exp":int(time.time())-60,"typ":"refresh","jti":"jti-verify-exp"}).encode())
sig = b64(hmac.new(secret, header+b"."+claims, hashlib.sha256).digest())
print((header+b"."+claims+b"."+sig).decode())
PYEOF
)
body=$(curl -s -X POST "$BASE/api/auth/refresh" -H "Content-Type: application/json" -d "{\"refresh_token\":\"$EXPIRED_RT\"}")
echo "$body" | grep -q "hết hạn\|không hợp lệ"; check "refresh token hết hạn -> 401" $?

# 15. Dùng refresh token ở protected route -> 401 sai loại
body=$(curl -s "$BASE/api/hello" -H "Authorization: Bearer $NEW_REFRESH")
echo "$body" | grep -q "sai loại token"; check "refresh token gọi protected -> 401 sai loại" $?

# 16. /health không đòi token sau tất cả request trên
code=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/health")
[ "$code" = "200" ]; check "GET /health vẫn public sau mọi test" $?

# 16b. Rate limiting /api/login (SPEC §5.1): LOGIN_MAX_FAILS lần sai liên tiếp
#      từ 127.0.0.1 trong LOGIN_WINDOW_SECS -> lần kế tiếp phải 429 + Retry-After.
#      Chuỗi phải gửi LIÊN TỤC (không chen sleep/giãn cách) gồm LOGIN_MAX_FAILS
#      request liên tiếp: lần sai chạm ngưỡng vẫn trả 401 (SPEC §5.1 "lần thứ 6
#      trở đi"), lần sai kế tiếp gặp bộ đếm đã đủ ngưỡng -> 429. Không sleep vì
#      máy busy làm chuỗi kéo dài > LOGIN_WINDOW_SECS -> bộ đếm reset giữa
#      chừng, không bao giờ chạm ngưỡng (flaky từng gặp khi chạy song song).
MAXF="${LOGIN_MAX_FAILS:-5}"
for i in $(seq 1 "$MAXF"); do
  curl -s -o /dev/null -X POST "$BASE/api/login" -H "Content-Type: application/json" -d '{"username":"admin","password":"sai-lien-tuc"}'
done
hdr=$(curl -s -D - -o /dev/null -X POST "$BASE/api/login" -H "Content-Type: application/json" -d '{"username":"admin","password":"sai-lien-tuc"}')
echo "$hdr" | grep -q "^HTTP/1.1 429"; check "$MAXF lần login sai -> lần kế tiếp 429" $?
RA=$(echo "$hdr" | grep -i '^retry-after:' | tr -d '\r' | awk '{print $2}')
[ -n "$RA" ] && [ "$RA" -ge 1 ] 2>/dev/null; check "429 kèm header Retry-After >= 1" $?
# Login đúng khi đang bị chặn vẫn 429 (không verify credential — SPEC §5.1)
code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE/api/login" -H "Content-Type: application/json" -d '{"username":"admin","password":"ChaoRust2024!"}')
[ "$code" = "429" ]; check "login ĐÚNG khi đang bị chặn -> vẫn 429" $?

# 16c. IoT Phase 1 (SPEC §10–§13): device CRUD + token + telemetry + state.
#      Lưu ý: case 16b vừa chặn login từ 127.0.0.1 -> chờ hết cửa sổ
#      (LOGIN_WINDOW_SECS=3 từ đầu script) rồi login lại lấy token tươi.
sleep 16   # > LOGIN_WINDOW_SECS=15 để chắc chắn cửa sổ đã trôi
# Retry login tối đa 10 lần (cách nhau 1s): nếu chuỗi 16b phía trên kéo dài làm
# cửa sổ chưa hết, chờ thêm thay vì fail ngay (chống flaky khi máy busy).
for i in $(seq 1 10); do
  PAIR2=$(curl -s -X POST "$BASE/api/login" -H "Content-Type: application/json" -d '{"username":"admin","password":"ChaoRust2024!"}')
  TOKEN=$(echo "$PAIR2" | python3 -c 'import sys,json; print(json.load(sys.stdin).get("access_token",""))' 2>/dev/null)
  [ -n "$TOKEN" ] && break
  sleep 1
done
[ -n "$TOKEN" ]; check "login lại sau rate-limit -> access token cho case IoT" $?
DEV=$(curl -s -X POST "$BASE/api/admin/devices" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"name":"cam-bien-verify"}')
DEV_ID=$(echo "$DEV" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
DEV_TOKEN=$(echo "$DEV" | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')
[ -n "$DEV_ID" ] && [ -n "$DEV_TOKEN" ]; check "POST /api/admin/devices -> id + token 1 lần" $?

code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE/api/device/telemetry" \
  -H "X-Device-Token: $DEV_TOKEN" -H "Content-Type: application/json" \
  -d '{"ts":'"$(date +%s)"',"values":{"temp":27.5,"hum":80}}')
[ "$code" = "200" ]; check "POST /api/device/telemetry token đúng -> 200" $?

code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE/api/device/telemetry" \
  -H "X-Device-Token: sai-token" -H "Content-Type: application/json" \
  -d '{"ts":1,"values":{"a":1}}')
[ "$code" = "401" ]; check "telemetry token sai -> 401" $?

body=$(curl -s "$BASE/api/admin/devices/$DEV_ID/state" -H "Authorization: Bearer $TOKEN")
echo "$body" | grep -q '"key":"temp"' && echo "$body" | grep -q '"key":"hum"'; check "GET /api/admin/devices/{id}/state -> temp+hum" $?

body=$(curl -s "$BASE/api/admin/devices" -H "Authorization: Bearer $TOKEN")
echo "$body" | grep -q '"online":true'; check "device có telemetry -> online=true (last_seen)" $?

ROT=$(curl -s -X POST "$BASE/api/admin/devices/$DEV_ID/rotate-token" -H "Authorization: Bearer $TOKEN")
ROT_TOKEN=$(echo "$ROT" | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')
code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE/api/device/telemetry" \
  -H "X-Device-Token: $DEV_TOKEN" -H "Content-Type: application/json" -d '{"ts":1,"values":{"a":1}}')
[ "$code" = "401" ]; check "rotate-token -> token cũ bị thu hồi ngay (401)" $?
code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE/api/device/telemetry" \
  -H "X-Device-Token: $ROT_TOKEN" -H "Content-Type: application/json" -d '{"ts":1,"values":{"a":1}}')
[ "$code" = "200" ]; check "rotate-token -> token mới dùng được (200)" $?

code=$(curl -s -o /dev/null -w "%{http_code}" -X DELETE "$BASE/api/admin/devices/$DEV_ID" -H "Authorization: Bearer $TOKEN")
[ "$code" = "200" ]; check "DELETE /api/admin/devices/{id} -> deleted" $?
code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE/api/device/telemetry" \
  -H "X-Device-Token: $ROT_TOKEN" -H "Content-Type: application/json" -d '{"ts":1,"values":{"a":1}}')
[ "$code" = "401" ]; check "device bị xoá -> token chết theo (401)" $?

code=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/api/admin/devices" -H "Authorization: Bearer $TOKEN")
[ "$code" = "200" ]; check "GET /api/admin/devices có JWT -> 200" $?
code=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/api/admin/devices")
[ "$code" = "401" ]; check "GET /api/admin/devices không JWT -> 401" $?

# 16d. IoT Phase 2 (SPEC §12, ADR 0002): command polling + ack + expired.
#      Tạo device riêng vì $DEV_ID bên trên đã bị xoá + token đã rotate.
DEV2=$(curl -s -X POST "$BASE/api/admin/devices" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"name":"cam-bien-verify-2"}')
DEV2_ID=$(echo "$DEV2" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
DEV2_TOKEN=$(echo "$DEV2" | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')
[ -n "$DEV2_ID" ] && [ -n "$DEV2_TOKEN" ]; check "tạo device thứ 2 cho khối command" $?

CMD=$(curl -s -X POST "$BASE/api/admin/devices/$DEV2_ID/commands" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"action":"reboot","params":{"delay":3}}')
CMD_ID=$(echo "$CMD" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
echo "$CMD" | grep -q '"status":"pending"'; check "POST /api/admin/devices/{id}/commands -> 201 pending" $?

body=$(curl -s "$BASE/api/device/commands" -H "X-Device-Token: $DEV2_TOKEN")
echo "$body" | grep -q '"action":"reboot"'; check "GET /api/device/commands -> nhận lệnh pending" $?

body=$(curl -s "$BASE/api/device/commands" -H "X-Device-Token: $DEV2_TOKEN")
echo "$body" | grep -qv '"id":'; POLL_EMPTY=$(echo "$body" | python3 -c 'import sys,json; print(len(json.load(sys.stdin)["commands"]))')
[ "$POLL_EMPTY" = "0" ]; check "poll lần 2 -> hết pending (đã delivered)" $?

code=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/api/device/commands")
[ "$code" = "401" ]; check "poll không X-Device-Token -> 401" $?

code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE/api/device/commands/$CMD_ID/ack" \
  -H "X-Device-Token: $DEV2_TOKEN" -H "Content-Type: application/json" -d '{"ok":true,"result":"done"}')
[ "$code" = "200" ]; check "POST /api/device/commands/{id}/ack ok=true -> 200" $?

body=$(curl -s "$BASE/api/admin/devices/$DEV2_ID/commands" -H "Authorization: Bearer $TOKEN")
echo "$body" | grep -q '"status":"acked"' && echo "$body" | grep -q '"result":"done"'; check "GET admin commands -> acked + result" $?

# Expired: gửi lệnh thứ 2, chờ quá TTL 1s rồi poll -> expired, không nhận được
CMD2=$(curl -s -X POST "$BASE/api/admin/devices/$DEV2_ID/commands" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"action":"late"}')
CMD2_ID=$(echo "$CMD2" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
# Chờ quá TTL 5s để lazy expire chạy; retry vài lần vì expire chỉ xảy ra
# khi có thao tác command mới chạm vào hàng cũ.
for attempt in 1 2 3 4 5 6; do
  sleep 1
  body=$(curl -s "$BASE/api/device/commands" -H "X-Device-Token: $DEV2_TOKEN")
  N_LEFT=$(echo "$body" | python3 -c 'import sys,json; print(len(json.load(sys.stdin)["commands"]))')
  [ "$N_LEFT" = "0" ] && break
done
[ "$N_LEFT" = "0" ]; check "command quá TTL (COMMAND_TTL_SECS=5) -> expired, không poll được" $?

code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE/api/device/commands/$CMD2_ID/ack" \
  -H "X-Device-Token: $DEV2_TOKEN" -H "Content-Type: application/json" -d '{"ok":true}')
[ "$code" = "404" ]; check "ack command expired -> 404" $?

code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$BASE/api/admin/devices/999999/commands" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"action":"x"}')
[ "$code" = "404" ]; check "gửi command cho device không tồn tại -> 404" $?

# 16e. IoT Phase 3 (SPEC §14–§15): telemetry history (purge retention test bằng unit test).
#      DEV2 token lấy từ 16d — token còn sống (16c rotate/xoá DEV1, không đụng DEV2).
DEV2_TELEM=$(curl -s -X POST "$BASE/api/device/telemetry" -H "X-Device-Token: $DEV2_TOKEN" \
  -H "Content-Type: application/json" -d '{"ts":'"$(date +%s)"',"values":{"temp":21.5,"humidity":55}}')
echo "$DEV2_TELEM" | grep -q '"status":"accepted"'; check "device gửi telemetry (2 key) -> accepted" $?

body=$(curl -s "$BASE/api/admin/devices/$DEV2_ID/history" -H "Authorization: Bearer $TOKEN")
N_PTS=$(echo "$body" | python3 -c 'import sys,json; print(json.load(sys.stdin)["count"])')
[ "$N_PTS" = "2" ]; check "GET /api/admin/devices/{id}/history -> 2 points (temp+humidity)" $?

body=$(curl -s "$BASE/api/admin/devices/$DEV2_ID/history?key=temp" -H "Authorization: Bearer $TOKEN")
N_K=$(echo "$body" | python3 -c 'import sys,json; print(len(json.load(sys.stdin)["points"]))')
V0=$(echo "$body" | python3 -c 'import sys,json; print(json.load(sys.stdin)["points"][0]["value"])')
[ "$N_K" = "1" ] && [ "$V0" = "21.5" ]; check "history?key=temp -> lọc đúng 1 key, value 21.5" $?

code=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/api/admin/devices/999999/history" -H "Authorization: Bearer $TOKEN")
[ "$code" = "404" ]; check "history device không tồn tại -> 404" $?

# 16f. IoT Phase 4 (SPEC §19): alerting offline — device online baseline rồi
#      mất telemetry quá DEVICE_OFFLINE_SECS=2 -> task nền phải ghi alert offline.
# Đợi task alerting chạy đủ chu kỳ để dev2 ổn định ở trạng thái online
# (baseline) — dùng retry thay vì sleep cố định để không flaky khi máy bận.
for attempt in 1 2 3 4 5 6; do
  sleep 1
  code=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/api/admin/alerts")
  [ "$code" = "401" ] && break
done
code=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/api/admin/alerts")
[ "$code" = "401" ]; check "GET /api/admin/alerts không JWT -> 401" $?

body=$(curl -s "$BASE/api/admin/alerts" -H "Authorization: Bearer $TOKEN")
N0=$(echo "$body" | python3 -c 'import sys,json; print(len(json.load(sys.stdin)["alerts"]))')
[ "$N0" = "0" ]; check "baseline: chưa alert nào (device online, không flood)" $?

# Device im lặng quá ngưỡng DEVICE_OFFLINE_SECS=5 -> task nền phát hiện offline.
# Retry tới ~8s vì chu kỳ quét + ngưỡng 5s có thể lệch nhau vài giây khi máy bận.
for attempt in 1 2 3 4 5 6 7 8; do
  sleep 1
  body=$(curl -s "$BASE/api/admin/alerts?limit=10" -H "Authorization: Bearer $TOKEN")
  echo "$body" | grep -q '"kind":"offline"' && break
done
echo "$body" | grep -q '"kind":"offline"'; check "alert offline xuất hiện khi device hết telemetry" $?

N1=$(echo "$body" | python3 -c 'import sys,json; print(len(json.load(sys.stdin)["alerts"]))')
sleep 4
body=$(curl -s "$BASE/api/admin/alerts?limit=5" -H "Authorization: Bearer $TOKEN")
N2=$(echo "$body" | python3 -c 'import sys,json; print(len(json.load(sys.stdin)["alerts"]))')
[ "$N1" = "$N2" ]; check "trạng thái giữ nguyên -> không alert lặp lại" $?

# 17. Concurrency (SPEC §2.7): 8 request refresh song song cùng 1 token.
#     Lưu ý: case 16b vừa làm 127.0.0.1 bị chặn login — chờ hết Retry-After
#     rồi mới login lại lấy token tươi cho case này.
sleep "${RA:-60}"
PAIR=$(curl -s -X POST "$BASE/api/login" -H "Content-Type: application/json" -d '{"username":"admin","password":"ChaoRust2024!"}')
RACE_RT=$(echo "$PAIR" | python3 -c 'import sys,json; print(json.load(sys.stdin)["refresh_token"])')
RESULTS=$(for i in $(seq 1 8); do
  curl -s -o /dev/null -w "%{http_code}\n" -X POST "$BASE/api/auth/refresh" \
    -H "Content-Type: application/json" -d "{\"refresh_token\":\"$RACE_RT\"}" &
done | sort | uniq -c | awk '{print $2"x"$1}')
N200=$(echo "$RESULTS" | tr ' ' '\n' | grep -o '^200x[0-9]*' | cut -dx -f2)
N401=$(echo "$RESULTS" | tr ' ' '\n' | grep -o '^401x[0-9]*' | cut -dx -f2)
[ "${N200:-0}" = "1" ] && [ "${N401:-0}" = "7" ]; check "8 refresh song song cùng token -> 1 OK, 7x401" $?

echo
echo "================================"
echo "KẾT QUẢ: $PASS pass, $FAIL fail / $((PASS+FAIL)) case"
echo "================================"
[ "$FAIL" -eq 0 ] && echo "✅ VERIFY OK" || { echo "❌ VERIFY FAIL"; exit 1; }
