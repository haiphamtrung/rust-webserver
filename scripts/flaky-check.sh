#!/usr/bin/env bash
# Chạy verify.sh nhiều lần SONG SONG để phát hiện flaky test.
# Mỗi instance dùng port + DB riêng nên không đụng nhau.
#
#   ./scripts/flaky-check.sh            # mặc định 8 vòng, song song 4
#   ROUNDS=20 PARALLEL=10 ./scripts/flaky-check.sh
set -u
cd "$(dirname "$0")/.."

ROUNDS="${ROUNDS:-8}"
PARALLEL="${PARALLEL:-4}"
export PATH="$HOME/.cargo/bin:$PATH"

# Build trước để các vòng không phải cargo build đồng thời (tránh lock target/).
cargo build 2>/dev/null || { echo "cargo build thất bại"; exit 1; }

WORKDIR="${WORKDIR:-/tmp/flaky-check.$$}"
rm -rf "$WORKDIR"
mkdir -p "$WORKDIR"
# Dọn log khi thoát CHỈ khi không có vòng fail; giữ lại log vòng fail để debug.
cleanup() {
  local any_fail=0
  for f in "$WORKDIR"/run-*.log; do
    [ -e "$f" ] || continue
    grep -q "VERIFY OK" "$f" || any_fail=1
  done
  [ "$any_fail" = "0" ] && rm -rf "$WORKDIR"
  return 0
}
trap cleanup EXIT

run_one() {
  local n="$1"
  local log="$WORKDIR/run-$n.log"
  # Port = PID cha + n*137, trong [41000,55000): 2 vòng cùng lần chạy luôn khác
  # nhau (137 không chia 10000); chạy song song 2 lần flaky-check có thể trùng
  # nhưng verify.sh có retry bind 5 lần nên vẫn chịu được.
  PORT=$((41000 + ($$ + n * 137) % 13000))
  # BẮT BUỘC export: verify.sh dùng ${PORT:-3100} — không export thì subprocess
  # không thấy biến shell thông thường -> mọi vòng cùng dùng port 3100 + DB
  # verify-app.db dùng chung -> đụng độ nhãn dán (bug từng gặp: 0/6 pass).
  PORT="$PORT" \
  DATABASE_URL="$WORKDIR/flaky-$n.db" \
  ./verify.sh > "$log" 2>&1
  local rc=$?
  if [ $rc -eq 0 ]; then
    echo "PASS  vòng $n"
  else
    echo "FAIL  vòng $n  (rc=$rc, xem $log)"
  fi
  return $rc
}

echo "Flaky check: $ROUNDS vòng, song song $PARALLEL (log: $WORKDIR/run-*.log)"

# Giới hạn song song bằng job control: mỗi khi đủ PARALLEL tiến trình,
# wait một tiến trình bất kỳ xong rồi mới spawn tiếp.
spawned=0
for i in $(seq 1 "$ROUNDS"); do
  if [ "$spawned" -ge "$PARALLEL" ]; then
    wait -n
    spawned=$((spawned - 1))
  fi
  run_one "$i" &
  spawned=$((spawned + 1))
done
wait

# Đếm lại kết quả từ log (tin cậy hơn wait theo từng pid).
passed=$(grep -l "VERIFY OK" "$WORKDIR"/run-*.log 2>/dev/null | wc -l)
failed=$((ROUNDS - passed))

echo "=============================="
echo "KẾT QUẢ: $passed pass, $failed fail / $ROUNDS vòng"
echo "=============================="
if [ "$failed" -gt 0 ]; then
  echo "Có vòng fail — kiểm tra log:"
  grep -l "✘\|❌\|FAIL" "$WORKDIR"/run-*.log 2>/dev/null | while read -r f; do
    echo "--- $f ---"
    grep -B1 "✘\|❌" "$f" | head -20
  done
  exit 1
fi
echo "✅ Không phát hiện flaky"