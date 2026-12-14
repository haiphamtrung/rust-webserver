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
# (trap được gán sau khi cấp slot xong — xem release_slots phía dưới)

# --- Cấp dải port riêng, không trùng kể cả khi chạy song song nhiều lần ---
# Mỗi instance flaky-check (song song trên cùng máy) giành một "slot" qua
# mkdir nguyên tử trên /tmp/flaky-check.d/slot-<i>: ai tạo trước thắng slot i.
# Port của vòng n = BASE + slot*SLOT + n:
#   - cùng lần chạy: khác n nên khác nhau;
#   - 2 lần chạy song song: khác slot nên KHÔNG BAO GIỜ trùng -> hết race
#     port, không cần phụ thuộc retry bind của verify.sh.
# Giới hạn: slot < 100, ROUNDS <= 255 => port tối đa 41000 + 99*256 + 255.
BASE=41000
SLOT=256           # dung lượng 1 dải port: tối đa 255 vòng
MARKDIR=/tmp/flaky-check.d
mkdir -p "$MARKDIR"
SLOT_IDX=""
for i in $(seq 0 99); do
  if mkdir "$MARKDIR/slot-$i" 2>/dev/null; then
    SLOT_IDX=$i
    echo $$ > "$MARKDIR/slot-$i/pid"   # chủ sở hữu, để dọn đúng slot của mình
    break
  fi
done
if [ -z "$SLOT_IDX" ]; then
  echo "lỗi: hết slot port (>100 lần flaky-check chạy song song)" >&2
  exit 1
fi
release_slots() {
  # Chỉ dọn slot của chính mình (pid khớp) — slot instance khác giữ nguyên.
  local d
  for d in "$MARKDIR"/slot-*; do
    [ -d "$d" ] || continue
    [ "$(cat "$d/pid" 2>/dev/null)" = "$$" ] && rm -f "$d/pid" && rmdir "$d" 2>/dev/null
  done
  return 0
}
trap 'cleanup; release_slots' EXIT

run_one() {
  local n="$1"
  local log="$WORKDIR/run-$n.log"
  # Port = BASE + slot*256 + n — không bao giờ trùng giữa 2 lần chạy song song
  # (khác slot) lẫn giữa các vòng cùng lần chạy (khác n).
  PORT=$((BASE + SLOT_IDX * SLOT + n))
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