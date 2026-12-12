#!/usr/bin/env bash
# Thiết lập remote GitHub + push toàn bộ lịch sử + xác nhận CI bật.
# Chạy trên máy CÓ quyền truy cập github.com (môi trường dev này proxy chặn github.com).
#
# Cách dùng (từ máy của bạn, sau khi copy repo):
#   1. Tạo repo rỗng trên GitHub: https://github.com/new
#      - Tên: rust-webserver
#      - KHÔNG tick "Add a README" (repo đã có lịch sử commit local).
#   2. Chạy:  bash scripts/setup-remote.sh
#
# Script幂等 (chạy lại an toàn): remote đã set thì chỉ push lại.
set -euo pipefail

REPO_URL="${1:-https://github.com/haiphamtrung/rust-webserver.git}"
BRANCH="${2:-main}"

cd "$(dirname "$0")/.."

# 1. Remote
if git remote get-url origin >/dev/null 2>&1; then
  echo "[setup-remote] remote origin đã tồn tại: $(git remote get-url origin)"
else
  git remote add origin "$REPO_URL"
  echo "[setup-remote] đã thêm origin -> $REPO_URL"
fi

# 2. Push toàn bộ branch hiện tại
git push -u origin "$BRANCH"
echo "[setup-remote] đã push $BRANCH lên origin"

# 3. Xác nhận
echo "[setup-remote] refs trên remote:"
git ls-remote --heads origin | sed 's/^/    /'

echo
echo "[setup-remote] Xong. Kiểm tra CI: $REPO_URL/actions"
echo "[setup-remote] Workflow chạy: fmt + clippy + test + verify.sh + docker build."