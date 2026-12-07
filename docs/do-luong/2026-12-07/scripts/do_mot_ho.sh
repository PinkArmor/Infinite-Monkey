#!/usr/bin/env bash
# Đo một họ của mục B trên một Backend vừa khởi động lại, chỉ bật lab họ đó cần.
#   bash docs/do-luong/2026-12-07/scripts/do_mot_ho.sh <thư mục log> <họ> <tag> <cổng lab...>
# Máy đo chỉ có 2,9 GB RAM, mô hình qwen nằm một phần trên RAM. Khi Backend đã nạp nhiều
# kho tri thức và nhiều lab cùng chạy, nhân Linux đã ba lần diệt tiến trình mô hình giữa
# lượt đo (07/12/2026). Vì vậy mỗi họ được đo trên một Backend mới, không biến môi trường,
# và mô hình được gọi thử một lần trước ca đầu tiên để lần nạp mô hình không rơi vào ca đo.
set -u
LOGS="${1:?thư mục log}"; FAMILY="${2:?họ}"; TAG="${3:?tag}"; shift 3
ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
HERE="$ROOT/docs/do-luong/2026-12-07/scripts"
mkdir -p "$LOGS"; touch "$LOGS/pids"

[ -s "$LOGS/pids" ] && kill $(cat "$LOGS/pids") 2>/dev/null
: > "$LOGS/pids"
[ -s "$LOGS/backend.pid" ] && kill "$(cat "$LOGS/backend.pid")" 2>/dev/null
sleep 3

( cd "$ROOT/backend" && exec env -u ANALYZER_MODE -u COMMAND_INJECTION_PLANNER -u LLM_BASE_URL \
    -u LLM_MODEL -u LLM_TIMEOUT_SECONDS -u FAMILY_REVIEW -u RAG_RETRIEVER PYTHONUNBUFFERED=1 \
    ../.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 ) \
  > "$LOGS/backend-$FAMILY-$TAG.log" 2>&1 &
echo $! > "$LOGS/backend.pid"
bash "$HERE/start_labs.sh" "$LOGS" "$@" > /dev/null
for _ in $(seq 60); do
  curl -s -m 2 -o /dev/null http://127.0.0.1:8000/docs && break; sleep 1
done
# Gọi thử mô hình bằng đúng tham số Backend dùng (num_ctx 4096) để mô hình nằm sẵn trong bộ nhớ.
curl -s -m 120 -o /dev/null http://127.0.0.1:11434/api/generate \
  -d '{"model":"qwen3.5:2b","prompt":"ok","stream":false,"think":false,"options":{"num_predict":1,"num_ctx":4096,"temperature":0}}'
sleep 3
echo "== $FAMILY $TAG $(date -Is) commit $(git -C "$ROOT" rev-parse --short HEAD) lab: $*"
free -m | sed -n 2,3p
"$ROOT/.venv/bin/python" -u "$HERE/harness.py" --family "$FAMILY" --tag "$TAG"
echo "== xong $FAMILY $TAG $(date -Is); số lần nhân diệt tiến trình vì hết bộ nhớ từ lúc khởi động máy: $(dmesg 2>/dev/null | grep -c 'Out of memory')"
