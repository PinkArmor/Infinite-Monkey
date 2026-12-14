#!/usr/bin/env bash
# Đo một họ của mục B trên một Backend vừa khởi động lại, chỉ bật lab họ đó cần.
#   bash docs/do-luong/2026-12-08-danh-gia-lai/scripts/do_mot_ho.sh <thư mục log> <họ> <tag> <cổng lab...>
# Máy đo chỉ có 2,9 GB RAM, mô hình qwen nằm một phần trên RAM. Khi Backend đã nạp nhiều
# kho tri thức và nhiều lab cùng chạy, nhân Linux đã ba lần diệt tiến trình mô hình giữa
# lượt đo (07/12/2026). Vì vậy mỗi họ được đo trên một Backend mới, không biến môi trường,
# và mô hình được gọi thử một lần trước ca đầu tiên để lần nạp mô hình không rơi vào ca đo.
set -u
LOGS="${1:?thư mục log}"; FAMILY="${2:?họ}"; TAG="${3:?tag}"; shift 3
ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
HERE="$ROOT/docs/do-luong/2026-12-08-danh-gia-lai/scripts"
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
# Hai lần nạp lớn không được trùng nhau: gỡ mô hình khỏi bộ nhớ, cho Backend nạp mô hình
# embedding và chỉ mục FAISS của họ đang đo (route retrieve, không gửi gì tới lab), rồi mới
# nạp lại mô hình ngôn ngữ.
curl -s -m 30 -o /dev/null http://127.0.0.1:11434/api/generate -d '{"model":"qwen3.5:2b","keep_alive":0}'
case "$FAMILY" in
  authentication_logic) RETRIEVE=authentication/retrieve ;;
  authorization_logic) RETRIEVE=authorization/retrieve ;;
  jwt_oauth) RETRIEVE=jwt-oauth/retrieve ;;
  context_access_control) RETRIEVE=context-access/retrieve ;;
  *) RETRIEVE= ;;
esac
if [ -n "$RETRIEVE" ]; then
  sleep 5
  curl -s -m 180 -o /dev/null -w "nạp kho tri thức: HTTP %{http_code} sau %{time_total}s\n" \
    -H 'Content-Type: application/json' "http://127.0.0.1:8000/api/v1/$RETRIEVE" \
    -d '{"request":{"method":"GET","url":"http://127.0.0.1:9/khoi-dong","headers":{},"body":""},"response":{"status_code":200,"headers":{},"body":""}}'
fi
# Gọi thử mô hình bằng đúng tham số Backend dùng (num_ctx 4096) để mô hình nằm sẵn trong bộ nhớ.
curl -s -m 120 -o /dev/null http://127.0.0.1:11434/api/generate \
  -d '{"model":"qwen3.5:2b","prompt":"ok","stream":false,"think":false,"options":{"num_predict":1,"num_ctx":4096,"temperature":0}}'
sleep 3
echo "== $FAMILY $TAG $(date -Is) commit $(git -C "$ROOT" rev-parse --short HEAD) lab: $*"
free -m | sed -n 2,3p
"$ROOT/.venv/bin/python" -u "$HERE/harness.py" --family "$FAMILY" --tag "$TAG" ${BO:+--set "$BO"}
echo "== xong $FAMILY $TAG $(date -Is); số lần nhân diệt tiến trình vì hết bộ nhớ từ lúc khởi động máy: $(dmesg 2>/dev/null | grep -c 'Out of memory')"
