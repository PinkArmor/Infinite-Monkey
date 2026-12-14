#!/usr/bin/env bash
# Khởi động các lab cục bộ của mục B trên loopback. Chạy từ thư mục gốc repo:
#   bash docs/do-luong/2026-12-08-danh-gia-lai/scripts/start_labs.sh <thư mục log ngoài repo> [cổng...]
# Không nêu cổng thì khởi động mọi lab; nêu cổng (ví dụ 9001 9009) thì chỉ khởi động các lab
# đó. Máy đo chỉ có 2,9 GB RAM nên mỗi lượt chỉ bật lab mà họ đang đo cần.
# Dừng: kill $(cat <thư mục log>/pids)
# Lab SSTI: chỉ Jinja2 (trong gateway) và ERB khởi động được trên máy này; Twig, Smarty và
# FreeMarker cần tải thư viện qua mạng nên không khởi động. Lab Authentication: runtime
# .NET không có SDK trên máy này nên không khởi động; supervisor của lab chỉ chạy trên
# Windows nên từng runtime được khởi động tay theo đúng lệnh trong supervisor.py.
set -u
LOGS="${1:?cần thư mục log}"
shift
ONLY=" $* "
export PYTHONUNBUFFERED=1  # log truy cập của lab ghi ngay, để đếm được request lab nhận
ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
PY="$ROOT/.venv/bin/python"
B="$ROOT/backend"
AUTH="$B/labs/authentication/runtimes"
mkdir -p "$LOGS/build"
: >> "$LOGS/pids"

run() { # tên, thư mục, lệnh...
  local name="$1" dir="$2"; shift 2
  local port="${name#lab-}"; port="${port%%-*}"
  if [ "$ONLY" != "  " ] && [[ "$ONLY" != *" $port "* ]]; then return; fi
  ( cd "$dir" && exec "$@" ) > "$LOGS/$name.log" 2>&1 &
  echo $! >> "$LOGS/pids"
}
want() { [ "$ONLY" = "  " ] || [[ "$ONLY" == *" $1 "* ]]; }
uv() { run "$1" "$B" "$PY" -m uvicorn "$2" --host 127.0.0.1 --port "$3" "${@:4}"; }

uv lab-9001-xss labs.xss.service:app 9001
run lab-9014-ssti-erb "$B" ruby labs/ssti/ruby/erb_lab.rb
run lab-9002-ssti-gateway "$B" env PYTHONPATH="$B/app/services" \
  ERB_UPSTREAM=http://127.0.0.1:9014/ssti/erb \
  "$PY" -m uvicorn main:app --app-dir labs/ssti/gateway --host 127.0.0.1 --port 9002 \
  --no-server-header
uv lab-9003-cmdi labs.command_injection:app 9003
uv lab-9004-cmdi-holdout labs.command_injection_holdout:app 9004
uv lab-9005-cmdi-windows labs.command_injection_windows:app 9005
uv lab-9006-xxe labs.xxe:app 9006
uv lab-9007-jwt labs.jwt_oauth:app 9007
uv lab-9008-context labs.context_access:app 9008
uv lab-9009-sqli labs.sql_injection:app 9009
uv lab-9010-auth labs.authentication.service:create_app 9010 --factory
uv lab-9020-authz labs.authorization.service:create_app 9020 --factory

run lab-9112-auth-php "$AUTH/php" php -S 127.0.0.1:9112 router.php
run lab-9113-auth-node "$AUTH/node" node server.js
# Dựng sẵn một lần: javac và go build tốn vài trăm MB, không nên chạy cùng lúc với mô hình.
want 9114 && [ ! -f "$LOGS/build/java/AuthLab.class" ] && javac -encoding UTF-8 -cp "$AUTH/java/lib/*:$AUTH/java" -d "$LOGS/build/java" \
  "$AUTH/java/AuthLab.java" > "$LOGS/build/javac.log" 2>&1
run lab-9114-auth-java "$AUTH/java" java -Xmx96m -cp "$AUTH/java/lib/*:$LOGS/build/java" AuthLab
want 9115 && [ ! -x "$LOGS/build/authlab" ] && ( cd "$AUTH/go" && go build -o "$LOGS/build/authlab" . ) > "$LOGS/build/go.log" 2>&1
run lab-9115-auth-go "$AUTH/go" "$LOGS/build/authlab"
run lab-9117-auth-ruby "$AUTH/ruby" ruby server.rb
echo "đã khởi động, pid ở $LOGS/pids"
