#!/usr/bin/env bash
# Локальный учебный стенд: PostgreSQL, FastAPI и Vite.
set -euo pipefail
cd -- "$(dirname -- "$0")"
root=$PWD
state="$root/.guardlink"
web_port=5173
api_port=8517
if (( $# )); then
    echo "Использование: ./start.sh" >&2
    exit 2
fi

for tool in uv npm node initdb pg_ctl psql createdb flock; do
    command -v "$tool" >/dev/null || { echo "Для запуска требуется $tool. См. README.md." >&2; exit 1; }
done
install -d -m 700 "$state"
exec 9>"$state/launch.lock"
flock -n 9 || { echo "GuardLink уже запускается из этой папки." >&2; exit 1; }

# Unix-сокет находится в закрытой папке проекта. Системный PostgreSQL может работать параллельно.
export PGHOST="$state" PGPORT=5432 PGUSER="$(id -un)"
export DATABASE_URL="postgresql+psycopg:///guardlink"
export COOKIE_SECURE=false TRUSTED_ORIGINS="http://127.0.0.1:$web_port,http://localhost:$web_port"
export GUARDLINK_API_TARGET="http://127.0.0.1:$api_port"

(cd backend && uv sync --locked --python 3.12)
if [[ ! -x frontend/node_modules/.bin/vite || frontend/package-lock.json -nt frontend/node_modules/.package-lock.json ]]; then
    (cd frontend && npm ci)
fi
if [[ ! -f "$state/data/PG_VERSION" ]]; then
    initdb -D "$state/data" --encoding=UTF8 --auth-local=peer --auth-host=scram-sha-256
fi
api_pid='' web_pid='' started_db=''
stop() {
    [[ -z "$web_pid" ]] || kill "$web_pid" 2>/dev/null || true
    [[ -z "$api_pid" ]] || kill "$api_pid" 2>/dev/null || true
    wait || true
    [[ -z "$started_db" ]] || pg_ctl -D "$state/data" -m fast -w stop
}
trap stop EXIT
trap 'exit 130' INT TERM
if ! pg_ctl -D "$state/data" status >/dev/null; then
    pg_ctl -D "$state/data" -l "$state/postgres.log" -o '-h "" -k "$PGHOST" -p "$PGPORT"' -w start 9>&-
    started_db=1
fi
if [[ "$(psql -XAt -d postgres -c "SELECT 1 FROM pg_database WHERE datname='guardlink'")" != 1 ]]; then
    createdb guardlink
fi
(cd backend && .venv/bin/alembic upgrade head)
(cd backend && exec .venv/bin/uvicorn guardlink.main:app --host 127.0.0.1 --port "$api_port" --no-access-log --no-proxy-headers) 9>&- &
api_pid=$!
(cd frontend && exec node node_modules/vite/bin/vite.js --host 127.0.0.1 --port "$web_port" --strictPort) 9>&- &
web_pid=$!
wait -n "$api_pid" "$web_pid"
