#!/usr/bin/env bash
# Runs the whole test suite, including the tests that need a real PostgreSQL and Redis, against
# throwaway containers bound to 127.0.0.1 on random ports with a random password.
#
#   make test-real
#
# Needs Docker and the images the compose file already uses (override with
# KORGAN_TEST_PG_IMAGE / KORGAN_TEST_REDIS_IMAGE). Everything is removed on exit.
set -euo pipefail

cd "$(dirname "$0")/.."

PG_IMAGE="${KORGAN_TEST_PG_IMAGE:-postgres:17-alpine}"
REDIS_IMAGE="${KORGAN_TEST_REDIS_IMAGE:-valkey/valkey:8-alpine}"
SUFFIX="$$"
PG_NAME="korgan-test-pg-$SUFFIX"
REDIS_NAME="korgan-test-redis-$SUFFIX"
PASSWORD="$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)"

cleanup() {
    docker rm -f "$PG_NAME" "$REDIS_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker run -d --rm --name "$PG_NAME" -e POSTGRES_PASSWORD="$PASSWORD" \
    -p 127.0.0.1::5432 "$PG_IMAGE" >/dev/null
docker run -d --rm --name "$REDIS_NAME" -p 127.0.0.1::6379 "$REDIS_IMAGE" >/dev/null

for _ in $(seq 1 60); do
    if docker exec "$PG_NAME" pg_isready -U postgres -h 127.0.0.1 >/dev/null 2>&1; then
        break
    fi
    sleep 1
done
docker exec "$PG_NAME" pg_isready -U postgres -h 127.0.0.1 >/dev/null

host_port() { docker port "$1" "$2/tcp" | head -n 1 | sed 's/.*://'; }
PG_PORT="$(host_port "$PG_NAME" 5432)"
REDIS_PORT="$(host_port "$REDIS_NAME" 6379)"

# Some suites (challenger_phase2_empirical) expect an already-migrated database.
docker exec "$PG_NAME" psql -U postgres -v ON_ERROR_STOP=1 -q -c 'CREATE DATABASE korgan_migrated'
cat migrations/*.sql | docker exec -i "$PG_NAME" psql -U postgres -d korgan_migrated -v ON_ERROR_STOP=1 -q >/dev/null

export KORGAN_TEST_DATABASE_URL="postgres://postgres:${PASSWORD}@127.0.0.1:${PG_PORT}/korgan_migrated"
export KORGAN_TEST_REDIS_URL="redis://127.0.0.1:${REDIS_PORT}"

cargo test --locked --all-targets -- --include-ignored --skip bench_
