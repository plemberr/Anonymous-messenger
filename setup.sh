#!/usr/bin/env bash
# Создаёт .env со случайными секретами. Запускать один раз перед первым стартом.
set -euo pipefail
cd "$(dirname "$0")"

if [ -f .env ]; then
  echo ".env уже существует"
  exit 0
fi

gen() {
  if command -v openssl >/dev/null 2>&1; then openssl rand -hex 32
  else head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; fi
}

umask 077
cat > .env <<ENV
POSTGRES_PASSWORD=$(gen)
MSG_JWT_SECRET=$(gen)

WEB_BIND=127.0.0.1
WEB_PORT=8080

MSG_COOKIE_SECURE=false
# DOMAIN=chat.example.com

MSG_REGISTRATION_OPEN=true
MSG_REQUIRE_ACCEPT=true
MSG_DOCS_ENABLED=true
ENV

