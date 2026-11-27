"""Криптографические примитивы авторизации: пароли (argon2id), access-JWT, refresh-токены."""

import asyncio
import hashlib
import secrets
import time
from datetime import datetime, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from .config import settings

# Параметры argon2-cffi по умолчанию соответствуют RFC 9106 (low-memory profile: 64 MiB, t=3, p=4).
_ph = PasswordHasher()
_DUMMY_HASH = _ph.hash("dummy-password-for-timing")  # чтобы вход несуществующего логина занимал столько же времени

ALGORITHM = "HS256"


async def hash_password(password: str) -> str:
    return await asyncio.to_thread(_ph.hash, password)  # argon2 — блокирующий и тяжёлый, не держим event loop


async def verify_password(password: str, password_hash: str | None) -> bool:
    """Если password_hash=None (пользователь не найден) всё равно тратим время на проверку заглушки."""

    def _check() -> bool:
        try:
            return _ph.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
        except (VerificationError, InvalidHashError):
            return False

    return await asyncio.to_thread(_check)


def needs_rehash(password_hash: str) -> bool:
    return _ph.check_needs_rehash(password_hash)


def create_access_token(user_id: str) -> str:
    now = int(time.time())
    return jwt.encode(
        {"sub": user_id, "typ": "access", "iat": now, "exp": now + settings.access_ttl_seconds},
        settings.jwt_secret,
        algorithm=ALGORITHM,
    )


def decode_access_token(token: str) -> dict:
    claims = jwt.decode(token, settings.jwt_secret, algorithms=[ALGORITHM], options={"require": ["exp", "iat", "sub"]})
    if claims.get("typ") != "access":
        raise jwt.InvalidTokenError("wrong token type")
    return claims


def new_refresh_token() -> tuple[str, str]:
    """(значение для клиента, sha256 для БД). В БД лежит только хэш — утечка БД не даёт войти."""
    raw = secrets.token_urlsafe(48)
    return raw, hash_refresh_token(raw)


def hash_refresh_token(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def aware(dt: datetime) -> datetime:
    """SQLite возвращает naive-даты; приводим к UTC для сравнений в Python."""
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def check_secret_configured() -> None:
    if len(settings.jwt_secret) < 32:
        raise RuntimeError("MSG_JWT_SECRET не задан или короче 32 символов. Сгенерируйте: openssl rand -hex 32 (или запустите ./setup.sh)")
