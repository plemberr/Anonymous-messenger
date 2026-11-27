"""Проверка access-токена и получение текущего пользователя."""

import uuid

import jwt
from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from .db import get_db
from .errors import err
from .models import User
from .security import decode_access_token

bearer = HTTPBearer(auto_error=False, description="Access-токен из POST /auth/login | /auth/register | /auth/refresh")


async def verify_token(token: str) -> dict:
    try:
        claims = decode_access_token(token)
        uuid.UUID(claims["sub"])
    except (jwt.PyJWTError, ValueError):
        raise err(401, "invalid_token", "Токен недействителен или истёк") from None
    return claims


async def get_claims(creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> dict:
    if creds is None:
        raise err(401, "unauthorized", "Требуется заголовок Authorization: Bearer <token>")
    return await verify_token(creds.credentials)


async def get_current_user(claims: dict = Depends(get_claims), db: AsyncSession = Depends(get_db)) -> User:
    user = await db.get(User, uuid.UUID(claims["sub"]))
    if user is None:  # аккаунт удалён, а токен ещё не истёк
        raise err(401, "invalid_token", "Пользователь не найден")
    return user


async def get_ready_user(user: User = Depends(get_current_user)) -> User:
    """Пользователь, завершивший шаг 2 регистрации (выбрал user_name). Нужен всем «рабочим» методам."""
    if user.user_name is None:
        raise err(403, "profile_incomplete", "Сначала задайте user_name: PUT /api/v1/me/username")
    return user
