import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..db import get_db
from ..errors import err
from ..models import RefreshToken, User, utcnow
from ..ratelimit import client_ip, limiter
from ..schemas import ErrorOut, LoginIn, RegisterIn, TokenOut
from ..security import (
    aware,
    create_access_token,
    hash_password,
    hash_refresh_token,
    needs_rehash,
    new_refresh_token,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["Авторизация"])

COOKIE = "refresh_token"
COOKIE_PATH = "/api/v1/auth"  # кука уходит только на эти методы


def _set_cookie(response: Response, raw: str) -> None:
    response.set_cookie(
        COOKIE, raw, max_age=settings.refresh_ttl_seconds, path=COOKIE_PATH,
        httponly=True, samesite="strict", secure=settings.cookie_secure,
    )


def _clear_cookie(response: Response) -> None:
    response.delete_cookie(COOKIE, path=COOKIE_PATH, httponly=True, samesite="strict", secure=settings.cookie_secure)


async def issue_session(db: AsyncSession, response: Response, user_id: uuid.UUID, family_id: uuid.UUID | None = None) -> TokenOut:
    """Выдаёт пару токенов: access — в теле ответа, refresh — в HttpOnly-куке (недоступна JavaScript)."""
    raw, token_hash = new_refresh_token()
    db.add(RefreshToken(
        user_id=user_id, family_id=family_id or uuid.uuid4(), token_hash=token_hash,
        expires_at=utcnow() + timedelta(seconds=settings.refresh_ttl_seconds),
    ))
    await db.commit()
    _set_cookie(response, raw)
    return TokenOut(access_token=create_access_token(str(user_id)), expires_in=settings.access_ttl_seconds)


async def revoke_all_sessions(db: AsyncSession, user_id: uuid.UUID) -> None:
    await db.execute(update(RefreshToken).where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None)).values(revoked_at=utcnow()))
    await db.commit()


@router.post(
    "/register",
    status_code=201,
    response_model=TokenOut,
    summary="Регистрация: логин + пароль",
    responses={409: {"model": ErrorOut, "description": "login_taken"}, 403: {"model": ErrorOut, "description": "registration_closed"}, 429: {"model": ErrorOut}},
)
async def register(body: RegisterIn, request: Request, response: Response, db: AsyncSession = Depends(get_db)):
    """Шаг 1 регистрации. Email и телефон не запрашиваются. Сразу выдаёт сессию; дальше клиент вызывает
    `GET /me` и, пока `user_name` пуст, показывает шаг 2 (`PUT /me/username`)."""
    if not settings.registration_open:
        raise err(403, "registration_closed", "Регистрация закрыта")
    ip_key = f"register:{client_ip(request)}"
    if limiter.count(ip_key, 3600) >= settings.register_limit_per_hour:
        raise err(429, "rate_limited", "Слишком много регистраций с вашего адреса, попробуйте позже")
    if await db.scalar(select(User.id).where(User.login == body.login)):
        raise err(409, "login_taken", "Этот логин уже занят")
    user = User(login=body.login, password_hash=await hash_password(body.password))
    db.add(user)
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise err(409, "login_taken", "Этот логин уже занят") from None
    limiter.hit(ip_key, 3600)
    return await issue_session(db, response, user.id)


@router.post(
    "/login",
    response_model=TokenOut,
    summary="Вход",
    responses={401: {"model": ErrorOut, "description": "invalid_credentials"}, 429: {"model": ErrorOut, "description": "слишком много неудачных попыток"}},
)
async def login(body: LoginIn, request: Request, response: Response, db: AsyncSession = Depends(get_db)):
    """Защита от перебора: после `MSG_LOGIN_FAIL_LIMIT` неудачных попыток подряд логин (и IP) блокируются на 5 минут.
    Ответ одинаков для «нет такого логина» и «неверный пароль»."""
    window = settings.login_fail_window_seconds
    ip = f"login-ip:{client_ip(request)}"
    key = f"login:{body.login}"
    if limiter.count(key, window) >= settings.login_fail_limit or limiter.count(ip, window) >= settings.login_fail_limit * 3:
        raise err(429, "too_many_attempts", "Слишком много неудачных попыток входа, попробуйте позже")

    user = await db.scalar(select(User).where(User.login == body.login))
    if not await verify_password(body.password, user.password_hash if user else None):
        limiter.hit(key, window)
        limiter.hit(ip, window)
        raise err(401, "invalid_credentials", "Неверный логин или пароль")

    limiter.reset(key)
    if needs_rehash(user.password_hash):  # параметры argon2 усилили — обновляем хэш при удачном входе
        user.password_hash = await hash_password(body.password)
    return await issue_session(db, response, user.id)


@router.post(
    "/refresh",
    response_model=TokenOut,
    summary="Обновить access-токен (по refresh-куке)",
    responses={401: {"model": ErrorOut, "description": "no_refresh_token | invalid_refresh | refresh_reused"}},
)
async def refresh(request: Request, response: Response, db: AsyncSession = Depends(get_db)):
    """Тело запроса пустое — refresh-токен берётся из HttpOnly-куки. **Ротация**: каждый вызов выдаёт новый refresh-токен,
    старый становится недействительным. Если использованный токен предъявлен повторно (признак кражи) — вся цепочка
    сессий отзывается. Допуск `MSG_REFRESH_REUSE_GRACE_SECONDS` защищает от гонки двух вкладок."""
    raw = request.cookies.get(COOKIE)
    if not raw:
        raise err(401, "no_refresh_token", "Нет refresh-токена")
    token = await db.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_refresh_token(raw)))
    now = utcnow()
    if token is None or token.revoked_at is not None or aware(token.expires_at) <= now:
        _clear_cookie(response)
        raise err(401, "invalid_refresh", "Сессия истекла, войдите заново")
    if token.used_at is not None:
        if (now - aware(token.used_at)).total_seconds() > settings.refresh_reuse_grace_seconds:
            # токен уже обменивали, а его предъявляют снова: либо его украли, либо клиент рассинхронизирован → рубим цепочку
            await db.execute(update(RefreshToken).where(RefreshToken.family_id == token.family_id, RefreshToken.revoked_at.is_(None)).values(revoked_at=now))
            await db.commit()
            _clear_cookie(response)
            raise err(401, "refresh_reused", "Обнаружено повторное использование токена, сессия завершена")
        # в пределах допуска — гонка вкладок: выдаём новый токен той же цепочки
    else:
        token.used_at = now
    if await db.get(User, token.user_id) is None:
        raise err(401, "invalid_refresh", "Пользователь не найден")
    return await issue_session(db, response, token.user_id, token.family_id)


@router.post("/logout", status_code=204, summary="Выход (завершает сессию этого устройства)")
async def logout(request: Request, db: AsyncSession = Depends(get_db)):
    raw = request.cookies.get(COOKIE)
    if raw:
        token = await db.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_refresh_token(raw)))
        if token:
            await db.execute(update(RefreshToken).where(RefreshToken.family_id == token.family_id, RefreshToken.revoked_at.is_(None)).values(revoked_at=utcnow()))
            await db.commit()
    out = Response(status_code=204)
    _clear_cookie(out)
    return out
