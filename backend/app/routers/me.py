from fastapi import APIRouter, Depends, Response
from sqlalchemy import delete, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth import get_current_user
from ..db import get_db
from ..dialog_service import peer_id_of
from ..errors import err
from ..models import Dialog, User, UserKey
from ..ratelimit import client_ip, limiter
from ..realtime import manager
from ..schemas import (
    DeleteAccountIn,
    ErrorOut,
    PasswordChangeIn,
    ProfileOut,
    PublicKeyIn,
    PublicKeyOut,
    TokenOut,
    UserNameIn,
    fingerprint_of,
)
from ..config import settings
from ..security import hash_password, verify_password
from .auth import _clear_cookie, issue_session, revoke_all_sessions

router = APIRouter(prefix="/me", tags=["Профиль"], responses={401: {"model": ErrorOut}})


async def _profile(db: AsyncSession, user: User) -> ProfileOut:
    key = await db.get(UserKey, user.id)
    return ProfileOut(
        id=user.id,
        login=user.login,
        user_name=user.user_name,
        profile_complete=user.user_name is not None,
        key=PublicKeyOut(algorithm=key.algorithm, public_key=key.public_key, fingerprint=key.fingerprint) if key else None,
        created_at=user.created_at,
    )


async def _check_password(user: User, password: str, request_ip: str) -> None:
    """Проверка пароля для чувствительных действий — с тем же ограничением перебора, что и вход."""
    key = f"pwd-check:{user.id}"
    if limiter.count(key, settings.login_fail_window_seconds) >= settings.login_fail_limit:
        raise err(429, "too_many_attempts", "Слишком много неудачных попыток, попробуйте позже")
    if not await verify_password(password, user.password_hash):
        limiter.hit(key, settings.login_fail_window_seconds)
        raise err(403, "wrong_password", "Неверный пароль")
    limiter.reset(key)


@router.get("", response_model=ProfileOut, summary="Мой профиль (точка входа после логина)")
async def get_me(user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    """Если `user_name` null — фронтенд показывает второе окно регистрации. Если `key` null — клиент генерирует
    пару ключей и вызывает `POST /me/keys`."""
    return await _profile(db, user)


@router.put(
    "/username",
    response_model=ProfileOut,
    summary="Задать (или сменить) user_name",
    responses={409: {"model": ErrorOut, "description": "user_name занят"}},
)
async def set_username(body: UserNameIn, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    taken = await db.scalar(select(User.id).where(User.user_name == body.user_name, User.id != user.id))
    if taken:
        raise err(409, "username_taken", "Этот user_name уже занят")
    user.user_name = body.user_name
    try:
        await db.commit()
    except IntegrityError:  # гонка двух запросов с одним именем
        await db.rollback()
        raise err(409, "username_taken", "Этот user_name уже занят") from None
    return await _profile(db, user)


@router.post(
    "/keys",
    status_code=201,
    response_model=PublicKeyOut,
    summary="Загрузить публичный ключ",
    responses={409: {"model": ErrorOut, "description": "ключ уже загружен"}},
)
async def upload_public_key(body: PublicKeyIn, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    """Приватный ключ клиент генерирует и хранит у себя и на сервер НЕ отправляет. Ключ создаётся один раз:
    замена ключа сделала бы нечитаемой всю историю, поэтому в MVP она не поддерживается."""
    if await db.get(UserKey, user.id):
        raise err(409, "key_exists", "Публичный ключ уже загружен")
    key = UserKey(user_id=user.id, algorithm=body.algorithm, public_key=body.public_key, fingerprint=fingerprint_of(body.public_key))
    db.add(key)
    await db.commit()
    return PublicKeyOut(algorithm=key.algorithm, public_key=key.public_key, fingerprint=key.fingerprint)


@router.post(
    "/password",
    response_model=TokenOut,
    summary="Сменить пароль",
    responses={403: {"model": ErrorOut, "description": "wrong_password"}, 429: {"model": ErrorOut}},
)
async def change_password(body: PasswordChangeIn, response: Response, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    """Завершает **все** сессии на всех устройствах и выдаёт новую для текущего. Уже выданные access-токены
    доживают свой короткий срок (до `MSG_ACCESS_TTL_SECONDS`). На переписку и ключи смена пароля не влияет."""
    await _check_password(user, body.current_password, "")
    user.password_hash = await hash_password(body.new_password)
    await db.commit()
    await revoke_all_sessions(db, user.id)
    return await issue_session(db, response, user.id)


@router.delete(
    "",
    status_code=204,
    summary="Удалить аккаунт и все данные",
    responses={403: {"model": ErrorOut, "description": "wrong_password"}, 429: {"model": ErrorOut}},
)
async def delete_me(body: DeleteAccountIn, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    """Требует пароль. Каскадно удаляет профиль, ключ, сессии, все диалоги и сообщения (у собеседников диалоги тоже
    исчезают)."""
    await _check_password(user, body.password, "")
    dialogs = (await db.scalars(select(Dialog).where(or_(Dialog.user_a_id == user.id, Dialog.user_b_id == user.id)))).all()
    peer_events = [(peer_id_of(d, user.id), d.id) for d in dialogs]

    await db.execute(delete(User).where(User.id == user.id))  # ON DELETE CASCADE чистит всё остальное
    await db.commit()

    for peer, dialog_id in peer_events:
        await manager.send(peer, "dialog.deleted", {"dialog_id": dialog_id})
    await manager.disconnect_user(user.id)
    out = Response(status_code=204)
    _clear_cookie(out)
    return out
