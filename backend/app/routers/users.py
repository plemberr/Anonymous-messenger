import secrets

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth import get_current_user, get_ready_user
from ..db import get_db
from ..errors import err
from ..models import User
from ..ratelimit import rate_limit
from ..schemas import USER_NAME_RE, ErrorOut, UserNameCheckOut, UserNameSuggestOut, UserPublic, UserSearchOut

router = APIRouter(prefix="/users", tags=["Пользователи"], responses={401: {"model": ErrorOut}})

_ADJ = ["quiet", "swift", "amber", "lunar", "silent", "brave", "misty", "cosmic", "frozen", "golden", "hidden", "wild"]
_NOUN = ["fox", "owl", "wolf", "raven", "lynx", "otter", "falcon", "panda", "heron", "badger", "comet", "willow"]


@router.get(
    "/search",
    response_model=UserSearchOut,
    summary="Поиск собеседника по user_name",
    dependencies=[Depends(rate_limit("user-search", 30))],
    responses={403: {"model": ErrorOut}, 429: {"model": ErrorOut}},
)
async def search_users(
    q: str = Query(pattern=USER_NAME_RE, description="Начало user_name, минимум 3 символа"),
    me: User = Depends(get_ready_user),
    db: AsyncSession = Depends(get_db),
):
    """Поиск по префиксу, до 10 результатов, себя не возвращает. Минимальная длина запроса и лимит частоты
    затрудняют перебор всех пользователей."""
    rows = await db.scalars(
        select(User)
        .where(User.user_name.startswith(q.lower(), autoescape=True), User.id != me.id)
        .order_by(User.user_name)
        .limit(10)
    )
    return UserSearchOut(items=[UserPublic.model_validate(u) for u in rows])


@router.get(
    "/username/suggest",
    response_model=UserNameSuggestOut,
    summary="Сгенерировать случайный свободный user_name",
    dependencies=[Depends(rate_limit("username-suggest", 30))],
    responses={429: {"model": ErrorOut}},
)
async def suggest_username(_: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    for _attempt in range(10):
        name = f"{secrets.choice(_ADJ)}_{secrets.choice(_NOUN)}_{secrets.randbelow(10000):04d}"
        if not await db.scalar(select(User.id).where(User.user_name == name)):
            return UserNameSuggestOut(user_name=name)
    raise err(503, "suggest_failed", "Не удалось подобрать имя, попробуйте ещё раз")


@router.get(
    "/username/check",
    response_model=UserNameCheckOut,
    summary="Проверить, свободен ли user_name",
    dependencies=[Depends(rate_limit("username-check", 30))],
    responses={429: {"model": ErrorOut}},
)
async def check_username(
    user_name: str = Query(pattern=USER_NAME_RE),
    me: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    name = user_name.lower()
    taken = await db.scalar(select(User.id).where(User.user_name == name, User.id != me.id))
    return UserNameCheckOut(user_name=name, available=taken is None)
