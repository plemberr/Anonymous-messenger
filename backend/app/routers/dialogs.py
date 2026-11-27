import uuid

from fastapi import APIRouter, Depends, Response
from sqlalchemy import delete, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth import get_ready_user
from ..config import settings
from ..db import get_db
from ..dialog_service import build_dialogs_out, get_dialog_or_404, peer_id_of
from ..errors import err
from ..models import Dialog, DialogReadState, User, UserKey
from ..ratelimit import rate_limit
from ..realtime import manager
from ..schemas import DialogCreateIn, DialogOut, DialogsOut, DialogSettingsIn, ErrorOut, ReadIn

router = APIRouter(
    prefix="/dialogs",
    tags=["Диалоги"],
    responses={401: {"model": ErrorOut}, 403: {"model": ErrorOut, "description": "profile_incomplete"}},
)

NOT_FOUND = {404: {"model": ErrorOut}}


async def _one(db: AsyncSession, dialog: Dialog, viewer: User) -> DialogOut:
    return (await build_dialogs_out(db, [dialog], viewer))[0]


@router.get("", response_model=DialogsOut, summary="Список моих диалогов")
async def list_dialogs(me: User = Depends(get_ready_user), db: AsyncSession = Depends(get_db)):
    """Для каждого диалога: собеседник и его публичный ключ, последнее сообщение (шифртекст), число непрочитанных."""
    dialogs = (await db.scalars(select(Dialog).where(or_(Dialog.user_a_id == me.id, Dialog.user_b_id == me.id)))).all()
    items = await build_dialogs_out(db, list(dialogs), me)
    items.sort(key=lambda d: (d.last_message.created_at if d.last_message else d.created_at), reverse=True)
    return DialogsOut(items=items)


@router.post(
    "",
    status_code=201,
    response_model=DialogOut,
    summary="Создать диалог с пользователем по user_name",
    dependencies=[Depends(rate_limit("dialog-create", 20))],
    responses={
        200: {"model": DialogOut, "description": "диалог с этим пользователем уже существует — возвращается он"},
        404: {"model": ErrorOut, "description": "user_name не найден"},
        409: {"model": ErrorOut, "description": "key_required / peer_key_missing — у кого-то из пары нет публичного ключа"},
        400: {"model": ErrorOut, "description": "нельзя начать диалог с самим собой"},
        429: {"model": ErrorOut},
    },
)
async def create_dialog(body: DialogCreateIn, response: Response, me: User = Depends(get_ready_user), db: AsyncSession = Depends(get_db)):
    """Если `MSG_REQUIRE_ACCEPT=true` (по умолчанию), диалог создаётся в статусе `pending`
    и становится `active` после `POST /dialogs/{id}/accept` от собеседника. Собеседник получает WS-событие `dialog.requested`."""
    peer = await db.scalar(select(User).where(User.user_name == body.peer_user_name))
    if peer is None:
        raise err(404, "user_not_found", "Пользователь не найден")
    if peer.id == me.id:
        raise err(400, "dialog_with_self", "Нельзя начать диалог с самим собой")
    if await db.get(UserKey, me.id) is None:
        raise err(409, "key_required", "Сначала загрузите свой публичный ключ: POST /me/keys")
    if await db.get(UserKey, peer.id) is None:
        raise err(409, "peer_key_missing", "У собеседника ещё нет ключа шифрования")

    a, b = sorted([me.id, peer.id])
    existing = await db.scalar(select(Dialog).where(Dialog.user_a_id == a, Dialog.user_b_id == b))
    if existing:
        response.status_code = 200
        return await _one(db, existing, me)

    dialog = Dialog(user_a_id=a, user_b_id=b, initiator_id=me.id, status="pending" if settings.require_accept else "active")
    db.add(dialog)
    try:
        await db.commit()
    except IntegrityError:  # гонка: диалог только что создал собеседник
        await db.rollback()
        existing = await db.scalar(select(Dialog).where(Dialog.user_a_id == a, Dialog.user_b_id == b))
        response.status_code = 200
        return await _one(db, existing, me)

    await manager.send(peer.id, "dialog.requested", await _one(db, dialog, peer))
    return await _one(db, dialog, me)


@router.get("/{dialog_id}", response_model=DialogOut, summary="Один диалог", responses=NOT_FOUND)
async def get_dialog(dialog_id: uuid.UUID, me: User = Depends(get_ready_user), db: AsyncSession = Depends(get_db)):
    return await _one(db, await get_dialog_or_404(db, dialog_id, me), me)


@router.post(
    "/{dialog_id}/accept",
    response_model=DialogOut,
    summary="Принять запрос на диалог",
    responses={**NOT_FOUND, 403: {"model": ErrorOut, "description": "принять может только приглашённый"}},
)
async def accept_dialog(dialog_id: uuid.UUID, me: User = Depends(get_ready_user), db: AsyncSession = Depends(get_db)):
    """Отклонить запрос = `DELETE /dialogs/{id}`."""
    dialog = await get_dialog_or_404(db, dialog_id, me)
    if dialog.initiator_id == me.id:
        raise err(403, "not_invitee", "Принять запрос может только приглашённый собеседник")
    if dialog.status != "active":
        dialog.status = "active"
        await db.commit()
        await manager.send(dialog.initiator_id, "dialog.accepted", await _one(db, dialog, await db.get(User, dialog.initiator_id)))
    return await _one(db, dialog, me)


@router.patch(
    "/{dialog_id}/settings",
    response_model=DialogOut,
    summary="Настройки диалога: таймер автоудаления сообщений",
    responses=NOT_FOUND,
)
async def update_settings(
    dialog_id: uuid.UUID, body: DialogSettingsIn, me: User = Depends(get_ready_user), db: AsyncSession = Depends(get_db)
):
    """Любой из двух участников может включить/выключить таймер. Действует только на новые сообщения."""
    dialog = await get_dialog_or_404(db, dialog_id, me)
    dialog.message_ttl_seconds = body.message_ttl_seconds
    await db.commit()
    peer = await db.get(User, peer_id_of(dialog, me.id))
    await manager.send(peer.id, "dialog.settings_changed", await _one(db, dialog, peer))
    return await _one(db, dialog, me)


@router.post("/{dialog_id}/read", status_code=204, summary="Отметить сообщения прочитанными", responses=NOT_FOUND)
async def mark_read(dialog_id: uuid.UUID, body: ReadIn, me: User = Depends(get_ready_user), db: AsyncSession = Depends(get_db)):
    """Нужно только для счётчика непрочитанных. Собеседнику информация о прочтении НЕ передаётся."""
    await get_dialog_or_404(db, dialog_id, me)
    state = await db.get(DialogReadState, (dialog_id, me.id))
    if state is None:
        db.add(DialogReadState(dialog_id=dialog_id, user_id=me.id, last_read_message_id=body.last_read_message_id))
    elif body.last_read_message_id > state.last_read_message_id:
        state.last_read_message_id = body.last_read_message_id
    await db.commit()
    return Response(status_code=204)


@router.delete("/{dialog_id}", status_code=204, summary="Удалить диалог (у обоих участников)", responses=NOT_FOUND)
async def delete_dialog(dialog_id: uuid.UUID, me: User = Depends(get_ready_user), db: AsyncSession = Depends(get_db)):
    """Необратимо удаляет диалог и ВСЕ его сообщения (каскадом) у обоих участников. Собеседник получает `dialog.deleted`."""
    dialog = await get_dialog_or_404(db, dialog_id, me)
    peer = peer_id_of(dialog, me.id)
    await db.execute(delete(Dialog).where(Dialog.id == dialog_id))
    await db.commit()
    await manager.send_many([peer, me.id], "dialog.deleted", {"dialog_id": dialog_id})
    return Response(status_code=204)
