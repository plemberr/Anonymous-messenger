import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth import get_ready_user
from ..config import settings
from ..db import get_db
from ..dialog_service import get_dialog_or_404, message_out, not_expired, peer_id_of
from ..errors import err
from ..models import Message, User, utcnow
from ..ratelimit import rate_limit
from ..realtime import manager
from ..schemas import ErrorOut, MessageIn, MessageOut, MessagesPage, b64d

router = APIRouter(
    prefix="/dialogs/{dialog_id}/messages",
    tags=["Сообщения"],
    responses={401: {"model": ErrorOut}, 403: {"model": ErrorOut}, 404: {"model": ErrorOut, "description": "диалог не найден"}},
)


@router.get("", response_model=MessagesPage, summary="История сообщений (от новых к старым)")
async def list_messages(
    dialog_id: uuid.UUID,
    before: int | None = Query(default=None, ge=1, description="вернуть сообщения с id меньше указанного"),
    limit: int = Query(default=50, ge=1, le=100),
    me: User = Depends(get_ready_user),
    db: AsyncSession = Depends(get_db),
):
    """Сервер отдаёт только шифртекст. Расшифровка выполняется в браузере."""
    await get_dialog_or_404(db, dialog_id, me)
    q = select(Message).where(Message.dialog_id == dialog_id, not_expired())
    if before is not None:
        q = q.where(Message.id < before)
    rows = list((await db.scalars(q.order_by(Message.id.desc()).limit(limit + 1))).all())
    has_more = len(rows) > limit
    rows = rows[:limit]
    return MessagesPage(items=[message_out(m) for m in rows], next_before=rows[-1].id if has_more else None)


@router.post(
    "",
    status_code=201,
    response_model=MessageOut,
    summary="Отправить зашифрованное сообщение",
    dependencies=[Depends(rate_limit("message-send", 120))],
    responses={
        200: {"model": MessageOut, "description": "повторная отправка с тем же client_msg_id — возвращено уже сохранённое сообщение"},
        409: {"model": ErrorOut, "description": "dialog_not_active — собеседник ещё не принял запрос"},
        413: {"model": ErrorOut, "description": "шифртекст слишком большой"},
        429: {"model": ErrorOut},
    },
)
async def send_message(
    dialog_id: uuid.UUID, body: MessageIn, response: Response, me: User = Depends(get_ready_user), db: AsyncSession = Depends(get_db)
):
    """Клиент шифрует текст до отправки (ECDH → HKDF → AES-256-GCM). Сервер не видит и не может прочитать содержимое.
    Собеседнику уходит WS-событие `message.new`."""
    dialog = await get_dialog_or_404(db, dialog_id, me)
    if dialog.status != "active":
        raise err(409, "dialog_not_active", "Диалог ещё не принят собеседником")
    ciphertext, nonce = b64d(body.ciphertext), b64d(body.nonce)
    if len(ciphertext) > settings.max_ciphertext_bytes:
        raise err(413, "message_too_large", f"Сообщение больше {settings.max_ciphertext_bytes} байт")

    if body.client_msg_id:
        dup = await db.scalar(
            select(Message).where(Message.dialog_id == dialog_id, Message.sender_id == me.id, Message.client_msg_id == body.client_msg_id)
        )
        if dup:
            response.status_code = 200
            return message_out(dup)

    now = utcnow()
    msg = Message(
        dialog_id=dialog_id,
        sender_id=me.id,
        ciphertext=ciphertext,
        nonce=nonce,
        client_msg_id=body.client_msg_id,
        created_at=now,
        expires_at=now + timedelta(seconds=dialog.message_ttl_seconds) if dialog.message_ttl_seconds else None,
    )
    db.add(msg)
    try:
        await db.commit()
    except IntegrityError:  # гонка с тем же client_msg_id
        await db.rollback()
        dup = await db.scalar(
            select(Message).where(Message.dialog_id == dialog_id, Message.sender_id == me.id, Message.client_msg_id == body.client_msg_id)
        )
        response.status_code = 200
        return message_out(dup)

    out = message_out(msg)
    await manager.send_many([peer_id_of(dialog, me.id), me.id], "message.new", out)  # себе — для других вкладок/устройств
    return out


@router.delete("", status_code=204, summary="Очистить историю переписки (у обоих участников)")
async def clear_history(dialog_id: uuid.UUID, me: User = Depends(get_ready_user), db: AsyncSession = Depends(get_db)):
    """Необратимо удаляет все сообщения диалога у обоих участников; сам диалог остаётся.
    Собеседник получает `history.cleared`."""
    dialog = await get_dialog_or_404(db, dialog_id, me)
    await db.execute(delete(Message).where(Message.dialog_id == dialog_id))
    await db.commit()
    await manager.send_many([peer_id_of(dialog, me.id), me.id], "history.cleared", {"dialog_id": dialog_id})
    return Response(status_code=204)


@router.delete(
    "/{message_id}",
    status_code=204,
    summary="Удалить своё сообщение (у обоих участников)",
    responses={403: {"model": ErrorOut, "description": "можно удалять только свои сообщения"}},
)
async def delete_message(dialog_id: uuid.UUID, message_id: int, me: User = Depends(get_ready_user), db: AsyncSession = Depends(get_db)):
    dialog = await get_dialog_or_404(db, dialog_id, me)
    msg = await db.get(Message, message_id)
    if msg is None or msg.dialog_id != dialog_id:
        raise err(404, "message_not_found", "Сообщение не найдено")
    if msg.sender_id != me.id:
        raise err(403, "not_author", "Удалять можно только свои сообщения")
    await db.delete(msg)
    await db.commit()
    await manager.send_many([peer_id_of(dialog, me.id), me.id], "message.deleted", {"dialog_id": dialog_id, "message_id": message_id})
    return Response(status_code=204)
