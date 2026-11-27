"""Общие функции для роутеров диалогов и сообщений."""

import uuid
from datetime import datetime, timezone

from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from .errors import err
from .models import Dialog, DialogReadState, Message, User, UserKey
from .schemas import DialogOut, MessageOut, PeerOut, PublicKeyOut, b64e


def message_out(m: Message) -> MessageOut:
    return MessageOut(
        id=m.id,
        dialog_id=m.dialog_id,
        sender_id=m.sender_id,
        ciphertext=b64e(m.ciphertext),
        nonce=b64e(m.nonce),
        created_at=m.created_at,
        expires_at=m.expires_at,
    )


def not_expired():
    return or_(Message.expires_at.is_(None), Message.expires_at > datetime.now(timezone.utc))


def peer_id_of(dialog: Dialog, me_id: uuid.UUID) -> uuid.UUID:
    return dialog.user_b_id if dialog.user_a_id == me_id else dialog.user_a_id


async def get_dialog_or_404(db: AsyncSession, dialog_id: uuid.UUID, me: User) -> Dialog:
    """404 и для чужих диалогов — чтобы не раскрывать, что такой диалог существует."""
    dialog = await db.get(Dialog, dialog_id)
    if dialog is None or me.id not in (dialog.user_a_id, dialog.user_b_id):
        raise err(404, "dialog_not_found", "Диалог не найден")
    return dialog


async def build_dialogs_out(db: AsyncSession, dialogs: list[Dialog], me: User) -> list[DialogOut]:
    if not dialogs:
        return []
    ids = [d.id for d in dialogs]
    peer_ids = [peer_id_of(d, me.id) for d in dialogs]

    peers = {
        u.id: (u, k)
        for u, k in (
            await db.execute(select(User, UserKey).outerjoin(UserKey, UserKey.user_id == User.id).where(User.id.in_(peer_ids)))
        ).all()
    }

    last_ids = select(func.max(Message.id)).where(Message.dialog_id.in_(ids), not_expired()).group_by(Message.dialog_id)
    last = {m.dialog_id: m for m in (await db.scalars(select(Message).where(Message.id.in_(last_ids)))).all()}

    unread_rows = await db.execute(
        select(Message.dialog_id, func.count(Message.id))
        .select_from(Message)
        .outerjoin(DialogReadState, and_(DialogReadState.dialog_id == Message.dialog_id, DialogReadState.user_id == me.id))
        .where(
            Message.dialog_id.in_(ids),
            Message.sender_id != me.id,
            Message.id > func.coalesce(DialogReadState.last_read_message_id, 0),
            not_expired(),
        )
        .group_by(Message.dialog_id)
    )
    unread = dict(unread_rows.all())

    result = []
    for d in dialogs:
        user, key = peers[peer_id_of(d, me.id)]
        result.append(
            DialogOut(
                id=d.id,
                status=d.status,
                initiated_by_me=d.initiator_id == me.id,
                peer=PeerOut(
                    id=user.id,
                    user_name=user.user_name,
                    key=PublicKeyOut(algorithm=key.algorithm, public_key=key.public_key, fingerprint=key.fingerprint) if key else None,
                ),
                message_ttl_seconds=d.message_ttl_seconds,
                unread_count=unread.get(d.id, 0),
                last_message=message_out(last[d.id]) if d.id in last else None,
                created_at=d.created_at,
            )
        )
    return result
