"""Фоновая уборка: сообщения с истёкшим таймером и протухшие сессии."""

import asyncio
import logging
from datetime import timedelta

from sqlalchemy import delete, or_
from sqlalchemy.ext.asyncio import AsyncSession

from .config import settings
from .db import SessionLocal
from .models import Message, RefreshToken, utcnow
from .ratelimit import limiter

log = logging.getLogger(__name__)


async def purge_expired(db: AsyncSession) -> int:
    """Удаляет сообщения с истёкшим expires_at. Возвращает число удалённых сообщений."""
    now = utcnow()
    result = await db.execute(delete(Message).where(Message.expires_at.is_not(None), Message.expires_at <= now))
    removed = result.rowcount or 0
    # refresh-токены: истёкшие, а также отозванные/использованные более суток назад
    await db.execute(
        delete(RefreshToken).where(or_(RefreshToken.expires_at <= now, RefreshToken.revoked_at <= now - timedelta(days=1), RefreshToken.used_at <= now - timedelta(days=1)))
    )
    await db.commit()
    return removed


async def purge_loop() -> None:
    while True:
        await asyncio.sleep(settings.purge_interval_seconds)
        try:
            async with SessionLocal() as db:
                removed = await purge_expired(db)
            limiter.prune(3600)
            if removed:
                log.info("purged %s expired messages", removed)
        except Exception:
            log.exception("purge failed")
