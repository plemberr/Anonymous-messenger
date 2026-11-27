"""Хаб WebSocket-соединений.

Сейчас — в памяти одного процесса. Для нескольких реплик API замените send() на публикацию в Redis pub/sub
(канал user:{id}), а каждую реплику подпишите на каналы своих подключённых пользователей.
"""

import logging
import uuid
from collections import defaultdict

from fastapi import WebSocket
from fastapi.encoders import jsonable_encoder

log = logging.getLogger(__name__)


class ConnectionManager:
    def __init__(self) -> None:
        self._conns: dict[uuid.UUID, set[WebSocket]] = defaultdict(set)

    def add(self, user_id: uuid.UUID, ws: WebSocket) -> None:
        self._conns[user_id].add(ws)

    def remove(self, user_id: uuid.UUID, ws: WebSocket) -> None:
        self._conns[user_id].discard(ws)
        if not self._conns[user_id]:
            self._conns.pop(user_id, None)

    async def send(self, user_id: uuid.UUID, event_type: str, data: object) -> None:
        payload = {"type": event_type, "data": jsonable_encoder(data)}
        for ws in list(self._conns.get(user_id, ())):
            try:
                await ws.send_json(payload)
            except Exception:  # соединение умерло — забываем его
                log.debug("ws send failed, dropping connection", exc_info=True)
                self.remove(user_id, ws)

    async def send_many(self, user_ids: list[uuid.UUID], event_type: str, data: object) -> None:
        for uid in user_ids:
            await self.send(uid, event_type, data)

    async def disconnect_user(self, user_id: uuid.UUID, code: int = 4000) -> None:
        for ws in list(self._conns.get(user_id, ())):
            try:
                await ws.close(code=code)
            except Exception:
                pass
            self.remove(user_id, ws)


manager = ConnectionManager()
