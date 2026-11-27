import asyncio
import time
import uuid

from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect

from ..auth import verify_token
from ..config import settings
from ..db import SessionLocal
from ..models import User
from ..realtime import manager

router = APIRouter(tags=["Реального времени"])

WS_DOC = """
**WebSocket `/api/v1/ws`** (в OpenAPI не описывается — протокол ниже).

1. Клиент подключается и **первым кадром** (в течение `MSG_WS_AUTH_TIMEOUT_SECONDS`) шлёт `{"type":"auth","token":"<access_token>"}`.
   Токен не передаётся в URL, чтобы не попадать в логи прокси.
2. Сервер отвечает `{"type":"ready"}`. При ошибке соединение закрывается с кодом `4401` (токен) или `4403` (не завершена регистрация).
3. Access-токен живёт недолго (10 минут): до его истечения клиент присылает новый кадр `{"type":"auth","token":"..."}`
   (ответ `{"type":"reauthed"}`), иначе соединение закроется кодом `4401`.
4. `{"type":"ping"}` → `{"type":"pong"}`.
5. События сервера: `{"type": <имя>, "data": {...}}`

| type | data | когда |
|---|---|---|
| `message.new` | MessageOut | собеседник прислал сообщение |
| `message.deleted` | `{dialog_id, message_id}` | собеседник удалил своё сообщение |
| `history.cleared` | `{dialog_id}` | собеседник очистил историю |
| `dialog.requested` | DialogOut | вам предлагают диалог |
| `dialog.accepted` | DialogOut | ваш запрос приняли |
| `dialog.settings_changed` | DialogOut | изменён таймер автоудаления |
| `dialog.deleted` | `{dialog_id}` | диалог удалён собеседником |
"""


@router.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await ws.accept()
    try:
        first = await asyncio.wait_for(ws.receive_json(), timeout=settings.ws_auth_timeout_seconds)
        if first.get("type") != "auth":
            raise ValueError("first frame must be auth")
        claims = await verify_token(first["token"])
    except WebSocketDisconnect:
        return
    except (asyncio.TimeoutError, HTTPException, ValueError, KeyError, TypeError):
        await ws.close(code=4401)
        return

    user_id = uuid.UUID(claims["sub"])
    async with SessionLocal() as db:
        user = await db.get(User, user_id)
    if user is None or user.user_name is None:
        await ws.close(code=4403)
        return

    exp = claims["exp"]
    manager.add(user_id, ws)
    try:
        await ws.send_json({"type": "ready"})
        while True:
            remaining = exp - time.time()
            if remaining <= 0:
                await ws.close(code=4401)
                break
            try:
                msg = await asyncio.wait_for(ws.receive_json(), timeout=remaining)
            except asyncio.TimeoutError:
                continue  # следующая итерация закроет соединение по истечении токена
            kind = msg.get("type")
            if kind == "ping":
                await ws.send_json({"type": "pong"})
            elif kind == "auth":
                new_claims = await verify_token(msg.get("token", ""))
                if new_claims["sub"] != claims["sub"]:
                    await ws.close(code=4401)
                    break
                exp = new_claims["exp"]
                await ws.send_json({"type": "reauthed"})
    except WebSocketDisconnect:
        pass
    except HTTPException:
        await ws.close(code=4401)
    except (ValueError, AttributeError):  # не JSON / не объект
        await ws.close(code=4400)
    finally:
        manager.remove(user_id, ws)
