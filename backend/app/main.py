import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from .config import settings
from .db import engine
from .models import Base
from .purge import purge_loop
from .routers import auth, dialogs, me, messages, users, ws
from .schemas import HealthOut
from .security import check_secret_configured

DESCRIPTION = """
REST API приватного мессенджера.

* **Авторизация** — собственная: логин + пароль (argon2id). `POST /auth/register` | `/auth/login` возвращают короткоживущий
  access-JWT (в теле) и ставят refresh-токен в HttpOnly-куку; `POST /auth/refresh` ротирует refresh-токен.
  Остальные методы принимают `Authorization: Bearer <access_token>`.
* **Публичный идентификатор** — `user_name` (как @ник в Telegram). Логин для входа никому не показывается.
* **Шифрование** — сквозное (E2EE): ключи генерирует браузер, сервер хранит только публичные ключи и шифртекст.
* **Ошибки** — JSON `{"code": "...", "message": "..."}`; ошибки валидации — стандартный формат FastAPI (422).
* **Realtime** — WebSocket `/api/v1/ws`, протокол описан в разделе «Реального времени».
"""

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
    "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    check_secret_configured()
    if settings.auto_create_tables:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
    task = asyncio.create_task(purge_loop()) if settings.purge_enabled else None
    yield
    if task:
        task.cancel()
    await engine.dispose()


app = FastAPI(
    title="Private Messenger API",
    version="1.0.0",
    description=DESCRIPTION,
    lifespan=lifespan,
    docs_url="/docs" if settings.docs_enabled else None,
    redoc_url=None,
    openapi_url="/openapi.json" if settings.docs_enabled else None,
    openapi_tags=[
        {"name": "Авторизация", "description": "Регистрация, вход, обновление и завершение сессии"},
        {"name": "Профиль", "description": "Профиль, второй шаг регистрации (user_name), публичный ключ, пароль, удаление аккаунта"},
        {"name": "Пользователи", "description": "Поиск собеседников, подбор и проверка user_name"},
        {"name": "Диалоги", "description": "Создание, принятие, настройки и удаление диалогов"},
        {"name": "Сообщения", "description": "Обмен зашифрованными сообщениями, удаление переписки"},
        {"name": "Реального времени", "description": ws.WS_DOC},
        {"name": "Служебные"},
    ],
)

if settings.cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
    )


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("X-Frame-Options", "DENY")
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    if not request.url.path.startswith(("/docs", "/openapi.json")):  # Swagger UI тянет скрипты с CDN
        response.headers.setdefault("Content-Security-Policy", CSP)
    return response


@app.exception_handler(StarletteHTTPException)
async def http_error_handler(_: Request, exc: StarletteHTTPException):
    body = exc.detail if isinstance(exc.detail, dict) else {"code": "http_error", "message": str(exc.detail)}
    return JSONResponse(status_code=exc.status_code, content=body, headers=getattr(exc, "headers", None))


API_PREFIX = "/api/v1"
for module in (auth, me, users, dialogs, messages, ws):
    app.include_router(module.router, prefix=API_PREFIX)


@app.get("/health", response_model=HealthOut, tags=["Служебные"], summary="Проверка живости (без авторизации)")
async def health():
    return HealthOut()


if settings.static_dir and Path(settings.static_dir).is_dir():  # режим разработки без nginx
    app.mount("/", StaticFiles(directory=settings.static_dir, html=True), name="static")
