import base64
import binascii
import hashlib
import uuid
from datetime import datetime
from typing import Literal

from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import BaseModel, ConfigDict, Field, field_validator

USER_NAME_RE = r"^[A-Za-z0-9_]{3,32}$"
LOGIN_RE = r"^[A-Za-z0-9_.-]{3,32}$"
PASSWORD_MIN = 10
PASSWORD_MAX = 128
NONCE_BYTES = 12  # AES-GCM


def b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def b64d(value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("ожидается корректный base64") from exc


class ErrorOut(BaseModel):
    code: str = Field(examples=["username_taken"])
    message: str


# ───────────────────────── авторизация ─────────────────────────


class RegisterIn(BaseModel):
    login: str = Field(pattern=LOGIN_RE, description="Приватный логин для входа, 3–32 символа: латиница, цифры, `_`, `.`, `-`. Никому не показывается.")
    password: str = Field(min_length=PASSWORD_MIN, max_length=PASSWORD_MAX, description=f"От {PASSWORD_MIN} до {PASSWORD_MAX} символов")

    @field_validator("login")
    @classmethod
    def _lower(cls, v: str) -> str:
        return v.lower()

    @field_validator("password")
    @classmethod
    def _not_login(cls, v: str, info) -> str:
        if info.data.get("login") and v.lower() == info.data["login"]:
            raise ValueError("пароль не должен совпадать с логином")
        return v


class LoginIn(BaseModel):
    login: str = Field(max_length=64)
    password: str = Field(min_length=1, max_length=PASSWORD_MAX)

    @field_validator("login")
    @classmethod
    def _lower(cls, v: str) -> str:
        return v.strip().lower()


class TokenOut(BaseModel):
    access_token: str = Field(description="JWT, передаётся в `Authorization: Bearer`. Хранить в памяти страницы, не в localStorage.")
    token_type: Literal["bearer"] = "bearer"
    expires_in: int = Field(description="секунд до истечения access-токена")


class PasswordChangeIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=PASSWORD_MAX)
    new_password: str = Field(min_length=PASSWORD_MIN, max_length=PASSWORD_MAX)


class DeleteAccountIn(BaseModel):
    password: str = Field(min_length=1, max_length=PASSWORD_MAX, description="Текущий пароль — подтверждение необратимого действия")


# ───────────────────────── ключи ─────────────────────────


class PublicKeyIn(BaseModel):
    algorithm: Literal["ECDH-P256"] = "ECDH-P256"
    public_key: str = Field(
        description="base64 от raw-точки P-256 (65 байт, 0x04||X||Y) — это `crypto.subtle.exportKey('raw', publicKey)`.",
    )

    @field_validator("public_key")
    @classmethod
    def _valid_point(cls, v: str) -> str:
        raw = b64d(v)
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
        except ValueError as exc:
            raise ValueError("это не корректная точка кривой P-256") from exc
        return v


class PublicKeyOut(BaseModel):
    algorithm: str
    public_key: str
    fingerprint: str = Field(description="sha256(raw-ключ) в hex; показывайте пользователям для сверки вне сервера")


def fingerprint_of(public_key_b64: str) -> str:
    return hashlib.sha256(b64d(public_key_b64)).hexdigest()


# ───────────────────────── профиль / пользователи ─────────────────────────


class ProfileOut(BaseModel):
    id: uuid.UUID
    login: str = Field(description="приватный логин (виден только владельцу)")
    user_name: str | None = Field(description="null, пока не пройден шаг 2 регистрации")
    profile_complete: bool
    key: PublicKeyOut | None = Field(description="null, пока клиент не загрузил публичный ключ")
    created_at: datetime


class UserNameIn(BaseModel):
    user_name: str = Field(pattern=USER_NAME_RE, description="3–32 символа: латиница, цифры, _ . Хранится в нижнем регистре.")

    @field_validator("user_name")
    @classmethod
    def _lower(cls, v: str) -> str:
        return v.lower()


class UserNameCheckOut(BaseModel):
    user_name: str
    available: bool


class UserNameSuggestOut(BaseModel):
    user_name: str


class UserPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    user_name: str


class UserSearchOut(BaseModel):
    items: list[UserPublic]


# ───────────────────────── диалоги ─────────────────────────


class DialogCreateIn(BaseModel):
    peer_user_name: str = Field(pattern=USER_NAME_RE)

    @field_validator("peer_user_name")
    @classmethod
    def _lower(cls, v: str) -> str:
        return v.lower()


class DialogSettingsIn(BaseModel):
    message_ttl_seconds: int | None = Field(
        default=None,
        ge=10,
        le=2_592_000,
        description="Автоудаление НОВЫХ сообщений через N секунд (10 с … 30 дней). null — выключить.",
    )


class ReadIn(BaseModel):
    last_read_message_id: int = Field(ge=0)


class PeerOut(BaseModel):
    id: uuid.UUID
    user_name: str
    key: PublicKeyOut | None = Field(description="публичный ключ собеседника — нужен клиенту, чтобы вывести общий ключ диалога")


class MessageIn(BaseModel):
    ciphertext: str = Field(description="base64 от AES-256-GCM шифртекста (включая auth-tag)")
    nonce: str = Field(description="base64 от 12-байтового nonce; должен быть уникален для пары (ключ, сообщение)")
    client_msg_id: uuid.UUID | None = Field(default=None, description="UUID, сгенерированный клиентом — делает повторную отправку идемпотентной")

    @field_validator("nonce")
    @classmethod
    def _nonce_len(cls, v: str) -> str:
        if len(b64d(v)) != NONCE_BYTES:
            raise ValueError(f"nonce должен быть {NONCE_BYTES} байт")
        return v

    @field_validator("ciphertext")
    @classmethod
    def _ct_not_empty(cls, v: str) -> str:
        if not b64d(v):
            raise ValueError("пустой шифртекст")
        return v


class MessageOut(BaseModel):
    id: int
    dialog_id: uuid.UUID
    sender_id: uuid.UUID
    ciphertext: str
    nonce: str
    created_at: datetime
    expires_at: datetime | None


class MessagesPage(BaseModel):
    items: list[MessageOut] = Field(description="от новых к старым")
    next_before: int | None = Field(description="передайте в ?before=, чтобы получить следующую (более старую) страницу; null — истории больше нет")


class DialogOut(BaseModel):
    id: uuid.UUID
    status: Literal["pending", "active"]
    initiated_by_me: bool
    peer: PeerOut
    message_ttl_seconds: int | None
    unread_count: int
    last_message: MessageOut | None
    created_at: datetime


class DialogsOut(BaseModel):
    items: list[DialogOut]


class HealthOut(BaseModel):
    status: Literal["ok"] = "ok"
