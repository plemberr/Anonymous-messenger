"""ORM-модели — единственный источник схемы БД. DDL для PostgreSQL: docs/schema.sql (scripts/export_schema.py)."""

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    login: Mapped[str] = mapped_column(String(32), unique=True)  # приватный: нужен только для входа
    password_hash: Mapped[str] = mapped_column(String(255))  # argon2id
    user_name: Mapped[str | None] = mapped_column(String(32), unique=True)  # публичный @ник; NULL до шага 2 регистрации
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RefreshToken(Base):
    """Сессия устройства. Токены одной цепочки (family) ротируются; повторное предъявление использованного токена
    считается кражей и обрывает всю цепочку."""

    __tablename__ = "refresh_tokens"
    __table_args__ = (Index("refresh_tokens_user_idx", "user_id"), Index("refresh_tokens_family_idx", "family_id"))

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"))
    family_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)  # sha256 от токена; самого токена в БД нет
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # когда обменян на новый (ротация)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # выход, смена пароля, кража


class UserKey(Base):
    """Публичный ключ пользователя. Приватный ключ сервер не получает никогда."""

    __tablename__ = "user_keys"

    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    algorithm: Mapped[str] = mapped_column(String(16))
    public_key: Mapped[str] = mapped_column(String)  # base64 от raw-точки P-256 (65 байт)
    fingerprint: Mapped[str] = mapped_column(String(64))  # sha256(raw) в hex
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Dialog(Base):
    """Диалог двух пользователей. Пара хранится упорядоченной (user_a < user_b) — дубликатов быть не может."""

    __tablename__ = "dialogs"
    __table_args__ = (
        UniqueConstraint("user_a_id", "user_b_id"),
        CheckConstraint("user_a_id < user_b_id", name="dialogs_pair_ordered"),
        CheckConstraint("status IN ('pending', 'active')", name="dialogs_status_valid"),
        CheckConstraint(
            "message_ttl_seconds IS NULL OR (message_ttl_seconds BETWEEN 10 AND 2592000)", name="dialogs_ttl_valid"
        ),
        Index("dialogs_user_b_idx", "user_b_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_a_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"))
    user_b_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"))
    initiator_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"))
    status: Mapped[str] = mapped_column(String(10), default="pending")
    message_ttl_seconds: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Message(Base):
    __tablename__ = "messages"
    __table_args__ = (
        UniqueConstraint("dialog_id", "sender_id", "client_msg_id"),
        Index("messages_dialog_id_idx", "dialog_id", "id"),
        Index("messages_expires_idx", "expires_at"),
    )

    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    dialog_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("dialogs.id", ondelete="CASCADE"))
    sender_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"))
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)  # AES-256-GCM, шифрует клиент
    nonce: Mapped[bytes] = mapped_column(LargeBinary)  # 12 байт
    client_msg_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)  # идемпотентная повторная отправка
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # таймер автоудаления


class DialogReadState(Base):
    """Только для счётчика непрочитанных. Собеседнику «прочитано» не показывается."""

    __tablename__ = "dialog_read_state"

    dialog_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("dialogs.id", ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    last_read_message_id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), default=0)
