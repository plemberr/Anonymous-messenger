from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Настройки читаются из переменных окружения с префиксом MSG_ (или из .env)."""

    model_config = SettingsConfigDict(env_file=".env", env_prefix="MSG_", extra="ignore")

    database_url: str = "postgresql+asyncpg://messenger:messenger@localhost:5432/messenger"

    # ── авторизация ──
    jwt_secret: str = ""  # обязателен, минимум 32 символа: `openssl rand -hex 32`
    access_ttl_seconds: int = 600  # access-токен живёт 10 минут
    refresh_ttl_seconds: int = 30 * 24 * 3600  # refresh-токен — 30 дней (скользящее окно за счёт ротации)
    refresh_reuse_grace_seconds: int = 10  # допуск на гонку двух вкладок при обновлении токена
    cookie_secure: bool = False  # True при работе по HTTPS (в проде обязательно)
    registration_open: bool = True
    trust_proxy_headers: bool = False  # доверять X-Real-IP от nginx (включено в docker-compose)

    # ── лимиты ──
    register_limit_per_hour: int = 20  # регистраций с одного IP
    login_fail_limit: int = 8  # неудачных входов за окно (и на логин, и на IP×3)
    login_fail_window_seconds: int = 300
    max_ciphertext_bytes: int = 16_384

    # ── прочее ──
    require_accept: bool = True  # диалог сначала «запрос», собеседник должен его принять
    cors_origins: list[str] = []  # по умолчанию фронтенд и API на одном origin
    static_dir: str = ""  # если задан — API сам раздаёт фронтенд (для разработки; в docker этим занимается nginx)
    ws_auth_timeout_seconds: int = 5
    purge_enabled: bool = True
    purge_interval_seconds: int = 30
    auto_create_tables: bool = True  # create_all при старте; для серьёзной эксплуатации подключите Alembic
    docs_enabled: bool = True  # Swagger UI на /docs


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
