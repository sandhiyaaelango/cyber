"""
Application settings — loaded from environment / .env file.
"""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # ── JWT ─────────────────────────────────────────────────────────────────
    SECRET_KEY: str = "CHANGE_ME_IN_PRODUCTION_use_openssl_rand_hex_32"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # ── Database ────────────────────────────────────────────────────────────
    DATABASE_URL: str = "sqlite+aiosqlite:///./cyberai.db"

    # ── AI ──────────────────────────────────────────────────────────────────
    GROQ_API_KEY: str = ""               # Get free key at console.groq.com
    ANTHROPIC_API_KEY: str = ""          # Optional fallback

    # ── Google OAuth ────────────────────────────────────────────────────────
    GOOGLE_CLIENT_ID: str = ""
    GOOGLE_CLIENT_SECRET: str = ""

    # ── GitHub OAuth ────────────────────────────────────────────────────────
    GITHUB_CLIENT_ID: str = ""
    GITHUB_CLIENT_SECRET: str = ""

    # ── ML ──────────────────────────────────────────────────────────────────
    ISOLATION_FOREST_CONTAMINATION: float = 0.05
    MODEL_CACHE_PATH: str = "./ml_models"


settings = Settings()
