from functools import lru_cache

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=("../.env", ".env"), extra="ignore")

    database_url: SecretStr = SecretStr("postgresql+psycopg:///guardlink")
    cookie_secure: bool = True
    trusted_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    session_hours: int = Field(default=168, ge=1, le=720)

    @property
    def origins(self) -> list[str]:
        return [origin.strip().rstrip("/") for origin in self.trusted_origins.split(",") if origin.strip()]


@lru_cache
def settings() -> Settings:
    return Settings()
