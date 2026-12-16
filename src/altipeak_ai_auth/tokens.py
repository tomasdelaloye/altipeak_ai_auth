from datetime import datetime, timedelta, timezone
from pydantic import BaseModel

EXPIRY_LEEWAY_SECONDS = 15


class Token(BaseModel):
    access_token: str
    refresh_token: str | None = None
    expires_at: datetime

    def is_expired(self, *, leeway_seconds: int = EXPIRY_LEEWAY_SECONDS) -> bool:
        deadline = datetime.now(tz=timezone.utc) + timedelta(seconds=leeway_seconds)
        return self.expires_at <= deadline

    def encode(self) -> str:
        return self.model_dump_json()

    @staticmethod
    def decode(data: str) -> "Token":
        return Token.model_validate_json(data)