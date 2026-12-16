from abc import ABC
from datetime import datetime, timezone
from pydantic import BaseModel
from typing import Callable


class AuthConfig(BaseModel, ABC):
    token_id: str


class OAuthConfig(AuthConfig, ABC):
    token_endpoint: str
    client_id: str
    scope: str

    access_token_key: str = "access_token"
    refresh_token_key: str = "refresh_token"
    expires_in_key: str = "expires_in"


class ExchangeOAuthConfig(OAuthConfig):
    client_secret: str
    exchange_token: str | Callable[[], str]         # TODO: Check signature of Callable and parameters. Also AssertionOAuthConfig


class AssertionOAuthConfig(OAuthConfig):
    private_key: str        # PEM RSA private key


class CodeOAuthConfig(OAuthConfig):
    # TODO client_sectet: str | None
    auth_endpoint: str
    redirect_uri: str | Callable[[], str]
    attempt_ttl: int = 10


class AuthAttempt(BaseModel):
    user_id: str
    token_id: str
    client_id: str
    token_endpoint: str
    redirect_uri: str
    state: str
    code_verifier: str
    expires_at: datetime

    access_token_key: str
    refresh_token_key: str
    expires_in_key: str

    def is_expired(self) -> bool:
        return self.expires_at < datetime.now(tz=timezone.utc)
