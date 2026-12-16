import base64
import hashlib
import httpx
import logging
import jwt
import secrets
import urllib.parse
from datetime import datetime, timedelta, timezone
from pydantic import ValidationError
from typing import Callable

from .exceptions import AuthException, AuthCodeCallbackException, AuthCodeExchangeException
from .constants import ATTEMPT_KEY_PREFIX, TOKEN_KEY_PREFIX
from .models import AssertionOAuthConfig, CodeOAuthConfig, AuthConfig, ExchangeOAuthConfig, AuthAttempt
from .stores import AuthStore
from .tokens import Token

logger = logging.getLogger(__name__)


def _resolve(value: str | Callable[[], str]) -> str:
    return value() if callable(value) else value


class AuthBackend:

    def __init__(
        self,
        store: AuthStore
    ):
        self.store = store

    @staticmethod
    def _get_token_from_response(
        response: httpx.Response,
        *,
        access_token_key: str,
        refresh_token_key: str,
        expires_in_key: str,
    ) -> Token:
        try:
            payload = response.json()
        except ValueError as exc:
            raise AuthException("The token endpoint did not return JSON.") from exc

        if not isinstance(payload, dict):
            raise AuthException("The token endpoint did not return a JSON object.")

        if not response.is_success:
            # RFC 6749 section 5.2. `error_description` is the part that says why, so it
            # is preferred over the bare `error` code.
            reason = payload.get("error_description") or payload.get("error") or response.status_code
            raise AuthException(f"The token request failed: {reason}.")

        if access_token_key not in payload:
            raise AuthException("The token response carried no access token.")
        if expires_in_key not in payload:
            raise AuthException("The token response carried no expiry.")

        try:
            expires_in = int(payload[expires_in_key])
        except (TypeError, ValueError) as exc:
            raise AuthException("The token response carried an unreadable expiry.") from exc

        return Token(
            access_token=payload[access_token_key],
            refresh_token=payload.get(refresh_token_key),
            expires_at=datetime.now(tz=timezone.utc) + timedelta(seconds=expires_in),
        )

    async def _refresh_oauth_token(
        self,
        *,
        token_endpoint: str,
        client_id: str,
        refresh_token: str | None,
        client_secret: str | None = None,
        access_token_key: str = "access_token",
        refresh_token_key: str = "refresh_token",
        expires_in_key: str = "expires_in",
    ) -> Token | None:
        if not refresh_token:
            return None

        data = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": client_id,
        }
        if client_secret is not None:
            data["client_secret"] = client_secret

        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(token_endpoint, data=data)
            payload = response.json()
        except (httpx.HTTPError, ValueError):
            logger.warning("Token refresh failed before a payload could be read.", exc_info=True)
            return None

        if not isinstance(payload, dict):
            logger.warning("Token refresh response was not a JSON object.")
            return None

        if not response.is_success:
            # RFC 6749 section 5.2. `invalid_grant` means the refresh token is spent,
            # revoked or expired: no retry helps, the user has to authorize again.
            logger.info("Token refresh rejected: %s.", payload.get("error", response.status_code))
            return None

        if access_token_key not in payload or expires_in_key not in payload:
            logger.warning("Token refresh response carried no access token or no expiry.")
            return None

        try:
            expires_in = int(payload[expires_in_key])
        except (TypeError, ValueError):
            logger.warning("Token refresh response carried an unreadable expiry.")
            return None

        refreshed = Token(
            access_token=payload[access_token_key],
            refresh_token=payload.get(refresh_token_key) or refresh_token,
            expires_at=datetime.now(tz=timezone.utc) + timedelta(seconds=expires_in),
        )

        if refreshed.is_expired():
            logger.warning("Token refresh returned an already-expired token.")
            return None

        return refreshed

    async def _acquire_exchange_token(self, user_id: str, config: ExchangeOAuthConfig) -> Token:
        # (RFC 8693)

        data = {
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "client_id": config.client_id,
            "client_secret": config.client_secret,
            "scope": config.scope,
            "subject_token": _resolve(config.exchange_token),
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token"
        }

        # Form-encoded, not JSON: a token endpoint accepts
        # `application/x-www-form-urlencoded` (RFC 6749 section 3.2, carried over by
        # RFC 8693), and a JSON body is simply not read.
        async with httpx.AsyncClient() as client:
            response = await client.post(config.token_endpoint, data=data)

        return self._get_token_from_response(
            response,
            access_token_key=config.access_token_key,
            refresh_token_key=config.refresh_token_key,
            expires_in_key=config.expires_in_key,
        )

    async def _refresh_exchange_token(self, config: ExchangeOAuthConfig, token: Token) -> Token | None:
        return await self._refresh_oauth_token(
            token_endpoint=config.token_endpoint,
            client_id=config.client_id,
            refresh_token=token.refresh_token,
            client_secret=config.client_secret,
            access_token_key=config.access_token_key,
            refresh_token_key=config.refresh_token_key,
            expires_in_key=config.expires_in_key,
        )

    async def _acquire_assertion_token(self, user_id: str, config: AssertionOAuthConfig) -> Token:
        # (RFC 7523)
        data = {
            "iss": config.client_id,
            "sub": user_id,
            "aud": config.token_endpoint,
            "exp": int((datetime.now(tz=timezone.utc) + timedelta(seconds=60)).timestamp()),
            "iat": int(datetime.now(tz=timezone.utc).timestamp()),
        }

        assertion = jwt.encode(data, config.private_key, algorithm="RS256")

        data = {
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion,
            "scope": config.scope
        }

        async with httpx.AsyncClient() as client:
            response = await client.post(config.token_endpoint, data=data)

        return self._get_token_from_response(
            response,
            access_token_key=config.access_token_key,
            refresh_token_key=config.refresh_token_key,
            expires_in_key=config.expires_in_key,
        )

    async def _refresh_assertion_token(self, config: AssertionOAuthConfig, token: Token) -> Token | None:
        # No new assertion is minted: RFC 6749 section 6 authenticates the refresh with
        # the refresh token itself, and a fresh assertion would be a new acquisition.
        return await self._refresh_oauth_token(
            token_endpoint=config.token_endpoint,
            client_id=config.client_id,
            refresh_token=token.refresh_token,
            access_token_key=config.access_token_key,
            refresh_token_key=config.refresh_token_key,
            expires_in_key=config.expires_in_key,
        )

    async def _acquire_authcode_token(self, user_id: str, config: CodeOAuthConfig) -> Token:
        # (RFC 6749, with PKCE from RFC 7636)

        state = secrets.token_urlsafe(32)
        attempt_id = secrets.token_urlsafe(16)

        code_verifier = secrets.token_urlsafe(64)
        code_challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
            .decode("ascii")
            .rstrip("=")
        )

        redirect_uri = _resolve(config.redirect_uri)
        parsed = urllib.parse.urlsplit(redirect_uri)
        query = urllib.parse.parse_qsl(parsed.query)
        query.append(("aid", attempt_id))
        redirect_uri = urllib.parse.urlunsplit(
            parsed._replace(query=urllib.parse.urlencode(query))
        )

        attempt = AuthAttempt(
            state=state,
            user_id=user_id,
            token_id=config.token_id,
            client_id=config.client_id,
            token_endpoint=config.token_endpoint,
            redirect_uri=redirect_uri,
            code_verifier=code_verifier,
            expires_at=datetime.now(tz=timezone.utc) + timedelta(minutes=config.attempt_ttl),
            access_token_key=config.access_token_key,
            refresh_token_key=config.refresh_token_key,
            expires_in_key=config.expires_in_key,
        )

        attempt_key = self.get_attempt_key(attempt_id)
        attempt_value = attempt.model_dump_json()
        self.store.set(attempt_key, attempt_value)

        if "openid" not in config.scope:
            config.scope += " openid"

        params = {
            "response_type": "code",
            "client_id": config.client_id,
            "redirect_uri": redirect_uri,
            "scope": config.scope,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }

        endpoint_parsed = urllib.parse.urlsplit(config.auth_endpoint)
        endpoint_query = urllib.parse.parse_qsl(endpoint_parsed.query)
        endpoint_query.extend(params.items())
        auth_url = urllib.parse.urlunsplit(
            endpoint_parsed._replace(query=urllib.parse.urlencode(endpoint_query))
        )

        return await self._handle_acquire_authcode_token(config, auth_url, redirect_uri)

    async def _handle_acquire_authcode_token(self, config: CodeOAuthConfig, auth_url: str, redirect_uri: str) -> Token:
        raise AuthCodeCallbackException(auth_url)

    async def _refresh_authcode_token(self, config: CodeOAuthConfig, token: Token) -> Token | None:
        # A public client (no secret on `CodeOAuthConfig` yet), so `client_id` alone
        # identifies it. Pass `client_secret` here too if that TODO is ever filled in.
        return await self._refresh_oauth_token(
            token_endpoint=config.token_endpoint,
            client_id=config.client_id,
            refresh_token=token.refresh_token,
            access_token_key=config.access_token_key,
            refresh_token_key=config.refresh_token_key,
            expires_in_key=config.expires_in_key,
        )

    async def authcode_token_callback(
        self,
        *,
        aid: str,
        code: str | None = None,
        state: str | None = None,
        error: str | None = None,
        error_description: str | None = None,
    ) -> Token:
        attempt_key = self.get_attempt_key(aid)

        raw = self.store.get(attempt_key)
        if raw is None:
            raise AuthCodeExchangeException("Unknown or already-used authorization attempt.")

        self.store.delete(attempt_key)

        try:
            attempt = AuthAttempt.model_validate_json(raw)
        except ValidationError as exc:
            raise AuthCodeExchangeException("The stored authorization attempt is unreadable.") from exc

        if attempt.is_expired():
            raise AuthCodeExchangeException("The authorization attempt has expired.")

        if error:
            raise AuthCodeExchangeException(f"The identity provider refused the authorization: {error}.")

        if not state or not secrets.compare_digest(state, attempt.state):
            raise AuthCodeExchangeException("The authorization state does not match.")

        if not code:
            raise AuthCodeExchangeException("The identity provider returned no authorization code.")

        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": attempt.redirect_uri,
            "client_id": attempt.client_id,
            "code_verifier": attempt.code_verifier,
        }

        async with httpx.AsyncClient() as client:
            response = await client.post(attempt.token_endpoint, data=data)

        try:
            payload = response.json()
        except ValueError as exc:
            raise AuthCodeExchangeException("The token endpoint did not return JSON.") from exc

        if not response.is_success:
            # RFC 6749 section 5.2.
            raise AuthCodeExchangeException(
                f"The token exchange failed: {payload.get('error', response.status_code)}."
            )

        if attempt.access_token_key not in payload:
            raise AuthCodeExchangeException("The token response carried no access token.")
        if attempt.expires_in_key not in payload:
            raise AuthCodeExchangeException("The token response carried no expiry.")

        token = Token(
            access_token=payload[attempt.access_token_key],
            refresh_token=payload.get(attempt.refresh_token_key),
            expires_at=datetime.now(tz=timezone.utc) + timedelta(seconds=payload[attempt.expires_in_key]),
        )

        token_key = self.get_token_key(attempt.user_id, attempt.token_id)
        token_value = token.encode()
        self.store.set(token_key, token_value)

        return token

    @staticmethod
    def get_token_key(user_id: str, token_id: str) -> str:
        return f"{TOKEN_KEY_PREFIX}{user_id}:{token_id}"

    @staticmethod
    def get_attempt_key(attempt_id: str) -> str:
        return f"{ATTEMPT_KEY_PREFIX}{attempt_id}"

    async def get_token(
        self,
        user_id: str,
        config: AuthConfig,
    ) -> Token:
        token_key = self.get_token_key(user_id, config.token_id)
        token_value = self.store.get(token_key)

        try:
            token = Token.decode(token_value)
        except ValidationError:
            token = None

        if token:
            if token.is_expired():
                if isinstance(config, ExchangeOAuthConfig):
                    token = await self._refresh_exchange_token(config, token)
                elif isinstance(config, AssertionOAuthConfig):
                    token = await self._refresh_assertion_token(config, token)
                elif isinstance(config, CodeOAuthConfig):
                    token = await self._refresh_authcode_token(config, token)
                else:
                    raise ValueError(f"Unsupported config type: {type(config)}")

        if not token:
            if isinstance(config, ExchangeOAuthConfig):
                token = await self._acquire_exchange_token(user_id, config)
            elif isinstance(config, AssertionOAuthConfig):
                token = await self._acquire_assertion_token(user_id, config)
            elif isinstance(config, CodeOAuthConfig):
                token = await self._acquire_authcode_token(user_id, config)
            else:
                raise ValueError(f"Unsupported config type: {type(config)}")

        token_value = token.encode()
        self.store.set(token_key, token_value)
        return token
