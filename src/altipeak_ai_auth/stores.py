from abc import ABC, abstractmethod
from redis import Redis as BlockingRedis

from .constants import ATTEMPT_KEY_PREFIX

_AUTH_KEY_PREFIX = "auth:"
# Long enough that a refresh token stays usable.
_AUTH_TTL_SECONDS = 60 * 60 * 24 * 7  # 7 days
# A pending attempt only has to outlive the user walking through a login form.
_ATTEMPT_TTL_SECONDS = 60 * 15  # 15 minutes


class AuthStore(ABC):

    def __init__(self):
        pass

    @abstractmethod
    def set(self, key: str, value: str):
        ...

    @abstractmethod
    def get(self, key: str) -> str | None:
        ...

    @abstractmethod
    def delete(self, key: str):
        ...


class InMemoryAuthStore(AuthStore):

    def __init__(self):
        super().__init__()
        self.store = {}

    def set(self, key: str, value: str):
        self.store[key] = value

    def get(self, key: str) -> str | None:
        return self.store.get(key)

    def delete(self, key: str):
        if key in self.store:
            del self.store[key]


class RedisAuthStore(AuthStore):
    def __init__(
        self,
        redis_client: BlockingRedis,
        *,
        ttl_seconds: int | None = _AUTH_TTL_SECONDS,
        attempt_ttl_seconds: int | None = _ATTEMPT_TTL_SECONDS,
    ) -> None:
        self._redis = redis_client
        self._ttl_seconds = ttl_seconds
        self._attempt_ttl_seconds = attempt_ttl_seconds
        super().__init__()

    @classmethod
    def from_url(cls, redis_url: str, **kwargs: object) -> "RedisAuthStore":
        """Build a store over its own blocking client, decoding to ``str``."""
        return cls(BlockingRedis.from_url(redis_url, decode_responses=True), **kwargs)  # type: ignore[arg-type]

    def _key(self, key: str) -> str:
        # Namespaced so the manager's own keys cannot collide with anything else
        # sharing this Redis database, the session store included.
        return f"{_AUTH_KEY_PREFIX}{key}"

    def _ttl_for(self, key: str) -> int | None:
        return self._attempt_ttl_seconds if key.startswith(ATTEMPT_KEY_PREFIX) else self._ttl_seconds

    def set(self, key: str, value: str) -> None:
        self._redis.set(self._key(key), value, ex=self._ttl_for(key))

    def get(self, key: str) -> str | None:
        raw = self._redis.get(self._key(key))
        if raw is None:
            return None
        # Tolerate a client built without decode_responses.
        return raw.decode() if isinstance(raw, bytes) else raw

    def delete(self, key: str) -> None:
        self._redis.delete(self._key(key))
