import json
from mcp import MCPError


class AuthException(Exception):
    pass


class AuthCodeCallbackException(AuthException):
    def __init__(self, auth_url: str):
        self.auth_url = auth_url
        super().__init__("User authorization is required before this token can be acquired.")

    def as_mcp_error(self) -> MCPError:
        details = {
            "errors": [
                {
                    "name": "Authorization required",
                    "type": "mcp",
                    "error": {
                        "code": "CONSENT_REQUIRED",
                        "message": self.auth_url,
                    },
                }
            ]
        }

        message = (
            "tools/list failed for 1 tool source(s), "
            "succeeded for 0 tool source(s) "
            + json.dumps(details)
        )

        return MCPError(
            code=-32006,
            message=message,
        )


class AuthCodeExchangeException(AuthException):
    pass
