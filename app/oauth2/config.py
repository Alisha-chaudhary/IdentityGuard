"""OAuth 2.0 configuration read from environment variables.

Values are read lazily (at call time) so tests can set env vars via
monkeypatch after module import.
"""

import os


def _env(name: str, default: str = "") -> str:
    return os.getenv(name, default)


def _env_bool(name: str, default: bool = False) -> bool:
    return _env(name, "1" if default else "0").strip().lower() in {
        "1", "true", "yes", "on",
    }


def oauth2_enabled() -> bool:
    return _env_bool("IDENTITYGUARD_OAUTH2_ENABLED", False)


def oauth2_issuer() -> str:
    return _env("IDENTITYGUARD_OAUTH2_ISSUER", "")


def oauth2_client_id() -> str:
    return _env("IDENTITYGUARD_OAUTH2_CLIENT_ID", "")


def oauth2_audience() -> str:
    return _env("IDENTITYGUARD_OAUTH2_AUDIENCE", "")


def is_configured() -> bool:
    return bool(
        oauth2_enabled() and oauth2_issuer() and oauth2_client_id()
    )
