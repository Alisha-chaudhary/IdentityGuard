"""OIDC configuration read from environment variables.

All values are optional; OIDC is disabled by default
(IDENTITYGUARD_OIDC_ENABLED=false). Secrets are runtime-only and never
committed to source control.
"""

import os


def _env(name: str, default: str = "") -> str:
    return os.getenv(name, default)


def _env_bool(name: str, default: bool = False) -> bool:
    return _env(name, "1" if default else "0").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


# Master switch for OIDC federation.
OIDC_ENABLED = _env_bool("IDENTITYGUARD_OIDC_ENABLED", False)

# Keycloak Issuer, e.g. http://127.0.0.1:8080/realms/identityguard-lab
OIDC_ISSUER = _env("IDENTITYGUARD_OIDC_ISSUER", "")

# OIDC client registration in Keycloak.
OIDC_CLIENT_ID = _env("IDENTITYGUARD_OIDC_CLIENT_ID", "")
OIDC_CLIENT_SECRET = _env("IDENTITYGUARD_OIDC_CLIENT_SECRET", "")

# Redirect URI registered in Keycloak, e.g. http://127.0.0.1:8000/auth/oidc/callback
OIDC_REDIRECT_URI = _env("IDENTITYGUARD_OIDC_REDIRECT_URI", "")

# Requested scopes. "openid" is required; "profile" and "email" for claims.
OIDC_SCOPES = _env("IDENTITYGUARD_OIDC_SCOPES", "openid profile email")

# Provider name stored in ExternalIdentity.provider for federated mapping.
OIDC_PROVIDER = _env("IDENTITYGUARD_OIDC_PROVIDER", "keycloak-oidc")

# Frontend origin for post-login redirect (same-origin by default).
# Set to the Vite dev server origin during local development if different.
OIDC_FRONTEND_ORIGIN = _env("IDENTITYGUARD_OIDC_FRONTEND_ORIGIN", "")


def is_configured() -> bool:
    """Return True when OIDC is enabled and the required settings are present."""
    if not OIDC_ENABLED:
        return False
    return bool(OIDC_ISSUER and OIDC_CLIENT_ID and OIDC_REDIRECT_URI)
