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

# Token endpoint authentication method for the OAuth2 client.
# "client_secret_basic" = send client credentials in Authorization header
# "none" = public client, no authentication at token endpoint
OIDC_CLIENT_AUTH_METHOD = _env(
    "IDENTITYGUARD_OIDC_CLIENT_AUTH_METHOD", "client_secret_basic"
)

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


def has_client_secret() -> bool:
    """Return True when a client secret is configured.

    Public clients (e.g. browser-based SPAs) do not require a secret;
    confidential clients do. This is informational only and never raises.
    """
    return bool(OIDC_CLIENT_SECRET)


def get_client_auth_method() -> str:
    """Return the configured token endpoint authentication method.

    Returns "client_secret_basic" or "none".
    """
    return OIDC_CLIENT_AUTH_METHOD


def _supported_auth_methods() -> list[str]:
    """Return the supported token endpoint authentication methods."""
    return ["client_secret_basic", "none"]


def validate_configuration() -> list[str]:
    """Return configuration warnings as strings, or an empty list.

    Warnings are non-fatal: OIDC can still be enabled without a secret
    for public-client deployments. Secrets are never included in output.
    """
    issues: list[str] = []
    if not OIDC_ENABLED:
        return issues
    if not OIDC_ISSUER:
        issues.append("IDENTITYGUARD_OIDC_ISSUER is required")
    if not OIDC_CLIENT_ID:
        issues.append("IDENTITYGUARD_OIDC_CLIENT_ID is required")
    if not OIDC_REDIRECT_URI:
        issues.append("IDENTITYGUARD_OIDC_REDIRECT_URI is required")

    auth_method = OIDC_CLIENT_AUTH_METHOD
    if auth_method not in _supported_auth_methods():
        issues.append(
            f"IDENTITYGUARD_OIDC_CLIENT_AUTH_METHOD '{auth_method}' is not "
            f"supported. Supported methods: {', '.join(_supported_auth_methods())}"
        )
    elif auth_method == "client_secret_basic" and not OIDC_CLIENT_SECRET:
        issues.append(
            "IDENTITYGUARD_OIDC_CLIENT_SECRET is required when "
            "IDENTITYGUARD_OIDC_CLIENT_AUTH_METHOD=client_secret_basic"
        )

    return issues
