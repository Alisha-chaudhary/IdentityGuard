"""SAML 2.0 configuration read from environment variables.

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


def saml_enabled() -> bool:
    return _env_bool("IDENTITYGUARD_SAML_ENABLED", False)


def saml_sp_entity_id() -> str:
    return _env("IDENTITYGUARD_SAML_SP_ENTITY_ID", "")


def saml_sp_acs_url() -> str:
    return _env("IDENTITYGUARD_SAML_SP_ACS_URL", "")


def saml_idp_entity_id() -> str:
    return _env("IDENTITYGUARD_IDP_ENTITY_ID", "")


def saml_idp_sso_url() -> str:
    return _env("IDENTITYGUARD_IDP_SSO_URL", "")


def saml_idp_cert_pem() -> str:
    return _env("IDENTITYGUARD_IDP_CERT_PEM", "")


def saml_provider() -> str:
    return _env("IDENTITYGUARD_SAML_PROVIDER", "keycloak-saml")


def is_configured() -> bool:
    return bool(
        saml_enabled()
        and saml_sp_entity_id()
        and saml_sp_acs_url()
        and saml_idp_entity_id()
        and saml_idp_sso_url()
        and saml_idp_cert_pem()
    )
