"""OAuth 2.0 access token validator.

Validates JWT access tokens issued by Keycloak against the published JWKS:
signature, issuer, audience, expiration, and required scope.
"""

from __future__ import annotations

import base64
import time
from dataclasses import dataclass
from typing import Any

import httpx
import jwt as pyjwt
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

from app.oauth2.config import (
    oauth2_audience,
    oauth2_client_id,
    oauth2_issuer,
)


class OAuth2Error(Exception):
    """Raised when an OAuth 2.0 access token is invalid."""


def _b64url_uint(data: str) -> int:
    padding = "=" * (-len(data) % 4)
    return int.from_bytes(
        base64.urlsafe_b64decode((data + padding).encode("ascii")), "big"
    )


def _jwk_to_rsa_public_key(jwk: dict[str, Any]) -> Any:
    if jwk.get("kty") != "RSA":
        raise OAuth2Error(f"Unsupported JWK key type: {jwk.get('kty')}")
    n = _b64url_uint(jwk["n"])
    e = _b64url_uint(jwk["e"])
    return RSAPublicNumbers(e, n).public_key(default_backend())


@dataclass
class OAuth2TokenClaims:
    sub: str
    issuer: str
    audience: str
    scopes: list[str]
    expires_at: int


class OAuth2Validator:
    """Validates OAuth 2.0 bearer access tokens.

    Fetches JWKS from the issuer's discovery document and caches it.
    """

    def __init__(self) -> None:
        issuer = oauth2_issuer()
        if not issuer:
            raise OAuth2Error("OAuth2 issuer is not configured")
        self.issuer = issuer.rstrip("/")
        self.client_id = oauth2_client_id()
        self.expected_audience = oauth2_audience() or self.client_id
        self._jwks: dict[str, Any] | None = None
        self._jwks_fetched_at: float = 0.0
        self._public_keys: dict[str, Any] = {}

    # ------------------------------------------------------------------
    # JWKS
    # ------------------------------------------------------------------
    def _discovery_url(self) -> str:
        return f"{self.issuer}/.well-known/openid-configuration"

    def _fetch_json(self, url: str) -> dict[str, Any]:
        with httpx.Client(timeout=10.0) as http:
            response = http.get(url)
            response.raise_for_status()
            return response.json()

    def get_jwks(self) -> dict[str, Any]:
        now = time.time()
        if self._jwks is not None and now - self._jwks_fetched_at < 3600:
            return self._jwks
        discovery = self._fetch_json(self._discovery_url())
        jwks_uri = discovery.get("jwks_uri")
        if not jwks_uri:
            raise OAuth2Error("Discovery document lacks jwks_uri")
        data = self._fetch_json(jwks_uri)
        self._jwks = data
        self._jwks_fetched_at = now
        return data

    def _get_public_key(self, kid: str) -> Any:
        if kid in self._public_keys:
            return self._public_keys[kid]
        jwks = self.get_jwks()
        for key in jwks.get("keys", []):
            if key.get("kid") == kid:
                public_key = _jwk_to_rsa_public_key(key)
                self._public_keys[kid] = public_key
                return public_key
        raise OAuth2Error(f"No JWK found for kid={kid}")

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------
    def validate(
        self,
        access_token: str,
        required_scope: str | None = None,
    ) -> OAuth2TokenClaims:
        """Validate an access token and optionally a required scope."""
        if not access_token:
            raise OAuth2Error("Access token is missing")

        try:
            header = pyjwt.get_unverified_header(access_token)
        except pyjwt.PyJWTError as exc:
            raise OAuth2Error(f"Cannot read token header: {exc}") from exc

        kid = header.get("kid")
        if not kid:
            raise OAuth2Error("Token header lacks kid")

        public_key = self._get_public_key(kid)

        try:
            claims = pyjwt.decode(
                access_token,
                public_key,
                algorithms=["RS256"],
                issuer=self.issuer,
                audience=self.expected_audience,
                options={"require": ["exp", "iss", "aud"]},
            )
        except pyjwt.PyJWTError as exc:
            raise OAuth2Error(f"Access token validation failed: {exc}") from exc

        # Scope claim: space-separated in Keycloak access tokens.
        scope_claim = claims.get("scope", "")
        scopes = scope_claim.split() if isinstance(scope_claim, str) else []

        if required_scope and required_scope not in scopes:
            raise OAuth2Error(
                f"Access token lacks required scope: {required_scope}"
            )

        return OAuth2TokenClaims(
            sub=str(claims.get("sub", "")),
            issuer=str(claims.get("iss", self.issuer)),
            audience=str(claims.get("aud", self.client_id)),
            scopes=scopes,
            expires_at=int(claims.get("exp", 0)),
        )
