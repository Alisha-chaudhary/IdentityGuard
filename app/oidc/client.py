"""OpenID Connect client for IdentityGuard.

Wraps authlib's OAuth2 client to perform the Authorization Code Flow with
PKCE against an OIDC Identity Provider (Keycloak). Discovers provider
metadata, validates ID tokens against the published JWKS using PyJWT and
cryptography, and exchanges authorization codes for tokens.

Responsibilities (IdentityGuard as Relying Party):
- Fetch and cache OIDC discovery document and JWKS.
- Build the authorization request URL (state, nonce, code_challenge S256).
- Exchange the authorization code for ID + access tokens.
- Validate the ID token signature, issuer, audience, expiration, nonce.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
from dataclasses import dataclass
from typing import Any

from authlib.integrations.base_client import OAuthError
from authlib.oauth2.client import OAuth2Client
from cryptography.hazmat.primitives.asymmetric.rsa import (
    RSAPublicNumbers,
)
from cryptography.hazmat.backends import default_backend
import jwt as pyjwt
import httpx

from app.oidc.config import (
    OIDC_CLIENT_AUTH_METHOD,
    OIDC_CLIENT_ID,
    OIDC_CLIENT_SECRET,
    OIDC_ISSUER,
    OIDC_REDIRECT_URI,
    OIDC_SCOPES,
)


class OIDCError(Exception):
    """Raised when an OIDC operation fails."""


@dataclass
class OIDCTokens:
    id_token: str
    access_token: str | None
    refresh_token: str | None
    expires_in: int | None


@dataclass
class OIDCUserInfo:
    sub: str
    issuer: str
    email: str | None
    preferred_username: str | None


def _b64url_uint(data: str) -> int:
    """Decode a base64url-encoded unsigned integer from a JWK."""
    padding = "=" * (-len(data) % 4)
    return int.from_bytes(
        base64.urlsafe_b64decode((data + padding).encode("ascii")), "big"
    )


def _jwk_to_rsa_public_key(jwk: dict[str, Any]) -> Any:
    """Construct an RSA public key object from a JWK dict."""
    if jwk.get("kty") != "RSA":
        raise OIDCError(f"Unsupported JWK key type: {jwk.get('kty')}")
    n = _b64url_uint(jwk["n"])
    e = _b64url_uint(jwk["e"])
    numbers = RSAPublicNumbers(e, n)
    return numbers.public_key(default_backend())


class OIDCClient:
    """OIDC relying-party client.

    A single instance is expected per provider. Discovery metadata and JWKS
    are fetched lazily and cached in memory for the process lifetime.
    """

    def __init__(self) -> None:
        if not OIDC_ISSUER:
            raise OIDCError("OIDC issuer is not configured")
        self.issuer = OIDC_ISSUER.rstrip("/")
        self.client_id = OIDC_CLIENT_ID
        self.client_secret = OIDC_CLIENT_SECRET
        self.client_auth_method = OIDC_CLIENT_AUTH_METHOD
        self.redirect_uri = OIDC_REDIRECT_URI
        self.scopes = OIDC_SCOPES.split()

        self._discovery: dict[str, Any] | None = None
        self._discovery_fetched_at: float = 0.0
        self._jwks: dict[str, Any] | None = None
        self._jwks_fetched_at: float = 0.0
        # Cache public key objects by kid for signature validation.
        self._public_keys: dict[str, Any] = {}

    # ------------------------------------------------------------------
    # Discovery
    # ------------------------------------------------------------------
    def _discovery_url(self) -> str:
        return f"{self.issuer}/.well-known/openid-configuration"

    def _fetch_json(self, url: str) -> dict[str, Any]:
        with httpx.Client(timeout=10.0) as http:
            response = http.get(url)
            response.raise_for_status()
            return response.json()

    def get_discovery(self) -> dict[str, Any]:
        """Return the OIDC discovery document, fetching once per hour."""
        now = time.time()
        if (
            self._discovery is not None
            and now - self._discovery_fetched_at < 3600
        ):
            return self._discovery
        data = self._fetch_json(self._discovery_url())
        self._discovery = data
        self._discovery_fetched_at = now
        return data

    def authorization_endpoint(self) -> str:
        discovery = self.get_discovery()
        endpoint = discovery.get("authorization_endpoint")
        if not endpoint:
            raise OIDCError("Discovery document lacks authorization_endpoint")
        return endpoint

    def token_endpoint(self) -> str:
        discovery = self.get_discovery()
        endpoint = discovery.get("token_endpoint")
        if not endpoint:
            raise OIDCError("Discovery document lacks token_endpoint")
        return endpoint

    def jwks_uri(self) -> str:
        discovery = self.get_discovery()
        uri = discovery.get("jwks_uri")
        if not uri:
            raise OIDCError("Discovery document lacks jwks_uri")
        return uri

    def get_jwks(self) -> dict[str, Any]:
        """Return the JWKS document, refreshing hourly.

        Previously cached public keys are discarded on a successful refresh
        so Keycloak key rotation is picked up without a process restart.
        If the refresh fails, existing keys are preserved.
        """
        now = time.time()
        if self._jwks is not None and now - self._jwks_fetched_at < 3600:
            return self._jwks
        try:
            data = self._fetch_json(self.jwks_uri())
        except Exception:
            # Keep previously cached keys if refresh fails.
            return self._jwks
        self._jwks = data
        self._jwks_fetched_at = now
        self._public_keys.clear()
        return data

    def _get_public_key(self, kid: str) -> Any:
        """Return an RSA public key object for the given kid."""
        if kid in self._public_keys:
            return self._public_keys[kid]
        jwks = self.get_jwks()
        for key in jwks.get("keys", []):
            if key.get("kid") == kid:
                public_key = _jwk_to_rsa_public_key(key)
                self._public_keys[kid] = public_key
                return public_key
        raise OIDCError(f"No JWK found for kid={kid}")

    # ------------------------------------------------------------------
    # Authorization request
    # ------------------------------------------------------------------
    @staticmethod
    def _generate_code_verifier() -> str:
        return secrets.token_urlsafe(64)

    @staticmethod
    def _code_challenge(verifier: str) -> str:
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")

    @staticmethod
    def _generate_state() -> str:
        return secrets.token_urlsafe(32)

    @staticmethod
    def _generate_nonce() -> str:
        return secrets.token_urlsafe(32)

    def build_authorization_request(
        self,
    ) -> tuple[str, str, str, str, str]:
        """Build the authorization request.

        Returns:
            (authorization_url, state, nonce, code_verifier, code_challenge)

        The caller must store state, nonce, and code_verifier in a
        short-lived server-side store and validate them on the callback.
        """
        state = self._generate_state()
        nonce = self._generate_nonce()
        code_verifier = self._generate_code_verifier()
        code_challenge = self._code_challenge(code_verifier)

        params = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "scope": " ".join(self.scopes),
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "prompt": "consent",
        }
        from urllib.parse import urlencode

        query = urlencode(params)
        endpoint = self.authorization_endpoint()
        authorization_url = f"{endpoint}?{query}"
        return authorization_url, state, nonce, code_verifier, code_challenge

    # ------------------------------------------------------------------
    # Token exchange
    # ------------------------------------------------------------------
    def exchange_code(
        self,
        code: str,
        code_verifier: str,
    ) -> OIDCTokens:
        """Exchange an authorization code for tokens."""
        client = OAuth2Client(
            client_id=self.client_id,
            client_secret=self.client_secret or None,
            redirect_uri=self.redirect_uri,
            token_endpoint_auth_method=self.client_auth_method,
        )
        endpoint = self.token_endpoint()
        try:
            token = client.fetch_token(
                endpoint,
                code=code,
                code_verifier=code_verifier,
            )
        except OAuthError as exc:  # pragma: no cover - network/provider errors
            raise OIDCError(f"Token exchange failed: {exc.description}") from exc

        return OIDCTokens(
            id_token=token.get("id_token", ""),
            access_token=token.get("access_token"),
            refresh_token=token.get("refresh_token"),
            expires_in=token.get("expires_in"),
        )

    # ------------------------------------------------------------------
    # ID token validation
    # ------------------------------------------------------------------
    def validate_id_token(
        self,
        id_token: str,
        nonce: str,
        expected_audience: str | None = None,
    ) -> OIDCUserInfo:
        """Validate an ID token's signature and required claims.

        Validates:
        - Signature using the JWKS publishing key (by kid).
        - Issuer matches the configured issuer.
        - Audience matches the client ID.
        - Expiration and not-before.
        - Nonce matches the authorization request.
        """
        if not id_token:
            raise OIDCError("ID token is missing")

        # Read the header (unverified) to obtain the kid.
        try:
            header = pyjwt.get_unverified_header(id_token)
        except pyjwt.PyJWTError as exc:
            raise OIDCError(f"Cannot read ID token header: {exc}") from exc

        kid = header.get("kid")
        if not kid:
            raise OIDCError("ID token header lacks kid")

        public_key = self._get_public_key(kid)

        try:
            claims = pyjwt.decode(
                id_token,
                public_key,
                algorithms=["RS256"],
                issuer=self.issuer,
                audience=expected_audience or self.client_id,
                options={"require": ["exp", "iss", "aud"]},
            )
        except pyjwt.PyJWTError as exc:
            raise OIDCError(f"ID token validation failed: {exc}") from exc

        if claims.get("nonce") != nonce:
            raise OIDCError("ID token nonce does not match authorization request")

        return OIDCUserInfo(
            sub=str(claims.get("sub", "")),
            issuer=str(claims.get("iss", self.issuer)),
            email=claims.get("email"),
            preferred_username=claims.get("preferred_username") or claims.get(
                "username"
            ),
        )
