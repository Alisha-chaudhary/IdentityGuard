"""OIDC authentication routes for IdentityGuard.

Endpoints:
- GET /auth/oidc/login   → redirect to Keycloak authorization endpoint
- GET /auth/oidc/callback → Keycloak redirects here with code + state
- GET /auth/oidc/logout  → clear IdentityGuard session (client-side)

State, nonce, and PKCE code_verifier are held in a short-lived in-memory
store keyed by a callback token. This is a single-process lab store; it is
not distributed-safe and is replaced by server-side sessions in production.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.audit.events import EventType, Result
from app.audit.service import record_event
from app.core.security import create_access_token
from app.db.models import User
from app.oidc.client import OIDCClient, OIDCError
from app.oidc.config import is_configured, OIDC_FRONTEND_ORIGIN, OIDC_REDIRECT_URI
from app.oidc.service import link_external_identity, map_or_reject, OIDCServiceError

router = APIRouter(prefix="/auth/oidc", tags=["OIDC federation"])

# ---------------------------------------------------------------------------
# Short-lived in-memory authorization request store (lab only)
# ---------------------------------------------------------------------------
@dataclass
class AuthRequestEntry:
    nonce: str
    code_verifier: str
    created_at: float = field(default_factory=time.time)

    def expired(self, ttl_seconds: int = 600) -> bool:
        return time.time() - self.created_at > ttl_seconds


# callback_token -> AuthRequestEntry
_auth_request_store: dict[str, AuthRequestEntry] = {}


def _cleanup_store() -> None:
    now = time.time()
    expired_keys = [k for k, v in _auth_request_store.items() if v.expired()]
    for k in expired_keys:
        del _auth_request_store[k]


def _require_oidc() -> None:
    if not is_configured():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="OIDC federation is not enabled or not configured.",
        )


def _frontend_redirect(fragment: str) -> RedirectResponse:
    """Redirect the browser to the frontend with a URL fragment.

    The fragment (e.g. oidc_token=...) is read by the frontend SPA on load
    and is never sent to the server, avoiding token exposure in logs.
    Defaults to same-origin; override with IDENTITYGUARD_OIDC_FRONTEND_ORIGIN
    when the frontend runs on a different origin (local development).
    """
    origin = OIDC_FRONTEND_ORIGIN or ""
    target = f"{origin}/#{fragment}" if origin else f"/#{fragment}"
    return RedirectResponse(target, status_code=status.HTTP_302_FOUND)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@router.get("/login")
def oidc_login(request: Request) -> RedirectResponse:
    """Initiate OIDC Authorization Code Flow with PKCE.

    Redirects the browser to Keycloak. state/nonce/code_verifier are stored
    server-side (short-lived) and validated on the callback.
    """
    _require_oidc()
    client = OIDCClient()

    (
        authorization_url,
        state,
        nonce,
        code_verifier,
        _code_challenge,
    ) = client.build_authorization_request()

    # Store the entry keyed by state; the callback validates state matches.
    callback_token = state
    _auth_request_store[callback_token] = AuthRequestEntry(
        nonce=nonce, code_verifier=code_verifier
    )
    _cleanup_store()

    return RedirectResponse(authorization_url, status_code=status.HTTP_302_FOUND)


@router.get("/callback")
def oidc_callback(
    request: Request,
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
    error_description: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    """Handle Keycloak's authorization response.

    Validates state, exchanges the code for tokens, validates the ID token,
    maps the external identity to a local user, and issues an IdentityGuard
    JWT. On success redirects to the frontend with the JWT; on failure
    redirects with an error.
    """
    _require_oidc()
    client = OIDCClient()

    # Provider-reported error.
    if error:
        record_event(
            db,
            actor="unknown",
            event_type=EventType.LOGIN_FAILED,
            target="oidc:callback",
            action="oidc_login",
            result=Result.FAILURE,
            reason=f"IdP error: {error} — {error_description or ''}",
        )
        db.commit()
        return _frontend_redirect(f"oidc_error={error}&description={error_description or ''}")

    if not code or not state:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing authorization code or state.",
        )

    # Validate state against the stored authorization request.
    entry = _auth_request_store.get(state)
    if entry is None:
        record_event(
            db,
            actor="unknown",
            event_type=EventType.LOGIN_FAILED,
            target="oidc:callback",
            action="oidc_login",
            result=Result.FAILURE,
            reason="Invalid or expired OIDC state parameter",
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired OIDC state.",
        )

    # Remove the entry (single-use).
    del _auth_request_store[state]

    try:
        # Exchange code for tokens.
        try:
            tokens = client.exchange_code(code, entry.code_verifier)
        except OIDCError as exc:
            record_event(
                db,
                actor="unknown",
                event_type=EventType.LOGIN_FAILED,
                target="oidc:callback",
                action="oidc_login",
                result=Result.FAILURE,
                reason=str(exc),
            )
            db.commit()
            return _frontend_redirect(f"oidc_error={exc}")

        # Validate ID token.
        user_info = client.validate_id_token(
            tokens.id_token,
            nonce=entry.nonce,
        )

    except OIDCError as exc:
        record_event(
            db,
            actor="unknown",
            event_type=EventType.LOGIN_FAILED,
            target="oidc:callback",
            action="oidc_login",
            result=Result.FAILURE,
            reason=str(exc),
        )
        db.commit()
        return _frontend_redirect(f"oidc_error={exc}")

    # Map external identity to local user.
    try:
        local_user = map_or_reject(db, client, user_info)
    except OIDCServiceError as exc:
        # map_or_reject already committed the failure event.
        return _frontend_redirect(f"oidc_error={exc}")

    # Issue IdentityGuard JWT session.
    token = create_access_token(local_user.username)

    # Redirect to frontend with token in URL fragment (never sent to server,
    # never logged). Frontend reads window.location.hash on load.
    return _frontend_redirect(f"oidc_token={token}&oidc_user={local_user.username}")


@router.get("/logout")
def oidc_logout() -> RedirectResponse:
    """Clear the IdentityGuard session.

    Logout is client-side (clear localStorage). This endpoint is a no-op
    redirect kept for route symmetry; the frontend performs the actual
    session clearance.
    """
    return RedirectResponse("/", status_code=status.HTTP_302_FOUND)
