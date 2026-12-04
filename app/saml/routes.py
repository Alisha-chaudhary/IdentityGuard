"""SAML 2.0 Service Provider routes for IdentityGuard.

Endpoints:
- GET /auth/saml/metadata   → SP metadata XML (entity ID, ACS URL)
- GET /auth/saml/login      → SP-initiated SSO (redirect to IdP)
- POST /auth/saml/acs       → Assertion Consumer Service (IdP posts SAML Response)
- GET /auth/saml/logout     → clear IdentityGuard session (client-side)
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, status
from fastapi.responses import RedirectResponse, Response
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.audit.events import EventType, Result
from app.audit.service import record_event
from app.core.security import create_access_token
from app.db.models import User
from app.saml.config import (
    is_configured,
    saml_idp_sso_url,
    saml_sp_acs_url,
    saml_sp_entity_id,
)
from app.saml.service import SAMLServiceError, build_authn_request, validate_and_map

router = APIRouter(prefix="/auth/saml", tags=["SAML federation"])

# ---------------------------------------------------------------------------
# Short-lived in-memory store for AuthnRequest IDs (lab only)
# ---------------------------------------------------------------------------
_saml_request_store: set[str] = set()


def _require_saml() -> None:
    if not is_configured():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="SAML federation is not enabled or not configured.",
        )


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@router.get("/metadata")
def saml_metadata() -> Response:
    """SP metadata XML. Shared with the IdP (Keycloak) to configure the SP."""
    _require_saml()
    metadata = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" '
        f'entityID="{saml_sp_entity_id()}">'
        f'  <md:SPSSODescriptor '
        f'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
        f'    <md:KeyDescriptor use="signing"/>'
        f'    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>'
        f'    <md:AssertionConsumerService '
        f'Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
        f'Location="{saml_sp_acs_url()}" index="1"/>'
        f'  </md:SPSSODescriptor>'
        f"</md:EntityDescriptor>"
    )
    return Response(content=metadata, media_type="application/xml")


@router.get("/login")
def saml_login() -> RedirectResponse:
    """SP-initiated SAML SSO: redirect the browser to the IdP."""
    _require_saml()
    redirect_url, request_id, _relay_state = build_authn_request()
    _saml_request_store.add(request_id)
    return RedirectResponse(redirect_url, status_code=status.HTTP_302_FOUND)


@router.post("/acs")
def saml_acs(
    request: Request,
    SAMLResponse: str = Form(default=None),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    """Assertion Consumer Service: IdP posts the SAML Response here."""
    _require_saml()
    client = request.client

    if not SAMLResponse:
        record_event(
            db,
            actor="unknown",
            event_type=EventType.LOGIN_FAILED,
            target="saml:acs",
            action="saml_login",
            result=Result.FAILURE,
            reason="Missing SAMLResponse",
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing SAMLResponse",
        )

    # Extract the AuthnRequest ID from InResponseTo (stored server-side).
    # We validate InResponseTo inside validate_and_map if provided.
    # For lab simplicity, we look up the request ID from the response XML.
    request_id: str | None = None
    try:
        import base64
        from xml.etree import ElementTree as ET
        from app.saml.service import SAMLP, SAML
        response_root = ET.fromstring(base64.b64decode(SAMLResponse))
        assertion = response_root.find(SAML + "Assertion")
        if assertion is not None:
            scs = assertion.findall(SAML + "Subject/" + SAML + "SubjectConfirmation")
            for sc in scs:
                irt = sc.get("InResponseTo")
                if irt:
                    request_id = irt
                    break
    except Exception:
        request_id = None

    try:
        user = validate_and_map(db, SAMLResponse, request_id=request_id)
    except SAMLServiceError as exc:
        # validate_and_map already committed the failure event.
        return RedirectResponse(
            f"/#saml_error={exc}", status_code=status.HTTP_302_FOUND
        )

    # Issue IdentityGuard JWT session.
    token = create_access_token(user.username)

    # Redirect to frontend with token in fragment.
    return RedirectResponse(
        f"/#saml_token={token}&saml_user={user.username}",
        status_code=status.HTTP_302_FOUND,
    )


@router.get("/logout")
def saml_logout() -> RedirectResponse:
    """Clear the IdentityGuard session (client-side)."""
    return RedirectResponse("/", status_code=status.HTTP_302_FOUND)
