"""SAML 2.0 Service Provider service.

Builds AuthnRequest messages, validates SAML Responses from the IdP
(Keycloak), and maps the subject NameID to a local IdentityGuard user.

XML Signature validation uses lxml (exclusive C14N) + cryptography, since
python-saml/xmlsec is unavailable on this Windows dev host.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
import uuid
import zlib
from datetime import datetime, timezone
from typing import Any
from xml.etree import ElementTree as ET

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509 import load_pem_x509_certificate
from lxml import etree

from app.audit.events import EventType, Result
from app.audit.service import record_event
from app.db.models import ExternalIdentity, User
from app.saml.config import (
    is_configured,
    saml_idp_cert_pem,
    saml_idp_entity_id,
    saml_idp_sso_url,
    saml_provider,
    saml_sp_acs_url,
    saml_sp_entity_id,
)

# ---------------------------------------------------------------------------
# SAML namespaces
# ---------------------------------------------------------------------------
NS_SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
NS_SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
NS_DSIG = "http://www.w3.org/2000/09/xmldsig#"

SAMLP = "{%s}" % NS_SAMLP
SAML = "{%s}" % NS_SAML
DSIG = "{%s}" % NS_DSIG


class SAMLServiceError(Exception):
    """Raised when SAML processing fails."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _issue_instant() -> str:
    return _now_iso()


def _deflate_base64(data: bytes) -> str:
    """Deflate + base64 encode (HTTP-Redirect binding)."""
    compressed = zlib.compress(data, 9)[2:-4]  # strip zlib header/checksum
    return base64.b64encode(compressed).decode("ascii")


# ---------------------------------------------------------------------------
# AuthnRequest builder (SP-initiated SSO)
# ---------------------------------------------------------------------------

def build_authn_request() -> tuple[str, str, str]:
    """Build a SAML AuthnRequest for SP-initiated SSO.

    Returns:
        (redirect_url, request_id, relay_state)

    The browser is redirected to redirect_url. request_id and relay_state
    are stored server-side and validated on the ACS callback (InResponseTo).
    """
    if not is_configured():
        raise SAMLServiceError("SAML is not enabled or not configured")

    request_id = "_" + str(uuid.uuid4())
    relay_state = secrets.token_urlsafe(32)
    issue_instant = _issue_instant()

    authn_request = ET.Element(
        SAMLP + "AuthnRequest",
        attrib={
            "ID": request_id,
            "Version": "2.0",
            "IssueInstant": issue_instant,
            "Destination": saml_idp_sso_url(),
            "AssertionConsumerServiceURL": saml_sp_acs_url(),
            "ProtocolBinding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
        },
    )
    ET.SubElement(
        authn_request, SAML + "Issuer",
    ).text = saml_sp_entity_id()

    name_id_policy = ET.SubElement(
        authn_request, SAMLP + "NameIDPolicy",
        attrib={
            "Format": "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
            "AllowCreate": "true",
        },
    )

    xml_bytes = ET.tostring(authn_request, encoding="UTF-8")
    encoded = _deflate_base64(xml_bytes)

    redirect_url = f"{saml_idp_sso_url()}?SAMLRequest={encoded}"
    return redirect_url, request_id, relay_state


# ---------------------------------------------------------------------------
# SAML Response validation
# ---------------------------------------------------------------------------

def _parse_saml_response(saml_response_b64: str) -> etree._Element:
    """Base64-decode and parse a SAML Response."""
    try:
        xml_bytes = base64.b64decode(saml_response_b64)
    except Exception as exc:
        raise SAMLServiceError(f"Invalid SAML response encoding: {exc}") from exc
    try:
        root = etree.fromstring(xml_bytes)
    except etree.XMLSyntaxError as exc:
        raise SAMLServiceError(f"Invalid SAML response XML: {exc}") from exc
    if root.tag != SAMLP + "Response":
        raise SAMLServiceError("Root element is not a SAML Response")
    return root


def _get_idp_certificate() -> Any:
    """Load the configured IdP X.509 signing certificate."""
    pem = saml_idp_cert_pem()
    if not pem:
        raise SAMLServiceError("IdP certificate is not configured")
    try:
        return load_pem_x509_certificate(pem.encode("ascii"))
    except Exception as exc:
        raise SAMLServiceError(f"Invalid IdP certificate: {exc}") from exc


def _validate_signature(response: etree._Element, cert: Any) -> None:
    """Verify the XML Signature over the SAML Response/Assertion."""
    signature = response.find(DSIG + "Signature")
    if signature is None:
        # Some IdPs wrap the signature inside the Assertion.
        assertion = response.find(SAML + "Assertion")
        if assertion is not None:
            signature = assertion.find(DSIG + "Signature")
    if signature is None:
        raise SAMLServiceError("SAML response is not signed")

    signed_info = signature.find(DSIG + "SignedInfo")
    if signed_info is None:
        raise SAMLServiceError("SignedInfo element missing")

    # Canonicalize SignedInfo using exclusive C14N (SAML standard).
    try:
        canonical = etree.tostring(
            signed_info, method="c14n", exclusive=True
        )
    except TypeError:
        # Fallback: inclusive canonicalization if exclusive not supported.
        canonical = etree.tostring(signed_info, method="c14n")

    signature_value_el = signature.find(DSIG + "SignatureValue")
    if signature_value_el is None or not signature_value_el.text:
        raise SAMLServiceError("SignatureValue missing")
    signature_value = base64.b64decode(signature_value_el.text)

    # Determine the digest/algorithm from SignedInfo.
    sig_method_el = signed_info.find(DSIG + "SignatureMethod")
    sig_method = sig_method_el.get("Algorithm") if sig_method_el is not None else ""
    hash_alg = hashes.SHA256()
    if "sha384" in sig_method.lower():
        hash_alg = hashes.SHA384()
    elif "sha512" in sig_method.lower():
        hash_alg = hashes.SHA512()
    elif "sha1" in sig_method.lower():
        hash_alg = hashes.SHA1()

    try:
        cert.public_key().verify(
            signature_value,
            canonical,
            padding.PKCS1v15(),
            hash_alg,
        )
    except Exception as exc:
        raise SAMLServiceError(f"SAML signature verification failed: {exc}") from exc


def _validate_conditions_and_restrictions(
    response: etree._Element,
    expected_audience: str,
    expected_recipient: str,
    request_id: str | None = None,
) -> None:
    """Validate Audience, Recipient, Destination, Conditions, InResponseTo."""
    assertion = response.find(SAML + "Assertion")
    if assertion is None:
        raise SAMLServiceError("SAML Assertion missing")

    # Issuer
    issuer_el = assertion.find(SAML + "Issuer")
    if issuer_el is None or issuer_el.text != saml_idp_entity_id():
        raise SAMLServiceError("Invalid or missing Assertion Issuer")

    # AudienceRestriction
    audience_restriction = assertion.find(
        SAML + "Conditions/" + SAML + "AudienceRestriction"
    )
    if audience_restriction is None:
        # Conditions may be structured differently; search directly.
        audience_restriction = assertion.find(SAML + "AudienceRestriction")
    if audience_restriction is None:
        raise SAMLServiceError("AudienceRestriction missing")
    audiences = [
        a.text for a in audience_restriction.findall(SAML + "Audience")
    ]
    if expected_audience not in audiences:
        raise SAMLServiceError(
            f"Audience mismatch: expected {expected_audience}, got {audiences}"
        )

    # SubjectConfirmation / Recipient
    subject_confirmations = assertion.findall(
        SAML + "Subject/" + SAML + "SubjectConfirmation"
    )
    if not subject_confirmations:
        raise SAMLServiceError("SubjectConfirmation missing")
    now = datetime.now(timezone.utc)
    for sc in subject_confirmations:
        recipient = sc.get("Recipient")
        if recipient and recipient != expected_recipient:
            raise SAMLServiceError(
                f"Recipient mismatch: expected {expected_recipient}, got {recipient}"
            )
        in_response_to = sc.get("InResponseTo")
        if request_id and in_response_to and in_response_to != request_id:
            raise SAMLServiceError("InResponseTo does not match AuthnRequest ID")
        # NotOnOrAfter / NotBefore on SubjectConfirmationData
        scd = sc.find(SAML + "SubjectConfirmationData")
        if scd is not None:
            not_on_or_after = scd.get("NotOnOrAfter")
            if not_on_or_after:
                expiry = datetime.strptime(
                    not_on_or_after, "%Y-%m-%dT%H:%M:%SZ"
                ).replace(tzinfo=timezone.utc)
                if now > expiry:
                    raise SAMLServiceError("SAML assertion has expired")
            not_before = scd.get("NotBefore")
            if not_before:
                start = datetime.strptime(
                    not_before, "%Y-%m-%dT%H:%M:%SZ"
                ).replace(tzinfo=timezone.utc)
                if now < start:
                    raise SAMLServiceError("SAML assertion not yet valid")

    # Assertion-level Conditions
    conditions = assertion.find(SAML + "Conditions")
    if conditions is not None:
        not_on_or_after = conditions.get("NotOnOrAfter")
        if not_on_or_after:
            expiry = datetime.strptime(
                not_on_or_after, "%Y-%m-%dT%H:%M:%SZ"
            ).replace(tzinfo=timezone.utc)
            if now > expiry:
                raise SAMLServiceError("SAML assertion has expired")
        not_before = conditions.get("NotBefore")
        if not_before:
            start = datetime.strptime(
                not_before, "%Y-%m-%dT%H:%M:%SZ"
            ).replace(tzinfo=timezone.utc)
            if now < start:
                raise SAMLServiceError("SAML assertion not yet valid")

    # Response Destination
    destination = response.get("Destination")
    if destination and destination != expected_recipient:
        raise SAMLServiceError(
            f"Response Destination mismatch: expected {expected_recipient}, got {destination}"
        )


def _extract_name_id(response: etree._Element) -> str:
    """Extract the subject NameID from the SAML Assertion."""
    assertion = response.find(SAML + "Assertion")
    if assertion is None:
        raise SAMLServiceError("SAML Assertion missing")
    name_id = assertion.find(SAML + "Subject/" + SAML + "NameID")
    if name_id is None or not name_id.text:
        raise SAMLServiceError("NameID missing from SAML Assertion")
    return name_id.text.strip()


# ---------------------------------------------------------------------------
# High-level: validate response and map to local user
# ---------------------------------------------------------------------------

def validate_and_map(
    db: Any,
    saml_response_b64: str,
    request_id: str | None = None,
) -> User:
    """Validate a SAML Response and map the NameID to a local user.

    Returns the local IdentityGuard User. Raises SAMLServiceError on any
    validation failure.
    """
    if not is_configured():
        raise SAMLServiceError("SAML is not enabled or not configured")

    cert = _get_idp_certificate()
    response = _parse_saml_response(saml_response_b64)

    _validate_signature(response, cert)

    _validate_conditions_and_restrictions(
        response,
        expected_audience=saml_sp_entity_id(),
        expected_recipient=saml_sp_acs_url(),
        request_id=request_id,
    )

    name_id = _extract_name_id(response)

    # Map NameID (external_id) to local user via ExternalIdentity.
    from sqlalchemy import select

    row = db.scalar(
        select(ExternalIdentity).where(
            ExternalIdentity.provider == saml_provider(),
            ExternalIdentity.external_id == name_id,
        )
    )
    if row is None:
        record_event(
            db,
            actor=name_id,
            event_type=EventType.LOGIN_FAILED,
            target=f"saml:{name_id}",
            action="saml_login",
            result=Result.FAILURE,
            reason=(
                "No external identity mapping for SAML NameID "
                f"{name_id} (provider {saml_provider()})"
            ),
        )
        db.commit()
        raise SAMLServiceError(
            "No IdentityGuard account is linked to this SAML identity. "
            "Contact an administrator to link your account."
        )

    user = db.get(User, row.local_user_id)
    if user is None:
        raise SAMLServiceError("Linked local user not found")
    if user.status in {"DISABLED", "TERMINATED", "LOCKED"}:
        record_event(
            db,
            actor=user.username,
            event_type=EventType.LOGIN_FAILED,
            target=f"user:{user.username}",
            action="saml_login",
            result=Result.FAILURE,
            reason=f"Account status is {user.status}",
        )
        db.commit()
        raise SAMLServiceError("Account is not active.")

    # Update last_seen.
    from datetime import datetime as _dt
    row.last_seen_at = _dt.now(timezone.utc).replace(tzinfo=None)
    db.flush()

    record_event(
        db,
        actor=user.username,
        event_type=EventType.LOGIN_SUCCEEDED,
        target=f"user:{user.username}",
        action="saml_login",
        result=Result.SUCCESS,
        reason=f"SAML federated login for NameID {name_id}",
    )
    db.commit()
    return user
