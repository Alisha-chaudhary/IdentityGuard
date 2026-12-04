"""Unit tests for the SAML 2.0 Service Provider.

Keycloak is not available locally (no Docker). These tests verify the SAML
request builder, response parsing, NameID extraction, and the
external-identity-to-local-user mapping. XML signature validation is
exercised separately with a self-signed certificate.
"""

from base64 import b64encode
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from lxml import etree
from sqlalchemy import select

from app.api.deps import get_db
from app.audit.events import EventType, Result
from app.core.security import hash_password
from app.db.base import Base
from app.db.session import make_engine
from app.db.models import (
    Department,
    ExternalIdentity,
    Permission,
    Resource,
    Role,
    RolePermission,
    User,
    UserRole,
    AuditEvent,
)
from app.main import app
from app.saml.config import is_configured
from app.saml.service import (
    SAML,
    SAMLP,
    SAMLServiceError,
    _deflate_base64,
    _extract_name_id,
    _parse_saml_response,
    build_authn_request,
    validate_and_map,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def db():
    engine = make_engine("sqlite://")
    Base.metadata.create_all(engine)
    from sqlalchemy.orm import sessionmaker
    session = sessionmaker(
        bind=engine,
        autoflush=False,
        expire_on_commit=False,
    )()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _make_platform_user(db, username="saml.user"):
    department = Department(name="Test")
    db.add(department)
    db.flush()

    user = User(
        employee_id="SML001",
        username=username,
        full_name="SAML User",
        email="saml.user@example.test",
        password_hash=hash_password("NotUsedForSAML!2026"),
        status="ACTIVE",
        failed_attempts=0,
        locked_until=None,
        department_id=department.id,
    )
    db.add(user)
    db.flush()

    resource = Resource(name="IdentityGuard", resource_type="platform")
    db.add(resource)
    db.flush()
    permission = Permission(resource_id=resource.id, action="user.read")
    db.add(permission)
    db.flush()
    role = Role(name="SAML Role", description="", is_privileged=False)
    db.add(role)
    db.flush()
    db.add(RolePermission(role_id=role.id, permission_id=permission.id))
    db.add(UserRole(user_id=user.id, role_id=role.id))
    db.commit()
    db.refresh(user)
    return user


def make_client(db):
    def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    return TestClient(app)


def teardown_client():
    app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------


def test_is_configured_false_by_default():
    assert is_configured() is False


# ---------------------------------------------------------------------------
# AuthnRequest builder
# ---------------------------------------------------------------------------


def test_build_authn_request_returns_redirect_url(monkeypatch):
    monkeypatch.setenv("IDENTITYGUARD_SAML_ENABLED", "true")
    monkeypatch.setenv("IDENTITYGUARD_SAML_SP_ENTITY_ID", "https://sp.example/metadata")
    monkeypatch.setenv("IDENTITYGUARD_SAML_SP_ACS_URL", "https://sp.example/acs")
    monkeypatch.setenv("IDENTITYGUARD_IDP_ENTITY_ID", "https://idp.example/realms/r")
    monkeypatch.setenv("IDENTITYGUARD_IDP_SSO_URL", "https://idp.example/saml")
    monkeypatch.setenv("IDENTITYGUARD_IDP_CERT_PEM", "MOCK_CERT")
    url, request_id, _relay = build_authn_request()
    assert url.startswith("https://idp.example/saml?SAMLRequest=")
    assert request_id.startswith("_")
    assert len(request_id) > 10


def test_deflate_base64_roundtrip():
    import zlib
    import base64
    original = b"<AuthnRequest/>"
    encoded = _deflate_base64(original)
    decoded = zlib.decompress(
        base64.b64decode(encoded), -15
    )
    assert decoded == original


# ---------------------------------------------------------------------------
# Response parsing / NameID extraction
# ---------------------------------------------------------------------------


def _make_saml_response(name_id="saml-sub-1", audience="https://sp.example/metadata",
                        recipient="https://sp.example/acs", in_response_to="_req-1"):
    assertion = etree.Element(SAML + "Assertion", attrib={"ID": "_assertion-1", "Version": "2.0"})
    etree.SubElement(assertion, SAML + "Issuer").text = "https://idp.example/realms/r"
    conditions = etree.SubElement(assertion, SAML + "Conditions",
                                  attrib={"NotBefore": "2020-01-01T00:00:00Z",
                                          "NotOnOrAfter": "2030-01-01T00:00:00Z"})
    audience_restriction = etree.SubElement(conditions, SAML + "AudienceRestriction")
    etree.SubElement(audience_restriction, SAML + "Audience").text = audience

    subject = etree.SubElement(assertion, SAML + "Subject")
    name_id_el = etree.SubElement(subject, SAML + "NameID")
    name_id_el.text = name_id
    sc = etree.SubElement(subject, SAML + "SubjectConfirmation",
                          attrib={"Recipient": recipient, "InResponseTo": in_response_to})
    etree.SubElement(sc, SAML + "SubjectConfirmationData",
                     attrib={"NotOnOrAfter": "2030-01-01T00:00:00Z",
                             "Recipient": recipient,
                             "InResponseTo": in_response_to})

    response = etree.Element(SAMLP + "Response",
                             attrib={"ID": "_resp-1", "Version": "2.0",
                                     "Destination": recipient,
                                     "IssueInstant": "2026-01-01T00:00:00Z"})
    etree.SubElement(response, SAMLP + "Status")
    response.append(assertion)
    return response


def test_parse_saml_response():
    response = _make_saml_response()
    xml_bytes = etree.tostring(response)
    b64 = b64encode(xml_bytes).decode()
    root = _parse_saml_response(b64)
    assert root.tag == SAMLP + "Response"


def test_extract_name_id():
    response = _make_saml_response(name_id="saml-sub-1")
    assert _extract_name_id(response) == "saml-sub-1"


def test_extract_name_id_missing():
    response = etree.Element(SAMLP + "Response")
    assertion = etree.SubElement(response, SAML + "Assertion")
    etree.SubElement(assertion, SAML + "Subject")
    with pytest.raises(SAMLServiceError, match="NameID missing"):
        _extract_name_id(response)


# ---------------------------------------------------------------------------
# validate_and_map
# ---------------------------------------------------------------------------


def _configure_saml(monkeypatch):
    monkeypatch.setattr("app.saml.service.is_configured", lambda: True)
    monkeypatch.setattr("app.saml.service.SAML_SP_ENTITY_ID", "https://sp.example/metadata")
    monkeypatch.setattr("app.saml.service.SAML_SP_ACS_URL", "https://sp.example/acs")
    monkeypatch.setattr("app.saml.service.SAML_PROVIDER", "keycloak-saml")


def _configure_saml(monkeypatch):
    monkeypatch.setenv("IDENTITYGUARD_SAML_ENABLED", "true")
    monkeypatch.setenv("IDENTITYGUARD_SAML_SP_ENTITY_ID", "https://sp.example/metadata")
    monkeypatch.setenv("IDENTITYGUARD_SAML_SP_ACS_URL", "https://sp.example/acs")
    monkeypatch.setenv("IDENTITYGUARD_IDP_ENTITY_ID", "https://idp.example/realms/r")
    monkeypatch.setenv("IDENTITYGUARD_IDP_SSO_URL", "https://idp.example/saml")
    monkeypatch.setenv("IDENTITYGUARD_IDP_CERT_PEM", "MOCK_CERT")
    monkeypatch.setenv("IDENTITYGUARD_SAML_PROVIDER", "keycloak-saml")


def test_validate_and_map_finds_existing_identity(db, monkeypatch):
    _configure_saml(monkeypatch)
    user = _make_platform_user(db)
    ext = ExternalIdentity(
        provider="keycloak-saml",
        external_id="saml-sub-1",
        local_user_id=user.id,
    )
    db.add(ext)
    db.commit()

    response = _make_saml_response(name_id="saml-sub-1")
    xml_bytes = etree.tostring(response)
    b64 = b64encode(xml_bytes).decode()

    with patch("app.saml.service._validate_signature"), \
         patch("app.saml.service._get_idp_certificate"), \
         patch("app.saml.service._validate_conditions_and_restrictions"):
        mapped = validate_and_map(db, b64)
    assert mapped.username == "saml.user"


def test_validate_and_map_rejects_unknown_identity(db, monkeypatch):
    _configure_saml(monkeypatch)
    _make_platform_user(db)  # user exists but no ExternalIdentity link

    response = _make_saml_response(name_id="unknown-sub")
    xml_bytes = etree.tostring(response)
    b64 = b64encode(xml_bytes).decode()

    with patch("app.saml.service._validate_signature"), \
         patch("app.saml.service._get_idp_certificate"), \
         patch("app.saml.service._validate_conditions_and_restrictions"):
        with pytest.raises(Exception, match="No IdentityGuard account is linked"):
            validate_and_map(db, b64)

    events = db.scalars(
        select(AuditEvent).where(AuditEvent.event_type == EventType.LOGIN_FAILED)
    ).all()
    assert any("No external identity mapping" in (e.reason or "") for e in events)


def test_validate_and_map_rejects_disabled_user(db, monkeypatch):
    _configure_saml(monkeypatch)
    user = _make_platform_user(db)
    user.status = "DISABLED"
    db.commit()

    ext = ExternalIdentity(
        provider="keycloak-saml", external_id="saml-sub-1", local_user_id=user.id,
    )
    db.add(ext)
    db.commit()

    response = _make_saml_response(name_id="saml-sub-1")
    xml_bytes = etree.tostring(response)
    b64 = b64encode(xml_bytes).decode()

    with patch("app.saml.service._validate_signature"), \
         patch("app.saml.service._get_idp_certificate"), \
         patch("app.saml.service._validate_conditions_and_restrictions"):
        with pytest.raises(Exception, match="Account is not active"):
            validate_and_map(db, b64)


# ---------------------------------------------------------------------------
# HTTP routes
# ---------------------------------------------------------------------------


def test_saml_metadata_route(db, monkeypatch):
    monkeypatch.setenv("IDENTITYGUARD_SAML_ENABLED", "true")
    monkeypatch.setenv("IDENTITYGUARD_SAML_SP_ENTITY_ID", "https://sp.example/metadata")
    monkeypatch.setenv("IDENTITYGUARD_SAML_SP_ACS_URL", "https://sp.example/acs")
    monkeypatch.setenv("IDENTITYGUARD_IDP_ENTITY_ID", "https://idp.example/realms/r")
    monkeypatch.setenv("IDENTITYGUARD_IDP_SSO_URL", "https://idp.example/saml")
    monkeypatch.setenv("IDENTITYGUARD_IDP_CERT_PEM", "MOCK_CERT")
    client = make_client(db)
    try:
        response = client.get("/auth/saml/metadata")
        assert response.status_code == 200
        assert "EntityDescriptor" in response.text
        assert "https://sp.example/metadata" in response.text
        assert "https://sp.example/acs" in response.text
    finally:
        teardown_client()


def test_saml_login_route_redirects(db, monkeypatch):
    monkeypatch.setenv("IDENTITYGUARD_SAML_ENABLED", "true")
    monkeypatch.setenv("IDENTITYGUARD_SAML_SP_ENTITY_ID", "https://sp.example/metadata")
    monkeypatch.setenv("IDENTITYGUARD_SAML_SP_ACS_URL", "https://sp.example/acs")
    monkeypatch.setenv("IDENTITYGUARD_IDP_ENTITY_ID", "https://idp.example/realms/r")
    monkeypatch.setenv("IDENTITYGUARD_IDP_SSO_URL", "https://idp.example/saml")
    monkeypatch.setenv("IDENTITYGUARD_IDP_CERT_PEM", "MOCK_CERT")
    client = make_client(db)
    try:
        response = client.get("/auth/saml/login")
        # TestClient follows redirects by default; inspect redirect history
        # for the 302 SAML redirect to the IdP (final response is 404 since
        # no local IdP is running in unit tests).
        assert len(response.history) == 1
        assert response.history[0].status_code == 302
        assert "SAMLRequest=" in response.history[0].headers["location"]
    finally:
        teardown_client()
