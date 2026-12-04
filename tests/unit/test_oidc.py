"""Unit tests for the OIDC federation client and service.

The IdP (Keycloak) is mocked: no network, no Docker, no real tokens.
These tests verify IdentityGuard's OIDC request construction, ID-token
validation, and external-identity-to-local-user mapping logic.
"""

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from app.api.deps import get_db
from app.audit.events import EventType, Result
from app.audit.service import record_event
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
from app.oidc.client import OIDCClient, OIDCError, OIDCTokens, OIDCUserInfo
from app.oidc.config import is_configured
from app.oidc.service import link_external_identity, map_or_reject


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def db():
    """A fresh, empty in-memory database for every test."""
    engine = make_engine("sqlite://")
    Base.metadata.create_all(engine)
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


def _make_platform_user(db, username="fed.user", email="fed.user@example.test"):
    department = Department(name="Test")
    db.add(department)
    db.flush()

    user = User(
        employee_id="FED001",
        username=username,
        full_name="Federated User",
        email=email,
        password_hash=hash_password("NotUsedForOIDC!2026"),
        status="ACTIVE",
        failed_attempts=0,
        locked_until=None,
        department_id=department.id,
    )
    db.add(user)
    db.flush()

    # Grant platform access so the user can log in.
    resource = Resource(name="IdentityGuard", resource_type="platform")
    db.add(resource)
    db.flush()
    permission = Permission(resource_id=resource.id, action="user.read")
    db.add(permission)
    db.flush()
    role = Role(name="Fed Role", description="", is_privileged=False)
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
    """OIDC is disabled until env vars are set."""
    assert is_configured() is False


# ---------------------------------------------------------------------------
# Client: authorization request / PKCE
# ---------------------------------------------------------------------------


def test_build_authorization_request_contains_pkce_and_state():
    with patch.object(OIDCClient, "authorization_endpoint", return_value="https://idp.example/auth"):
        client = OIDCClient.__new__(OIDCClient)
        client.client_id = "my-client"
        client.redirect_uri = "https://app.example/oidc/callback"
        client.scopes = ["openid", "profile", "email"]

        url, state, nonce, verifier, challenge = client.build_authorization_request()

        assert "response_type=code" in url
        assert "client_id=my-client" in url
        assert f"state={state}" in url
        assert f"nonce={nonce}" in url
        assert "code_challenge_method=S256" in url
        assert f"code_challenge={challenge}" in url
        assert "prompt=consent" in url

        # state, nonce, verifier are distinct and non-empty
        assert state and nonce and verifier and challenge
        assert len({state, nonce, verifier}) == 3

        # Challenge is SHA256 of verifier (base64url, no padding)
        import hashlib, base64
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        expected = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        assert challenge == expected


# ---------------------------------------------------------------------------
# Client: ID token validation
# ---------------------------------------------------------------------------


def test_validate_id_token_accepts_valid_token():
    """Mock PyJWT header decode and claims; assert nonce/issuer/audience pass."""
    client = OIDCClient.__new__(OIDCClient)
    client.issuer = "https://idp.example/realms/identityguard-lab"
    client.client_id = "identityguard-oidc"

    fake_public_key = MagicMock()
    with patch.object(client, "_get_public_key", return_value=fake_public_key), \
         patch("app.oidc.client.pyjwt.get_unverified_header", return_value={"kid": "key-1", "alg": "RS256"}), \
         patch("app.oidc.client.pyjwt.decode") as mock_decode:
        mock_decode.return_value = {
            "sub": "1234567890",
            "iss": "https://idp.example/realms/identityguard-lab",
            "aud": "identityguard-oidc",
            "exp": 9999999999,
            "nonce": "abc-nonce",
            "email": "fed.user@example.test",
            "preferred_username": "fed.user",
        }

        info = client.validate_id_token("any.token.string", nonce="abc-nonce")

        assert info.sub == "1234567890"
        assert info.issuer == "https://idp.example/realms/identityguard-lab"
        assert info.email == "fed.user@example.test"
        assert info.preferred_username == "fed.user"

        # PyJWT was called with RS256, issuer, audience
        _, kwargs = mock_decode.call_args
        assert kwargs["algorithms"] == ["RS256"]
        assert kwargs["issuer"] == client.issuer
        assert kwargs["audience"] == client.client_id


def test_validate_id_token_rejects_wrong_nonce():
    client = OIDCClient.__new__(OIDCClient)
    client.issuer = "https://idp.example/realms/r"
    client.client_id = "cid"

    fake_public_key = MagicMock()
    with patch.object(client, "_get_public_key", return_value=fake_public_key), \
         patch("app.oidc.client.pyjwt.get_unverified_header", return_value={"kid": "key-1"}), \
         patch("app.oidc.client.pyjwt.decode") as mock_decode:
        mock_decode.return_value = {
            "sub": "123", "iss": client.issuer, "aud": client.client_id,
            "exp": 9999999999, "nonce": "different-nonce",
        }

        with pytest.raises(OIDCError, match="nonce does not match"):
            client.validate_id_token("tok", nonce="abc-nonce")


def test_validate_id_token_rejects_wrong_issuer():
    client = OIDCClient.__new__(OIDCClient)
    client.issuer = "https://idp.example/realms/r"
    client.client_id = "cid"

    fake_public_key = MagicMock()
    with patch.object(client, "_get_public_key", return_value=fake_public_key), \
         patch("app.oidc.client.pyjwt.get_unverified_header", return_value={"kid": "key-1"}), \
         patch("app.oidc.client.pyjwt.decode") as mock_decode:
        import jwt as pyjwt_lib
        mock_decode.side_effect = pyjwt_lib.InvalidIssuerError("bad issuer")

        with pytest.raises(OIDCError, match="ID token validation failed"):
            client.validate_id_token("tok", nonce="n")


# ---------------------------------------------------------------------------
# Service: identity mapping
# ---------------------------------------------------------------------------


def test_map_or_reject_finds_existing_external_identity(db):
    user = _make_platform_user(db)
    ext = ExternalIdentity(
        provider="keycloak-oidc",
        issuer="https://idp.example/realms/identityguard-lab",
        external_id="1234567890",
        local_user_id=user.id,
    )
    db.add(ext)
    db.commit()

    client = OIDCClient.__new__(OIDCClient)
    client.OIDC_PROVIDER = "keycloak-oidc"
    info = OIDCUserInfo(
        sub="1234567890",
        issuer="https://idp.example/realms/r",
        email="x@example.test",
        preferred_username=None,
    )

    mapped = map_or_reject(db, client, info)
    assert mapped.username == "fed.user"


def test_map_or_reject_rejects_unknown_external_identity(db):
    _make_platform_user(db)  # user exists but no ExternalIdentity link
    client = OIDCClient.__new__(OIDCClient)
    client.OIDC_PROVIDER = "keycloak-oidc"
    info = OIDCUserInfo(sub="unknown-sub", issuer="https://idp.example/realms/r", email="fed.user@example.test", preferred_username=None)

    with pytest.raises(Exception, match="No IdentityGuard account is linked"):
        map_or_reject(db, client, info)

    # Failure event recorded.
    events = db.scalars(
        select(AuditEvent).where(AuditEvent.event_type == EventType.LOGIN_FAILED)
    ).all()
    assert any("No external identity mapping" in (e.reason or "") for e in events)


def test_map_or_reject_rejects_disabled_user(db):
    user = _make_platform_user(db)
    user.status = "DISABLED"
    db.commit()

    ext = ExternalIdentity(
        provider="keycloak-oidc",
        external_id="sub-1",
        local_user_id=user.id,
    )
    db.add(ext)
    db.commit()

    client = OIDCClient.__new__(OIDCClient)
    client.OIDC_PROVIDER = "keycloak-oidc"
    info = OIDCUserInfo(sub="sub-1", issuer="https://idp.example/realms/r", email=None, preferred_username=None)

    with pytest.raises(Exception, match="Account is disabled or terminated"):
        map_or_reject(db, client, info)


def test_link_external_identity_creates_mapping(db):
    user = _make_platform_user(db)
    client = OIDCClient.__new__(OIDCClient)

    row = link_external_identity(
        db, local_user=user, provider="keycloak-oidc",
        external_id="sub-new", issuer="https://idp.example/realms/r",
    )
    assert row.provider == "keycloak-oidc"
    assert row.external_id == "sub-new"
    assert row.local_user_id == user.id

    # Success event recorded.
    events = db.scalars(
        select(AuditEvent).where(AuditEvent.event_type == EventType.IDENTITY_MAPPED)
    ).all()
    assert len(events) >= 1


def test_link_external_identity_rejects_duplicate(db):
    user = _make_platform_user(db)
    # Pre-link the same external id to a different user.
    other = User(
        employee_id="FED002", username="other.user", full_name="Other",
        email="other@example.test", password_hash=hash_password("X!2026Long"),
        status="ACTIVE", department_id=1,
    )
    # Need a department; reuse existing.
    dept = db.scalar(select(Department).limit(1))
    other.department_id = dept.id
    db.add(other)
    db.flush()

    ext = ExternalIdentity(
        provider="keycloak-oidc", external_id="shared-sub", local_user_id=other.id,
    )
    db.add(ext)
    db.commit()

    with pytest.raises(Exception, match="already linked to another account"):
        link_external_identity(
            db, local_user=user, provider="keycloak-oidc",
            external_id="shared-sub", issuer="https://idp.example/realms/r",
        )


# ---------------------------------------------------------------------------
# HTTP: /auth/oidc/login requires OIDC configured (503 when off)
# ---------------------------------------------------------------------------


def test_oidc_login_503_when_disabled(db):
    client = make_client(db)
    try:
        response = client.get("/auth/oidc/login")
        assert response.status_code == 503
    finally:
        teardown_client()
