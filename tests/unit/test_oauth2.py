"""Unit tests for the OAuth 2.0 resource server.

Keycloak is mocked: no network, no Docker. These tests verify IdentityGuard's
access-token validation (signature, issuer, audience, scope) and the
OAuth-to-local-user mapping.
"""

import os
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.api.deps import get_db


@pytest.fixture
def oauth2_env(monkeypatch):
    """Enable OAuth 2.0 for tests that need it."""
    monkeypatch.setenv("IDENTITYGUARD_OAUTH2_ENABLED", "true")
    monkeypatch.setenv("IDENTITYGUARD_OAUTH2_ISSUER", "https://idp.example/realms/identityguard-lab")
    monkeypatch.setenv("IDENTITYGUARD_OAUTH2_CLIENT_ID", "identityguard-api")
    monkeypatch.setenv("IDENTITYGUARD_OAUTH2_AUDIENCE", "identityguard-api")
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
from app.oauth2.config import is_configured
from app.oauth2.validator import OAuth2Error, OAuth2TokenClaims, OAuth2Validator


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


def _make_platform_user(db, username="oauth.user"):
    department = Department(name="Test")
    db.add(department)
    db.flush()

    user = User(
        employee_id="OAU001",
        username=username,
        full_name="OAuth User",
        email="oauth.user@example.test",
        password_hash=hash_password("NotUsedForOAuth!2026"),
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
    permission = Permission(resource_id=resource.id, action="access.request")
    db.add(permission)
    db.flush()
    role = Role(name="OAuth Role", description="", is_privileged=False)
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
# Validator
# ---------------------------------------------------------------------------


def _make_validator():
    v = OAuth2Validator.__new__(OAuth2Validator)
    v.issuer = "https://idp.example/realms/identityguard-lab"
    v.client_id = "identityguard-api"
    v.expected_audience = "identityguard-api"
    v._jwks = None
    v._jwks_fetched_at = 0.0
    v._public_keys = {}
    return v


def test_validator_accepts_valid_token():
    v = _make_validator()
    fake_public_key = MagicMock()
    with patch.object(v, "_get_public_key", return_value=fake_public_key), \
         patch("app.oauth2.validator.pyjwt.get_unverified_header", return_value={"kid": "key-1", "alg": "RS256"}), \
         patch("app.oauth2.validator.pyjwt.decode") as mock_decode:
        mock_decode.return_value = {
            "sub": "oauth-sub-1",
            "iss": "https://idp.example/realms/identityguard-lab",
            "aud": "identityguard-api",
            "exp": 9999999999,
            "scope": "access-requests:read users:read",
        }

        claims = v.validate("a.b.c", required_scope="access-requests:read")

        assert claims.sub == "oauth-sub-1"
        assert claims.issuer == "https://idp.example/realms/identityguard-lab"
        assert "access-requests:read" in claims.scopes
        assert "users:read" in claims.scopes


def test_validator_rejects_missing_scope():
    v = _make_validator()
    fake_public_key = MagicMock()
    with patch.object(v, "_get_public_key", return_value=fake_public_key), \
         patch("app.oauth2.validator.pyjwt.get_unverified_header", return_value={"kid": "key-1"}), \
         patch("app.oauth2.validator.pyjwt.decode") as mock_decode:
        mock_decode.return_value = {
            "sub": "oauth-sub-1",
            "iss": "https://idp.example/realms/identityguard-lab",
            "aud": "identityguard-api",
            "exp": 9999999999,
            "scope": "users:read",
        }

        with pytest.raises(OAuth2Error, match="lacks required scope"):
            v.validate("a.b.c", required_scope="access-requests:write")


def test_validator_rejects_wrong_issuer():
    v = _make_validator()
    fake_public_key = MagicMock()
    with patch.object(v, "_get_public_key", return_value=fake_public_key), \
         patch("app.oauth2.validator.pyjwt.get_unverified_header", return_value={"kid": "key-1"}), \
         patch("app.oauth2.validator.pyjwt.decode") as mock_decode:
        import jwt as pyjwt_lib
        mock_decode.side_effect = pyjwt_lib.InvalidIssuerError("bad issuer")

        with pytest.raises(OAuth2Error, match="validation failed"):
            v.validate("a.b.c")


# ---------------------------------------------------------------------------
# HTTP: /api/v1/access-requests
# ---------------------------------------------------------------------------


def _link_oauth_identity(db, user, sub="oauth-sub-1"):
    ext = ExternalIdentity(
        provider="keycloak-oidc",
        issuer="https://idp.example/realms/identityguard-lab",
        external_id=sub,
        local_user_id=user.id,
    )
    db.add(ext)
    db.commit()


def test_oauth_endpoint_rejects_missing_token(db, oauth2_env):
    _make_platform_user(db)
    client = make_client(db)
    try:
        response = client.get("/api/v1/access-requests")
        assert response.status_code == 401
    finally:
        teardown_client()


def test_oauth_endpoint_rejects_invalid_token(db, oauth2_env):
    _make_platform_user(db)
    client = make_client(db)
    try:
        response = client.get(
            "/api/v1/access-requests",
            headers={"Authorization": "Bearer invalid.token"},
        )
        assert response.status_code == 401
    finally:
        teardown_client()


def test_oauth_endpoint_valid_token_with_rbac(db, oauth2_env):
    user = _make_platform_user(db)
    _link_oauth_identity(db, user)

    client = make_client(db)
    try:
        with patch("app.oauth2.deps._get_validator") as mock_validator:
            v = MagicMock()
            v.validate.return_value = OAuth2TokenClaims(
                sub="oauth-sub-1",
                issuer="https://idp.example/realms/identityguard-lab",
                audience="identityguard-api",
                scopes=["access-requests:read"],
                expires_at=9999999999,
            )
            mock_validator.return_value = v

            response = client.get(
                "/api/v1/access-requests",
                headers={"Authorization": "Bearer valid.oauth.token"},
            )
            assert response.status_code == 200
            data = response.json()
            assert data["oauth_subject"] == "oauth.user"
    finally:
        teardown_client()


def test_oauth_endpoint_rejects_unmapped_subject(db, oauth2_env):
    _make_platform_user(db)  # user exists but no ExternalIdentity link

    client = make_client(db)
    try:
        with patch("app.oauth2.deps._get_validator") as mock_validator:
            v = MagicMock()
            v.validate.return_value = OAuth2TokenClaims(
                sub="unmapped-sub",
                issuer="https://idp.example/realms/identityguard-lab",
                audience="identityguard-api",
                scopes=["access-requests:read"],
                expires_at=9999999999,
            )
            mock_validator.return_value = v

            response = client.get(
                "/api/v1/access-requests",
                headers={"Authorization": "Bearer valid.oauth.token"},
            )
            assert response.status_code == 403
    finally:
        teardown_client()


def test_oauth_endpoint_rejects_insufficient_rbac(db, oauth2_env):
    # User exists and is linked, but lacks IdentityGuard:access.request
    department = Department(name="Test")
    db.add(department)
    db.flush()

    user = User(
        employee_id="OAU002", username="oauth.noperm", full_name="No Perm",
        email="oauth.noperm@example.test",
        password_hash=hash_password("NotUsed!2026Long"),
        status="ACTIVE", department_id=department.id,
    )
    db.add(user)
    db.flush()

    ext = ExternalIdentity(
        provider="keycloak-oidc",
        external_id="oauth-sub-noperm",
        local_user_id=user.id,
    )
    db.add(ext)
    db.commit()

    client = make_client(db)
    try:
        with patch("app.oauth2.deps._get_validator") as mock_validator:
            v = MagicMock()
            v.validate.return_value = OAuth2TokenClaims(
                sub="oauth-sub-noperm",
                issuer="https://idp.example/realms/identityguard-lab",
                audience="identityguard-api",
                scopes=["access-requests:read"],
                expires_at=9999999999,
            )
            mock_validator.return_value = v

            response = client.get(
                "/api/v1/access-requests",
                headers={"Authorization": "Bearer valid.oauth.token"},
            )
            assert response.status_code == 403
    finally:
        teardown_client()


def test_oauth_audit_records_granted_and_denied(db, oauth2_env):
    user = _make_platform_user(db)
    _link_oauth_identity(db, user)

    client = make_client(db)
    try:
        # Denied: missing token
        client.get("/api/v1/access-requests")

        # Granted
        with patch("app.oauth2.deps._get_validator") as mock_validator:
            v = MagicMock()
            v.validate.return_value = OAuth2TokenClaims(
                sub="oauth-sub-1",
                issuer="https://idp.example/realms/identityguard-lab",
                audience="identityguard-api",
                scopes=["access-requests:read"],
                expires_at=9999999999,
            )
            mock_validator.return_value = v
            client.get(
                "/api/v1/access-requests",
                headers={"Authorization": "Bearer valid.oauth.token"},
            )

        events = db.scalars(
            select(AuditEvent).where(
                AuditEvent.target == "oauth:api"
            )
        ).all()
        results = {e.result for e in events}
        assert Result.FAILURE in results
        assert Result.SUCCESS in results
    finally:
        teardown_client()
