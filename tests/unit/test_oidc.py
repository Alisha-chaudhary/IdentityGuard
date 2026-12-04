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
        issuer="https://idp.example/realms/r",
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
        issuer="https://idp.example/realms/r",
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
# Client: URL encoding
# ---------------------------------------------------------------------------


def test_build_authorization_request_url_encodes_special_characters():
    """Query parameters containing special characters must be URL-encoded."""
    with patch.object(OIDCClient, "authorization_endpoint", return_value="https://idp.example/auth"):
        client = OIDCClient.__new__(OIDCClient)
        client.client_id = "my-client"
        client.redirect_uri = "https://app.example/oidc/callback?extra=1"
        client.scopes = ["openid profile email"]

        url, _, _, _, _ = client.build_authorization_request()

        # redirect_uri contains : / ? & = which must be encoded
        assert "redirect_uri=" in url
        # The value should be percent-encoded (spaces -> %20, : -> %3A, etc.)
        assert "%3A" in url or "%2F" in url or "%3F" in url or "%26" in url or "%3D" in url


def test_build_authorization_request_scopes_are_space_separated():
    """Scope parameter must contain space-separated values (urlencode uses + for spaces)."""
    with patch.object(OIDCClient, "authorization_endpoint", return_value="https://idp.example/auth"):
        client = OIDCClient.__new__(OIDCClient)
        client.client_id = "my-client"
        client.redirect_uri = "https://app.example/oidc/callback"
        client.scopes = ["openid", "profile", "email"]

        url, _, _, _, _ = client.build_authorization_request()

        assert "scope=openid+profile+email" in url


# ---------------------------------------------------------------------------
# Client: JWKS refresh and key rotation
# ---------------------------------------------------------------------------


def test_get_jwks_clears_public_keys_on_successful_refresh():
    """After a successful JWKS refresh, previously cached keys are discarded."""
    client = OIDCClient.__new__(OIDCClient)
    client.issuer = "https://idp.example/realms/r"
    client.client_id = "cid"
    client._jwks = {"keys": [{"kid": "old-key", "kty": "RSA", "n": "n", "e": "e"}]}
    client._jwks_fetched_at = 0.0  # Force refresh
    client._public_keys = {"old-key": object()}  # Simulate cached key

    # Bypass discovery: directly patch jwks_uri and _fetch_json.
    with patch.object(client, "jwks_uri", return_value="https://idp.example/certs"), \
         patch.object(client, "_fetch_json", return_value={"keys": [{"kid": "new-key", "kty": "RSA", "n": "n2", "e": "e2"}]}):
        result = client.get_jwks()

    assert result is not None
    assert "old-key" not in client._public_keys


def test_get_jwks_preserves_keys_on_refresh_failure():
    """If JWKS refresh fails, previously cached keys are preserved."""
    client = OIDCClient.__new__(OIDCClient)
    client.issuer = "https://idp.example/realms/r"
    client.client_id = "cid"
    client._jwks = {"keys": [{"kid": "old-key", "kty": "RSA", "n": "n", "e": "e"}]}
    client._jwks_fetched_at = 0.0  # Force refresh
    client._public_keys = {"old-key": object()}  # Simulate cached key

    def failing_fetch_json(url):
        raise Exception("network down")

    with patch.object(client, "_fetch_json", side_effect=failing_fetch_json):
        result = client.get_jwks()

    # Should return the stale (but valid) JWKS
    assert result == client._jwks
    assert "old-key" in client._public_keys


# ---------------------------------------------------------------------------
# Service: issuer-aware identity mapping
# ---------------------------------------------------------------------------


def test_map_or_reject_issuer_aware_lookup(db):
    """Issuer-aware lookup: same external_id under different issuers maps
    to different users when stored as separate ExternalIdentity records.

    Note: the database unique constraint is on (provider, external_id),
    so different issuers must use different external_id values.
    """
    dept = db.scalar(select(Department).limit(1))
    if dept is None:
        dept = Department(name="Test")
        db.add(dept)
        db.flush()

    user_a = User(
        employee_id="FED00A",
        username="user.a",
        full_name="User A",
        email="a@example.test",
        password_hash=hash_password("NotUsedForOIDC!2026"),
        status="ACTIVE",
        failed_attempts=0,
        locked_until=None,
        department_id=dept.id,
    )
    user_b = User(
        employee_id="FED00B",
        username="user.b",
        full_name="User B",
        email="b@example.test",
        password_hash=hash_password("NotUsedForOIDC!2026"),
        status="ACTIVE",
        failed_attempts=0,
        locked_until=None,
        department_id=dept.id,
    )
    db.add(user_a)
    db.add(user_b)
    db.flush()

    # Grant platform access.
    resource = db.scalar(select(Resource).where(Resource.name == "IdentityGuard"))
    if resource is None:
        resource = Resource(name="IdentityGuard", resource_type="platform")
        db.add(resource)
        db.flush()
    permission = db.scalar(
        select(Permission).where(
            Permission.resource_id == resource.id,
            Permission.action == "user.read",
        )
    )
    if permission is None:
        permission = Permission(resource_id=resource.id, action="user.read")
        db.add(permission)
        db.flush()
    role = Role(name="Fed Role", description="", is_privileged=False)
    db.add(role)
    db.flush()
    db.add(RolePermission(role_id=role.id, permission_id=permission.id))
    db.add(UserRole(user_id=user_a.id, role_id=role.id))
    db.add(UserRole(user_id=user_b.id, role_id=role.id))
    db.commit()
    db.refresh(user_a)
    db.refresh(user_b)

    ext_a = ExternalIdentity(
        provider="keycloak-oidc",
        issuer="https://idp-a.example/realms/r",
        external_id="sub-a-123",
        local_user_id=user_a.id,
    )
    ext_b = ExternalIdentity(
        provider="keycloak-oidc",
        issuer="https://idp-b.example/realms/r",
        external_id="sub-b-123",
        local_user_id=user_b.id,
    )
    db.add(ext_a)
    db.add(ext_b)
    db.commit()

    client = OIDCClient.__new__(OIDCClient)
    client.OIDC_PROVIDER = "keycloak-oidc"

    # Issuer A + sub-a maps to user A
    info_a = OIDCUserInfo(
        sub="sub-a-123",
        issuer="https://idp-a.example/realms/r",
        email="a@example.test",
        preferred_username=None,
    )
    mapped_a = map_or_reject(db, client, info_a)
    assert mapped_a.username == "user.a"

    # Issuer B + sub-b maps to user B
    info_b = OIDCUserInfo(
        sub="sub-b-123",
        issuer="https://idp-b.example/realms/r",
        email="b@example.test",
        preferred_username=None,
    )
    mapped_b = map_or_reject(db, client, info_b)
    assert mapped_b.username == "user.b"

    # Issuer A + sub-b should NOT map (issuer mismatch for that external_id)
    info_c = OIDCUserInfo(
        sub="sub-b-123",
        issuer="https://idp-a.example/realms/r",
        email="b@example.test",
        preferred_username=None,
    )
    with pytest.raises(Exception, match="No IdentityGuard account is linked"):
        map_or_reject(db, client, info_c)


# ---------------------------------------------------------------------------
# Config: client secret validation
# ---------------------------------------------------------------------------


from app.oidc import config as oidc_config


def test_has_client_secret_false_when_not_set(monkeypatch):
    """No secret configured -> has_client_secret() returns False."""
    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_SECRET", "")
    assert oidc_config.has_client_secret() is False


def test_has_client_secret_true_when_set(monkeypatch):
    """Secret configured -> has_client_secret() returns True."""
    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_SECRET", "some-secret")
    assert oidc_config.has_client_secret() is True


def test_validate_configuration_reports_missing_required(monkeypatch):
    """Missing issuer/client_id/redirect_uri are reported as warnings.
    Missing client secret is NOT an issue (public clients don't need one)."""
    monkeypatch.setattr(oidc_config, "OIDC_ENABLED", True)
    monkeypatch.setattr(oidc_config, "OIDC_ISSUER", "")
    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_ID", "")
    monkeypatch.setattr(oidc_config, "OIDC_REDIRECT_URI", "")
    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_AUTH_METHOD", "none")
    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_SECRET", "")

    issues = oidc_config.validate_configuration()
    assert any("ISSUER" in i for i in issues)
    assert any("CLIENT_ID" in i for i in issues)
    assert any("REDIRECT_URI" in i for i in issues)
    assert not any("CLIENT_SECRET" in i for i in issues)


def test_validate_configuration_no_issues_when_complete(monkeypatch):
    """All required fields present -> no issues reported."""
    monkeypatch.setattr(oidc_config, "OIDC_ENABLED", True)
    monkeypatch.setattr(oidc_config, "OIDC_ISSUER", "https://idp.example/realms/r")
    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_ID", "my-client")
    monkeypatch.setattr(oidc_config, "OIDC_REDIRECT_URI", "https://app.example/cb")
    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_SECRET", "secret-value")

    issues = oidc_config.validate_configuration()
    assert issues == []


def test_validate_configuration_no_issues_without_secret(monkeypatch):
    """Public client without secret -> no client-secret warning."""
    monkeypatch.setattr(oidc_config, "OIDC_ENABLED", True)
    monkeypatch.setattr(oidc_config, "OIDC_ISSUER", "https://idp.example/realms/r")
    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_ID", "my-client")
    monkeypatch.setattr(oidc_config, "OIDC_REDIRECT_URI", "https://app.example/cb")
    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_AUTH_METHOD", "none")
    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_SECRET", "")

    issues = oidc_config.validate_configuration()
    assert not any("CLIENT_SECRET" in i for i in issues)


# ---------------------------------------------------------------------------
# Client: client authentication method
# ---------------------------------------------------------------------------


def test_get_client_auth_method_default(monkeypatch):
    """Default client auth method is client_secret_basic."""
    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_AUTH_METHOD", "client_secret_basic")
    assert oidc_config.get_client_auth_method() == "client_secret_basic"


def test_get_client_auth_method_none(monkeypatch):
    """Client auth method can be none for public clients."""
    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_AUTH_METHOD", "none")
    assert oidc_config.get_client_auth_method() == "none"


def test_validate_configuration_rejects_unsupported_auth_method(monkeypatch):
    """Unsupported client auth method is reported as a configuration issue."""
    monkeypatch.setattr(oidc_config, "OIDC_ENABLED", True)
    monkeypatch.setattr(oidc_config, "OIDC_ISSUER", "https://idp.example/realms/r")
    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_ID", "my-client")
    monkeypatch.setattr(oidc_config, "OIDC_REDIRECT_URI", "https://app.example/cb")
    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_AUTH_METHOD", "unsupported-method")

    issues = oidc_config.validate_configuration()
    assert any("AUTH_METHOD" in i for i in issues)


def test_validate_configuration_confidential_requires_secret(monkeypatch):
    """Confidential client without secret is rejected."""
    monkeypatch.setattr(oidc_config, "OIDC_ENABLED", True)
    monkeypatch.setattr(oidc_config, "OIDC_ISSUER", "https://idp.example/realms/r")
    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_ID", "my-client")
    monkeypatch.setattr(oidc_config, "OIDC_REDIRECT_URI", "https://app.example/cb")
    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_AUTH_METHOD", "client_secret_basic")
    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_SECRET", "")

    issues = oidc_config.validate_configuration()
    assert any("CLIENT_SECRET" in i for i in issues)


def test_validate_configuration_public_no_secret_ok(monkeypatch):
    """Public client without secret is accepted."""
    monkeypatch.setattr(oidc_config, "OIDC_ENABLED", True)
    monkeypatch.setattr(oidc_config, "OIDC_ISSUER", "https://idp.example/realms/r")
    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_ID", "my-client")
    monkeypatch.setattr(oidc_config, "OIDC_REDIRECT_URI", "https://app.example/cb")
    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_AUTH_METHOD", "none")
    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_SECRET", "")

    issues = oidc_config.validate_configuration()
    assert not any("CLIENT_SECRET" in i for i in issues)


def test_oauth2_client_uses_client_secret_basic(monkeypatch):
    """Confidential client passes client_secret_basic to Authlib."""
    from app.oidc import client as oidc_client_module

    monkeypatch.setattr(oidc_client_module, "OIDC_CLIENT_AUTH_METHOD", "client_secret_basic")
    monkeypatch.setattr(oidc_client_module, "OIDC_CLIENT_SECRET", "test-secret-123")
    monkeypatch.setattr(oidc_client_module, "OIDC_ISSUER", "https://idp.example/realms/r")
    monkeypatch.setattr(oidc_client_module, "OIDC_CLIENT_ID", "my-client")
    monkeypatch.setattr(oidc_client_module, "OIDC_REDIRECT_URI", "https://app.example/cb")

    client = oidc_client_module.OIDCClient()
    assert client.client_auth_method == "client_secret_basic"
    assert client.client_secret == "test-secret-123"


def test_oauth2_client_uses_none_auth_method(monkeypatch):
    """Public client passes none as auth method to Authlib."""
    from app.oidc import client as oidc_client_module

    monkeypatch.setattr(oidc_client_module, "OIDC_CLIENT_AUTH_METHOD", "none")
    monkeypatch.setattr(oidc_client_module, "OIDC_CLIENT_SECRET", "")
    monkeypatch.setattr(oidc_client_module, "OIDC_ISSUER", "https://idp.example/realms/r")
    monkeypatch.setattr(oidc_client_module, "OIDC_CLIENT_ID", "my-client")
    monkeypatch.setattr(oidc_client_module, "OIDC_REDIRECT_URI", "https://app.example/cb")

    client = oidc_client_module.OIDCClient()
    assert client.client_auth_method == "none"
    assert client.client_secret == ""


def test_exchange_code_passes_token_endpoint_auth_method(monkeypatch):
    """OAuth2Client receives token_endpoint_auth_method from config."""
    from app.oidc import client as oidc_client_module

    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_AUTH_METHOD", "client_secret_basic")
    monkeypatch.setattr(oidc_config, "OIDC_CLIENT_SECRET", "test-secret-123")
    monkeypatch.setattr(oidc_client_module, "OIDC_ISSUER", "https://idp.example/realms/r")
    monkeypatch.setattr(oidc_client_module, "OIDC_CLIENT_ID", "my-client")
    monkeypatch.setattr(oidc_client_module, "OIDC_REDIRECT_URI", "https://app.example/cb")

    captured = {}

    def fake_oauth2_client(**kwargs):
        captured.update(kwargs)

        class FakeClient:
            def fetch_token(self, endpoint, code, code_verifier):
                return {
                    "id_token": "fake.id.token",
                    "access_token": "fake.access.token",
                    "refresh_token": None,
                    "expires_in": 3600,
                }

        return FakeClient()

    with patch.object(oidc_client_module, "OAuth2Client", side_effect=fake_oauth2_client), \
         patch.object(oidc_client_module.OIDCClient, "token_endpoint", return_value="https://idp.example/token"):
        client = oidc_client_module.OIDCClient()
        tokens = client.exchange_code("auth-code-123", "code-verifier-456")

    assert captured.get("token_endpoint_auth_method") == "client_secret_basic"
    assert tokens.id_token == "fake.id.token"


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
