"""OIDC service: identity mapping and IdentityGuard session issuance.

Maps a validated OIDC identity to a local IdentityGuard user via the
ExternalIdentity table. External authentication establishes identity only;
IdentityGuard retains full authority over roles, permissions, and
authorization. Successful external login does NOT grant administrator or
privileged access.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit.events import EventType, Result
from app.audit.service import record_event
from app.auth.service import AuthenticationError
from app.core.security import create_access_token
from app.db.models import ExternalIdentity, User
from app.oidc.client import OIDCClient, OIDCUserInfo


class OIDCServiceError(Exception):
    """Raised when OIDC identity mapping or session creation fails."""


def _record_event(
    db: Session,
    *,
    actor: str,
    event_type: EventType,
    target: str,
    action: str,
    result: Result,
    reason: str,
) -> None:
    record_event(
        db,
        actor=actor,
        event_type=event_type,
        target=target,
        action=action,
        result=result,
        reason=reason,
    )
    db.flush()


def _find_local_user_by_external_identity(
    db: Session,
    provider: str,
    external_id: str,
    issuer: str | None = None,
) -> User | None:
    """Look up a local user by (provider, external_id, issuer).

    Including issuer prevents the same external subject from a different
    IdP from colliding when the provider name is shared.
    """
    query = select(ExternalIdentity).where(
        ExternalIdentity.provider == provider,
        ExternalIdentity.external_id == external_id,
    )
    if issuer is not None:
        query = query.where(ExternalIdentity.issuer == issuer)
    row = db.scalar(query)
    if row is None:
        return None
    return db.get(User, row.local_user_id)


def _find_local_user_by_email(
    db: Session,
    email: str | None,
) -> User | None:
    """Candidate lookup by email. Email is mutable and is NOT used as the
    permanent identity key; it is only a review hint."""
    if not email:
        return None
    return db.scalar(select(User).where(User.email == email))


def map_or_reject(
    db: Session,
    client: OIDCClient,
    user_info: OIDCUserInfo,
) -> User:
    """Map an OIDC identity to a local IdentityGuard user.

    Matching order:
    1. Exact match on (provider, external_id == OIDC sub).
    2. No match → reject (unknown external user). Email is not used to
       auto-merge accounts.

    The returned user must be ACTIVE to log in.
    """
    provider = client.OIDC_PROVIDER if hasattr(client, "OIDC_PROVIDER") else "keycloak-oidc"

    local_user = _find_local_user_by_external_identity(
        db, provider, user_info.sub, user_info.issuer
    )

    if local_user is None:
        # Candidate email match for review only — do not auto-link.
        email_candidate = _find_local_user_by_email(db, user_info.email)
        _record_event(
            db,
            actor=user_info.sub,
            event_type=EventType.LOGIN_FAILED,
            target=f"oidc:{user_info.sub}",
            action="oidc_login",
            result=Result.FAILURE,
            reason=(
                "No external identity mapping for OIDC subject "
                f"{user_info.sub}; email candidate={user_info.email}"
            ),
        )
        db.commit()
        raise OIDCServiceError(
            "No IdentityGuard account is linked to this external identity. "
            "Contact an administrator to link your account."
        )

    if local_user.status in {"DISABLED", "TERMINATED"}:
        _record_event(
            db,
            actor=local_user.username,
            event_type=EventType.LOGIN_FAILED,
            target=f"user:{local_user.username}",
            action="oidc_login",
            result=Result.FAILURE,
            reason=f"Account status is {local_user.status}",
        )
        db.commit()
        raise OIDCServiceError("Account is disabled or terminated.")

    if local_user.status == "LOCKED":
        _record_event(
            db,
            actor=local_user.username,
            event_type=EventType.LOGIN_FAILED,
            target=f"user:{local_user.username}",
            action="oidc_login",
            result=Result.FAILURE,
            reason="Account is locked",
        )
        db.commit()
        raise OIDCServiceError("Account is locked.")

    # Record successful mapping and update last_seen.
    _record_event(
        db,
        actor=local_user.username,
        event_type=EventType.LOGIN_SUCCEEDED,
        target=f"user:{local_user.username}",
        action="oidc_login",
        result=Result.SUCCESS,
        reason=(
            f"OIDC federated login for subject {user_info.sub} "
            f"(issuer {user_info.issuer})"
        ),
    )

    # Update external identity last_seen.
    row = db.scalar(
        select(ExternalIdentity).where(
            ExternalIdentity.provider == provider,
            ExternalIdentity.external_id == user_info.sub,
            ExternalIdentity.issuer == user_info.issuer,
        )
    )
    if row is not None:
        from datetime import datetime, timezone

        row.last_seen_at = datetime.now(timezone.utc).replace(tzinfo=None)
        db.flush()

    db.commit()
    return local_user


def issue_identityguard_session(
    user: User,
) -> str:
    """Issue an IdentityGuard JWT session for an authenticated external user.

    Reuses the existing local JWT issuance so all existing authorization
    (require_permission, RBAC, SoD) applies unchanged.
    """
    return create_access_token(user.username)


def link_external_identity(
    db: Session,
    local_user: User,
    provider: str,
    external_id: str,
    issuer: str | None = None,
) -> ExternalIdentity:
    """Link a local IdentityGuard user to an external identity.

    Explicit operator action only. Prevents account takeover via email
    matching. Does not grant any roles.
    """
    existing = db.scalar(
        select(ExternalIdentity).where(
            ExternalIdentity.provider == provider,
            ExternalIdentity.external_id == external_id,
        )
    )
    if existing is not None:
        _record_event(
            db,
            actor=local_user.username,
            event_type=EventType.IDENTITY_MATCH_CONFLICT,
            target=f"{provider}:{external_id}",
            action="link_identity",
            result=Result.FAILURE,
            reason="External identity already linked to another account",
        )
        db.commit()
        raise OIDCServiceError("External identity is already linked to another account.")

    row = ExternalIdentity(
        provider=provider,
        issuer=issuer,
        external_id=external_id,
        local_user_id=local_user.id,
        username=local_user.username,
        last_seen_at=None,
        sync_status="matched",
    )
    db.add(row)
    _record_event(
        db,
        actor=local_user.username,
        event_type=EventType.IDENTITY_MAPPED,
        target=f"user:{local_user.username}",
        action="link_identity",
        result=Result.SUCCESS,
        reason=(
            f"Linked local user {local_user.username} to external identity "
            f"{provider}:{external_id}"
        ),
    )
    db.commit()
    db.refresh(row)
    return row
