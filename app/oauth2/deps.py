"""OAuth 2.0 FastAPI dependencies.

- `require_oauth_scope(scope)` validates a bearer access token and maps the
  OAuth subject to a local IdentityGuard user.
- IdentityGuard RBAC still applies: the returned user must hold the
  relevant IdentityGuard role/permission for the endpoint.
"""

from __future__ import annotations

from fastapi import Depends, HTTPException, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.audit.events import EventType, Result
from app.audit.service import record_event
from app.db.models import ExternalIdentity, User
from app.oauth2.config import is_configured
from app.oauth2.validator import OAuth2Error, OAuth2Validator

security = HTTPBearer(auto_error=False)

# One validator instance per process.
_validator: OAuth2Validator | None = None


def _get_validator() -> OAuth2Validator:
    global _validator
    if _validator is None:
        _validator = OAuth2Validator()
    return _validator


def _require_oauth2() -> None:
    if not is_configured():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="OAuth 2.0 resource server is not enabled or not configured.",
        )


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


def _map_oauth_subject_to_user(
    db: Session, sub: str
) -> User | None:
    """Map an OAuth subject (sub) to a local IdentityGuard user."""
    row = db.scalar(
        select(ExternalIdentity).where(
            ExternalIdentity.provider == "keycloak-oidc",
            ExternalIdentity.external_id == sub,
        )
    )
    if row is None:
        return None
    return db.get(User, row.local_user_id)


def require_oauth_scope(required_scope: str):
    """FastAPI dependency: validate bearer token + scope, return local user.

    The caller must still apply IdentityGuard RBAC (e.g. via
    require_permission) on the returned user.
    """

    def dependency(
        credentials: HTTPAuthorizationCredentials | None = Security(security),
        db: Session = Depends(get_db),
    ) -> User:
        _require_oauth2()

        if credentials is None:
            _record_event(
                db,
                actor="unknown",
                event_type=EventType.ACCESS_DENIED,
                target="oauth:api",
                action="validate_token",
                result=Result.FAILURE,
                reason="Missing OAuth bearer token",
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing access token",
                headers={"WWW-Authenticate": 'Bearer realm="IdentityGuard"'},
            )

        validator = _get_validator()
        try:
            claims = validator.validate(
                credentials.credentials, required_scope=required_scope
            )
        except OAuth2Error as exc:
            _record_event(
                db,
                actor="unknown",
                event_type=EventType.ACCESS_DENIED,
                target="oauth:api",
                action="validate_token",
                result=Result.FAILURE,
                reason=str(exc),
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
                headers={"WWW-Authenticate": 'Bearer realm="IdentityGuard"'},
            )

        # Map OAuth subject to local IdentityGuard user.
        user = _map_oauth_subject_to_user(db, claims.sub)
        if user is None:
            _record_event(
                db,
                actor=claims.sub,
                event_type=EventType.ACCESS_DENIED,
                target=f"oauth:sub:{claims.sub}",
                action="map_subject",
                result=Result.FAILURE,
                reason="No IdentityGuard account linked to OAuth subject",
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="No IdentityGuard account linked to this OAuth identity",
            )

        if user.status != "ACTIVE":
            _record_event(
                db,
                actor=user.username,
                event_type=EventType.ACCESS_DENIED,
                target=f"user:{user.username}",
                action="oauth_api_access",
                result=Result.FAILURE,
                reason=f"Account status is {user.status}",
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is not active",
            )

        _record_event(
            db,
            actor=user.username,
            event_type=EventType.ACCESS_PROVISIONED,
            target="oauth:api",
            action="validate_token",
            result=Result.SUCCESS,
            reason=f"OAuth scope {required_scope}; subject {claims.sub}",
        )
        db.commit()
        return user

    return dependency
