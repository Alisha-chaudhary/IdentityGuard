"""OAuth 2.0 protected API endpoints.

IdentityGuard acts as a Resource Server. Endpoints here require a valid
OAuth 2.0 access token (correct scope) AND the caller's IdentityGuard
RBAC role. OAuth scope alone does not grant access.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, status
from sqlalchemy import func, select

from app.api.deps import get_db
from app.authz.service import has_permission
from app.db.models import AccessRequest, User
from app.oauth2.deps import require_oauth_scope

router = APIRouter(prefix="/api/v1", tags=["OAuth 2.0 protected API"])


@router.get(
    "/access-requests",
    status_code=status.HTTP_200_OK,
)
def access_requests_summary(
    current_user: User = Depends(
        require_oauth_scope("access-requests:read")
    ),
    db: Session = Depends(get_db),
) -> dict:
    """Read-only summary of access requests.

    Requires:
    - OAuth 2.0 access token with scope `access-requests:read`
    - IdentityGuard `IdentityGuard:access.request` permission (enforced on
      top of the OAuth scope; OAuth scope alone does not grant access).
    """
    if not has_permission(db, current_user, "IdentityGuard:access.request"):
        from app.audit.events import EventType, Result
        from app.audit.service import record_event

        record_event(
            db,
            actor=current_user.username,
            event_type=EventType.ACCESS_DENIED,
            target="oauth:api:access-requests",
            action="authorize",
            result=Result.DENIED,
            reason="User lacks IdentityGuard:access.request permission",
        )
        db.commit()
        from fastapi import HTTPException

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: IdentityGuard role required",
        )

    total = db.scalar(select(func.count()).select_from(AccessRequest)) or 0
    by_status = db.execute(
        select(AccessRequest.status, func.count(AccessRequest.id))
        .group_by(AccessRequest.status)
    ).all()

    return {
        "total": total,
        "by_status": {row[0]: row[1] for row in by_status},
        "oauth_subject": current_user.username,
        "scopes": ["access-requests:read"],
    }
