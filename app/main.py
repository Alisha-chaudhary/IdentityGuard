import asyncio
import logging
from contextlib import asynccontextmanager

from dotenv import load_dotenv

load_dotenv()

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.access_requests import router as access_requests_router
from app.api.access_reviews import router as access_reviews_router
from app.api.audit import router as audit_router
from app.api.jml import router as jml_router
from app.api.ldap import router as ldap_router
from app.api.pam import router as pam_router
from app.api.reports import router as reports_router
from app.api.roles import router as roles_router
from app.api.users import router as users_router
from app.api.vault import router as vault_router
from app.auth.routes import router as auth_router
from app.config import CORS_ORIGINS
from app.oidc.routes import router as oidc_router
from app.oauth2.routes import router as oauth2_router
from app.saml.routes import router as saml_router
from app.db.init_db import init_db
from app.db.session import SessionLocal
from app.pam.service import expire_due_checkouts

logger = logging.getLogger("identityguard")

# How often the background sweeper moves overdue PAM checkouts to EXPIRED.
PAM_EXPIRY_SWEEP_SECONDS = 30

# How many consecutive PAM expiry sweep failures are tolerated before /health
# reports degraded. A single transient failure is not an outage; repeated
# failures mean the privileged-access expiry process is not running reliably.
PAM_EXPIRY_HEALTH_FAILURE_THRESHOLD = 3

_pam_expiry_consecutive_failures = 0
_pam_expiry_last_error: str | None = None


def _record_pam_expiry_success() -> None:
    global _pam_expiry_consecutive_failures, _pam_expiry_last_error
    _pam_expiry_consecutive_failures = 0
    _pam_expiry_last_error = None


def _record_pam_expiry_failure(error: Exception) -> None:
    global _pam_expiry_consecutive_failures, _pam_expiry_last_error
    _pam_expiry_consecutive_failures += 1
    _pam_expiry_last_error = str(error)


def _sweep_expired_checkouts() -> int:
    with SessionLocal() as db:
        return len(expire_due_checkouts(db))


async def _pam_expiry_loop() -> None:
    while True:
        try:
            await asyncio.to_thread(_sweep_expired_checkouts)
            _record_pam_expiry_success()
        except Exception as exc:  # never let the sweeper die
            _record_pam_expiry_failure(exc)
            logger.exception("PAM expiry sweep failed")
        await asyncio.sleep(PAM_EXPIRY_SWEEP_SECONDS)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Fresh clone: make sure every table exists so login does not 500.
    # (Creating tables is idempotent. Seeding is a separate, explicit step:
    #  `python -m app.db.seed`.)
    init_db()
    sweeper = asyncio.create_task(_pam_expiry_loop())
    try:
        yield
    finally:
        sweeper.cancel()


app = FastAPI(
    title="IdentityGuard",
    version="0.2.0",
    description=(
        "Identity. Access. Control. "
        "IAM/IGA governance lab with a simulated PAM checkout workflow."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(oidc_router)
app.include_router(oauth2_router)
app.include_router(saml_router)
app.include_router(users_router)
app.include_router(roles_router)
app.include_router(audit_router)
app.include_router(jml_router)
app.include_router(access_requests_router)
app.include_router(access_reviews_router)
app.include_router(pam_router)
app.include_router(reports_router)
app.include_router(vault_router)
app.include_router(ldap_router)


@app.get("/health")
def health() -> dict:
    degraded = _pam_expiry_consecutive_failures >= PAM_EXPIRY_HEALTH_FAILURE_THRESHOLD
    return {
        "status": "degraded" if degraded else "ok",
        "service": "identityguard",
        "pam_expiry": {
            "consecutive_failures": _pam_expiry_consecutive_failures,
            "last_error": _pam_expiry_last_error,
        },
    }
