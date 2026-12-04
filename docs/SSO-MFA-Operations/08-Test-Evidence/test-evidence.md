# Test Evidence

## Baseline (Before Changes)

- Existing test suite: **419 passed, 0 failed, 0 skipped** (37.83s)
- Warnings: StarletteDeprecationWarning (deprecated TestClient/HTTP status),
  ldap3 DeprecationWarning (tagMap/typeMap)

## After SSO Integration

- Total tests: **451 passed, 0 failed, 0 skipped** (125.74s)
- New tests: 32 (11 OIDC + 10 OAuth 2.0 + 11 SAML)
- All 419 original tests still pass — no regressions

## Test Coverage

### OIDC (`tests/unit/test_oidc.py`)

| Test | Status |
|---|---|
| OIDC disabled by default | Passed |
| Authorization request contains PKCE + state | Passed |
| Code challenge = SHA256 of verifier (S256) | Passed |
| ID token validation: valid token accepted | Passed |
| ID token validation: wrong nonce rejected | Passed |
| ID token validation: wrong issuer rejected | Passed |
| Identity mapping: existing external identity found | Passed |
| Identity mapping: unknown external identity rejected | Passed |
| Identity mapping: disabled user rejected | Passed |
| Identity linking: creates mapping | Passed |
| Identity linking: duplicate rejected | Passed |
| OIDC login returns 503 when disabled | Passed |

### OAuth 2.0 (`tests/unit/test_oauth2.py`)

| Test | Status |
|---|---|
| OAuth disabled by default | Passed |
| Valid token accepted | Passed |
| Missing scope rejected | Passed |
| Wrong issuer rejected | Passed |
| Missing token → 401 | Passed |
| Invalid token → 401 | Passed |
| Valid token + RBAC role → 200 | Passed |
| Unmapped OAuth subject → 403 | Passed |
| Insufficient RBAC → 403 | Passed |
| Audit records granted + denied | Passed |

### SAML 2.0 (`tests/unit/test_saml.py`)

| Test | Status |
|---|---|
| SAML disabled by default | Passed |
| AuthnRequest returns redirect URL | Passed |
| Deflate+base64 roundtrip | Passed |
| SAML response parsing | Passed |
| NameID extraction | Passed |
| NameID missing → error | Passed |
| Identity mapping: existing identity found | Passed |
| Identity mapping: unknown identity rejected | Passed |
| Identity mapping: disabled user rejected | Passed |
| SAML metadata route → 200 | Passed |
| SAML login route → 302 with SAMLRequest | Passed |

## Test Limitations

- Keycloak is not available locally (no Docker on this host). All IdP
  interactions are mocked in unit tests.
- Real local Keycloak integration must be demonstrated separately on a host
  with Docker or a manual Keycloak installation.
- SAML signature validation uses `lxml` + `cryptography` (not python-saml/
  xmlsec, which is unavailable on Windows).
- Tests do not cover IdP-initiated SAML SSO or back-channel SLO.

## How to Run Tests

```powershell
# Backend tests
python -m pytest -q

# Specific protocol tests
python -m pytest tests/unit/test_oidc.py -q
python -m pytest tests/unit/test_oauth2.py -q
python -m pytest tests/unit/test_saml.py -q
```
