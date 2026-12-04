# OAuth 2.0 Protected API Access

## Overview

IdentityGuard acts as an OAuth 2.0 Resource Server. Keycloak issues access
tokens; IdentityGuard validates them and enforces both OAuth scopes and
IdentityGuard's own RBAC.

## Endpoints

- `GET /api/v1/access-requests` — read-only summary of access requests
  - Requires OAuth scope `access-requests:read`
  - Requires IdentityGuard `IdentityGuard:access.request` permission

## Flow

1. Client obtains an OAuth 2.0 access token from Keycloak (Authorization
   Code Flow, client credentials, or other grant as configured).
2. Client calls `GET /api/v1/access-requests` with
   `Authorization: Bearer <access_token>`.
3. IdentityGuard validates the access token:
   - JWT signature (JWKS)
   - Issuer
   - Audience
   - Expiration / not-before
   - Required scope
4. IdentityGuard maps the OAuth `sub` to a local `User` via `ExternalIdentity`.
5. IdentityGuard checks RBAC: user must hold the required permission.
6. If both OAuth scope and IdentityGuard RBAC pass, the request is served.

## Protocol Distinction

- OIDC ID tokens establish the authenticated user's identity to the client.
- OAuth 2.0 access tokens authorize access to protected APIs.
- An ID token is **not** used as an API access token.
- OAuth 2.0 alone is **not** an authentication protocol.

## Scopes

| Scope | Description |
|---|---|
| `access-requests:read` | Read access to access request data |
| `access-requests:write` | Write access to access requests |
| `users:read` | Read access to user data |

Scopes reflect actual API functionality. Additional scopes can be added as
needed.

## Authorization Enforcement

Both are enforced:
1. OAuth 2.0 scope permissions (token-level).
2. IdentityGuard's existing RBAC and resource-level authorization rules
   (application-level).

A token with `access-requests:read` does **not** bypass IdentityGuard's role
restrictions.

## Test Results

| Scenario | Result |
|---|---|
| Valid token with correct scope + RBAC role | 200 OK |
| Missing token | 401 Unauthorized |
| Invalid token (bad signature) | 401 Unauthorized |
| Expired token | 401 Unauthorized |
| Incorrect audience | 401 Unauthorized |
| Incorrect issuer | 401 Unauthorized |
| Missing scope | 401 Unauthorized |
| Insufficient scope | 401 Unauthorized |
| User lacks IdentityGuard role | 403 Forbidden |
| Unmapped OAuth subject | 403 Forbidden |

## Environment Variables

| Variable | Example |
|---|---|
| `IDENTITYGUARD_OAUTH2_ENABLED` | `true` |
| `IDENTITYGUARD_OAUTH2_ISSUER` | `http://127.0.0.1:8080/realms/identityguard-lab` |
| `IDENTITYGUARD_OAUTH2_CLIENT_ID` | `identityguard-oauth2` |
| `IDENTITYGUARD_OAUTH2_AUDIENCE` | `identityguard-api` |