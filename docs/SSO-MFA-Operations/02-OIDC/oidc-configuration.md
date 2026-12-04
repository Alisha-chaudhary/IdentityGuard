# OIDC Configuration

## Endpoints

- `GET /auth/oidc/login` — initiate OIDC Authorization Code Flow with PKCE
- `GET /auth/oidc/callback` — Keycloak authorization response
- `GET /auth/oidc/logout` — clear IdentityGuard session (client-side)

## Flow

1. User selects "Sign in with Keycloak (OIDC SSO)" on the login page.
2. IdentityGuard generates state, nonce, and PKCE code_verifier/code_challenge
   (S256); stores them server-side (short-lived, single-use).
3. Browser redirects to Keycloak authorization endpoint with `response_type=code`,
   `scope=openid profile email`, `state`, `nonce`, `code_challenge`,
   `code_challenge_method=S256`.
4. Keycloak authenticates the user (with MFA if configured).
5. Keycloak redirects back to `/auth/oidc/callback` with `code` and `state`.
6. IdentityGuard validates `state`, exchanges `code` + `code_verifier` for
   ID + access tokens.
7. IdentityGuard validates the ID token: signature (JWKS), issuer, audience,
   expiration, nonce.
8. IdentityGuard maps the OIDC `sub` to a local `User` via `ExternalIdentity`.
9. IdentityGuard issues its own JWT session.
10. Browser redirects to the frontend with the JWT in the URL fragment.

## Environment Variables

| Variable | Example | Description |
|---|---|---|
| `IDENTITYGUARD_OIDC_ENABLED` | `true` | Master switch for OIDC federation |
| `IDENTITYGUARD_OIDC_ISSUER` | `http://127.0.0.1:8080/realms/identityguard-lab` | Keycloak issuer |
| `IDENTITYGUARD_OIDC_CLIENT_ID` | `identityguard-oidc` | OIDC client ID |
| `IDENTITYGUARD_OIDC_CLIENT_SECRET` | `<secret>` | OIDC client secret (runtime only) |
| `IDENTITYGUARD_OIDC_REDIRECT_URI` | `http://127.0.0.1:8000/auth/oidc/callback` | Registered redirect URI |
| `IDENTITYGUARD_OIDC_SCOPES` | `openid profile email` | Requested scopes |
| `IDENTITYGUARD_OIDC_PROVIDER` | `keycloak-oidc` | Provider name for ExternalIdentity |
| `IDENTITYGUARD_OIDC_FRONTEND_ORIGIN` | `http://127.0.0.1:5173` | Frontend origin (dev) |

## Security

- PKCE using S256 (no implicit flow).
- State validation (CSRF protection).
- Nonce validation (replay protection).
- Redirect URI must match the value registered in Keycloak.
- ID token signature validated against Keycloak's JWKS.
- Issuer and audience validated.
- Expiration and nonce validated.
- Client secret never sent to the browser.