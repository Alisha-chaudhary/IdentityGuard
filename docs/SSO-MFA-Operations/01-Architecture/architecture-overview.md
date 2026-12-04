# IdentityGuard SSO & Federation Architecture

## Overview

IdentityGuard is extended to support three interoperable identity and
authorization protocols alongside existing local authentication:

- **OpenID Connect (OIDC)** — federated user authentication and SSO
- **OAuth 2.0** — delegated authorization and protected API access
- **SAML 2.0** — enterprise federated SSO

Keycloak is the initial, locally hosted Identity Provider (IdP). The design is
provider-neutral so Microsoft Entra ID can be added later as another IdP.

## Responsibilities

### Keycloak (Identity Provider)

- OIDC authorization server
- OAuth 2.0 token issuer
- SAML 2.0 Identity Provider
- MFA authentication provider (TOTP)
- User authentication and session management at the IdP layer

### IdentityGuard (Relying Party / Resource Server)

- OIDC client / relying party
- SAML 2.0 Service Provider
- OAuth 2.0 protected resource server
- Identity mapping and account-linking layer (`ExternalIdentity` table)
- Existing authorization and governance engine (RBAC, SoD, access reviews,
  JML, PAM, audit)

## Authentication vs Authorization Boundary

**IdentityGuard remains the authorization authority.** External
authentication (OIDC/SAML) establishes identity only:

1. External IdP authenticates the user and issues tokens/assertions.
2. IdentityGuard validates the token/assertion (signature, issuer, audience,
   expiration, nonce, state).
3. IdentityGuard maps the external subject (`sub` / `NameID`) to a local
   `User` via the `ExternalIdentity` table.
4. IdentityGuard issues its own JWT session (reuse of existing
   `create_access_token` / `get_current_user`).
5. Existing RBAC, SoD, access-request, and audit rules apply unchanged.

Successful external authentication does **not** automatically grant
administrator or privileged access.

## Protocol Comparison

| Aspect | OIDC | OAuth 2.0 | SAML 2.0 |
|---|---|---|---|
| Purpose | Federated authentication (SSO) | Delegated API authorization | Enterprise federated SSO |
| IdentityGuard role | Relying Party | Resource Server | Service Provider |
| Keycloak role | Authorization Server | Authorization Server | Identity Provider |
| Token format | JWT (ID token) | JWT (access token) | Signed XML assertion |
| Validation | JWKS + signature + claims | JWKS + signature + scopes | XML signature + assertions |
| Browser-safe? | Yes (Authorization Code + PKCE) | Yes | Yes (backend POST binding) |
| Backend required? | Yes | Yes | Yes (XML signature validation) |

## Trust Relationships

- IdentityGuard trusts Keycloak's signing keys (via JWKS for OIDC/OAuth,
  via X.509 certificate for SAML).
- Keycloak trusts IdentityGuard's registered redirect URIs / ACS URLs.
- Users trust IdentityGuard's authorization decisions (roles, permissions,
  SoD).

## Local Development

Keycloak runs on localhost (port 8080). IdentityGuard runs on localhost
(port 8000). Frontend (Vite dev server) on localhost (port 5173).

See `integrations/keycloak/README.md` for setup instructions.

## Security by Default

- OIDC uses Authorization Code Flow + PKCE (S256); implicit flow not used.
- Client secrets never in frontend JavaScript.
- Tokens delivered in URL fragments (never in query strings or server logs).
- XML signature validation for SAML responses.
- Redirect URI validation; state/nonce validation for CSRF/replay protection.
- No secrets or certificates committed to version control.

## Future Microsoft Entra ID Support

The provider-neutral configuration layer supports issuer, client ID, client
secret, redirect URI, protocol, allowed audiences, required claims, and
account-linking behaviour as environment variables. Entra ID can be added as an
additional OIDC or SAML provider without rewriting the IdentityGuard
authorization engine. No Entra tenant or application is created here.