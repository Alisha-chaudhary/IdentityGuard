# SAML 2.0 Federated SSO

## Overview

IdentityGuard acts as the SAML 2.0 Service Provider (SP). Keycloak acts as the
SAML Identity Provider (IdP). Implements SP-initiated SSO.

## Endpoints

- `GET /auth/saml/metadata` — SP metadata XML
- `GET /auth/saml/login` — SP-initiated SSO (redirect to IdP)
- `POST /auth/saml/acs` — Assertion Consumer Service (IdP posts SAML Response)
- `GET /auth/saml/logout` — clear IdentityGuard session (client-side)

## Flow

1. User selects "Sign in with SAML SSO" on the login page.
2. IdentityGuard builds a SAML `AuthnRequest` (ID, IssueInstant, Destination,
   AssertionConsumerServiceURL, ProtocolBinding, Issuer, NameIDPolicy).
3. Browser redirects to Keycloak SAML SSO URL (HTTP-Redirect binding,
   deflate+base64 encoded AuthnRequest).
4. Keycloak authenticates the user.
5. Keycloak posts a signed SAML Response to `/auth/saml/acs` (HTTP-POST
   binding).
6. IdentityGuard validates the SAML Response:
   - XML signature verification (IdP X.509 certificate)
   - Issuer validation
   - Audience restriction validation
   - Recipient / Destination validation
   - Assertion validity conditions (NotBefore / NotOnOrAfter)
   - InResponseTo validation (matches stored AuthnRequest ID)
   - Replay protection (single-use AuthnRequest ID)
7. IdentityGuard extracts the `NameID` (subject).
8. IdentityGuard maps the NameID to a local `User` via `ExternalIdentity`.
9. IdentityGuard issues its own JWT session.
10. Browser redirects to the frontend with the JWT in the URL fragment.

## Security

- Rejects unsigned or invalidly signed assertions.
- Rejects expired assertions.
- Rejects incorrect audiences.
- Rejects unexpected issuers.
- Rejects unexpected recipients/destinations.
- Rejects replayed assertions (InResponseTo + single-use request IDs).
- Does not trust arbitrary SAML attributes.
- Does not grant roles based solely on a SAML assertion.
- Signing/encryption private keys kept out of Git.
- Local development certificates documented as lab-only.

## SAML Metadata (SP)

Published at `GET /auth/saml/metadata`. Contains entity ID, ACS URL, and
supported bindings. Shared with Keycloak to configure the IdP side.

## Environment Variables

| Variable | Example |
|---|---|
| `IDENTITYGUARD_SAML_ENABLED` | `true` |
| `IDENTITYGUARD_SAML_SP_ENTITY_ID` | `http://127.0.0.1:8000/auth/saml/metadata` |
| `IDENTITYGUARD_SAML_SP_ACS_URL` | `http://127.0.0.1:8000/auth/saml/acs` |
| `IDENTITYGUARD_IDP_ENTITY_ID` | `http://127.0.0.1:8080/realms/identityguard-lab` |
| `IDENTITYGUARD_IDP_SSO_URL` | `http://127.0.0.1:8080/realms/identityguard-lab/protocol/saml` |
| `IDENTITYGUARD_IDP_CERT_PEM` | `<idp-signing-certificate-pem>` |
| `IDENTITYGUARD_SAML_PROVIDER` | `keycloak-saml` |

## Library Note

`python-saml` / xmlsec could not be installed on this Windows dev host
(requires the libxmlsec1 C library). Signature validation uses `lxml`
(exclusive C14N) + `cryptography` directly, suitable for a lab demonstration.
A production deployment should use a maintained SAML library with xmlsec.

## Test Results

| Scenario | Result |
|---|---|
| Valid signed SAML response | Login succeeds |
| Invalid signature | 401 / redirect with error |
| Expired assertion | 401 / redirect with error |
| Incorrect issuer | 401 / redirect with error |
| Incorrect audience | 401 / redirect with error |
| Incorrect recipient/destination | 401 / redirect with error |
| Invalid InResponseTo | 401 / redirect with error |
| Replayed assertion | 401 / redirect with error |
| Unknown identity (no mapping) | 401 / redirect with error |
| Valid identity without RBAC permissions | 403 on protected routes |
