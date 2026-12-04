# Keycloak Local Development Environment

This directory contains the configuration for running Keycloak as the local
Identity Provider (IdP) for IdentityGuard SSO federation (OIDC, OAuth 2.0,
SAML 2.0).

## Important: Docker is not available in this environment

Docker Desktop / Docker Engine is NOT installed on this development host.
Therefore Keycloak cannot be started via `docker-compose` here. The
`docker-compose.yml` below is provided for reference and for use on any host
where Docker is available.

To use Keycloak locally, install it manually:

1. Download Keycloak from https://www.keycloak.org/getting-started/getting-started-zip
2. Unpack it to a directory of your choice.
3. Start it in development mode:

   ```powershell
   bin\kc.bat start-dev --http-port=8080
   ```

4. Open http://127.0.0.1:8080 and create the admin user.
5. Create a realm named `identityguard-lab`.
6. Create three clients (one per protocol — do not share one client across
   protocols):
   - `identityguard-oidc` (OIDC, Authorization Code + PKCE)
   - `identityguard-oauth2` (OAuth 2.0, Resource Server)
   - `identityguard-saml` (SAML 2.0, Service Provider)
7. Configure users and MFA (TOTP) in the realm.

## Docker Compose reference (for hosts with Docker)

```yaml
services:
  keycloak:
    image: quay.io/keycloak/keycloak:26.0.7
    command: start-dev --http-port=8080
    environment:
      KC_BOOTSTRAP_ADMIN_ADMIN: admin
      KC_BOOTSTRAP_ADMIN_ADMIN_PASSWORD: changeme-admin
    ports:
      - "127.0.0.1:8080:8080"
    volumes:
      - ./realm-config:/opt/keycloak/data/import
    restart: unless-stopped
```

Pin a stable Keycloak version (do not use `latest`). The version above is an
example; check https://www.keycloak.org/ for the current stable release.

## IdentityGuard configuration

Set these environment variables for IdentityGuard (placeholders only — never
commit real secrets):

```powershell
$env:IDENTITYGUARD_OIDC_ENABLED="true"
$env:IDENTITYGUARD_OIDC_ISSUER="http://127.0.0.1:8080/realms/identityguard-lab"
$env:IDENTITYGUARD_OIDC_CLIENT_ID="identityguard-oidc"
$env:IDENTITYGUARD_OIDC_CLIENT_SECRET="<oidc-client-secret>"
$env:IDENTITYGUARD_OIDC_REDIRECT_URI="http://127.0.0.1:8000/auth/oidc/callback"
$env:IDENTITYGUARD_OIDC_FRONTEND_ORIGIN="http://127.0.0.1:5173"

$env:IDENTITYGUARD_OAUTH2_ENABLED="true"
$env:IDENTITYGUARD_OAUTH2_ISSUER="http://127.0.0.1:8080/realms/identityguard-lab"
$env:IDENTITYGUARD_OAUTH2_CLIENT_ID="identityguard-oauth2"
$env:IDENTITYGUARD_OAUTH2_AUDIENCE="identityguard-api"

$env:IDENTITYGUARD_SAML_ENABLED="true"
$env:IDENTITYGUARD_SAML_SP_ENTITY_ID="http://127.0.0.1:8000/auth/saml/metadata"
$env:IDENTITYGUARD_SAML_SP_ACS_URL="http://127.0.0.1:8000/auth/saml/acs"
$env:IDENTITYGUARD_IDP_ENTITY_ID="http://127.0.0.1:8080/realms/identityguard-lab"
$env:IDENTITYGUARD_IDP_SSO_URL="http://127.0.0.1:8080/realms/identityguard-lab/protocol/saml"
$env:IDENTITYGUARD_IDP_CERT_PEM="<idp-signing-certificate-pem>"
```

## Security notes

- Bind Keycloak to localhost only (`127.0.0.1`); do not expose it publicly.
- Use development certificates only for the lab; never in production.
- Client secrets and IdP signing certificates are runtime configuration only —
  never commit them to version control.
- OIDC uses Authorization Code Flow + PKCE (S256); the implicit flow is not
  used.
- IdentityGuard remains the authorization authority: external authentication
  establishes identity only, and existing RBAC/SoD/access-review rules apply
  unchanged.

## Future Microsoft Entra ID support

The provider-neutral configuration layer (issuer, client ID, redirect URI,
protocol, allowed audiences, required claims) is designed so Microsoft Entra ID
can be added later as an additional OIDC or SAML provider without rewriting
the IdentityGuard authorization engine. No Entra tenant or application is
created or registered here.