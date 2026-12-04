# Future Microsoft Entra ID Integration

## Provider-Neutral Design

IdentityGuard's federation layer is provider-neutral. Configuration is
environment-variable driven and supports:

| Setting | Description | Entra ID Example |
|---|---|---|
| Provider name | `ExternalIdentity.provider` value | `entra-oidc`, `entra-saml` |
| Issuer | OIDC issuer / SAML IdP entity ID | `https://login.microsoftonline.com/{tenant-id}/v2.0` |
| Discovery URL | OIDC `.well-known/openid-configuration` | `https://login.microsoftonline.com/{tenant-id}/v2.0/.well-known/openid-configuration` |
| Client ID | Application (client) ID | Entra app registration client ID |
| Client secret reference | Runtime-only secret | Entra app client secret / certificate |
| Redirect URI | Callback URL registered in IdP | `http://127.0.0.1:8000/auth/oidc/callback` |
| Protocol | `oidc` or `saml` | `oidc` or `saml` |
| Allowed audiences | Expected `aud` claim | Entra app ID URI |
| Required claims | Claims that must be present | `sub`, `email`, `tid`, `oid` |
| Account-linking behaviour | Exact match on `(provider, external_id)` | Same pattern |

## Adding Entra ID as an OIDC Provider

1. Register an application in Microsoft Entra ID (requires an Entra tenant —
   **not created here**).
2. Configure authentication: Single-page app or Web app, with redirect URI
   `http://127.0.0.1:8000/auth/oidc/callback`.
3. Note the tenant ID, client (application) ID, and create a client secret.
4. Set IdentityGuard environment variables:

   ```powershell
   $env:IDENTITYGUARD_OIDC_ENABLED="true"
   $env:IDENTITYGUARD_OIDC_ISSUER="https://login.microsoftonline.com/{tenant-id}/v2.0"
   $env:IDENTITYGUARD_OIDC_CLIENT_ID="<entra-client-id>"
   $env:IDENTITYGUARD_OIDC_CLIENT_SECRET="<entra-client-secret>"
   $env:IDENTITYGUARD_OIDC_REDIRECT_URI="http://127.0.0.1:8000/auth/oidc/callback"
   $env:IDENTITYGUARD_OIDC_PROVIDER="entra-oidc"
   ```

5. Map Entra `oid` (object ID) claim as `sub` in `ExternalIdentity.external_id`.
6. Configure users and group/role claims in Entra; map groups to IdentityGuard
   roles via controlled mapping (non-privileged only).

## Adding Entra ID as a SAML Provider

1. Configure an Enterprise Application in Entra ID with SAML-based SSO.
2. Download the IdP signing certificate and metadata XML.
3. Set IdentityGuard environment variables:

   ```powershell
   $env:IDENTITYGUARD_SAML_ENABLED="true"
   $env:IDENTITYGUARD_SAML_SP_ENTITY_ID="http://127.0.0.1:8000/auth/saml/metadata"
   $env:IDENTITYGUARD_SAML_SP_ACS_URL="http://127.0.0.1:8000/auth/saml/acs"
   $env:IDENTITYGUARD_IDP_ENTITY_ID="<entra-issuer>"
   $env:IDENTITYGUARD_IDP_SSO_URL="<entra-saml-sso-url>"
   $env:IDENTITYGUARD_IDP_CERT_PEM="<entra-signing-certificate-pem>"
   $env:IDENTITYGUARD_SAML_PROVIDER="entra-saml"
   ```

4. Map SAML `NameID` to `ExternalIdentity.external_id`.

## Outstanding Prerequisites

- **No Azure subscription or accepted Visa/Mastercard payment card is
  available** in this environment. Entra tenant creation cannot be verified
  here.
- **No Entra tenant or application registration exists** and none is created
  as part of this work.
- **Entra ID integration is not tested** against a legitimate Entra tenant.
  It must not be claimed as complete until tested.
- The documented environment variables and provider-neutral design enable
  future Entra integration without code changes, but actual integration
  requires a provisioned Entra tenant.

## Free-Access Considerations

- Microsoft Entra ID Free (workforce) supports SAML 2.0 and OIDC, but creating
  a tenant without an Azure subscription or payment card is unverified for this
  environment.
- Microsoft Entra External ID is CIAM-only (customer identity, not workforce)
  and its no-card 30-day trial is temporarily unavailable per Microsoft.
- Okta Integrator Free Plan is free (no card) and supports SAML/OAuth/OIDC,
  but requires a business email and is capped at 10 active users.

None of these free IdP options can be confirmed usable without enrollment,
which is outside the scope of this implementation.