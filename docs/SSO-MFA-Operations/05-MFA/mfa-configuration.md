# MFA Configuration

## Overview

MFA is provided by Keycloak (the IdP), not by IdentityGuard. IdentityGuard
relies on Keycloak's authentication result: if Keycloak requires MFA and the
user completes it, Keycloak issues tokens; IdentityGuard then maps the
authenticated subject to a local user.

## Configuration

Configure TOTP-based MFA in Keycloak for the `identityguard-lab` realm:

1. Realm Settings > Authentication > OTP Policy: configure TOTP (e.g.
   SHA-1, 6 digits, 30-second period).
2. Authentication > Flows: set the browser flow to require OTP for relevant
   users (or all users, depending on policy).
3. Users > [user] > Credentials: register a TOTP authenticator app.

## Test Scenarios

| Scenario | Expected Result |
|---|---|
| Successful first-factor + TOTP | Keycloak issues tokens; IdentityGuard login succeeds |
| Incorrect TOTP code | Keycloak rejects authentication; no tokens issued |
| Missing MFA where required | Keycloak prompts for MFA; login blocked until enrolled |
| User without enrolled authenticator | Keycloak prompts for TOTP enrollment (if configured) |

## Responsibility Separation

- **Keycloak**: MFA enforcement (first factor + second factor).
- **IdentityGuard**: Authorization enforcement (RBAC, SoD, permissions).

IdentityGuard does not implement its own password or OTP system. MFA success
or failure is communicated via Keycloak's token issuance (or lack thereof).

## Notes

- Do not claim all users have mandatory MFA unless the Keycloak realm
  configuration actually enforces it.
- MFA events are audited by IdentityGuard as `LOGIN_SUCCEEDED` or
  `LOGIN_FAILED` after the IdP result is known.