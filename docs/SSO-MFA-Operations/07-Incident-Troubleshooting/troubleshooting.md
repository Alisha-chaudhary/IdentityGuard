# Incident Troubleshooting

## Invalid Token

| Symptom | Likely Cause | Resolution |
|---|---|---|
| 401 on OAuth API call | Missing or malformed bearer token | Include `Authorization: Bearer <token>` |
| 401 "Invalid signature" | Token signed by unknown key | Verify Keycloak JWKS; check `kid` |
| 401 "Incorrect issuer" | Token from wrong realm/provider | Check `IDENTITYGUARD_OAUTH2_ISSUER` |
| 401 "Incorrect audience" | Token for different client | Check `IDENTITYGUARD_OAUTH2_AUDIENCE` |
| 401 "Expired token" | Token past `exp` | Obtain a new token from Keycloak |

## Invalid SAML Assertion

| Symptom | Likely Cause | Resolution |
|---|---|---|
| Signature verification failed | IdP cert mismatch / tampered assertion | Upload correct IdP cert to IdentityGuard |
| Assertion expired | `NotOnOrAfter` passed | Re-authenticate; check clock skew |
| Audience mismatch | `Audience` != SP entity ID | Check Keycloak SAML client settings |
| Recipient mismatch | `Recipient` != ACS URL | Check Keycloak SAML ACS URL |
| Invalid InResponseTo | Replayed or mismatched AuthnRequest | Re-initiate SP-initiated login |
| Unknown identity | No `ExternalIdentity` mapping | Link account via operator action |

## Invalid Redirect URI

| Symptom | Likely Cause | Resolution |
|---|---|---|
| Keycloak error: invalid redirect_uri | Redirect URI not registered in Keycloak | Add exact URI to Keycloak client |
| Redirect URI mismatch | Trailing slash / protocol difference | Ensure exact match with config |

## Invalid Nonce or State

| Symptom | Likely Cause | Resolution |
|---|---|---|
| "Nonce does not match" | Stale auth request / replay | Re-initiate login (fresh state/nonce) |
| "Invalid or expired state" | State store expired (10 min TTL) | Re-initiate login promptly |

## Unauthorised User Access

| Symptom | Likely Cause | Resolution |
|---|---|---|
| 403 on protected route | User lacks IdentityGuard permission | Assign role via access request/approval |
| 403 "No IdentityGuard account linked" | External identity not mapped | Link account via operator action |
| 403 "Account is not active" | User DISABLED/TERMINATED/LOCKED | Reactivate account or contact admin |

## MFA Failure

| Symptom | Likely Cause | Resolution |
|---|---|---|
| Keycloak rejects TOTP | Incorrect code / clock skew | Re-enter code; sync authenticator app |
| MFA not enforced | Keycloak realm not configured for MFA | Configure OTP policy in Keycloak |
| No enrolled authenticator | User hasn't set up TOTP | Enroll authenticator app in Keycloak |

## Account Mapping Failure

| Symptom | Likely Cause | Resolution |
|---|---|---|
| "No IdentityGuard account is linked" | No `ExternalIdentity` row | Create mapping via `link_external_identity` |
| "External identity already linked" | Duplicate mapping | Use different external ID or unlink first |

## Audit Evidence

All failures are recorded in the hash-chained audit trail (`AuditEvent`)
with event type `LOGIN_FAILED` or `ACCESS_DENIED`, including actor, target,
action, result, reason, and correlation ID. Use `/reports/audit-trail` to
review.
