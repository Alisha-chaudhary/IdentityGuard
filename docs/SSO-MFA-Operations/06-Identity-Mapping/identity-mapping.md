# Identity Mapping and Account Linking

## Overview

External identities (OIDC `sub`, SAML `NameID`) are mapped to local
IdentityGuard users via the `ExternalIdentity` table.

## Matching Order

1. **Exact match** on `(provider, external_id)` via `ExternalIdentity`.
   - For OIDC: `external_id` = OIDC `sub` claim.
   - For SAML: `external_id` = SAML `NameID`.
   - For LDAP: `external_id` = LDAP `entryUUID`.
2. **No match → reject.** The user is told to contact an administrator to
   link their account. No IdentityGuard session is issued.
3. **Email is NOT used** as the permanent identity key or for auto-merging.
   Email is mutable and can be shared; using it as the sole identity key
   enables account takeover.

## Account Linking

Linking a local IdentityGuard user to an external identity is an explicit
operator action (`link_external_identity`). It:

- Requires the local user to exist.
- Requires the external identity to not already be linked to another account
  (unique constraint on `(provider, external_id)`).
- Does **not** grant any roles.
- Records an `IDENTITY_MAPPED` audit event.

Duplicate external identity linking raises `IDENTITY_MATCH_CONFLICT` and is
rejected.

## Default Role Assignment

External-authenticated users receive **no automatic roles**. Roles are
assigned only through:

- IdentityGuard's existing access request / approval / provisioning workflow.
- Controlled group-to-role mapping (extended from LDAP patterns to SAML/
  OIDC group/role claims — non-privileged roles only).
- Explicit operator assignment.

Privileged roles (`is_privileged = true`) are never auto-assigned from
external identity data.

## Deactivation and Revocation

- If a local user is set to `DISABLED` or `TERMINATED`, external login is
  rejected (account status checked during mapping).
- External IdP deactivation alone does **not** delete local data; reconcile
  on next login or via periodic access review.

## ExternalIdentity Schema (additive)

| Column | Type | Description |
|---|---|---|
| `id` | int PK | |
| `provider` | String(50) | `ldap`, `keycloak-oidc`, `keycloak-saml` |
| `issuer` | String(255), nullable | OIDC issuer / SAML IdP entity ID |
| `external_id` | String(255) | OIDC `sub`, SAML `NameID`, LDAP `entryUUID` |
| `local_user_id` | int FK | → `users.id` |
| `dn` | String(500), nullable | Directory DN |
| `username` | String(100), nullable | Directory username |
| `last_seen_at` | DateTime, nullable | Last successful federated login |
| `sync_status` | String(20) | `matched` / `unmatched` / `conflict` / `disabled` |

Unique constraint: `(provider, external_id)`.

## Security

- External authentication never auto-grants administrator access.
- IdentityGuard retains full authority over role assignment.
- Account linking requires explicit operator action (or self-service link
  after local password verification).
- All link/reject events are audited.