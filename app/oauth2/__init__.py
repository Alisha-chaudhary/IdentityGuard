"""OAuth 2.0 resource server for IdentityGuard protected APIs.

IdentityGuard acts as a Resource Server: it validates OAuth 2.0 access
tokens (issued by Keycloak) against the published JWKS, checks required
scopes, and then enforces IdentityGuard's own RBAC. An OAuth scope grants
API access only if the mapped IdentityGuard user also holds the
corresponding role/permission.
"""
