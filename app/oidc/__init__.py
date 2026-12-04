"""OpenID Connect (OIDC) client for IdentityGuard federated authentication.

Implements the OIDC Authorization Code Flow with PKCE against a local
Keycloak Identity Provider. IdentityGuard acts as the Relying Party (RP):
it validates ID tokens, maps the external subject to a local IdentityGuard
user, and issues its own JWT session. IdentityGuard remains the
authorization authority; external authentication never auto-grants
administrator or privileged access.
"""
