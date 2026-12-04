"""SAML 2.0 Service Provider for IdentityGuard federated SSO.

IdentityGuard acts as the SAML Service Provider (SP); Keycloak acts as the
Identity Provider (IdP). Implements SP-initiated SSO: IdentityGuard builds a
SAML AuthnRequest, the browser posts the SAML Response to the ACS endpoint,
IdentityGuard validates the assertion (signature, issuer, audience,
recipient, conditions) and maps the NameID to a local user.

Note: python-saml cannot be installed on this Windows dev host (it requires
the libxmlsec1 C library). Signature validation below uses the cryptography
library directly, suitable for a lab demonstration. A production deployment
should use a maintained SAML library with xmlsec.
"""
