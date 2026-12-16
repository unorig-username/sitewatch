"""Cloudflare Access JWT verification (Cf-Access-Jwt-Assertion)."""

from typing import Protocol

import jwt


class JWKSource(Protocol):
    def get_signing_key_from_jwt(self, token: str) -> jwt.PyJWK: ...


def jwks_client(team_domain: str) -> jwt.PyJWKClient:
    return jwt.PyJWKClient(
        f"https://{team_domain}/cdn-cgi/access/certs", cache_keys=False, lifespan=3600, timeout=5
    )


def verify_access_jwt(token: str, team_domain: str, audience: str | list[str], jwks: JWKSource) -> str:
    """Return the verified email claim, or raise jwt.InvalidTokenError."""
    try:
        key = jwks.get_signing_key_from_jwt(token).key
    except jwt.PyJWKClientError as e:
        raise jwt.InvalidTokenError("no signing key") from e
    claims = jwt.decode(
        token, key, algorithms=["RS256"], audience=audience, issuer=f"https://{team_domain}", leeway=60,
        options={"require": ["exp", "iss", "aud"]},
    )
    email = claims.get("email")
    if not isinstance(email, str) or not email:
        raise jwt.InvalidTokenError("no email claim")
    return email
