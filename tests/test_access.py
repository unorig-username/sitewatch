import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.testclient import TestClient

from sitewatch.access import verify_access_jwt
from sitewatch.web import Settings, create_app

TEAM = "team.example.com"
AUD = "aud-123"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class FakeJWKS:
    def __init__(self, key=KEY):
        jwk = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
        self.jwk = jwt.PyJWK({**jwk, "kid": "k1", "alg": "RS256"})

    def get_signing_key_from_jwt(self, token):
        return self.jwk


def tok(key=KEY, alg="RS256", **over):
    now = int(time.time())
    claims = {"aud": [AUD], "iss": f"https://{TEAM}", "email": "user@example.com", "iat": now,
              "nbf": now, "exp": now + 300, **over}
    return jwt.encode(claims, key, algorithm=alg, headers={"kid": "k1"})


def test_valid_jwt_returns_email():
    assert verify_access_jwt(tok(), TEAM, AUD, FakeJWKS()) == "user@example.com"


def test_leeway_allows_small_skew():
    assert verify_access_jwt(tok(exp=int(time.time()) - 30), TEAM, AUD, FakeJWKS()) == "user@example.com"


@pytest.mark.parametrize("token", [
    lambda: tok(exp=int(time.time()) - 120),
    lambda: tok(nbf=int(time.time()) + 120),
    lambda: tok(aud=["other"]),
    lambda: tok(iss="https://evil.example.com"),
    lambda: tok(email=None),
    lambda: tok(key=OTHER),
    lambda: jwt.encode({"aud": AUD, "iss": f"https://{TEAM}", "email": "a@example.com",
                        "exp": int(time.time()) + 300}, "a" * 32, algorithm="HS256", headers={"kid": "k1"}),
    lambda: "not-a-jwt",
])
def test_bad_jwt_rejected(token):
    with pytest.raises(jwt.InvalidTokenError):
        verify_access_jwt(token(), TEAM, AUD, FakeJWKS())


def settings(tmp_path, **over):
    kw = {"runs_dir": tmp_path, "public_base_url": "https://app.example.com",
              "replay_base_url": "https://replay.example.com", "require_access_jwt": True,
              "cf_access_team_domain": TEAM, "cf_access_aud": AUD, "form_secret": "x" * 32}
    return Settings(**(kw | over))


def test_settings_require_team_aud_secret(tmp_path):
    for missing in ("cf_access_team_domain", "cf_access_aud", "form_secret"):
        with pytest.raises(ValueError):
            settings(tmp_path, **{missing: ""})
    s = Settings(runs_dir=tmp_path)
    assert len(s.form_secret) >= 32 and "form_secret" not in repr(s)


def test_settings_from_env(tmp_path):
    s = Settings.from_env({"RUNS_DIR": str(tmp_path), "REQUIRE_ACCESS_JWT": "1", "CF_ACCESS_TEAM_DOMAIN": TEAM,
                           "CF_ACCESS_AUD": AUD, "FORM_SECRET": "y" * 32,
                           "PUBLIC_BASE_URL": "https://app.example.com",
                           "REPLAY_BASE_URL": "https://replay.example.com"})
    assert s.require_access_jwt and s.cf_access_aud == AUD and s.form_secret == "y" * 32


def test_gate_requires_jwt_on_both_hosts(tmp_path):
    app = create_app(settings(tmp_path), jwks=FakeJWKS())
    for base, path in (("https://app.example.com", "/"), ("https://replay.example.com", "/replay/ui.js")):
        c = TestClient(app, base_url=base)
        r = c.get(path)
        assert r.status_code == 403 and r.headers["cache-control"] == "private, no-store"
        assert c.get(path, headers={"Cf-Access-Jwt-Assertion": tok(aud=["other"])}).status_code == 403
        assert c.get(path, headers={"Cf-Access-Jwt-Assertion": tok()}).status_code == 200


def test_healthz_open(tmp_path):
    app = create_app(settings(tmp_path), jwks=FakeJWKS())
    for base in ("https://app.example.com", "https://replay.example.com", "http://10.0.0.5:8000"):
        r = TestClient(app, base_url=base).get("/healthz")
        assert r.status_code == 200 and r.text == "ok"
    assert TestClient(create_app(Settings(runs_dir=tmp_path))).get("/healthz").text == "ok"


def test_gate_404_not_publicly_cached(tmp_path):
    app = create_app(settings(tmp_path, require_access_jwt=False))
    r = TestClient(app, base_url="https://app.example.com").get("/replay/ui.js")
    assert r.status_code == 404 and r.headers["cache-control"] == "private, no-store"
    r = TestClient(app, base_url="https://unknown.example.com").get("/replay/ui.js")
    assert r.status_code == 404 and r.headers["cache-control"] == "private, no-store"


class BrokenJWKS:
    def get_signing_key_from_jwt(self, token):
        raise jwt.PyJWTError("jwks fetch failed")


def test_gate_jwks_failure_is_403(tmp_path):
    app = create_app(settings(tmp_path), jwks=BrokenJWKS())
    r = TestClient(app, base_url="https://app.example.com").get("/", headers={"Cf-Access-Jwt-Assertion": tok()})
    assert r.status_code == 403


def test_jwks_client_settings():
    from sitewatch.access import jwks_client
    c = jwks_client(TEAM)
    assert c.uri == f"https://{TEAM}/cdn-cgi/access/certs" and c.timeout == 5 and c.jwk_set_cache is not None
