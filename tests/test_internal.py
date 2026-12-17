import pytest
from starlette.testclient import TestClient

from sitewatch.cd import CDError, Target
from sitewatch.cli import main
from sitewatch.internal import create_internal_app
from sitewatch.web import Settings, create_app

TOKEN = "t" * 32
T = [Target("https://example.com/a", "page", "u1", "A", wayback=True, key="u1", offsite=True, schedule="6h"),
     Target("https://example.org/", "host", None, "", key="u-0123456789abcdef")]


class FakeCD:
    def __init__(self, fail=False):
        self.fail, self.calls = fail, 0

    def archive_targets(self):
        self.calls += 1
        if self.fail:
            raise CDError(500, "secret detail")
        return T

    def no_wayback_hosts(self):
        return ["example.net"]


def client(cd=None):
    return TestClient(create_internal_app(TOKEN, cd or FakeCD()), base_url="http://sitewatch-app-internal:8081")


def test_targets_with_token():
    r = client().get("/internal/targets", headers={"X-Internal-Token": TOKEN})
    assert r.status_code == 200
    assert r.json() == {"targets": [
        {"url": "https://example.com/a", "scope": "page", "uuid": "u1", "title": "A", "last_changed": None, "wayback": True,
         "key": "u1", "offsite": True, "schedule": "6h"},
        {"url": "https://example.org/", "scope": "host", "uuid": None, "title": "", "last_changed": None, "wayback": False,
         "key": "u-0123456789abcdef", "offsite": False, "schedule": "weekly"},
    ], "no_wayback": ["example.net"]}
    assert r.headers["x-content-type-options"] == "nosniff" and "no-store" in r.headers["cache-control"]


def test_token_missing_or_wrong_refused():
    cd = FakeCD()
    c = client(cd)
    for h in ({}, {"X-Internal-Token": "x" * 32}, {"X-Internal-Token": TOKEN[:-1]}, {"X-Internal-Token": TOKEN + "x"}):
        r = c.get("/internal/targets", headers=h)
        assert r.status_code == 403 and r.headers["content-type"].startswith("text/plain")
    assert cd.calls == 0


def test_upstream_error_is_plain_and_hides_detail():
    r = client(FakeCD(fail=True)).get("/internal/targets", headers={"X-Internal-Token": TOKEN})
    assert r.status_code == 502 and "secret detail" not in r.text
    assert r.headers["content-type"].startswith("text/plain")


def test_everything_else_404_and_no_app_routes(tmp_path):
    c = client()
    h = {"X-Internal-Token": TOKEN}
    for p in ("/", "/healthz", "/mcp", "/archive", "/run/20260101T000000Z", "/runs/hashes.log", "/replay/ui.js",
              "/internal", "/internal/targets/", "/internal/targetsx"):
        assert c.get(p, headers=h).status_code == 404, p
    assert c.post("/mcp", headers=h, json={}).status_code == 404
    assert c.post("/internal/targets", headers=h).status_code == 405
    # and the app listener does not serve the internal route
    app = TestClient(create_app(Settings(runs_dir=tmp_path)), base_url="http://localhost", client=("127.0.0.1", 1))
    assert app.get("/internal/targets", headers=h).status_code == 404


def test_short_token_rejected():
    for bad in ("", "x" * 31):
        with pytest.raises(ValueError):
            create_internal_app(bad, FakeCD())


def test_serve_refuses_internal_port_without_good_token(monkeypatch, tmp_path):
    monkeypatch.setenv("RUNS_DIR", str(tmp_path))
    monkeypatch.setenv("CD_URL", "http://cd:5000")
    monkeypatch.setenv("CD_API_KEY", "k")
    import uvicorn

    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: pytest.fail("must not start"))
    monkeypatch.setattr(uvicorn.Server, "serve", lambda *a, **k: pytest.fail("must not start"))
    for tok in (None, "short"):
        if tok is None:
            monkeypatch.delenv("INTERNAL_TOKEN", raising=False)
        else:
            monkeypatch.setenv("INTERNAL_TOKEN", tok)
        with pytest.raises(SystemExit) as e:
            main(["serve", "--internal-port", "8081"])
        assert "INTERNAL_TOKEN" in str(e.value)
