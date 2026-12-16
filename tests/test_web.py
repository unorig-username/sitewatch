import json
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from sitewatch import runs
from sitewatch.web import Settings, create_app

WACZ = b"PK\x03\x04" + bytes(range(256)) * 8


def mk(runs_dir: Path, stamp: str, **over) -> Path:
    d = runs_dir / stamp
    coll = d / "collections" / stamp
    coll.mkdir(parents=True)
    (coll / f"{stamp}.wacz").write_bytes(WACZ)
    (coll / f"{stamp}.wacz.sha256").write_text(f"abc  {stamp}.wacz\n")
    (coll / f"{stamp}.wacz.ots").write_bytes(b"ots")
    st = {
        "state": "ok",
        "on_demand": False,
        "wacz": {"path": f"collections/{stamp}/{stamp}.wacz", "bytes": len(WACZ), "sha256": "ab" * 32,
                 "ots": f"{stamp}.wacz.ots", "ots_state": "pending"},
        "pages": [{"url": "https://example.com/", "crawled": True,
                   "wayback": {"status": "success", "url": "https://web.archive.org/web/1/https://example.com/",
                               "message": None, "existing": True}}],
    }
    st.update(over)
    (d / "status.json").write_text(json.dumps(st))
    return d


@pytest.fixture
def rd(tmp_path):
    d = tmp_path / "runs"
    d.mkdir()
    return d


def client(rd):
    return TestClient(create_app(Settings(runs_dir=rd)))


def test_index_lists_runs_newest_first(rd):
    for s in ("20261201T000000Z", "20261203T000000Z", "20261202T000000Z"):
        mk(rd, s)
    r = client(rd).get("/")
    assert r.status_code == 200
    t = r.text
    assert t.index("20261203T000000Z") < t.index("20261202T000000Z") < t.index("20261201T000000Z")
    assert 'action="/archive"' in t and 'name="urls"' in t
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert next(x.stamp for x in runs.load(rd)) == "20261203T000000Z"


def test_index_paginates(rd):
    for i in range(205):
        mk(rd, f"20260101T{i // 3600:02d}{i // 60 % 60:02d}{i % 60:02d}Z")
    t = client(rd).get("/").text
    assert t.count('href="/run/') == 200
    assert "before=" in t
    last = sorted(p.name for p in rd.iterdir())[5]
    t2 = client(rd).get(f"/?before={last}").text
    assert t2.count('href="/run/') == 5


def test_bad_status_json_shows_unknown(rd):
    d = mk(rd, "20261201T000000Z")
    (d / "status.json").write_text("{not json")
    (rd / "20261202T000000Z").mkdir()
    mk(rd, "20261203T000000Z", pages="nope", wacz=[1])
    c = client(rd)
    r = c.get("/")
    assert r.status_code == 200 and r.text.count("unknown") >= 2
    assert c.get("/run/20261201T000000Z").status_code == 200
    assert c.get("/run/20261203T000000Z").status_code == 200


def test_run_page_embeds_replay_and_escapes(rd):
    evil = "<script>alert(1)</script>"
    mk(rd, "20261201T000000Z", pages=[{"url": "https://example.com/" + evil, "crawled": True,
       "wayback": {"status": "error", "url": "javascript:alert(1)", "message": evil, "existing": False}}])
    t = client(rd).get("/run/20261201T000000Z").text
    assert evil not in t and "&lt;script&gt;" in t
    assert 'href="javascript:' not in t
    assert 'source="/runs/20261201T000000Z/collections/20261201T000000Z/20261201T000000Z.wacz"' in t
    assert 'replayBase="/replay/"' in t
    assert "sha256sum" in t and "ots verify" in t


def test_run_404(rd):
    assert client(rd).get("/run/..%2Fetc").status_code == 404
    assert client(rd).get("/run/20260101T000000Z").status_code == 404


def test_runs_path_traversal_404(rd, tmp_path):
    mk(rd, "20261201T000000Z")
    (tmp_path / "secret.txt").write_text("s3cret")
    (rd / "20261201T000000Z" / "link").symlink_to(tmp_path / "secret.txt")
    (rd / "dirlink").symlink_to(tmp_path)
    (rd / "20261201T000000Z" / "collections" / "x.wacz").symlink_to(
        rd / "20261201T000000Z" / "collections" / "20261201T000000Z" / "20261201T000000Z.wacz")
    c = client(rd)
    ok = "/runs/20261201T000000Z/status.json"
    assert c.get(ok).status_code == 200
    for p in ("/runs/../secret.txt", "/runs/%2e%2e/secret.txt", "/runs/%2e%2e%2fsecret.txt",
              "/runs/20261201T000000Z/../../secret.txt", "/runs/20261201T000000Z/%2e%2e/%2e%2e/secret.txt",
              "/runs/20261201T000000Z/link", "/runs/dirlink/secret.txt",
              "/runs/20261201T000000Z/collections/x.wacz", "/runs/20261201T000000Z/nope",
              "/runs/20261201T000000Z", "/runs/20261201T000000Z/collections//", "/runs/%00",
              "/runs/20261201T000000Z/collections/20261201T000000Z/..%5c..%5cstatus.json"):
        assert c.get(p).status_code == 404, p


def test_wacz_range_and_types(rd):
    mk(rd, "20261201T000000Z")
    c = client(rd)
    base = "/runs/20261201T000000Z/collections/20261201T000000Z/20261201T000000Z.wacz"
    r = c.get(base, headers={"Range": "bytes=4-9"})
    assert r.status_code == 206 and r.content == WACZ[4:10]
    assert r.headers["content-range"] == f"bytes 4-9/{len(WACZ)}"
    assert c.get(base).headers["accept-ranges"] == "bytes"
    assert c.get(base).headers["content-type"] == "application/octet-stream"
    assert c.get("/runs/20261201T000000Z/status.json").headers["content-type"].startswith("application/json")
    assert c.get(base + ".sha256").headers["content-type"].startswith("text/plain")
    assert c.get(base + ".ots").headers["content-type"] == "application/octet-stream"
    assert c.get(base).headers["x-content-type-options"] == "nosniff"


def test_replay_assets(rd):
    c = client(rd)
    r = c.get("/replay/sw.js")
    assert r.status_code == 200 and r.headers["service-worker-allowed"] == "/"
    assert "javascript" in r.headers["content-type"]
    assert c.get("/replay/ui.js").status_code == 200
