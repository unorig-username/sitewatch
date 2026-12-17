import json
import time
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
    return TestClient(create_app(Settings(runs_dir=rd)), base_url="http://localhost", client=("127.0.0.1", 50000))


def test_index_lists_runs_newest_first(rd):
    for s in ("20261201T000000Z", "20261203T000000Z", "20261202T000000Z"):
        mk(rd, s)
    r = client(rd).get("/")
    assert r.status_code == 200
    t = r.text
    assert t.index("20261203T000000Z") < t.index("20261202T000000Z") < t.index("20261201T000000Z")
    assert 'action="/archive"' in t and 'name="urls"' in t
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'none'" in r.headers["content-security-policy"]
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


def test_run_page_links_replay_and_escapes(rd):
    evil = "<script>alert(1)</script>"
    mk(rd, "20261201T000000Z", pages=[{"url": "https://example.com/" + evil, "crawled": True,
       "wayback": {"status": "error", "url": "javascript:alert(1)", "message": evil, "existing": False}}])
    t = client(rd).get("/run/20261201T000000Z").text
    assert evil not in t and "&lt;script&gt;" in t
    assert 'href="javascript:' not in t
    assert "<replay-web-page" not in t and "/replay/ui.js" not in t
    assert 'href="/run/20261201T000000Z/replay"' in t and 'rel="noopener noreferrer"' in t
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
    assert r.status_code == 200 and "service-worker-allowed" not in r.headers
    assert "javascript" in r.headers["content-type"]
    assert "no-store" not in r.headers.get("cache-control", "")
    assert c.get("/replay/ui.js").status_code == 200
    assert "no-store" in c.get("/").headers["cache-control"]


S = "20261201T000000Z"


def split_client(rd):
    st = Settings(runs_dir=rd, public_base_url="https://app.example.com", replay_base_url="https://replay.example.com")
    return TestClient(create_app(st), base_url="https://app.example.com"), TestClient(create_app(st), base_url="https://replay.example.com")


def test_host_dispatch(rd):
    mk(rd, S)
    app, rep = split_client(rd)
    wacz = f"/runs/{S}/collections/{S}/{S}.wacz"
    # replay host: only the replay page, the WACZ and the assets
    assert rep.get(f"/run/{S}/replay").status_code == 200
    r = rep.get(f"/run/{S}/replay")
    assert 'source="https://replay.example.com' + wacz in r.text and "<replay-web-page" in r.text
    assert "wasm-unsafe-eval" in r.headers["content-security-policy"]
    assert rep.get("/replay/sw.js").status_code == 200
    assert rep.get(wacz, headers={"Range": "bytes=0-3"}).status_code == 206
    for p in ("/", f"/run/{S}", f"/runs/{S}/status.json", "/runs/hashes.log", f"{wacz}.sha256", "/archive"):
        assert rep.get(p).status_code == 404, p
    # app host: never the replay page or assets, and no embed
    for p in ("/replay/sw.js", "/replay/ui.js", f"/run/{S}/replay"):
        assert app.get(p).status_code == 404, p
    t = app.get(f"/run/{S}").text
    assert "<replay-web-page" not in t
    assert f'href="https://replay.example.com/run/{S}/replay"' in t
    assert app.get(f"/runs/{S}/status.json").status_code == 200
    assert app.get(wacz).status_code == 200
    # unknown host
    other = TestClient(create_app(Settings(runs_dir=rd, public_base_url="https://app.example.com", replay_base_url="https://replay.example.com")), base_url="https://evil.test")
    assert other.get("/").status_code == 404


def test_security_headers_html(rd):
    mk(rd, S)
    h = client(rd).get("/").headers
    assert h["cross-origin-opener-policy"] == "same-origin" and h["cross-origin-resource-policy"] == "same-origin"
    assert h["x-frame-options"] == "SAMEORIGIN" and h["referrer-policy"] == "no-referrer"
    assert "script-src" not in h["content-security-policy"]


def test_caps_and_truncation(rd):
    d = mk(rd, S)
    (d / "status.json").write_text(json.dumps({"state": "ok", "pad": "x" * 300_000}))
    assert runs.read(d).state == "unknown"
    (d / "status.json").write_text("[" * 100000)
    assert runs.read(d).state == "unknown"
    pages = [{"url": f"https://example.com/{i}", "crawled": True, "wayback": {"status": "success", "message": "m" * (5000 if i == 0 else 0)}}
             for i in range(600)]
    mk(rd, "20261202T000000Z", pages=pages, error="e" * 4000,
       r2={"ok": True, "files": {f"f{i}": "uploaded" for i in range(80)}})
    t = client(rd).get("/run/20261202T000000Z").text
    assert "100 more not shown" in t and "m" * 501 not in t and "e" * 501 not in t
    assert t.count(": uploaded") == 50
    assert runs.read(rd / "20261202T000000Z").crawled == (600, 600)


def test_wacz_url_quoted_and_strict(rd):
    d = mk(rd, S)
    for path, ok in (("collections/a b/x.wacz", True), ("collections//x.wacz", False), ("../x.wacz", False), ("a/?x#.wacz", True)):
        st = json.loads((d / "status.json").read_text())
        st["wacz"]["path"] = path
        (d / "status.json").write_text(json.dumps(st))
        u = runs.read(d).wacz_url
        assert (u is not None) == ok
        if u:
            assert " " not in u and "?" not in u and "#" not in u


def test_non_stamp_dirs_ignored(rd):
    mk(rd, S)
    (rd / "junk").mkdir()
    (rd / "junk" / "status.json").write_text("{}")
    assert [r.stamp for r in runs.load(rd)] == [S]
    assert client(rd).get("/runs/junk/status.json").status_code == 404


def test_newline_bypass_404_on_both_hosts(rd):
    mk(rd, S)
    app, rep = split_client(rd)
    for c in (app, rep, client(rd)):
        for suffix in ("%0A", "%0D", "%00"):
            for p in (f"/run/{S}/replay{suffix}", f"/replay/sw.js{suffix}", f"/run/{S}{suffix}",
                      f"/runs/{S}/status.json{suffix}", "/" + suffix):
                assert c.get(p).status_code == 404, p


@pytest.mark.parametrize("pub,rep", [
    ("https://app.example.com", ""), ("", "https://replay.example.com"),
    ("app.example.com", "https://replay.example.com"), ("https:///x", "https://replay.example.com"),
    ("http://app.example.com", "https://replay.example.com"),
    ("https://app.example.com", "https://app.example.com:8443"),
])
def test_bad_host_settings_raise(rd, pub, rep):
    with pytest.raises(ValueError):
        Settings(runs_dir=rd, public_base_url=pub, replay_base_url=rep)


def test_good_host_settings(rd):
    Settings(runs_dir=rd, public_base_url="http://localhost:8000", replay_base_url="http://127.0.0.1:8001")
    assert Settings(runs_dir=rd).single_host


def test_many_pages_index_fast(rd):
    pages = [{"crawled": True, "wayback": {"status": "success"}}] * 4000
    for i in range(20):
        mk(rd, f"2026120{i // 10}T0{i % 10}0000Z", pages=pages)
    t0 = time.perf_counter()
    r = client(rd).get("/")
    assert r.status_code == 200 and "4000/4000" in r.text
    assert time.perf_counter() - t0 < 1.0


def test_replay_assets_cacheable_and_unicode_digits(rd):
    c = client(rd)
    assert c.get("/replay/ui.js").headers["cache-control"] == "public, max-age=86400"
    assert c.get("/replay/nope.js").headers["cache-control"] == "private, no-store"
    assert not runs.valid_stamp("\u0662" * 8 + "T000000Z")


def test_run_page_shows_r2_skipped(rd):
    mk(rd, "20261201T000000Z", r2={"ok": True, "skipped": True, "files": {}}, r2_reason="no change since 20261130T000000Z")
    t = client(rd).get("/run/20261201T000000Z").text
    assert "skipped (no change since 20261130T000000Z)" in t and "not ok" not in t


K1, K2, K3 = "0b3c6a52-7e0f-4c1e-9d55-2f1f7f2b9a10", "u-0123456789abcdef", "f00d"


def mk2(runs_dir: Path, stamp: str = S) -> Path:
    """A version 2 run: K1 changed and kept (offsite, wayback), K2 unchanged, K3 failed."""
    d = runs_dir / stamp
    (d / K1).mkdir(parents=True)
    (d / K1 / f"{K1}.wacz").write_bytes(WACZ)
    (d / K1 / f"{K1}.wacz.sha256").write_text(f"abc  {K1}.wacz\n")
    (d / K1 / f"{K1}.wacz.ots").write_bytes(b"ots")
    page = {"url": "https://example.com/", "crawled": True,
            "wayback": {"status": "success", "url": "https://web.archive.org/web/1/https://example.com/",
                        "message": None, "existing": False}}
    base = {"scope": "page", "attempted": True, "crawl_exit": 0, "fingerprint": "f" * 64, "error": None,
            "r2": {"ok": True, "skipped": True, "files": {}, "error": None}, "pages": [], "wacz": None}
    st = {"version": 2, "stamp": stamp, "state": "partial", "on_demand": False, "error": None, "notify": {},
          "captures": [
              base | {"key": K1, "url": "https://example.com/", "title": "Example <b>", "offsite": True, "wayback": True,
                      "state": "ok", "changed": True, "kept": True, "unchanged_since": None, "pages": [page],
                      "wacz": {"path": f"{K1}/{K1}.wacz", "bytes": 2048, "sha256": "ab" * 32,
                               "ots": f"{K1}.wacz.ots", "ots_state": "pending"},
                      "r2": {"ok": True, "skipped": False, "files": {f"{K1}.wacz": "uploaded"}, "error": None}},
              base | {"key": K2, "url": "https://example.org/", "title": "", "offsite": False, "wayback": False,
                      "state": "unchanged", "changed": False, "kept": False, "unchanged_since": "20261130T060000Z"},
              base | {"key": K3, "url": "https://example.net/", "title": "", "offsite": False, "wayback": False,
                      "state": "failed", "changed": None, "kept": False, "unchanged_since": None,
                      "error": "crawl exit 1, no WACZ"},
          ]}
    (d / "status.json").write_text(json.dumps(st))
    return d


def test_v2_run_lists_captures(rd):
    mk2(rd)
    r = runs.read(rd / S)
    assert r.v2 and r.counts == {"total": 3, "changed": 1, "kept": 1, "unchanged": 1, "failed": 1}
    assert r.crawled == (1, 1) and r.wayback == (1, 1) and r.kept_size == "2.0 KB"
    t = client(rd).get(f"/run/{S}").text
    assert "Example &lt;b&gt;" in t and "https://example.org/" in t
    assert 'unchanged since <a href="/run/20261130T060000Z">2026-11-30 06:00 UTC</a>' in t
    assert f'href="/runs/{S}/{K1}/{K1}.wacz"' in t and f'href="/runs/{S}/{K1}/{K1}.wacz.ots"' in t
    assert f'href="/run/{S}/{K1}/replay"' in t
    assert f"/run/{S}/{K2}/replay" not in t and f"{K2}.wacz" not in t
    assert "crawl exit 1, no WACZ" in t and "not opted in" in t
    i = client(rd).get("/").text
    assert "1 changed, 1 kept of 3" in i and "2.0 KB" in i


def test_v2_wacz_url_needs_own_layout(rd):
    d = mk2(rd)
    st = json.loads((d / "status.json").read_text())
    st["captures"][0]["wacz"]["path"] = f"{K2}/{K2}.wacz"  # status.json may not point a capture elsewhere
    st["captures"][1]["key"] = "../x"
    (d / "status.json").write_text(json.dumps(st))
    cs = runs.read(d).captures
    assert cs[0]["wacz_url"] is None and cs[0]["replay"] is None and cs[1]["key"] == ""
    assert client(rd).get(f"/run/{S}/{K1}/replay").status_code == 404


def test_v2_files_served_with_strict_layout(rd, tmp_path):
    d = mk2(rd)
    (d / K1 / "other.wacz").write_bytes(WACZ)
    (d / "bad_key").mkdir()
    (d / "bad_key" / "bad_key.wacz").write_bytes(WACZ)
    (d / K2).mkdir()
    (d / K2 / f"{K2}.wacz").symlink_to(d / K1 / f"{K1}.wacz")
    c = client(rd)
    for suffix in ("", ".sha256", ".ots"):
        assert c.get(f"/runs/{S}/{K1}/{K1}.wacz{suffix}").status_code == 200
    assert c.get(f"/runs/{S}/{K1}/{K1}.wacz", headers={"Range": "bytes=0-3"}).status_code == 206
    for p in (f"/runs/{S}/{K1}/other.wacz", f"/runs/{S}/bad_key/bad_key.wacz", f"/runs/{S}/{K2}/{K2}.wacz",
              f"/runs/{S}/{K1}/{K1}.sha256", f"/runs/{S}/{K1}/%2e%2e/{K1}/{K1}.wacz"):
        assert c.get(p).status_code == 404, p


def test_v2_replay_per_capture(rd):
    mk2(rd)
    app, rep = split_client(rd)
    r = rep.get(f"/run/{S}/{K1}/replay")
    assert r.status_code == 200 and f'source="https://replay.example.com/runs/{S}/{K1}/{K1}.wacz"' in r.text
    assert "wasm-unsafe-eval" in r.headers["content-security-policy"]
    assert rep.get(f"/runs/{S}/{K1}/{K1}.wacz").status_code == 200
    for p in (f"/run/{S}/{K2}/replay", f"/run/{S}/{K3}/replay", f"/run/{S}/nope/replay", f"/run/{S}/replay",
              f"/run/{S}/a_b/replay", f"/runs/{S}/{K1}/{K1}.wacz.sha256"):
        assert rep.get(p).status_code == 404, p
    assert app.get(f"/run/{S}/{K1}/replay").status_code == 404
    assert f'href="https://replay.example.com/run/{S}/{K1}/replay"' in app.get(f"/run/{S}").text


def test_index_shows_storage_and_fixity(rd):
    mk(rd, S)
    t = client(rd).get("/").text
    assert "free" in t and "No fixity check recorded yet." in t
    (rd / "fixity.json").write_text(json.dumps({"time": "2026-12-20T03:00:00Z", "checked": 4, "ok": 3, "missing": 0,
                                                "mismatched": 1, "bytes": 3 * 1024**4, "usage_pct": 12.5}))
    t = client(rd).get("/").text
    assert "Last fixity check 2026-12-20T03:00:00Z" in t and "3/4 ok, 0 missing, 1 mismatched" in t
    assert "3.0 TB" in t and 'class="failed"' in t
    st = runs.storage(rd)
    assert st["fixity"]["good"] is False and st["used_pct"] is not None
    (rd / "fixity.json").write_text(json.dumps({"checked": True, "missing": "x"}))
    f = runs.storage(rd)["fixity"]
    assert f["checked"] is None and f["missing"] is None and f["good"] is False
    (rd / "fixity.json").unlink()
    (rd / "fixity.json").symlink_to(rd / S / "status.json")
    assert runs.storage(rd)["fixity"] is None
