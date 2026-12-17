import hashlib
import json
from pathlib import Path

import httpx
import pytest
import respx

from sitewatch.cli import main
from sitewatch.notify import fail_url
from sitewatch.seal import SealConfig, seal, upgrade_stamps

STAMP = "20260101T000000Z"
STAMP2 = "20260102T000000Z"
URLS = ["https://example.com/a", "https://example.org/"]  # pages.jsonl holds example.org without the slash
HC = "https://hc.example.org/ping/abc"
SAVE = "https://web.archive.org/save"
ACCT = "0123456789abcdef0123456789abcdef"
CFG = SealConfig(
    ia_access="ak",
    ia_secret="sk",
    r2_account_id=ACCT,
    r2_access_key="rk",
    r2_secret_key="rs",
    hc_ping_url=HC,
    apprise_url="json://localhost",
)
P = f"runs/{STAMP}/"


class FakeR2:
    def __init__(self, fail_on: str | None = None):
        self.store: dict[str, dict] = {}
        self.keys: list[str] = []
        self.bodies: dict[str, bytes] = {}
        self.fail_on = fail_on

    def head(self, key):
        return self.store.get(key)

    def put(self, path, key, sha256):
        assert path.is_file() and not path.is_symlink()
        if self.fail_on and key.endswith(self.fail_on):
            raise RuntimeError(f"PUT https://{ACCT}.r2.cloudflarestorage.com/b/{key} failed\nretry" + "x" * 300)
        assert key not in self.store, "bucket lock: no overwrites"
        self.store[key] = {"size": path.stat().st_size, "sha256": sha256}
        self.bodies[key] = path.read_bytes()
        self.keys.append(key)


class Fakes:
    def __init__(self, upgrade_out="Pending confirmation in Bitcoin blockchain", r2=None):
        self.r2 = r2 or FakeR2()
        self.ots_calls: list[list[str]] = []
        self.alerts: list[tuple[str, str]] = []
        self.upgrade_out = upgrade_out

    @property
    def keys(self):
        return self.r2.keys

    def ots(self, args):
        self.ots_calls.append(args)
        if args[0] == "stamp":
            Path(args[1] + ".ots").write_bytes(b"ots for " + hashlib.sha256(Path(args[1]).read_bytes()).digest())
            return 0, ""
        return 0, self.upgrade_out

    def alert(self, url, title, body):
        self.alerts.append((title, body))

    def kw(self, **extra):
        return {"r2": self.r2, "ots": self.ots, "alert": self.alert, "sleep": lambda s: None, **extra}


def cap(url, key, offsite=True, wayback=True, scope="page"):
    return {"key": key, "url": url, "scope": scope, "title": f"Title {key}", "offsite": offsite, "wayback": wayback,
            "schedule": "weekly", "last_changed": None}


CAPS = [cap(URLS[0], "a"), cap(URLS[1], "b")]


def make_run(runs_dir, caps=None, stamp=STAMP, text="hello", wacz=True, pages=True, exit_code=0, no_wayback=(),
             crawled=None):
    """A planned and crawled run as seal finds it without CRAWL_DIR: <run>/<key>/{<key>.wacz,pages.jsonl,crawl.exit}."""
    caps = CAPS if caps is None else caps
    d = runs_dir / stamp
    d.mkdir(parents=True)
    m = {"version": 2, "stamp": stamp, "on_demand": False, "captures": caps, "no_wayback": list(no_wayback)}
    (d / "manifest.json").write_text(json.dumps(m))
    if not caps:
        (d / "EMPTY").write_text("")
    for c in caps:
        k = d / c["key"]
        k.mkdir()
        if exit_code is not None:
            (k / "crawl.exit").write_text(f"{exit_code}\n")
        if wacz:
            (k / f"{c['key']}.wacz").write_bytes(b"PK fake wacz " + stamp.encode() * 100)
        if pages:
            urls = [c["url"].rstrip("/")] if crawled is None else crawled
            lines = [{"format": "json-pages-1.0"}, *({"url": u, "text": f" {text}\n {c['key']} "} for u in urls)]
            (k / "pages.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines) + "{not json\n")
    return d


def _set_manifest(d, **changes):
    m = json.loads((d / "manifest.json").read_text())
    m.update(changes)
    (d / "manifest.json").write_text(json.dumps(m))
    return m


def mock_wayback(ts="20260101000000"):
    respx.post(SAVE).mock(return_value=httpx.Response(200, json={"job_id": "spn2-1"}))
    respx.get(f"{SAVE}/status/spn2-1").mock(
        return_value=httpx.Response(200, json={"status": "success", "timestamp": ts, "original_url": "https://example.com/a"})
    )


def _submitted(route):
    from urllib.parse import parse_qs

    return [parse_qs(c.request.content.decode())["url"][0] for c in route.calls]


NOCFG = SealConfig.from_env({})


@respx.mock
def test_seal_happy_path_one_wacz_per_capture(tmp_path):
    d = make_run(tmp_path)
    mock_wayback()
    hc = respx.get(HC).mock(return_value=httpx.Response(200))
    f = Fakes()
    st = seal(d, CFG, **f.kw())

    assert st["version"] == 2 and st["state"] == "ok" and st["error"] is None
    assert [c["key"] for c in st["captures"]] == ["a", "b"]
    a = st["captures"][0]
    wacz = d / "a" / "a.wacz"
    sha = hashlib.sha256(wacz.read_bytes()).hexdigest()
    assert (a["url"], a["title"], a["scope"], a["offsite"], a["wayback"]) == (URLS[0], "Title a", "page", True, True)
    assert (a["state"], a["crawl_exit"], a["changed"], a["unchanged_since"], a["kept"], a["attempted"]) == (
        "ok", 0, True, None, True, True)
    assert len(a["fingerprint"]) == 64
    assert a["wacz"]["path"] == "a/a.wacz" and a["wacz"]["sha256"] == sha and a["wacz"]["bytes"] == wacz.stat().st_size
    assert (a["wacz"]["ots"], a["wacz"]["ots_state"], a["wacz"]["ots_r2"]) == ("a.wacz.ots", "pending", "uploaded")
    assert a["r2"]["ok"] is True and a["r2"]["skipped"] is False and a["r2"]["error"] is None
    assert f.keys == [P + "a/a.wacz", P + "a/a.wacz.sha256", P + "a/a.wacz.ots", P + "a/manifest.json",
                      P + "b/b.wacz", P + "b/b.wacz.sha256", P + "b/b.wacz.ots", P + "b/manifest.json",
                      P + "status.json"]
    red = json.loads(f.r2.bodies[P + "a/manifest.json"])
    assert red["capture"]["key"] == "a" and red["stamp"] == STAMP and red["no_wayback"] == []
    assert [(p["url"], p["crawled"], p["wayback"]["status"]) for c in st["captures"] for p in c["pages"]] == [
        (URLS[0], True, "success"), (URLS[1], True, "success")]
    assert (d / "a" / "pages.jsonl").is_file() and (d / "a" / "a.wacz.sha256").read_text() == f"{sha}  a.wacz\n"
    log = (tmp_path / "hashes.log").read_text().splitlines()
    assert len(log) == 2 and log[0].startswith(f"{sha}  {STAMP}/a/a.wacz  ")
    assert json.loads((d / "status.json").read_text()) == st
    assert st["notify"] == {"apprise": "not needed", "heartbeat": "ok sent"} and hc.called and not f.alerts
    assert st["status_upload"] == "uploaded"


@respx.mock
def test_r2_status_snapshot_holds_only_offsite_captures(tmp_path):
    d = make_run(tmp_path, caps=[cap(URLS[0], "a"), cap(URLS[1], "b", offsite=False)])
    mock_wayback()
    respx.get(HC).mock(return_value=httpx.Response(200))
    f = Fakes()
    st = seal(d, CFG, **f.kw())
    assert st["status_upload"] == "uploaded" and [c["key"] for c in st["captures"]] == ["a", "b"]
    snap = json.loads(f.r2.bodies[P + "status.json"])
    assert [c["key"] for c in snap["captures"]] == ["a"] and b"example.org" not in f.r2.bodies[P + "status.json"]


@respx.mock
def test_unchanged_capture_keeps_only_its_status(tmp_path):
    mock_wayback()
    respx.get(HC).mock(return_value=httpx.Response(200))
    f = Fakes()
    seal(make_run(tmp_path), CFG, **f.kw())
    stamps = lambda: [x for x in f.ots_calls if x[0] == "stamp"]  # upgrades of the older run's proofs may run
    n_keys, n_ots, n_posts = len(f.keys), len(stamps()), len(respx.routes[0].calls)
    d2 = make_run(tmp_path, stamp=STAMP2, text="  hello  ")  # whitespace differences are not changes
    st = seal(d2, CFG, **f.kw())
    assert st["state"] == "ok" and "status_upload" not in st
    for c in st["captures"]:
        assert (c["state"], c["changed"], c["unchanged_since"], c["kept"], c["wacz"]) == (
            "unchanged", False, STAMP, False, None)
        assert c["r2"] == {"ok": True, "skipped": True, "files": {}, "error": None}
        assert [p["wayback"]["message"] for p in c["pages"]] == ["unchanged"]
        assert not (d2 / c["key"] / f"{c['key']}.wacz").exists() and not (d2 / c["key"] / "pages.jsonl").exists()
    assert len(f.keys) == n_keys and len(stamps()) == n_ots and len(respx.routes[0].calls) == n_posts
    assert len((tmp_path / "hashes.log").read_text().splitlines()) == 2

    # a third run compares with the last KEPT capture, not the unchanged one in between
    d3 = make_run(tmp_path, stamp="20260103T000000Z", caps=[CAPS[0]], text="new text")
    st = seal(d3, CFG, **f.kw())
    c = st["captures"][0]
    assert c["changed"] is True and c["state"] == "ok" and f.keys[-2] == "runs/20260103T000000Z/a/manifest.json"
    assert f.keys[-1] == "runs/20260103T000000Z/status.json"


@respx.mock
def test_last_kept_without_r2_copy_counts_as_changed(tmp_path):
    respx.get(HC).mock(return_value=httpx.Response(200))
    mock_wayback()
    caps = [cap(URLS[0], "a")]
    st = seal(make_run(tmp_path, caps=caps), CFG, **Fakes(r2=FakeR2(fail_on="a.wacz")).kw())
    assert st["captures"][0]["r2"]["ok"] is False and st["state"] == "partial"
    f = Fakes()
    st = seal(make_run(tmp_path, stamp=STAMP2, caps=caps), CFG, **f.kw())
    assert st["captures"][0]["changed"] is True and f"runs/{STAMP2}/a/a.wacz" in f.keys


@respx.mock
def test_not_offsite_and_not_wayback_stay_local(tmp_path):
    d = make_run(tmp_path, caps=[cap(URLS[0], "a", offsite=False, wayback=False)])
    post = respx.post(SAVE)
    respx.get(HC).mock(return_value=httpx.Response(200))
    f = Fakes()
    st = seal(d, CFG, **f.kw())
    c = st["captures"][0]
    assert st["state"] == "ok" and f.keys == [] and not post.called and "status_upload" not in st
    assert c["kept"] is True and c["wacz"]["ots_state"] == "pending" and c["wacz"]["ots_r2"] == "skipped"
    assert c["r2"]["skipped"] is True and c["pages"][0]["wayback"]["message"] == "not opted in"


def test_fingerprint(tmp_path):
    from sitewatch.seal import fingerprint

    def fp(*recs, raw=""):
        p = tmp_path / "pages.jsonl"
        p.write_text("".join(json.dumps(r) + "\n" for r in recs) + raw)
        return fingerprint(p)

    a = {"url": "https://example.com/a/", "text": "one  two\nthree"}
    b = {"url": "https://example.com/b", "text": "x"}
    base = fp(a, b)
    assert base and fp(b, {"url": "https://example.com/a", "text": " one two three "}) == base
    assert fp(a, dict(b, text="y")) != base and fp(a) != base
    assert fp(a, b, {"url": "https://example.com/c"}, raw="{bad\n[1]\n") == base  # no text: ignored
    assert fp({"format": "json-pages-1.0"}, {"url": "https://example.com/", "text": " \n"}) is None
    assert fingerprint(tmp_path / "missing.jsonl") is None
    extra = tmp_path / "extraPages.jsonl"
    extra.write_text(json.dumps(b) + "\n")
    assert fp(a) != base and fingerprint(tmp_path / "pages.jsonl", extra) == base  # pairs from both lists
    extra.write_text(json.dumps(dict(b, text="changed")) + "\n")
    assert fingerprint(tmp_path / "pages.jsonl", extra) != base  # a non-seed page change is a change


def test_fingerprint_ignores_relative_times(tmp_path):
    from sitewatch.seal import fingerprint

    def fp(text):
        p = tmp_path / "pages.jsonl"
        p.write_text(json.dumps({"url": "https://example.com/", "text": text}) + "\n")
        return fingerprint(p)

    base = fp("Launched 89 months ago\n710 hrs ago - A post\nposted an hour ago, just now")
    assert fp("Launched 90 months ago\n1013 hrs ago - A post\nposted 2 hours ago, Just Now") == base
    assert fp("Launched 90 months ago\n1013 hrs ago - Another post\nposted 2 hours ago, just now") != base
    assert fp("3 days") != fp("4 days")  # a number without "ago" is content


@respx.mock
def test_no_text_counts_as_changed_every_time(tmp_path):
    respx.get(HC).mock(return_value=httpx.Response(200))
    caps = [cap(URLS[0], "a", offsite=False, wayback=False)]
    seal(make_run(tmp_path, caps=caps, pages=False), CFG, **Fakes().kw())
    st = seal(make_run(tmp_path, stamp=STAMP2, caps=caps, pages=False), CFG, **Fakes().kw())
    c = st["captures"][0]
    assert c["fingerprint"] is None and c["changed"] is True and c["kept"] is True
    assert c["pages"][0]["crawled"] is False and c["state"] == "partial"


@respx.mock
def test_failed_crawl_is_recorded_and_nothing_durable(tmp_path):
    d = make_run(tmp_path)
    (d / "b" / "crawl.exit").write_text("17\n")
    mock_wayback()
    respx.get(HC).mock(return_value=httpx.Response(200))
    f = Fakes()
    st = seal(d, CFG, **f.kw())
    b = st["captures"][1]
    assert st["state"] == "partial" and st["captures"][0]["state"] == "ok"
    assert (b["state"], b["crawl_exit"], b["kept"], b["wacz"], b["error"]) == ("failed", 17, False, None, "crawl exit 17")
    assert b["r2"]["skipped"] is True and b["pages"][0]["wayback"]["message"] == "failed"
    assert not (d / "b" / "b.wacz").exists() and not any(k.startswith(P + "b/") for k in f.keys)
    assert _submitted(respx.routes[0]) == [URLS[0]] and len(f.ots_calls) == 1 and not f.alerts


@respx.mock
def test_every_capture_failed_fails_loudly(tmp_path):
    d = make_run(tmp_path, wacz=False, exit_code=17)
    fail = respx.get(HC + "/fail").mock(return_value=httpx.Response(200))
    f = Fakes()
    st = seal(d, CFG, **f.kw())
    assert st["state"] == "failed" and st["error"] == "every capture failed: crawl exit 17, no WACZ"
    assert fail.called and len(f.alerts) == 1 and STAMP in f.alerts[0][0]
    assert f.keys == [] and f.ots_calls == [] and "status_upload" not in st
    assert st["notify"] == {"apprise": "sent", "heartbeat": "fail sent"}
    assert json.loads((d / "status.json").read_text())["state"] == "failed"


@respx.mock
def test_seal_empty_removes_run_and_pings(tmp_path):
    d = make_run(tmp_path, caps=[])
    hc = respx.get(HC).mock(return_value=httpx.Response(200))
    f = Fakes()
    st = seal(d, CFG, **f.kw())
    assert st["state"] == "empty" and st["captures"] == [] and st["notify"]["heartbeat"] == "ok sent"
    assert hc.called and f.keys == [] and f.ots_calls == [] and not f.alerts and not d.exists()


@respx.mock
def test_reseal_same_wacz_keeps_proof_and_is_ok(tmp_path):
    d = make_run(tmp_path, caps=[cap(URLS[0], "a")])
    mock_wayback()
    respx.get(HC).mock(return_value=httpx.Response(200))
    f = Fakes()
    seal(d, CFG, **f.kw())
    proof = (d / "a/a.wacz.ots").read_bytes()
    st = seal(d, CFG, **f.kw())
    c = st["captures"][0]
    assert st["state"] == "ok" and [x[0] for x in f.ots_calls] == ["stamp"]
    assert (d / "a/a.wacz.ots").read_bytes() == proof and len((tmp_path / "hashes.log").read_text().splitlines()) == 1
    assert c["r2"]["files"] == dict.fromkeys(["a.wacz", "a.wacz.sha256", "a.wacz.ots", "manifest.json"], "exists")
    assert f.keys[-1].startswith(P + "status-")


@respx.mock
def test_reseal_changed_wacz_restamps_and_flags(tmp_path):
    d = make_run(tmp_path, caps=[cap(URLS[0], "a")])
    mock_wayback()
    respx.get(HC).mock(return_value=httpx.Response(200))
    f = Fakes()
    seal(d, CFG, **f.kw())
    (d / "a/a.wacz").write_bytes(b"different bytes")
    st = seal(d, CFG, **f.kw())
    c = st["captures"][0]
    assert c["wacz"]["restamped"] is True and c["wacz_changed"] is True and c["state"] == "partial"
    assert len(list((d / "a").glob("a.wacz.ots.superseded-*"))) == 1
    assert len((tmp_path / "hashes.log").read_text().splitlines()) == 2
    assert c["r2"]["files"]["a.wacz"] == "error" and "different content" in c["r2"]["error"]
    assert st["state"] == "partial" and st["status_upload"] == "uploaded"


@respx.mock
def test_seal_wayback_error_does_not_block_upload(tmp_path):
    d = make_run(tmp_path, caps=[cap(URLS[0], "a")], crawled=[URLS[0], "https://example.com/b", "ftp://example.com/x"])
    respx.post(SAVE).mock(side_effect=[*[httpx.Response(429, text="busy")] * 4, httpx.Response(200, text="<html>")])
    respx.get(HC).mock(return_value=httpx.Response(200))
    st = seal(d, CFG, **Fakes().kw())
    c = st["captures"][0]
    assert st["state"] == "partial" and c["r2"]["ok"] is True
    assert [(p["url"], p["wayback"]["status"]) for p in c["pages"]] == [(URLS[0], "error"), ("https://example.com/b", "error")]
    assert "429" in c["pages"][0]["wayback"]["message"] and "non-JSON" in c["pages"][1]["wayback"]["message"]


@respx.mock
def test_existing_capture_is_success_not_partial(tmp_path):
    d = make_run(tmp_path)
    respx.post(SAVE).mock(
        side_effect=[
            httpx.Response(200, json={"url": URLS[0], "message": "The same snapshot had been made 5 hours ago."}),
            httpx.Response(200, json={"job_id": "spn2-1"}),
        ]
    )
    respx.get(f"{SAVE}/status/spn2-1").mock(
        return_value=httpx.Response(200, json={"status": "success", "timestamp": "20251231120000", "original_url": URLS[1]})
    )
    respx.get("https://archive.org/wayback/available").mock(
        return_value=httpx.Response(
            200, json={"archived_snapshots": {"closest": {"url": "https://web.archive.org/web/20251231000000/https://example.com/a"}}}
        )
    )
    respx.get(HC).mock(return_value=httpx.Response(200))
    st = seal(d, CFG, **Fakes().kw())
    w0, w1 = (c["pages"][0]["wayback"] for c in st["captures"])
    assert w0 == {"status": "success", "url": "https://web.archive.org/web/20251231000000/https://example.com/a",
                  "message": "The same snapshot had been made 5 hours ago.", "existing": True}
    assert w1["existing"] is True and w1["url"].startswith("https://web.archive.org/web/20251231120000/")
    assert st["state"] == "ok"


@respx.mock
def test_status_written_after_each_page_and_time_budget(tmp_path):
    d = make_run(tmp_path, caps=[*CAPS, cap("https://example.com/c", "c")])
    now = [0.0]
    seen_during_second = []

    def save_side(req):
        if seen_during_second == [] and now[0] > 0:
            seen_during_second.append(json.loads((d / "status.json").read_text()))
        now[0] += 100
        return httpx.Response(200, json={"job_id": "spn2-1"})

    respx.post(SAVE).mock(side_effect=save_side)
    respx.get(f"{SAVE}/status/spn2-1").mock(
        return_value=httpx.Response(200, json={"status": "success", "timestamp": "20260101000000", "original_url": URLS[0]})
    )
    respx.get(HC).mock(return_value=httpx.Response(200))
    cfg = SealConfig(**{**CFG.__dict__, "seal_deadline_s": 150})
    st = seal(d, cfg, **Fakes().kw(clock=lambda: now[0]))
    mid = seen_during_second[0]
    assert mid["state"] == "sealing" and len(mid["captures"][0]["pages"]) == 1 and mid["captures"][2]["r2"]["ok"]
    assert [c["pages"][0]["wayback"]["status"] for c in st["captures"]] == ["success", "success", "skipped"]
    assert st["captures"][2]["pages"][0]["wayback"]["message"] == "time budget" and st["state"] == "partial"


@respx.mock
def test_userinfo_urls_never_sent_and_redacted(tmp_path):
    d = make_run(tmp_path, caps=[cap("https://user:pw@example.com/x", "a")], pages=False)
    respx.get(HC).mock(return_value=httpx.Response(200))
    post = respx.post(SAVE)
    f = Fakes()
    st = seal(d, CFG, **f.kw())
    c = st["captures"][0]
    assert not post.called and c["url"] == "https://***@example.com/x" and c["pages"][0]["url"] == c["url"]
    assert c["pages"][0]["wayback"]["message"] == "credentials in URL" and st["state"] == "partial"
    assert b"pw" not in f.r2.bodies[P + "a/manifest.json"] and b"pw" not in (d / "status.json").read_bytes()


@respx.mock
def test_r2_error_text_is_sanitized(tmp_path):
    d = make_run(tmp_path, caps=[cap(URLS[0], "a", wayback=False)])
    respx.get(HC).mock(return_value=httpx.Response(200))
    st = seal(d, CFG, **Fakes(r2=FakeR2(fail_on=".sha256")).kw())
    r = st["captures"][0]["r2"]
    assert r["error"].startswith("RuntimeError: PUT https://<r2>/b/") and len(r["error"]) <= 200
    assert ACCT not in r["error"] and "\n" not in r["error"] and "cloudflarestorage" not in r["error"]
    assert r["files"] == {"a.wacz": "uploaded", "a.wacz.sha256": "error", "a.wacz.ots": "uploaded", "manifest.json": "uploaded"}
    assert st["state"] == "partial"


@respx.mock
def test_symlinks_refused(tmp_path):
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"secret")
    d = make_run(tmp_path, caps=[cap(URLS[0], "a")], wacz=False)
    (d / "a" / "a.wacz").symlink_to(outside)
    (d / "status.json").symlink_to(outside)
    respx.get(HC + "/fail").mock(return_value=httpx.Response(200))
    f = Fakes()
    st = seal(d, CFG, **f.kw())
    assert st["state"] == "failed" and "symlink" in st["error"] and f.ots_calls == [] and f.keys == []
    assert outside.read_bytes() == b"secret" and not (d / "status.json").is_symlink()


def test_seal_cli_exit_code(tmp_path, monkeypatch):
    make_run(tmp_path, wacz=False)
    for k in ("IA_ACCESS", "R2_ACCOUNT_ID", "HC_PING_URL", "APPRISE_URL"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("RUN_STAMP", STAMP)
    with pytest.raises(SystemExit) as e:
        main(["seal", "--runs-dir", str(tmp_path)])
    assert e.value.code == 1


def test_seal_unconfigured_is_partial(tmp_path):
    d = make_run(tmp_path, pages=False)
    f = Fakes()
    st = seal(d, NOCFG, **f.kw())
    c = st["captures"][0]
    assert st["state"] == "partial" and st["error"] is None and f.keys == []
    assert c["r2"]["ok"] is False and c["r2"]["error"] == "not configured" and c["r2"]["skipped"] is False
    assert c["pages"][0]["wayback"]["message"] == "not configured"
    assert c["wacz"]["ots_state"] == "pending" and c["wacz"]["ots_r2"] == "pending"
    assert st["notify"] == {"apprise": "not needed", "heartbeat": "not configured"}


@pytest.mark.parametrize("content", [None, "{not json", "[]", json.dumps({"stamp": STAMP, "targets": []}),
                                     json.dumps({"version": 2, "captures": [cap(URLS[0], "../x")]}),
                                     json.dumps({"version": 2, "captures": [cap(URLS[0], "a"), cap(URLS[1], "a")]})])
def test_missing_old_or_malformed_manifest_fails(tmp_path, content):
    d = make_run(tmp_path)
    if content is None:
        (d / "manifest.json").unlink()
    else:
        (d / "manifest.json").write_text(content)
    f = Fakes()
    st = seal(d, NOCFG, **f.kw())
    assert st["state"] == "failed" and f.ots_calls == []


def test_config_from_env():
    env = {"R2_ACCOUNT_ID": ACCT, "R2_ACCESS_KEY": "k", "R2_SECRET_KEY": "s", "WAYBACK_FORCE": "1", "SEAL_DEADLINE_S": "60"}
    c = SealConfig.from_env(env)
    assert c.r2_bucket == "sitewatch-evidence" and c.wayback_force is True and c.r2_problem is None
    assert not c.ia_ready and c.seal_deadline_s == 60
    bad = SealConfig.from_env({**env, "R2_ACCOUNT_ID": "acct.evil.example"})
    assert bad.r2_problem.startswith("not configured") and SealConfig.from_env({}).seal_deadline_s == 10800


def test_fail_url_keeps_query():
    assert fail_url("https://hc.example.org/ping/abc?rid=1") == "https://hc.example.org/ping/abc/fail?rid=1"
    assert fail_url(HC + "/") == HC + "/fail"


def test_upgrade_stamps_per_capture(tmp_path):
    d = make_run(tmp_path, caps=[cap(URLS[0], "a"), cap(URLS[1], "b", offsite=False)], pages=False)
    seal(d, NOCFG, **Fakes().kw())
    f2 = Fakes(upgrade_out="Success! Timestamp complete", r2=FakeR2(fail_on=".complete"))
    assert upgrade_stamps(tmp_path, ots=f2.ots, r2=f2.r2) == 2
    assert f2.ots_calls == [["upgrade", str(d / "a/a.wacz.ots")], ["upgrade", str(d / "b/b.wacz.ots")]]
    a, b = (c["wacz"] for c in json.loads((d / "status.json").read_text())["captures"])
    assert (a["ots_state"], a["ots_r2"]) == ("complete", "pending")  # upload failed, retried next run
    assert (b["ots_state"], b["ots_r2"]) == ("complete", "skipped")  # not offsite: never uploaded

    f2.r2.fail_on = None
    assert upgrade_stamps(tmp_path, ots=f2.ots, r2=f2.r2) == 0 and len(f2.ots_calls) == 2
    assert f2.keys[0] == P + "status.json" and f2.keys[1] == P + "a/a.wacz.ots.complete"
    assert f2.keys[2].startswith(P + "status-")  # bucket lock: later snapshots get new keys
    assert json.loads((d / "status.json").read_text())["captures"][0]["wacz"]["ots_r2"] == "uploaded"
    assert upgrade_stamps(tmp_path, ots=f2.ots, r2=f2.r2) == 0 and len(f2.keys) == 3


def test_upgrade_stamps_still_handles_v1_runs(tmp_path):
    for stamp, skipped in ((STAMP, False), (STAMP2, True)):
        coll = tmp_path / stamp / "collections" / stamp
        coll.mkdir(parents=True)
        (coll / f"{stamp}.wacz").write_bytes(b"old wacz")
        (coll / f"{stamp}.wacz.ots").write_bytes(b"old proof")
        w = {"path": f"collections/{stamp}/{stamp}.wacz", "ots": f"{stamp}.wacz.ots", "ots_state": "pending"}
        st = {"stamp": stamp, "state": "ok", "wacz": w, "r2": {"ok": True, "skipped": skipped}}
        (tmp_path / stamp / "status.json").write_text(json.dumps(st))
    f = Fakes(upgrade_out="Success! Timestamp complete")
    assert upgrade_stamps(tmp_path, ots=f.ots, r2=f.r2) == 2
    assert f.keys == []  # v1 runs list every site: their proofs are upgraded locally, never sent to R2 again
    for stamp in (STAMP, STAMP2):
        w = json.loads((tmp_path / stamp / "status.json").read_text())["wacz"]
        assert (w["ots_state"], w["ots_r2"]) == ("complete", "skipped")
    assert upgrade_stamps(tmp_path, ots=f.ots, r2=f.r2) == 0 and len(f.ots_calls) == 2 and f.keys == []


def test_upgrade_stamps_rejects_unsafe_names_and_budget(tmp_path):
    d = make_run(tmp_path, caps=[cap(URLS[0], "a")], pages=False)
    seal(d, NOCFG, **Fakes().kw())
    st = json.loads((d / "status.json").read_text())
    st["captures"][0]["wacz"]["ots"] = "../../x.ots"
    st["captures"].append({"key": "../y", "wacz": {"path": "a/a.wacz", "ots": "a.wacz.ots", "ots_state": "pending"}})
    (d / "status.json").write_text(json.dumps(st))
    f = Fakes(upgrade_out="Success! Timestamp complete")
    assert upgrade_stamps(tmp_path, ots=f.ots) == 0 and f.ots_calls == []
    t = iter([0, 1000])
    assert upgrade_stamps(tmp_path, ots=f.ots, budget_s=10, clock=lambda: next(t)) == 0 and f.ots_calls == []


def test_upgrade_stamps_retries_failed_stamp(tmp_path):
    d = make_run(tmp_path, caps=[cap(URLS[0], "a")], pages=False)
    f = Fakes()
    st = seal(d, NOCFG, **f.kw(ots=lambda args: (1, "calendar down")))
    assert st["captures"][0]["wacz"]["ots_state"] == "error" and st["captures"][0]["wacz"]["ots"] is None
    assert upgrade_stamps(tmp_path, ots=f.ots, r2=f.r2) == 0
    w = json.loads((d / "status.json").read_text())["captures"][0]["wacz"]
    assert (w["ots"], w["ots_state"], w["ots_r2"]) == ("a.wacz.ots", "pending", "uploaded")
    assert f.ots_calls[0][0] == "stamp" and f.keys == [P + "a/a.wacz.ots", P + "status.json"]


def test_restamped_when_sidecar_missing_but_ots_exists(tmp_path):
    d = make_run(tmp_path, caps=[cap(URLS[0], "a")], pages=False)
    (d / "a/a.wacz.ots").write_bytes(b"stray proof")
    st = seal(d, NOCFG, **Fakes().kw())
    assert st["captures"][0]["wacz"]["restamped"] is True
    assert len(list((d / "a").glob("a.wacz.ots.superseded-*"))) == 1


def test_hashes_log_symlink_is_replaced(tmp_path):
    outside = tmp_path.parent / f"{tmp_path.name}-outside.log"
    outside.write_text("keep\n")
    d = make_run(tmp_path, caps=[cap(URLS[0], "a")], pages=False)
    (tmp_path / "hashes.log").symlink_to(outside)
    seal(d, NOCFG, **Fakes().kw())
    assert outside.read_text() == "keep\n" and not (tmp_path / "hashes.log").is_symlink()
    assert (tmp_path / "hashes.log").read_text().count("a/a.wacz") == 1


def make_crawl(tmp_path, d):
    """Move each capture's crawl output into CRAWL_DIR/<stamp>/<key>/ as the crawl container leaves it."""
    crawl = tmp_path / "crawl"
    for k in [p for p in d.iterdir() if p.is_dir()]:
        coll = crawl / d.name / k.name / "collections" / k.name
        (coll / "pages").mkdir(parents=True)
        (k / f"{k.name}.wacz").rename(coll / f"{k.name}.wacz")
        (k / "pages.jsonl").rename(coll / "pages" / "pages.jsonl")
        (k / "crawl.exit").rename(crawl / d.name / k.name / "crawl.exit")
        k.rmdir()
    return crawl


def _crawl_cfg(crawl, **kw):
    return CFG.__class__(**{**CFG.__dict__, "crawl_dir": crawl, "hc_ping_url": None, **kw})


def _runs(tmp_path, **kw):
    runs = tmp_path / "runs"
    runs.mkdir()
    d = make_run(runs, caps=[cap(URLS[0], "a", wayback=False)], **kw)
    return d, make_crawl(tmp_path, d)


def test_seal_copies_from_crawl_dir_and_hashes_copy(tmp_path):
    d, crawl = _runs(tmp_path)
    src = crawl / STAMP / "a" / "collections" / "a"
    (src / "extra.bin").write_bytes(b"not copied")
    # Browsertrix lists only seeds in pages.jsonl; every other crawled page is in extraPages.jsonl
    (src / "pages" / "extraPages.jsonl").write_text(json.dumps({"url": "https://example.com/b", "text": "b"}) + "\n")
    st = seal(d, _crawl_cfg(crawl), **Fakes().kw())
    c = st["captures"][0]
    assert st["state"] == "ok", st
    assert (d / "a/a.wacz").read_bytes() == (src / "a.wacz").read_bytes() and not (d / "a/a.wacz").is_symlink()
    assert (d / "a/pages.jsonl").read_bytes() == (src / "pages" / "pages.jsonl").read_bytes()
    assert (d / "a/extraPages.jsonl").read_bytes() == (src / "pages" / "extraPages.jsonl").read_bytes()
    assert sorted(p.name for p in (d / "a").iterdir()) == [
        ".manifest.r2.json", "a.wacz", "a.wacz.ots", "a.wacz.sha256", "crawl.exit", "extraPages.jsonl", "pages.jsonl"]
    assert c["wacz"]["sha256"] == hashlib.sha256((d / "a/a.wacz").read_bytes()).hexdigest()
    assert c["crawl_exit"] == 0 and [(p["url"], p["crawled"]) for p in c["pages"]] == [
        (URLS[0], True), ("https://example.com/b", True)]


def test_seal_refuses_symlinked_wacz_in_crawl_dir(tmp_path):
    d, crawl = _runs(tmp_path)
    src = crawl / STAMP / "a" / "collections" / "a"
    secret = tmp_path / "secret.wacz"
    secret.write_bytes(b"evidence from somewhere else")
    (src / "a.wacz").unlink()
    (src / "a.wacz").symlink_to(secret)
    f = Fakes()
    st = seal(d, _crawl_cfg(crawl), **f.kw())
    assert st["state"] == "failed" and "symlink" in st["error"]
    assert not (d / "a/a.wacz").exists() and f.ots_calls == []


@pytest.mark.parametrize("link", ["a", "a/collections"])
def test_seal_refuses_symlinked_dir_in_crawl_dir(tmp_path, link):
    d, crawl = _runs(tmp_path)
    real = tmp_path / "elsewhere"
    (crawl / STAMP / link).rename(real)
    (crawl / STAMP / link).symlink_to(real)
    st = seal(d, _crawl_cfg(crawl), **Fakes().kw())
    assert st["state"] == "failed" and "symlink" in st["error"]


def test_seal_crawl_dir_from_env():
    assert SealConfig.from_env({"CRAWL_DIR": "/crawl"}).crawl_dir == Path("/crawl")
    assert SealConfig.from_env({}).crawl_dir is None


def _seal_bounded(d, cfg):
    """seal in a thread: a FIFO must make it fail, never hang."""
    import threading

    out = {}
    t = threading.Thread(target=lambda: out.update(st=seal(d, cfg, **Fakes().kw())), daemon=True)
    t.start()
    t.join(10)
    assert not t.is_alive(), "seal hung"
    return out["st"]


@pytest.mark.parametrize("name", ["a/collections/a/a.wacz", "a/crawl.exit"])
def test_seal_refuses_fifo_in_crawl_dir(tmp_path, name):
    import os

    d, crawl = _runs(tmp_path)
    (crawl / STAMP / name).unlink()
    os.mkfifo(crawl / STAMP / name)
    st = _seal_bounded(d, _crawl_cfg(crawl))
    assert st["state"] == "failed" and "regular file" in st["error"]


def test_seal_refuses_sparse_wacz(tmp_path):
    d, crawl = _runs(tmp_path)
    with (crawl / STAMP / "a/collections/a/a.wacz").open("r+b") as fh:
        fh.truncate(20 << 20)
    st = seal(d, _crawl_cfg(crawl), **Fakes().kw())
    assert st["state"] == "failed" and "sparse" in st["error"] and not (d / "a/a.wacz").exists()


def test_seal_copy_cap_and_free_space(tmp_path, monkeypatch):
    import shutil

    from sitewatch import seal as seal_mod

    d, crawl = _runs(tmp_path)
    st = seal(d, _crawl_cfg(crawl, copy_cap=100), **Fakes().kw())
    assert st["state"] == "failed" and "over 100 bytes" in st["error"]
    real = shutil.disk_usage
    monkeypatch.setattr(seal_mod.shutil, "disk_usage", lambda p: real(p)._replace(free=10**9))
    st = seal(d, _crawl_cfg(crawl), **Fakes().kw())
    assert st["state"] == "failed" and "free space" in st["error"] and not (d / "a/a.wacz").exists()


def test_copy_cap_env():
    assert SealConfig.from_env({}).copy_cap == 10 * 1000**3
    assert SealConfig.from_env({"SEAL_COPY_CAP_BYTES": "5"}).copy_cap == 5


def _retry_seal(tmp_path, side_effect, deadline=10800):
    d = make_run(tmp_path, caps=[cap(URLS[0], "a")])
    route = respx.post(SAVE).mock(side_effect=side_effect)
    respx.get(f"{SAVE}/status/spn2-1").mock(
        return_value=httpx.Response(200, json={"status": "success", "timestamp": "20260101000000", "original_url": URLS[0]})
    )
    respx.get(HC).mock(return_value=httpx.Response(200))
    now, sleeps = [0.0], []

    def sleep(s):
        sleeps.append(s)
        now[0] += s

    cfg = SealConfig(**{**CFG.__dict__, "seal_deadline_s": deadline})
    st = seal(d, cfg, **Fakes().kw(sleep=sleep, clock=lambda: now[0]))
    return st["captures"][0]["pages"][0]["wayback"], sleeps, route.call_count


@respx.mock
def test_wayback_submit_retries_refused_then_succeeds(tmp_path):
    ok = httpx.Response(200, json={"job_id": "spn2-1"})
    wb, sleeps, calls = _retry_seal(tmp_path, [httpx.ConnectError("refused"), httpx.Response(429), ok])
    assert wb["status"] == "success" and sleeps == [30, 60] and calls == 3


@respx.mock
def test_wayback_submit_gives_up_after_four_attempts(tmp_path):
    wb, sleeps, calls = _retry_seal(tmp_path, httpx.ConnectError("refused"))
    assert wb["status"] == "error" and sleeps == [30, 60, 120] and calls == 4


@respx.mock
def test_wayback_submit_retry_stops_at_deadline(tmp_path):
    wb, sleeps, calls = _retry_seal(tmp_path, httpx.ConnectError("refused"), deadline=80)
    assert wb["status"] == "error" and sleeps == [30] and calls == 2


@respx.mock
def test_wayback_submit_does_not_retry_other_errors(tmp_path):
    wb, sleeps, calls = _retry_seal(tmp_path, httpx.Response(200, json={"message": "captured 5 times today"}))
    assert wb["status"] == "error" and sleeps == [] and calls == 1


NW_URLS = ["https://example.com/a", "https://www.example.net/x", "https://example.net/", "https://example.org/"]


@respx.mock
def test_no_wayback_capture_and_host_skipped_others_submitted_state_ok(tmp_path):
    caps = [cap(u, f"k{i}") for i, u in enumerate(NW_URLS)]
    caps[0]["wayback"] = False  # not opted in
    caps[2].update(scope="host", wayback=False)  # tagged no-wayback: cd folds it into wayback=False
    d = make_run(tmp_path, caps=caps, no_wayback=["example.net"])  # its host: www. variant and other paths too
    mock_wayback()
    respx.get(HC).mock(return_value=httpx.Response(200))
    st = seal(d, CFG, **Fakes().kw())
    assert _submitted(respx.routes[0]) == ["https://example.org/"]
    assert [c["pages"][0]["wayback"]["message"] for c in st["captures"][:3]] == [
        "not opted in", "excluded (no-wayback)", "not opted in"]
    assert st["captures"][3]["pages"][0]["wayback"]["status"] == "success" and st["state"] == "ok"


@respx.mock
def test_not_opted_in_capture_does_not_block_its_host(tmp_path):
    caps = [cap("https://example.org/doc/AAA", "a"), cap("https://example.org/doc/BBB", "b", wayback=False)]
    d = make_run(tmp_path, caps=caps)
    mock_wayback()
    respx.get(HC).mock(return_value=httpx.Response(200))
    st = seal(d, CFG, **Fakes().kw())
    assert _submitted(respx.routes[0]) == ["https://example.org/doc/AAA"]
    assert st["captures"][1]["pages"][0]["wayback"]["message"] == "not opted in" and st["state"] == "ok"


@respx.mock
def test_typed_url_on_no_wayback_host_skipped(tmp_path):
    d = make_run(tmp_path, caps=[cap("https://Example.net/typed", "u-1", offsite=False), cap(URLS[1], "b")],
                 no_wayback=["www.example.net"])
    _set_manifest(d, on_demand=True)
    mock_wayback()
    respx.get(HC).mock(return_value=httpx.Response(200))
    st = seal(d, CFG, **Fakes().kw())
    assert _submitted(respx.routes[0]) == [URLS[1]] and st["on_demand"] is True
    assert st["captures"][0]["pages"][0]["wayback"]["message"] == "excluded (no-wayback)"


@respx.mock
def test_crawled_subpages_on_no_wayback_subdomain_skipped(tmp_path):
    # a host crawl that wandered onto an excluded subdomain keeps it off Wayback
    d = make_run(tmp_path, caps=[cap("https://example.org/", "a", scope="host")], no_wayback=["sub.example.org"],
                 crawled=["https://example.org", "https://sub.example.org/p", "https://example.org/q"])
    mock_wayback()
    respx.get(HC).mock(return_value=httpx.Response(200))
    st = seal(d, CFG, **Fakes().kw())
    assert _submitted(respx.routes[0]) == ["https://example.org/", "https://example.org/q"]
    assert [p["wayback"]["message"] for p in st["captures"][0]["pages"]][2] == "excluded (no-wayback)"


@respx.mock
@pytest.mark.parametrize("bad", [
    {"no_wayback": None},  # on-demand run whose target fetch failed
    {"no_wayback": "x"},
    {"no_wayback": [{"url": "https://example.net/", "scope": "host"}]},  # pre-fix format
    {"no_wayback": [1]},
    {"no_wayback": ["example.net", None]},
    "drop no_wayback",
    "wayback string",
    "drop wayback",
])
def test_unreadable_no_wayback_info_submits_nothing(tmp_path, bad):
    d = make_run(tmp_path)
    m = json.loads((d / "manifest.json").read_text())
    if bad == "drop no_wayback":
        del m["no_wayback"]
    elif bad == "wayback string":
        m["captures"][1]["wayback"] = "false"
    elif bad == "drop wayback":
        del m["captures"][1]["wayback"]
    else:
        m.update(bad)
    (d / "manifest.json").write_text(json.dumps(m))
    post = respx.post(SAVE)
    respx.get(HC).mock(return_value=httpx.Response(200))
    st = seal(d, CFG, **Fakes().kw())
    assert not post.called
    assert st["captures"][0]["pages"][0]["wayback"]["message"] == "no-wayback list unreadable"
    assert st["state"] == "partial"


@pytest.mark.parametrize(("url", "hosts", "out"), [
    ("https://example.net./page", ["example.net"], True),  # H1 trailing dot on the URL
    ("https://example.net/page", ["example.net."], True),  # ... or on the watch
    ("https://xn--bcher-kva.example/", ["bücher.example"], True),  # M1 punycode vs Unicode
    ("https://bücher.example/", ["xn--bcher-kva.example"], True),
    ("https://BLOG.example.net/x", ["example.net"], True),  # M3 subdomains
    ("https://www2.example.net/", ["www.example.net"], True),  # www. stripped from the rule
    ("https://example.net/", ["www.example.net"], True),
    ("https://user@example.net:8443/Private?x=1", ["example.net"], True),  # M2 any path, port, userinfo
    ("https://ex%61mple.net/", ["example.net"], True),
    ("https://badexample.net/", ["example.net"], False),  # label boundary
    ("https://example.net.evil.org/", ["example.net"], False),
    ("https://example.org/", ["example.net"], False),
    ("https://example.org/", ["a" * 64 + ".example.com"], True),  # rule that cannot be encoded: fail closed
    ("https://" + "a" * 64 + ".example.org/", ["example.net"], True),  # URL that cannot be encoded
    ("https://[::1/", ["example.net"], True),  # unparseable
    ("https://example.org/", [""], True),
])
def test_excluded_matches_whole_hosts(url, hosts, out):
    from sitewatch.seal import _excluded

    assert _excluded(url, hosts) is out


def test_excluded_covers_idna2008_form_of_excluded_host():
    from sitewatch.seal import _excluded

    hosts = ["straße.example"]  # IDNA2003 maps to strasse.example; browsers and Wayback use xn--strae-oqa.example
    assert _excluded("https://xn--strae-oqa.example/p", hosts)
    assert _excluded("https://strasse.example/p", hosts)
    assert _excluded("https://www.straße.example/", hosts)
    assert not _excluded("https://example.org/", hosts)
