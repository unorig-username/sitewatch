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
WACZ = f"{STAMP}.wacz"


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


def make_run(tmp_path, wacz=True, pages=True, empty=False, crawled=("https://example.com/a", "https://example.org"), urls=URLS):
    d = tmp_path / STAMP
    c = d / "collections" / STAMP
    (c / "pages").mkdir(parents=True, exist_ok=True)
    (d / "urls.txt").write_text("" if empty else "".join(u + "\n" for u in urls))
    targets = [{"url": u, "scope": "page", "uuid": None, "title": "", "wayback": True} for u in urls]
    (d / "manifest.json").write_text(json.dumps({"stamp": STAMP, "on_demand": False, "targets": targets, "no_wayback": []}))
    if empty:
        (d / "EMPTY").write_text("")
    if wacz:
        (c / WACZ).write_bytes(b"PK fake wacz bytes" * 100)
        (d / "crawl.exit").write_text("0\n")
    if pages:
        lines = [{"format": "json-pages-1.0"}, *({"url": u} for u in crawled)]
        (c / "pages" / "pages.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines) + "{not json\n")
    return d


def mock_wayback(ts="20260101000000"):
    respx.post(SAVE).mock(return_value=httpx.Response(200, json={"job_id": "spn2-1"}))
    respx.get(f"{SAVE}/status/spn2-1").mock(
        return_value=httpx.Response(200, json={"status": "success", "timestamp": ts, "original_url": "https://example.com/a"})
    )


@respx.mock
def test_seal_happy_path(tmp_path):
    d = make_run(tmp_path)
    mock_wayback()
    hc = respx.get(HC).mock(return_value=httpx.Response(200))
    f = Fakes()
    st = seal(d, CFG, **f.kw())

    wacz = d / "collections" / STAMP / WACZ
    sha = hashlib.sha256(wacz.read_bytes()).hexdigest()
    assert st["state"] == "ok" and st["error"] is None
    assert st["wacz"]["sha256"] == sha and st["wacz"]["bytes"] == wacz.stat().st_size
    assert st["wacz"]["ots"] == f"{WACZ}.ots" and st["wacz"]["ots_state"] == "pending"
    assert st["wacz"]["ots_r2"] == "uploaded" and st["wacz"]["restamped"] is False and st["wacz_changed"] is False
    assert f.keys == [P + WACZ, P + f"{WACZ}.sha256", P + f"{WACZ}.ots", P + "manifest.json", P + "status.json"]
    assert f.r2.store[P + WACZ]["sha256"] == sha
    assert st["r2"]["ok"] is True and st["r2"]["error"] is None
    assert set(st["r2"]["files"].values()) == {"uploaded"}
    assert [(x["url"], x["crawled"], x["wayback"]["status"], x["wayback"]["existing"]) for x in st["pages"]] == [
        (URLS[0], True, "success", False),
        (URLS[1], True, "success", False),
    ]
    assert st["pages"][0]["wayback"]["url"].startswith("https://web.archive.org/web/20260101000000/")
    assert json.loads((d / "status.json").read_text()) == st
    assert st["notify"] == {"apprise": "not needed", "heartbeat": "ok sent"}
    assert (d / f"collections/{STAMP}/{WACZ}.sha256").read_text() == f"{sha}  {WACZ}\n"
    log = (tmp_path / "hashes.log").read_text().splitlines()
    assert len(log) == 1 and log[0].startswith(f"{sha}  {STAMP}/{WACZ}  ")
    assert hc.calls.last.request.url == HC and not f.alerts


@respx.mock
def test_reseal_same_wacz_keeps_proof_and_is_ok(tmp_path):
    d = make_run(tmp_path)
    mock_wayback()
    respx.get(HC).mock(return_value=httpx.Response(200))
    f = Fakes()
    seal(d, CFG, **f.kw())
    proof = (d / f"collections/{STAMP}/{WACZ}.ots").read_bytes()
    st = seal(d, CFG, **f.kw())
    assert st["state"] == "ok" and [c[0] for c in f.ots_calls] == ["stamp"]  # own stamp not upgraded
    assert (d / f"collections/{STAMP}/{WACZ}.ots").read_bytes() == proof
    assert len((tmp_path / "hashes.log").read_text().splitlines()) == 1
    assert {k: v for k, v in st["r2"]["files"].items() if k != "status"} == dict.fromkeys(
        [WACZ, f"{WACZ}.sha256", f"{WACZ}.ots", "manifest.json"], "exists"
    )
    assert f.keys[-1].startswith(P + "status-") and P + "status.json" in f.keys


@respx.mock
def test_reseal_changed_wacz_restamps_and_flags(tmp_path):
    d = make_run(tmp_path)
    mock_wayback()
    respx.get(HC).mock(return_value=httpx.Response(200))
    f = Fakes()
    seal(d, CFG, **f.kw())
    (d / f"collections/{STAMP}/{WACZ}").write_bytes(b"different bytes")
    st = seal(d, CFG, **f.kw())
    coll = d / f"collections/{STAMP}"
    assert st["wacz"]["restamped"] is True and st["wacz_changed"] is True and st["state"] == "partial"
    assert [c[0] for c in f.ots_calls if c[0] == "stamp"] == ["stamp", "stamp"]
    assert len(list(coll.glob(f"{WACZ}.ots.superseded-*"))) == 1
    assert len(list(coll.glob(f"{WACZ}.sha256.superseded-*"))) == 1
    assert len((tmp_path / "hashes.log").read_text().splitlines()) == 2
    assert st["r2"]["files"][WACZ] == "error" and "different content" in st["r2"]["error"]
    assert st["r2"]["files"]["manifest.json"] == "exists" and st["r2"]["ok"] is False
    assert f.keys[-1].startswith(P + "status-") and st["status_upload"] == "uploaded"


@respx.mock
def test_seal_wayback_error_does_not_block_upload(tmp_path):
    d = make_run(tmp_path, crawled=URLS[:1])
    respx.post(SAVE).mock(side_effect=[*[httpx.Response(429, text="busy")] * 4, httpx.Response(200, text="<html>")])
    respx.get(HC).mock(return_value=httpx.Response(200))
    f = Fakes()
    st = seal(d, CFG, **f.kw())
    assert st["state"] == "partial" and st["r2"]["ok"] is True
    assert len(f.keys) == 5 and f.keys[-1].endswith("status.json")
    assert [x["wayback"]["status"] for x in st["pages"]] == ["error", "error"]
    assert [x["crawled"] for x in st["pages"]] == [True, False]
    assert "429" in st["pages"][0]["wayback"]["message"]
    assert "non-JSON" in st["pages"][1]["wayback"]["message"]
    assert "sk" not in json.dumps(st["pages"])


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
    w0, w1 = (p["wayback"] for p in st["pages"])
    assert w0 == {
        "status": "success",
        "url": "https://web.archive.org/web/20251231000000/https://example.com/a",
        "message": "The same snapshot had been made 5 hours ago.",
        "existing": True,
    }
    assert w1["existing"] is True and w1["url"].startswith("https://web.archive.org/web/20251231120000/")
    assert st["state"] == "ok"


@respx.mock
def test_status_written_after_each_page_and_time_budget(tmp_path):
    d = make_run(tmp_path, urls=[*URLS, "https://example.com/c"])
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
    assert seen_during_second[0]["state"] == "sealing" and len(seen_during_second[0]["pages"]) == 1
    assert seen_during_second[0]["r2"]["ok"] is True
    assert [p["wayback"]["status"] for p in st["pages"]] == ["success", "success", "skipped"]
    assert st["pages"][2]["wayback"]["message"] == "time budget" and st["state"] == "partial"


@respx.mock
def test_userinfo_urls_never_sent_and_redacted(tmp_path):
    d = make_run(tmp_path, pages=False, urls=["https://user:pw@example.com/x"])
    respx.get(HC).mock(return_value=httpx.Response(200))
    post = respx.post(SAVE)
    f = Fakes()
    st = seal(d, CFG, **f.kw())
    assert not post.called
    assert st["pages"][0]["url"] == "https://***@example.com/x"
    assert st["pages"][0]["wayback"]["message"] == "credentials in URL" and st["state"] == "partial"
    assert b"pw" not in f.r2.bodies[P + "manifest.json"] and b"pw" not in (d / "status.json").read_bytes()


@respx.mock
def test_r2_error_text_is_sanitized(tmp_path):
    d = make_run(tmp_path, pages=False)
    mock_wayback()
    respx.get(HC).mock(return_value=httpx.Response(200))
    f = Fakes(r2=FakeR2(fail_on=".sha256"))
    st = seal(d, CFG, **f.kw())
    err = st["r2"]["error"]
    assert err.startswith("RuntimeError: PUT https://<r2>/b/") and len(err) <= 200
    assert ACCT not in err and "\n" not in err and "cloudflarestorage" not in err
    assert st["r2"]["files"] == {WACZ: "uploaded", f"{WACZ}.sha256": "error", f"{WACZ}.ots": "uploaded", "manifest.json": "uploaded"}
    assert st["state"] == "partial"


@respx.mock
def test_seal_missing_wacz_fails_loudly(tmp_path):
    d = make_run(tmp_path, wacz=False)
    (d / "crawl.exit").write_text("17\n")
    fail = respx.get(HC + "/fail").mock(return_value=httpx.Response(200))
    f = Fakes()
    st = seal(d, CFG, **f.kw())
    assert st["state"] == "failed" and "WACZ" in st["error"] and "17" in st["error"]
    assert fail.called and len(f.alerts) == 1 and STAMP in f.alerts[0][0]
    assert f.keys == [P + "status.json"] and f.ots_calls == [] and st["status_upload"] == "uploaded"
    assert json.loads(f.r2.bodies[P + "status.json"])["notify"] == {"apprise": "sent", "heartbeat": "fail sent"}
    assert st["notify"] == {"apprise": "sent", "heartbeat": "fail sent"}
    assert json.loads((d / "status.json").read_text())["state"] == "failed"


@respx.mock
def test_symlinks_refused(tmp_path):
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"secret")
    d = make_run(tmp_path, wacz=False)
    (d / "collections" / STAMP / WACZ).symlink_to(outside)
    (d / "status.json").symlink_to(outside)
    respx.get(HC + "/fail").mock(return_value=httpx.Response(200))
    f = Fakes()
    st = seal(d, CFG, **f.kw())
    assert st["state"] == "failed" and "symlink" in st["error"] and f.ots_calls == [] and f.keys == [P + "status.json"]
    assert outside.read_bytes() == b"secret" and not (d / "status.json").is_symlink()


def test_seal_cli_exit_code(tmp_path, monkeypatch):
    make_run(tmp_path, wacz=False)
    for k in ("IA_ACCESS", "R2_ACCOUNT_ID", "HC_PING_URL", "APPRISE_URL"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("RUN_STAMP", STAMP)
    with pytest.raises(SystemExit) as e:
        main(["seal", "--runs-dir", str(tmp_path)])
    assert e.value.code == 1


@respx.mock
def test_seal_empty_marker(tmp_path):
    d = make_run(tmp_path, wacz=False, pages=False, empty=True)
    hc = respx.get(HC).mock(return_value=httpx.Response(200))
    f = Fakes()
    st = seal(d, CFG, **f.kw())
    assert st["state"] == "empty" and st["pages"] == [] and st["wacz"] is None
    assert hc.called and f.keys == [] and f.ots_calls == [] and not f.alerts


def test_seal_unconfigured_is_partial(tmp_path):
    d = make_run(tmp_path, pages=False)
    f = Fakes()
    st = seal(d, SealConfig.from_env({}), **f.kw())
    assert st["state"] == "partial" and st["error"] is None
    assert st["r2"]["ok"] is False and st["r2"]["error"] == "not configured" and f.keys == []
    assert all(x["crawled"] and x["wayback"]["status"] == "skipped" for x in st["pages"])
    assert st["wacz"]["ots_state"] == "pending" and st["wacz"]["ots_r2"] == "pending"
    assert st["notify"] == {"apprise": "not needed", "heartbeat": "not configured"}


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


def test_upgrade_stamps(tmp_path):
    old = make_run(tmp_path, pages=False)
    f = Fakes()
    seal(old, SealConfig.from_env({}), **f.kw())
    f2 = Fakes(upgrade_out="Success! Timestamp complete", r2=FakeR2(fail_on=".complete"))
    assert upgrade_stamps(tmp_path, ots=f2.ots, r2=f2.r2) == 1
    assert f2.ots_calls == [["upgrade", str(old / f"collections/{STAMP}/{WACZ}.ots")]]
    w = json.loads((old / "status.json").read_text())["wacz"]
    assert (w["ots_state"], w["ots_r2"]) == ("complete", "pending")  # upload failed, retried next run

    f2.r2.fail_on = None
    assert upgrade_stamps(tmp_path, ots=f2.ots, r2=f2.r2) == 0 and len(f2.ots_calls) == 1
    assert f2.keys[0] == P + "status.json" and f2.keys[1] == P + f"{WACZ}.ots.complete"
    assert f2.keys[2].startswith(P + "status-")  # bucket lock: later snapshots get new keys
    assert json.loads((old / "status.json").read_text())["wacz"]["ots_r2"] == "uploaded"
    assert upgrade_stamps(tmp_path, ots=f2.ots, r2=f2.r2) == 0 and len(f2.keys) == 3


def test_upgrade_stamps_rejects_unsafe_names_and_budget(tmp_path):
    old = make_run(tmp_path, pages=False)
    seal(old, SealConfig.from_env({}), **Fakes().kw())
    st = json.loads((old / "status.json").read_text())
    st["wacz"]["ots"] = "../../x.ots"
    (old / "status.json").write_text(json.dumps(st))
    f = Fakes(upgrade_out="Success! Timestamp complete")
    assert upgrade_stamps(tmp_path, ots=f.ots) == 0 and f.ots_calls == []
    t = iter([0, 1000])
    assert upgrade_stamps(tmp_path, ots=f.ots, budget_s=10, clock=lambda: next(t)) == 0 and f.ots_calls == []


@respx.mock
def test_failed_status_upload_keeps_failed_state(tmp_path):
    d = make_run(tmp_path, wacz=False)
    respx.get(HC + "/fail").mock(return_value=httpx.Response(200))
    st = seal(d, CFG, **Fakes(r2=FakeR2(fail_on="status.json")).kw())
    assert st["state"] == "failed" and st["status_upload"].startswith("error: RuntimeError")


def test_restamped_when_sidecar_missing_but_ots_exists(tmp_path):
    d = make_run(tmp_path, pages=False)
    (d / f"collections/{STAMP}/{WACZ}.ots").write_bytes(b"stray proof")
    st = seal(d, SealConfig.from_env({}), **Fakes().kw())
    assert st["wacz"]["restamped"] is True
    assert len(list((d / f"collections/{STAMP}").glob(f"{WACZ}.ots.superseded-*"))) == 1


def test_hashes_log_symlink_is_replaced(tmp_path):
    outside = tmp_path.parent / f"{tmp_path.name}-outside.log"
    outside.write_text("keep\n")
    d = make_run(tmp_path, pages=False)
    (tmp_path / "hashes.log").symlink_to(outside)
    seal(d, SealConfig.from_env({}), **Fakes().kw())
    assert outside.read_text() == "keep\n" and not (tmp_path / "hashes.log").is_symlink()
    assert (tmp_path / "hashes.log").read_text().count(WACZ) == 1


def test_upgrade_stamps_retries_failed_stamp(tmp_path):
    d = make_run(tmp_path, pages=False)
    f = Fakes()
    st = seal(d, SealConfig.from_env({}), **f.kw(ots=lambda args: (1, "calendar down")))
    assert st["wacz"]["ots_state"] == "error" and st["wacz"]["ots"] is None
    assert upgrade_stamps(tmp_path, ots=f.ots, r2=f.r2) == 0
    w = json.loads((d / "status.json").read_text())["wacz"]
    assert (w["ots"], w["ots_state"], w["ots_r2"]) == (f"{WACZ}.ots", "pending", "uploaded")
    assert f.ots_calls[0][0] == "stamp" and f.keys == [P + f"{WACZ}.ots", P + "status.json"]


def make_crawl(tmp_path, d):
    """Move the crawl output of a make_run() run into a separate CRAWL_DIR, as the crawl container leaves it."""
    import shutil

    crawl = tmp_path / "crawl"
    (crawl / STAMP).mkdir(parents=True)
    shutil.move(d / "collections", crawl / STAMP / "collections")
    shutil.move(d / "crawl.exit", crawl / STAMP / "crawl.exit")
    return crawl


@respx.mock
def test_seal_copies_from_crawl_dir_and_hashes_copy(tmp_path):
    runs = tmp_path / "runs"
    runs.mkdir()
    d = make_run(runs)
    crawl = make_crawl(tmp_path, d)
    src = crawl / STAMP / "collections" / STAMP
    (src / "extra.bin").write_bytes(b"not copied")
    (src / "pages" / "extraPages.jsonl").write_text("{}\n")
    mock_wayback()
    respx.get(HC).mock(return_value=httpx.Response(200))
    f = Fakes()
    st = seal(d, CFG.__class__(**{**CFG.__dict__, "crawl_dir": crawl}), **f.kw())

    dst = d / "collections" / STAMP
    assert st["state"] == "ok", st["error"]
    assert (dst / WACZ).read_bytes() == (src / WACZ).read_bytes() and not (dst / WACZ).is_symlink()
    assert (dst / "pages" / "pages.jsonl").read_bytes() == (src / "pages" / "pages.jsonl").read_bytes()
    assert not (dst / "extra.bin").exists() and not (dst / "pages" / "extraPages.jsonl").exists()
    assert st["wacz"]["sha256"] == hashlib.sha256((dst / WACZ).read_bytes()).hexdigest()
    assert st["crawl_exit"] == 0 and (d / "crawl.exit").read_text().strip() == "0"
    assert all(p["crawled"] for p in st["pages"])


def test_seal_refuses_symlinked_wacz_in_crawl_dir(tmp_path):
    runs = tmp_path / "runs"
    runs.mkdir()
    d = make_run(runs)
    crawl = make_crawl(tmp_path, d)
    src = crawl / STAMP / "collections" / STAMP
    secret = tmp_path / "secret.wacz"
    secret.write_bytes(b"evidence from somewhere else")
    (src / WACZ).unlink()
    (src / WACZ).symlink_to(secret)
    f = Fakes()
    st = seal(d, CFG.__class__(**{**CFG.__dict__, "crawl_dir": crawl, "hc_ping_url": None}), **f.kw())
    assert st["state"] == "failed" and "symlink" in st["error"]
    assert not (d / "collections" / STAMP / WACZ).exists() and f.ots_calls == []


def test_seal_refuses_symlinked_dir_in_crawl_dir(tmp_path):
    runs = tmp_path / "runs"
    runs.mkdir()
    d = make_run(runs)
    crawl = make_crawl(tmp_path, d)
    real = tmp_path / "elsewhere"
    (crawl / STAMP / "collections").rename(real)
    (crawl / STAMP / "collections").symlink_to(real)
    st = seal(d, CFG.__class__(**{**CFG.__dict__, "crawl_dir": crawl, "hc_ping_url": None}), **Fakes().kw())
    assert st["state"] == "failed" and "symlink" in st["error"]


def test_seal_crawl_dir_from_env():
    assert SealConfig.from_env({"CRAWL_DIR": "/crawl"}).crawl_dir == Path("/crawl")
    assert SealConfig.from_env({}).crawl_dir is None


def _crawl_cfg(crawl, **kw):
    return CFG.__class__(**{**CFG.__dict__, "crawl_dir": crawl, "hc_ping_url": None, **kw})


def _seal_bounded(d, cfg):
    """seal in a thread: a FIFO must make it fail, never hang."""
    import threading

    out = {}
    t = threading.Thread(target=lambda: out.update(st=seal(d, cfg, **Fakes().kw())), daemon=True)
    t.start()
    t.join(10)
    assert not t.is_alive(), "seal hung"
    return out["st"]


@pytest.mark.parametrize("name", [f"collections/{STAMP}/{WACZ}", "crawl.exit"])
def test_seal_refuses_fifo_in_crawl_dir(tmp_path, name):
    import os

    runs = tmp_path / "runs"
    runs.mkdir()
    d = make_run(runs)
    crawl = make_crawl(tmp_path, d)
    (crawl / STAMP / name).unlink()
    os.mkfifo(crawl / STAMP / name)
    st = _seal_bounded(d, _crawl_cfg(crawl))
    assert st["state"] == "failed" and "regular file" in st["error"]


def test_seal_refuses_sparse_wacz(tmp_path):
    runs = tmp_path / "runs"
    runs.mkdir()
    d = make_run(runs)
    crawl = make_crawl(tmp_path, d)
    with (crawl / STAMP / "collections" / STAMP / WACZ).open("r+b") as fh:
        fh.truncate(20 << 20)
    st = seal(d, _crawl_cfg(crawl), **Fakes().kw())
    assert st["state"] == "failed" and "sparse" in st["error"]
    assert not (d / "collections" / STAMP / WACZ).exists()


def test_seal_copy_cap_and_free_space(tmp_path, monkeypatch):
    import shutil

    from sitewatch import seal as seal_mod

    runs = tmp_path / "runs"
    runs.mkdir()
    d = make_run(runs)
    crawl = make_crawl(tmp_path, d)
    st = seal(d, _crawl_cfg(crawl, copy_cap=100), **Fakes().kw())
    assert st["state"] == "failed" and "over 100 bytes" in st["error"]
    real = shutil.disk_usage
    monkeypatch.setattr(seal_mod.shutil, "disk_usage", lambda p: real(p)._replace(free=10**9))
    st = seal(d, _crawl_cfg(crawl), **Fakes().kw())
    assert st["state"] == "failed" and "free space" in st["error"]
    assert not (d / "collections" / STAMP / WACZ).exists()


def test_copy_cap_env():
    assert SealConfig.from_env({}).copy_cap == 10 * 1000**3
    assert SealConfig.from_env({"SEAL_COPY_CAP_BYTES": "5"}).copy_cap == 5


def _prior(tmp_path, stamp, urls=URLS, last_changed=None, on_demand=False):
    """A sealed run with its own stamp, uploaded to R2 unless r2 is None."""
    global STAMP, P, WACZ
    old = (STAMP, P, WACZ)
    STAMP, P, WACZ = stamp, f"runs/{stamp}/", f"{stamp}.wacz"
    try:
        d = make_run(tmp_path, urls=urls)
        m = json.loads((d / "manifest.json").read_text())
        m["on_demand"] = on_demand
        for t in m["targets"]:
            t["last_changed"] = last_changed
        (d / "manifest.json").write_text(json.dumps(m))
        return d
    finally:
        STAMP, P, WACZ = old


def _run_with(tmp_path, prior_stamp="20251231T000000Z", last_changed=None, on_demand=False, urls=URLS, prior_r2=None):
    """Seal a prior run (R2 baseline), then the current one with the given change info."""
    f = Fakes(r2=prior_r2)
    seal(_prior(tmp_path, prior_stamp), CFG, **f.kw())
    d = make_run(tmp_path, urls=urls)
    m = json.loads((d / "manifest.json").read_text())
    m["on_demand"] = on_demand
    for t in m["targets"]:
        t["last_changed"] = last_changed
    (d / "manifest.json").write_text(json.dumps(m))
    return d, f


OLD = 1767052800  # 2025-12-30 UTC, before the prior run


@respx.mock
def test_r2_baseline_uploads_first_run(tmp_path):
    mock_wayback()
    st = seal(make_run(tmp_path), CFG, **Fakes().kw())
    assert st["r2_reason"] == "baseline" and st["r2"]["ok"] and not st["r2"].get("skipped")


@respx.mock
def test_r2_skipped_when_no_change(tmp_path):
    mock_wayback()
    old = int(__import__("datetime").datetime(2025, 12, 30, tzinfo=__import__("datetime").UTC).timestamp())
    d, f = _run_with(tmp_path, last_changed=old)
    n = len(f.keys)
    st = seal(d, CFG, **f.kw())
    assert st["r2_reason"] == "no change since 20251231T000000Z"
    assert st["r2"]["skipped"] is True and st["r2"]["ok"] is True and st["wacz"]["ots_r2"] == "skipped"
    assert len(f.keys) == n and st["state"] == "ok" and "status_upload" not in st
    assert (d / f"collections/{STAMP}/{WACZ}").is_file()


@respx.mock
def test_r2_uploaded_when_target_changed(tmp_path):
    mock_wayback()
    d, f = _run_with(tmp_path, last_changed=int(__import__("datetime").datetime(2025, 12, 31, 5, tzinfo=__import__("datetime").UTC).timestamp()))
    st = seal(d, CFG, **f.kw())
    assert st["r2_reason"] == "changed: 2 target(s)" and P + WACZ in f.keys


@respx.mock
def test_r2_uploaded_when_target_is_new(tmp_path):
    mock_wayback()
    d, f = _run_with(tmp_path, last_changed=OLD, urls=[*URLS, "https://example.com/new"])
    st = seal(d, CFG, **f.kw())
    assert st["r2_reason"] == "changed: 1 target(s)" and P + WACZ in f.keys


@respx.mock
def test_r2_uploaded_on_demand(tmp_path):
    mock_wayback()
    d, f = _run_with(tmp_path, on_demand=True)
    st = seal(d, CFG, **f.kw())
    assert st["r2_reason"] == "on demand" and P + WACZ in f.keys


@respx.mock
def test_r2_failed_prior_upload_does_not_count(tmp_path):
    mock_wayback()
    d, f = _run_with(tmp_path, prior_r2=FakeR2(fail_on=".wacz"))
    st = seal(d, CFG, **{**f.kw(), "r2": FakeR2()})
    assert st["r2_reason"] == "baseline" and st["r2"]["ok"]


@respx.mock
def test_r2_skipped_run_does_not_become_baseline_and_upgrade_skips_it(tmp_path):
    mock_wayback()
    old = int(__import__("datetime").datetime(2025, 12, 30, tzinfo=__import__("datetime").UTC).timestamp())
    d, f = _run_with(tmp_path, last_changed=old)
    seal(d, CFG, **f.kw())
    keys = list(f.keys)
    f2 = Fakes(upgrade_out="Success! Timestamp complete", r2=f.r2)
    assert upgrade_stamps(tmp_path, ots=f2.ots, r2=f2.r2, skip="20251231T000000Z") == 1
    assert f.keys == keys  # nothing for the skipped run went to R2
    w = json.loads((d / "status.json").read_text())["wacz"]
    assert (w["ots_state"], w["ots_r2"]) == ("complete", "skipped")
    assert upgrade_stamps(tmp_path, ots=f2.ots, r2=f2.r2, skip="20251231T000000Z") == 0


@respx.mock
def test_r2_partial_prior_is_not_a_baseline(tmp_path):
    mock_wayback()
    f = Fakes()
    prior = _prior(tmp_path, "20251231T000000Z")
    seal(prior, CFG, **f.kw())
    st0 = json.loads((prior / "status.json").read_text())
    st0["pages"][0]["crawled"] = False
    (prior / "status.json").write_text(json.dumps(st0))
    d = make_run(tmp_path)
    m = json.loads((d / "manifest.json").read_text())
    for t in m["targets"]:
        t["last_changed"] = OLD
    (d / "manifest.json").write_text(json.dumps(m))
    assert seal(d, CFG, **f.kw())["r2_reason"] == "baseline"


@respx.mock
def test_r2_null_last_changed_counts_as_changed(tmp_path):
    mock_wayback()
    d, f = _run_with(tmp_path, last_changed=None)
    assert seal(d, CFG, **f.kw())["r2_reason"] == "changed: 2 target(s)"


@respx.mock
def test_r2_scope_change_counts_as_new(tmp_path):
    mock_wayback()
    d, f = _run_with(tmp_path, last_changed=OLD)
    m = json.loads((d / "manifest.json").read_text())
    m["targets"][0]["scope"] = "host"
    (d / "manifest.json").write_text(json.dumps(m))
    assert seal(d, CFG, **f.kw())["r2_reason"] == "changed: 1 target(s)"


@respx.mock
def test_r2_a_uploaded_b_failed_c_uploads(tmp_path):
    mock_wayback()
    fa = Fakes()
    seal(_prior(tmp_path, "20251230T000000Z"), CFG, **fa.kw())
    b = _prior(tmp_path, "20251231T000000Z", last_changed=1767225600)  # 2025-12-31 UTC, after A
    seal(b, CFG, **{**fa.kw(), "r2": FakeR2(fail_on=".wacz")})
    c = make_run(tmp_path)
    m = json.loads((c / "manifest.json").read_text())
    for t in m["targets"]:
        t["last_changed"] = 1767225600
    (c / "manifest.json").write_text(json.dumps(m))
    assert seal(c, CFG, **fa.kw())["r2_reason"] == "changed: 2 target(s)"


@respx.mock
def test_r2_decision_error_uploads_anyway(tmp_path, monkeypatch):
    mock_wayback()
    import sitewatch.seal as sm

    def boom(*a):
        raise RuntimeError("x")

    monkeypatch.setattr(sm, "_r2_decision", boom)
    f = Fakes()
    st = seal(make_run(tmp_path), CFG, **f.kw())
    assert st["r2_reason"] == "decision error: RuntimeError" and P + WACZ in f.keys and st["state"] == "ok"


@respx.mock
def test_r2_prior_manifest_symlink_means_new(tmp_path):
    mock_wayback()
    d, f = _run_with(tmp_path, last_changed=OLD)
    pm = tmp_path / "20251231T000000Z" / "manifest.json"
    real = tmp_path / "real.json"
    real.write_text(pm.read_text())
    pm.unlink()
    pm.symlink_to(real)
    assert seal(d, CFG, **f.kw())["r2_reason"] == "changed: 2 target(s)"


@respx.mock
def test_r2_wayback_error_prior_is_still_a_baseline(tmp_path):
    respx.post(SAVE).mock(return_value=httpx.Response(500))
    f = Fakes()
    prior = _prior(tmp_path, "20251231T000000Z")
    pst = seal(prior, CFG, **f.kw())
    assert pst["state"] == "partial" and pst["r2"]["ok"] and pst["crawl_exit"] == 0
    d = make_run(tmp_path)
    m = json.loads((d / "manifest.json").read_text())
    for t in m["targets"]:
        t["last_changed"] = OLD
    (d / "manifest.json").write_text(json.dumps(m))
    assert seal(d, CFG, **f.kw())["r2_reason"] == "no change since 20251231T000000Z"


@respx.mock
def test_r2_interrupted_prior_is_not_a_baseline(tmp_path):
    mock_wayback()
    f = Fakes()
    prior = _prior(tmp_path, "20251231T000000Z")
    seal(prior, CFG, **f.kw())
    st0 = json.loads((prior / "status.json").read_text())
    st0["state"], st0["pages"] = "sealing", st0["pages"][:1]
    (prior / "status.json").write_text(json.dumps(st0))
    d = make_run(tmp_path)
    m = json.loads((d / "manifest.json").read_text())
    for t in m["targets"]:
        t["last_changed"] = OLD
    (d / "manifest.json").write_text(json.dumps(m))
    assert seal(d, CFG, **f.kw())["r2_reason"] == "baseline"


def _retry_seal(tmp_path, side_effect, deadline=10800):
    d = make_run(tmp_path, crawled=URLS[:1], urls=URLS[:1])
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
    return st["pages"][0]["wayback"], sleeps, route.call_count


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


def _set_manifest(d, **changes):
    m = json.loads((d / "manifest.json").read_text())
    m.update(changes)
    (d / "manifest.json").write_text(json.dumps(m))
    return m


def _submitted(route):
    from urllib.parse import parse_qs

    return [parse_qs(c.request.content.decode())["url"][0] for c in route.calls]


NW_URLS = ["https://example.com/a", "https://www.example.net/x", "https://example.net/", "https://example.org/"]


@respx.mock
def test_no_wayback_target_and_host_skipped_others_submitted_state_ok(tmp_path):
    d = make_run(tmp_path, crawled=NW_URLS, urls=NW_URLS)
    m = json.loads((d / "manifest.json").read_text())
    m["targets"][0]["wayback"] = False  # page scope: still its whole host
    m["targets"][2].update(scope="host", wayback=False)  # host scope: www. variant and other paths too
    _set_manifest(d, targets=m["targets"])
    mock_wayback()
    respx.get(HC).mock(return_value=httpx.Response(200))
    st = seal(d, CFG, **Fakes().kw())
    assert _submitted(respx.routes[0]) == ["https://example.org/"]
    assert [p["wayback"]["message"] for p in st["pages"][:3]] == ["excluded (no-wayback)"] * 3
    assert all(p["wayback"]["status"] == "skipped" and p["wayback"]["url"] is None for p in st["pages"][:3])
    assert st["pages"][3]["wayback"]["status"] == "success"
    assert st["state"] == "ok"


@respx.mock
def test_on_demand_typed_url_on_no_wayback_host_skipped(tmp_path):
    d = make_run(tmp_path, crawled=["https://Example.net/typed", "https://example.org"],
                 urls=["https://Example.net/typed", "https://example.org/"])
    _set_manifest(d, on_demand=True, no_wayback=["www.example.net"])
    mock_wayback()
    respx.get(HC).mock(return_value=httpx.Response(200))
    st = seal(d, CFG, **Fakes().kw())
    assert _submitted(respx.routes[0]) == ["https://example.org/"]
    assert st["pages"][0]["wayback"]["message"] == "excluded (no-wayback)"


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
        m["targets"][1]["wayback"] = "false"
    elif bad == "drop wayback":
        del m["targets"][1]["wayback"]
    else:
        m.update(bad)
    (d / "manifest.json").write_text(json.dumps(m))
    post = respx.post(SAVE)
    respx.get(HC).mock(return_value=httpx.Response(200))
    st = seal(d, CFG, **Fakes().kw())
    assert not post.called
    assert {p["wayback"]["message"] for p in st["pages"]} == {"no-wayback list unreadable"}
    assert st["state"] == "partial"


@respx.mock
@pytest.mark.parametrize("content", [None, "{not json", "[]"])
def test_missing_or_malformed_manifest_submits_nothing(tmp_path, content):
    d = make_run(tmp_path)
    if content is None:
        (d / "manifest.json").unlink()
    else:
        (d / "manifest.json").write_text(content)
    post = respx.post(SAVE)
    respx.get(HC).mock(return_value=httpx.Response(200))
    st = seal(d, CFG, **Fakes().kw())
    assert not post.called and st["state"] == "failed"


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


@respx.mock
def test_scheduled_no_wayback_only_watch_host_skipped(tmp_path):
    # H2: a watch tagged no-wayback but not archive/archive-site still keeps its host off Wayback
    urls = ["https://sub.example.net/page", "https://example.org/"]
    d = make_run(tmp_path, crawled=urls, urls=urls)
    _set_manifest(d, no_wayback=["example.net"])
    mock_wayback()
    respx.get(HC).mock(return_value=httpx.Response(200))
    st = seal(d, CFG, **Fakes().kw())
    assert _submitted(respx.routes[0]) == ["https://example.org/"]
    assert st["pages"][0]["wayback"]["message"] == "excluded (no-wayback)" and st["state"] == "ok"


def test_excluded_covers_idna2008_form_of_excluded_host():
    from sitewatch.seal import _excluded

    hosts = ["straße.example"]  # IDNA2003 maps to strasse.example; browsers and Wayback use xn--strae-oqa.example
    assert _excluded("https://xn--strae-oqa.example/p", hosts)
    assert _excluded("https://strasse.example/p", hosts)
    assert _excluded("https://www.straße.example/", hosts)
    assert not _excluded("https://example.org/", hosts)
