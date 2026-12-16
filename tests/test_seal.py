import hashlib
import json
from pathlib import Path

import httpx
import pytest
import respx

from sitewatch.cli import main
from sitewatch.seal import SealConfig, seal, upgrade_stamps

STAMP = "20260101T000000Z"
URLS = ["https://example.com/a", "https://example.org/"]  # pages.jsonl holds example.org without the slash
HC = "https://hc.example.org/ping/abc"
SAVE = "https://web.archive.org/save"
CFG = SealConfig(
    ia_access="ak",
    ia_secret="sk",
    r2_account_id="acct",
    r2_access_key="rk",
    r2_secret_key="rs",
    hc_ping_url=HC,
    apprise_url="json://localhost",
)


class Fakes:
    def __init__(self, upgrade_out="Pending confirmation in Bitcoin blockchain"):
        self.keys: list[str] = []
        self.ots_calls: list[list[str]] = []
        self.alerts: list[tuple[str, str]] = []
        self.upgrade_out = upgrade_out

    def upload(self, path, key):
        assert path.is_file()
        self.keys.append(key)

    def ots(self, args):
        self.ots_calls.append(args)
        if args[0] == "stamp":
            Path(args[1] + ".ots").write_bytes(b"ots")
            return 0, ""
        return 0, self.upgrade_out

    def alert(self, url, title, body):
        self.alerts.append((title, body))

    def kw(self):
        return {"upload": self.upload, "ots": self.ots, "alert": self.alert, "sleep": lambda s: None}


def make_run(tmp_path, wacz=True, pages=True, empty=False, crawled=("https://example.com/a", "https://example.org")):
    d = tmp_path / STAMP
    c = d / "collections" / STAMP
    (c / "pages").mkdir(parents=True)
    (d / "urls.txt").write_text("" if empty else "".join(u + "\n" for u in URLS))
    (d / "manifest.json").write_text(json.dumps({"stamp": STAMP, "on_demand": False, "targets": []}))
    if empty:
        (d / "EMPTY").write_text("")
    if wacz:
        (c / f"{STAMP}.wacz").write_bytes(b"PK fake wacz bytes" * 100)
        (d / "crawl.exit").write_text("0\n")
    if pages:
        lines = [{"format": "json-pages-1.0"}, *({"url": u} for u in crawled)]
        (c / "pages" / "pages.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines))
    return d


def mock_wayback(ok=True):
    if ok:
        respx.post(SAVE).mock(return_value=httpx.Response(200, json={"job_id": "spn2-1"}))
    respx.get(f"{SAVE}/status/spn2-1").mock(
        return_value=httpx.Response(
            200, json={"status": "success", "timestamp": "20260101000000", "original_url": "https://example.com/a"}
        )
    )


@respx.mock
def test_seal_happy_path(tmp_path):
    d = make_run(tmp_path)
    mock_wayback()
    hc = respx.get(HC).mock(return_value=httpx.Response(200))
    f = Fakes()
    st = seal(d, CFG, **f.kw())

    wacz = d / "collections" / STAMP / f"{STAMP}.wacz"
    sha = hashlib.sha256(wacz.read_bytes()).hexdigest()
    assert st["state"] == "ok" and st["error"] is None
    assert st["wacz"]["sha256"] == sha and st["wacz"]["bytes"] == wacz.stat().st_size
    assert st["wacz"]["ots"] == f"{STAMP}.wacz.ots" and st["wacz"]["ots_state"] == "pending"
    p = f"runs/{STAMP}/"
    assert f.keys == [p + f"{STAMP}.wacz", p + f"{STAMP}.wacz.sha256", p + f"{STAMP}.wacz.ots", p + "manifest.json", p + "status.json"]
    assert st["r2"] == {"prefix": p, "ok": True, "error": None}
    assert [(x["url"], x["crawled"], x["wayback"]["status"]) for x in st["pages"]] == [
        (URLS[0], True, "success"),
        (URLS[1], True, "success"),
    ]
    assert st["pages"][0]["wayback"]["url"].startswith("https://web.archive.org/web/20260101000000/")
    assert json.loads((d / "status.json").read_text()) == st
    assert (d / f"collections/{STAMP}/{STAMP}.wacz.sha256").read_text() == f"{sha}  {STAMP}.wacz\n"
    log = (tmp_path / "hashes.log").read_text().splitlines()
    assert len(log) == 1 and log[0].startswith(f"{sha}  {STAMP}/{STAMP}.wacz  ")
    assert hc.calls.last.request.url == HC and not f.alerts


@respx.mock
def test_seal_wayback_error_does_not_block_upload(tmp_path):
    d = make_run(tmp_path, crawled=URLS[:1])
    respx.post(SAVE).mock(side_effect=[httpx.Response(429, text="busy"), httpx.Response(200, text="<html>")])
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
def test_seal_missing_wacz_fails_loudly(tmp_path):
    d = make_run(tmp_path, wacz=False)
    (d / "crawl.exit").write_text("17\n")
    fail = respx.get(HC + "/fail").mock(return_value=httpx.Response(200))
    f = Fakes()
    st = seal(d, CFG, **f.kw())
    assert st["state"] == "failed" and "WACZ" in st["error"] and "17" in st["error"]
    assert fail.called and len(f.alerts) == 1 and STAMP in f.alerts[0][0]
    assert f.keys == [] and f.ots_calls == []
    assert json.loads((d / "status.json").read_text())["state"] == "failed"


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
    assert st["wacz"]["ots_state"] == "pending"


def test_config_from_env():
    c = SealConfig.from_env({"R2_ACCOUNT_ID": "a", "R2_ACCESS_KEY": "k", "R2_SECRET_KEY": "s", "WAYBACK_FORCE": "1"})
    assert c.r2_bucket == "sitewatch-evidence" and c.wayback_force is True and c.r2_ready and not c.ia_ready


def test_upgrade_stamps(tmp_path):
    old = make_run(tmp_path, pages=False)
    f = Fakes()
    seal(old, SealConfig.from_env({}), **f.kw())
    f2 = Fakes(upgrade_out="Success! Timestamp complete")
    assert upgrade_stamps(tmp_path, ots=f2.ots, upload=f2.upload) == 1
    assert f2.ots_calls == [["upgrade", str(old / f"collections/{STAMP}/{STAMP}.wacz.ots")]]
    assert f2.keys == [f"runs/{STAMP}/{STAMP}.wacz.ots", f"runs/{STAMP}/status.json"]
    assert json.loads((old / "status.json").read_text())["wacz"]["ots_state"] == "complete"
    assert upgrade_stamps(tmp_path, ots=f2.ots, upload=f2.upload) == 0
