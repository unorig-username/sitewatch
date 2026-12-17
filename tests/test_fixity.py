import hashlib
import json
import os

import httpx
import pytest
import respx

from sitewatch import fixity as fx
from sitewatch.cli import main
from sitewatch.notify import fail_url

S1, S2 = "20260101T000000Z", "20260102T000000Z"
HC = "https://hc.example.org/ping/abc"


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


@pytest.fixture
def rd(tmp_path):
    """A v1 run and a v2 run with two kept captures and one unchanged capture."""
    v1 = tmp_path / S1 / "collections" / S1
    v1.mkdir(parents=True)
    (v1 / f"{S1}.wacz").write_bytes(b"one")
    (tmp_path / S1 / "status.json").write_text(json.dumps(
        {"state": "ok", "wacz": {"path": f"collections/{S1}/{S1}.wacz", "sha256": sha(b"one"), "bytes": 3}}))
    caps = []
    for k, body in (("a", b"alpha"), ("b", b"beta")):
        (tmp_path / S2 / k).mkdir(parents=True)
        (tmp_path / S2 / k / f"{k}.wacz").write_bytes(body)
        caps.append({"key": k, "kept": True, "wacz": {"path": f"{k}/{k}.wacz", "sha256": sha(body)}})
    caps.append({"key": "c", "state": "unchanged", "wacz": None})
    (tmp_path / S2 / "status.json").write_text(json.dumps({"version": 2, "state": "ok", "captures": caps}))
    (tmp_path / "hashes.log").write_text(f"{sha(b'one')}  {S1}/{S1}.wacz  2026-01-01T00:00:00Z\n"
                                         f"{sha(b'alpha')}  {S2}/a/a.wacz  2026-01-02T00:00:00Z\n")
    return tmp_path


def run(rd, pct=10.0, monkeypatch=None, **kw):
    alerts = []
    monkeypatch.setattr(fx, "usage_pct", lambda _: pct)
    r = fx.fixity(rd, apprise_url="json://localhost", alert=lambda u, t, b: alerts.append((t, b)), **kw)
    return r, alerts


def test_all_ok(rd, monkeypatch):
    r, alerts = run(rd, monkeypatch=monkeypatch)
    assert (r["checked"], r["ok"], r["missing"], r["mismatched"], r["bytes"]) == (3, 3, 0, 0, 12)
    assert alerts == [] and r["problems"] == []
    saved = json.loads((rd / "fixity.json").read_text())
    assert saved["checked"] == 3 and saved["alerted_level"] == 0 and saved["time"].endswith("Z")
    assert not (rd / ".fixity.json.tmp").exists()


def test_mismatch_missing_symlink_and_log(rd, monkeypatch, tmp_path_factory):
    (rd / S2 / "a" / "a.wacz").write_bytes(b"tampered")
    (rd / S1 / "collections" / S1 / f"{S1}.wacz").unlink()
    outside = tmp_path_factory.mktemp("o") / "x.wacz"
    outside.write_bytes(b"beta")
    (rd / S2 / "b" / "b.wacz").unlink()
    (rd / S2 / "b" / "b.wacz").symlink_to(outside)  # same bytes, but never followed
    r, alerts = run(rd, monkeypatch=monkeypatch)
    assert (r["ok"], r["missing"], r["mismatched"]) == (0, 1, 2)
    assert f"{S2}/a: sha256 differs from status.json" in r["problems"]
    assert f"{S2}/b: symlink or not a regular file" in r["problems"]
    assert len(alerts) == 1 and "1 missing, 2 mismatched" in alerts[0][0]


def test_hashes_log_disagrees(rd, monkeypatch):
    with (rd / "hashes.log").open("a") as fh:
        fh.write(f"{'0' * 64}  {S2}/a/a.wacz  2026-01-03T00:00:00Z\n")  # the latest entry wins
    r, _ = run(rd, monkeypatch=monkeypatch)
    assert r["problems"] == [f"{S2}/a: sha256 differs from hashes.log"]


def test_hashes_log_disagrees_v1(rd, monkeypatch):
    with (rd / "hashes.log").open("a") as fh:
        fh.write(f"{'0' * 64}  {S1}/{S1}.wacz  2026-01-03T00:00:00Z\n")  # v1 seal logged stamp/<wacz name>
    r, _ = run(rd, monkeypatch=monkeypatch)
    assert r["problems"] == [f"{S1}/collections/{S1}/{S1}.wacz: sha256 differs from hashes.log"]


def test_bad_path_in_status(rd, monkeypatch):
    st = json.loads((rd / S2 / "status.json").read_text())
    st["captures"][0]["wacz"]["path"] = "../../etc/x.wacz"
    (rd / S2 / "status.json").write_text(json.dumps(st))
    r, _ = run(rd, monkeypatch=monkeypatch)
    assert r["problems"] == [f"{S2}/a: bad path in status.json"]


def test_usage_alerts_once_per_crossing(rd, monkeypatch):
    seq = [(40, 0, 0), (55, 50, 1), (60, 50, 0), (85, 80, 1), (90, 80, 0), (60, 50, 0), (81, 80, 1), (10, 0, 0),
           (51, 50, 1)]
    for pct, level, n in seq:
        r, alerts = run(rd, pct, monkeypatch=monkeypatch)
        assert (r["alerted_level"], len(alerts)) == (level, n), pct


def test_usage_alert_retried_when_send_fails(rd, monkeypatch):
    monkeypatch.setattr(fx, "usage_pct", lambda _: 70.0)

    def boom(*a):
        raise RuntimeError("down")

    assert fx.fixity(rd, apprise_url="json://localhost", alert=boom)["alerted_level"] == 0
    assert fx.fixity(rd, apprise_url=None)["alerted_level"] == 0


def test_sweep_scratch(tmp_path):
    s = tmp_path / "scratch"
    s.mkdir()
    for n in ("old", "new"):
        (s / n / "deep").mkdir(parents=True)
    keep = tmp_path / "keep"
    keep.mkdir()
    (keep / "f").write_text("x")
    (s / "old" / "deep" / "link").symlink_to(keep)
    (s / "oldlink").symlink_to(keep)
    now = 10 * 86400.0
    os.utime(s / "old", (now - 2 * 86400, now - 2 * 86400))
    os.utime(s / "new", (now - 3600, now - 3600))
    os.utime(s / "oldlink", (0, 0), follow_symlinks=False)
    assert fx.sweep(s, now) == ["old"]
    assert sorted(p.name for p in s.iterdir()) == ["new", "oldlink"]
    assert (keep / "f").read_text() == "x"
    s2 = tmp_path / "s2"
    s2.symlink_to(s)
    assert fx.sweep(s2, now) == []


@respx.mock
def test_cli_exit_and_heartbeat(rd, monkeypatch, capsys):
    monkeypatch.setenv("HC_PING_URL", HC)
    monkeypatch.delenv("APPRISE_URL", raising=False)
    ok = respx.get(HC).mock(return_value=httpx.Response(200))
    fail = respx.get(fail_url(HC)).mock(return_value=httpx.Response(200))
    main(["fixity", "--runs-dir", str(rd)])
    assert ok.called and not fail.called
    assert "3/3 ok" in capsys.readouterr().out
    (rd / S2 / "a" / "a.wacz").write_bytes(b"x")
    with pytest.raises(SystemExit) as e:
        main(["fixity", "--runs-dir", str(rd), "--scratch-dir", str(rd / "nope")])
    assert e.value.code == 1 and fail.called
    assert HC not in capsys.readouterr().out
