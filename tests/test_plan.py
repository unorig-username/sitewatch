import json
from datetime import UTC, datetime

import httpx
import pytest
import respx
import yaml

from sitewatch.cd import Target, target_key
from sitewatch.cli import main
from sitewatch.plan import build_crawl_config, run_plan, targets_from_env
from sitewatch.runctx import resolve_run_dir

T = [
    Target("https://example.com/a", "page", "u1", "A", key="u1"),
    Target("https://example.org/", "host", "u2", "B", key="u2"),
]


def test_config_single_seed_and_scope_limits():
    p, h = build_crawl_config(T[0]), build_crawl_config(T[1], 5)
    assert p["seeds"] == [{"url": "https://example.com/a", "scopeType": "page"}]
    assert h["seeds"] == [{"url": "https://example.org/", "scopeType": "host"}]
    assert (p["pageLimit"], p["timeLimit"], p["sizeLimit"]) == (1, 600, 10 * 1000**3)
    assert (h["pageLimit"], h["timeLimit"], h["sizeLimit"]) == (300, 2700, 5)
    assert p["generateWACZ"] is True and p["workers"] == 2
    assert p["screenshot"] == "fullPage" and p["text"] == ["to-pages"]


def test_env_override_skips_api(tmp_path, monkeypatch):
    monkeypatch.setenv("ARCHIVE_URLS", "https://example.com/x, https://example.org/y")
    monkeypatch.setenv("RUN_STAMP", "20260101T000000Z")
    monkeypatch.delenv("CD_URL", raising=False)  # would fail if the API were touched
    monkeypatch.setenv("WORK_DIR", str(tmp_path / "work"))
    main(["plan", "--runs-dir", str(tmp_path)])
    d = tmp_path / "20260101T000000Z"
    m = json.loads((d / "manifest.json").read_text())
    assert m["version"] == 2 and m["on_demand"] is True and m["stamp"] == "20260101T000000Z"
    assert [c["url"] for c in m["captures"]] == ["https://example.com/x", "https://example.org/y"]
    c = m["captures"][0]
    assert c == {"key": target_key(None, "https://example.com/x"), "url": "https://example.com/x", "scope": "page",
                 "title": "", "offsite": False, "wayback": True, "schedule": "manual", "last_changed": None}
    assert c["key"].startswith("u-") and len(c["key"]) == 18
    cfg = yaml.safe_load((tmp_path / "work" / d.name / "caps" / c["key"] / "crawl-config.yaml").read_text())
    assert cfg["seeds"] == [{"url": "https://example.com/x", "scopeType": "page"}]
    assert cfg["sizeLimit"] == 5 * 1000**3


def test_zero_targets_writes_empty_marker(tmp_path):
    assert run_plan(tmp_path, [], False) == 0
    assert (tmp_path / "EMPTY").exists()
    assert json.loads((tmp_path / "manifest.json").read_text())["captures"] == []
    assert run_plan(tmp_path / "x", T, False) == 2
    assert not (tmp_path / "x" / "EMPTY").exists()


def test_run_plan_refuses_unsafe_keys(tmp_path):
    for bad in ("../x", "a/b", "", "x" * 65, "a.b"):
        with pytest.raises(ValueError):
            run_plan(tmp_path / "r", [Target("https://example.com/", "page", None, "", key=bad)], False, tmp_path / "w")
    assert not (tmp_path / "w").exists() and not (tmp_path / "x").exists()


def test_targets_from_env():
    assert targets_from_env(" https://example.com ,,") == [
        Target("https://example.com", "page", None, "", wayback=True, key=target_key(None, "https://example.com"),
               schedule="manual")]


def test_targets_from_env_matches_watches():
    w = Target("https://example.org/", "host", "u2", "B", key="u2", offsite=True, schedule="weekly")
    got = targets_from_env("HTTPS://Example.org,https://example.org/,https://example.net/x", [w, T[0]])
    assert got[0] == w  # matched by normalised URL, deduplicated, keeps its tags
    assert [t.key for t in got] == ["u2", target_key(None, "https://example.net/x")]
    assert got[1].wayback is True and got[1].offsite is False and got[1].schedule == "manual"


def test_resolve_run_dir_stamp_file(tmp_path, monkeypatch):
    monkeypatch.delenv("RUN_STAMP", raising=False)
    f = tmp_path / "stamp"
    f.write_text("20260102T030405Z\n")
    monkeypatch.setenv("STAMP_FILE", str(f))
    d = resolve_run_dir(tmp_path / "runs")
    assert d == tmp_path / "runs" / "20260102T030405Z" and d.is_dir()


def test_targets_from_env_rejects_and_dedupes():
    import pytest

    for bad in ("ftp://example.com", "file:///x", "example", "https://example.com,javascript:alert(1)"):
        with pytest.raises(ValueError):
            targets_from_env(bad)
    got = targets_from_env("https://example.com/a,https://example.org,https://example.com/a")
    assert [t.url for t in got] == ["https://example.com/a", "https://example.org"]


def test_resolve_run_dir_rejects_bad_stamps(tmp_path, monkeypatch):
    import pytest

    runs = tmp_path / "runs"
    for bad in ("../x", "/etc", "..", "  "):
        monkeypatch.setenv("RUN_STAMP", bad)
        with pytest.raises(SystemExit):
            resolve_run_dir(runs)
    monkeypatch.delenv("RUN_STAMP")
    empty = tmp_path / "empty"
    empty.write_text("\n")
    for f in (empty, tmp_path / "missing"):
        monkeypatch.setenv("STAMP_FILE", str(f))
        with pytest.raises(SystemExit):
            resolve_run_dir(runs)
    assert not runs.exists() and not (tmp_path / "x").exists()


TOKEN = "t" * 32
TURL = "http://sitewatch-app-internal:8081/internal/targets"


def tgt(url, scope="page", **kw):
    return {"url": url, "scope": scope, "wayback": False, "offsite": False, "schedule": "weekly",
            "key": target_key(None, url), **kw}


def _old_run(runs_dir, stamp, keys, status=True):
    d = runs_dir / stamp
    d.mkdir(parents=True)
    caps = [{"key": k, "url": "https://example.com/", "attempted": True} for k in keys]
    if status:
        (d / "status.json").write_text(json.dumps({"version": 2, "stamp": stamp, "state": "ok", "captures": caps}))


def _plan_env(tmp_path, monkeypatch):
    monkeypatch.delenv("ARCHIVE_URLS", raising=False)
    monkeypatch.delenv("ARCHIVE_ALL", raising=False)
    monkeypatch.delenv("CD_URL", raising=False)  # would fail if changedetection were touched
    monkeypatch.setenv("RUN_STAMP", "20260101T000000Z")
    monkeypatch.setenv("TARGETS_URL", TURL)
    monkeypatch.setenv("INTERNAL_TOKEN", TOKEN)
    monkeypatch.setenv("WORK_DIR", str(tmp_path / "work"))


@respx.mock
def test_plan_from_targets_url_writes_runs_and_work(tmp_path, monkeypatch):
    _plan_env(tmp_path, monkeypatch)
    route = respx.get(TURL).mock(return_value=httpx.Response(200, json={"targets": [
        tgt("https://example.com/a", uuid="u1", title="A", key="u1"),
        tgt("https://example.org/", "host", key="k2"),
        tgt("https://example.net/", key="k3", schedule="manual"),
    ], "no_wayback": []}))
    main(["plan", "--runs-dir", str(tmp_path / "runs")])
    assert route.calls.last.request.headers["x-internal-token"] == TOKEN
    d, w = tmp_path / "runs" / "20260101T000000Z", tmp_path / "work" / "20260101T000000Z"
    m = json.loads((d / "manifest.json").read_text())
    assert m["on_demand"] is False and [(c["key"], c["scope"]) for c in m["captures"]] == [("u1", "page"), ("k2", "host")]
    assert sorted(p.name for p in (w / "caps").iterdir()) == ["k2", "u1"]
    assert yaml.safe_load((w / "caps" / "k2" / "crawl-config.yaml").read_text())["seeds"] == [
        {"url": "https://example.org/", "scopeType": "host"}]
    assert not (w / "manifest.json").exists() and not (w / "EMPTY").exists()
    assert sorted(p.name for p in d.iterdir()) == ["manifest.json"]


@respx.mock
def test_archive_all_takes_every_watch_including_manual(tmp_path, monkeypatch):
    _plan_env(tmp_path, monkeypatch)
    monkeypatch.setenv("ARCHIVE_ALL", "1")
    respx.get(TURL).mock(return_value=httpx.Response(200, json={"targets": [
        tgt("https://example.com/a", key="k1"), tgt("https://example.net/", key="k3", schedule="manual"),
    ], "no_wayback": []}))
    _old_run(tmp_path / "runs", "20251231T230000Z", {"k1"})  # just attempted: not due, but ARCHIVE_ALL ignores that
    main(["plan", "--runs-dir", str(tmp_path / "runs")])
    m = json.loads((tmp_path / "runs" / "20260101T000000Z" / "manifest.json").read_text())
    assert m["on_demand"] is True and [c["key"] for c in m["captures"]] == ["k3", "k1"]  # oldest attempt first


@respx.mock
def test_archive_all_keeps_the_run_time_budget(tmp_path, monkeypatch, capsys):
    _plan_env(tmp_path, monkeypatch)
    monkeypatch.setenv("ARCHIVE_ALL", "1")
    hosts = [tgt(f"https://example.org/{i}", "host", key=f"h{i}", schedule="manual") for i in range(3)]
    respx.get(TURL).mock(return_value=httpx.Response(200, json={"targets": hosts, "no_wayback": []}))
    _old_run(tmp_path / "runs", "20251231T230000Z", {"h0"})  # h0 was just captured, so it waits
    main(["plan", "--runs-dir", str(tmp_path / "runs")])
    m = json.loads((tmp_path / "runs" / "20260101T000000Z" / "manifest.json").read_text())
    assert [c["key"] for c in m["captures"]] == ["h1", "h2"]
    assert "1 watch(es) over the run time budget" in capsys.readouterr().err


def test_typed_urls_keep_the_run_time_budget(tmp_path, monkeypatch, capsys):
    urls = [f"https://example.com/p{i}" for i in range(10)]
    monkeypatch.setenv("ARCHIVE_URLS", ",".join(urls))
    monkeypatch.setenv("RUN_STAMP", "20260101T000000Z")
    monkeypatch.delenv("CD_URL", raising=False)
    monkeypatch.delenv("TARGETS_URL", raising=False)
    monkeypatch.setenv("WORK_DIR", str(tmp_path / "work"))
    main(["plan", "--runs-dir", str(tmp_path)])
    m = json.loads((tmp_path / "20260101T000000Z" / "manifest.json").read_text())
    assert [c["url"] for c in m["captures"]] == urls[:9]  # 9 x 600 s = 5400 s
    assert "not captured: https://example.com/p9" in capsys.readouterr().err


@respx.mock
def test_plan_targets_url_rejects_bad_url_and_scope(tmp_path, monkeypatch):
    _plan_env(tmp_path, monkeypatch)
    for bad in ({"url": "file:///etc/passwd", "scope": "page"}, {"url": "https://example.com", "scope": "any"},
                {"url": "javascript:alert(1)", "scope": "page"}):
        respx.get(TURL).mock(return_value=httpx.Response(200, json={"targets": [bad]}))
        with pytest.raises(SystemExit):
            main(["plan", "--runs-dir", str(tmp_path / "runs")])
    assert not (tmp_path / "runs" / "20260101T000000Z" / "crawl-config.yaml").exists()


@respx.mock
def test_plan_targets_url_http_error_fails(tmp_path, monkeypatch):
    _plan_env(tmp_path, monkeypatch)
    respx.get(TURL).mock(return_value=httpx.Response(403, text="forbidden"))
    with pytest.raises(SystemExit):
        main(["plan", "--runs-dir", str(tmp_path / "runs")])


@respx.mock
def test_plan_empty_writes_empty_to_work_too(tmp_path, monkeypatch):
    _plan_env(tmp_path, monkeypatch)
    respx.get(TURL).mock(return_value=httpx.Response(200, json={"targets": [], "no_wayback": []}))
    main(["plan", "--runs-dir", str(tmp_path / "runs")])
    assert (tmp_path / "runs" / "20260101T000000Z" / "EMPTY").exists()
    assert (tmp_path / "work" / "20260101T000000Z" / "EMPTY").exists()


def test_check_url_rejects_whitespace_control_and_empty_host():
    from sitewatch.plan import check_url

    with pytest.raises(ValueError):
        targets_from_env("https://exa mple.com/")
    for bad in ("https://exa mple.com/", "https://example.com/\n", "https://example.com/\x00", "https://example.com/\x7f",
                "https://example.com/\t", "https://:443/", "https://user@/", "http:///x", "https://[::1"):
        with pytest.raises(ValueError):
            check_url(bad)


def test_target_count_cap():
    from sitewatch.plan import check_targets

    many = [Target(f"https://example.com/{i}", "page", None, "", key=f"k{i}") for i in range(501)]
    with pytest.raises(ValueError):
        check_targets(many)
    assert len(check_targets(many[:500])) == 500


@respx.mock
def test_targets_response_size_cap(tmp_path, monkeypatch):
    _plan_env(tmp_path, monkeypatch)
    big = b'{"targets": [], "pad": "' + b"x" * (2 * 1024 * 1024) + b'"}'
    respx.get(TURL).mock(return_value=httpx.Response(200, content=big))
    with pytest.raises(SystemExit) as e:
        main(["plan", "--runs-dir", str(tmp_path / "runs")])
    assert "too large" in str(e.value)


@respx.mock
@pytest.mark.parametrize("bad", [True, 1.5, "1700000000", -1, 4102444801])
def test_fetch_targets_rejects_bad_last_changed(bad):
    from sitewatch.plan import fetch_targets

    t = {"url": "https://example.com/a", "scope": "page", "last_changed": bad}
    respx.get("http://app/internal/targets").mock(return_value=httpx.Response(200, json={"targets": [t]}))
    with pytest.raises(ValueError):
        fetch_targets("http://app/internal/targets", "tok")


@respx.mock
def test_fetch_targets_accepts_int_null_or_missing_last_changed():
    from sitewatch.plan import fetch_targets

    ts = [tgt("https://example.com/a", last_changed=1700000000), tgt("https://example.com/b", last_changed=None),
          tgt("https://example.com/c")]
    respx.get("http://app/internal/targets").mock(return_value=httpx.Response(200, json={"targets": ts, "no_wayback": []}))
    assert [t.last_changed for t in fetch_targets("http://app/internal/targets", "tok")[0]] == [1700000000, None, None]


@respx.mock
@pytest.mark.parametrize("bad", ["true", 1, None, "missing"])
def test_fetch_targets_rejects_non_bool_wayback(bad):
    from sitewatch.plan import fetch_targets

    t = {"url": "https://example.com/a", "scope": "page"}
    if bad != "missing":
        t["wayback"] = bad
    respx.get("http://app/internal/targets").mock(return_value=httpx.Response(200, json={"targets": [t]}))
    with pytest.raises(ValueError):
        fetch_targets("http://app/internal/targets", "tok")


@respx.mock
def test_scheduled_plan_lists_no_wayback_targets(tmp_path, monkeypatch):
    _plan_env(tmp_path, monkeypatch)
    respx.get(TURL).mock(return_value=httpx.Response(200, json={"targets": [
        tgt("https://example.com/a", wayback=True), tgt("https://example.net/", "host"),
    ], "no_wayback": ["example.net", "example.org"]}))
    main(["plan", "--runs-dir", str(tmp_path / "runs")])
    m = json.loads((tmp_path / "runs" / "20260101T000000Z" / "manifest.json").read_text())
    assert [c["wayback"] for c in m["captures"]] == [True, False]
    assert m["no_wayback"] == ["example.net", "example.org"]


@respx.mock
def test_on_demand_plan_still_fetches_no_wayback_targets(tmp_path, monkeypatch):
    _plan_env(tmp_path, monkeypatch)
    monkeypatch.setenv("ARCHIVE_URLS", "https://www.example.net/typed")
    respx.get(TURL).mock(return_value=httpx.Response(200, json={"targets": [
        tgt("https://example.com/a", wayback=True), tgt("https://example.net/", "host"),
    ], "no_wayback": ["example.net", "example.org"]}))
    main(["plan", "--runs-dir", str(tmp_path / "runs")])
    m = json.loads((tmp_path / "runs" / "20260101T000000Z" / "manifest.json").read_text())
    assert [c["url"] for c in m["captures"]] == ["https://www.example.net/typed"]
    assert m["on_demand"] is True and m["no_wayback"] == ["example.net", "example.org"]


@respx.mock
@pytest.mark.parametrize("reply", [httpx.Response(502, text="down"), httpx.Response(200, json={"targets": "x"}),
                                   httpx.Response(200, json={"targets": []}),
                                   httpx.Response(200, json={"targets": [], "no_wayback": [1]}),
                                   httpx.Response(200, json={"targets": [], "no_wayback": [""]})])
def test_on_demand_plan_target_fetch_failure_marks_no_wayback_unknown(tmp_path, monkeypatch, reply):
    _plan_env(tmp_path, monkeypatch)
    monkeypatch.setenv("ARCHIVE_URLS", "https://example.org/typed")
    respx.get(TURL).mock(return_value=reply)
    main(["plan", "--runs-dir", str(tmp_path / "runs")])
    m = json.loads((tmp_path / "runs" / "20260101T000000Z" / "manifest.json").read_text())
    assert m["no_wayback"] is None and [c["url"] for c in m["captures"]] == ["https://example.org/typed"]


@respx.mock
@pytest.mark.parametrize("no_wb", ["missing", None, "example.net", [None], [""]])
def test_scheduled_plan_exits_without_valid_no_wayback_hosts(tmp_path, monkeypatch, no_wb):
    _plan_env(tmp_path, monkeypatch)
    reply = {"targets": [tgt("https://example.com/a")]}
    if no_wb != "missing":
        reply["no_wayback"] = no_wb
    respx.get(TURL).mock(return_value=httpx.Response(200, json=reply))
    with pytest.raises(SystemExit):
        main(["plan", "--runs-dir", str(tmp_path / "runs")])
    assert not (tmp_path / "runs" / "20260101T000000Z" / "manifest.json").exists()


@respx.mock
@pytest.mark.parametrize("bad", [{"schedule": "daily"}, {"schedule": None}, {"key": "../x"}, {"key": ""},
                                 {"key": "x" * 65}, {"key": 5}, {"offsite": "true"}, {"offsite": 1},
                                 "no-key", "no-offsite", "no-schedule"])
def test_fetch_targets_rejects_bad_new_fields(bad):
    from sitewatch.plan import fetch_targets

    t = tgt("https://example.com/a")
    if isinstance(bad, dict):
        t.update(bad)
    else:
        del t[bad.removeprefix("no-")]
    respx.get("http://app/internal/targets").mock(return_value=httpx.Response(200, json={"targets": [t],
                                                                                          "no_wayback": []}))
    with pytest.raises(ValueError):
        fetch_targets("http://app/internal/targets", "tok")


def test_fetch_targets_rejects_duplicate_keys():
    from sitewatch.plan import check_targets

    with pytest.raises(ValueError):
        check_targets([Target("https://example.com/a", "page", None, "", key="k"),
                       Target("https://example.com/b", "page", None, "", key="k")])


NOW = datetime(2026, 1, 8, 0, 0, tzinfo=UTC).timestamp()


def _t(key, scope="page", schedule="weekly", url=None):
    return Target(url or f"https://example.com/{key}", scope, None, "", key=key, schedule=schedule)


def test_due_captures_schedules(tmp_path):
    from sitewatch.plan import due_captures

    runs = tmp_path / "runs"
    _old_run(runs, "20260107T183000Z", {"six-ok"})  # 5.5 h ago: within 6 h minus 15 min
    _old_run(runs, "20260107T181000Z", {"six-due"})  # 5 h 50 m ago: due
    _old_run(runs, "20260101T003000Z", {"wk-ok"})  # 6 d 23.5 h ago
    _old_run(runs, "20260101T000000Z", {"wk-due"})  # 7 d ago
    _old_run(runs, "20260108T000000Z", {"wk-new"})  # this run itself: not history
    ts = [_t("six-ok", schedule="6h"), _t("six-due", schedule="6h"), _t("wk-ok"), _t("wk-due"),
          _t("man", schedule="manual"), _t("never"), _t("wk-new")]
    got = due_captures(ts, runs, NOW, before="20260108T000000Z")
    # never attempted first (input order), then most overdue
    assert [t.key for t in got] == ["never", "wk-new", "wk-due", "six-due"]


def test_due_captures_v1_runs_count_by_url(tmp_path):
    from sitewatch.plan import due_captures

    runs = tmp_path / "runs"
    d = runs / "20260107T000000Z"
    d.mkdir(parents=True)
    (d / "manifest.json").write_text(json.dumps({"stamp": d.name, "targets": [{"url": "https://example.com/a"}]}))
    (d / "status.json").write_text(json.dumps({"stamp": d.name, "state": "ok"}))  # v1 status: no captures
    ts = [_t("k1", url="https://example.com/a"), _t("k2", url="https://example.com/b")]
    assert [t.key for t in due_captures(ts, runs, NOW)] == ["k2"]


def test_due_captures_time_budget(tmp_path):
    from sitewatch.plan import due_captures

    hosts = [_t(f"h{i}", "host") for i in range(3)]
    pages = [_t(f"p{i}") for i in range(3)]
    # 2700 + 2700 = 5400 fills the run; the rest wait
    assert [t.key for t in due_captures(hosts + pages, tmp_path, NOW)] == ["h0", "h1"]
    assert [t.key for t in due_captures(pages + hosts, tmp_path, NOW)] == ["p0", "p1", "p2", "h0"]
    assert len(due_captures([_t(f"q{i}") for i in range(20)], tmp_path, NOW)) == 9
    assert [t.key for t in due_captures(hosts[:1], tmp_path, NOW)] == ["h0"]  # always at least one


def test_history_last_kept_and_bad_entries(tmp_path):
    from sitewatch import runs as runs_mod

    runs = tmp_path / "runs"
    for stamp, caps in (("20260101T000000Z", [{"key": "k", "attempted": True, "kept": True, "fingerprint": "f1"}]),
                        ("20260102T000000Z", [{"key": "k", "attempted": True, "kept": False}, {"key": "../x",
                                              "attempted": True}, "junk", {"key": "j", "kept": True}])):
        d = runs / stamp
        d.mkdir(parents=True)
        (d / "status.json").write_text(json.dumps({"version": 2, "stamp": stamp, "captures": caps}))
    (runs / "20260103T000000Z").mkdir()
    (runs / "20260103T000000Z" / "status.json").write_text("{not json")
    h = runs_mod.history(runs)
    assert h.attempts == {"k": "20260102T000000Z"}
    assert h.kept == {"k": {"stamp": "20260101T000000Z", "fingerprint": "f1", "r2_ok": False}}
    assert h.last_attempt("k", "https://example.com/") == "20260102T000000Z"


def test_plan_refuses_a_stamp_that_is_already_taken(tmp_path, monkeypatch):
    monkeypatch.setenv("RUN_STAMP", "20260101T000000Z")
    resolve_run_dir(tmp_path, new=True)
    with pytest.raises(SystemExit, match="already exists"):
        resolve_run_dir(tmp_path, new=True)
    assert resolve_run_dir(tmp_path).name == "20260101T000000Z"  # seal reuses it
