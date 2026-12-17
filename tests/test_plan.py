import json

import httpx
import pytest
import respx
import yaml

from sitewatch.cd import Target
from sitewatch.cli import main
from sitewatch.plan import build_crawl_config, run_plan, targets_from_env
from sitewatch.runctx import resolve_run_dir

T = [
    Target("https://example.com/a", "page", "u1", "A"),
    Target("https://example.org/", "host", "u2", "B"),
]


def test_config_scopes_and_cap():
    c = build_crawl_config(T, page_limit=50)
    assert c["seeds"] == [
        {"url": "https://example.com/a", "scopeType": "page"},
        {"url": "https://example.org/", "scopeType": "host"},
    ]
    assert c["pageLimit"] == 50
    assert c["generateWACZ"] is True and c["workers"] == 2
    assert c["screenshot"] == "fullPage" and c["text"] == ["to-pages"]


def test_env_override_skips_api(tmp_path, monkeypatch):
    monkeypatch.setenv("ARCHIVE_URLS", "https://example.com/x, https://example.org/y")
    monkeypatch.setenv("RUN_STAMP", "20260101T000000Z")
    monkeypatch.delenv("CD_URL", raising=False)  # would fail if the API were touched
    monkeypatch.setenv("WORK_DIR", str(tmp_path / "work"))
    main(["plan", "--runs-dir", str(tmp_path)])
    d = tmp_path / "20260101T000000Z"
    m = json.loads((d / "manifest.json").read_text())
    assert m["on_demand"] is True and m["stamp"] == "20260101T000000Z"
    assert [t["url"] for t in m["targets"]] == ["https://example.com/x", "https://example.org/y"]
    assert (d / "urls.txt").read_text().split() == ["https://example.com/x", "https://example.org/y"]
    assert yaml.safe_load((d / "crawl-config.yaml").read_text())["seeds"][0]["scopeType"] == "page"


def test_zero_targets_writes_empty_marker(tmp_path):
    assert run_plan(tmp_path, [], False) == 0
    assert (tmp_path / "EMPTY").exists()
    assert run_plan(tmp_path / "x", T, False) == 2
    assert not (tmp_path / "x" / "EMPTY").exists()


def test_targets_from_env():
    assert targets_from_env(" https://example.com ,,") == [Target("https://example.com", "page", None, "")]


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


def _plan_env(tmp_path, monkeypatch):
    monkeypatch.delenv("ARCHIVE_URLS", raising=False)
    monkeypatch.delenv("CD_URL", raising=False)  # would fail if changedetection were touched
    monkeypatch.setenv("RUN_STAMP", "20260101T000000Z")
    monkeypatch.setenv("TARGETS_URL", TURL)
    monkeypatch.setenv("INTERNAL_TOKEN", TOKEN)
    monkeypatch.setenv("WORK_DIR", str(tmp_path / "work"))


@respx.mock
def test_plan_from_targets_url_writes_runs_and_work(tmp_path, monkeypatch):
    _plan_env(tmp_path, monkeypatch)
    route = respx.get(TURL).mock(return_value=httpx.Response(200, json={"targets": [
        {"url": "https://example.com/a", "scope": "page", "uuid": "u1", "title": "A", "wayback": True},
        {"url": "https://example.org/", "scope": "host", "uuid": None, "title": "", "wayback": True},
    ], "no_wayback": []}))
    main(["plan", "--runs-dir", str(tmp_path / "runs")])
    assert route.calls.last.request.headers["x-internal-token"] == TOKEN
    d, w = tmp_path / "runs" / "20260101T000000Z", tmp_path / "work" / "20260101T000000Z"
    m = json.loads((d / "manifest.json").read_text())
    assert m["on_demand"] is False and [t["scope"] for t in m["targets"]] == ["page", "host"]
    for name in ("crawl-config.yaml", "urls.txt"):
        assert (w / name).read_text() == (d / name).read_text()
    assert yaml.safe_load((w / "crawl-config.yaml").read_text())["seeds"][1] == {
        "url": "https://example.org/", "scopeType": "host"}
    assert not (w / "manifest.json").exists() and not (w / "EMPTY").exists()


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


def test_config_has_size_and_time_limits():
    c = build_crawl_config(T)
    assert c["sizeLimit"] == 10 * 1000**3 and c["timeLimit"] == 5400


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

    many = [Target(f"https://example.com/{i}", "page", None, "") for i in range(501)]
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

    ts = [{"url": "https://example.com/a", "scope": "page", "last_changed": 1700000000, "wayback": True},
          {"url": "https://example.com/b", "scope": "page", "last_changed": None, "wayback": True},
          {"url": "https://example.com/c", "scope": "page", "wayback": True}]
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
        {"url": "https://example.com/a", "scope": "page", "wayback": True},
        {"url": "https://example.net/", "scope": "host", "wayback": False},
    ], "no_wayback": ["example.net", "example.org"]}))
    main(["plan", "--runs-dir", str(tmp_path / "runs")])
    m = json.loads((tmp_path / "runs" / "20260101T000000Z" / "manifest.json").read_text())
    assert [t["wayback"] for t in m["targets"]] == [True, False]
    assert m["no_wayback"] == ["example.net", "example.org"]


@respx.mock
def test_on_demand_plan_still_fetches_no_wayback_targets(tmp_path, monkeypatch):
    _plan_env(tmp_path, monkeypatch)
    monkeypatch.setenv("ARCHIVE_URLS", "https://www.example.net/typed")
    respx.get(TURL).mock(return_value=httpx.Response(200, json={"targets": [
        {"url": "https://example.com/a", "scope": "page", "wayback": True},
        {"url": "https://example.net/", "scope": "host", "wayback": False},
    ], "no_wayback": ["example.net", "example.org"]}))
    main(["plan", "--runs-dir", str(tmp_path / "runs")])
    m = json.loads((tmp_path / "runs" / "20260101T000000Z" / "manifest.json").read_text())
    assert [t["url"] for t in m["targets"]] == ["https://www.example.net/typed"]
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
    assert m["no_wayback"] is None and [t["url"] for t in m["targets"]] == ["https://example.org/typed"]


@respx.mock
@pytest.mark.parametrize("no_wb", ["missing", None, "example.net", [None], [""]])
def test_scheduled_plan_exits_without_valid_no_wayback_hosts(tmp_path, monkeypatch, no_wb):
    _plan_env(tmp_path, monkeypatch)
    reply = {"targets": [{"url": "https://example.com/a", "scope": "page", "wayback": True}]}
    if no_wb != "missing":
        reply["no_wayback"] = no_wb
    respx.get(TURL).mock(return_value=httpx.Response(200, json=reply))
    with pytest.raises(SystemExit):
        main(["plan", "--runs-dir", str(tmp_path / "runs")])
    assert not (tmp_path / "runs" / "20260101T000000Z" / "manifest.json").exists()
