import json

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
