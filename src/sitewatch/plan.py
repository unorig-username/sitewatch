import json
from dataclasses import asdict
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import yaml

from sitewatch.cd import Target


def build_crawl_config(targets: list[Target], page_limit: int = 300) -> dict:
    return {
        "seeds": [{"url": t.url, "scopeType": t.scope} for t in targets],
        "generateWACZ": True,
        "text": ["to-pages"],
        "screenshot": "fullPage",
        "workers": 2,
        "pageLoadTimeout": 90,
        "behaviors": "autoscroll",
        "pageLimit": page_limit,
    }


def check_url(u: str) -> str:
    parts = urlsplit(u)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError(f"invalid archive URL (need http/https): {u!r}")
    return u


def targets_from_env(value: str) -> list[Target]:
    urls: list[str] = []
    for u in (x.strip() for x in value.split(",")):
        if u and check_url(u) not in urls:
            urls.append(u)
    return [Target(u, "page", None, "") for u in urls]


def check_targets(targets: list[Target]) -> list[Target]:
    for t in targets:
        if not isinstance(t.url, str) or t.scope not in ("page", "host"):
            raise ValueError(f"invalid target: {t!r}")
        check_url(t.url)
    return targets


def fetch_targets(url: str, token: str, http: httpx.Client | None = None) -> list[Target]:
    """Targets from sitewatch-app's internal listener, so the archive Job never talks to changedetection."""
    r = (http or httpx.Client(timeout=60)).get(url, headers={"X-Internal-Token": token})
    if not r.is_success:
        raise ValueError(f"{url} returned HTTP {r.status_code}")
    try:
        found = [Target(t["url"], t["scope"], t.get("uuid"), t.get("title") or "") for t in r.json()["targets"]]
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ValueError(f"unexpected reply from {url}") from None
    return check_targets(found)


def run_plan(run_dir: Path, targets: list[Target], on_demand: bool, work_dir: Path | None = None) -> int:
    """work_dir/<stamp> gets the files the crawl container reads, so it never needs /runs."""
    config = yaml.safe_dump(build_crawl_config(targets), sort_keys=False)
    urls = "".join(t.url + "\n" for t in targets)
    for d in (run_dir, work_dir / run_dir.name) if work_dir else (run_dir,):
        d.mkdir(parents=True, exist_ok=True)
        (d / "crawl-config.yaml").write_text(config)
        (d / "urls.txt").write_text(urls)
        if not targets:
            (d / "EMPTY").write_text("")
    manifest = {"stamp": run_dir.name, "on_demand": on_demand, "targets": [asdict(t) for t in targets]}
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    return len(targets)
