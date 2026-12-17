import json
from dataclasses import asdict
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import yaml

from sitewatch.cd import MAX_EPOCH, Target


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
        # Bound one run: seal and the Job deadline in the CronJob assume these.
        "sizeLimit": 10 * 1000**3,
        "timeLimit": 5400,
    }


MAX_TARGETS = 500
MAX_TARGETS_BYTES = 2 * 1024 * 1024


def check_url(u: str) -> str:
    bad = any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in u)
    try:
        parts = urlsplit(u)
        ok = parts.scheme in ("http", "https") and bool(parts.hostname)
    except ValueError:
        ok = False
    if bad or not ok:
        raise ValueError(f"invalid archive URL (need http/https and a host): {u!r}")
    return u


def targets_from_env(value: str) -> list[Target]:
    urls: list[str] = []
    for u in (x.strip() for x in value.split(",")):
        if u and check_url(u) not in urls:
            urls.append(u)
    return check_targets([Target(u, "page", None, "") for u in urls])


def check_targets(targets: list[Target]) -> list[Target]:
    if len(targets) > MAX_TARGETS:
        raise ValueError(f"{len(targets)} targets, more than {MAX_TARGETS}")
    for t in targets:
        if not isinstance(t.url, str) or t.scope not in ("page", "host") or not isinstance(t.wayback, bool):
            raise ValueError(f"invalid target: {t!r}")
        check_url(t.url)
        lc = t.last_changed
        if lc is not None and (not isinstance(lc, int) or isinstance(lc, bool) or not 0 <= lc <= MAX_EPOCH):
            raise ValueError(f"invalid last_changed for {t.url!r}")
    return targets


def fetch_targets(url: str, token: str, http: httpx.Client | None = None) -> tuple[list[Target], list[str]]:
    """Targets and no-wayback hosts from sitewatch-app's internal listener, so the archive Job never talks
    to changedetection."""
    body = b""
    with (http or httpx.Client(timeout=60)).stream("GET", url, headers={"X-Internal-Token": token}) as r:
        if not r.is_success:
            raise ValueError(f"{url} returned HTTP {r.status_code}")
        for chunk in r.iter_bytes():
            body += chunk
            if len(body) > MAX_TARGETS_BYTES:
                raise ValueError(f"reply from {url} is too large")
    try:
        reply = json.loads(body)
        found = [
            # wayback is required: a reply without it cannot say which targets stay off Wayback
            Target(t["url"], t["scope"], t.get("uuid"), t.get("title") or "", t.get("last_changed"), t["wayback"])
            for t in reply["targets"]
        ]
        no_wb = reply["no_wayback"]
        if not isinstance(no_wb, list) or not all(isinstance(h, str) and h for h in no_wb):
            raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ValueError(f"unexpected reply from {url}") from None
    return check_targets(found), no_wb


def run_plan(run_dir: Path, targets: list[Target], on_demand: bool, work_dir: Path | None = None,
             no_wayback: list[str] | None = None) -> int:
    """work_dir/<stamp> gets the files the crawl container reads, so it never needs /runs.

    no_wayback: hosts of every no-wayback watch, which seal keeps off Wayback with their subdomains;
    None means unknown, and seal then submits nothing."""
    config = yaml.safe_dump(build_crawl_config(targets), sort_keys=False)
    urls = "".join(t.url + "\n" for t in targets)
    for d in (run_dir, work_dir / run_dir.name) if work_dir else (run_dir,):
        d.mkdir(parents=True, exist_ok=True)
        (d / "crawl-config.yaml").write_text(config)
        (d / "urls.txt").write_text(urls)
        if not targets:
            (d / "EMPTY").write_text("")
    manifest = {"stamp": run_dir.name, "on_demand": on_demand, "targets": [asdict(t) for t in targets],
                "no_wayback": no_wayback}
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    return len(targets)
