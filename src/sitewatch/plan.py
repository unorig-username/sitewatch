import json
import math
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import yaml

from sitewatch import runs
from sitewatch.cd import MAX_EPOCH, Target, _norm, target_key

SCHEDULES = ("6h", "weekly", "manual")
INTERVAL = {"6h": 6 * 3600, "weekly": 7 * 86400}
SLACK = 15 * 60  # so a 6 h schedule on an hourly CronJob does not drift to 7 h
TIME_LIMIT = {"page": 600, "host": 2700}  # per-capture crawl time limit, seconds
RUN_BUDGET = 5400  # sum of the time limits in one run; the CronJob deadline assumes it
RUN_SIZE = 10 * 1000**3  # sum of the size limits in one run; seal assumes it


def build_crawl_config(t: Target, size_limit: int = RUN_SIZE) -> dict:
    return {
        "seeds": [{"url": t.url, "scopeType": t.scope}],
        "generateWACZ": True,
        "text": ["to-pages"],
        "screenshot": "fullPage",
        "workers": 2,
        "pageLoadTimeout": 90,
        "behaviors": "autoscroll",
        "pageLimit": 300 if t.scope == "host" else 1,
        "sizeLimit": size_limit,
        "timeLimit": TIME_LIMIT[t.scope],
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


def targets_from_env(value: str, watches: list[Target] = ()) -> list[Target]:
    """Typed URLs: one matching a watch is that watch's capture with its tags; any other is an ad-hoc
    page capture, on Wayback because the request is the opt-in, never offsite."""
    by_url = {_norm(w.url): w for w in watches}
    found: dict[str, Target] = {}
    for u in (x.strip() for x in value.split(",")):
        if u:
            t = by_url.get(_norm(check_url(u))) or Target(u, "page", None, "", wayback=True,
                                                          key=target_key(None, u), schedule="manual")
            found.setdefault(t.key, t)
    return check_targets(list(found.values()))


def check_targets(targets: list[Target]) -> list[Target]:
    if len(targets) > MAX_TARGETS:
        raise ValueError(f"{len(targets)} targets, more than {MAX_TARGETS}")
    keys = set()
    for t in targets:
        if (not isinstance(t.url, str) or t.scope not in ("page", "host") or not isinstance(t.wayback, bool)
                or not isinstance(t.offsite, bool) or t.schedule not in SCHEDULES
                or not isinstance(t.key, str) or not runs.KEY_RE.fullmatch(t.key) or t.key in keys):
            raise ValueError(f"invalid target: {t!r}")
        keys.add(t.key)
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
            # wayback, key, offsite, schedule are required: no defaults for what decides where a capture goes
            Target(t["url"], t["scope"], t.get("uuid"), t.get("title") or "", t.get("last_changed"), t["wayback"],
                   t["key"], t["offsite"], t["schedule"])
            for t in reply["targets"]
        ]
        no_wb = reply["no_wayback"]
        if not isinstance(no_wb, list) or not all(isinstance(h, str) and h for h in no_wb):
            raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ValueError(f"unexpected reply from {url}") from None
    return check_targets(found), no_wb


def _epoch(stamp: str) -> float:
    return datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC).timestamp()


def fit_budget(targets: list[Target]) -> tuple[list[Target], list[Target]]:
    """Takes captures in order while their time limits fit RUN_BUDGET (at least one): (taken, left over)."""
    used, n = 0, 0
    for t in targets:
        if n and used + TIME_LIMIT[t.scope] > RUN_BUDGET:
            break
        used += TIME_LIMIT[t.scope]
        n += 1
    return targets[:n], targets[n:]


def due_captures(targets: list[Target], runs_dir: Path, now: float, before: str | None = None,
                 every: bool = False) -> list[Target]:
    """Scheduled captures whose last attempt is older than their interval minus SLACK (or never was), most
    overdue first, as many as fit RUN_BUDGET (at least one); the rest stay due for the next run.
    every: all targets, manual ones too, oldest attempt first, so repeated on-demand runs reach the rest."""
    h = runs.history(runs_dir, before)
    due = []
    for t in targets:
        if t.schedule == "manual" and not every:
            continue
        last = h.last_attempt(t.key, t.url)
        age = math.inf if last is None else now - _epoch(last)
        overdue = age if every else age - (INTERVAL[t.schedule] - SLACK)
        if overdue > 0 or every:
            due.append((overdue, t))
    due.sort(key=lambda d: -d[0])
    return fit_budget([t for _, t in due])[0]


def run_plan(run_dir: Path, targets: list[Target], on_demand: bool, work_dir: Path | None = None,
             no_wayback: list[str] | None = None) -> int:
    """work_dir/<stamp>/caps/<key>/crawl-config.yaml for each capture, so the crawl container never needs /runs.

    no_wayback: hosts of every no-wayback watch, which seal keeps off Wayback with their subdomains;
    None means unknown, and seal then submits nothing."""
    check_targets(targets)  # keys become directory names
    dirs = (run_dir, work_dir / run_dir.name) if work_dir else (run_dir,)
    for d in dirs:
        d.mkdir(parents=True, exist_ok=True)
        if not targets:
            (d / "EMPTY").write_text("")
    for t in targets if work_dir else ():
        c = work_dir / run_dir.name / "caps" / t.key
        c.mkdir(parents=True, exist_ok=True)
        cfg = build_crawl_config(t, RUN_SIZE // len(targets))
        (c / "crawl-config.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False))
    fields = ("key", "url", "scope", "title", "offsite", "wayback", "schedule", "last_changed")
    manifest = {"version": 2, "stamp": run_dir.name, "on_demand": on_demand,
                "captures": [{f: getattr(t, f) for f in fields} for t in targets], "no_wayback": no_wayback}
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    return len(targets)
