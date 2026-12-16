import json
from dataclasses import asdict
from pathlib import Path
from urllib.parse import urlsplit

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


def targets_from_env(value: str) -> list[Target]:
    urls: list[str] = []
    for u in (x.strip() for x in value.split(",")):
        if not u:
            continue
        parts = urlsplit(u)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ValueError(f"invalid archive URL (need http/https): {u!r}")
        if u not in urls:
            urls.append(u)
    return [Target(u, "page", None, "") for u in urls]


def run_plan(run_dir: Path, targets: list[Target], on_demand: bool) -> int:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "crawl-config.yaml").write_text(yaml.safe_dump(build_crawl_config(targets), sort_keys=False))
    (run_dir / "urls.txt").write_text("".join(t.url + "\n" for t in targets))
    manifest = {"stamp": run_dir.name, "on_demand": on_demand, "targets": [asdict(t) for t in targets]}
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    if not targets:
        (run_dir / "EMPTY").write_text("")
    return len(targets)
