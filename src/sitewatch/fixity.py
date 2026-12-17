"""Long-term storage care: re-hash every kept WACZ, watch the runs volume fill, sweep dead crawl scratch."""

import hashlib
import json
import os
import re
import shutil
import sys
import time
from collections.abc import Callable
from pathlib import Path

from sitewatch import notify, runs
from sitewatch.seal import UnsafePath, _now, _open_crawl, _write

PROBLEMS_CAP = 50
LEVELS = (80, 50)  # usage percentages that send one email each time they are crossed upward
SCRATCH_AGE_S = 24 * 3600
SHA_RE = re.compile(r"[0-9a-f]{64}")


def _kept(st: dict) -> list[tuple[str, dict]]:
    """(label, wacz record) of each kept WACZ a status file names: v2 captures with kept true, or a v1 run's wacz."""
    if st.get("version") == 2:
        cs = st.get("captures") if isinstance(st.get("captures"), list) else []
        return [(str(c.get("key")), c["wacz"]) for c in cs
                if isinstance(c, dict) and c.get("kept") is True and isinstance(c.get("wacz"), dict)]
    w = st.get("wacz")
    return [(str(w.get("path")), w)] if isinstance(w, dict) and w.get("path") else []


def _log(runs_dir: Path) -> dict[str, str]:
    """Latest sha256 per "stamp/path" in hashes.log; empty when it is missing, a symlink or not a regular file."""
    try:
        fd = _open_crawl(runs_dir, "hashes.log")
    except UnsafePath:
        return {}
    if fd is None:
        return {}
    out: dict[str, str] = {}
    with os.fdopen(fd, "r", errors="replace") as fh:
        for ln in fh:
            parts = ln.split()
            if len(parts) >= 2 and SHA_RE.fullmatch(parts[0]):
                out[parts[1]] = parts[0]  # later lines win: a restamp appends the new hash
    return out


def _hash(run_dir: Path, rel: str) -> tuple[str | None, int]:
    """(sha256, bytes) of run_dir/rel read without following any symlink; (None, 0) when it is absent."""
    fd = _open_crawl(run_dir, rel)
    if fd is None:
        return None, 0
    with os.fdopen(fd, "rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest(), os.fstat(fh.fileno()).st_size


def check(runs_dir: Path) -> dict:
    """Counts and problems over every kept WACZ named by a status file."""
    log = _log(runs_dir)
    res = {"checked": 0, "ok": 0, "missing": 0, "mismatched": 0, "bytes": 0}
    problems: list[str] = []

    def bad(kind: str, label: str, why: str) -> None:
        res[kind] += 1
        problems.append(f"{label}: {why}")

    for stamp in runs.stamps(runs_dir):
        st = runs._load(runs_dir / stamp / "status.json")
        for key, w in _kept(st) if isinstance(st, dict) else []:
            res["checked"] += 1
            label, rel, want = f"{stamp}/{key}", str(w.get("path")), w.get("sha256")
            if not rel.endswith(".wacz") or any(s in ("", ".", "..") for s in rel.split("/")):
                bad("mismatched", label, "bad path in status.json")
                continue
            if not isinstance(want, str) or not SHA_RE.fullmatch(want):
                bad("mismatched", label, "no recorded sha256")
                continue
            try:
                got, size = _hash(runs_dir / stamp, rel)
            except UnsafePath:
                bad("mismatched", label, "symlink or not a regular file")
                continue
            except OSError as e:
                bad("missing", label, f"unreadable: {type(e).__name__}")
                continue
            if got is None:
                bad("missing", label, "missing")
                continue
            res["bytes"] += size
            # v1 seal logged "stamp/<wacz name>"; v2 logs "stamp/<key>/<wacz name>"
            logged = log.get(f"{stamp}/{rel if st.get('version') == 2 else Path(rel).name}")
            if got != want:
                bad("mismatched", label, "sha256 differs from status.json")
            elif logged is not None and logged != got:
                bad("mismatched", label, "sha256 differs from hashes.log")
            else:
                res["ok"] += 1
    return res | {"problems": problems[:PROBLEMS_CAP]}


def usage_pct(runs_dir: Path) -> float | None:
    try:
        u = shutil.disk_usage(runs_dir)
    except OSError:
        return None
    return round(100 * u.used / u.total, 1) if u.total else None


def sweep(scratch: Path, now: float) -> list[str]:
    """Remove subdirectories of scratch older than a day (a run that died); returns their names."""
    if scratch.is_symlink() or not scratch.is_dir():
        return []
    gone = []
    with os.scandir(scratch) as it:
        for e in it:
            # shortcut: a run is judged by its top directory's mtime; fine while runs end within the seal deadline (3 h)
            if e.is_dir(follow_symlinks=False) and now - e.stat(follow_symlinks=False).st_mtime > SCRATCH_AGE_S:
                try:
                    shutil.rmtree(e.path)  # fd-based on Linux: never follows a symlink inside
                    gone.append(e.name)
                except OSError as err:
                    print(f"sitewatch: could not remove scratch {e.name}: {type(err).__name__}", file=sys.stderr)
    return gone


def fixity(
    runs_dir: Path,
    *,
    scratch: Path | None = None,
    apprise_url: str | None = None,
    hc_ping_url: str | None = None,
    alert: Callable[[str, str, str], None] = notify.apprise,
    clock: Callable[[], float] = time.time,
) -> dict:
    swept = sweep(scratch, clock()) if scratch else []
    res = {"time": _now()} | check(runs_dir)
    res["usage_pct"] = pct = usage_pct(runs_dir)
    prev = runs._load(runs_dir / "fixity.json")
    prev_level = prev.get("alerted_level") if isinstance(prev, dict) else 0
    prev_level = prev_level if prev_level in (0, *LEVELS) else 0
    level = next((lv for lv in LEVELS if pct is not None and pct >= lv), 0)

    def send(title: str, body: str) -> bool:
        if not apprise_url:
            return False
        try:
            alert(apprise_url, title, body)
            return True
        except Exception as e:  # noqa: BLE001
            print(f"sitewatch: fixity alert failed: {type(e).__name__}", file=sys.stderr)
            return False

    failed = bool(res["missing"] or res["mismatched"])
    if failed:
        send(f"sitewatch fixity: {res['missing']} missing, {res['mismatched']} mismatched",
             "\n".join(res["problems"]))
    # once per upward crossing; a failed email keeps the old level so the next run tries again
    if level > prev_level and not send(f"sitewatch: runs volume {pct}% used",
                                       f"The runs volume passed {level}% use ({pct}%)."):
        level = prev_level
    res["alerted_level"] = level
    if swept:
        print(f"sitewatch: removed {len(swept)} stale scratch dir(s): {' '.join(swept)}")

    tmp = runs_dir / ".fixity.json.tmp"
    _write(tmp, json.dumps(res, indent=2))
    os.replace(tmp, runs_dir / "fixity.json")  # rename replaces a symlink itself, never its target

    if hc_ping_url:
        try:
            notify.heartbeat(hc_ping_url, not failed)
        except Exception as e:  # noqa: BLE001, the ping URL is a secret, so only the error type is printed
            print(f"sitewatch: fixity heartbeat failed: {type(e).__name__}", file=sys.stderr)
    return res
