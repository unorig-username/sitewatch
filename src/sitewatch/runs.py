import json
import re
import shutil
from dataclasses import dataclass, field
from datetime import datetime
from functools import cached_property
from pathlib import Path
from urllib.parse import quote

STAMP_RE = re.compile(r"[0-9]{8}T[0-9]{6}Z")
STATUS_CAP = 256 * 1024
PAGES_CAP = 500
R2_FILES_CAP = 50
_STATES = {"ok", "partial", "failed", "empty"}
_CAPTURE_STATES = {"ok", "partial", "failed", "unchanged", "sealing"}
CAPTURES_CAP = 500
KEY_RE = re.compile(r"[A-Za-z0-9-]{1,64}")


def valid_stamp(s: str) -> bool:
    return bool(STAMP_RE.fullmatch(s))


def _s(v, limit: int = 500) -> str:
    return "" if v is None else str(v)[:limit]


def _d(v) -> dict:
    return v if isinstance(v, dict) else {}


def human(n) -> str:
    if not isinstance(n, int) or isinstance(n, bool) or n < 0:
        return "?"
    x = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if x < 1024 or unit == "TB":
            return f"{int(x)} B" if unit == "B" else f"{x:.1f} {unit}"
        x /= 1024
    return "?"


def _http(u) -> str | None:
    u = _s(u)
    return u if u.startswith(("https://", "http://")) else None


def _int(v) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def _when(stamp: str) -> str:
    try:
        return datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return stamp


def _wacz(w) -> dict:
    w = _d(w)
    return {
        "path": _s(w.get("path")),
        "size": human(w.get("bytes")),
        "sha256": _s(w.get("sha256"), 64),
        "ots": _s(w.get("ots")),
        "ots_state": _s(w.get("ots_state")) or "none",
        "restamped": w.get("restamped") is True,
    }


def _r2(r, reason="") -> dict | None:
    if not isinstance(r, dict):
        return None
    files = _d(r.get("files"))
    return {"ok": r.get("ok") is True, "skipped": r.get("skipped") is True, "reason": _s(reason),
            "error": _s(r.get("error")),
            "files": [(_s(k, 200), _s(v, 50)) for k, v in list(files.items())[:R2_FILES_CAP]]}


@dataclass
class RunStatus:
    stamp: str
    state: str = "unknown"
    raw: dict = field(default_factory=dict)

    @property
    def when(self) -> str:
        return _when(self.stamp)

    @property
    def on_demand(self) -> bool:
        return self.raw.get("on_demand") is True

    @property
    def v2(self) -> bool:
        return self.raw.get("version") == 2

    @property
    def wacz(self) -> dict:
        return _wacz(self.raw.get("wacz"))

    def _raw_pages(self):
        """(capture key, page) of every recorded page: a v2 run's pages live inside its captures."""
        if not self.v2:
            pages = self.raw.get("pages")
            yield from (("", p) for p in (pages if isinstance(pages, list) else []))
            return
        for c in self._raw_captures:
            k = c.get("key") if isinstance(c.get("key"), str) and KEY_RE.fullmatch(c["key"]) else ""
            pages = c.get("pages")
            yield from ((k, p) for p in (pages if isinstance(pages, list) else []))

    @cached_property
    def _raw_captures(self) -> list[dict]:
        cs = self.raw.get("captures") if self.v2 else None
        return [_d(c) for c in cs[:CAPTURES_CAP]] if isinstance(cs, list) else []

    @cached_property
    def _summary(self) -> tuple[list[dict], int, int, int, bool]:
        """One pass: (first PAGES_CAP display rows, total, crawled, wayback ok, any existing)."""
        shown, total, crawled, wb_ok, existing = [], 0, 0, 0, False
        for key, p in self._raw_pages():
            p = _d(p)
            wb = _d(p.get("wayback"))
            total += 1
            crawled += p.get("crawled") is True
            wb_ok += wb.get("status") == "success"
            existing = existing or wb.get("existing") is True
            if len(shown) < PAGES_CAP:
                shown.append({
                    "key": key,
                    "url": _s(p.get("url")),
                    "crawled": p.get("crawled") is True,
                    "wb_status": _s(wb.get("status")) or "unknown",
                    "wb_url": _http(wb.get("url")),
                    "wb_message": _s(wb.get("message")),
                    "wb_existing": wb.get("existing") is True,
                })
        return shown, total, crawled, wb_ok, existing

    @property
    def pages(self) -> list[dict]:
        return self._summary[0]

    @property
    def pages_more(self) -> int:
        return max(0, self._summary[1] - PAGES_CAP)

    @property
    def crawled(self) -> tuple[int, int]:
        return self._summary[2], self._summary[1]

    @property
    def wayback(self) -> tuple[int, int]:
        return self._summary[3], self._summary[1]

    @property
    def wb_any_existing(self) -> bool:
        return self._summary[4]

    @property
    def extras(self) -> list[tuple[str, str]]:
        return [(k, _s(self.raw[k])) for k in ("crawl_exit", "wacz_changed", "error", "status_upload", "notify") if k in self.raw]

    @property
    def r2(self) -> dict | None:
        return _r2(self.raw.get("r2"), self.raw.get("r2_reason"))

    @property
    def wacz_url(self) -> str | None:
        """URL path of the WACZ, only when status.json names one inside its own run directory."""
        p = _s(_d(self.raw.get("wacz")).get("path"), 300)
        if not p.endswith(".wacz") or any(seg in ("", ".", "..") for seg in p.split("/")):
            return None
        return f"/runs/{self.stamp}/{quote(p, safe='/')}"

    @cached_property
    def captures(self) -> list[dict]:
        """Display rows of a v2 run's captures; empty for a v1 run."""
        out = []
        for c in self._raw_captures:
            key = c.get("key") if isinstance(c.get("key"), str) and KEY_RE.fullmatch(c["key"]) else ""
            w = _wacz(c.get("wacz"))
            pages = [_d(p) for p in c.get("pages")] if isinstance(c.get("pages"), list) else []
            since = _s(c.get("unchanged_since"), 20)
            kept = c.get("kept") is True
            # only the per-capture layout <key>/<key>.wacz is served, never a path status.json makes up
            url = f"/runs/{self.stamp}/{key}/{key}.wacz" if key and kept and w["path"] == f"{key}/{key}.wacz" else None
            state = c.get("state")
            out.append({
                "key": key, "title": _s(c.get("title"), 200), "url": _s(c.get("url")),
                "state": state if state in _CAPTURE_STATES else "unknown",
                "changed": c.get("changed") is True, "kept": kept,
                "unchanged_since": since if valid_stamp(since) else "",
                "unchanged_since_when": _when(since) if valid_stamp(since) else "",
                "offsite": c.get("offsite") is True, "wb_opted": c.get("wayback") is True,
                "wacz": w, "r2": _r2(c.get("r2")), "error": _s(c.get("error")),
                "wayback": (sum(_d(p.get("wayback")).get("status") == "success" for p in pages), len(pages)),
                "wacz_url": url, "replay": f"/run/{self.stamp}/{key}/replay" if url else None,
            })
        return out

    @property
    def counts(self) -> dict[str, int]:
        cs = self.captures
        return {"total": len(cs), "changed": sum(c["changed"] for c in cs), "kept": sum(c["kept"] for c in cs),
                "unchanged": sum(c["state"] == "unchanged" for c in cs), "failed": sum(c["state"] == "failed" for c in cs)}

    @property
    def kept_size(self) -> str:
        return human(sum(_int(_d(c.get("wacz")).get("bytes")) or 0 for c in self._raw_captures if c.get("kept") is True))

    def capture(self, key: str) -> dict | None:
        return next((c for c in self.captures if key and c["key"] == key), None)


def _load(p: Path, cap: int = STATUS_CAP):
    """Parsed JSON of a small regular file; None when missing, a symlink, too big or not JSON."""
    try:
        if p.is_symlink():
            return None
        with p.open("rb") as fh:
            raw = fh.read(cap + 1)
        return json.loads(raw) if len(raw) <= cap else None
    except (OSError, ValueError, RecursionError):
        return None


def read(run_dir: Path) -> RunStatus:
    st = RunStatus(run_dir.name)
    data = _load(run_dir / "status.json")
    if isinstance(data, dict):
        st.raw = data
        s = data.get("state")
        st.state = s if s in _STATES else "unknown"
    return st


def stamps(runs_dir: Path, before: str | None = None) -> list[str]:
    try:
        names = [p.name for p in runs_dir.iterdir() if valid_stamp(p.name) and p.is_dir() and not p.is_symlink()]
    except OSError:
        return []
    return sorted((n for n in names if before is None or n < before), reverse=True)


def load(runs_dir: Path, limit: int | None = None, before: str | None = None) -> list[RunStatus]:
    """Newest first. Only status.json is read, never a WACZ."""
    return [read(runs_dir / n) for n in stamps(runs_dir, before)[:limit]]


def get(runs_dir: Path, stamp: str) -> RunStatus | None:
    d = runs_dir / stamp
    if not valid_stamp(stamp) or d.is_symlink() or not d.is_dir():
        return None
    return read(d)


MANIFEST_CAP = 2 * 1024 * 1024


@dataclass
class History:
    """What earlier runs say about each capture key. Stamps sort in time order."""

    attempts: dict[str, str] = field(default_factory=dict)  # key -> stamp of its last attempt (status v2)
    v1_attempts: dict[str, str] = field(default_factory=dict)  # url -> stamp of the last v1 run listing it
    kept: dict[str, dict] = field(default_factory=dict)  # key -> {"stamp", "fingerprint", "r2_ok"} of its last kept capture

    def last_attempt(self, key: str, url: str) -> str | None:
        return max((s for s in (self.attempts.get(key), self.v1_attempts.get(url)) if s), default=None)


def history(runs_dir: Path, before: str | None = None) -> History:
    """From each run older than before: status.json version 2 captures (attempted true counts as an attempt;
    kept true with a str fingerprint is the last kept capture, r2_ok whether its R2 copy is done or not wanted), or for a v1 run every target url of its
    manifest.json as an attempt."""
    h = History()
    for stamp in stamps(runs_dir, before):  # newest first, so setdefault keeps the latest
        st = _load(runs_dir / stamp / "status.json")
        if isinstance(st, dict) and st.get("version") == 2:
            for c in st.get("captures") if isinstance(st.get("captures"), list) else []:
                c = _d(c)
                k = c.get("key")
                if not isinstance(k, str) or not KEY_RE.fullmatch(k):
                    continue
                if c.get("attempted") is True:
                    h.attempts.setdefault(k, stamp)
                if c.get("kept") is True and isinstance(c.get("fingerprint"), str):
                    h.kept.setdefault(k, {"stamp": stamp, "fingerprint": c["fingerprint"],
                                          "r2_ok": _d(c.get("r2")).get("ok") is True})
            continue
        m = _load(runs_dir / stamp / "manifest.json", MANIFEST_CAP)
        if isinstance(m, dict) and m.get("version") is None:
            for t in m.get("targets") if isinstance(m.get("targets"), list) else []:
                if isinstance(_d(t).get("url"), str):
                    h.v1_attempts.setdefault(t["url"], stamp)
    return h


def storage(runs_dir: Path) -> dict:
    """Free and used space of the runs volume, and the last fixity result (RUNS_DIR/fixity.json) if any."""
    out: dict = {"total": "?", "used": "?", "free": "?", "used_pct": None, "fixity": None}
    try:
        u = shutil.disk_usage(runs_dir)
        out.update(total=human(u.total), used=human(u.used), free=human(u.free),
                   used_pct=round(100 * u.used / u.total, 1) if u.total else None)
    except OSError:
        pass
    f = _load(runs_dir / "fixity.json")
    if isinstance(f, dict):
        n = {k: _int(f.get(k)) for k in ("checked", "ok", "missing", "mismatched")}
        pct = f.get("usage_pct")
        out["fixity"] = n | {
            "time": _s(f.get("time"), 40), "bytes": human(f.get("bytes")),
            "usage_pct": pct if isinstance(pct, (int, float)) and not isinstance(pct, bool) else None,
            "good": n["checked"] is not None and n["missing"] == 0 and n["mismatched"] == 0,
        }
    return out
