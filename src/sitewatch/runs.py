import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

STAMP_RE = re.compile(r"\d{8}T\d{6}Z")
STATUS_CAP = 256 * 1024
PAGES_CAP = 500
R2_FILES_CAP = 50
_STATES = {"ok", "partial", "failed", "empty"}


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
    for unit in ("B", "KB", "MB", "GB"):
        if x < 1024 or unit == "GB":
            return f"{int(x)} B" if unit == "B" else f"{x:.1f} {unit}"
        x /= 1024
    return "?"


def _http(u) -> str | None:
    u = _s(u)
    return u if u.startswith(("https://", "http://")) else None


@dataclass
class RunStatus:
    stamp: str
    state: str = "unknown"
    raw: dict = field(default_factory=dict)

    @property
    def when(self) -> str:
        try:
            return datetime.strptime(self.stamp, "%Y%m%dT%H%M%SZ").strftime("%Y-%m-%d %H:%M UTC")
        except ValueError:
            return self.stamp

    @property
    def on_demand(self) -> bool:
        return self.raw.get("on_demand") is True

    @property
    def wacz(self) -> dict:
        w = _d(self.raw.get("wacz"))
        return {
            "path": _s(w.get("path")),
            "size": human(w.get("bytes")),
            "sha256": _s(w.get("sha256"), 64),
            "ots": _s(w.get("ots")),
            "ots_state": _s(w.get("ots_state")) or "none",
            "restamped": w.get("restamped") is True,
        }

    def _all_pages(self) -> list[dict]:
        out = []
        for p in self.raw.get("pages") if isinstance(self.raw.get("pages"), list) else []:
            p, wb = _d(p), _d(_d(p).get("wayback"))
            out.append({
                "url": _s(p.get("url")),
                "crawled": p.get("crawled") is True,
                "wb_status": _s(wb.get("status")) or "unknown",
                "wb_url": _http(wb.get("url")),
                "wb_message": _s(wb.get("message")),
                "wb_existing": wb.get("existing") is True,
            })
        return out

    @property
    def pages(self) -> list[dict]:
        return self._all_pages()[:PAGES_CAP]

    @property
    def pages_more(self) -> int:
        return max(0, len(self._all_pages()) - PAGES_CAP)

    @property
    def crawled(self) -> tuple[int, int]:
        pg = self._all_pages()
        return sum(p["crawled"] for p in pg), len(pg)

    @property
    def wayback(self) -> tuple[int, int]:
        pg = self._all_pages()
        return sum(p["wb_status"] == "success" for p in pg), len(pg)

    @property
    def wb_any_existing(self) -> bool:
        return any(p["wb_existing"] for p in self._all_pages())

    @property
    def extras(self) -> list[tuple[str, str]]:
        return [(k, _s(self.raw[k])) for k in ("crawl_exit", "wacz_changed", "error", "status_upload", "notify") if k in self.raw]

    @property
    def r2(self) -> dict | None:
        r = self.raw.get("r2")
        if not isinstance(r, dict):
            return None
        files = _d(r.get("files"))
        return {"ok": r.get("ok") is True, "error": _s(r.get("error")),
                "files": [(_s(k, 200), _s(v, 50)) for k, v in list(files.items())[:R2_FILES_CAP]]}

    @property
    def wacz_url(self) -> str | None:
        """URL path of the WACZ, only when status.json names one inside its own run directory."""
        p = _s(_d(self.raw.get("wacz")).get("path"), 300)
        if not p.endswith(".wacz") or any(seg in ("", ".", "..") for seg in p.split("/")):
            return None
        return f"/runs/{self.stamp}/{quote(p, safe='/')}"


def read(run_dir: Path) -> RunStatus:
    st = RunStatus(run_dir.name)
    try:
        sp = run_dir / "status.json"
        if sp.is_symlink():
            return st
        with sp.open("rb") as fh:
            raw = fh.read(STATUS_CAP + 1)
        if len(raw) > STATUS_CAP:
            return st
        data = json.loads(raw)
    except (OSError, ValueError, RecursionError):
        return st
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
