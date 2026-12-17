import re
import time
from collections.abc import Callable

import httpx

SAVE = "https://web.archive.org/save"
AVAILABLE = "https://archive.org/wayback/available"
EXISTING_RE = re.compile(r"same snapshot|had been made", re.IGNORECASE)


class WaybackError(Exception):
    pass


class RateLimited(WaybackError):
    pass


class Existing(Exception):
    """Wayback already holds a recent capture, so no job was started."""

    def __init__(self, message: str, timestamp: str | None):
        super().__init__(message)
        self.message, self.timestamp = message, timestamp


def clean(s: object, n: int = 200) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(s)).strip()[:n]


def valid_ts(ts: object) -> str | None:
    return ts if isinstance(ts, str) and re.fullmatch(r"[0-9]{14}", ts) else None


def archive_url(ts: object, original_url: object) -> str | None:
    ts = valid_ts(ts)
    return f"https://web.archive.org/web/{ts}/{original_url}" if ts and original_url else None


def _headers(access: str, secret: str) -> dict:
    return {"Authorization": f"LOW {access}:{secret}", "Accept": "application/json"}


def _json(r: httpx.Response) -> dict:
    if r.status_code == 429:
        raise RateLimited("rate limited by Wayback (429)")
    try:
        j = r.json()
    except ValueError:
        raise WaybackError(f"non-JSON response from Wayback ({r.status_code})") from None
    if not isinstance(j, dict):
        raise WaybackError(f"unexpected Wayback response ({r.status_code})")
    return j


def submit(url: str, access: str, secret: str, force: bool) -> str:
    data = {"url": url, "capture_screenshot": "1"}
    if not force:
        data["if_not_archived_within"] = "20h"
    j = _json(httpx.post(SAVE, headers=_headers(access, secret), data=data, timeout=60))
    job = j.get("job_id")
    if not job:
        msg = clean(j.get("message") or "")
        if j.get("timestamp") or EXISTING_RE.search(msg):
            raise Existing(msg, valid_ts(j.get("timestamp")))
        raise WaybackError(msg or "Wayback returned no job_id")
    if not isinstance(job, str) or not re.fullmatch(r"[\w-]+", job):
        raise WaybackError("Wayback returned an invalid job_id")
    return job


def _status(job_id: str, headers: dict, sleep: Callable[[float], None], interval: float) -> dict:
    for attempt in range(4):  # first try plus 3 retries on 429 or network errors
        try:
            r = httpx.get(f"{SAVE}/status/{job_id}", headers=headers, timeout=30)
        except httpx.TransportError:
            if attempt == 3:
                raise
        else:
            if r.status_code != 429 or attempt == 3:
                return _json(r)
        sleep(interval)
    raise AssertionError("unreachable")


def poll(
    job_id: str,
    timeout_s: float = 600,
    *,
    access: str,
    secret: str,
    interval: float = 5,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> dict:
    if not re.fullmatch(r"[\w-]+", job_id):
        raise WaybackError("invalid job_id")
    deadline = clock() + timeout_s
    while True:
        j = _status(job_id, _headers(access, secret), sleep, interval)
        status = j.get("status", "error")
        if status != "pending" or clock() >= deadline:
            break
        sleep(interval)
    ts, orig = valid_ts(j.get("timestamp")), j.get("original_url")
    msg = j.get("message") or (f"still pending after {timeout_s:.0f}s" if status == "pending" else None)
    return {
        "status": status,
        "timestamp": ts,
        "original_url": orig,
        "message": clean(msg) if msg else None,
        "url": archive_url(ts, orig) if status == "success" else None,
    }


def available(url: str) -> str | None:
    """Closest existing capture of url, or None."""
    try:
        j = httpx.get(AVAILABLE, params={"url": url}, timeout=30).json()
        found = j["archived_snapshots"]["closest"]["url"]
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        return None
    return found if isinstance(found, str) and re.match(r"https?://web\.archive\.org/", found) else None
