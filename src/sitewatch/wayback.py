import time
from collections.abc import Callable

import httpx

SAVE = "https://web.archive.org/save"


class WaybackError(Exception):
    pass


def _headers(access: str, secret: str) -> dict:
    return {"Authorization": f"LOW {access}:{secret}", "Accept": "application/json"}


def _json(r: httpx.Response) -> dict:
    if r.status_code == 429:
        raise WaybackError("rate limited by Wayback (429)")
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
    if not j.get("job_id"):
        raise WaybackError(str(j.get("message") or "Wayback returned no job_id"))
    return j["job_id"]


def poll(
    job_id: str,
    timeout_s: int = 600,
    *,
    access: str,
    secret: str,
    interval: float = 5,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> dict:
    deadline = clock() + timeout_s
    while True:
        j = _json(httpx.get(f"{SAVE}/status/{job_id}", headers=_headers(access, secret), timeout=30))
        status = j.get("status", "error")
        if status != "pending" or clock() >= deadline:
            break
        sleep(interval)
    ts, orig = j.get("timestamp"), j.get("original_url")
    return {
        "status": status,
        "timestamp": ts,
        "original_url": orig,
        "message": j.get("message") or (f"still pending after {timeout_s}s" if status == "pending" else None),
        "url": f"https://web.archive.org/web/{ts}/{orig}" if status == "success" and ts and orig else None,
    }
