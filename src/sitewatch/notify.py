import logging
from urllib.parse import urlsplit, urlunsplit

import apprise as _apprise
import httpx

logging.getLogger("apprise").setLevel(logging.ERROR)  # apprise logs can echo service URLs with tokens


def apprise(url: str, title: str, body: str) -> None:
    a = _apprise.Apprise()
    a.add(url)
    if not a.notify(title=title, body=body):
        raise RuntimeError("apprise notification failed")


def fail_url(ping_url: str) -> str:
    p = urlsplit(ping_url)
    return urlunsplit(p._replace(path=p.path.rstrip("/") + "/fail"))


def heartbeat(ping_url: str, ok: bool) -> None:
    httpx.get(ping_url if ok else fail_url(ping_url), timeout=10).raise_for_status()
