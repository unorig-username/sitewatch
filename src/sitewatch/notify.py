import apprise as _apprise
import httpx


def apprise(url: str, title: str, body: str) -> None:
    a = _apprise.Apprise()
    a.add(url)
    if not a.notify(title=title, body=body):
        raise RuntimeError("apprise notification failed")


def heartbeat(ping_url: str, ok: bool) -> None:
    httpx.get(ping_url if ok else ping_url.rstrip("/") + "/fail", timeout=10).raise_for_status()
