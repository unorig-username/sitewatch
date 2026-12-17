from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

import httpx


class CDError(Exception):
    def __init__(self, status: int, body: str):
        super().__init__(f"changedetection returned {status}: {body[:200]}")
        self.status = status
        self.body = body


class WatchRejected(CDError):
    """POST /watch answered 4xx: no watch was created."""


def _norm(url: str) -> tuple[str, str, str, str]:
    u = urlsplit(str(url).strip())
    return u.scheme.lower(), u.netloc.lower(), u.path.rstrip("/"), u.query


MAX_EPOCH = 4102444800  # 2100-01-01, anything later is not a real change time


@dataclass(frozen=True)
class Target:
    url: str
    scope: Literal["page", "host"]
    uuid: str | None
    title: str
    last_changed: int | None = None  # changedetection epoch seconds
    wayback: bool = True  # False: tagged no-wayback, never submitted to web.archive.org


class CDClient:
    def __init__(self, base_url: str, api_key: str, http: httpx.Client | None = None):
        self._http = http or httpx.Client(timeout=30)
        self._base = base_url.rstrip("/") + "/api/v1"
        self._headers = {"x-api-key": api_key}

    def _req(self, method: str, path: str, **kw) -> httpx.Response:
        r = self._http.request(method, self._base + path, headers=self._headers, **kw)
        if not r.is_success:
            raise CDError(r.status_code, r.text)
        return r

    def watch_index(self, tag: str | None = None) -> dict[str, dict]:
        """Watches keyed by uuid, as the API returns them."""
        return self._req("GET", "/watch", params={"tag": tag} if tag else None).json()

    def watches(self, tag: str | None = None) -> list[dict]:
        return list(self.watch_index(tag).values())

    def archive_targets(self) -> list[Target]:
        found: dict[str, Target] = {}
        no_wb = {w["url"] for w in self._no_wayback_watches()}
        for tag, scope in (("archive", "page"), ("archive-site", "host")):
            for w in self.watches(tag):
                lc = w.get("last_changed")
                lc = lc if isinstance(lc, int) and not isinstance(lc, bool) and 0 <= lc <= MAX_EPOCH else None
                found[w["url"]] = Target(w["url"], scope, w.get("uuid"), w.get("title") or "", lc, w["url"] not in no_wb)
        return sorted(found.values(), key=lambda t: t.url)

    def _no_wayback_watches(self) -> list[dict]:
        # Same tag filter as archive/archive-site; an API error here fails the whole call (fail closed).
        # An unknown tag filters to nothing, so a renamed or deleted tag must not quietly re-enable Wayback.
        if "no-wayback" not in self.tag_index():
            raise CDError(409, "tag 'no-wayback' is missing in changedetection; create it before archiving")
        return self.watches("no-wayback")

    def no_wayback_hosts(self) -> list[str]:
        """Hosts of every watch tagged no-wayback, archived or not. A watch without a host fails the call."""
        hosts = set()
        for w in self._no_wayback_watches():
            h = urlsplit(str(w["url"]).removeprefix("source:")).hostname
            if not h:
                raise CDError(422, f"no-wayback watch without a host: {str(w['url'])[:80]!r}")
            hosts.add(h)
        return sorted(hosts)

    def history(self, uuid: str) -> list[str]:
        r = self._req("GET", f"/watch/{uuid}/history")
        return sorted(r.json(), key=int, reverse=True)

    def diff(self, uuid: str, frm: str, to: str) -> str:
        return self._req("GET", f"/watch/{uuid}/difference/{frm}/{to}").text

    def diff_capped(self, uuid: str, frm: str, to: str, limit: int) -> tuple[bytes, bool]:
        """At most limit bytes of the diff, read as a stream; True when there was more."""
        with self._http.stream("GET", f"{self._base}/watch/{uuid}/difference/{frm}/{to}",
                               headers=self._headers) as r:
            if not r.is_success:
                raise CDError(r.status_code, r.read()[:200].decode(errors="replace"))
            buf = b""
            for chunk in r.iter_bytes():
                buf += chunk
                if len(buf) > limit:
                    return buf[:limit], True
        return buf, False

    def _tag_uuid(self, name: str, existing: dict[str, str]) -> str:
        if name not in existing:
            existing[name] = self._req("POST", "/tag", json={"title": name}).json()["uuid"]
        return existing[name]

    def tag_index(self) -> dict[str, str]:
        """Tag title to uuid."""
        return {t["title"]: t["uuid"] for t in self._req("GET", "/tags").json().values()}

    def add_watch(self, url: str, tags: list[str]) -> str:
        existing = self.tag_index()
        return self.create_watch(url, [self._tag_uuid(name, existing) for name in tags])

    def create_watch(self, url: str, tag_ids: list[str]) -> str:
        """POST the watch. Raises WatchRejected only when nothing was created."""
        try:
            r = self._req("POST", "/watch", json={"url": url, "tags": tag_ids})
        except CDError as e:
            if 400 <= e.status < 500:
                raise WatchRejected(e.status, e.body) from None
            raise
        try:
            return r.json()["uuid"]
        except (ValueError, KeyError, TypeError):
            pass  # spec says the body is plain "OK", so find the new watch by url
        want = _norm(url)
        for key, w in self.watch_index().items():
            if isinstance(w, dict) and _norm(w.get("url", "")) == want:
                return str(w.get("uuid") or key)
        raise CDError(r.status_code, "watch not found after create")
