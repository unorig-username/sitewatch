from dataclasses import dataclass
from typing import Literal

import httpx


class CDError(Exception):
    def __init__(self, status: int, body: str):
        super().__init__(f"changedetection returned {status}: {body[:200]}")
        self.status = status
        self.body = body


@dataclass(frozen=True)
class Target:
    url: str
    scope: Literal["page", "host"]
    uuid: str | None
    title: str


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
        for tag, scope in (("archive", "page"), ("archive-site", "host")):
            for w in self.watches(tag):
                found[w["url"]] = Target(w["url"], scope, w.get("uuid"), w.get("title") or "")
        return sorted(found.values(), key=lambda t: t.url)

    def history(self, uuid: str) -> list[str]:
        r = self._req("GET", f"/watch/{uuid}/history")
        return sorted(r.json(), key=int, reverse=True)

    def diff(self, uuid: str, frm: str, to: str) -> str:
        return self._req("GET", f"/watch/{uuid}/difference/{frm}/{to}").text

    def _tag_uuid(self, name: str, existing: dict[str, str]) -> str:
        if name not in existing:
            existing[name] = self._req("POST", "/tag", json={"title": name}).json()["uuid"]
        return existing[name]

    def tag_index(self) -> dict[str, str]:
        """Tag title to uuid."""
        return {t["title"]: t["uuid"] for t in self._req("GET", "/tags").json().values()}

    def add_watch(self, url: str, tags: list[str], create_tags: bool = True) -> str:
        """With create_tags False every tag must already exist (KeyError otherwise)."""
        existing = self.tag_index()
        ids = [self._tag_uuid(name, existing) if create_tags else existing[name] for name in tags]
        r = self._req("POST", "/watch", json={"url": url, "tags": ids})
        try:
            return r.json()["uuid"]
        except (ValueError, KeyError, TypeError):
            pass  # spec says the body is plain "OK", so find the new watch by url
        for w in self.watches():
            if w["url"] == url:
                return w["uuid"]
        raise CDError(r.status_code, f"watch for {url} not found after create")
