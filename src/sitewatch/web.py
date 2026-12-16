import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import FileResponse, PlainTextResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates

from sitewatch import runs

HERE = Path(__file__).parent
PAGE_SIZE = 200
APP_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; "
    "base-uri 'none'; frame-ancestors 'self'"
)
# replayweb.page needs a same-origin service worker, blob workers and wasm; nothing remote.
REPLAY_CSP = (
    "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; media-src 'self' blob:; font-src 'self' data:; connect-src 'self'; "
    "worker-src 'self' blob:; frame-src 'self'; frame-ancestors 'self'; object-src 'none'; "
    "base-uri 'none'; form-action 'self'"
)
TYPES = {
    ".wacz": "application/octet-stream",
    ".json": "application/json",
    ".sha256": "text/plain; charset=utf-8",
    ".log": "text/plain; charset=utf-8",
    ".ots": "application/octet-stream",
}
# Paths that only the replay host may serve. Everything else belongs to the app host.
REPLAY_ONLY = re.compile(r"/replay/.*|/run/[0-9]{8}T[0-9]{6}Z/replay", re.DOTALL)
# Paths the replay host serves: the table below is the whole host dispatch.
REPLAY_HOST_OK = re.compile(
    r"/replay/.*|/run/[0-9]{8}T[0-9]{6}Z/replay|/runs/[0-9]{8}T[0-9]{6}Z/.+\.wacz", re.DOTALL
)
HOST_RULES = {
    "app": lambda path: not REPLAY_ONLY.fullmatch(path),
    "replay": lambda path: bool(REPLAY_HOST_OK.fullmatch(path)),
    "all": lambda path: True,
}


LOCAL = {"localhost", "127.0.0.1"}


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


@dataclass(frozen=True)
class Settings:
    runs_dir: Path
    public_base_url: str = ""
    replay_base_url: str = ""

    def __post_init__(self):
        for name in ("public_base_url", "replay_base_url"):
            u = urlsplit(getattr(self, name))
            if getattr(self, name) and not (u.scheme and u.hostname):
                raise ValueError(f"{name} must be an absolute URL with a scheme and host")
            if u.hostname and u.scheme != "https" and not (u.scheme == "http" and u.hostname in LOCAL):
                raise ValueError(f"{name} must use https (http only for localhost)")
        if bool(self.public_base_url) != bool(self.replay_base_url):
            raise ValueError("set both PUBLIC_BASE_URL and REPLAY_BASE_URL, or neither")
        if self.single_host is False and self.app_host == self.replay_host:
            raise ValueError("PUBLIC_BASE_URL and REPLAY_BASE_URL must use different hosts")

    @property
    def single_host(self) -> bool:
        return not (self.public_base_url or self.replay_base_url)

    @property
    def app_host(self) -> str:
        return _host(self.public_base_url)

    @property
    def replay_host(self) -> str:
        return _host(self.replay_base_url)

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> Settings:
        g = lambda k: (env.get(k) or "").rstrip("/")
        return cls(Path(env.get("RUNS_DIR") or "/work/runs"), g("PUBLIC_BASE_URL"), g("REPLAY_BASE_URL"))


def _serve_run_file(root: Path, rel: str) -> Path | None:
    """Resolve rel under root, or None. Allowlisted names only, no symlink at any level."""
    parts = rel.split("/")
    if any(p in ("", ".", "..") or "\\" in p or "\x00" in p for p in parts):
        return None
    name = parts[-1]
    if rel != "hashes.log" and not (
        runs.valid_stamp(parts[0]) and (name == "status.json" or name.endswith((".wacz", ".sha256", ".ots")))
    ):
        return None
    cur = root
    for p in parts:
        cur = cur / p
        if cur.is_symlink():
            return None
    return cur if cur.is_file() and cur.resolve().is_relative_to(root.resolve()) else None


class Gate:
    """Pure ASGI: host dispatch, security headers. Keeps Range responses streaming untouched."""

    def __init__(self, app, settings: Settings):
        self.app, self.s = app, settings

    def role(self, host: str) -> str | None:
        if self.s.single_host:
            return "all"
        return {self.s.app_host: "app", self.s.replay_host: "replay"}.get(host) if host else None

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        host = next((v.decode("latin-1") for k, v in scope["headers"] if k == b"host"), "")
        host = host.rsplit(":", 1)[0].lower() if not host.endswith("]") else host.lower()
        path = scope["path"]
        if any(c in path for c in "\n\r\x00"):
            return await PlainTextResponse("not found", status_code=404, headers=self.hdr("/", False))(
                scope, receive, send
            )
        role = self.role(host)
        if role is None or not HOST_RULES[role](path):
            return await PlainTextResponse("not found", status_code=404, headers=self.hdr(path, False))(
                scope, receive, send
            )

        async def wrapped(msg):
            if msg["type"] == "http.response.start":
                h = [(k, v) for k, v in msg["headers"] if k.lower() not in (b"cache-control",)]
                html = any(k.lower() == b"content-type" and v.startswith(b"text/html") for k, v in h)
                have = {k.lower() for k, _ in h}
                for k, v in self.hdr(path, html, msg["status"] == 200).items():
                    if k.lower().encode() not in have:
                        h.append((k.lower().encode(), v.encode()))
                msg = {**msg, "headers": h}
            await send(msg)

        await self.app(scope, receive, wrapped)

    @staticmethod
    def hdr(path: str, html: bool, ok: bool = True) -> dict[str, str]:
        h = {"X-Content-Type-Options": "nosniff"}
        h["Cache-Control"] = "public, max-age=86400" if ok and path.startswith("/replay/") else "private, no-store"
        if html:
            h.update({
                "Content-Security-Policy": REPLAY_CSP if REPLAY_ONLY.fullmatch(path) else APP_CSP,
                "Referrer-Policy": "no-referrer",
                "X-Frame-Options": "SAMEORIGIN",
                "Cross-Origin-Opener-Policy": "same-origin",
                "Cross-Origin-Resource-Policy": "same-origin",
            })
        return h


def create_app(settings: Settings) -> Starlette:
    templates = Jinja2Templates(directory=HERE / "templates")  # autoescape on; no |safe anywhere
    base, replay_base = settings.public_base_url, settings.replay_base_url

    def page(request: Request, name: str, ctx: dict) -> Response:
        return templates.TemplateResponse(request, name, {"base": base, "replay_base": replay_base, **ctx})

    def get_run(stamp: str) -> runs.RunStatus | None:
        d = settings.runs_dir / stamp
        if not runs.valid_stamp(stamp) or d.is_symlink() or not d.is_dir():
            return None
        return runs.read(d)

    def index(request: Request) -> Response:
        before = request.query_params.get("before")
        before = before if before and runs.valid_stamp(before) else None
        names = runs.stamps(settings.runs_dir, before)
        shown = [runs.read(settings.runs_dir / n) for n in names[:PAGE_SIZE]]
        more = shown[-1].stamp if len(names) > PAGE_SIZE else None
        return page(request, "index.html", {"runs": shown, "more": more})

    def run_page(request: Request) -> Response:
        run = get_run(request.path_params["stamp"])
        return PlainTextResponse("not found", status_code=404) if run is None else page(request, "run.html", {"run": run})

    def replay_page(request: Request) -> Response:
        run = get_run(request.path_params["stamp"])
        if run is None or run.wacz_url is None:
            return PlainTextResponse("not found", status_code=404)
        return page(request, "replay.html", {"run": run})

    def run_file(request: Request) -> Response:
        f = _serve_run_file(settings.runs_dir, request.path_params["path"])
        if f is None:
            return PlainTextResponse("not found", status_code=404)
        return FileResponse(f, media_type=TYPES.get(f.suffix, "application/octet-stream"))

    app = Starlette(
        routes=[
            Route("/", index),
            Route("/run/{stamp}", run_page),
            Route("/run/{stamp}/replay", replay_page),
            Route("/runs/{path:path}", run_file),
            Mount("/replay", StaticFiles(directory=HERE / "static/replay")),
        ],
    )
    app.add_middleware(Gate, settings=settings)
    return app


def app() -> Starlette:
    """uvicorn entry point: uvicorn --factory sitewatch.web:app"""
    return create_app(Settings.from_env())
