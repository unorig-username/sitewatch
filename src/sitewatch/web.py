import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, PlainTextResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates

from sitewatch import runs

HERE = Path(__file__).parent
PAGE_SIZE = 200
# replayweb.page needs a same-origin service worker, blob workers and wasm; nothing remote.
CSP = (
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


@dataclass(frozen=True)
class Settings:
    runs_dir: Path
    public_base_url: str = ""

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> Settings:
        return cls(Path(env.get("RUNS_DIR") or "/work/runs"), (env.get("PUBLIC_BASE_URL") or "").rstrip("/"))


def _serve_run_file(root: Path, rel: str) -> Path | None:
    """Resolve rel under root, or None. Allowlisted names only, no symlink at any level."""
    parts = rel.split("/")
    if any(p in ("", ".", "..") or "\\" in p or "\x00" in p for p in parts):
        return None
    name = parts[-1]
    if not (rel == "hashes.log" or name == "status.json" or name.endswith((".wacz", ".sha256", ".ots"))):
        return None
    cur = root
    for p in parts:
        cur = cur / p
        if cur.is_symlink():
            return None
    return cur if cur.is_file() and cur.resolve().is_relative_to(root.resolve()) else None


def create_app(settings: Settings) -> Starlette:
    templates = Jinja2Templates(directory=HERE / "templates")  # autoescape on; no |safe anywhere
    base = settings.public_base_url.rstrip("/")

    def page(request: Request, name: str, ctx: dict, status: int = 200) -> Response:
        return templates.TemplateResponse(request, name, {"base": base, **ctx}, status_code=status)

    async def index(request: Request) -> Response:
        before = request.query_params.get("before")
        before = before if before and runs.valid_stamp(before) else None
        names = runs.stamps(settings.runs_dir, before)
        shown = [runs.read(settings.runs_dir / n) for n in names[:PAGE_SIZE]]
        more = shown[-1].stamp if len(names) > PAGE_SIZE else None
        return page(request, "index.html", {"runs": shown, "more": more})

    async def run_page(request: Request) -> Response:
        stamp = request.path_params["stamp"]
        d = settings.runs_dir / stamp
        if not runs.valid_stamp(stamp) or d.is_symlink() or not d.is_dir():
            return PlainTextResponse("not found", status_code=404)
        return page(request, "run.html", {"run": runs.read(d)})

    async def run_file(request: Request) -> Response:
        f = _serve_run_file(settings.runs_dir, request.path_params["path"])
        if f is None:
            return PlainTextResponse("not found", status_code=404)
        return FileResponse(f, media_type=TYPES.get(f.suffix, "application/octet-stream"))

    async def sw(request: Request) -> Response:
        return FileResponse(
            HERE / "static/replay/sw.js", media_type="text/javascript", headers={"Service-Worker-Allowed": "/"}
        )

    async def secure(request: Request, call_next) -> Response:
        r = await call_next(request)
        r.headers["X-Content-Type-Options"] = "nosniff"
        if r.headers.get("content-type", "").startswith("text/html"):
            r.headers["Content-Security-Policy"] = CSP
            r.headers["Referrer-Policy"] = "no-referrer"
            r.headers["X-Frame-Options"] = "SAMEORIGIN"
        return r

    return Starlette(
        routes=[
            Route("/", index),
            Route("/run/{stamp}", run_page),
            Route("/runs/{path:path}", run_file),
            Route("/replay/sw.js", sw),
            Mount("/replay", StaticFiles(directory=HERE / "static/replay")),
        ],
        middleware=[Middleware(BaseHTTPMiddleware, dispatch=secure)],
    )


def app() -> Starlette:
    """uvicorn entry point: uvicorn --factory sitewatch.web:app"""
    return create_app(Settings.from_env())
