import hashlib
import hmac
import ipaddress
import logging
import os
import re
import secrets
import socket
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import jwt
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import (
    FileResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates

from sitewatch import access, jobs, runs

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
DEV_HOSTS = {"localhost", "127.0.0.1", "::1"}
log = logging.getLogger(__name__)
JOB_NAME = re.compile(r"archive-manual-[0-9]{14}")
MAX_FORM_BYTES = 256 * 1024
MANUAL_JOB_INTERVAL = 120
FORM = "application/x-www-form-urlencoded"


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


@dataclass(frozen=True)
class Settings:
    runs_dir: Path
    public_base_url: str = ""
    replay_base_url: str = ""
    require_access_jwt: bool = False
    cf_access_team_domain: str = ""
    cf_access_aud: str = ""
    form_secret: str = field(default="", repr=False)

    def __post_init__(self):
        if self.require_access_jwt:
            if not (self.cf_access_team_domain and self.cf_access_aud and self.form_secret):
                raise ValueError("REQUIRE_ACCESS_JWT needs CF_ACCESS_TEAM_DOMAIN, CF_ACCESS_AUD and FORM_SECRET")
            if not re.fullmatch(r"[a-z0-9.-]+", self.cf_access_team_domain):
                raise ValueError("CF_ACCESS_TEAM_DOMAIN must be a bare host name")
        if not self.form_secret:
            # Tokens then only last for this process; set FORM_SECRET for multiple replicas.
            object.__setattr__(self, "form_secret", secrets.token_hex(32))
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
        return cls(
            Path(env.get("RUNS_DIR") or "/work/runs"), g("PUBLIC_BASE_URL"), g("REPLAY_BASE_URL"),
            require_access_jwt=env.get("REQUIRE_ACCESS_JWT") == "1",
            cf_access_team_domain=g("CF_ACCESS_TEAM_DOMAIN").lower(), cf_access_aud=g("CF_ACCESS_AUD"),
            form_secret=env.get("FORM_SECRET") or "",
        )

    @property
    def app_origin(self) -> str:
        u = urlsplit(self.public_base_url)
        return f"{u.scheme}://{u.netloc}".lower()

    def form_token(self, email: str, t: float, hours_ago: int = 0) -> str:
        msg = f"{email}|{int(t // 3600) - hours_ago}".encode()
        return hmac.new(self.form_secret.encode(), msg, hashlib.sha256).hexdigest()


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

    def __init__(self, app, settings: Settings, jwks: access.JWKSource | None = None):
        self.app, self.s = app, settings
        if settings.require_access_jwt and jwks is None:
            jwks = access.jwks_client(settings.cf_access_team_domain)
        self.jwks = jwks

    async def deny(self, scope, receive, send, status: int, text: str):
        await PlainTextResponse(text, status_code=status, headers=self.hdr("/", False, False))(scope, receive, send)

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
        # Probes reach the pod by IP, so health answers on any host and without Access.
        if path == "/healthz" and scope["method"] in ("GET", "HEAD"):
            return await PlainTextResponse("ok", headers=self.hdr("/", False, False))(scope, receive, send)
        if any(c in path for c in "\n\r\x00"):
            return await self.deny(scope, receive, send, 404, "not found")
        role = self.role(host)
        if role is None or not HOST_RULES[role](path):
            return await self.deny(scope, receive, send, 404, "not found")
        if self.s.require_access_jwt:
            token = next((v.decode("latin-1") for k, v in scope["headers"] if k == b"cf-access-jwt-assertion"), "")
            try:
                email = await run_in_threadpool(
                    access.verify_access_jwt, token, self.s.cf_access_team_domain, self.s.cf_access_aud, self.jwks
                )
            except jwt.PyJWTError:
                return await self.deny(scope, receive, send, 403, "forbidden")
            scope.setdefault("state", {})["access_email"] = email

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


def create_app(
    settings: Settings,
    *,
    jwks: access.JWKSource | None = None,
    batch=None,
    resolve: Callable = socket.getaddrinfo,
    clock: Callable[[], float] = time.time,
) -> Starlette:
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
        started = request.query_params.get("started", "")
        return page(request, "index.html", {
            "runs": shown, "more": more, "started": started if JOB_NAME.fullmatch(started) else None,
            "can_archive": user(request) is not None,
            "token": settings.form_token(user(request) or "dev", clock()),
        })

    def user(request: Request) -> str | None:
        email = getattr(request.state, "access_email", None)
        if email or settings.require_access_jwt:
            return email
        # Without Access only a single-host dev server, reached as localhost from loopback, may start jobs.
        return "dev" if settings.single_host and request.url.hostname in DEV_HOSTS and loopback_peer(request) else None

    def loopback_peer(request: Request) -> bool:
        try:
            a = ipaddress.ip_address(request.client.host if request.client else "")
        except ValueError:
            return False
        return (a.ipv4_mapped or a).is_loopback if a.version == 6 else a.is_loopback

    k8s_batch = [batch]
    guard = {"lock": threading.Lock(), "last": None, "by_email": {}}

    def limited(email: str, now: float) -> bool:
        recent = lambda t: t is not None and now - t < MANUAL_JOB_INTERVAL
        return recent(guard["last"]) or recent(guard["by_email"].get(email))

    def get_batch():
        if k8s_batch[0] is None:
            from kubernetes import client, config

            config.load_incluster_config()
            k8s_batch[0] = client.BatchV1Api()
        return k8s_batch[0]

    def start_job(urls: list[str], email: str) -> Response:
        busy = PlainTextResponse("an archive job was started recently; try again in two minutes", status_code=429)
        if limited(email, clock()):  # before DNS, so a refused request costs no lookups
            return busy
        try:
            jobs.check_hosts(jobs.validate_urls(urls, https_only=not settings.single_host), resolve)
        except ValueError as e:
            return PlainTextResponse(str(e), status_code=400)
        from kubernetes.client.exceptions import ApiException

        with guard["lock"]:
            now = clock()
            if limited(email, now):
                return busy
            try:
                name = jobs.create_archive_job(urls, get_batch(), now=datetime.fromtimestamp(now, UTC))
            except jobs.JobBusy as e:
                return PlainTextResponse(str(e), status_code=409)
            except ApiException as e:
                if e.status == 409:
                    return PlainTextResponse("an archive job with this name already exists", status_code=409)
                log.warning("creating archive job failed: Kubernetes API status %s", e.status)
                return PlainTextResponse("could not start the archive job", status_code=502)
            except Exception as e:  # noqa: BLE001  any client failure (config, urllib3 retries) is a plain 502
                log.warning("creating archive job failed: %s", type(e).__name__)
                return PlainTextResponse("could not start the archive job", status_code=502)
            guard["last"] = guard["by_email"][email] = now
        return RedirectResponse(f"{base}/?started={name}", status_code=303)

    async def archive(request: Request) -> Response:
        expected = (f"{request.url.scheme}://{request.url.netloc}" if settings.single_host
                    else settings.app_origin).lower()
        if (request.headers.get("sec-fetch-site") != "same-origin"
                or (request.headers.get("origin") or "").lower() != expected):
            return PlainTextResponse("cross-origin request refused", status_code=403)
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != FORM:
            return PlainTextResponse(f"expected {FORM}", status_code=415)
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_FORM_BYTES:
                return PlainTextResponse("form too large", status_code=413)
        try:
            form = parse_qs(body.decode(), keep_blank_values=True, max_num_fields=10)
        except ValueError:  # includes UnicodeDecodeError
            return PlainTextResponse("bad form", status_code=400)
        email, now = user(request), clock()
        token = form.get("token", [""])[0]
        if email is None or not any(
            hmac.compare_digest(token.encode(), settings.form_token(email, now, h).encode()) for h in (0, 1)
        ):
            return PlainTextResponse("form expired or invalid; reload the page", status_code=403)
        urls = [u.strip() for u in form.get("urls", [""])[0].splitlines() if u.strip()]
        return await run_in_threadpool(start_job, urls, email)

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
            Route("/archive", archive, methods=["POST"]),
            Mount("/replay", StaticFiles(directory=HERE / "static/replay")),
        ],
    )
    app.add_middleware(Gate, settings=settings, jwks=jwks)
    return app


def app() -> Starlette:
    """uvicorn entry point: uvicorn --factory sitewatch.web:app"""
    return create_app(Settings.from_env())
