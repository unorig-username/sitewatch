"""Cluster-only listener: one route the archive Job uses instead of talking to changedetection itself."""

import hmac
from dataclasses import asdict

import httpx
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, Response
from starlette.routing import Route

from sitewatch.cd import CDError
from sitewatch.web import Gate

MIN_TOKEN = 32


class _Headers:
    """Same no-store/nosniff headers the app sends, on every response including 404/405."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        async def wrapped(msg):
            if msg["type"] == "http.response.start":
                h = [(k, v) for k, v in msg["headers"] if k.lower() != b"cache-control"]
                h += [(k.lower().encode(), v.encode()) for k, v in Gate.hdr("/", False, False).items()]
                msg = {**msg, "headers": h}
            await send(msg)

        await self.app(scope, receive, wrapped)


def create_internal_app(token: str, cd) -> Starlette:
    """cd is a CDClient. No Access JWT here: only the archive Job reaches this port (NetworkPolicy)."""
    if len(token) < MIN_TOKEN:
        raise ValueError(f"INTERNAL_TOKEN must be at least {MIN_TOKEN} characters")
    want = token.encode()

    async def targets(request: Request) -> Response:
        got = request.headers.get("x-internal-token", "").encode("latin-1")
        if not hmac.compare_digest(got, want):
            return PlainTextResponse("forbidden", status_code=403)
        try:
            found, no_wb = await run_in_threadpool(lambda: (cd.archive_targets(), cd.no_wayback_hosts()))
        except (CDError, httpx.HTTPError, ValueError, KeyError, TypeError):
            return PlainTextResponse("changedetection unavailable", status_code=502)
        # no_wayback: hosts of ALL no-wayback watches, also those not tagged archive/archive-site
        return JSONResponse({"targets": [asdict(t) for t in found], "no_wayback": no_wb})

    app = Starlette(routes=[Route("/internal/targets", targets, methods=["GET"])])
    app.router.redirect_slashes = False  # anything but the exact path is a 404, not a redirect
    app.add_middleware(_Headers)
    return app
