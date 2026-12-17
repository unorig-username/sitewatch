import argparse
import asyncio
import os
import sys
import time
from pathlib import Path

import httpx

from sitewatch.cd import CDClient, Target
from sitewatch.plan import (
    check_targets,
    due_captures,
    fetch_targets,
    fit_budget,
    run_plan,
    targets_from_env,
)
from sitewatch.runctx import resolve_run_dir
from sitewatch.seal import SealConfig, seal


def _plan(args: argparse.Namespace) -> int:
    run_dir = resolve_run_dir(Path(args.runs_dir))
    override = os.environ.get("ARCHIVE_URLS", "")
    targets_url = os.environ.get("TARGETS_URL", "")

    def tagged() -> tuple[list[Target], list[str]]:
        if targets_url:
            return fetch_targets(targets_url, os.environ["INTERNAL_TOKEN"])
        # dev only: the archive Job uses TARGETS_URL and holds no changedetection key
        cd = CDClient(os.environ["CD_URL"], os.environ["CD_API_KEY"])
        return check_targets(cd.archive_targets()), cd.no_wayback_hosts()

    archive_all = os.environ.get("ARCHIVE_ALL") == "1"
    no_wayback = None
    try:
        if override.strip():
            watches: list[Target] = []
            try:  # typed URLs on a no-wayback watch's host must stay off Wayback too
                watches, no_wayback = tagged()
            except Exception as e:  # noqa: BLE001, unknown list: seal then submits nothing to Wayback
                print(f"sitewatch: targets unavailable, typed URLs are ad-hoc and Wayback is off: {e}",
                      file=sys.stderr)
            # the manual Job shares the CronJob deadline, so on-demand runs keep the same budget
            targets, skipped = fit_budget(targets_from_env(override, watches))
            if skipped:
                print(f"sitewatch: over the run time budget, not captured: {' '.join(t.url for t in skipped)}",
                      file=sys.stderr)
        else:
            targets, no_wayback = tagged()
            planned = due_captures(targets, run_dir.parent, time.time(), before=run_dir.name, every=archive_all)
            if archive_all and len(planned) < len(targets):
                print(f"sitewatch: {len(targets) - len(planned)} watch(es) over the run time budget wait for "
                      "the next run", file=sys.stderr)
            targets = planned
    except (ValueError, httpx.HTTPError) as e:
        sys.exit(f"sitewatch: {e}")
    n = run_plan(run_dir, targets, on_demand=bool(override.strip()) or archive_all,
                 work_dir=Path(os.environ.get("WORK_DIR") or "/work"), no_wayback=no_wayback)
    print(f"planned {n} capture(s) in {run_dir}")
    return 0


def _seal(args: argparse.Namespace) -> int:
    st = seal(resolve_run_dir(Path(args.runs_dir)), SealConfig.from_env())
    print(f"sealed {st['stamp']}: {st['state']}" + (f" ({st['error']})" if st["error"] else ""))
    return 1 if st["state"] == "failed" else 0


def _fixity(args: argparse.Namespace) -> int:
    from sitewatch.fixity import fixity

    env = os.environ
    r = fixity(Path(args.runs_dir), scratch=Path(args.scratch_dir) if args.scratch_dir else None,
               apprise_url=env.get("APPRISE_URL") or None, hc_ping_url=env.get("HC_PING_URL") or None)
    print(f"fixity: {r['ok']}/{r['checked']} ok, {r['missing']} missing, {r['mismatched']} mismatched, "
          f"volume {r['usage_pct']}% used")
    return 1 if r["missing"] or r["mismatched"] else 0


def _serve(args: argparse.Namespace) -> int:
    import uvicorn

    from sitewatch.web import Settings, create_app

    env = dict(os.environ)
    if args.require_access_jwt:
        env["REQUIRE_ACCESS_JWT"] = "1"
    if env.get("REQUIRE_ACCESS_JWT") != "1" and args.host not in ("127.0.0.1", "::1", "localhost"):
        sys.exit(f"sitewatch: refusing to listen on {args.host} without Access; "
                 "set REQUIRE_ACCESS_JWT=1 (or --require-access-jwt) or use --host 127.0.0.1")
    internal = None
    if args.internal_port:
        from sitewatch.internal import MIN_TOKEN, create_internal_app

        token = env.get("INTERNAL_TOKEN") or ""
        if len(token) < MIN_TOKEN:
            sys.exit(f"sitewatch: --internal-port needs INTERNAL_TOKEN of at least {MIN_TOKEN} characters")
        if not (env.get("CD_URL") and env.get("CD_API_KEY")):
            sys.exit("sitewatch: --internal-port needs CD_URL and CD_API_KEY")
        internal = create_internal_app(token, CDClient(env["CD_URL"], env["CD_API_KEY"]))
    # proxy_headers off: request.client stays the real peer, which the dev loopback check relies on.
    kw = {"host": args.host, "proxy_headers": False, "access_log": True, "server_header": False,
          "limit_concurrency": 64, "timeout_graceful_shutdown": 10, "timeout_keep_alive": 5}
    app = create_app(Settings.from_env(env))
    if internal is None:
        uvicorn.run(app, port=args.port, **kw)
        return 0

    async def both() -> None:
        servers = [uvicorn.Server(uvicorn.Config(app, port=args.port, **kw)),
                   uvicorn.Server(uvicorn.Config(internal, port=args.internal_port, lifespan="off", **kw))]
        tasks = [asyncio.create_task(s.serve()) for s in servers]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for s in servers:  # one listener down takes the other with it, so the pod restarts whole
            s.should_exit = True
        await asyncio.gather(*tasks)

    asyncio.run(both())
    return 0


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="sitewatch")
    sub = p.add_subparsers(dest="cmd", required=True)
    plan = sub.add_parser("plan", help="write the crawl plan for this run")
    plan.add_argument("--runs-dir", default="/runs")
    plan.set_defaults(fn=_plan)
    sl = sub.add_parser("seal", help="hash, timestamp, upload and submit this run")
    sl.add_argument("--runs-dir", default="/runs")
    sl.set_defaults(fn=_seal)
    fx = sub.add_parser("fixity", help="re-hash kept WACZs, watch volume use, sweep stale scratch")
    fx.add_argument("--runs-dir", default="/runs")
    fx.add_argument("--scratch-dir", default=None, help="remove subdirectories older than 24 h here")
    fx.set_defaults(fn=_fixity)
    sv = sub.add_parser("serve", help="serve the status page, replay and MCP endpoint")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8080)
    sv.add_argument("--internal-port", type=int, default=0,
                    help="also serve GET /internal/targets for the archive Job on this port (0: off)")
    sv.add_argument("--require-access-jwt", action="store_true", help="same as REQUIRE_ACCESS_JWT=1")
    sv.set_defaults(fn=_serve)
    args = p.parse_args(argv)
    if rc := args.fn(args):
        sys.exit(rc)
