import argparse
import os
import sys
from pathlib import Path

from sitewatch.cd import CDClient
from sitewatch.plan import run_plan, targets_from_env
from sitewatch.runctx import resolve_run_dir
from sitewatch.seal import SealConfig, seal


def _plan(args: argparse.Namespace) -> int:
    run_dir = resolve_run_dir(Path(args.runs_dir))
    override = os.environ.get("ARCHIVE_URLS", "")
    if override.strip():
        try:
            targets = targets_from_env(override)
        except ValueError as e:
            sys.exit(f"sitewatch: {e}")
    else:
        targets = CDClient(os.environ["CD_URL"], os.environ["CD_API_KEY"]).archive_targets()
    n = run_plan(run_dir, targets, on_demand=bool(override.strip()))
    print(f"planned {n} target(s) in {run_dir}")
    return 0


def _seal(args: argparse.Namespace) -> int:
    st = seal(resolve_run_dir(Path(args.runs_dir)), SealConfig.from_env())
    print(f"sealed {st['stamp']}: {st['state']}" + (f" ({st['error']})" if st["error"] else ""))
    return 1 if st["state"] == "failed" else 0


def _serve(args: argparse.Namespace) -> int:
    import uvicorn

    from sitewatch.web import Settings, create_app

    env = dict(os.environ)
    if args.require_access_jwt:
        env["REQUIRE_ACCESS_JWT"] = "1"
    if env.get("REQUIRE_ACCESS_JWT") != "1" and args.host not in ("127.0.0.1", "::1", "localhost"):
        sys.exit(f"sitewatch: refusing to listen on {args.host} without Access; "
                 "set REQUIRE_ACCESS_JWT=1 (or --require-access-jwt) or use --host 127.0.0.1")
    # proxy_headers off: request.client stays the real peer, which the dev loopback check relies on.
    uvicorn.run(create_app(Settings.from_env(env)), host=args.host, port=args.port, proxy_headers=False,
                access_log=True, server_header=False, limit_concurrency=64, timeout_graceful_shutdown=10,
                timeout_keep_alive=5)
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
    sv = sub.add_parser("serve", help="serve the status page, replay and MCP endpoint")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8080)
    sv.add_argument("--require-access-jwt", action="store_true", help="same as REQUIRE_ACCESS_JWT=1")
    sv.set_defaults(fn=_serve)
    args = p.parse_args(argv)
    if rc := args.fn(args):
        sys.exit(rc)
