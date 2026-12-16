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


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="sitewatch")
    sub = p.add_subparsers(dest="cmd", required=True)
    plan = sub.add_parser("plan", help="write the crawl plan for this run")
    plan.add_argument("--runs-dir", default="/runs")
    plan.set_defaults(fn=_plan)
    sl = sub.add_parser("seal", help="hash, timestamp, upload and submit this run")
    sl.add_argument("--runs-dir", default="/runs")
    sl.set_defaults(fn=_seal)
    args = p.parse_args(argv)
    if rc := args.fn(args):
        sys.exit(rc)
