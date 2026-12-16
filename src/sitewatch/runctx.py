import os
from pathlib import Path


def resolve_run_dir(runs_dir: Path) -> Path:
    stamp = os.environ.get("RUN_STAMP") or Path(os.environ.get("STAMP_FILE", "/work/stamp")).read_text().strip()
    run_dir = runs_dir / stamp
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir
