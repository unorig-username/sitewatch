import os
import re
from pathlib import Path


def resolve_run_dir(runs_dir: Path) -> Path:
    stamp = os.environ.get("RUN_STAMP")
    if not stamp:
        try:
            stamp = Path(os.environ.get("STAMP_FILE", "/work/stamp")).read_text()
        except OSError:
            stamp = ""
    stamp = stamp.strip()
    if not re.fullmatch(r"[A-Za-z0-9T_.-]+", stamp) or stamp in {".", ".."}:
        raise SystemExit("invalid or missing run stamp")
    run_dir = runs_dir / stamp
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir
