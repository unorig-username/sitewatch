import os
import re
from pathlib import Path


def resolve_run_dir(runs_dir: Path, new: bool = False) -> Path:
    """new: the run directory must not exist yet (plan), so two Jobs started in the same second never share one."""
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
    run_dir.parent.mkdir(parents=True, exist_ok=True)
    try:
        run_dir.mkdir(exist_ok=not new)
    except FileExistsError:
        raise SystemExit(f"run {stamp} already exists; another archive Job has this stamp") from None
    return run_dir
