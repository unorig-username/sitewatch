import hashlib
import json
import os
import subprocess
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import httpx

from sitewatch import notify, wayback

Uploader = Callable[[Path, str], None]
OtsRunner = Callable[[list[str]], tuple[int, str]]
Alert = Callable[[str, str, str], None]
SUBMIT_GAP_S = 15


@dataclass(frozen=True)
class SealConfig:
    ia_access: str | None = None
    ia_secret: str | None = None
    r2_account_id: str | None = None
    r2_access_key: str | None = None
    r2_secret_key: str | None = None
    r2_bucket: str = "sitewatch-evidence"
    hc_ping_url: str | None = None
    apprise_url: str | None = None
    wayback_force: bool = False

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> SealConfig:
        g = lambda k: env.get(k) or None
        return cls(
            ia_access=g("IA_ACCESS"),
            ia_secret=g("IA_SECRET"),
            r2_account_id=g("R2_ACCOUNT_ID"),
            r2_access_key=g("R2_ACCESS_KEY"),
            r2_secret_key=g("R2_SECRET_KEY"),
            r2_bucket=g("R2_BUCKET") or "sitewatch-evidence",
            hc_ping_url=g("HC_PING_URL"),
            apprise_url=g("APPRISE_URL"),
            wayback_force=env.get("WAYBACK_FORCE") == "1",
        )

    @property
    def ia_ready(self) -> bool:
        return bool(self.ia_access and self.ia_secret)

    @property
    def r2_ready(self) -> bool:
        return bool(self.r2_account_id and self.r2_access_key and self.r2_secret_key)


def run_ots(args: list[str]) -> tuple[int, str]:
    try:
        p = subprocess.run(["ots", *args], check=False, capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, f"{type(e).__name__}: {e}"
    return p.returncode, p.stdout + p.stderr


def r2_uploader(cfg: SealConfig) -> Uploader:
    import boto3

    s3 = boto3.client(
        "s3",
        endpoint_url=f"https://{cfg.r2_account_id}.r2.cloudflarestorage.com",
        region_name="auto",
        aws_access_key_id=cfg.r2_access_key,
        aws_secret_access_key=cfg.r2_secret_key,
    )
    return lambda path, key: s3.upload_file(str(path), cfg.r2_bucket, key)


def write_status(run_dir: Path, st: dict) -> None:
    tmp = run_dir / ".status.json.tmp"
    tmp.write_text(json.dumps(st, indent=2))
    os.replace(tmp, run_dir / "status.json")


def _err(e: Exception) -> str:
    return f"{type(e).__name__}: {e}"


def upgrade_stamps(runs_dir: Path, *, ots: OtsRunner = run_ots, upload: Uploader | None = None) -> int:
    n = 0
    for sp in sorted(runs_dir.glob("*/status.json")):
        try:
            st = json.loads(sp.read_text())
        except (OSError, ValueError):
            continue
        w = st.get("wacz") or {}
        if w.get("ots_state") != "pending" or not w.get("ots"):
            continue
        ots_f = sp.parent / Path(w["path"]).parent / w["ots"]
        _, out = ots(["upgrade", str(ots_f)])
        if "Timestamp complete" not in out:
            continue
        w["ots_state"] = "complete"
        write_status(sp.parent, st)
        n += 1
        if upload:
            prefix = f"runs/{sp.parent.name}/"
            try:
                upload(ots_f, prefix + ots_f.name)
                upload(sp, prefix + "status.json")
            except Exception as e:  # noqa: BLE001
                print(f"sitewatch: re-upload of upgraded stamp failed: {_err(e)}", file=sys.stderr)
    return n


def _crawled_urls(pages_jsonl: Path) -> set[str]:
    seen = set()
    for line in pages_jsonl.read_text().splitlines():
        try:
            seen.add(str(json.loads(line).get("url", "")).rstrip("/"))
        except (ValueError, AttributeError):
            continue
    return seen


def _seal(run_dir: Path, cfg: SealConfig, st: dict, upload: Uploader | None, ots: OtsRunner, sleep) -> None:
    stamp = run_dir.name
    st["on_demand"] = bool(json.loads((run_dir / "manifest.json").read_text()).get("on_demand"))
    if (run_dir / "EMPTY").exists():
        st["state"] = "empty"
        return
    try:
        st["crawl_exit"] = int((run_dir / "crawl.exit").read_text().strip())
    except (OSError, ValueError):
        st["crawl_exit"] = None
    coll = run_dir / "collections" / stamp
    wacz = coll / f"{stamp}.wacz"
    rel = str(wacz.relative_to(run_dir))
    if not wacz.is_file():
        raise FileNotFoundError(f"WACZ not found at {rel} (crawl exit {st['crawl_exit']})")

    with wacz.open("rb") as fh:
        sha = hashlib.file_digest(fh, "sha256").hexdigest()
    sha_f = coll / f"{wacz.name}.sha256"
    sha_f.write_text(f"{sha}  {wacz.name}\n")
    ots_f = coll / f"{wacz.name}.ots"
    # shortcut: an existing .ots (seal retried on the same WACZ) is kept, not re-verified
    rc, out = (0, "") if ots_f.is_file() else ots(["stamp", str(wacz)])
    ots_ok = rc == 0 and ots_f.is_file()
    st["wacz"] = {
        "path": rel,
        "bytes": wacz.stat().st_size,
        "sha256": sha,
        "ots": ots_f.name if ots_ok else None,
        "ots_state": "pending" if ots_ok else "error",
    }
    if not ots_ok:
        st["wacz"]["ots_error"] = out.strip()[-500:]
    now = datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    with (run_dir.parent / "hashes.log").open("a") as fh:
        fh.write(f"{sha}  {stamp}/{wacz.name}  {now}\n")

    st["r2"] = {"prefix": f"runs/{stamp}/", "ok": False, "error": "not configured"}
    if upload:
        try:
            for f in (wacz, sha_f, ots_f if ots_ok else None, run_dir / "manifest.json"):
                if f:
                    upload(f, st["r2"]["prefix"] + f.name)
            st["r2"].update(ok=True, error=None)
        except Exception as e:  # noqa: BLE001
            st["r2"]["error"] = _err(e)

    pj = coll / "pages" / "pages.jsonl"
    seen = _crawled_urls(pj) if pj.is_file() else None
    for i, u in enumerate((run_dir / "urls.txt").read_text().split()):
        if not cfg.ia_ready:
            wb = {"status": "skipped", "url": None, "message": "not configured"}
        else:
            if i:
                sleep(SUBMIT_GAP_S)
            try:
                job = wayback.submit(u, cfg.ia_access, cfg.ia_secret, cfg.wayback_force)
                r = wayback.poll(job, access=cfg.ia_access, secret=cfg.ia_secret, sleep=sleep)
                wb = {k: r[k] for k in ("status", "url", "message")}
            except (wayback.WaybackError, httpx.HTTPError) as e:
                wb = {"status": "error", "url": None, "message": str(e) or type(e).__name__}
        crawled = seen is None or u.rstrip("/") in seen
        st["pages"].append({"url": u, "crawled": crawled, "wayback": wb})

    good = st["r2"]["ok"] and ots_ok and st["crawl_exit"] == 0
    good = good and all(p["crawled"] and p["wayback"]["status"] == "success" for p in st["pages"])
    st["state"] = "ok" if good else "partial"


def seal(
    run_dir: Path,
    cfg: SealConfig,
    *,
    upload: Uploader | None = None,
    ots: OtsRunner = run_ots,
    alert: Alert = notify.apprise,
    sleep: Callable[[float], None] = time.sleep,
) -> dict:
    upload = (upload or r2_uploader(cfg)) if cfg.r2_ready else None
    try:
        upgrade_stamps(run_dir.parent, ots=ots, upload=upload)
    except Exception as e:  # noqa: BLE001, never let old stamps block sealing this run
        print(f"sitewatch: upgrade_stamps failed: {_err(e)}", file=sys.stderr)

    st = {"stamp": run_dir.name, "state": "failed", "on_demand": False, "crawl_exit": None,
          "wacz": None, "r2": None, "pages": [], "error": None}  # fmt: skip
    try:
        _seal(run_dir, cfg, st, upload, ots, sleep)
    except Exception as e:  # noqa: BLE001
        st["state"], st["error"] = "failed", _err(e)
    write_status(run_dir, st)
    if upload and st["r2"] and st["r2"]["ok"]:
        try:
            upload(run_dir / "status.json", st["r2"]["prefix"] + "status.json")
        except Exception as e:  # noqa: BLE001
            st["r2"].update(ok=False, error=f"status.json: {_err(e)}")
            st["state"] = "partial"
            write_status(run_dir, st)

    failed = st["state"] == "failed"
    if failed and cfg.apprise_url:
        try:
            alert(cfg.apprise_url, f"sitewatch seal failed: {st['stamp']}", st["error"])
        except Exception as e:  # noqa: BLE001
            print(f"sitewatch: apprise failed: {type(e).__name__}", file=sys.stderr)
    if cfg.hc_ping_url:
        try:
            notify.heartbeat(cfg.hc_ping_url, not failed)
        except Exception as e:  # noqa: BLE001, the ping URL is a secret, so only the error type is printed
            print(f"sitewatch: heartbeat failed: {type(e).__name__}", file=sys.stderr)
    return st
