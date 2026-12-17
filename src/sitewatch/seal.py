import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol
from urllib.parse import unquote, urlsplit, urlunsplit

import httpx
import idna

from sitewatch import notify, runs, wayback
from sitewatch.plan import MAX_TARGETS_BYTES

OtsRunner = Callable[[list[str]], tuple[int, str]]
Alert = Callable[[str, str, str], None]
SUBMIT_GAP_S = 15
SUBMIT_RETRY_WAITS_S = (30, 60, 120)  # transient network errors and 429 only
PAGES_CAP = 50 * 1024 * 1024
COPY_CAP = 10 * 1000**3  # default per-file cap for copies out of CRAWL_DIR (SEAL_COPY_CAP_BYTES)
SPARSE_SLACK = 1 << 20  # allocated may trail apparent size by this much before a file counts as sparse
FREE_MARGIN = 10**9  # free space left on /runs after a copy


class R2(Protocol):
    def head(self, key: str) -> dict | None: ...  # {"size": int, "sha256": str | None} or None
    def put(self, path: Path, key: str, sha256: str) -> None: ...


class Conflict(Exception):
    pass


class UnsafePath(Exception):
    pass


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
    seal_deadline_s: int = 10800
    crawl_dir: Path | None = None
    copy_cap: int = COPY_CAP

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> SealConfig:
        g = lambda k: env.get(k) or None
        deadline = g("SEAL_DEADLINE_S") or ""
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
            seal_deadline_s=int(deadline) if deadline.isdigit() else 10800,
            crawl_dir=Path(env["CRAWL_DIR"]) if env.get("CRAWL_DIR") else None,
            copy_cap=int(cap) if (cap := g("SEAL_COPY_CAP_BYTES") or "").isdigit() else COPY_CAP,
        )

    @property
    def ia_ready(self) -> bool:
        return bool(self.ia_access and self.ia_secret)

    @property
    def r2_problem(self) -> str | None:
        if not (self.r2_account_id and self.r2_access_key and self.r2_secret_key):
            return "not configured"
        if not re.fullmatch(r"[0-9a-f]{32}", self.r2_account_id):
            return "not configured: R2_ACCOUNT_ID must be 32 hex chars"
        return None


def run_ots(args: list[str]) -> tuple[int, str]:
    try:
        p = subprocess.run(["ots", *args], check=False, capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, f"{type(e).__name__}: {e}"
    return p.returncode, p.stdout + p.stderr


class BotoR2:
    def __init__(self, cfg: SealConfig):
        import boto3

        self.bucket = cfg.r2_bucket
        self.s3 = boto3.client(
            "s3",
            endpoint_url=f"https://{cfg.r2_account_id}.r2.cloudflarestorage.com",
            region_name="auto",
            aws_access_key_id=cfg.r2_access_key,
            aws_secret_access_key=cfg.r2_secret_key,
        )

    def head(self, key: str) -> dict | None:
        from botocore.exceptions import ClientError

        try:
            h = self.s3.head_object(Bucket=self.bucket, Key=key)
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") in ("404", "NoSuchKey", "NotFound"):
                return None
            raise
        return {"size": h["ContentLength"], "sha256": h.get("Metadata", {}).get("sha256")}

    def put(self, path: Path, key: str, sha256: str) -> None:
        self.s3.upload_file(str(path), self.bucket, key, ExtraArgs={"Metadata": {"sha256": sha256}})


def _now(compact: bool = False) -> str:
    t = datetime.now(UTC)
    return t.strftime("%Y%m%dT%H%M%SZ") if compact else t.isoformat(timespec="seconds").replace("+00:00", "Z")


def _sha(p: Path) -> str:
    with p.open("rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def _err(e: BaseException, acct: str | None = None) -> str:
    s = re.sub(r"[\w.-]*\.r2\.cloudflarestorage\.com", "<r2>", f"{type(e).__name__}: {e}")
    if acct:
        s = s.replace(acct, "<r2>")
    return wayback.clean(s)


def _unlink_link(p: Path) -> None:
    if p.is_symlink():
        p.unlink()


def _check(run_dir: Path, p: Path) -> None:
    if p.is_symlink() or (p.exists() and not p.resolve().is_relative_to(run_dir.resolve())):
        raise UnsafePath(f"refusing symlink or path outside run dir: {p.relative_to(run_dir)}")


def _write(p: Path, text: str) -> None:
    _unlink_link(p)
    with p.open("w") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())


def write_status(run_dir: Path, st: dict) -> None:
    tmp = run_dir / ".status.json.tmp"
    _write(tmp, json.dumps(st, indent=2))
    os.replace(tmp, run_dir / "status.json")  # rename replaces a symlink itself, never its target


def _put(r2: R2, path: Path, key: str) -> str:
    """Upload once: the bucket lock forbids overwrites, so an equal object counts as done."""
    sha, size = _sha(path), path.stat().st_size
    h = r2.head(key)
    if h is not None:
        if h.get("size") == size and h.get("sha256") == sha:
            return "exists"
        raise Conflict(f"{key} already in R2 with different content")
    r2.put(path, key, sha)
    return "uploaded"


def _put_snapshot(r2: R2, status: Path, prefix: str) -> str:
    try:
        return _put(r2, status, prefix + "status.json")
    except Conflict:
        return _put(r2, status, prefix + f"status-{_now(compact=True)}.json")


def _manifest_targets(p: Path) -> set[tuple]:
    """(url, scope) of a sibling run's manifest; empty (so everything counts as new) if unreadable."""
    cap = 2 * MAX_TARGETS_BYTES  # what plan can write
    try:
        if p.is_symlink():
            return set()
        with p.open("rb") as fh:
            raw = fh.read(cap + 1)
        if len(raw) > cap:
            return set()
        return {(t.get("url"), t.get("scope")) for t in json.loads(raw)["targets"]}
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return set()


def _r2_decision(run_dir: Path, manifest: dict) -> tuple[bool, str]:
    """Upload this run to R2? Decided from the manifest and earlier runs' local status.json only."""
    if manifest.get("on_demand"):
        return True, "on demand"
    for s in runs.stamps(run_dir.parent, before=run_dir.name):
        prev = runs.read(run_dir.parent / s)
        r = prev.raw.get("r2")
        # only a run that crawled everything and uploaded can stand for "everything up to its stamp is safe off-site";
        # Wayback and OTS state do not matter here
        pages = prev.raw.get("pages")
        if not (
            prev.state in ("ok", "partial")  # set only after the Wayback loop finished
            and isinstance(r, dict) and r.get("ok") is True and not r.get("skipped")
            and prev.raw.get("crawl_exit") == 0 and not prev.raw.get("wacz_changed")
            and isinstance(pages, list) and all(isinstance(p, dict) and p.get("crawled") is True for p in pages)
        ):
            continue
        old = _manifest_targets(run_dir.parent / s / "manifest.json")
        since = datetime.strptime(s, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC).timestamp()
        n = 0
        for t in manifest.get("targets", []):
            lc = t.get("last_changed")  # unknown (null or invalid) counts as changed
            known = isinstance(lc, int) and not isinstance(lc, bool)
            n += (t.get("url"), t.get("scope")) not in old or not known or lc > since
        return (True, f"changed: {n} target(s)") if n else (False, f"no change since {s}")
    return True, "baseline"


def redact(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit(p._replace(netloc="***@" + p.netloc.rsplit("@", 1)[1])) if "@" in p.netloc else url


NO_WAYBACK = "excluded (no-wayback)"


def _no_wayback_rules(manifest: dict) -> list[str] | None:
    """Hosts kept off Wayback; None when the manifest cannot say, and then nothing is submitted."""
    try:
        hosts = manifest["no_wayback"]
        if not isinstance(hosts, list):
            return None
        hosts = list(hosts)
        for t in manifest["targets"]:
            if not isinstance(t["wayback"], bool):
                return None
            if not t["wayback"]:
                hosts.append(urlsplit(t["url"]).hostname or "")
    except (KeyError, TypeError, AttributeError, ValueError):
        return None
    return hosts if all(isinstance(h, str) for h in hosts) else None


def _norm_hosts(h: str) -> set[str] | None:
    """Lowercase ASCII hosts without trailing dots or a leading www., in both IDNA2003 (Python's codec) and
    IDNA2008/UTS46 (what browsers and Wayback use) forms; None when either cannot be encoded."""
    h = unquote(h).rstrip(".")
    try:
        forms = {h.encode("idna").decode("ascii").lower(), idna.encode(h, uts46=True).decode("ascii").lower()}
    except (UnicodeError, idna.IDNAError):
        return None
    forms = {f.removeprefix("www.") for f in forms}
    return None if "" in forms else forms


def _excluded(u: str, hosts: list[str]) -> bool:
    """u's host equals, or is a subdomain of, an excluded host. Whole hosts only: paths never matter."""
    try:
        hu = _norm_hosts(urlsplit(u).hostname or "")
    except ValueError:
        return True  # unparseable: keep it off Wayback
    if hu is None:
        return True
    for hr in map(_norm_hosts, hosts):
        if hr is None or any(a == b or a.endswith("." + b) for a in hu for b in hr):
            return True
    return False


def upgrade_stamps(
    runs_dir: Path,
    *,
    ots: OtsRunner = run_ots,
    r2: R2 | None = None,
    budget_s: float = 600,
    clock: Callable[[], float] = time.monotonic,
    skip: str | None = None,
) -> int:
    deadline, n = clock() + budget_s, 0
    for sp in sorted(runs_dir.glob("*/status.json")):
        if sp.parent.name == skip:
            continue
        if clock() >= deadline:
            print("sitewatch: upgrade_stamps out of time, rest waits for the next run", file=sys.stderr)
            break
        d = sp.parent
        try:
            if sp.is_symlink():
                continue
            st = json.loads(sp.read_text())
            w = st.get("wacz") or {}
            skipped = (st.get("r2") or {}).get("skipped") is True
            rr = None if skipped else r2  # a run skipped for R2 never gets anything uploaded later
            state, path = w.get("ots_state"), w.get("path")
            name = Path(path).name + ".ots" if state == "error" and isinstance(path, str) else w.get("ots")
            if not isinstance(name, str) or not isinstance(path, str) or Path(name).name != name:
                continue
            if state not in ("pending", "error") and not (state == "complete" and w.get("ots_r2") not in ("uploaded", "skipped")):
                continue
            ots_f, wacz_f = d / Path(path).parent / name, d / path
            if any(f.is_symlink() or not f.resolve().is_relative_to(d.resolve()) for f in (ots_f, wacz_f)):
                continue
            if state == "error" and not ots_f.exists():
                # the stamp failed when sealed: retry it, but only for the exact bytes that were hashed
                if not wacz_f.is_file() or _sha(wacz_f) != w.get("sha256"):
                    continue
                rc, _ = ots(["stamp", str(wacz_f)])
                if rc != 0 or not ots_f.is_file():
                    continue
                w.update(ots=name, ots_state="pending", ots_r2="skipped" if skipped else "pending")
                w.pop("ots_error", None)
                if rr:
                    try:
                        _put(rr, ots_f, f"runs/{d.name}/{name}")
                        w["ots_r2"] = "uploaded"
                    except Exception as e:  # noqa: BLE001
                        print(f"sitewatch: upload of retried proof failed: {_err(e)}", file=sys.stderr)
                write_status(d, st)
                if rr:
                    _put_snapshot(rr, sp, f"runs/{d.name}/")
                continue
            if not ots_f.is_file():
                continue
            if state in ("pending", "error"):
                _, out = ots(["upgrade", str(ots_f)])
                if "Timestamp complete" not in out:
                    continue
                w["ots_state"], w["ots_r2"] = "complete", "skipped" if skipped else "pending"
                n += 1
            if rr:
                prefix = f"runs/{d.name}/"
                try:
                    _put(rr, ots_f, prefix + name + ".complete")
                    w["ots_r2"] = "uploaded"
                except Exception as e:  # noqa: BLE001
                    print(f"sitewatch: upload of upgraded proof failed: {_err(e)}", file=sys.stderr)
            write_status(d, st)
            if rr:
                _put_snapshot(rr, sp, f"runs/{d.name}/")
        except Exception as e:  # noqa: BLE001, one bad old run must not stop the others
            print(f"sitewatch: upgrade of {d.name} failed: {_err(e)}", file=sys.stderr)
    return n


def _open_crawl(base: Path, rel: str) -> int | None:
    """fd of base/rel for reading, None if absent. The crawl ran hostile pages: no symlink anywhere, regular file."""
    cur = base
    for part in rel.split("/"):
        cur = cur / part
        if cur.is_symlink():
            raise UnsafePath(f"refusing symlink in crawl dir: {rel}")
    try:
        # O_NONBLOCK: opening a FIFO planted by the crawl must not wait for a writer.
        fd = os.open(cur, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise UnsafePath(f"cannot open {rel} in crawl dir: {type(e).__name__}") from None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise UnsafePath(f"not a regular file in crawl dir: {rel}")
    return fd


def _copy_from_crawl(crawl: Path, run_dir: Path, rel: str, cap: int) -> None:
    """Stream crawl/rel to run_dir/rel (tmp file, fsync, rename), capped at cap bytes."""
    fd = _open_crawl(crawl, rel)
    if fd is None:
        return
    dst = run_dir / rel
    tmp = dst.with_name(f".{dst.name}.copy")
    try:
        info = os.fstat(fd)
        if info.st_size > cap:
            raise UnsafePath(f"{rel} in crawl dir is over {cap} bytes")
        # A sparse file costs the crawl nothing but would fill /runs with zeros.
        if info.st_blocks * 512 + SPARSE_SLACK < info.st_size:
            raise UnsafePath(f"refusing sparse file in crawl dir: {rel}")
        dst.parent.mkdir(parents=True, exist_ok=True)
        _check(run_dir, dst.parent)
        if shutil.disk_usage(dst.parent).free < info.st_size + FREE_MARGIN:
            raise OSError(f"not enough free space in the runs volume to copy {rel}")
        _unlink_link(tmp)
    except BaseException:
        os.close(fd)
        raise
    n = 0
    try:
        with os.fdopen(fd, "rb") as src, tmp.open("wb") as out:
            while chunk := src.read(1 << 20):
                n += len(chunk)
                if n > cap:
                    raise UnsafePath(f"{rel} in crawl dir is over {cap} bytes")
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, dst)
    finally:
        tmp.unlink(missing_ok=True)
    dfd = os.open(dst.parent, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _crawled_urls(pages_jsonl: Path) -> set[str]:
    with pages_jsonl.open("rb") as fh:
        data = fh.read(PAGES_CAP)
    seen = set()
    for line in data.splitlines():
        try:
            seen.add(str(json.loads(line).get("url", "")).rstrip("/"))
        except Exception:  # noqa: BLE001, S112
            continue
    return seen


def _seal(run_dir: Path, cfg: SealConfig, st: dict, r2: R2 | None, ots: OtsRunner, sleep, clock) -> None:
    stamp = run_dir.name
    coll = run_dir / "collections" / stamp
    wacz = coll / f"{stamp}.wacz"
    sha_f, ots_f = coll / f"{wacz.name}.sha256", coll / f"{wacz.name}.ots"
    pj = coll / "pages" / "pages.jsonl"
    manifest_f = run_dir / "manifest.json"
    for p in (wacz, sha_f, ots_f, pj, manifest_f, run_dir / "status.json", run_dir / "urls.txt", run_dir / "crawl.exit"):
        _check(run_dir, p)
    save = lambda: write_status(run_dir, st)

    manifest = json.loads(manifest_f.read_text())
    st["on_demand"] = bool(manifest.get("on_demand"))
    if (run_dir / "EMPTY").exists():
        st["state"] = "empty"
        return
    if cfg.crawl_dir:
        # The crawl container never sees /runs; take only the WACZ and page list, then work on the copies.
        src = cfg.crawl_dir / stamp
        for p in (wacz, pj):
            _copy_from_crawl(src, run_dir, str(p.relative_to(run_dir)), cfg.copy_cap)
        fd = _open_crawl(src, "crawl.exit")
        if fd is not None:
            with os.fdopen(fd, "rb") as fh:
                _write(run_dir / "crawl.exit", fh.read(64).decode("ascii", "replace"))
    try:
        st["crawl_exit"] = int((run_dir / "crawl.exit").read_text().strip())
    except (OSError, ValueError):
        st["crawl_exit"] = None
    rel = str(wacz.relative_to(run_dir))
    if not wacz.is_file():
        raise FileNotFoundError(f"WACZ not found at {rel} (crawl exit {st['crawl_exit']})")

    # hash, then keep the existing proof only if it was made for exactly this hash
    sha = _sha(wacz)
    old = sha_f.read_text().split()[0] if sha_f.is_file() and sha_f.read_text().strip() else None
    restamped = (old is not None and old != sha) or (old is None and ots_f.is_file())
    if old != sha or not ots_f.is_file():
        tag = f".superseded-{_now(compact=True)}"
        for f in (sha_f, ots_f):
            if f.is_file():
                f.rename(f.with_name(f.name + tag))
        rc, out = ots(["stamp", str(wacz)])
    else:
        rc, out = 0, ""
    _write(sha_f, f"{sha}  {wacz.name}\n")
    ots_ok = rc == 0 and ots_f.is_file()
    st["wacz"] = {
        "path": rel,
        "bytes": wacz.stat().st_size,
        "sha256": sha,
        "ots": ots_f.name if ots_ok else None,
        "ots_state": "pending" if ots_ok else "error",
        "ots_r2": "pending",
        "restamped": restamped,
    }
    if not ots_ok:
        st["wacz"]["ots_error"] = wayback.clean(out.strip()[-500:])

    log = run_dir.parent / "hashes.log"
    _unlink_link(log)
    entry = f"{sha}  {stamp}/{wacz.name}"
    lines = log.read_text().splitlines() if log.is_file() else []
    st["wacz_changed"] = any(f"  {stamp}/{wacz.name}  " in ln and not ln.startswith(entry + "  ") for ln in lines)
    if not any(ln.startswith(entry + "  ") for ln in lines):
        with log.open("a") as fh:
            fh.write(f"{entry}  {_now()}\n")
            fh.flush()
            os.fsync(fh.fileno())

    # R2: each file on its own, never overwrite
    prefix = f"runs/{stamp}/"
    st["r2"] = {"prefix": prefix, "ok": False, "error": cfg.r2_problem, "files": {}}
    if r2:
        try:
            upload, st["r2_reason"] = _r2_decision(run_dir, manifest)
        except Exception as e:  # noqa: BLE001, when in doubt upload
            upload, st["r2_reason"] = True, f"decision error: {type(e).__name__}"
        if not upload:
            st["r2"].update(ok=True, error=None, skipped=True)
            st["wacz"]["ots_r2"] = "skipped"
    if r2 and not st["r2"].get("skipped"):
        red = dict(manifest, targets=[dict(t, url=redact(t.get("url", ""))) for t in manifest.get("targets", [])])
        red["no_wayback"] = manifest.get("no_wayback") if _no_wayback_rules(manifest) is not None else None
        red_f = run_dir / ".manifest.r2.json"
        _write(red_f, json.dumps(red, indent=2))
        files = [(wacz, wacz.name), (sha_f, sha_f.name), (ots_f, ots_f.name) if ots_ok else None, (red_f, "manifest.json")]
        for path, name in filter(None, files):
            try:
                st["r2"]["files"][name] = _put(r2, path, prefix + name)
            except Exception as e:  # noqa: BLE001
                st["r2"]["files"][name] = "error"
                st["r2"]["error"] = st["r2"]["error"] or _err(e, cfg.r2_account_id)
        st["r2"]["ok"] = len(st["r2"]["files"]) == len(list(filter(None, files))) and all(
            v in ("uploaded", "exists") for v in st["r2"]["files"].values()
        )
        if ots_ok and st["r2"]["files"].get(ots_f.name) in ("uploaded", "exists"):
            st["wacz"]["ots_r2"] = "uploaded"
    save()

    # Wayback, inside an overall time budget
    seen = _crawled_urls(pj) if pj.is_file() else None
    run_ts = "".join(c for c in stamp if c.isdigit())[:14]
    deadline = clock() + cfg.seal_deadline_s
    submitted = 0
    rules = _no_wayback_rules(manifest)
    for u in (run_dir / "urls.txt").read_text().split():
        wb = {"status": "skipped", "url": None, "message": "not configured", "existing": False}
        if "@" in urlsplit(u).netloc:
            wb["message"] = "credentials in URL"
        elif rules is None:
            wb["message"] = "no-wayback list unreadable"
        elif _excluded(u, rules):
            wb["message"] = NO_WAYBACK
        elif not cfg.ia_ready:
            pass
        elif clock() >= deadline:
            wb["message"] = "time budget"
        else:
            if submitted:
                sleep(SUBMIT_GAP_S)
            submitted += 1
            try:
                for wait in (*SUBMIT_RETRY_WAITS_S, None):
                    try:
                        job = wayback.submit(u, cfg.ia_access, cfg.ia_secret, cfg.wayback_force)
                        break
                    except (httpx.TransportError, wayback.RateLimited):
                        if wait is None or clock() + wait >= deadline:
                            raise
                        sleep(wait)
                left = max(1.0, min(600.0, deadline - clock()))
                r = wayback.poll(job, left, access=cfg.ia_access, secret=cfg.ia_secret, sleep=sleep, clock=clock)
                old_capture = r["status"] == "success" and bool(r["timestamp"]) and r["timestamp"] < run_ts
                wb = {"status": r["status"], "url": r["url"], "message": r["message"], "existing": old_capture}
            except wayback.Existing as e:
                url = wayback.archive_url(e.timestamp, u) or wayback.available(u)
                wb = {"status": "success", "url": url, "message": e.message or None, "existing": True}
            except (wayback.WaybackError, httpx.HTTPError) as e:
                wb = {"status": "error", "url": None, "message": wayback.clean(str(e) or type(e).__name__)}
                wb["existing"] = False
        crawled = seen is None or u.rstrip("/") in seen
        st["pages"].append({"url": redact(u), "crawled": crawled, "wayback": wb})
        save()

    good = st["r2"]["ok"] and ots_ok and st["crawl_exit"] == 0 and not st["wacz_changed"]
    good = good and all(
        p["crawled"] and (p["wayback"]["status"] == "success" or p["wayback"]["message"] == NO_WAYBACK) for p in st["pages"]
    )
    st["state"] = "ok" if good else "partial"


def seal(
    run_dir: Path,
    cfg: SealConfig,
    *,
    r2: R2 | None = None,
    ots: OtsRunner = run_ots,
    alert: Alert = notify.apprise,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> dict:
    r2 = None if cfg.r2_problem else (r2 or BotoR2(cfg))
    try:
        upgrade_stamps(run_dir.parent, ots=ots, r2=r2, clock=clock, skip=run_dir.name)
    except Exception as e:  # noqa: BLE001, never let old stamps block sealing this run
        print(f"sitewatch: upgrade_stamps failed: {_err(e, cfg.r2_account_id)}", file=sys.stderr)

    st = {"stamp": run_dir.name, "state": "sealing", "on_demand": False, "crawl_exit": None,
          "wacz": None, "r2": None, "pages": [], "error": None, "notify": {}}  # fmt: skip
    try:
        _seal(run_dir, cfg, st, r2, ots, sleep, clock)
    except Exception as e:  # noqa: BLE001
        st["state"], st["error"] = "failed", _err(e, cfg.r2_account_id)
    write_status(run_dir, st)

    failed = st["state"] == "failed"
    nt = st["notify"]
    if not failed:
        nt["apprise"] = "not needed"
    elif not cfg.apprise_url:
        nt["apprise"] = "not configured"
    else:
        try:
            alert(cfg.apprise_url, f"sitewatch seal failed: {st['stamp']}", st["error"])
            nt["apprise"] = "sent"
        except Exception as e:  # noqa: BLE001
            nt["apprise"] = f"error: {type(e).__name__}"
    if not cfg.hc_ping_url:
        nt["heartbeat"] = "not configured"
    else:
        try:
            notify.heartbeat(cfg.hc_ping_url, not failed)
            nt["heartbeat"] = "fail sent" if failed else "ok sent"
        except Exception as e:  # noqa: BLE001, the ping URL is a secret, so only the error type is kept
            nt["heartbeat"] = f"error: {type(e).__name__}"
    # always leave a write-once status snapshot in R2, failed runs included
    if r2 and st["state"] != "empty" and not (st["r2"] or {}).get("skipped"):
        st["status_upload"] = "pending"
        write_status(run_dir, st)
        try:
            st["status_upload"] = _put_snapshot(r2, run_dir / "status.json", f"runs/{run_dir.name}/")
        except Exception as e:  # noqa: BLE001
            st["status_upload"] = f"error: {_err(e, cfg.r2_account_id)}"
            if st["state"] == "ok":
                st["state"] = "partial"
    write_status(run_dir, st)
    return st
