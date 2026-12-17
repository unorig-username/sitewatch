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
from sitewatch.plan import check_url

OtsRunner = Callable[[list[str]], tuple[int, str]]
Alert = Callable[[str, str, str], None]
SUBMIT_GAP_S = 15
SUBMIT_RETRY_WAITS_S = (30, 60, 120)  # transient network errors and 429 only
PAGES_CAP = 50 * 1024 * 1024
PAGE_URLS_CAP = 100  # Wayback/status rows per capture, so status.json stays under runs.STATUS_CAP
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


def _put_snapshot(r2: R2, run_dir: Path, st: dict) -> str:
    """Write-once copy of the run status in R2, holding only the offsite captures: the rest stay local."""
    snap = run_dir / ".status.r2.json"
    _write(snap, json.dumps(dict(st, captures=[c for c in st.get("captures") or [] if c.get("offsite") is True]), indent=2))
    prefix = f"runs/{run_dir.name}/"
    try:
        return _put(r2, snap, prefix + "status.json")
    except Conflict:
        return _put(r2, snap, prefix + f"status-{_now(compact=True)}.json")


def redact(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit(p._replace(netloc="***@" + p.netloc.rsplit("@", 1)[1])) if "@" in p.netloc else url


NO_WAYBACK = "excluded (no-wayback)"
# "710 hrs ago", "Launched 89 months ago", "an hour ago", "just now": re-rendered on every visit, not content.
RELATIVE_TIME = re.compile(
    r"\b(?:\d+|an?)\s*(?:s|secs?|seconds?|m|mins?|minutes?|h|hrs?|hours?|d|days?|w|wks?|weeks?|mo|mos|months?"
    r"|y|yrs?|years?)\s+ago\b|\bjust now\b",
    re.IGNORECASE,
)


def _no_wayback_rules(manifest: dict) -> list[str] | None:
    """Hosts kept off Wayback; None when the manifest cannot say, and then nothing is submitted.
    wayback=False only means "not opted in" (seal skips those captures), so it never blocks a host."""
    try:
        hosts = manifest["no_wayback"]
        if not isinstance(hosts, list) or not all(isinstance(t["wayback"], bool) for t in manifest["captures"]):
            return None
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


def _upgrade_wacz(d: Path, w: dict, skipped: bool, prefix: str, ots: OtsRunner, rr: R2 | None) -> tuple[bool, int]:
    """Retry or upgrade one sealed WACZ's proof: (status changed, stamps completed)."""
    state, path = w.get("ots_state"), w.get("path")
    name = Path(path).name + ".ots" if state == "error" and isinstance(path, str) else w.get("ots")
    if not isinstance(name, str) or not isinstance(path, str) or Path(name).name != name:
        return False, 0
    if state not in ("pending", "error") and not (state == "complete" and w.get("ots_r2") not in ("uploaded", "skipped")):
        return False, 0
    ots_f, wacz_f = d / Path(path).parent / name, d / path
    if any(f.is_symlink() or not f.resolve().is_relative_to(d.resolve()) for f in (ots_f, wacz_f)):
        return False, 0
    if state == "error" and not ots_f.exists():
        # the stamp failed when sealed: retry it, but only for the exact bytes that were hashed
        if not wacz_f.is_file() or _sha(wacz_f) != w.get("sha256"):
            return False, 0
        rc, _ = ots(["stamp", str(wacz_f)])
        if rc != 0 or not ots_f.is_file():
            return False, 0
        w.update(ots=name, ots_state="pending", ots_r2="skipped" if skipped else "pending")
        w.pop("ots_error", None)
        if rr:
            try:
                _put(rr, ots_f, prefix + name)
                w["ots_r2"] = "uploaded"
            except Exception as e:  # noqa: BLE001
                print(f"sitewatch: upload of retried proof failed: {_err(e)}", file=sys.stderr)
        return True, 0
    if not ots_f.is_file():
        return False, 0
    n = 0
    if state in ("pending", "error"):
        _, out = ots(["upgrade", str(ots_f)])
        if "Timestamp complete" not in out:
            return False, 0
        w["ots_state"], w["ots_r2"] = "complete", "skipped" if skipped else "pending"
        n = 1
    if rr:
        try:
            _put(rr, ots_f, prefix + name + ".complete")
            w["ots_r2"] = "uploaded"
        except Exception as e:  # noqa: BLE001
            print(f"sitewatch: upload of upgraded proof failed: {_err(e)}", file=sys.stderr)
    return True, n


def upgrade_stamps(
    runs_dir: Path,
    *,
    ots: OtsRunner = run_ots,
    r2: R2 | None = None,
    budget_s: float = 600,
    clock: Callable[[], float] = time.monotonic,
    skip: str | None = None,
) -> int:
    """Upgrade pending proofs: per capture for status version 2 (R2 under runs/<stamp>/<key>/), else the run's one WACZ, locally."""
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
            if st.get("version") == 2:
                units = [(c["wacz"], (c.get("r2") or {}).get("skipped") is True, f"runs/{d.name}/{c['key']}/")
                         for c in st.get("captures") or []
                         if isinstance(c, dict) and isinstance(c.get("wacz"), dict)
                         and isinstance(c.get("key"), str) and runs.KEY_RE.fullmatch(c["key"])]
            else:  # v1 (one WACZ of every site): R2 was emptied for per-capture runs, so these stay local
                units = [(st.get("wacz") or {}, True, f"runs/{d.name}/")]
            dirty = snapshot = False
            for w, skipped, prefix in units:
                rr = None if skipped else r2  # a capture skipped for R2 never gets anything uploaded later
                changed, done = _upgrade_wacz(d, w, skipped, prefix, ots, rr)
                dirty, snapshot, n = dirty or changed, snapshot or (changed and rr is not None), n + done
            if dirty:
                write_status(d, st)
            if snapshot:
                _put_snapshot(r2, d, st)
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


def _copy_from_crawl(crawl: Path, rel: str, run_dir: Path, dst: Path, cap: int) -> None:
    """Stream crawl/rel to dst inside run_dir (tmp file, fsync, rename), capped at cap bytes."""
    fd = _open_crawl(crawl, rel)
    if fd is None:
        return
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


def _read_pages(files: tuple[Path, ...]) -> list[bytes]:
    """Lines of each capped page list (Browsertrix puts seeds in pages.jsonl, other pages in extraPages.jsonl)."""
    lines = []
    for f in files:
        with f.open("rb") as fh:
            lines += fh.read(PAGES_CAP).splitlines()
    return lines


def _crawled_urls(*files: Path) -> set[str]:
    seen = set()
    for line in _read_pages(files):
        try:
            seen.add(str(json.loads(line).get("url", "")).rstrip("/"))
        except Exception:  # noqa: BLE001, S112
            continue
    return seen


def fingerprint(*files: Path) -> str | None:
    """sha256 over the sorted (url without trailing slash, sha256 of normalised text) pairs of the capped page
    lists; None when they have no readable text, which counts as changed. Normalised: relative times removed,
    whitespace collapsed."""
    try:
        lines = _read_pages(files)
    except OSError:
        return None
    pairs = set()
    for line in lines:
        try:
            rec = json.loads(line)
            u, text = rec.get("url"), " ".join(RELATIVE_TIME.sub(" ", rec.get("text")).split())
        except Exception:  # noqa: BLE001, S112, header lines and pages without text
            continue
        if isinstance(u, str) and u and text:
            pairs.add((u.rstrip("/"), hashlib.sha256(text.encode()).hexdigest()))
    return hashlib.sha256(json.dumps(sorted(pairs)).encode()).hexdigest() if pairs else None


def _page_urls(seed: str, seen: set[str]) -> list[str]:
    """The capture's own URL, then the other http(s) URLs its crawl recorded."""
    out = [seed]
    for u in sorted(seen - {seed.rstrip("/")}):
        try:
            out.append(check_url(u))
        except ValueError:
            continue
    return out[:PAGE_URLS_CAP]


def _capture(run_dir: Path, cfg: SealConfig, m: dict, c: dict, kept: dict, ots: OtsRunner) -> set[str]:
    """Copy one capture out of the crawl, compare its fingerprint with the last kept capture of its key and, if
    changed, hash and stamp it. Fills c; returns the crawled URLs. Nothing leaves the node here."""
    stamp, key = run_dir.name, c["key"]
    d = run_dir / key
    wacz, pj, xj, exit_f = d / f"{key}.wacz", d / "pages.jsonl", d / "extraPages.jsonl", d / "crawl.exit"
    sha_f, ots_f = d / f"{wacz.name}.sha256", d / f"{wacz.name}.ots"
    for p in (d, wacz, pj, xj, exit_f, sha_f, ots_f):
        _check(run_dir, p)
    if cfg.crawl_dir:
        # The crawl container never sees /runs; take only the WACZ, page list and exit code, then work on the copies.
        src = cfg.crawl_dir / stamp
        coll = f"{key}/collections/{key}/"
        _copy_from_crawl(src, coll + wacz.name, run_dir, wacz, cfg.copy_cap)
        _copy_from_crawl(src, coll + "pages/pages.jsonl", run_dir, pj, cfg.copy_cap)
        _copy_from_crawl(src, coll + "pages/extraPages.jsonl", run_dir, xj, cfg.copy_cap)
        fd = _open_crawl(src, f"{key}/crawl.exit")
        if fd is not None:
            with os.fdopen(fd, "rb") as fh:
                d.mkdir(exist_ok=True)
                _write(exit_f, fh.read(64).decode("ascii", "replace"))
    try:
        c["crawl_exit"] = int(exit_f.read_text().strip())
    except (OSError, ValueError):
        c["crawl_exit"] = None
    pages = [f for f in (pj, xj) if f.is_file()]
    seen = _crawled_urls(*pages)
    if c["crawl_exit"] != 0 or not wacz.is_file():
        c["state"] = "failed"
        c["error"] = f"crawl exit {c['crawl_exit']}" + ("" if wacz.is_file() else ", no WACZ")
        for f in (wacz, pj, xj):  # a failed capture leaves only its status record
            f.unlink(missing_ok=True)
        return seen

    c["fingerprint"] = fp = fingerprint(*pages) if pages else None
    last = kept.get(key)
    # a last copy that never reached R2 does not count, so this one goes instead
    if fp is not None and last and last["fingerprint"] == fp and last["r2_ok"]:
        c.update(state="unchanged", changed=False, unchanged_since=last["stamp"])
        for f in (wacz, pj, xj):
            f.unlink(missing_ok=True)
        return seen
    c["changed"] = True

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
    c["wacz"] = {
        "path": f"{key}/{wacz.name}",
        "bytes": wacz.stat().st_size,
        "sha256": sha,
        "ots": ots_f.name if ots_ok else None,
        "ots_state": "pending" if ots_ok else "error",
        "ots_r2": "pending",
        "restamped": restamped,
    }
    if not ots_ok:
        c["wacz"]["ots_error"] = wayback.clean(out.strip()[-500:])

    log = run_dir.parent / "hashes.log"
    _unlink_link(log)
    entry = f"{sha}  {stamp}/{c['wacz']['path']}"
    lines = log.read_text().splitlines() if log.is_file() else []
    c["wacz_changed"] = any(f"  {stamp}/{c['wacz']['path']}  " in ln and not ln.startswith(entry + "  ") for ln in lines)
    if not any(ln.startswith(entry + "  ") for ln in lines):
        with log.open("a") as fh:
            fh.write(f"{entry}  {_now()}\n")
            fh.flush()
            os.fsync(fh.fileno())
    c["kept"] = True
    return seen


def _upload(r2: R2, cfg: SealConfig, run_dir: Path, manifest: dict, m: dict, c: dict, rules) -> None:
    """R2 under runs/<stamp>/<key>/: WACZ, sha256, proof and a redacted capture manifest, each once, never overwritten."""
    d, w = run_dir / c["key"], c["wacz"]
    prefix = f"runs/{run_dir.name}/{c['key']}/"
    red = {"version": 2, "stamp": run_dir.name, "on_demand": bool(manifest.get("on_demand")),
           "capture": dict(m, url=redact(str(m.get("url", "")))),
           "no_wayback": manifest.get("no_wayback") if rules is not None else None}
    red_f = d / ".manifest.r2.json"
    _check(run_dir, red_f)
    _write(red_f, json.dumps(red, indent=2))
    wacz = d / Path(w["path"]).name
    files = [(wacz, wacz.name), (d / f"{wacz.name}.sha256", f"{wacz.name}.sha256")]
    files += [(d / w["ots"], w["ots"])] if w["ots"] else []
    files.append((red_f, "manifest.json"))
    for path, name in files:
        try:
            c["r2"]["files"][name] = _put(r2, path, prefix + name)
        except Exception as e:  # noqa: BLE001
            c["r2"]["files"][name] = "error"
            c["r2"]["error"] = c["r2"]["error"] or _err(e, cfg.r2_account_id)
    c["r2"]["ok"] = all(c["r2"]["files"].get(name) in ("uploaded", "exists") for _, name in files)
    if w["ots"] and c["r2"]["files"].get(w["ots"]) in ("uploaded", "exists"):
        w["ots_r2"] = "uploaded"


def _wayback_one(u: str, cfg: SealConfig, run_ts: str, deadline: float, first: bool, sleep, clock) -> dict:
    if not first:
        sleep(SUBMIT_GAP_S)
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
        return {"status": r["status"], "url": r["url"], "message": r["message"], "existing": old_capture}
    except wayback.Existing as e:
        url = wayback.archive_url(e.timestamp, u) or wayback.available(u)
        return {"status": "success", "url": url, "message": e.message or None, "existing": True}
    except (wayback.WaybackError, httpx.HTTPError) as e:
        return {"status": "error", "url": None, "message": wayback.clean(str(e) or type(e).__name__), "existing": False}


NOT_OPTED_IN = "not opted in"


def _seal(run_dir: Path, cfg: SealConfig, st: dict, r2: R2 | None, ots: OtsRunner, sleep, clock) -> None:
    stamp = run_dir.name
    manifest_f = run_dir / "manifest.json"
    for p in (manifest_f, run_dir / "status.json"):
        _check(run_dir, p)
    save = lambda: write_status(run_dir, st)

    manifest = json.loads(manifest_f.read_text())
    if not isinstance(manifest, dict) or manifest.get("version") != 2:
        raise ValueError("manifest.json is not version 2")
    st["on_demand"] = bool(manifest.get("on_demand"))
    planned = manifest.get("captures")
    if (run_dir / "EMPTY").exists() or not planned:
        st["state"] = "empty"
        return
    keys = [m.get("key") for m in planned]
    if not all(isinstance(k, str) and runs.KEY_RE.fullmatch(k) for k in keys) or len(set(keys)) != len(keys):
        raise ValueError("manifest.json has invalid or repeated capture keys")
    kept = runs.history(run_dir.parent, before=stamp).kept
    rules = _no_wayback_rules(manifest)

    work = []
    for m in planned:
        c = {"key": m["key"], "url": redact(str(m.get("url", ""))), "title": str(m.get("title") or "")[:500],
             "scope": m.get("scope"), "offsite": m.get("offsite") is True, "wayback": m.get("wayback") is True,
             "attempted": True, "state": "sealing", "crawl_exit": None, "changed": None, "unchanged_since": None,
             "fingerprint": None, "kept": False, "wacz": None,
             "r2": {"ok": True, "skipped": True, "files": {}, "error": None}, "pages": [], "error": None}
        st["captures"].append(c)
        try:
            seen = _capture(run_dir, cfg, m, c, kept, ots)
        except Exception as e:  # noqa: BLE001, one bad capture must not stop the others
            c.update(state="failed", error=_err(e, cfg.r2_account_id), kept=False)
            seen = set()
        if c["kept"] and c["offsite"]:
            c["r2"] = {"ok": False, "skipped": False, "files": {}, "error": cfg.r2_problem}
            if r2:
                _upload(r2, cfg, run_dir, manifest, m, c, rules)
        elif c["kept"]:
            c["wacz"]["ots_r2"] = "skipped"
        work.append((str(m.get("url", "")), c, seen))
        save()

    # Wayback, changed and opted-in captures only, inside an overall time budget
    run_ts = "".join(ch for ch in stamp if ch.isdigit())[:14]
    deadline = clock() + cfg.seal_deadline_s
    submitted = 0
    for seed, c, seen in work:
        for u in _page_urls(seed, seen):
            wb = {"status": "skipped", "url": None, "message": "not configured", "existing": False}
            if "@" in urlsplit(u).netloc:
                wb["message"] = "credentials in URL"
            elif not c["kept"]:
                wb["message"] = c["state"]
            elif not c["wayback"]:
                wb["message"] = NOT_OPTED_IN
            elif rules is None:
                wb["message"] = "no-wayback list unreadable"
            elif _excluded(u, rules):
                wb["message"] = NO_WAYBACK
            elif not cfg.ia_ready:
                pass
            elif clock() >= deadline:
                wb["message"] = "time budget"
            else:
                wb = _wayback_one(u, cfg, run_ts, deadline, not submitted, sleep, clock)
                submitted += 1
            c["pages"].append({"url": redact(u), "crawled": u.rstrip("/") in seen, "wayback": wb})
            save()
        if c["kept"]:
            w = c["wacz"]
            good = w["ots"] is not None and not c["wacz_changed"] and c["r2"]["ok"] and all(
                p["crawled"] and (p["wayback"]["status"] == "success" or p["wayback"]["message"] in (NO_WAYBACK, NOT_OPTED_IN))
                for p in c["pages"]
            )
            c["state"] = "ok" if good else "partial"

    states = {c["state"] for c in st["captures"]}
    if states <= {"ok", "unchanged"}:
        st["state"] = "ok"
    elif states == {"failed"}:
        st["state"], st["error"] = "failed", f"every capture failed: {st['captures'][0]['error']}"
    else:
        st["state"] = "partial"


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

    st = {"version": 2, "stamp": run_dir.name, "state": "sealing", "on_demand": False, "captures": [],
          "error": None, "notify": {}}  # fmt: skip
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
    if st["state"] == "empty":  # nothing planned: keep nothing
        try:
            shutil.rmtree(run_dir)
        except OSError as e:
            print(f"sitewatch: could not remove empty run {run_dir.name}: {type(e).__name__}", file=sys.stderr)
        return st
    # a write-once status snapshot next to what this run put in R2
    if r2 and any(v in ("uploaded", "exists") for c in st["captures"] for v in c["r2"]["files"].values()):
        st["status_upload"] = "pending"
        write_status(run_dir, st)
        try:
            st["status_upload"] = _put_snapshot(r2, run_dir, st)
        except Exception as e:  # noqa: BLE001
            st["status_upload"] = f"error: {_err(e, cfg.r2_account_id)}"
            if st["state"] == "ok":
                st["state"] = "partial"
    write_status(run_dir, st)
    return st
