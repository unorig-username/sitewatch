"""On-demand archive Jobs, copied from the archive CronJob's jobTemplate."""

import ipaddress
import logging
import re
import socket
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import TypeVar
from urllib.parse import urlsplit

from kubernetes import client as k8s
from kubernetes.client.exceptions import ApiException

MAX_URLS = 50
MAX_URL_LEN = 2048
BLOCKED_SUFFIXES = (".svc", ".cluster.local", ".internal", ".local")
CGNAT = ipaddress.ip_network("100.64.0.0/10")
# IPv6 ranges that carry an IPv4 address (NAT64, 6to4, Teredo): refused whole, whatever they embed.
TRANSITION = tuple(ipaddress.ip_network(n) for n in ("64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32"))
# ASCII only: browsers, getaddrinfo and IDNA codecs disagree on anything else (backslash, ß, ...).
HOSTNAME = re.compile(r"[A-Za-z0-9.-]+")
# `$` would let Kubernetes expand $(VAR) from the container env; `,` splits ARCHIVE_URLS.
FORBIDDEN = re.compile(r"[\x00-\x20\x7f\\$,]|\s")


log = logging.getLogger(__name__)
T = TypeVar("T")
MANUAL_JOB_INTERVAL = 120
BUSY = "an archive job was started recently; try again in two minutes"


class JobBusy(Exception):
    pass


class RateLimited(Exception):
    pass


class StartFailed(Exception):
    pass


def validate_urls(urls: list[str], https_only: bool = False) -> list[str]:
    if len(urls) > MAX_URLS:
        raise ValueError(f"at most {MAX_URLS} URLs")
    schemes = ("https",) if https_only else ("http", "https")
    for u in urls:
        if not u or len(u) > MAX_URL_LEN:
            raise ValueError(f"bad URL length: {u[:80]!r}")
        if FORBIDDEN.search(u):
            raise ValueError(f"URL contains a forbidden character (space, control, backslash, $ or comma): {u[:80]!r}")
        try:
            p = urlsplit(u)
            host = p.hostname or ""
            _ = p.port  # raises ValueError on a bad port
        except ValueError:
            raise ValueError(f"invalid URL: {u[:80]!r}") from None
        if p.scheme not in schemes or "@" in p.netloc or not _valid_host(p.netloc, host):
            raise ValueError(f"invalid URL (need {' or '.join(schemes)}, ASCII host, no credentials): {u[:80]!r}")
    return urls


def _valid_host(netloc: str, host: str) -> bool:
    if netloc.startswith("["):
        if "%" in host:  # IPv6 zone id
            return False
        try:
            return ipaddress.ip_address(host).version == 6
        except ValueError:
            return False
    return bool(HOSTNAME.fullmatch(host)) and host.strip(".") != ""


def _bad_ip(a: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    if a.version == 6 and any(a in n for n in TRANSITION):
        return True
    return (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved
            or a.is_unspecified or a in CGNAT)


def check_hosts(urls: list[str], resolve: Callable = socket.getaddrinfo) -> None:
    """Refuse URLs that point inside the cluster or at private networks.

    shortcut: checked at submit time only, so DNS rebinding before the crawl is not covered;
    an egress NetworkPolicy on the crawler is the real fix.
    """
    for u in urls:
        host = (urlsplit(u).hostname or "").rstrip(".")
        if host.endswith(BLOCKED_SUFFIXES):
            raise ValueError(f"internal host not allowed: {u[:80]!r}")
        try:
            addrs = [ipaddress.ip_address(host)]
        except ValueError:
            try:
                addrs = [ipaddress.ip_address(i[4][0].split("%")[0]) for i in resolve(host, None)]
            except (OSError, UnicodeError):
                raise ValueError(f"cannot resolve host: {u[:80]!r}") from None
        if not addrs or any(_bad_ip(a) for a in addrs):
            raise ValueError(f"private or reserved address not allowed: {u[:80]!r}")


def _set_env(container: k8s.V1Container, values: dict[str, str]) -> None:
    keep = [e for e in container.env or [] if e.name not in values]
    # $$ is a literal $ to Kubernetes, so no $(VAR) in a value can pull in another env var.
    container.env = keep + [k8s.V1EnvVar(name=k, value=v.replace("$", "$$")) for k, v in values.items()]


def _one(containers, name: str) -> k8s.V1Container:
    found = [c for c in containers or [] if c.name == name]
    if len(found) != 1:
        raise LookupError(f"archive CronJob template has no single container {name!r}")
    return found[0]


def create_archive_job(urls: list[str] | None, batch: k8s.BatchV1Api, ns: str = "sitewatch",
                       cronjob: str = "archive", now: datetime | None = None) -> str:
    urls = validate_urls(list(urls or []))
    if any(j.status and j.status.active and (j.metadata.name or "").startswith(f"{cronjob}-")
           for j in batch.list_namespaced_job(ns).items):
        raise JobBusy("an archive job is already running")
    cj = batch.read_namespaced_cron_job(cronjob, ns)
    tmpl = cj.spec.job_template
    name = f"{cronjob}-manual-{(now or datetime.now(UTC)).astimezone(UTC):%Y%m%d%H%M%S}"
    env = {"ARCHIVE_URLS": ",".join(urls)} if urls else {"ARCHIVE_ALL": "1"}
    env["WAYBACK_FORCE"] = "1"
    pod = tmpl.spec.template.spec
    _set_env(_one(pod.init_containers, "plan"), env)
    _set_env(_one(pod.containers, "seal"), env)
    meta = tmpl.metadata or k8s.V1ObjectMeta()
    job = k8s.V1Job(
        api_version="batch/v1", kind="Job", spec=tmpl.spec,
        metadata=k8s.V1ObjectMeta(
            name=name, namespace=ns,
            labels={**(meta.labels or {}), "sitewatch/trigger": "manual"},
            annotations={**(meta.annotations or {}), "cronjob.kubernetes.io/instantiate": "manual"},
            # Owned by the CronJob, so its history limits clean manual Jobs up too.
            owner_references=[k8s.V1OwnerReference(api_version="batch/v1", kind="CronJob", name=cj.metadata.name,
                                                   uid=cj.metadata.uid, controller=True)],
        ),
    )
    batch.create_namespaced_job(ns, job)
    return name


def job_status(name: str, batch: k8s.BatchV1Api, ns: str = "sitewatch") -> dict:
    s = batch.read_namespaced_job(name, ns).status
    return {"name": name, "active": s.active or 0, "succeeded": s.succeeded or 0, "failed": s.failed or 0}


class RateLimiter:
    """Sliding-window limits per email and overall. The lock guards only the bookkeeping, never the work."""

    def __init__(self, window: float, per_email: int, total: int, message: str,
                 clock: Callable[[], float] = time.time):
        self.window, self.per_email, self.total, self.message, self.clock = window, per_email, total, message, clock
        self._lock = threading.Lock()
        self._all: list[tuple[float, str]] = []

    def _prune(self, now: float) -> None:
        self._all = [(t, e) for t, e in self._all if now - t < self.window]

    def _full(self, email: str) -> bool:
        return len(self._all) >= self.total or sum(e == email for _, e in self._all) >= self.per_email

    def check(self, email: str) -> None:
        """Cheap early refusal (before DNS or API calls); claim() decides."""
        with self._lock:
            self._prune(self.clock())
            if self._full(email):
                raise RateLimited(self.message)

    def claim(self, email: str) -> tuple[float, str]:
        with self._lock:
            now = self.clock()
            self._prune(now)
            if self._full(email):
                raise RateLimited(self.message)
            slot = (now, email)
            self._all.append(slot)
            return slot

    def refund(self, slot: tuple[float, str]) -> None:
        with self._lock:
            if slot in self._all:
                self._all.remove(slot)

    def run(self, email: str, fn: Callable[[float], T],
            refund_if: Callable[[BaseException], bool] = lambda e: True) -> T:
        """Claim a slot, run fn(now) outside the lock, give the slot back if fn fails and refund_if(error)."""
        slot = self.claim(email)
        try:
            return fn(slot[0])
        except BaseException as e:
            if refund_if(e):
                self.refund(slot)
            raise


class Launcher:
    """Starts manual archive Jobs for POST /archive and the MCP tools, behind one shared rate limit."""

    def __init__(self, https_only: bool, batch: k8s.BatchV1Api | None = None,
                 resolve: Callable = socket.getaddrinfo, clock: Callable[[], float] = time.time):
        self.https_only, self._batch, self.resolve, self.clock = https_only, batch, resolve, clock
        # One start per two minutes overall, so also per user.
        self.limiter = RateLimiter(MANUAL_JOB_INTERVAL, 1, 1, BUSY, clock)

    def batch(self) -> k8s.BatchV1Api:
        if self._batch is None:
            from kubernetes import config

            config.load_incluster_config()
            self._batch = k8s.BatchV1Api()
        return self._batch

    def start(self, urls: list[str], email: str) -> str:
        """Raises RateLimited, ValueError (bad URL), JobBusy or StartFailed."""
        self.limiter.check(email)
        check_hosts(validate_urls(urls, https_only=self.https_only), self.resolve)
        return self.limiter.run(email, lambda now: self._create(urls, now))

    def _create(self, urls: list[str], now: float) -> str:
        try:
            return create_archive_job(urls, self.batch(), now=datetime.fromtimestamp(now, UTC))
        except JobBusy:
            raise
        except ApiException as e:
            if e.status == 409:
                raise JobBusy("an archive job with this name already exists") from None
            log.warning("creating archive job failed: Kubernetes API status %s", e.status)
        except Exception as e:  # noqa: BLE001  any client failure (config, urllib3 retries) is a plain error
            log.warning("creating archive job failed: %s", type(e).__name__)
        raise StartFailed("could not start the archive job")
