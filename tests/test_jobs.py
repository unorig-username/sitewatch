import hashlib
import hmac
import ipaddress
import socket
from datetime import UTC, datetime
from urllib.parse import urlencode

import pytest
from kubernetes import client as k8s
from kubernetes.client.exceptions import ApiException
from starlette.testclient import TestClient

from sitewatch.jobs import (
    JobBusy,
    _set_env,
    check_hosts,
    create_archive_job,
    job_status,
    validate_urls,
)
from sitewatch.web import Settings, create_app

from .test_access import AUD, TEAM, FakeJWKS, tok

NOW = datetime(2026, 12, 16, 12, 34, 56, tzinfo=UTC)


def env(names_values):
    return [k8s.V1EnvVar(name=n, value=v) for n, v in names_values]


class FakeBatch:
    def __init__(self, active=0):
        self.created = []
        self.active = active
        c = lambda name, e=(): k8s.V1Container(name=name, image="img", env=env(e) or None)
        pod = k8s.V1PodSpec(
            init_containers=[c("stamp"), c("plan", [("WAYBACK_FORCE", "0"), ("KEEP", "1")]), c("crawl")],
            containers=[c("seal")], restart_policy="Never")
        tmpl = k8s.V1JobTemplateSpec(
            metadata=k8s.V1ObjectMeta(labels={"app": "sitewatch"}),
            spec=k8s.V1JobSpec(template=k8s.V1PodTemplateSpec(spec=pod)))
        self.cj = k8s.V1CronJob(metadata=k8s.V1ObjectMeta(name="archive", namespace="sitewatch", uid="uid-1"),
                                spec=k8s.V1CronJobSpec(schedule="0 3 * * *", job_template=tmpl))

    def read_namespaced_cron_job(self, name, ns):
        assert (name, ns) == ("archive", "sitewatch")
        return self.cj

    def list_namespaced_job(self, ns):
        items = [k8s.V1Job(metadata=k8s.V1ObjectMeta(name="archive-29000000"),
                           status=k8s.V1JobStatus(active=self.active or None)),
                 k8s.V1Job(metadata=k8s.V1ObjectMeta(name="other-1"), status=k8s.V1JobStatus(active=1))]
        return k8s.V1JobList(items=items)

    def create_namespaced_job(self, ns, body):
        self.created.append((ns, body))
        return body

    def read_namespaced_job(self, name, ns):
        return k8s.V1Job(metadata=k8s.V1ObjectMeta(name=name), status=k8s.V1JobStatus(active=1, failed=None))


def by_name(cs, name):
    return next(c for c in cs if c.name == name)


def test_create_job_sets_env_and_force():
    b = FakeBatch()
    name = create_archive_job(["https://example.com/a", "https://example.com/b"], b, now=NOW)
    assert name == "archive-manual-20261216123456"
    ns, job = b.created[0]
    assert ns == "sitewatch" and job.metadata.name == name
    assert job.metadata.labels == {"app": "sitewatch", "sitewatch/trigger": "manual"}
    assert job.metadata.annotations["cronjob.kubernetes.io/instantiate"] == "manual"
    ref = job.metadata.owner_references[0]
    assert (ref.kind, ref.name, ref.uid, ref.api_version) == ("CronJob", "archive", "uid-1", "batch/v1")
    pod = job.spec.template.spec
    for c in (by_name(pod.init_containers, "plan"), by_name(pod.containers, "seal")):
        e = {x.name: x.value for x in c.env}
        assert e["ARCHIVE_URLS"] == "https://example.com/a,https://example.com/b"
        assert e["WAYBACK_FORCE"] == "1"
        assert [x.name for x in c.env].count("WAYBACK_FORCE") == 1
    assert {x.name: x.value for x in by_name(pod.init_containers, "plan").env}["KEEP"] == "1"
    assert by_name(pod.init_containers, "crawl").env is None


def test_create_job_without_urls_has_no_archive_urls():
    b = FakeBatch()
    create_archive_job(None, b, now=NOW)
    seal = by_name(b.created[0][1].spec.template.spec.containers, "seal")
    assert {x.name: x.value for x in seal.env} == {"ARCHIVE_ALL": "1", "WAYBACK_FORCE": "1"}
    plan = by_name(b.created[0][1].spec.template.spec.init_containers, "plan")
    assert {x.name: x.value for x in plan.env}["ARCHIVE_ALL"] == "1"


@pytest.mark.parametrize("urls", [
    ["ftp://x"], ["javascript:alert(1)"], [""], ["https://example.com/"] * 51,
    ["https://user:pw@example.com/"], ["https://example.com/" + "a" * 2048], ["https://example.com/a,b"],
])
def test_create_job_rejects_bad_urls(urls):
    b = FakeBatch()
    with pytest.raises(ValueError):
        create_archive_job(urls, b, now=NOW)
    assert b.created == []


def test_create_job_refuses_when_active():
    b = FakeBatch(active=1)
    with pytest.raises(JobBusy):
        create_archive_job(None, b, now=NOW)
    assert b.created == []


def test_job_status():
    assert job_status("archive-manual-1", FakeBatch()) == {
        "name": "archive-manual-1", "active": 1, "succeeded": 0, "failed": 0}


# ---- POST /archive ----

APP = "https://app.example.com"
SECRET = "s" * 32
T0 = NOW.timestamp()
PUBLIC = {"example.com": "93.184.215.14", "example.org": "93.184.215.15"}


RESOLVED = []


def resolver(host, *a, **kw):
    RESOLVED.append(host)
    ip = PUBLIC.get(host) or {"evil.example.com": "10.1.2.3", "rebind.example.com": "100.64.0.1"}.get(host)
    if ip is None:
        raise socket.gaierror("nope")
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))]


class Clock:
    t = T0

    def __call__(self):
        return self.t


def form_token(email, t, secret=SECRET):
    return hmac.new(secret.encode(), f"{email}|{int(t // 3600)}".encode(), hashlib.sha256).hexdigest()


def setup(tmp_path, **over):
    s = Settings(runs_dir=tmp_path, public_base_url=APP, replay_base_url="https://replay.example.com",
                 require_access_jwt=True, cf_access_team_domain=TEAM, cf_access_aud=AUD, form_secret=SECRET)
    b, clock = FakeBatch(**over), Clock()
    app = create_app(s, jwks=FakeJWKS(), batch=b, resolve=resolver, clock=clock)
    return TestClient(app, base_url=APP, follow_redirects=False), b, clock


def post(c, urls="", token=None, t=T0, headers=None, **extra):
    h = {"Cf-Access-Jwt-Assertion": tok(), "Sec-Fetch-Site": "same-origin", "Origin": APP,
         "Content-Type": "application/x-www-form-urlencoded"}
    h.update(headers or {})
    h = {k: v for k, v in h.items() if v is not None}
    data = {"urls": urls, "token": form_token("user@example.com", t) if token is None else token, **extra}
    return c.post("/archive", content=urlencode(data), headers=h)


def test_archive_success_creates_one_job(tmp_path):
    c, b, _ = setup(tmp_path)
    r = post(c, "https://example.com/a\r\n\r\nhttps://example.org/\n")
    assert r.status_code == 303, r.text
    assert r.headers["location"] == f"{APP}/?started=archive-manual-20261216123456"
    assert len(b.created) == 1
    seal = by_name(b.created[0][1].spec.template.spec.containers, "seal")
    assert {x.name: x.value for x in seal.env}["ARCHIVE_URLS"] == "https://example.com/a,https://example.org/"
    page = c.get("/?started=archive-manual-20261216123456", headers={"Cf-Access-Jwt-Assertion": tok()}).text
    assert "archive-manual-20261216123456" in page
    assert f'name="token" value="{form_token("user@example.com", T0)}"' in page


def test_archive_empty_urls_archives_all(tmp_path):
    c, b, _ = setup(tmp_path)
    assert post(c, "").status_code == 303
    assert "ARCHIVE_URLS" not in {x.name for x in by_name(b.created[0][1].spec.template.spec.containers, "seal").env}


@pytest.mark.parametrize("headers", [
    {"Sec-Fetch-Site": None}, {"Sec-Fetch-Site": "same-site"}, {"Sec-Fetch-Site": "cross-site"},
    {"Sec-Fetch-Site": "none"}, {"Origin": None}, {"Origin": "https://evil.example.com"},
    {"Origin": "https://replay.example.com"}, {"Origin": "null"},
    {"Content-Type": None}, {"Content-Type": "text/plain"}, {"Content-Type": "multipart/form-data; boundary=x"},
    {"Cf-Access-Jwt-Assertion": None},
])
def test_archive_rejects_bad_headers(tmp_path, headers):
    c, b, _ = setup(tmp_path)
    r = post(c, "https://example.com/", headers=headers)
    assert r.status_code in (403, 415)
    assert b.created == []


@pytest.mark.parametrize("token", ["", "deadbeef", form_token("user@example.com", T0, secret="t" * 32),
                                   form_token("other@example.com", T0), form_token("user@example.com", T0 - 7200)])
def test_archive_rejects_bad_token(tmp_path, token):
    c, b, _ = setup(tmp_path)
    assert post(c, token=token).status_code == 403
    assert b.created == []


def test_archive_accepts_previous_hour_token(tmp_path):
    c, _b, _ = setup(tmp_path)
    assert post(c, token=form_token("user@example.com", T0 - 3600)).status_code == 303


@pytest.mark.parametrize("url", [
    "https://evil.example.com/", "https://rebind.example.com/", "https://169.254.169.254/latest/meta-data/",
    "https://foo.svc/", "https://foo.svc./", "https://api.sitewatch.svc.cluster.local/", "https://x.internal/",
    "https://printer.local/", "https://127.0.0.1/", "https://[::1]/", "https://[::ffff:10.0.0.1]/",
    "https://10.0.0.1/", "https://0.0.0.0/", "https://unresolvable.example.com/", "http://example.com/",
    "ftp://example.com/", "https://user@example.com/",
])
def test_archive_rejects_bad_url(tmp_path, url):
    c, b, _ = setup(tmp_path)
    r = post(c, f"https://example.com/\n{url}")
    assert r.status_code == 400 and url[:40] in r.text
    assert b.created == []


def test_archive_rate_limited(tmp_path):
    c, b, clock = setup(tmp_path)
    assert post(c).status_code == 303
    clock.t = T0 + 119
    assert post(c, t=clock.t).status_code == 429
    clock.t = T0 + 121
    assert post(c, t=clock.t).status_code == 303
    assert len(b.created) == 2


def test_archive_busy(tmp_path):
    c, b, _ = setup(tmp_path, active=1)
    assert post(c).status_code == 409
    assert b.created == []


def test_archive_not_on_replay_host(tmp_path):
    c, b, _ = setup(tmp_path)
    c.base_url = "https://replay.example.com"
    r = c.post("/archive", headers={"Cf-Access-Jwt-Assertion": tok()})
    assert r.status_code == 404 and b.created == []


def test_archive_dev_mode(tmp_path):
    b = FakeBatch()
    s = Settings(runs_dir=tmp_path)
    c = TestClient(create_app(s, batch=b, resolve=resolver, clock=Clock()), base_url="http://localhost",
                   follow_redirects=False, client=("127.0.0.1", 50000))
    h = {"Sec-Fetch-Site": "same-origin", "Origin": "http://localhost"}
    r = c.post("/archive", data={"urls": "http://example.com/", "token": form_token("dev", T0, s.form_secret)},
               headers=h)
    assert r.status_code == 303 and r.headers["location"] == "/?started=archive-manual-20261216123456"
    r = c.post("/archive", data={"token": "x"}, headers={**h, "Origin": "http://other"})
    assert r.status_code == 403


@pytest.mark.parametrize("url", [
    "https://example.com/$(CD_API_KEY)", "https://169.254.169.254\\x.example.com/", "https://faß.de/",
    "https://exa\tmple.com/", "https://example.com/\x7f", "https://example.com/\x01", "https://example.com/a\\b",
    "https://exa_mple.com/", "https://[not-ip]/", "https://[2606:4700::1%25eth0]/", "https://[fe80::1%eth0]/",
])
def test_validate_rejects_dangerous_urls(url):
    with pytest.raises(ValueError):
        validate_urls([url])


def test_validate_accepts_ipv6_literal_and_plain_hosts():
    assert validate_urls(["https://[2606:4700::1]/", "https://Sub-1.Example.com:8443/p?q=1#f"])


def test_set_env_escapes_dollar():
    c = k8s.V1Container(name="plan", env=[k8s.V1EnvVar(name="X", value="$(KEEP)")])
    _set_env(c, {"ARCHIVE_URLS": "https://example.com/$(CD_API_KEY)"})
    assert {e.name: e.value for e in c.env} == {"X": "$(KEEP)", "ARCHIVE_URLS": "https://example.com/$$(CD_API_KEY)"}


def test_owner_reference_has_no_block_owner_deletion():
    b = FakeBatch()
    create_archive_job(None, b, now=NOW)
    ref = b.created[0][1].metadata.owner_references[0]
    assert ref.controller is True and ref.uid == "uid-1" and ref.block_owner_deletion is None


def test_archive_single_host_needs_localhost(tmp_path):
    b = FakeBatch()
    s = Settings(runs_dir=tmp_path)
    c = TestClient(create_app(s, batch=b, resolve=resolver, clock=Clock()), follow_redirects=False)
    h = {"Sec-Fetch-Site": "same-origin", "Origin": "http://testserver"}
    r = c.post("/archive", data={"token": form_token("dev", T0, s.form_secret)}, headers=h)
    assert r.status_code == 403 and b.created == []
    assert 'name="urls"' not in c.get("/").text
    for base in ("http://127.0.0.1", "http://[::1]:8000"):
        c = TestClient(create_app(s, batch=FakeBatch(), resolve=resolver, clock=Clock()), base_url=base,
                       follow_redirects=False, client=("::1", 50000))
        r = c.post("/archive", data={"token": form_token("dev", T0, s.form_secret)},
                   headers={**h, "Origin": base})
        assert r.status_code == 303, base


def test_index_hides_form_without_access(tmp_path):
    s = Settings(runs_dir=tmp_path, public_base_url=APP, replay_base_url="https://replay.example.com")
    t = TestClient(create_app(s), base_url=APP).get("/").text
    assert 'name="urls"' not in t and "Archive now is disabled" in t


def test_archive_non_ascii_token_is_403(tmp_path):
    c, _b, _ = setup(tmp_path)
    assert post(c, token="é").status_code == 403


def test_rate_limit_checked_before_dns(tmp_path):
    c, _b, clock = setup(tmp_path)
    assert post(c).status_code == 303
    RESOLVED.clear()
    clock.t = T0 + 10
    assert post(c, "https://example.org/", t=clock.t).status_code == 429
    assert RESOLVED == []


def test_archive_name_collision_is_409(tmp_path):
    c, b, _ = setup(tmp_path)
    def boom(ns, body):
        raise ApiException(status=409, reason="AlreadyExists")
    b.create_namespaced_job = boom
    assert post(c).status_code == 409


def test_archive_k8s_failure_is_502(tmp_path):
    c, b, _ = setup(tmp_path)
    def boom(ns, body):
        raise ApiException(status=500, reason="secret internals")
    b.create_namespaced_job = boom
    r = post(c)
    assert r.status_code == 502 and "internals" not in r.text and "Traceback" not in r.text


def test_archive_no_cluster_config_is_502(tmp_path, monkeypatch):
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
    s = Settings(runs_dir=tmp_path, public_base_url=APP, replay_base_url="https://replay.example.com",
                 require_access_jwt=True, cf_access_team_domain=TEAM, cf_access_aud=AUD, form_secret=SECRET)
    c = TestClient(create_app(s, jwks=FakeJWKS(), resolve=resolver, clock=Clock()), base_url=APP,
                   follow_redirects=False)
    r = post(c)
    assert r.status_code == 502 and "Traceback" not in r.text


@pytest.mark.parametrize("client", [("203.0.113.9", 50000), ("testclient", 50000), ("::ffff:198.51.100.1", 1)])
def test_single_host_spoofed_localhost_refused(tmp_path, client):
    b = FakeBatch()
    s = Settings(runs_dir=tmp_path)
    c = TestClient(create_app(s, batch=b, resolve=resolver, clock=Clock()), base_url="http://localhost",
                   follow_redirects=False, client=client)
    assert 'name="urls"' not in c.get("/").text
    r = c.post("/archive", data={"token": form_token("dev", T0, s.form_secret)},
               headers={"Sec-Fetch-Site": "same-origin", "Origin": "http://localhost"})
    assert r.status_code == 403 and b.created == []


def test_archive_unexpected_k8s_error_is_502(tmp_path):
    from urllib3.exceptions import MaxRetryError
    c, b, _ = setup(tmp_path)
    def boom(ns, body):
        raise MaxRetryError(None, "/apis/batch/v1", "internal-host")
    b.create_namespaced_job = boom
    r = post(c)
    assert r.status_code == 502 and "internal-host" not in r.text
    b.create_namespaced_job = lambda ns, body: 1 / 0
    assert post(c).status_code == 502


@pytest.mark.parametrize("ip", [
    "64:ff9b::a00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::a00:1", "2002:a00:1::1", "2002:a9fe:a9fe::1",
    "2001:0:4136:e378:8000:63bf:f5ff:fffe",
])
def test_embedded_ipv4_rejected(ip):
    with pytest.raises(ValueError):
        check_hosts([f"https://[{ip}]/"])


def test_transition_prefixes_rejected_even_with_public_ipv4():
    for ip in ("64:ff9b::5db8:d70e", "2002:5db8:d70e::1", "2001:0:4136:e378:8000:63bf:9447:28f1"):
        with pytest.raises(ValueError):
            check_hosts([f"https://[{ip}]/"])


def test_transition_check_without_stdlib_flags():
    from sitewatch.jobs import TRANSITION
    assert all(any(ipaddress.ip_address(ip) in n for n in TRANSITION)
               for ip in ("64:ff9b::a00:1", "64:ff9b:1::a00:1", "2002:a00:1::1", "2001:0:4136:e378::1"))
