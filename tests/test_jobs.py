import hashlib
import hmac
import socket
from datetime import UTC, datetime
from urllib.parse import urlencode

import pytest
from kubernetes import client as k8s
from starlette.testclient import TestClient

from sitewatch.jobs import JobBusy, create_archive_job, job_status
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
    assert {x.name: x.value for x in seal.env} == {"WAYBACK_FORCE": "1"}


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


def resolver(host, *a, **kw):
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
    c = TestClient(create_app(s, batch=b, resolve=resolver, clock=Clock()), follow_redirects=False)
    h = {"Sec-Fetch-Site": "same-origin", "Origin": "http://testserver"}
    r = c.post("/archive", data={"urls": "http://example.com/", "token": form_token("dev", T0, s.form_secret)},
               headers=h)
    assert r.status_code == 303 and r.headers["location"] == "/?started=archive-manual-20261216123456"
    r = c.post("/archive", data={"token": "x"}, headers={**h, "Origin": "http://other"})
    assert r.status_code == 403
