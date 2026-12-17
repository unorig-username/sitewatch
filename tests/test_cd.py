import httpx
import pytest
import respx

from sitewatch.cd import CDClient, CDError, Target, WatchRejected

BASE = "http://cd.test"


def watch(uuid: str, url: str) -> dict:
    return {"uuid": uuid, "url": url, "title": "", "tags": []}


@pytest.fixture
def client():
    return CDClient(BASE, "key")


@respx.mock
def test_archive_targets_merges_tags(client):
    respx.get(f"{BASE}/api/v1/tags").respond(200, json={"t9": {"uuid": "t9", "title": "no-wayback"}})
    route = respx.get(f"{BASE}/api/v1/watch")
    route.side_effect = lambda req: httpx.Response(
        200,
        json={
            "archive": {"u1": watch("u1", "https://example.com/a"), "u2": watch("u2", "https://example.com")},
            "archive-site": {"u2": watch("u2", "https://example.com")},
            "no-wayback": {"u1": watch("u1", "https://example.com/a")},
        }[req.url.params["tag"]],
    )
    assert client.archive_targets() == [
        Target("https://example.com", "host", "u2", "", key="u2"),
        Target("https://example.com/a", "page", "u1", "", key="u1"),
    ]
    assert route.calls[0].request.headers["x-api-key"] == "key"
    assert {c.request.url.params["tag"] for c in route.calls} == {"archive", "archive-site", "no-wayback"}


@respx.mock
def test_archive_targets_reads_opt_in_and_schedule_tags(client):
    names = ("no-wayback", "offsite", "wayback", "every-6h", "manual")
    respx.get(f"{BASE}/api/v1/tags").respond(200, json={n: {"uuid": n, "title": n} for n in names})
    a, b, c = (watch(u, f"https://example.{u}/") for u in ("com", "org", "net"))
    tagged = {"archive": {"com": a, "org": b, "net": c}, "archive-site": {}, "no-wayback": {"net": c},
              "offsite": {"com": a}, "wayback": {"com": a, "net": c}, "every-6h": {"com": a, "org": b},
              "manual": {"org": b}}
    respx.get(f"{BASE}/api/v1/watch").side_effect = lambda req: httpx.Response(200, json=tagged[req.url.params["tag"]])
    got = {t.key: (t.offsite, t.wayback, t.schedule) for t in client.archive_targets()}
    # manual wins over every-6h; no-wayback wins over wayback
    assert got == {"com": (True, True, "6h"), "org": (False, False, "manual"), "net": (False, False, "weekly")}


@respx.mock
def test_no_wayback_hosts_covers_watches_without_archive_tags(client):
    respx.get(f"{BASE}/api/v1/tags").respond(200, json={"t9": {"uuid": "t9", "title": "no-wayback"}})
    respx.get(f"{BASE}/api/v1/watch", params={"tag": "no-wayback"}).respond(200, json={
        "u1": watch("u1", "https://Example.net:8443/private"), "u2": watch("u2", "source:https://example.org/x"),
        "u3": watch("u3", "https://example.net/other")})
    assert client.no_wayback_hosts() == ["example.net", "example.org"]


@respx.mock
@pytest.mark.parametrize("tags", [{"t1": {"uuid": "t1", "title": "archive"}}, "no host"])
def test_no_wayback_hosts_fails_closed(client, tags):
    respx.get(f"{BASE}/api/v1/tags").respond(200, json=tags if isinstance(tags, dict)
                                              else {"t9": {"uuid": "t9", "title": "no-wayback"}})
    respx.get(f"{BASE}/api/v1/watch").respond(200, json={"u1": watch("u1", "not a url")})
    with pytest.raises(CDError):
        client.no_wayback_hosts()


@respx.mock
def test_add_watch_creates_missing_tag(client):
    respx.get(f"{BASE}/api/v1/tags").respond(200, json={"t1": {"uuid": "t1", "title": "archive"}})
    created = respx.post(f"{BASE}/api/v1/tag").respond(201, json={"uuid": "t2"})
    added = respx.post(f"{BASE}/api/v1/watch").respond(200, text="OK")
    respx.get(f"{BASE}/api/v1/watch").respond(200, json={"w1": watch("w1", "https://example.org")})
    assert client.add_watch("https://example.org", ["archive", "archive-site"]) == "w1"
    assert created.call_count == 1
    assert b'"archive-site"' in created.calls[0].request.content
    assert b'["t1","t2"]' in added.calls[0].request.content.replace(b" ", b"")


@respx.mock
def test_history_and_diff(client):
    respx.get(f"{BASE}/api/v1/watch/u1/history").respond(200, json={"100": "/p1", "300": "/p3", "200": "/p2"})
    respx.get(f"{BASE}/api/v1/watch/u1/difference/100/300").respond(200, text="diff")
    assert client.history("u1") == ["300", "200", "100"]
    assert client.diff("u1", "100", "300") == "diff"


@respx.mock
def test_cd_error_on_401(client):
    respx.get(f"{BASE}/api/v1/watch").respond(401, text="nope")
    with pytest.raises(CDError) as e:
        client.watches()
    assert e.value.status == 401
    assert e.value.body == "nope"


@respx.mock
def test_create_watch_ok_body_finds_by_key_and_normalized_url(client):
    respx.post(f"{BASE}/api/v1/watch").respond(200, text="OK")
    # list values carry no uuid; the key is the uuid, and the stored URL differs in case and trailing slash
    respx.get(f"{BASE}/api/v1/watch").respond(200, json={
        "w1": {"url": "https://example.com/other"}, "w9": {"url": "HTTPS://Example.COM/a/"}})
    assert client.create_watch("https://example.com/a", ["t1"]) == "w9"


@respx.mock
def test_create_watch_not_found_after_create_is_not_rejected(client):
    respx.post(f"{BASE}/api/v1/watch").respond(200, text="OK")
    respx.get(f"{BASE}/api/v1/watch").respond(200, json={"w1": {"title": "no url"}})
    with pytest.raises(CDError) as e:
        client.create_watch("https://example.com/a", [])
    assert not isinstance(e.value, WatchRejected)


@respx.mock
def test_create_watch_4xx_is_rejected_5xx_is_not(client):
    route = respx.post(f"{BASE}/api/v1/watch")
    route.respond(400, text="bad url")
    with pytest.raises(WatchRejected):
        client.create_watch("https://example.com/a", [])
    route.respond(502, text="upstream")
    with pytest.raises(CDError) as e:
        client.create_watch("https://example.com/a", [])
    assert not isinstance(e.value, WatchRejected)


@respx.mock
def test_diff_capped(client):
    respx.get(f"{BASE}/api/v1/watch/u1/difference/1/2").respond(200, text="0123456789")
    assert client.diff_capped("u1", "1", "2", 4) == (b"0123", True)
    assert client.diff_capped("u1", "1", "2", 10) == (b"0123456789", False)
    respx.get(f"{BASE}/api/v1/watch/u1/difference/1/3").respond(404, text="nope")
    with pytest.raises(CDError):
        client.diff_capped("u1", "1", "3", 10)


def test_archive_targets_last_changed_out_of_range_is_none():
    from sitewatch.cd import MAX_EPOCH, CDClient

    class C(CDClient):
        def tag_index(self):
            return {"no-wayback": "t9"}

        def watch_index(self, tag=None):
            if tag != "archive":
                return {}
            return {f"k{i}": {"url": f"https://example.com/{i}", "last_changed": v}
                    for i, v in enumerate([5, True, 1.5, -1, MAX_EPOCH + 1, 1700000000_000, None])}

    got = [t.last_changed for t in C("http://cd", "k").archive_targets()]
    assert got == [5, None, None, None, None, None, None]


@respx.mock
def test_archive_targets_fails_when_no_wayback_lookup_fails(client):
    respx.get(f"{BASE}/api/v1/tags").respond(200, json={"t9": {"uuid": "t9", "title": "no-wayback"}})
    route = respx.get(f"{BASE}/api/v1/watch")
    route.side_effect = lambda req: (httpx.Response(500, text="boom") if req.url.params["tag"] == "no-wayback"
                                     else httpx.Response(200, json={"u1": watch("u1", "https://example.com/a")}))
    with pytest.raises(CDError):
        client.archive_targets()


@respx.mock
def test_archive_targets_fails_when_no_wayback_tag_is_missing(client):
    respx.get(f"{BASE}/api/v1/tags").respond(200, json={"t1": {"uuid": "t1", "title": "archive"}})
    watches = respx.get(f"{BASE}/api/v1/watch").respond(200, json={"u1": watch("u1", "https://example.com/a")})
    with pytest.raises(CDError):
        client.archive_targets()
    assert not watches.called
