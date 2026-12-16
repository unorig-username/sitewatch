import httpx
import pytest
import respx

from sitewatch.cd import CDClient, CDError, Target

BASE = "http://cd.test"


def watch(uuid: str, url: str) -> dict:
    return {"uuid": uuid, "url": url, "title": "", "tags": []}


@pytest.fixture
def client():
    return CDClient(BASE, "key")


@respx.mock
def test_archive_targets_merges_tags(client):
    route = respx.get(f"{BASE}/api/v1/watch")
    route.side_effect = lambda req: httpx.Response(
        200,
        json={
            "archive": {"u1": watch("u1", "https://example.com/a"), "u2": watch("u2", "https://example.com")},
            "archive-site": {"u2": watch("u2", "https://example.com")},
        }[req.url.params["tag"]],
    )
    assert client.archive_targets() == [
        Target("https://example.com", "host", "u2", ""),
        Target("https://example.com/a", "page", "u1", ""),
    ]
    assert route.calls[0].request.headers["x-api-key"] == "key"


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
