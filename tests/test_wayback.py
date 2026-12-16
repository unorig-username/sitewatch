from urllib.parse import parse_qs

import httpx
import pytest
import respx

from sitewatch import wayback

SAVE = "https://web.archive.org/save"


def form(req: httpx.Request) -> dict:
    return {k: v[0] for k, v in parse_qs(req.content.decode()).items()}


@respx.mock
def test_wayback_force_omits_if_not_archived():
    route = respx.post(SAVE).mock(return_value=httpx.Response(200, json={"job_id": "spn2-1"}))
    assert wayback.submit("https://example.com/a", "ak", "sk", force=True) == "spn2-1"
    assert wayback.submit("https://example.com/a", "ak", "sk", force=False) == "spn2-1"
    forced, normal = (c.request for c in route.calls)
    assert forced.headers["authorization"] == "LOW ak:sk"
    assert forced.headers["accept"] == "application/json"
    assert form(forced) == {"url": "https://example.com/a", "capture_screenshot": "1"}
    assert form(normal) == {"url": "https://example.com/a", "capture_screenshot": "1", "if_not_archived_within": "20h"}


@respx.mock
def test_submit_errors_are_wayback_errors():
    respx.post(SAVE).mock(
        side_effect=[
            httpx.Response(429, text="slow down"),
            httpx.Response(200, text="<html>nope</html>"),
            httpx.Response(200, json={"url": "https://example.com/a", "message": "already captured"}),
        ]
    )
    for expect in ("429", "non-JSON", "already captured"):
        with pytest.raises(wayback.WaybackError, match=expect) as e:
            wayback.submit("https://example.com/a", "ak", "sk-secret", force=False)
        assert "sk-secret" not in str(e.value)


@respx.mock
def test_poll_success_builds_archive_url():
    respx.get(f"{SAVE}/status/spn2-1").mock(
        side_effect=[
            httpx.Response(200, json={"status": "pending"}),
            httpx.Response(
                200,
                json={"status": "success", "timestamp": "20260101000000", "original_url": "https://example.com/a"},
            ),
        ]
    )
    slept = []
    got = wayback.poll("spn2-1", access="ak", secret="sk", sleep=slept.append)
    assert got["status"] == "success" and len(slept) == 1
    assert got["url"] == "https://web.archive.org/web/20260101000000/https://example.com/a"


@respx.mock
def test_poll_times_out_as_pending():
    respx.get(f"{SAVE}/status/j").mock(return_value=httpx.Response(200, json={"status": "pending"}))
    t = iter(range(0, 10_000, 100))
    got = wayback.poll("j", timeout_s=300, access="ak", secret="sk", sleep=lambda s: None, clock=lambda: next(t))
    assert got["status"] == "pending" and got["url"] is None


@respx.mock
def test_poll_retries_status_on_429_and_network_errors():
    respx.get(f"{SAVE}/status/j").mock(
        side_effect=[
            httpx.Response(429),
            httpx.ConnectError("boom"),
            httpx.Response(200, json={"status": "success", "timestamp": "2026", "original_url": "https://example.com/a"}),
        ]
    )
    slept = []
    got = wayback.poll("j", access="ak", secret="sk", sleep=slept.append)
    assert got["status"] == "success" and got["url"] is None and got["timestamp"] is None  # bad timestamp
    assert len(slept) == 2


@respx.mock
def test_poll_gives_up_after_three_retries():
    respx.get(f"{SAVE}/status/j").mock(return_value=httpx.Response(429))
    with pytest.raises(wayback.WaybackError, match="429"):
        wayback.poll("j", access="ak", secret="sk", sleep=lambda s: None)


@respx.mock
def test_job_id_validated():
    respx.post(SAVE).mock(return_value=httpx.Response(200, json={"job_id": "../x?y"}))
    with pytest.raises(wayback.WaybackError, match="invalid job_id"):
        wayback.submit("https://example.com/a", "ak", "sk", force=False)
    with pytest.raises(wayback.WaybackError, match="invalid job_id"):
        wayback.poll("a/b", access="ak", secret="sk")


@respx.mock
def test_submit_existing_with_timestamp():
    respx.post(SAVE).mock(return_value=httpx.Response(200, json={"timestamp": "20251231000000", "message": "x\ny"}))
    with pytest.raises(wayback.Existing) as e:
        wayback.submit("https://example.com/a", "ak", "sk", force=False)
    assert e.value.timestamp == "20251231000000" and e.value.message == "x y"
