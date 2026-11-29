"""The layer timing script's own parts, without a backend (scripts/time_detection_layer.py).

What must hold:
- Every value becomes the same two requests (a JSON body and a query value), plus one
  request with no input, so both stacks get exactly the same requests.
- A run's two times are measured from the start: until the answer's last part, and until
  the work ends (later, when the layer works after the answer).
- The added time is the layer's median minus the plain endpoint's, per request, and the
  summary's median and 99th percentile are over those differences.
"""

import asyncio
import json
from urllib.parse import parse_qs

from scripts.time_detection_layer import endpoint, requests_from, run_once, summary


def test_each_value_is_one_json_body_and_one_query_plus_one_request_without_input() -> None:
    made = requests_from(["' OR 1=1 --", "<script>"])
    assert [r["shape"] for r in made] == ["no input", "JSON body", "query", "JSON body", "query"]
    body = made[1]
    assert body["scope"]["method"] == "POST" and body["scope"]["path"] == "/api/announcements"
    assert (b"content-type", b"application/json") in body["scope"]["headers"]
    assert json.loads(body["body"])["body"] == "' OR 1=1 --"
    query = made[4]
    assert query["scope"]["path"] == "/api/departments" and query["body"] == b""
    assert parse_qs(query["scope"]["query_string"].decode())["cursor"] == ["<script>"]


def test_a_run_times_the_answer_and_the_whole_work_from_the_start() -> None:
    ticks = iter([100, 130, 175])  # start, answer's last part, work over

    async def slow_after_answer(scope, receive, send) -> None:
        await endpoint(scope, receive, send)  # the answer at tick 130

    request = requests_from(["x"])[1]
    answer, work = asyncio.run(run_once(slow_after_answer, request, clock=lambda: next(ticks)))
    assert (answer, work) == (30, 75)


def test_the_stand_in_endpoint_reads_the_whole_body_and_answers_200() -> None:
    sent = []
    parts = iter(
        [
            {"type": "http.request", "body": b"{", "more_body": True},
            {"type": "http.request", "body": b"}", "more_body": False},
        ]
    )

    async def receive() -> dict:
        return next(parts)

    async def send(message: dict) -> None:
        sent.append(message)

    asyncio.run(endpoint({}, receive, send))
    assert next(parts, None) is None  # both parts read
    assert sent[0]["status"] == 200 and sent[1]["body"] == b"{}"


def test_the_added_time_is_the_layers_median_minus_the_endpoints() -> None:
    def row(shape: str, plain: int, layer: int) -> dict:
        return {
            "shape": shape,
            "medians": {
                "plain": {"answer": plain, "work": plain},
                "layer": {"answer": layer, "work": layer + 10},
            },
            "queued": 2,
        }

    result = summary([row("query", 5, 25), row("query", 5, 45), row("JSON body", 6, 16)])
    assert result["all"]["answer"]["added_median_ns"] == 20
    assert result["all"]["answer"]["added_p99_ns"] == 40
    assert result["all"]["work"]["added_median_ns"] == 30
    assert result["by_shape"]["query"]["requests"] == 2
    assert result["copies_queued"] == 6
