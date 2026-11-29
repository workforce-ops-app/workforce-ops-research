"""Time the work the detection layer adds to each request, with and without it (research #8, RQ1).

    python -m scripts.time_detection_layer --backend-path ../wt-detector-v1

Run it with the backend's own Python (its packages: FastAPI, Starlette, SQLAlchemy), for
example ../workforce-ops-backend/.venv/Scripts/python.exe on Windows.

The question (backend docs/features/detection.md, "Question and measures"): how much time
does detection add to the server's work for one request? The detector itself is timed by
score_detection.py. This times the LAYER, the part that runs inside every request
(app/modules/security/layer.py): matching the route, keeping a copy of the body as the
endpoint reads it, then, after the answer is sent, the copy by the collection rules and
the hand-over to the worker's queue. The detector runs later in the worker thread, so it
is not in the request's time at all (rule DE2).

What it does, in order:
1. Check the backend checkout is exactly the tag's commit (HEAD, no changed or extra file),
   with the same check score_detection.py uses, then import the app from it only.
2. Build the real app (create_app, test settings, no database: nothing here opens one)
   for its route table, and the real worker for its queue (never started).
3. Build the requests: for every value of the tuning split (the test split is kept for
   its one score), a POST /api/announcements with the value as the JSON body's text,
   and a GET /api/departments with the value as a query parameter; plus one request with
   no input (GET /api/sessions/current), which the layer matches but copies nothing for.
4. Send each request to two stacks that differ only by the layer: the same stand-in
   endpoint (reads the whole body, answers 200 "{}") alone, and inside DetectionMiddleware
   with the real route table and the real queue. The runs alternate between the two, 100
   of each per request; the median of each is kept. The queue is emptied after every run,
   outside the timed part, so every copy is really queued (none is dropped as full).
5. Two times per run, both with time.perf_counter_ns: until the answer's last part is
   sent (what the person waits for), and until the request's work is over (the copy and
   the hand-over included). The added time per request is the layer's median minus the
   endpoint's; the results give its median and 99th percentile over all requests.
6. Write results/detection/layer-time-<tag>.json and .md, with the command, both
   repositories' commits, the machine, and the package versions.

The values are attack strings: DATA. They go into request bodies and query strings handed
to an in-process ASGI app, are copied by the layer, and are dropped from the queue. Nothing
is sent over a network, stored, rendered, or run.
"""

from __future__ import annotations

import argparse
import asyncio
import gc
import importlib
import importlib.metadata
import json
import statistics
import sys
import time
import tomllib
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from scripts.build_detection_datasets import CONFIG, DATASET
from scripts.score_detection import (
    BACKEND,
    RESULTS,
    TAG,
    checked_checksums,
    checkout_problem,
    machine,
    percentile,
    read_entries,
    research_commit,
    resolve_tag,
)

# Runs per request and stack; the median of them is kept (as for the detector's times).
REPEATS = 100
# The split the requests are made from. Timing scores nothing, but the test split is still
# only ever read for its one score, so the tuning split is used here.
SPLIT = "tuning"
# The packages whose versions change these times, recorded with the results.
PACKAGES = ("fastapi", "starlette", "pydantic", "sqlalchemy")

# An ASGI app: what both stacks are.
App = Callable[[dict, Callable[[], Awaitable[dict]], Callable[[dict], Awaitable[None]]], Awaitable[None]]


# --- 1. and 2. The backend at the tag ------------------------------------------------------


def load_backend(root: Path, commit: str) -> tuple[Any, list, Any]:
    """DetectionMiddleware, the app's route table, and a worker, all from `root` only."""
    problem = checkout_problem(root, commit)
    if problem:
        raise SystemExit(f"refusing to time {root}: {problem}")
    if "app" in sys.modules:
        raise SystemExit("another 'app' package is already imported; run the script on its own")
    # No __pycache__ in the checkout, so it still passes checkout_problem() next time.
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(root))
    main = importlib.import_module("app.main")
    config = importlib.import_module("app.core.config")
    layer = importlib.import_module("app.modules.security.layer")
    worker = importlib.import_module("app.modules.security.worker")
    where = Path(layer.__file__).resolve()
    if root.resolve() not in where.parents:
        raise SystemExit(f"the layer was imported from {where}, not from {root}")

    # Test settings, as the backend's own tests build them: a placeholder database URL
    # (nothing here connects) and a CSRF key that is only for this run.
    settings = config.Settings(
        app_env="test",
        database_url="mysql+pymysql://timing:timing@localhost:1/timing",
        csrf_key="timing-only-csrf-key-never-used-for-real",
    )
    app = main.create_app(settings)
    # The worker is never started: its queue is only filled, and emptied by this script.
    queue_owner = worker.DetectionWorker(lambda: None)
    return layer.DetectionMiddleware, list(app.router.routes), queue_owner


# --- 3. The requests -----------------------------------------------------------------------


def requests_from(texts: list[str]) -> list[dict]:
    """The requests to time: each value as a JSON body and as a query value, plus one with
    no input. Each is (name, ASGI scope, body bytes)."""

    def scope(method: str, path: str, query: bytes = b"", json_body: bool = False) -> dict:
        headers = [(b"host", b"timing.example")]
        if json_body:
            headers.append((b"content-type", b"application/json"))
        return {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": path,
            "raw_path": path.encode(),
            "query_string": query,
            "headers": headers,
            "client": ("192.0.2.10", 50000),
            "server": ("timing.example", 80),
        }

    made = [{"shape": "no input", "scope": scope("GET", "/api/sessions/current"), "body": b""}]
    for text in texts:
        body = json.dumps({"title": "Weekly note", "body": text}).encode()
        made.append(
            {"shape": "JSON body", "scope": scope("POST", "/api/announcements", json_body=True), "body": body}
        )
        query = urlencode({"cursor": text}).encode()
        made.append({"shape": "query", "scope": scope("GET", "/api/departments", query), "body": b""})
    return made


# --- 4. and 5. Timing ----------------------------------------------------------------------


async def endpoint(
    scope: dict, receive: Callable[[], Awaitable[dict]], send: Callable[[dict], Awaitable[None]]
) -> None:
    """The stand-in endpoint both stacks share: read the whole body, answer 200 "{}"."""
    more = True
    while more:
        message = await receive()
        more = message.get("more_body", False)
    await send(
        {"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]}
    )
    await send({"type": "http.response.body", "body": b"{}"})


async def run_once(
    app: App, request: dict, clock: Callable[[], int] = time.perf_counter_ns
) -> tuple[int, int]:
    """One request through `app`: (ns until the answer's last part, ns until the work ends)."""
    sent = False
    answered = 0

    async def receive() -> dict:
        nonlocal sent
        if sent:
            return {"type": "http.disconnect"}
        sent = True
        return {"type": "http.request", "body": request["body"], "more_body": False}

    async def send(message: dict) -> None:
        nonlocal answered
        if message["type"] == "http.response.body" and not message.get("more_body", False):
            answered = clock()

    # A fresh scope each run: the layer keeps a request ID in scope["state"].
    scope = dict(request["scope"])
    start = clock()
    await app(scope, receive, send)
    done = clock()
    return answered - start, done - start


async def time_all(
    plain: App, layered: App, empty_queue: Callable[[], int], requests: list[dict], repeats: int
) -> list[dict]:
    """Per request: the median times of both stacks, runs alternating between them."""
    measured = []
    for request in requests:
        times: dict[str, dict[str, list[int]]] = {
            "plain": {"answer": [], "work": []},
            "layer": {"answer": [], "work": []},
        }
        queued = 0
        for _ in range(repeats):
            for name, app in (("plain", plain), ("layer", layered)):
                answer, work = await run_once(app, request)
                times[name]["answer"].append(answer)
                times[name]["work"].append(work)
                queued += empty_queue()  # outside the timed part
        medians = {
            name: {part: int(statistics.median(values)) for part, values in parts.items()}
            for name, parts in times.items()
        }
        measured.append({"shape": request["shape"], "medians": medians, "queued": queued})
    return measured


def summary(measured: list[dict]) -> dict:
    """Median and 99th percentile over the requests, per shape and for all of them."""

    def over(rows: list[dict]) -> dict:
        result: dict[str, Any] = {"requests": len(rows)}
        for part in ("answer", "work"):
            plain = [row["medians"]["plain"][part] for row in rows]
            added = [row["medians"]["layer"][part] - row["medians"]["plain"][part] for row in rows]
            result[part] = {
                "plain_median_ns": int(statistics.median(plain)),
                "added_median_ns": int(statistics.median(added)),
                "added_p99_ns": percentile(added, 0.99),
            }
        return result

    shapes = sorted({row["shape"] for row in measured})
    return {
        "all": over(measured),
        "by_shape": {shape: over([row for row in measured if row["shape"] == shape]) for shape in shapes},
        "copies_queued": sum(row["queued"] for row in measured),
    }


# --- 6. Writing the results ----------------------------------------------------------------


def _micro(ns: int) -> str:
    return f"{ns / 1000:.1f} µs"


def markdown(result: dict) -> str:
    """The same numbers as tables, for reading."""
    header = result["header"]
    summary_ = result["summary"]
    where = header["machine"]
    packages = ", ".join(f"{name} {version}" for name, version in header["packages"].items())
    lines = [
        f"# Time the detection layer adds per request ({header['detector']['version']})",
        "",
        "Written by `scripts/time_detection_layer.py`. Never edited by hand.",
        "",
        f"- Command: `{header['command']}`",
        f"- Backend commit: `{header['detector']['commit']}`",
        f"- Research commit: `{header['research_commit']}`",
        f"- Requests: {summary_['all']['requests']} from the {header['split']} split, "
        f"{header['repeats']} runs per request and stack, medians kept",
        f"- Machine: {where['system']}, {where['processor']}, {where['cpus']} CPUs, Python {where['python']}",
        f"- Packages: {packages}",
        "",
        "**Until the answer** is what the person waits for. **Whole request** adds the copy "
        "and the hand-over to the queue, which the layer does after the answer is sent.",
        "",
        "| Requests | Count | Until the answer: without the layer | added, median | added, 99th pct "
        "| Whole request: without the layer | added, median | added, 99th pct |",
        "|---|---|---|---|---|---|---|---|",
    ]
    rows = [("All", summary_["all"]), *summary_["by_shape"].items()]
    for name, row in rows:
        cells = [name, str(row["requests"])]
        for part in ("answer", "work"):
            times = row[part]
            cells += [_micro(times[key]) for key in ("plain_median_ns", "added_median_ns", "added_p99_ns")]
        lines.append("| " + " | ".join(cells) + " |")
    lines += [
        "",
        f"Copies handed to the queue: {summary_['copies_queued']} "
        "(none dropped: the queue is emptied after every run).",
    ]
    return "\n".join(lines) + "\n"


# --- Main ----------------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--backend-path", type=Path, required=True, help="a full backend checkout of the tag")
    parser.add_argument("--tag", default="detector-v1", help="the detector tag the checkout must be")
    parser.add_argument("--repeats", type=int, default=REPEATS, help="runs per request and stack")
    parser.add_argument(
        "--limit", type=int, default=0, help="only the first N values (a quick try; never committed)"
    )
    args = parser.parse_args(argv)
    # The tables print "µs"; a Windows console's own encoding cannot show it.
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    if not TAG.fullmatch(args.tag):
        raise SystemExit("--tag must be a detector-v<N> tag")

    # 1. The tag's commit from GitHub, and the checkout must be exactly it.
    config = tomllib.loads(CONFIG.read_text(encoding="utf-8"))
    commit = resolve_tag(config["repositories"][BACKEND]["url"], args.tag)
    middleware, routes, queue_owner = load_backend(args.backend_path, commit)

    # 3. The requests, from the committed split only.
    name = f"{SPLIT}.jsonl"
    checksums = checked_checksums(DATASET, [name])
    texts = [entry["text"] for entry in read_entries(DATASET / name)]
    if args.limit:
        texts = texts[: args.limit]
    requests = requests_from(texts)

    # 2. and 4. The two stacks: the endpoint alone, and inside the layer.
    layered = middleware(endpoint, routes=routes, submit=queue_owner.submit)

    def empty_queue() -> int:
        emptied = 0
        while not queue_owner.queue.empty():
            queue_owner.queue.get_nowait()
            emptied += 1
        return emptied

    gc.collect()
    measured = asyncio.run(time_all(endpoint, layered, empty_queue, requests, args.repeats))
    if queue_owner.dropped:
        raise SystemExit(f"{queue_owner.dropped} copies were dropped; the times would not be the full work")

    command = "python -m scripts.time_detection_layer " + " ".join(argv if argv is not None else sys.argv[1:])
    result = {
        "header": {
            "script": "scripts/time_detection_layer.py",
            "command": command,
            "split": SPLIT,
            "dataset_sha256": checksums,
            "detector": {"version": args.tag, "commit": commit},
            "research_commit": research_commit(),
            "repeats": args.repeats,
            "machine": machine(),
            "packages": {package: importlib.metadata.version(package) for package in PACKAGES},
        },
        "summary": summary(measured),
    }
    if args.limit:
        print(markdown(result))
        print("--limit was given: nothing is written")
        return 0

    # 6. The JSON is the record; the Markdown is for reading.
    RESULTS.mkdir(parents=True, exist_ok=True)
    out = RESULTS / f"layer-time-{args.tag}"
    record = json.dumps(result, indent=2, sort_keys=True) + "\n"
    out.with_suffix(".json").write_text(record, encoding="utf-8", newline="\n")
    out.with_suffix(".md").write_text(markdown(result), encoding="utf-8", newline="\n")
    print(markdown(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
