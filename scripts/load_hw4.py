"""Measure real HTTP requests to a separately running local inference service."""

import argparse
import json
import platform
import time
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit


def request(url, body):
    if urlsplit(url).scheme not in {"http", "https"}:
        raise ValueError("HTTP URL required")
    start = time.perf_counter()
    status = 0
    try:
        req = urllib.request.Request(  # noqa: S310 - HTTP scheme validated above
            url, data=body, headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=5) as response:  # noqa: S310 - HTTP only
            value = json.load(response)
            status = response.status if len(value["results"]) == 1 else 0
    except urllib.error.HTTPError as error:
        status = error.code
    except (OSError, ValueError, KeyError):
        status = 0
    return status, (time.perf_counter() - start) * 1000


def percentile(values, fraction):
    return sorted(values)[min(len(values) - 1, int(fraction * len(values)))]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8000/predict")
    parser.add_argument("--requests", type=int, default=1000)
    args = parser.parse_args()
    data = json.loads(Path("data/hw3/experiment.json").read_text())
    ids = [r["finding"]["id"] for r in data["runs"][0]["records"]]
    bodies = [json.dumps({"ids": [fid], "policy": "mvp"}).encode() for fid in ids]
    for i in range(50):
        request(args.url, bodies[i % len(bodies)])
    rows = []
    for concurrency in (1, 8, 32):
        for repeat in range(1, 4):
            start = time.perf_counter()
            with ThreadPoolExecutor(concurrency) as pool:
                results = list(
                    pool.map(
                        lambda i: request(args.url, bodies[i % len(bodies)]), range(args.requests)
                    )
                )
            elapsed = time.perf_counter() - start
            latencies = [r[1] for r in results]
            row = {
                "concurrency": concurrency,
                "repeat": repeat,
                "requests": args.requests,
                "seconds": elapsed,
                "rps": args.requests / elapsed,
                "status_counts": dict(Counter(str(r[0]) for r in results)),
                "p50_ms": percentile(latencies, 0.5),
                "p95_ms": percentile(latencies, 0.95),
                "p99_ms": percentile(latencies, 0.99),
            }
            rows.append(row)
            print(json.dumps(row), flush=True)
    Path("reports/hw4").mkdir(parents=True, exist_ok=True)
    Path("reports/hw4/load.json").write_text(
        json.dumps(
            {
                "client": platform.platform(),
                "python": platform.python_version(),
                "cpu": platform.processor(),
                "transport": "loopback HTTP/1.1; new connection per request",
                "warmup": 50,
                "provider": "archive; zero external LLM calls",
                "rows": rows,
            },
            indent=2,
        )
        + "\n"
    )


if __name__ == "__main__":
    main()
