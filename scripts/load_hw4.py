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

ROOT = Path(__file__).resolve().parents[1]
REFERENCE_PATH = ROOT / "data/hw4/expected_predictions.json"


def expected_response(reference, ids, policy):
    results = []
    for fid in ids:
        row = reference["findings"][fid]
        results.append(
            {
                "id": fid,
                "keep": policy in row["keep_in"],
                "review_required": row["review_required"],
                "votes": row["votes"],
            }
        )
    return {
        "provider": "archive",
        "policy": policy,
        "model": reference["model"],
        "snapshot_sha256": reference["snapshot_sha256"],
        "results": results,
    }


def request(url, body, expected):
    if urlsplit(url).scheme not in {"http", "https"}:
        raise ValueError("HTTP URL required")
    start = time.perf_counter()
    status, correct = 0, False
    try:
        req = urllib.request.Request(  # noqa: S310 - HTTP scheme validated above
            url, data=body, headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=5) as response:  # noqa: S310 - HTTP only
            status = response.status
            actual = json.load(response)
            received_ms = (time.perf_counter() - start) * 1000
            return status, received_ms, status == 200 and actual == expected
    except urllib.error.HTTPError as error:
        status = error.code
    except (OSError, ValueError):
        pass
    return status, (time.perf_counter() - start) * 1000, correct


def percentile(values, fraction):
    return sorted(values)[min(len(values) - 1, int(fraction * len(values)))]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8000/predict")
    parser.add_argument("--requests", type=int, default=1000)
    parser.add_argument("--policy", choices=("baseline", "single", "mvp"), default="mvp")
    parser.add_argument("--output", type=Path, default=ROOT / "reports/hw4/load_verified.json")
    args = parser.parse_args()
    reference = json.loads(REFERENCE_PATH.read_text())
    ids = list(reference["findings"])
    if args.requests < len(ids):
        parser.error(f"--requests must be at least {len(ids)} to cover every finding")
    cases = [
        (
            json.dumps({"ids": [fid], "policy": args.policy}).encode(),
            expected_response(reference, [fid], args.policy),
        )
        for fid in ids
    ]

    def run_case(index):
        return request(args.url, *cases[index % len(cases)])

    for i in range(50):
        run_case(i)
    rows = []
    for concurrency in (1, 8, 32):
        for repeat in range(1, 4):
            start = time.perf_counter()
            with ThreadPoolExecutor(concurrency) as pool:
                results = list(pool.map(run_case, range(args.requests)))
            elapsed = time.perf_counter() - start
            latencies = [r[1] for r in results]
            row = {
                "concurrency": concurrency,
                "repeat": repeat,
                "requests": args.requests,
                "seconds": elapsed,
                "rps": args.requests / elapsed,
                "status_counts": dict(Counter(str(r[0]) for r in results)),
                "verified_responses": sum(r[2] for r in results),
                "body_mismatches": sum(r[0] == 200 and not r[2] for r in results),
                "p50_ms": percentile(latencies, 0.5),
                "p95_ms": percentile(latencies, 0.95),
                "p99_ms": percentile(latencies, 0.99),
            }
            rows.append(row)
            print(json.dumps(row), flush=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(
            {
                "client": platform.platform(),
                "python": platform.python_version(),
                "cpu": platform.processor(),
                "transport": "loopback HTTP/1.1; new connection per request",
                "warmup": 50,
                "provider": "archive; zero external LLM calls",
                "policy": args.policy,
                "snapshot_sha256": reference["snapshot_sha256"],
                "rows": rows,
            },
            indent=2,
        )
        + "\n"
    )

    if any(row["verified_responses"] != row["requests"] for row in rows):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
