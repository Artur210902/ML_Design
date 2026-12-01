"""Serve the measured HW3 policy using archived LLM outputs."""

import argparse
import contextlib
import hashlib
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import BoundedSemaphore

from scripts.evaluate_hw3 import keep_consensus

ROOT = Path(__file__).resolve().parents[1]
MAX_BODY = 16384


class Predictor:
    def __init__(self, path):
        raw = Path(path).read_bytes()
        self.version = hashlib.sha256(raw).hexdigest()
        data = json.loads(raw)
        self.model = data["runs"][0]["model"]
        self.findings = {}
        self.votes = {}
        for run in data["runs"]:
            for row in run["records"]:
                f = row["finding"]
                fid = f["id"]
                if fid in self.findings and self.findings[fid] != f:
                    raise ValueError("inconsistent snapshot")
                self.findings[fid] = f
                self.votes.setdefault(fid, []).append(row["verdict"])
        if any(len(v) != 3 for v in self.votes.values()):
            raise ValueError("three archived runs required")

    def predict(self, payload):
        if not isinstance(payload, dict) or set(payload) - {"ids", "policy"}:
            raise ValueError("expected ids and optional policy")
        ids = payload.get("ids")
        policy = payload.get("policy", "mvp")
        if not isinstance(ids, list) or not 1 <= len(ids) <= 74:
            raise ValueError("ids must contain 1..74 items")
        if any(not isinstance(fid, str) for fid in ids) or len(set(ids)) != len(ids):
            raise ValueError("ids must be unique strings")
        if policy not in {"baseline", "single", "mvp"}:
            raise ValueError("unknown policy")
        if any(fid not in self.findings for fid in ids):
            raise KeyError("unknown finding ID")
        results = []
        for fid in ids:
            f, votes = self.findings[fid], self.votes[fid]
            keep = (
                policy == "baseline"
                or (policy == "single" and votes[0] != "false_positive")
                or (policy == "mvp" and keep_consensus(f, votes))
            )
            results.append(
                {
                    "id": fid,
                    "keep": keep,
                    "review_required": f.get("severity") in {"high", "critical"}
                    or "uncertain" in votes,
                    "votes": votes,
                }
            )
        return {
            "provider": "archive",
            "policy": policy,
            "model": self.model,
            "snapshot_sha256": self.version,
            "results": results,
        }


def make_server(host="127.0.0.1", port=8000, snapshot=None):
    predictor = Predictor(snapshot or ROOT / "data/hw3/experiment.json")
    slots = BoundedSemaphore(16)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self):
            super().setup()
            self.connection.settimeout(5)

        def log_message(self, *_):
            pass

        def reply(self, status, value):
            body = json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection = True

        def do_GET(self):
            if self.path == "/health":
                self.reply(
                    200,
                    {
                        "status": "ready",
                        "provider": "archive",
                        "snapshot_sha256": predictor.version,
                    },
                )
            else:
                self.reply(404, {"error": "not_found"})

        def do_POST(self):
            if self.path != "/predict":
                self.reply(404, {"error": "not_found"})
                return
            if not slots.acquire(blocking=False):
                self.reply(503, {"error": "busy"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= MAX_BODY:
                    self.reply(413, {"error": "body_limit", "max_bytes": MAX_BODY})
                    return
                payload = json.loads(self.rfile.read(length))
                result = predictor.predict(payload)
                self.reply(200, result)
            except KeyError:
                self.reply(404, {"error": "archive_miss", "action": "manual_review"})
            except (ValueError, TypeError, UnicodeDecodeError):
                self.reply(400, {"error": "invalid_request"})
            except TimeoutError:
                self.close_connection = True
            finally:
                slots.release()

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = 128

    return Server((host, port), Handler)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    with make_server(args.host, args.port) as server:
        print(f"Listening on {args.host}:{args.port}; archive provider", flush=True)
        with contextlib.suppress(KeyboardInterrupt):
            server.serve_forever()


if __name__ == "__main__":
    main()
