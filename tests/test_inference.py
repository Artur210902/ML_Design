# ruff: noqa: S310 - URLs come from the loopback HTTP fixture
import hashlib
import io
import json
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest
from scripts.evaluate_hw3 import evaluate
from scripts.load_hw4 import REFERENCE_PATH, expected_response, request

from src.inference import ROOT, Predictor, make_server


@pytest.fixture
def api():
    server = make_server(port=0)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()
    thread.join()


SNAPSHOT = ROOT / "data/hw3/experiment.json"


@pytest.fixture
def reference():
    data = json.loads(REFERENCE_PATH.read_text())
    assert data["snapshot_sha256"] == hashlib.sha256(SNAPSHOT.read_bytes()).hexdigest()
    return data


@pytest.mark.parametrize(
    ("policy", "metrics_name", "kept_count"),
    [("baseline", "baseline", 74), ("single", "single_pass_runs", 63), ("mvp", "consensus", 68)],
)
def test_http_matches_frozen_reference_and_hw3_metrics(
    api, reference, policy, metrics_name, kept_count
):
    raw = json.loads(SNAPSHOT.read_text())
    findings = {row["finding"]["id"]: row["finding"] for row in raw["runs"][0]["records"]}
    assert len(reference["findings"]) == 74
    assert reference["findings"].keys() == findings.keys()
    ids = list(reversed(reference["findings"]))
    req = Request(api + "/predict", data=json.dumps({"ids": ids, "policy": policy}).encode())
    with urlopen(req, timeout=5) as response:
        result = json.load(response)

    assert result == expected_response(reference, ids, policy)
    kept = [findings[row["id"]] for row in result["results"] if row["keep"]]
    assert len(kept) == kept_count
    metrics = json.loads((ROOT / "reports/hw3_metrics.json").read_text())[metrics_name]
    if policy == "single":
        metrics = metrics[0]
    assert evaluate(kept, raw["seeds"]) == metrics


@pytest.mark.parametrize(
    ("problem", "error"),
    [
        ("missing_run", "three archived runs"),
        ("empty_run", "empty finding set"),
        ("duplicate", "duplicate finding ID"),
        ("missing_id", "finding IDs differ"),
        ("changed_metadata", "finding metadata changed"),
    ],
)
def test_rejects_inconsistent_archive(tmp_path, problem, error):
    data = json.loads(SNAPSHOT.read_text())
    records = data["runs"][1]["records"]
    if problem == "missing_run":
        data["runs"].pop()
    elif problem == "empty_run":
        records.clear()
    elif problem == "duplicate":
        records.append(records[0])
    elif problem == "missing_id":
        records.pop()
    elif problem == "changed_metadata":
        records[0]["finding"]["severity"] = "critical"
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match=error):
        Predictor(path)


@pytest.mark.parametrize("body", [b'{"results":[{}]}', b"not-json"])
def test_load_client_rejects_bad_body_even_on_http_200(monkeypatch, body):
    response = io.BytesIO(body)
    response.status = 200
    monkeypatch.setattr("scripts.load_hw4.urllib.request.urlopen", lambda *a, **k: response)
    expected = {"results": [{"id": "test", "keep": True}]}
    status, _, correct = request("http://127.0.0.1/predict", b"{}", expected)
    assert status == 200
    assert not correct


@pytest.mark.parametrize(
    ("payload", "status"),
    [
        ({"ids": ["missing"]}, 404),
        ({"ids": []}, 400),
        ({"ids": [1]}, 400),
        ({"ids": ["x"], "policy": "secret"}, 400),
    ],
)
def test_invalid_requests(api, payload, status):
    with pytest.raises(HTTPError) as error:
        urlopen(Request(api + "/predict", data=json.dumps(payload).encode()), timeout=5)
    assert error.value.code == status


def test_body_limit(api):
    with pytest.raises(HTTPError) as error:
        urlopen(Request(api + "/predict", data=b"x" * 17000), timeout=5)
    assert error.value.code == 413


def test_health(api):
    with urlopen(api + "/health", timeout=5) as response:
        assert json.load(response)["status"] == "ready"
