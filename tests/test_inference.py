# ruff: noqa: S310 - URLs come from the loopback HTTP fixture
import json
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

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


def test_http_matches_measured_policy(api):
    data = json.loads((ROOT / "data/hw3/experiment.json").read_text())
    ids = [r["finding"]["id"] for r in data["runs"][0]["records"]]
    req = Request(api + "/predict", data=json.dumps({"ids": ids}).encode())
    with urlopen(req, timeout=5) as response:
        result = json.load(response)
    assert result == Predictor(ROOT / "data/hw3/experiment.json").predict({"ids": ids})
    high = {
        r["finding"]["id"] for r in data["runs"][0]["records"] if r["finding"]["severity"] == "high"
    }
    assert all(r["keep"] for r in result["results"] if r["id"] in high)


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
