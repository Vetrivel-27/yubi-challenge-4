from io import BytesIO
from pathlib import Path

from fastapi.testclient import TestClient

from adapters.cli import commit_stream
from adapters.service import AuditService, MAX_BODY, read_jsonl
from api.app import create_app
from conftest import make_call


def test_jsonl_rejects_bad_lines_and_keeps_neighbors(audit: AuditService, tmp_path: Path) -> None:
    call = make_call([("agent", "We can discuss the application.")])
    payload = b"corrupt 4111111111111111\n" + call.model_dump_json().encode() + b"\n"
    dead = tmp_path / "dead.jsonl"
    counts = commit_stream(audit, read_jsonl(BytesIO(payload)), 2, dead)
    assert counts == {"pass": 1, "rejected": 1}
    assert dead.read_text() == '{"line": 1, "code": "invalid_call"}\n'


def test_jsonl_skips_the_rest_of_overlong_line() -> None:
    data = b"X" * (MAX_BODY + 15) + b"\nnot JSON either\n"
    assert list(read_jsonl(BytesIO(data))) == [(1, "payload_too_large"), (2, "invalid_call")]


def test_http_ingestion_evidence_and_validation(audit: AuditService) -> None:
    client = TestClient(create_app(audit, "fake-test-token"))
    headers = {"Authorization": "Bearer fake-test-token"}
    example = make_call([("agent", "The card number is 4111111111111111 <em>sample text</em>")])
    assert client.post("/api/audits", content=example.model_dump_json()).status_code == 401
    malformed = client.post("/api/audits", headers=headers, json={"secret": "4111111111111111"})
    assert malformed.status_code == 422 and malformed.json() == {"detail": "invalid_call"}
    response = client.post("/api/audits", headers=headers, content=example.model_dump_json())
    assert response.status_code == 200
    assert "4111111111111111" not in response.text
    entry = response.json()
    identifier = entry["audit"]["call_id"]
    assert entry["audit"]["verdict"] == "critical"
    assert client.get("/api/ledger/verify").json()["valid"]
    assert identifier in client.get("/").text
    evidence = client.get("/calls/" + identifier).text
    assert "&lt;em&gt;sample text&lt;/em&gt;" in evidence and "<em>sample text</em>" not in evidence
    assert client.get("/api/audits/4111111111111111").json() == {"detail": "invalid_request"}
