"""Coordinate validation, timing, and storage using the same service for every entry point."""

import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from time import perf_counter_ns
from typing import BinaryIO

from pydantic import ValidationError

from domain.models import Call, StoredAudit
from domain.policy import load_policy
from engine.pipeline import Evaluation, Pipeline
from engine.semantic import train
from ledger.store import Ledger

ROOT = Path(__file__).resolve().parents[2]
MAX_BODY = 3_000_000
DEMO_KEY = b"call-ledger-synthetic-validation-only-2026"


@dataclass(frozen=True)
class Timed:
    evaluation: Evaluation
    latency_ms: float


class AuditService:
    def __init__(self, pipeline: Pipeline, ledger: Ledger) -> None:
        self.pipeline = pipeline
        self.ledger = ledger

    def evaluate(self, call: Call) -> Timed:
        start = perf_counter_ns()
        result = self.pipeline.evaluate(call)
        return Timed(result, (perf_counter_ns() - start) / 1_000_000)

    def audit(self, call: Call) -> StoredAudit:
        result = self.evaluate(call)
        return self.ledger.append(result.evaluation, result.latency_ms)


def service(database: Path, *, demo: bool = False) -> AuditService:
    if demo:
        key = DEMO_KEY
    else:
        configured = os.environ.get("AUDIT_REDACTION_KEY", "")
        try:
            key = bytes.fromhex(configured)
        except ValueError:
            raise ValueError("AUDIT_REDACTION_KEY must be a hex-encoded secret") from None
        if len(key) < 32 or key == DEMO_KEY:
            raise ValueError("AUDIT_REDACTION_KEY must encode a private key of at least 32 bytes")
    pack = load_policy(ROOT / "policies" / "financial_voice_v1.json")
    model = train(ROOT / "models" / "semantic_corpus.json")
    return AuditService(Pipeline(pack, model, key), Ledger(database))


def read_jsonl(source: BinaryIO) -> Iterator[tuple[int, Call | str]]:
    line = 0
    while payload := source.readline(MAX_BODY + 1):
        line += 1
        if len(payload) > MAX_BODY:
            while payload and not payload.endswith(b"\n"):
                payload = source.readline(MAX_BODY + 1)
            yield line, "payload_too_large"
            continue
        if not payload.strip():
            continue
        try:
            call = Call.model_validate_json(payload)
        except (ValueError, ValidationError):
            yield line, "invalid_call"
        else:
            yield line, call
