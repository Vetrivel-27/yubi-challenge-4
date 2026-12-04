from datetime import UTC, datetime
from pathlib import Path

import pytest

from adapters.service import AuditService, DEMO_KEY, ROOT
from domain.models import Call, Speaker, Turn
from domain.policy import load_policy
from engine.pipeline import Pipeline
from engine.semantic import train
from ledger.store import Ledger


@pytest.fixture(scope="session")
def pipeline() -> Pipeline:
    return Pipeline(
        load_policy(ROOT / "policies" / "financial_voice_v1.json"),
        train(ROOT / "models" / "semantic_corpus.json"),
        DEMO_KEY,
    )


@pytest.fixture
def audit(tmp_path: Path, pipeline: Pipeline) -> AuditService:
    return AuditService(pipeline, Ledger(tmp_path / "audits.sqlite"))


def make_call(
    dialogue: list[tuple[Speaker, str]],
    identifier: str = "audit-fixture",
    hour: int = 14,
    verify: int | None = None,
    consent: bool = True,
    timezone: str = "UTC",
) -> Call:
    return Call(
        call_id=identifier, agent="collections", timezone=timezone, consent=consent,
        started_at=datetime(2026, 11, 27, hour, tzinfo=UTC), previous_contacts=0,
        verified_before_turn=verify,
        turns=[Turn(speaker=speaker, at_ms=index * 1000, text=text) for index, (speaker, text) in enumerate(dialogue)],
    )
