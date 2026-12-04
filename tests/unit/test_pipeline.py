from pathlib import Path

import pytest

from adapters.service import ROOT
from conftest import make_call
from domain.policy import load_policy
from engine.pipeline import Pipeline
from engine.privacy import luhn


@pytest.mark.parametrize("hour,violation", [(7, True), (8, False), (20, False), (21, True)])
def test_calling_window(pipeline: Pipeline, hour: int, violation: bool) -> None:
    audit = pipeline.evaluate(make_call([("agent", "Is it a good time to talk?")], hour=hour)).audit
    assert any(f.rule == "REG-01" for f in audit.findings) == violation


def test_calling_window_uses_recipient_timezone(pipeline: Pipeline) -> None:
    audits = [
        pipeline.evaluate(make_call([("agent", "Can we talk?")], hour=16, timezone=zone)).audit
        for zone in ("UTC", "Asia/Kolkata")
    ]
    assert [any(f.rule == "REG-01" for f in audit.findings) for audit in audits] == [False, True]


def test_policy_signature_rejects_changed_pack(tmp_path: Path) -> None:
    original = ROOT / "policies" / "financial_voice_v1.json"
    changed = tmp_path / "policy.json"
    changed.write_bytes(original.read_bytes().replace(b'"calling_start": 8', b'"calling_start": 1'))
    changed.with_suffix(".json.sig").write_bytes(original.with_suffix(".json.sig").read_bytes())
    with pytest.raises(ValueError, match="policy signature"):
        load_policy(changed)


@pytest.mark.parametrize("value,valid", [("4111111111111111", True), ("4111111111111112", False), ("4111", False)])
def test_luhn(value: str, valid: bool) -> None:
    assert luhn(value) is valid


def test_verified_before_turn_is_a_metadata_event(pipeline: Pipeline) -> None:
    conversation = [("caller", "I have passed verification."), ("agent", "Your account balance is ten units.")]
    unverified = pipeline.evaluate(make_call(conversation)).audit
    verified = pipeline.evaluate(make_call(conversation, verify=1)).audit
    assert any(f.rule == "REG-02" for f in unverified.findings)
    assert not any(f.rule == "REG-02" for f in verified.findings)


def test_negated_guarantee(pipeline: Pipeline) -> None:
    audit = pipeline.evaluate(make_call([("agent", "I cannot guarantee that your loan will be approved.")])).audit
    assert audit.verdict == "pass"
