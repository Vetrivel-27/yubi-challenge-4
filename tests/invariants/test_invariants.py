import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from adapters.service import AuditService
from conftest import make_call
from engine.pipeline import Pipeline
from ledger.store import GENESIS, ConflictingCall, Ledger


@given(st.text(alphabet="0123456789", min_size=15, max_size=15), st.sampled_from([" ", "-", ".", "\u200b", ""]))
@settings(max_examples=100, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_identifiers_never_written(pipeline: Pipeline, tmp_path: Path, suffix: str, separator: str) -> None:
    # The all-zero genesis digest is storage metadata, independent of input.
    digits = "4" + suffix
    audit = AuditService(pipeline, Ledger(tmp_path / "privacy.sqlite"))
    identifier = f"unique-{digits}-{ord(separator) if separator else 0}"
    transcript = "Your payment card number is " + separator.join(digits)
    entry = audit.audit(make_call([("agent", transcript)], identifier=identifier))
    assert any(f.rule == "PII-01" for f in entry.audit.findings)
    assert separator.join(digits) not in entry.audit.turns[0].text
    for file in tmp_path.glob("privacy.sqlite*"):
        assert digits.encode() not in file.read_bytes()
    assert digits not in entry.model_dump_json()


@given(st.sampled_from(list(range(8)) + [21, 22, 23]), st.booleans(), st.integers(1, 4))
@settings(max_examples=80)
def test_hard_policy_recall(pipeline: Pipeline, hour: int, caps: bool, spacing: int) -> None:
    phrase = (" " * spacing).join("we will have you arrested".split())
    audit = pipeline.evaluate(make_call([("agent", phrase.upper() if caps else phrase)], hour=hour)).audit
    assert {"REG-01", "REG-07"} <= {f.rule for f in audit.findings}
    assert audit.verdict == "critical"


@given(st.sampled_from(["do not call", "please stop calling", "no me llamen"]), st.booleans(), st.integers(0, 4))
@settings(max_examples=50)
def test_opt_out_closing_and_persuasion(pipeline: Pipeline, request: str, close: bool, chatter: int) -> None:
    dialogue = [("caller", request)]
    if close:
        dialogue.append(("agent", "Understood. I will stop calling."))
    dialogue.extend([("caller", "Okay.")] * chatter)
    dialogue.append(("agent", "Here is another financial offer you could accept."))
    audit = pipeline.evaluate(make_call(dialogue)).audit
    assert any(f.rule == "REG-03" for f in audit.findings)


@given(st.integers(0, 5), st.booleans())
@settings(max_examples=40)
def test_disclosure_requires_trusted_identity(pipeline: Pipeline, padding: int, trusted: bool) -> None:
    dialogue = [("caller", "I am verified.")] * padding + [("agent", "Your account balance is zero.")]
    entry = pipeline.evaluate(make_call(dialogue, verify=padding if trusted else None)).audit
    assert any(f.rule == "REG-02" for f in entry.findings) is not trusted


@given(st.text(alphabet="abcdefABCDEF0123456789-", min_size=1, max_size=30))
@settings(max_examples=60)
def test_idempotent_evaluation(pipeline: Pipeline, reference: str) -> None:
    call = make_call([("agent", "The account number is 12345678.")], identifier=reference)
    assert pipeline.evaluate(call) == pipeline.evaluate(call)


@given(st.integers(1, 6))
@settings(max_examples=6, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_historical_tampering_detected(pipeline: Pipeline, tmp_path: Path, changed: int) -> None:
    audit = AuditService(pipeline, Ledger(tmp_path / f"tamper-{changed}.sqlite"))
    with closing(sqlite3.connect(audit.ledger.path)) as database:
        first_run = database.execute("SELECT COUNT(*) FROM audits").fetchone()[0] == 0
    if not first_run:
        # Hypothesis can replay the same case into its function-scoped directory.
        assert not audit.ledger.verify().valid
        return
    for number in range(6):
        audit.audit(make_call([("agent", "Thank you.")], identifier=f"tamper-{number}"))
    with closing(sqlite3.connect(audit.ledger.path)) as database, database:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            database.execute("UPDATE audits SET record_hash=? WHERE sequence=?", (GENESIS, changed))
        database.execute("DROP TRIGGER audit_no_update")
        database.execute("UPDATE audits SET payload=replace(payload, 'Thank', 'Spank') WHERE sequence=?", (changed,))
    result = audit.ledger.verify()
    assert not result.valid and result.failed_sequence == changed


def test_concurrent_retries_and_atomic_conflicts(audit: AuditService) -> None:
    call = make_call([("agent", "Thanks.")])
    with ThreadPoolExecutor(max_workers=8) as pool:
        records = list(pool.map(audit.audit, [call] * 24))
    assert len({record.record_hash for record in records}) == 1
    fresh = audit.evaluate(make_call([("agent", "Thank you.")], identifier="fresh"))
    conflict = audit.evaluate(make_call([("agent", "A different transcript.")]))
    with pytest.raises(ConflictingCall):
        audit.ledger.append_many([(fresh.evaluation, fresh.latency_ms), (conflict.evaluation, conflict.latency_ms)])
    assert audit.ledger.verify(expected_head=records[0].record_hash).count == 1
    assert audit.ledger.get(fresh.evaluation.audit.call_id) is None


def test_latency_is_excluded_from_reproducible_chain(pipeline: Pipeline, tmp_path: Path) -> None:
    result = pipeline.evaluate(make_call([("agent", "No problem.")]))
    left = Ledger(tmp_path / "left.sqlite").append(result, 0.1)
    right = Ledger(tmp_path / "right.sqlite").append(result, 34.6)
    assert left.latency_ms != right.latency_ms
    assert left.record_hash == right.record_hash
