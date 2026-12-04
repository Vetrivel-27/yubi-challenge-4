"""SQLite append locks serialize verdicts, retries, and the hash-chain head."""

import hashlib
import json
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from pydantic import ValidationError

from domain.models import Audit, StoredAudit
from engine.pipeline import Evaluation, canonical

GENESIS = "0" * 64

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audits (
    sequence INTEGER PRIMARY KEY,
    call_id TEXT NOT NULL,
    policy_sha TEXT NOT NULL,
    model_sha TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    payload TEXT NOT NULL,
    latency_ms REAL NOT NULL CHECK(latency_ms >= 0),
    previous_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL UNIQUE,
    UNIQUE(call_id, policy_sha, model_sha)
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audits
BEGIN SELECT RAISE(ABORT, 'audit records are append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audits
BEGIN SELECT RAISE(ABORT, 'audit records are append-only'); END;
"""


class ConflictingCall(ValueError):
    """Reject a retry that changes the input for a call under the same policy build."""


@dataclass(frozen=True)
class Verification:
    valid: bool
    count: int
    head: str
    failed_sequence: int | None = None


def record_digest(sequence: int, previous: str, fingerprint: str, payload: str) -> str:
    header = canonical({"sequence": sequence, "previous_hash": previous, "fingerprint": fingerprint})
    return hashlib.sha256(b"call-ledger-v1\x00" + header + b"\x00" + payload.encode("utf-8")).hexdigest()


class Ledger:
    def __init__(self, path: Path) -> None:
        self.path = path
        with closing(self._connect()) as database:
            database.execute("PRAGMA journal_mode = WAL")
            database.execute("PRAGMA synchronous = FULL")
            database.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        database = sqlite3.connect(self.path, timeout=20, isolation_level=None)
        database.row_factory = sqlite3.Row
        return database

    @staticmethod
    def _read(row: sqlite3.Row) -> StoredAudit:
        return StoredAudit(
            sequence=int(row["sequence"]),
            audit=Audit.model_validate_json(row["payload"]),
            latency_ms=float(row["latency_ms"]),
            previous_hash=str(row["previous_hash"]),
            record_hash=str(row["record_hash"]),
        )

    def append(self, evaluation: Evaluation, latency_ms: float) -> StoredAudit:
        return self.append_many([(evaluation, latency_ms)])[0]

    def append_many(self, evaluated: list[tuple[Evaluation, float]]) -> list[StoredAudit]:
        if not evaluated:
            return []
        records: list[StoredAudit] = []
        with closing(self._connect()) as database, database:
            database.execute("BEGIN IMMEDIATE")
            head = database.execute("SELECT sequence, record_hash FROM audits ORDER BY sequence DESC LIMIT 1").fetchone()
            sequence, previous = (int(head["sequence"]), str(head["record_hash"])) if head else (0, GENESIS)
            for evaluation, latency in evaluated:
                audit = evaluation.audit
                version = (audit.call_id, audit.policy_sha256, audit.semantic_model_sha256)
                existing = database.execute(
                    "SELECT * FROM audits WHERE call_id=? AND policy_sha=? AND model_sha=?", version
                ).fetchone()
                if existing:
                    if existing["fingerprint"] != evaluation.fingerprint:
                        raise ConflictingCall("call ID reused with different input")
                    records.append(self._read(existing))
                    continue
                sequence += 1
                payload = canonical(audit.model_dump(mode="json")).decode("utf-8")
                record_hash = record_digest(sequence, previous, evaluation.fingerprint, payload)
                database.execute(
                    """
                    INSERT INTO audits
                        (sequence, call_id, policy_sha, model_sha, fingerprint, payload, latency_ms, previous_hash, record_hash)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (sequence, *version, evaluation.fingerprint, payload, latency, previous, record_hash),
                )
                records.append(StoredAudit(sequence=sequence, audit=audit, latency_ms=latency, previous_hash=previous, record_hash=record_hash))
                previous = record_hash
        return records

    def get(self, public_id: str) -> StoredAudit | None:
        with closing(self._connect()) as database:
            row = database.execute(
                "SELECT * FROM audits WHERE call_id=? ORDER BY sequence DESC LIMIT 1", (public_id,)
            ).fetchone()
        return self._read(row) if row else None

    def rows(self, offset: int, limit: int, verdict: str | None = None) -> list[StoredAudit]:
        where = "WHERE json_extract(payload,'$.verdict') = ?" if verdict else ""
        parameters = (verdict, limit, offset) if verdict else (limit, offset)
        with closing(self._connect()) as database:
            return [
                self._read(row) for row in database.execute(
                    f"SELECT * FROM audits {where} ORDER BY sequence DESC LIMIT ? OFFSET ?", parameters
                )
            ]

    def verify(self, expected_head: str | None = None) -> Verification:
        previous = GENESIS
        count = 0
        with closing(self._connect()) as database:
            for row in database.execute("SELECT * FROM audits ORDER BY sequence"):
                count += 1
                try:
                    audit = Audit.model_validate_json(row["payload"])
                    expected = record_digest(count, previous, row["fingerprint"], row["payload"])
                    consistent = (
                        row["sequence"] == count
                        and row["previous_hash"] == previous
                        and row["record_hash"] == expected
                        and audit.call_id == row["call_id"]
                        and audit.policy_sha256 == row["policy_sha"]
                        and audit.semantic_model_sha256 == row["model_sha"]
                    )
                except (ValidationError, TypeError, ValueError, UnicodeError, json.JSONDecodeError):
                    consistent = False
                if not consistent:
                    return Verification(False, count - 1, previous, count)
                previous = expected
        return Verification(expected_head is None or previous == expected_head, count, previous)

    def analytics(self) -> tuple[dict[str, int], list[tuple[str, int]], float]:
        with closing(self._connect()) as database:
            database.execute("BEGIN")
            counts = {
                str(row[0]): int(row[1]) for row in database.execute(
                    "SELECT json_extract(payload, '$.verdict'), COUNT(*) FROM audits GROUP BY 1"
                )
            }
            days = [
                (str(row[0]), int(row[1])) for row in database.execute(
                    "SELECT substr(json_extract(payload, '$.started_at'), 1, 10), COUNT(*) FROM audits GROUP BY 1 ORDER BY 1"
                )
            ]
            total = sum(counts.values())
            latency = database.execute(
                "SELECT latency_ms FROM audits ORDER BY latency_ms LIMIT 1 OFFSET ?", (max(0, (total * 95 + 99) // 100 - 1),)
            ).fetchone()
        return counts, days, float(latency[0]) if latency else 0.0
