"""Ingest calls, verify the ledger, and start the local review console."""

import argparse
import json
import os
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from itertools import islice
from pathlib import Path

import uvicorn

from adapters.service import AuditService, service
from adapters.service import read_jsonl
from api.app import create_app
from benchmarks.fixtures import workload
from domain.models import Call
from ledger.store import ConflictingCall, Ledger


def commit_stream(
    audit: AuditService, calls: Iterator[tuple[int, Call | str]], workers: int, dead_letter: Path | None
) -> Counter[str]:
    counts: Counter[str] = Counter()
    rejected: list[tuple[int, str]] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        while chunk := list(islice(calls, 64)):
            good: list[tuple[int, Call]] = []
            for line, call in chunk:
                if isinstance(call, str):
                    rejected.append((line, call))
                else:
                    good.append((line, call))
            evaluated = list(pool.map(audit.evaluate, (call for _, call in good)))
            try:
                committed = audit.ledger.append_many([(item.evaluation, item.latency_ms) for item in evaluated])
                counts.update(record.audit.verdict for record in committed)
            except ConflictingCall:
                # The failed transaction rolled back. Keep valid neighboring records.
                for (line, _), item in zip(good, evaluated, strict=True):
                    try:
                        record = audit.ledger.append(item.evaluation, item.latency_ms)
                        counts[record.audit.verdict] += 1
                    except ConflictingCall:
                        rejected.append((line, "conflicting_call"))
            counts["rejected"] += len(rejected)
            if dead_letter and rejected:
                with dead_letter.open("a", encoding="utf-8") as stream:
                    for line, code in sorted(rejected):
                        stream.write(json.dumps({"line": line, "code": code}) + "\n")
            rejected.clear()
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=Path("data/audits.sqlite"))
    commands = parser.add_subparsers(dest="command", required=True)
    ingest = commands.add_parser("ingest")
    ingest.add_argument("jsonl", type=Path)
    ingest.add_argument("--dead-letter", type=Path)
    ingest.add_argument("--workers", type=int, default=2, choices=range(1, 17))
    demo = commands.add_parser("demo")
    demo.add_argument("--calls", type=int, default=120)
    demo.add_argument("--seed", type=int, default=881)
    verify = commands.add_parser("verify")
    verify.add_argument("--expected-head")
    web = commands.add_parser("serve")
    web.add_argument("--port", type=int, default=3000)
    web.add_argument("--demo", action="store_true")
    args = parser.parse_args()
    args.database.parent.mkdir(parents=True, exist_ok=True)
    if args.command == "verify":
        result = Ledger(args.database).verify(args.expected_head)
        print(json.dumps(asdict(result)))
        if not result.valid:
            raise SystemExit(1)
    elif args.command == "demo":
        if not 1 <= args.calls <= 20_000:
            parser.error("demo call count must be between 1 and 20,000")
        counts = commit_stream(service(args.database, demo=True), (
            (index, call) for index, (call, _) in enumerate(workload(args.calls, args.seed), 1)
        ), 1, None)
        print(json.dumps(dict(counts), sort_keys=True))
    elif args.command == "serve":
        audit = service(args.database, demo=args.demo)
        token = os.environ.get("AUDIT_INGEST_TOKEN")
        uvicorn.run(create_app(audit, token), host="127.0.0.1", port=args.port, access_log=False)
    else:
        audit = service(args.database)
        with args.jsonl.open("rb") as source:
            counts = commit_stream(audit, read_jsonl(source), args.workers, args.dead_letter)
        print(json.dumps(dict(counts), sort_keys=True))


if __name__ == "__main__":
    main()
