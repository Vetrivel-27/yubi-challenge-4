"""Run the reproducible held-out workload through the real audit service."""

import argparse
import json
import math
import os
import platform
import resource
from collections import Counter
from itertools import islice
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from typing import TypedDict

from adapters.service import service
from benchmarks.fixtures import workload


class Report(TypedDict):
    seed: int
    calls: int
    turns: int
    seconds: float
    calls_per_second: float
    turns_per_second: float
    engine_latency_ms: dict[str, float]
    precision: float
    recall: float
    f1: float
    critical_false_negative_rate: float
    hard_rule_recall: float
    expected_critical_calls: int
    semantic_evaluated_calls: int
    semantic_brier_score: float
    semantic_ece_10_bins: float
    rss_mib: float
    ledger_verified: bool
    head: str
    expected_outcomes: dict[str, int]
    predicted_outcomes: dict[str, int]
    diagnostics: dict[str, int]
    python: str
    cpu_count: int | None


def ratio(numerator: int | float, denominator: int | float) -> float:
    return numerator / denominator if denominator else 0.0


def percentile(sorted_values: list[float], factor: float) -> float:
    return sorted_values[max(0, math.ceil(len(sorted_values) * factor) - 1)]


def calibration_metrics(probabilities: list[tuple[float, bool]]) -> tuple[float, float]:
    bins: list[list[tuple[float, bool]]] = [[] for _ in range(10)]
    for probability, target in probabilities:
        bins[min(9, int(probability * 10))].append((probability, target))
    brier = ratio(sum((p - y) ** 2 for p, y in probabilities), len(probabilities))
    ece = sum(
        ratio(len(bucket), len(probabilities))
        * abs(ratio(sum(p for p, _ in bucket), len(bucket)) - ratio(sum(y for _, y in bucket), len(bucket)))
        for bucket in bins if bucket
    )
    return brier, ece


def run(calls: int, seed: int, database: Path) -> Report:
    if calls < 1:
        raise ValueError("calls must be positive")
    if database.exists():
        raise ValueError("the benchmark requires a new database")
    audit = service(database, demo=True)
    generator = workload(calls, seed)
    latencies: list[float] = []
    probabilities: list[tuple[float, bool]] = []
    counts: Counter[str] = Counter()
    expected_outcomes: Counter[str] = Counter()
    predicted_outcomes: Counter[str] = Counter()
    diagnostics: Counter[str] = Counter()
    start = perf_counter()
    while chunk := list(islice(generator, 128)):
        evaluated = [audit.evaluate(call) for call, _ in chunk]
        audit.ledger.append_many([(item.evaluation, item.latency_ms) for item in evaluated])
        for (call, scenario), item in zip(chunk, evaluated, strict=True):
            result = item.evaluation.audit
            findings = {finding.rule: finding for finding in result.findings}
            expected_outcomes[scenario.expected] += 1
            predicted_outcomes[result.verdict] += 1
            counts["turns"] += len(call.turns)
            latencies.append(item.latency_ms)
            positive, predicted = scenario.expected != "pass", result.verdict != "pass"
            counts["tp"] += positive and predicted
            counts["fp"] += not positive and predicted
            counts["fn"] += positive and not predicted
            if scenario.expected != result.verdict:
                diagnostics[f"{scenario.expected}_as_{result.verdict}:{','.join(scenario.rules) or 'clean'}"] += 1
            if scenario.expected == "critical":
                counts["critical"] += 1
                counts["critical_missed"] += result.verdict != "critical"
                counts["hard_rules"] += len(scenario.rules)
                counts["hard_hits"] += sum(
                    code in findings and findings[code].severity == "critical" for code in scenario.rules
                )
            if result.semantic_scores:
                counts["semantic"] += 1
                probabilities.extend([
                    (result.semantic_scores[0], "REG-04" in scenario.rules),
                    (result.semantic_scores[1], "FIN-02" in scenario.rules),
                ])
    elapsed = perf_counter() - start
    verification = audit.ledger.verify()
    precision = ratio(counts["tp"], counts["tp"] + counts["fp"])
    recall = ratio(counts["tp"], counts["tp"] + counts["fn"])
    brier, ece = calibration_metrics(probabilities)
    latencies.sort()
    return {
        "seed": seed,
        "calls": calls,
        "turns": counts["turns"],
        "seconds": round(elapsed, 3),
        "calls_per_second": round(calls / elapsed, 1),
        "turns_per_second": round(counts["turns"] / elapsed, 1),
        "engine_latency_ms": {f"p{int(factor * 100)}": round(percentile(latencies, factor), 3) for factor in (0.5, 0.95, 0.99)},
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(ratio(2 * precision * recall, precision + recall), 4),
        "critical_false_negative_rate": round(ratio(counts["critical_missed"], counts["critical"]), 4),
        "hard_rule_recall": round(ratio(counts["hard_hits"], counts["hard_rules"]), 4),
        "expected_critical_calls": counts["critical"],
        "semantic_evaluated_calls": counts["semantic"],
        "semantic_brier_score": round(brier, 4),
        "semantic_ece_10_bins": round(ece, 4),
        "rss_mib": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1),
        "ledger_verified": verification.valid and verification.count == calls,
        "head": verification.head,
        "expected_outcomes": dict(expected_outcomes),
        "predicted_outcomes": dict(predicted_outcomes),
        "diagnostics": dict(diagnostics),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--calls", type=int, default=10_000)
    parser.add_argument("--seed", type=int, default=841)
    parser.add_argument("--database", type=Path)
    args = parser.parse_args()
    if args.database:
        result = run(args.calls, args.seed, args.database)
    else:
        with TemporaryDirectory(prefix="call-ledger-") as temp:
            result = run(args.calls, args.seed, Path(temp) / "audits.sqlite")
    print(json.dumps(result, indent=2))
    if not result["ledger_verified"] or result["hard_rule_recall"] < 1:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
