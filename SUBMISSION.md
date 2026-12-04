# Problem 4 — AI Voice Agent Safety & Invariant Verification

**Candidate Name**

Vetrivel S

**Institution & Roll Identifier**

Vellore Institute of Technology - 23BCE2089

**GitHub Repository Link**

https://github.com/Vetrivel-27/yubi-challenge-4.git

**Target Commit Hash**

59e0b738c5fe902fba51e03bef5c330815e9a841

## 1. Problem Definition

An automated collections call can breach policy in one sentence. A reviewer needs to know what the agent said, what the agent knew at that point, and which rule applied. A service that handles 100,000 calls per day processes about two million turns at 20 turns per call. The engine needs to check explicit violations quickly and consistently.

## 2. Solution Approach with Use Case

1. The service accepts a collections call through JSONL or an authenticated webhook. The engine checks turn order and the recipient’s timezone, then redacts recognized identifiers in memory.
2. When a caller asks the agent to stop calling and the agent makes another offer, the state check records a critical breach. The ledger stores both redacted evidence spans with the verdict.
3. The review console reads the saved record so an analyst can inspect the finding and its evidence. Local rules make the decision repeatable, and the classifier reviews less explicit language without a network request.

## 3. User Interface Design

An analyst can filter for critical cases in the review console, open the evidence, and check which policy version the engine used. The ledger view recomputes the chain from SQLite. The dashboard places severity labels next to the findings so reviewers can scan the table before opening a record.

## 4. System Architecture & Technical Approach

The state `sₜ = (Iₜ, Cₜ)` tracks identity and contact. Identity can be unverified or verified. Contact can be active, opted out, or closed. The transition `sₜ₊₁ = δ(sₜ, eₜ)` consumes the next turn and any trusted identity verification event at that position. The policy requires the agent to verify the caller’s identity before disclosing account details and allows one neutral closing turn after an opt-out. Aho–Corasick checks registered phrases in one scan. RE2 matches configured patterns in time linear in the input length. The offline TF-IDF classifier scores eligible redacted turns, and a separate dataset calibrates the scores. SQLite WAL stores the verdicts, and SHA-256 links each verdict to its predecessor.

## 5. Invariants, Concurrency & Edge Conditions

Property tests check identifier redaction, hard-rule recall on modeled inputs, state transitions, repeatable evaluation, and detection of historical edits. Each worker evaluates a complete call in chronological order. The batch writer preserves input order, and SQLite serializes concurrent writes. An identical retry returns the original record. The trials include split-turn disclosures, transcription homophones, code-switched digits, and caller requests to bypass verification.

## 6. Empirical Benchmarks & Performance Metrics

A non-root Python 3.12.16 container ran 23 synthetic scenarios with seed 841 and used no network access during evaluation. On an AMD EPYC 7763 host with five visible CPUs, it processed 10,000 calls and 200,000 turns at 455.3 calls and 9,105.8 turns per second. Throughput includes call generation, evaluation, and SQLite writes. Engine latency at p50, p95, and p99 reached 1.698, 2.650, and 4.088 ms. Flagged-call precision reached 100%, recall reached 86.59%, and F1 reached 92.81%. The engine caught all 4,758 labeled critical calls and missed 933 softer warnings. The semantic Brier score came to 0.0523, the 10-bin calibration error came to 0.0685, and peak RSS reached 56.8 MiB. All 28 tests passed. A second run produced the same ledger fingerprint.

## 7. Trade-Off Analysis & Scalability Limits

The local classifier keeps inference in process. It missed indirect pressure and implied financial commitments in this workload. Measure coverage against independently labeled calls before deployment. At one million calls per day, ordered SQLite writes can limit ingest throughput, semantic scoring can exhaust CPU, and more concurrent calls require more state. Partition order-sensitive work by call ID, maintain a hash chain for each storage partition, and scale semantic workers independently.

## 8. AI Assistance Audit Log

OpenAI Codex (GPT-6) assisted with code, interface design, tests, and documentation. The first FIN-01 pattern recognized “I promise” and missed “I will promise an approval.” A held-out test traced the miss to the pattern’s treatment of “will.” The fix extended the pattern to cover that wording. Codex re-signed the policy pack and reran the offline suite.
