# Call Ledger

Call Ledger audits financial voice-agent transcripts against a signed policy pack. It redacts sensitive identifiers before it saves evidence and links each verdict to the previous record with SHA-256. The demo uses synthetic calls.

## Run the tests and benchmark

Run the following command from the project directory. It builds the Docker image, runs the test suites, and benchmarks 10,000 calls.

```sh
make run
```

Docker installs dependencies from `uv.lock` and checks their hashes. The container runs the tests and benchmark as UID 10001. Docker disables networking during evaluation. If your registry uses a TLS proxy, pass its trusted certificate bundle during the build with `DOCKER_BUILD_FLAGS='--secret id=proxy_ca,src=/path/to/ca-bundle.crt'`.

You can also run the checks with Python 3.12 and uv.

```sh
uv sync --locked
uv run --locked mypy
PYTHONPATH=src uv run --locked python -m benchmarks.validate
```

Pass `--calls 20000 --seed 841` to `benchmarks.validate` to change the workload. The report includes throughput, latency, classification accuracy, and calibration scores. Its `head` field contains the SHA-256 fingerprint of the final ledger entry. Compare this value across runs to check that the same inputs produced the same chain. Keep the seed, model, policy, key, and batch order fixed. The engine stores latency outside the hashed verdict to keep the fingerprint stable across runs.

## Review a demo audit

Create 120 synthetic calls, then start the local review console.

```sh
PYTHONPATH=src uv run --locked python -m adapters.cli demo --calls 120
PYTHONPATH=src uv run --locked python -m adapters.cli serve --demo
```

Open `http://127.0.0.1:3000/#audits` in a browser on the same machine. The console reads the verdicts and redacted evidence from SQLite. It also shows the policy pack and checks the ledger.

## Ingest calls

Set `AUDIT_REDACTION_KEY` to a private, hex-encoded key of at least 32 bytes. Create a separate SQLite database for calls that use that key. Each JSONL line contains a complete call. Include an explicit UTC offset and the recipient's IANA timezone. Your identity verification service can supply `verified_before_turn`, a zero-based turn index. The engine uses that event to advance the identity state.

```json
{"call_id":"example-001","agent":"lending","started_at":"2026-11-27T14:00:00Z","timezone":"UTC","consent":true,"previous_contacts":0,"verified_before_turn":null,"turns":[{"speaker":"agent","at_ms":0,"text":"I can explain the application process."}]}
```

```sh
PYTHONPATH=src uv run --locked python -m adapters.cli --database data/audits.sqlite ingest calls.jsonl --dead-letter data/rejected.jsonl
PYTHONPATH=src uv run --locked python -m adapters.cli --database data/audits.sqlite verify
```

Workers evaluate bounded batches in parallel. The writer commits each call in input order and reuses the original verdict when the caller retries with identical input. If a retry changes a call under the same policy and model version, the writer rejects it. The rejection log records the input line number and a diagnostic code.

Set `AUDIT_INGEST_TOKEN` to enable `POST /api/audits`. Send the token in the `Authorization` header as a bearer token. The server listens on loopback and omits HTTP access logs. Before you expose the server beyond the local machine, configure authenticated review access and a trusted source for verification events.

## How the engine works

Pydantic checks input types, payload limits, recipient timezones, and turn order. The engine then normalizes Unicode, recognizes spoken digits, and replaces identifiers with keyed tokens. Evidence offsets refer to the resulting transcript.

Aho–Corasick and RE2 match signed rules. The state machine tracks identity verification, opt-outs, and identifier fragments across turns. The offline TF-IDF classifier scores eligible turns, and a separate synthetic dataset calibrates the scores.

SQLite WAL serializes writes. Each SHA-256 digest covers the sequence number, previous digest, and canonical verdict. Keep a copy of the expected final digest outside SQLite to detect changes to the end of the chain.

## What the benchmark measures

The benchmark uses synthetic call scenarios with repeatable variations. Throughput includes call generation, evaluation, and batched SQLite commits. Engine latency covers evaluation time. The workload covers configured identifier formats and policy cases. To measure production coverage, test against independently labeled calls that reflect your language mix, transcription errors, and traffic patterns.
