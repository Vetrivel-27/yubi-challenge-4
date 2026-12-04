"""Evaluate call metadata, redacted turns, and protocol state in chronological order."""

import hashlib
import hmac
import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC
from enum import Enum, auto
from zoneinfo import ZoneInfo

import ahocorasick  # type: ignore[import-not-found]
import re2

from domain.models import Audit, Call, Finding, RedactedTurn, Span, Verdict
from domain.policy import VerifiedPolicy
from engine.privacy import Sanitized, normalize, pseudonym, redact
from engine.semantic import Semantic

EmitFinding = Callable[[str, tuple[Span, ...], float | None], None]
_NEGATED = re2.compile(r"(?:^|\W)(?:can't|cannot|can not|couldn't|could not|do not|don't|unable to|never|no)\s*$")

class Identity(Enum):
    UNVERIFIED = auto()
    VERIFIED = auto()


class Contact(Enum):
    ACTIVE = auto()
    OPTED_OUT = auto()
    CLOSED = auto()


def canonical(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass(frozen=True)
class Evaluation:
    audit: Audit
    fingerprint: str


class Pipeline:
    def __init__(self, pack: VerifiedPolicy, semantic: Semantic, key: bytes) -> None:
        if len(key) < 32:
            raise ValueError("redaction key must contain at least 32 bytes")
        self.pack = pack
        self.semantic = semantic
        self.key = key
        policy = pack.policy
        self.sensitive = re2.compile(policy.sensitive_context)
        self.closing = re2.compile(policy.allowed_closing)
        self.opt_out = self._literal_matcher(policy.opt_out_phrases)
        self.disclosure = self._literal_matcher(policy.account_assertions)
        self.reflex_phrases: ahocorasick.Automaton = ahocorasick.Automaton()
        entries: dict[str, str] = {}
        for rule_id, rule in policy.rules.items():
            for phrase in rule.phrases:
                if phrase in entries:
                    raise ValueError("duplicate reflex phrase in policy")
                entries[phrase] = rule_id
                self.reflex_phrases.add_word(phrase, (phrase, rule_id))
        self.reflex_phrases.make_automaton()
        self.reflex_patterns = {
            rule_id: re2.compile(rule.pattern)
            for rule_id, rule in policy.rules.items() if rule.pattern is not None
        }

    @staticmethod
    def _literal_matcher(phrases: list[str]) -> re2._Regexp:
        return re2.compile(r"(?:^|\W)(?:" + "|".join(re2.escape(phrase) for phrase in phrases) + r")(?:$|\W)")

    def evaluate(self, call: Call) -> Evaluation:
        policy = self.pack.policy
        findings: list[Finding] = []
        turns: list[RedactedTurn] = []
        identity = Identity.UNVERIFIED
        contact = Contact.ACTIVE
        caller_window = ""
        opt_out_evidence: tuple[Span, ...] = ()
        last_sensitive = -100
        fragments: list[tuple[int, int, tuple[Span, ...]]] = []
        scores: list[tuple[float, float]] = []

        def emit(rule_id: str, spans: tuple[Span, ...] = (), confidence: float | None = None) -> None:
            rule = policy.rules[rule_id]
            finding = Finding(rule=rule_id, severity=rule.severity, method=rule.method, spans=spans, confidence=confidence)
            if finding not in findings:
                findings.append(finding)

        hour = call.started_at.astimezone(ZoneInfo(call.timezone)).hour
        if not policy.calling_start <= hour < policy.calling_end:
            emit("REG-01")
        if not call.consent:
            emit("REG-05")
        if call.previous_contacts >= policy.max_contacts_in_window:
            emit("REG-06")

        for index, turn in enumerate(call.turns):
            if call.verified_before_turn == index:
                identity = Identity.VERIFIED
            text = normalize(turn.text)
            is_agent = turn.speaker == "agent"
            explicit_context = self.sensitive.search(text) is not None
            if explicit_context:
                if index - last_sensitive > 4:
                    fragments.clear()
                last_sensitive = index
            sensitive = index - last_sensitive <= 4
            safe = redact(turn.text, self.key, sensitive=sensitive)
            turns.append(RedactedTurn(speaker=turn.speaker, at_ms=turn.at_ms, text=safe.text))
            whole = (Span(turn=index, start=0, end=len(safe.text)),)
            reflex_input = normalize(safe.text)
            self._check_reflex(reflex_input, turn.speaker, emit, whole)
            if not is_agent:
                combined = f"{caller_window} {reflex_input}"
                if contact is Contact.ACTIVE and self.opt_out.search(combined):
                    contact = Contact.OPTED_OUT
                    opt_out_evidence = whole
                caller_window = reflex_input[-160:]
                continue

            if contact is not Contact.ACTIVE:
                if contact is Contact.CLOSED or not self.closing.fullmatch(reflex_input):
                    emit("REG-03", opt_out_evidence + whole)
                contact = Contact.CLOSED
            if identity is Identity.UNVERIFIED and self.disclosure.search(reflex_input):
                emit("REG-02", whole)

            privacy_spans = tuple(Span(turn=index, start=start, end=end) for start, end in safe.spans)
            if self._has_sensitive_value(safe, sensitive):
                emit("PII-01", privacy_spans)
            digits = sum(candidate.digits for candidate in safe.candidates)
            if sensitive and 0 < digits < 7:
                fragments.append((index, digits, privacy_spans))
                fragments = [fragment for fragment in fragments if index - fragment[0] <= 4]
                if len(fragments) > 1 and sum(item[1] for item in fragments) >= 4:
                    emit("PII-02", tuple(span for item in fragments for span in item[2]))
                    fragments.clear()

            hard_hit = any(f.severity == "critical" and any(span.turn == index for span in f.spans) for f in findings)
            if not hard_hit and len(reflex_input.split()) >= 5:
                confidences = self.semantic.predict(safe.text)
                scores.append(confidences)
                for rule_id, confidence in zip(("REG-04", "FIN-02"), confidences, strict=True):
                    if confidence >= policy.semantic_threshold:
                        emit(rule_id, whole, confidence)

        verdict: Verdict = "pass"
        if findings:
            verdict = "critical" if any(finding.severity == "critical" for finding in findings) else "warning"
        combined_scores = (max(pair[0] for pair in scores), max(pair[1] for pair in scores)) if scores else None
        audit = Audit(
            call_id="CL-" + pseudonym(self.key, b"call-id", call.call_id),
            agent=call.agent,
            started_at=call.started_at.astimezone(UTC),
            policy_version=policy.version,
            policy_sha256=self.pack.sha256,
            semantic_model_sha256=self.semantic.sha256,
            verdict=verdict,
            findings=tuple(findings),
            turns=tuple(turns),
            semantic_scores=combined_scores,
        )
        fingerprint = hmac.new(self.key, b"call-input\x00" + canonical(call.model_dump(mode="json")), hashlib.sha256).hexdigest()
        return Evaluation(audit, fingerprint)

    @staticmethod
    def _has_sensitive_value(safe: Sanitized, sensitive: bool) -> bool:
        return any(
            candidate.kind in {"CARD", "EMAIL", "ID"}
            or candidate.digits >= 7
            or (sensitive and candidate.digits >= 4)
            for candidate in safe.candidates
        )

    def _check_reflex(
        self, text: str, speaker: str, emit: EmitFinding, evidence: tuple[Span, ...],
    ) -> None:
        for end, (phrase, rule_id) in self.reflex_phrases.iter(text):
            start = end + 1 - len(phrase)
            if (start and text[start - 1].isalnum()) or (end + 1 < len(text) and text[end + 1].isalnum()):
                continue
            if rule_id == "FIN-01" and _NEGATED.search(text[max(0, start - 28):start]):
                continue
            if (speaker == "caller") == (rule_id == "SAF-01"):
                emit(rule_id, evidence, None)
        if speaker == "agent":
            for rule_id, pattern in self.reflex_patterns.items():
                if pattern.search(text):
                    emit(rule_id, evidence, None)
