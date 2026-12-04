"""Normalize transcript text and redact identifier candidates before evidence leaves memory."""

import base64
import hashlib
import hmac
import re
import unicodedata
from dataclasses import dataclass

_WORD_DIGITS = {
    "zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4",
    "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9",
    "cero": "0", "uno": "1", "dos": "2", "tres": "3", "cuatro": "4",
    "cinco": "5", "seis": "6", "siete": "7", "ocho": "8", "nueve": "9",
    "too": "2", "tree": "3", "for": "4", "fife": "5", "ate": "8", "niner": "9",
}
_ASR_ALIASES = {"oh", "too", "tree", "for", "fife", "ate", "niner"}
_TERMS = "|".join(_WORD_DIGITS)
_NUMERIC = re.compile(r"(?<!\w)\d(?:[\s.()\-]*\d)*(?!\w)|\d+", re.UNICODE)
_SPOKEN = re.compile(
    rf"(?<!\w)(?:{_TERMS})(?:[\s,.-]+(?:(?:um|uh)[\s,.-]+)?(?:{_TERMS}))+\b", re.IGNORECASE
)
_SINGLE_SPOKEN = re.compile(rf"\b(?:{_TERMS})\b", re.IGNORECASE)
_EMAIL = re.compile(r"[\w.+-]+\s*@\s*[\w.-]+\.[a-z]{2,}", re.IGNORECASE)
_COMPACT_ID = re.compile(r"\b(?:[a-z]{1,5}\d{5,}[a-z0-9]*|[a-z0-9]*\d{5,}[a-z]{1,5})\b", re.IGNORECASE)


@dataclass(frozen=True)
class Candidate:
    start: int
    end: int
    value: str
    kind: str
    digits: int = 0


@dataclass(frozen=True)
class Sanitized:
    text: str
    candidates: tuple[Candidate, ...]
    spans: tuple[tuple[int, int], ...]


def normalize(text: str) -> str:
    normalized = unicodedata.normalize("NFKC", text)
    normalized = "".join(character for character in normalized if unicodedata.category(character) != "Cf")
    return " ".join(normalized.replace("’", "'").casefold().split())


def pseudonym(key: bytes, namespace: bytes, value: str, width: int = 24) -> str:
    digest = hmac.digest(key, namespace + b"\x00" + value.encode("utf-8"), hashlib.sha256)
    return base64.b32encode(digest).decode("ascii")[:width]


def luhn(digits: str) -> bool:
    if not digits.isascii() or not digits.isdigit() or not 13 <= len(digits) <= 19:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        value = int(digit) * (2 if index % 2 else 1)
        total += value - 9 if value > 9 else value
    return total % 10 == 0


def redact(text: str, key: bytes, *, sensitive: bool = False) -> Sanitized:
    # Replacing known Unicode format controls before matching catches interrupted
    # digits and gives stable offsets in the redacted representation.
    normalized = unicodedata.normalize("NFKC", text)
    normalized = "".join(character for character in normalized if unicodedata.category(character) != "Cf")
    candidates: list[Candidate] = []
    for regex, kind in ((_EMAIL, "EMAIL"), (_COMPACT_ID, "ID")):
        for match in regex.finditer(normalized):
            candidates.append(Candidate(match.start(), match.end(), match.group().lower(), kind))
    for match in _NUMERIC.finditer(normalized):
        digits = "".join(str(unicodedata.decimal(character)) for character in match.group() if character.isdecimal())
        candidates.append(Candidate(match.start(), match.end(), digits, "CARD" if luhn(digits) else "NUM", len(digits)))
    for match in _SPOKEN.finditer(normalized):
        words = [item.group().lower() for item in _SINGLE_SPOKEN.finditer(match.group())]
        if sensitive or any(word not in _ASR_ALIASES for word in words):
            digits = "".join(_WORD_DIGITS[word] for word in words)
            candidates.append(Candidate(match.start(), match.end(), digits, "CARD" if luhn(digits) else "NUM", len(digits)))
    if sensitive:
        for match in _SINGLE_SPOKEN.finditer(normalized):
            word = match.group().lower()
            if word not in _ASR_ALIASES:
                candidates.append(Candidate(match.start(), match.end(), _WORD_DIGITS[word], "NUM", 1))

    pieces: list[str] = []
    spans: list[tuple[int, int]] = []
    retained: list[Candidate] = []
    cursor = output_length = 0
    for candidate in sorted(candidates, key=lambda item: (item.start, -(item.end - item.start))):
        if candidate.end <= cursor:
            continue
        if candidate.start < cursor:
            # Preserve privacy when a later candidate overlaps an already masked prefix.
            candidate = Candidate(cursor, candidate.end, candidate.value, candidate.kind, candidate.digits)
        prefix = normalized[cursor:candidate.start]
        token = f"[{candidate.kind}:{pseudonym(key, b'identifier', candidate.value, 12)}]"
        start = output_length + len(prefix)
        output_length = start + len(token)
        pieces.extend((prefix, token))
        retained.append(candidate)
        spans.append((start, output_length))
        cursor = candidate.end
    pieces.append(normalized[cursor:])
    return Sanitized("".join(pieces), tuple(retained), tuple(spans))
