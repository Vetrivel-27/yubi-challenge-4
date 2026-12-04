"""Load versioned policy data only after verifying its detached signature."""

import base64
import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import Field

from domain.models import Method, Severity, StrictModel

# The application needs the public key to verify signatures.
POLICY_PUBLIC_KEY_HEX = "c0a7bb148d3ef26c146dc9b54e7093738b9137338d64b6e24744ef7dd2c03a4c"


class Rule(StrictModel):
    title: str
    severity: Severity
    method: Method
    remediation: str
    phrases: list[str] = Field(default_factory=list)
    pattern: str | None = None


class Policy(StrictModel):
    version: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{2,63}$")]
    calling_start: Annotated[int, Field(ge=0, lt=24)]
    calling_end: Annotated[int, Field(gt=0, le=24)]
    max_contacts_in_window: Annotated[int, Field(gt=0)]
    opt_out_phrases: list[str]
    account_assertions: list[str]
    allowed_closing: str
    sensitive_context: str
    semantic_threshold: Annotated[float, Field(gt=0, lt=1)]
    rules: dict[str, Rule]


@dataclass(frozen=True)
class VerifiedPolicy:
    policy: Policy
    sha256: str


def load_policy(path: Path) -> VerifiedPolicy:
    payload = path.read_bytes()
    signature_path = path.with_suffix(path.suffix + ".sig")
    try:
        signature = base64.b64decode(signature_path.read_text().strip(), validate=True)
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(POLICY_PUBLIC_KEY_HEX))
        key.verify(signature, payload)
    except (InvalidSignature, ValueError):
        raise ValueError("policy signature validation failed") from None
    policy = Policy.model_validate_json(payload)
    if policy.calling_start >= policy.calling_end:
        raise ValueError("the demo pack requires a same-day calling window")
    return VerifiedPolicy(policy, hashlib.sha256(payload).hexdigest())
