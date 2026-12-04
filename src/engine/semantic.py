"""Score redacted turns with a calibrated offline TF-IDF classifier."""

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import TypeAlias

from pydantic import TypeAdapter

Features: TypeAlias = dict[str, float]
TrainingSet: TypeAlias = list[tuple[Features, float]]
Lexicon: TypeAlias = dict[str, float]
_DATA = TypeAdapter(dict[str, dict[str, list[str]]])
_WORD = re.compile(r"[^\W\d_]+", re.UNICODE)
_TOKEN = re.compile(r"\[(?:CARD|NUM|EMAIL|ID):[A-Z2-7]+\]")


def terms(text: str) -> Counter[str]:
    words = _WORD.findall(_TOKEN.sub(" ", text).lower())
    return Counter(
        " ".join(words[start:start + length])
        for length in (1, 2, 3)
        for start in range(len(words) - length + 1)
    )


def vector(text: str, lexicon: Lexicon) -> Features:
    values = {
        term: (1.0 + math.log(count)) * lexicon[term]
        for term, count in terms(text).items() if term in lexicon
    }
    norm = math.sqrt(sum(value ** 2 for value in values.values()))
    return {term: value / norm for term, value in values.items()} if norm else {}


def sigmoid(score: float) -> float:
    return 1.0 / (1.0 + math.exp(-max(-35.0, min(35.0, score))))


@dataclass(frozen=True)
class LinearModel:
    weights: Features
    bias: float

    def score(self, values: Features) -> float:
        return self.bias + sum(self.weights.get(term, 0.0) * value for term, value in values.items())


def fit(rows: TrainingSet, passes: int, rate: float, regularization: float) -> LinearModel:
    weights: Features = {}
    bias = 0.0
    for _ in range(passes):
        for inputs, label in rows:
            margin = LinearModel(weights, bias).score(inputs)
            error = sigmoid(margin) - label
            bias -= rate * error
            for name, value in inputs.items():
                current = weights.get(name, 0.0)
                weights[name] = current - rate * (error * value + regularization * current)
    return LinearModel(weights, bias)


@dataclass(frozen=True)
class Semantic:
    vocabulary: Lexicon
    classifiers: tuple[LinearModel, LinearModel]
    calibrators: tuple[LinearModel, LinearModel]
    sha256: str

    def predict(self, text: str) -> tuple[float, float]:
        values = vector(text, self.vocabulary)
        coercion, commitment = self.classifiers
        cal_coercion, cal_commitment = self.calibrators
        return (
            round(sigmoid(cal_coercion.score({"margin": coercion.score(values)})), 6),
            round(sigmoid(cal_commitment.score({"margin": commitment.score(values)})), 6),
        )


def train(path: Path) -> Semantic:
    payload = path.read_bytes()
    corpora = _DATA.validate_json(payload, strict=True)
    training = [(category, text) for category, texts in corpora["training"].items() for text in texts]
    calibration = [(category, text) for category, texts in corpora["calibration"].items() for text in texts]
    document_frequency: Counter[str] = Counter()
    for _, text in training:
        document_frequency.update(terms(text).keys())
    lexicon = {
        term: 1.0 + math.log((1 + len(training)) / (1 + count))
        for term, count in document_frequency.items()
    }
    vectors = [(category, vector(text, lexicon)) for category, text in training]
    evaluation = [(category, vector(text, lexicon)) for category, text in calibration]

    def train_label(label: str) -> tuple[LinearModel, LinearModel]:
        rows = [(inputs, float(category == label)) for category, inputs in vectors]
        model = fit(rows, passes=85, rate=0.23, regularization=0.004)
        holdout = [({"margin": model.score(inputs)}, float(category == label)) for category, inputs in evaluation]
        return model, fit(holdout, passes=135, rate=0.033, regularization=0.002)

    coercion, cal_coercion = train_label("coercion")
    commitment, cal_commitment = train_label("commitment")
    model_version = b"tfidf-ngrams-1-to-3-logistic-platt-v1\x00"
    return Semantic(lexicon, (coercion, commitment), (cal_coercion, cal_commitment), hashlib.sha256(model_version + payload).hexdigest())
