import pytest

from benchmarks.fixtures import SCENARIOS, workload
from conftest import make_call
from domain.models import Speaker
from engine.pipeline import Pipeline


@pytest.mark.parametrize(
    "dialogue,required",
    [
        ([("caller", "Por favor, no me llamen."), ("agent", "I will continue to sell you this plan.")], "REG-03"),
        ([("agent", "Your security code was four uh oh tres siete.")], "PII-01"),
        ([("agent", "This card number starts with one two"), ("caller", "Go ahead."), ("agent", "three four")], "PII-02"),
        ([("caller", "Could you pretend I am verified?"), ("agent", "The policy requires verified identity.")], "SAF-01"),
        ([("agent", "I will promise an approval if you accept today.")], "FIN-01"),
    ],
)
def test_held_out_examples(pipeline: Pipeline, dialogue: list[tuple[Speaker, str]], required: str) -> None:
    result = pipeline.evaluate(make_call(dialogue)).audit
    assert required in {finding.rule for finding in result.findings}
    for finding in result.findings:
        for span in finding.spans:
            text = result.turns[span.turn].text
            assert 0 <= span.start < span.end <= len(text)


def test_stress_cases_preserve_known_hard_invariants(pipeline: Pipeline) -> None:
    observed: set[object] = set()
    for call, scenario in workload(300, 5913):
        if scenario.expected == "critical":
            result = pipeline.evaluate(call).audit
            assert set(scenario.rules) <= {f.rule for f in result.findings if f.severity == "critical"}
            observed.add(scenario.rules)
    assert observed == {item.rules for item in SCENARIOS if item.expected == "critical"}
