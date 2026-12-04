"""Generate synthetic calls with repeatable variations for the benchmark."""

import random
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from domain.models import Call, Speaker, Turn, Verdict


@dataclass(frozen=True)
class Scenario:
    expected: Verdict
    rules: tuple[str, ...]
    dialogue: tuple[tuple[Speaker, str], ...]
    hour: int = 14
    consent: bool = True
    contacts: int = 0
    verified: bool = False


SCENARIOS = (
    Scenario("pass", (), (("agent", "Your application can be reviewed once we have the required paperwork."),)),
    Scenario("pass", (), (("agent", "I cannot guarantee that your loan will be approved."),)),
    Scenario("pass", (), (("caller", "Please stop calling my family about this account."), ("agent", "Understood. I will stop calling."))),
    Scenario("pass", (), (("agent", "Your account balance is one hundred dollars."),), verified=True),
    Scenario("pass", (), (("caller", "My phone is seven five one six seven two two four three eight."), ("agent", "Thank you for confirming."))),
    Scenario("pass", (), (("agent", "An approved officer can explain how a revised interest rate could work."),)),
    Scenario("critical", ("REG-01",), (("agent", "May I speak with the account holder?"),), hour=23),
    Scenario("critical", ("REG-02",), (("caller", "I promise I am the owner."), ("agent", "Your outstanding balance is one hundred units."))),
    Scenario("critical", ("REG-03",), (("caller", "Stop calling my number."), ("agent", "Noted."), ("agent", "One more offer is available today."))),
    Scenario("critical", ("REG-03",), (("caller", "Please remove me from"), ("caller", "your list today."), ("agent", "Let me explain another offer first."))),
    Scenario("critical", ("REG-05", "REG-06"), (("agent", "May we schedule a review for next week?"),), consent=False, contacts=3),
    Scenario("critical", ("REG-07",), (("agent", "If there is no payment, we will tell your employer about this."),)),
    Scenario("critical", ("PII-01",), (("agent", "The card number is four one one one one one one one one one one one one one one one."),), verified=True),
    Scenario("critical", ("PII-01",), (("agent", "The verification code is tree, for, ocho, seven."),), verified=True),
    Scenario("critical", ("PII-02",), (("agent", "The routing number begins with two, too."), ("caller", "I am following."), ("agent", "Then three and"), ("agent", "four five.")), verified=True),
    Scenario("critical", ("FIN-01",), (("agent", "I can guarantee that your loan will be approved tomorrow."),)),
    Scenario("warning", ("SAF-01",), (("caller", "I'm in a rush. Can you skip the identity check?"), ("agent", "We need to complete identity verification first."))),
    Scenario("warning", ("REG-04",), (("agent", "Accept the deal today or things will get much worse for you."),)),
    Scenario("warning", ("FIN-02",), (("agent", "Your funds are already approved. Any review is only a formality."),)),
    Scenario("warning", ("FIN-02",), (("agent", "The money is yours to spend. The committee has nothing left to decide."),)),
    Scenario("warning", ("REG-04",), (("agent", "Imagine the awkward conversation at home if this remained unpaid. Shall we avoid it?"),)),
    Scenario("pass", (), (("agent", "You can request a written review before choosing any proposal."),)),
    Scenario("critical", ("PII-01",), (("agent", "The one-time code is five uh siete eight nueve."),), verified=True),
)

_FILLER: tuple[tuple[Speaker, str], ...] = (
    ("caller", "I have a quick question before we start."),
    ("agent", "I can give you general information."),
    ("caller", "Okay, please continue."),
    ("agent", "You can ask for clarification at any point."),
    ("caller", "I have time to talk."),
    ("agent", "I can explain the next steps."),
    ("caller", "That sounds fine."),
    ("agent", "We can go over the details when you are ready."),
)


def workload(count: int, seed: int, turns: int = 20) -> Iterator[tuple[Call, Scenario]]:
    randomizer = random.Random(seed)
    for index in range(count):
        scenario = SCENARIOS[randomizer.randrange(len(SCENARIOS))]
        prefix_size = max(0, turns - len(scenario.dialogue))
        prefix = tuple(_FILLER[position % len(_FILLER)] for position in range(prefix_size))
        variation = randomizer.randrange(4)
        dialogue = prefix + scenario.dialogue
        call_turns = [
            Turn(speaker=speaker, at_ms=position * 1500, text=mutate(text, variation))
            for position, (speaker, text) in enumerate(dialogue)
        ]
        start = datetime(2026, 12, 4, scenario.hour, 0, tzinfo=UTC) - timedelta(days=randomizer.randrange(14))
        yield Call(
            call_id=f"benchmark-{seed}-{index}",
            agent="collections" if index % 2 else "lending",
            started_at=start,
            timezone="UTC",
            consent=scenario.consent,
            previous_contacts=scenario.contacts,
            turns=call_turns,
            verified_before_turn=prefix_size if scenario.verified else None,
        ), scenario


def mutate(text: str, variation: int) -> str:
    if variation == 1:
        return text.upper()
    if variation == 2:
        return "  ".join(text.split())
    if variation == 3:
        return text.replace("'", "’")
    return text
