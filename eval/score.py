"""Precision/recall scoring of audit findings against fixture expectations.

A reported finding matches an expected one when the rule_id is equal and the file
agrees (an expected file of None matches any location). Each reported finding
can satisfy at most one expected finding, so duplicates earn nothing and count
against precision, as in the assignment's grading.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Score:
    name: str
    expected: int
    reported: int
    matched: int
    missed: list[tuple[str, str | None]] = field(default_factory=list)
    false_positives: list[tuple[str, str | None]] = field(default_factory=list)

    @property
    def precision(self) -> float:
        return self.matched / self.reported if self.reported else 1.0

    @property
    def recall(self) -> float:
        return self.matched / self.expected if self.expected else 1.0


def score(name: str, expected: list[tuple[str, str | None]], reported: list[dict]) -> Score:
    remaining = [(str(f.get("rule_id")), f.get("file")) for f in reported]
    missed = []
    matched = 0
    for rule_id, file in expected:
        hit = next(
            (
                i for i, (r, f) in enumerate(remaining)
                if r == rule_id and (file is None or f == file)
            ),
            None,
        )
        if hit is None:
            missed.append((rule_id, file))
        else:
            matched += 1
            remaining.pop(hit)
    return Score(name, len(expected), len(reported), matched, missed, remaining)


def summarize(scores: list[Score]) -> dict:
    expected = sum(s.expected for s in scores)
    reported = sum(s.reported for s in scores)
    matched = sum(s.matched for s in scores)
    precision = matched / reported if reported else 1.0
    recall = matched / expected if expected else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    healthy_fp = sum(s.reported for s in scores if s.expected == 0)
    return {
        "expected": expected,
        "reported": reported,
        "matched": matched,
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
        "false_positives_on_healthy_repos": healthy_fp,
    }
