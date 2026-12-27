"""Run the auditor over the benchmark fixtures and report precision/recall.

    python -m eval.run --mode checks          # offline: deterministic checks only
    python -m eval.run --mode agent           # full LLM agent (needs GEMINI_API_KEY)
    python -m eval.run --mode agent --only ci_subtle --out eval/results

checks mode treats every high-confidence signal as a finding; it is a fast,
key-free regression baseline. agent mode measures the real product.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path

from eval.fixtures import all_fixtures, build
from eval.score import score, summarize


def _checks_findings(repo: Path, include_medium: bool) -> list[dict]:
    from tools import RepositoryTools

    data = RepositoryTools(str(repo)).run_checks()
    keep = {"high", "medium"} if include_medium else {"high"}
    return [s for s in data["signals"] if s["confidence"] in keep]


def _agent_findings(repo: Path, name: str, model: str | None) -> tuple[list[dict], list]:
    import agent

    trace: list = []
    violations = agent.audit_directory(
        str(repo), f"fixture://{name}", model or agent.DEFAULT_MODEL, trace
    )
    return violations, trace


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--mode", choices=["checks", "agent"], default="checks")
    parser.add_argument("--include-medium", action="store_true",
                        help="checks mode: also count medium-confidence signals")
    parser.add_argument("--only", action="append", help="run only the named fixture(s)")
    parser.add_argument("--model", help="agent mode: model name override")
    parser.add_argument("--out", help="directory for per-fixture reports and the summary")
    args = parser.parse_args(argv)

    fixtures = [f for f in all_fixtures() if not args.only or f.name in args.only]
    out_dir = Path(args.out) if args.out else None
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)

    scores = []
    errors: dict[str, str] = {}
    with tempfile.TemporaryDirectory() as tmp:
        for fixture in fixtures:
            repo = build(fixture, Path(tmp))
            started = time.monotonic()
            trace: list = []
            try:
                if args.mode == "checks":
                    findings = _checks_findings(repo, args.include_medium)
                else:
                    findings, trace = _agent_findings(repo, fixture.name, args.model)
            except Exception as exc:  # keep benchmarking the remaining fixtures
                # A failed run is not an empty report: exclude it from scoring.
                errors[fixture.name] = str(exc)
                print(f"[{fixture.tier}] {fixture.name:16s} ERROR (not scored): {exc}")
                continue
            result = score(fixture.name, fixture.expected, findings)
            scores.append(result)
            elapsed = time.monotonic() - started
            print(f"[{fixture.tier}] {fixture.name:16s} P={result.precision:.2f} "
                  f"R={result.recall:.2f}  matched {result.matched}/{result.expected}, "
                  f"reported {result.reported}  ({elapsed:.0f}s)")
            for miss in result.missed:
                print(f"      missed:         {miss[0]} {miss[1] or '(repo)'}")
            for fp in result.false_positives:
                print(f"      false positive: {fp[0]} {fp[1] or '(repo)'}")
            if out_dir:
                (out_dir / f"{fixture.name}.json").write_text(
                    json.dumps({"violations": findings, "trace": trace}, indent=2),
                    encoding="utf-8",
                )

    summary = summarize(scores)
    summary["mode"] = args.mode
    summary["scored_fixtures"] = [s.name for s in scores]
    summary["failed_fixtures"] = errors
    print(json.dumps(summary, indent=2))
    if out_dir:
        (out_dir / f"summary_{args.mode}.json").write_text(json.dumps(summary, indent=2),
                                                           encoding="utf-8")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
