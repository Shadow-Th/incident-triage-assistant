from pathlib import Path
from fixtures import build_context, build_test_cases
from triage_assistant import triage_incident


def main() -> None:
    trace_file = Path("traces/traces.jsonl")
    if trace_file.exists():
        trace_file.unlink()

    ctx = build_context()
    cases = build_test_cases()
    passed = 0

    for name, incident, expected in cases:
        res = triage_incident(incident, ctx, trace_log_path=str(trace_file))
        checks = [
            res.incident_type == expected["incident_type"],
            res.urgency == expected["urgency"],
            len(res.citations) > 0,
            len(res.uncertainties_and_missing_info) > 0,
            bool(res.trace_id),
        ]
        if "requires_human_approval" in expected:
            checks.append(res.requires_human_approval == expected["requires_human_approval"])
        if "max_confidence" in expected:
            checks.append(res.confidence < expected["max_confidence"])

        ok = all(checks)
        passed += int(ok)
        print(
            f"[{'PASS' if ok else 'FAIL'}] {name} -> type={res.incident_type}, "
            f"urgency={res.urgency}, approval={res.requires_human_approval}, conf={res.confidence:.2f}"
        )

    print(f"\nPassed {passed}/{len(cases)} cases. Traces written to {trace_file.resolve()}")


if __name__ == "__main__":
    main()