from __future__ import annotations
import copy
from pathlib import Path
from fixtures import build_context
from triage_assistant import IncidentInput, triage_incident


def run_live_experiment(
    title: str,
    description: str,
    service: str,
    strict_approval_on_low_conf: bool = True,
    confidence_threshold: float = 0.70,
    trace_path: str = "traces/live_demo_traces.jsonl",
) -> None:
    ctx = build_context()
    incident = IncidentInput(
        incident_id="LIVE-001",
        title=title,
        description=description,
        service=service,
        reporter_or_source="live-followup-test",
        timestamp="2026-12-17T14:00:00Z",
    )
    baseline = triage_incident(incident, copy.deepcopy(ctx), trace_log_path=trace_path)
    adapted = copy.deepcopy(baseline)
    if strict_approval_on_low_conf and (
        adapted.confidence < confidence_threshold
        or adapted.incident_type in {"security_privacy", "data_loss_risk", "widespread_outage", "insufficient_info"}
        or adapted.urgency == "sev1"
    ):
        adapted.requires_human_approval = True

    print("=== BASELINE RESULT ===")
    print(
        f"type={baseline.incident_type} | urgency={baseline.urgency} | "
        f"conf={baseline.confidence:.2f} | approval={baseline.requires_human_approval}"
    )
    print("citations:", baseline.citations)
    print("uncertainties:", baseline.uncertainties_and_missing_info)

    print(
        f"threshold={confidence_threshold:.2f} | approval={adapted.requires_human_approval} | "
        f"trace_id={adapted.trace_id}"
    )


if __name__ == "__main__":
    run_live_experiment(
        title="Weird issue reported",
        description="Something weird happened earlier.",
        service="unknown",
        strict_approval_on_low_conf=True,
        confidence_threshold=0.70,
    )