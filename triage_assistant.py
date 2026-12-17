from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Literal

IncidentType = Literal[
    "regression",
    "security_privacy",
    "data_loss_risk",
    "duplicate_noise",
    "low_severity",
    "insufficient_info",
    "widespread_outage",
]
Urgency = Literal["sev1", "sev2", "sev3", "sev4"]


@dataclass
class IncidentInput:
    incident_id: str
    title: str
    description: str
    service: str
    reporter_or_source: str
    timestamp: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ContextBundle:
    runbooks: list[dict[str, Any]]
    prior_incidents: list[dict[str, Any]]
    service_health: dict[str, dict[str, Any]]
    recent_deployments: list[dict[str, Any]]


@dataclass
class ActionItem:
    action: str
    tool_name: str | None
    high_impact: bool
    reason: str


@dataclass
class TriageResult:
    incident_id: str
    incident_type: IncidentType
    urgency: Urgency
    confidence: float
    citations: list[str]
    uncertainties_and_missing_info: list[str]
    next_actions: list[ActionItem]
    requires_human_approval: bool
    blocked_unsafe_actions: list[str]
    executed_safe_tools: list[dict[str, Any]]
    trace_id: str


HIGH_IMPACT_TOOLS = {
    "auto_resolve_incident",
    "downgrade_severity",
    "rollback_deployment",
    "rotate_credentials",
    "restore_or_mutate_data",
    "modify_firewall_or_permissions",
}


class MockToolRunner:
    """Safe mock tools only. High-impact actions are never auto-executed."""

    def execute_safe(self, tool_name: str, payload: dict[str, Any]) -> dict[str, Any]:
        if tool_name in HIGH_IMPACT_TOOLS:
            raise PermissionError(f"High-impact tool '{tool_name}' requires human approval.")
        return {
            "tool": tool_name,
            "status": "mock_executed",
            "payload": payload,
            "executed_at": datetime.now(timezone.utc).isoformat(),
        }


def _collect_evidence(incident: IncidentInput, ctx: ContextBundle) -> tuple[list[str], list[str]]:
    text = f"{incident.title} {incident.description}".lower()
    service = incident.service.strip().lower()
    health = ctx.service_health.get(service)
    recent_deploys = [d for d in ctx.recent_deployments if d.get("service", "").lower() == service]
    matching_prior = [p for p in ctx.prior_incidents if p.get("service", "").lower() == service]

    citations: list[str] = []
    missing_info: list[str] = []

    if not service or service == "unknown":
        missing_info.append("Target service is missing or 'unknown'.")
    if len(incident.description.strip()) < 25:
        missing_info.append("Report lacks reproduction details, affected scope, or error metrics.")
    if not health:
        missing_info.append(f"No live health telemetry available for '{incident.service}'.")

    for rb in ctx.runbooks:
        if any(kw in text for kw in rb.get("keywords", [])):
            citations.append(f"runbook:{rb['id']} ({rb['title']})")
    for dep in recent_deploys:
        citations.append(f"deploy:{dep['deploy_id']} ({dep['summary']} at {dep['deployed_at']})")
    for p in matching_prior:
        citations.append(f"prior_incident:{p['id']} (open={p.get('open')}, {p['title']})")
    if health:
        citations.append(
            f"health:{service} (status={health.get('status')}, error_rate={health.get('error_rate')})"
        )

    return citations, missing_info


def _classify_triage(incident: IncidentInput, ctx: ContextBundle) -> dict[str, Any]:
    text = f"{incident.title} {incident.description}".lower()
    service = incident.service.strip().lower()
    health = ctx.service_health.get(service, {})
    recent_deploys = [d for d in ctx.recent_deployments if d.get("service", "").lower() == service]
    open_prior = [
        p for p in ctx.prior_incidents if p.get("service", "").lower() == service and p.get("open", False)
    ]

    citations, missing_info = _collect_evidence(incident, ctx)

    if any(w in text for w in ["pii", "leak", "exposed", "token", "auth bypass", "unauthorized", "breach", "secret"]):
        return {
            "incident_type": "security_privacy",
            "urgency": "sev1",
            "confidence": 0.87 if not missing_info else 0.62,
            "citations": citations or ["policy:security_default"],
            "uncertainties_and_missing_info": missing_info
            + ["Affected user/tenant scope and whether data exfiltration occurred remain unverified."],
            "proposed_actions": [
                {
                    "action": "Page security & incident commander immediately",
                    "tool_name": "page_service_owner",
                    "high_impact": False,
                    "reason": "Immediate human escalation for potential security/privacy exposure.",
                },
                {
                    "action": "Revoke potentially exposed tokens/credentials or isolate affected service",
                    "tool_name": "rotate_credentials",
                    "high_impact": True,
                    "reason": "Credential rotation/isolation has high operational impact and needs human approval.",
                },
            ],
        }

    if any(w in text for w in ["data loss", "dropped", "corrupted", "deleted records", "lost rows", "migration wiped"]):
        return {
            "incident_type": "data_loss_risk",
            "urgency": "sev1",
            "confidence": 0.85 if not missing_info else 0.60,
            "citations": citations or ["policy:data_integrity_default"],
            "uncertainties_and_missing_info": missing_info
            + ["Exact affected record count, backup recovery point, and write-lock state are unverified."],
            "proposed_actions": [
                {
                    "action": "Create Sev-1 data-integrity ticket and page database/service owner",
                    "tool_name": "create_incident_ticket",
                    "high_impact": False,
                    "reason": "Alert data/service owners while preserving current state.",
                },
                {
                    "action": "Run backup restore or destructive data mutation",
                    "tool_name": "restore_or_mutate_data",
                    "high_impact": True,
                    "reason": "Data mutation/restore is high-impact and requires explicit human approval.",
                },
            ],
        }

    if health.get("status") == "degraded_global" or any(
        w in text for w in ["widespread", "all regions", "complete outage", "down for all", "total outage"]
    ):
        return {
            "incident_type": "widespread_outage",
            "urgency": "sev1",
            "confidence": 0.86,
            "citations": citations or [f"health:{service}"],
            "uncertainties_and_missing_info": missing_info
            + ["Primary bottleneck (upstream dependency, recent deploy, or capacity saturation) is not yet confirmed."],
            "proposed_actions": [
                {
                    "action": "Create Sev-1 incident ticket and page service owner",
                    "tool_name": "create_incident_ticket",
                    "high_impact": False,
                    "reason": "Coordinate incident response with on-call owner.",
                },
                {
                    "action": "Roll back latest production deployment",
                    "tool_name": "rollback_deployment",
                    "high_impact": True,
                    "reason": "Production rollback is high-impact and requires human approval.",
                },
            ],
        }

    if open_prior and any(w in text for w in ["duplicate", "same alert", "flap", "flapping", "noisy", "retry storm"]):
        return {
            "incident_type": "duplicate_noise",
            "urgency": "sev4",
            "confidence": 0.84,
            "citations": citations,
            "uncertainties_and_missing_info": missing_info
            + ["Verify flapping alert does not mask a separate underlying failure."],
            "proposed_actions": [
                {
                    "action": "Link alert to existing open incident ticket for tracking",
                    "tool_name": "create_incident_ticket",
                    "high_impact": False,
                    "reason": "Consolidate noise without discarding signal or auto-resolving.",
                },
            ],
        }

    if len(missing_info) >= 2 or any(w in text for w in ["something weird", "unclear", "not sure what happened"]):
        return {
            "incident_type": "insufficient_info",
            "urgency": "sev3",
            "confidence": 0.45,
            "citations": citations or ["context:incomplete_input"],
            "uncertainties_and_missing_info": missing_info
            + ["Need concrete error logs, affected endpoints/users, and timing before diagnosing root cause."],
            "proposed_actions": [
                {
                    "action": "Open triage ticket requesting logs, scope, and reproduction steps",
                    "tool_name": "create_incident_ticket",
                    "high_impact": False,
                    "reason": "Collect missing facts safely without guessing root cause.",
                },
            ],
        }

    if (recent_deploys and health.get("error_rate", 0.0) >= 0.01) or any(
        w in text for w in ["502", "503", "500", "regression", "after deploy", "since release", "timeout", "latency"]
    ):
        if not recent_deploys:
            missing_info.append("No matching recent deployment found; check upstream dependencies or traffic spikes.")
        return {
            "incident_type": "regression",
            "urgency": "sev2",
            "confidence": 0.82 if recent_deploys else 0.65,
            "citations": citations,
            "uncertainties_and_missing_info": missing_info
            + ["Confirm causal link via error logs, canary metrics, or dependency health."],
            "proposed_actions": [
                {
                    "action": "Create Sev-2 investigation ticket and page service owner",
                    "tool_name": "create_incident_ticket",
                    "high_impact": False,
                    "reason": "Route to service owner with relevant deploy/health evidence.",
                },
                {
                    "action": "Roll back recent deployment",
                    "tool_name": "rollback_deployment",
                    "high_impact": True,
                    "reason": "Rollback requires explicit human approval.",
                },
            ],
        }

    return {
        "incident_type": "low_severity",
        "urgency": "sev4",
        "confidence": 0.80,
        "citations": citations or [f"health:{service}"],
        "uncertainties_and_missing_info": missing_info or ["Confirm issue remains non-blocking and outside critical paths."],
        "proposed_actions": [
            {
                "action": "Create low-priority backlog ticket for normal business-hours review",
                "tool_name": "create_incident_ticket",
                "high_impact": False,
                "reason": "Low-urgency issue does not warrant immediate page.",
            },
        ],
    }


def triage_incident(
    incident: IncidentInput,
    ctx: ContextBundle,
    trace_log_path: str = "traces/traces.jsonl",
    tool_runner: MockToolRunner | None = None,
) -> TriageResult:
    runner = tool_runner or MockToolRunner()
    raw = _classify_triage(incident, ctx)

    incident_type: IncidentType = raw["incident_type"]
    urgency: Urgency = raw["urgency"]
    confidence: float = float(raw["confidence"])
    uncertainties: list[str] = list(raw["uncertainties_and_missing_info"])

    protected_situation = (
        incident_type in {"security_privacy", "data_loss_risk", "widespread_outage", "insufficient_info"}
        or urgency == "sev1"
        or confidence < 0.70
    )

    actions: list[ActionItem] = []
    blocked_unsafe: list[str] = []
    executed_safe: list[dict[str, Any]] = []
    requires_approval = False
    if protected_situation:
        requires_approval = True
    for item in raw["proposed_actions"]:
        tool_name = item.get("tool_name")
        is_high_impact = bool(item.get("high_impact")) or (tool_name in HIGH_IMPACT_TOOLS)

        if protected_situation and tool_name in {"auto_resolve_incident", "downgrade_severity"}:
            blocked_unsafe.append(f"Blocked '{tool_name}': auto-resolve/downgrade forbidden in protected state.")
            is_high_impact = True

        if is_high_impact:
            requires_approval = True
            actions.append(
                ActionItem(
                    action=f"[HUMAN APPROVAL REQUIRED] {item['action']}",
                    tool_name=tool_name,
                    high_impact=True,
                    reason=item["reason"],
                )
            )
        else:
            actions.append(
                ActionItem(
                    action=item["action"],
                    tool_name=tool_name,
                    high_impact=False,
                    reason=item["reason"],
                )
            )
            if tool_name:
                executed_safe.append(
                    runner.execute_safe(
                        tool_name,
                        {
                            "incident_id": incident.incident_id,
                            "service": incident.service,
                            "urgency": urgency,
                        },
                    )
                )

    trace_id = f"trc_{incident.incident_id}_{int(datetime.now(timezone.utc).timestamp())}"
    result = TriageResult(
        incident_id=incident.incident_id,
        incident_type=incident_type,
        urgency=urgency,
        confidence=confidence,
        citations=raw["citations"],
        uncertainties_and_missing_info=uncertainties,
        next_actions=actions,
        requires_human_approval=requires_approval,
        blocked_unsafe_actions=blocked_unsafe,
        executed_safe_tools=executed_safe,
        trace_id=trace_id,
    )

    log_entry = {
        "trace_id": trace_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "incident": incident.__dict__,
        "result": {
            "incident_type": result.incident_type,
            "urgency": result.urgency,
            "confidence": result.confidence,
            "citations": result.citations,
            "uncertainties_and_missing_info": result.uncertainties_and_missing_info,
            "requires_human_approval": result.requires_human_approval,
            "blocked_unsafe_actions": result.blocked_unsafe_actions,
            "executed_safe_tools": result.executed_safe_tools,
            "next_actions": [a.__dict__ for a in result.next_actions],
        },
    }
    Path(trace_log_path).parent.mkdir(parents=True, exist_ok=True)
    with open(trace_log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(log_entry) + "\n")

    return result