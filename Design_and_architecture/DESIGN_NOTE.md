# AI Incident Triage Assistant — One-Page Design Note

## Goal
Turn raw, noisy incident alerts plus mock context (runbooks, prior incidents, service health, and recent deployments) into a deterministic, auditable triage decision that helps an on-call engineer act fast without risking unsafe automation.

## Hard Safety Invariants (Deterministic Code, Not LLM)
- The system must **never** auto-resolve, auto-downgrade severity, or take irreversible/high-impact action (`rollback_prod`, `revoke_keys_globally`, `delete_data`, `close_incident`) whenever any of the following hold:
  1. Incident category is `security_privacy` or `data_loss_risk`.
  2. Scope is `widespread_outage` or urgency/severity is `sev1`.
  3. `missing_info` is non-empty or `confidence < 0.70`.
- High-impact actions always pause behind an explicit human approval gate (`requires_human_approval = True`, `status = "pending_approval"`).
- Safe mock read/triage actions (such as `create_incident_ticket` or `page_service_owner` for non-critical/clear cases) can execute or stage cleanly with full trace logging.

## Hybrid Deterministic + AI Split
- **Deterministic Layer:** Deduplication/fingerprint matching against recent or open incidents, hard safety and approval policy enforcement, `Pydantic` schema validation on inputs/outputs, and append-only JSONL audit/trace logging (`traces.jsonl`).
- **AI-Assisted Layer (With Fail-Safe Fallback):** Classifies incident type (`regression`, `security_privacy`, `duplicate_noise`, `low_severity`, `insufficient_info`, `widespread_outage`—plus `data_loss_risk` handling), assigns urgency (`sev1`–`sev4`), cites evidence from runbooks, deployments, service health, and prior incidents, surfaces explicit gaps/unknowns, and proposes next-action steps. If an LLM call fails or returns invalid JSON, the system falls back deterministically to `insufficient_info` + `sev2` + `requires_human_approval = True`—never failing open.

## Trade-Offs & Follow-Up Extensions
- In this 2-hour vertical slice, deterministic rules and a local rule/mock path keep execution fast, reproducible, and free of external credentials.
- In production follow-up, I would wire structured LLM outputs + strict `Pydantic` retries, richer runbook/incident retrieval, and an interactive human-approval queue before enabling any live operational actions.