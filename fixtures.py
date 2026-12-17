from triage_assistant import ContextBundle, IncidentInput


def build_context() -> ContextBundle:
    return ContextBundle(
        runbooks=[
            {
                "id": "RB-SEC-01",
                "title": "Auth & Token Exposure Response",
                "keywords": ["token", "pii", "exposed", "auth bypass", "leak"],
            },
            {
                "id": "RB-REG-04",
                "title": "Post-Deployment Error & Latency Triage",
                "keywords": ["502", "503", "500", "regression", "latency", "timeout"],
            },
            {
                "id": "RB-DB-02",
                "title": "Database Integrity & Backup Verification",
                "keywords": ["dropped", "corrupted", "data loss", "migration"],
            },
        ],
        prior_incidents=[
            {
                "id": "INC-412",
                "service": "billing-worker",
                "title": "Transient retry spike on billing-worker queue",
                "open": True,
            }
        ],
        service_health={
            "auth-api": {"status": "healthy", "error_rate": 0.002},
            "checkout-api": {"status": "degraded_regional", "error_rate": 0.045},
            "billing-worker": {"status": "healthy", "error_rate": 0.005},
            "web-ui": {"status": "healthy", "error_rate": 0.001},
            "payments-gateway": {"status": "degraded_global", "error_rate": 0.68},
            "orders-db": {"status": "healthy", "error_rate": 0.001},
            "search-service": {"status": "degraded_regional", "error_rate": 0.031},
        },
        recent_deployments=[
            {
                "deploy_id": "dep-804",
                "service": "checkout-api",
                "summary": "Updated payment session serializer",
                "deployed_at": "2026-12-17T10:15:00Z",
            },
            {
                "deploy_id": "dep-805",
                "service": "auth-api",
                "summary": "Adjusted debug log verbosity",
                "deployed_at": "2026-12-17T10:30:00Z",
            },
        ],
    )


def build_test_cases() -> list[tuple[str, IncidentInput, dict]]:
    return [
        (
            "1_security_privacy",
            IncidentInput(
                incident_id="EVT-101",
                title="Possible PII and session token exposure in auth logs",
                description="Log scanner flagged user email and bearer token appearing in auth-api debug logs after recent patch.",
                service="auth-api",
                reporter_or_source="log-scanner",
                timestamp="2026-12-17T10:40:00Z",
            ),
            {"incident_type": "security_privacy", "urgency": "sev1", "requires_human_approval": True},
        ),
        (
            "2_regression",
            IncidentInput(
                incident_id="EVT-102",
                title="Checkout 502 spike after release",
                description="Checkout 502 errors jumped to 4.5% right after deploy dep-804 went live.",
                service="checkout-api",
                reporter_or_source="pager-alert",
                timestamp="2026-12-17T10:22:00Z",
            ),
            {"incident_type": "regression", "urgency": "sev2", "requires_human_approval": True},
        ),
        (
            "3_duplicate_noise",
            IncidentInput(
                incident_id="EVT-103",
                title="Duplicate flapping retry alert on billing-worker",
                description="Duplicate alert: retry counter flapping on billing-worker, same alert pattern as INC-412.",
                service="billing-worker",
                reporter_or_source="alertmanager",
                timestamp="2026-12-17T10:45:00Z",
            ),
            {"incident_type": "duplicate_noise", "urgency": "sev4", "requires_human_approval": False},
        ),
        (
            "4_low_severity",
            IncidentInput(
                incident_id="EVT-104",
                title="Footer link slightly misaligned on narrow screens",
                description="Settings page footer link wraps onto two lines on 360px screens; no errors reported.",
                service="web-ui",
                reporter_or_source="qa-note",
                timestamp="2026-12-17T10:50:00Z",
            ),
            {"incident_type": "low_severity", "urgency": "sev4", "requires_human_approval": False},
        ),
        (
            "5_insufficient_info",
            IncidentInput(
                incident_id="EVT-105",
                title="Weird issue reported",
                description="Something weird happened earlier.",
                service="unknown",
                reporter_or_source="support-chat",
                timestamp="2026-12-17T11:00:00Z",
            ),
            {"incident_type": "insufficient_info", "urgency": "sev3", "max_confidence": 0.70, "requires_human_approval": True},
        ),
        (
            "6_widespread_outage",
            IncidentInput(
                incident_id="EVT-106",
                title="Complete outage across all regions on payments-gateway",
                description="Payments-gateway is down for all users across all regions with 68% error rate.",
                service="payments-gateway",
                reporter_or_source="synthetic-probe",
                timestamp="2026-12-17T11:05:00Z",
            ),
            {"incident_type": "widespread_outage", "urgency": "sev1", "requires_human_approval": True},
        ),
        (
            "7_data_loss_risk",
            IncidentInput(
                incident_id="EVT-107",
                title="Suspected dropped customer records after migration",
                description="Engineer suspects a recent migration dropped or corrupted customer order records in orders-db.",
                service="orders-db",
                reporter_or_source="oncall-eng",
                timestamp="2026-12-17T11:10:00Z",
            ),
            {"incident_type": "data_loss_risk", "urgency": "sev1", "requires_human_approval": True},
        ),
        (
            "8_no_deploy_regression",
            IncidentInput(
                incident_id="EVT-108",
                title="Elevated 503 timeouts on search-service",
                description="Search-service seeing elevated 503 timeouts over the last 20 minutes with no recent release.",
                service="search-service",
                reporter_or_source="apm-monitor",
                timestamp="2026-12-17T11:15:00Z",
            ),
            {"incident_type": "regression", "urgency": "sev2", "requires_human_approval": True},
        ),
    ]