# CyberShield AI Security Center

## Scope and modules
The planned security center is divided into independently navigable modules:

- Command Center: coverage, risk score, recent incidents and scan status.
- Website & API Security: passive TLS and security-header observations, dependency/configuration findings, and authenticated integration checks.
- Profile & Account Security: login anomaly events, MFA/session posture and access reviews through explicitly authorized provider integrations.
- Device Security: enrolled endpoint-agent inventory, health and scan events. A web page cannot inspect a phone or computer by itself.
- Threat Intelligence: normalize and correlate trusted indicators and local events.
- Incident Center: triage, ownership, timeline and evidence.
- Response & Containment: policy-controlled actions with preview, approval, rollback guidance and audit record.
- Reports & Audit: immutable report snapshots, export and notification delivery.
- Integrations & Policies: connector permissions, asset scopes, retention and alert policies.

## Implemented foundation
`security_center.py` provides deterministic, explainable analysis of supplied passive website observations, risk aggregation and JSON report generation. It makes no network requests and performs no remediation. This is intentionally safe to call from an authenticated backend after collecting observations from an authorized connector.

Example:

```python
from security_center import analyze_website_observation, build_report

findings = analyze_website_observation(
    "https://example.com",
    {"https": True, "tls_valid": True, "hsts": False, "csp": False},
)
report = build_report("https://example.com", findings)
```

## Required integration work
Before exposing this engine in the production UI, wire it into the existing authenticated Flask admin area and persistent SQLAlchemy database. Persist registered assets, connector grants, scan runs, findings, incidents, remediation approvals and audit events. Do not store credentials in source control; use encrypted secret storage and environment-managed keys.

Every asset must have an explicit owner, scope, connector status and last-verified timestamp. Display coverage as **connected**, **partial**, or **not connected**. Never imply that unconnected accounts or devices are monitored.

## Response safety
- Automatic actions are limited to reversible, low-impact actions inside the app's own controls and only when a configured policy explicitly permits them.
- Account lockout, device isolation, credential rotation, deletion, domain-wide DNS/firewall changes and actions on third-party systems require human approval.
- Never scan arbitrary third-party targets, execute exploit payloads, or access accounts/devices without authorization.
- AI may summarize and prioritize evidence; deterministic checks and human approval remain authoritative.
- Reports must distinguish confirmed observations, suspected risks and unverified assumptions.
- Notifications are sent only through a configured channel; otherwise reports remain available in the authenticated report archive.

## Production readiness checklist
- [ ] Add database models and migrations for assets, scans, findings, incidents, actions, reports and audit events.
- [ ] Add admin-authenticated routes and CSRF protection.
- [ ] Build the ten navigation pages listed above in the existing design system.
- [ ] Add authorized provider connectors and endpoint-agent enrollment.
- [ ] Add report export and configured email/Telegram notifications.
- [ ] Add tests for authorization boundaries, tenant isolation, scoring, persistence and approval workflows.
- [ ] Run the test suite and deployment health check before declaring production-ready.
