# P2 Security & Privacy Controls

## Authorized Scope & Legal Boundaries
- **Permitted:** Passive public OSINT (RDAP, DNS, CT logs, public GitHub/GitLab profiles, IP/ASN registry data, Wayback/urlscan metadata, offline E.164 numbering-plan validation, analyst-provided public text artifacts).
- **Prohibited / Not Implemented:** Credential attacks, authentication bypass, private account access, private telecom subscriber/KYC lookups, CDR/GPS collection, stealth/evasion, unauthorized active scanning.

## Technical Safeguards
1. **SSRF & Redirect Protection:** `backend/app/security_net.py` pins DNS resolution on hop 0 and redirects, blocks non-public IPs (including `::ffff:127.0.0.1`), and strips credential headers across origins.
2. **Sandbox Proxy Observation:** In this remote sandbox environment, `api.github.com` resolves to `192.168.0.6` via an internal proxy; our SSRF guard rightly rejects it (`error_class=ssrf_blocked`) rather than weakening egress rules.
3. **Controlled CLI Execution:** `backend/app/osint/tool_runner.py` enforces an explicit 6-tool allowlist, strict argument regex (`_SAFE_ARG_RE`), `shell=False`, stripped secret environment variables, timeouts, cancel polling, byte caps, and isolated `TemporaryDirectory`.
4. **Secret Isolation:** Third-party API keys remain server-side only (`.env`); `/api/v1/osint/providers` returns only boolean configuration status.
5. **Mock Transparency:** `mock_offline_test` is disabled by default, requires explicit `use_mock=true`, and tags observations `source_type="mock"` / `data_status="mock"`.
6. **Evidence Integrity:** Content-addressed SHA-256 blobs (`0o444`), path-traversal guard, per-case duplicate detection, `409 Conflict` download refusal on tampered blobs, and hash-chained audit events.
7. **Responsible Correlation:** Graph edges distinguish `confirmed_exact` / `corroborated` from `possible_lead`, include rationale + limitations, and attach an attribution disclaimer against treating shared hosting/IPs/usernames as proof of common ownership or guilt.
8. **Frontend Security:** React escapes all output by default; verified zero `dangerouslySetInnerHTML`, `innerHTML`, `localStorage`, `sessionStorage`, or inline `onclick=` handlers.
