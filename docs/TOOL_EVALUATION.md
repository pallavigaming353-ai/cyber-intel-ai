# OSINT Tool Evaluation & Licensing Decisions

## Evaluation Criteria
- License compatibility with non-copyleft distribution.
- Passive-only OSINT posture (no active exploitation or unauthorized scanning).
- Zero mandatory paid APIs for core investigation workflows.
- Deterministic argument validation and bounded subprocess execution.

## Decisions

| Tool / Library | License | Decision | Rationale |
|---|---|---|---|
| `phonenumbers` (PyPI) | Apache-2.0 | **Adopted** (`backend/requirements.txt`) | Offline ITU-T E.164 validation & numbering-plan metadata; zero external calls, no KYC/subscriber claims. |
| `dnspython` (PyPI) | ISC | **Adopted** (`backend/requirements.txt`) | Standards-compliant DNS fallback alongside Google DoH. |
| RDAP / Google DoH / crt.sh / GitHub / GitLab / ipwho.is / Wayback / urlscan.io | Public protocols/APIs | **Adopted** | Keyless passive intelligence sources with SSRF-pinned `safe_get_json()`. |
| HIBP / IPinfo / AbuseIPDB / VirusTotal / GreyNoise / Google CSE | Commercial/Freemium APIs | **Optional (key-gated)** | Adapters implemented & mock-tested; remain `not_configured` until server-side env vars are supplied. |
| `subfinder`, `dnsx`, `amass` | MIT / MIT / Apache-2.0 | **Allowlisted CLI adapters** | Not installed blindly in default Python image to keep container minimal and fast; invoked via `ControlledToolRunner` when present. |
| `maigret`, `sherlock` | MIT | **Allowlisted CLI adapters** | Heavy Python dependency trees kept outside core backend venv; invoked strictly via subprocess allowlist when installed. |
| `theHarvester` | GPL-2.0 | **External CLI only** | GPL-2.0 copyleft kept isolated across subprocess boundary (`shell=False`); never imported or bundled directly. |
