# OSINT Tool & Provider Inventory

Status reflects actual implementation and verification on branch `feature/p2-osint-engine`.

## Implemented Providers (25 Total)

| Provider ID | Category | Supports | Source Type | Credentials | Current Verified Status |
|---|---|---|---|---|---|
| `domain_rdap` | domain | `domain` | live | None | Verified live (`example.com` → `ok`) |
| `domain_dns` | domain | `domain` | live | None | Verified live (Google DoH + `dnspython` fallback) |
| `domain_ct` | domain | `domain` | live | None | Verified live (`crt.sh` — handles transient 502 & `no_data` gracefully) |
| `domain_subfinder` | domain | `domain` | cli | None | Adapter implemented; CLI `not installed` in base image (`tool_missing`) |
| `domain_dnsx` | domain | `domain` | cli | None | Adapter implemented; CLI `not installed` in base image (`tool_missing`) |
| `domain_amass` | domain | `domain` | cli | None | Adapter implemented (`-passive`); CLI `not installed` in base image (`tool_missing`) |
| `username_github` | username | `username` | live | None | Mock-tested; live sandbox proxies `api.github.com` → `192.168.0.6` (SSRF-blocked) |
| `username_gitlab` | username | `username` | live | None | Verified live (`gitlab` → `ok`) |
| `username_maigret` | username | `username` | cli | None | Adapter implemented; CLI `not installed` in base image (`tool_missing`) |
| `username_sherlock` | username | `username` | cli | None | Adapter implemented; CLI `not installed` in base image (`tool_missing`) |
| `email_dns_auth` | email | `email` | live | None | Verified live (`security@example.com` → `ok`: MX/SPF/DMARC) |
| `email_hibp` | email | `email` | live | `HIBP_API_KEY` | Mock-tested; reports `not_configured` when key unset |
| `email_theharvester` | email | `email`, `domain` | cli | None | Adapter implemented (external CLI only); `not installed` (`tool_missing`) |
| `ip_rdap` | ip | `ip_address` | live | None | Verified live (`93.184.216.34` → `ok`) |
| `ip_ipwho` | ip | `ip_address` | live | None | Verified live (`93.184.216.34` → `ok`) |
| `ip_ipinfo` | ip | `ip_address` | live | `IPINFO_TOKEN` | Mock-tested; reports `not_configured` when token unset |
| `ip_abuseipdb` | ip | `ip_address` | live | `ABUSEIPDB_API_KEY` | Mock-tested; reports `not_configured` when key unset |
| `threat_virustotal` | ip / domain | `ip_address`, `domain` | live | `VIRUSTOTAL_API_KEY` | Mock-tested; reports `not_configured` when key unset |
| `ip_greynoise` | ip | `ip_address` | live | `GREYNOISE_API_KEY` | Mock-tested; reports `not_configured` when key unset |
| `web_wayback` | web | `domain`, `social_url`, `web_url`, `url` | live | None | Verified live (`example.com` → `ok`) |
| `web_urlscan` | web | `domain`, `social_url`, `web_url`, `url` | live | Optional `URLSCAN_API_KEY` | Verified live (`example.com` → `ok`) |
| `web_metadata` | web | `social_url`, `web_url`, `url` | live | None | Mock-tested (SSRF-pinned 64 KB cap; blocks private/local hosts) |
| `web_google_cse` | web | `domain`, `username`, `email` | live | `GOOGLE_CSE_API_KEY`, `GOOGLE_CSE_CX` | Mock-tested; reports `not_configured` when unset |
| `phone_libphonenumber` | phone | `phone` | local_db | None | Verified live offline (`+919800000000` → `ok`, `phonenumbers` 9.0.46) |
| `mock_offline_test` | mock | all | mock | None | Disabled by default; requires `use_mock=true`; tagged `source_type="mock"` |

## Allowlisted CLI Tool Registry (`backend/app/osint/tool_runner.py`)

| Tool ID | Binary | License | Maintenance | Notes |
|---|---|---|---|---|
| `subfinder` | `subfinder` | MIT | Active (ProjectDiscovery) | Go binary; optional install |
| `dnsx` | `dnsx` | MIT | Active (ProjectDiscovery) | Go binary; optional install |
| `amass` | `amass` | Apache-2.0 | Active (OWASP) | Executed strictly with `-passive` |
| `maigret` | `maigret` | MIT | Active | Python CLI; optional install |
| `sherlock` | `sherlock` | MIT | Active | Python CLI; optional install |
| `theharvester` | `theHarvester` | GPL-2.0 | Active | External subprocess only (not bundled/linked) |
