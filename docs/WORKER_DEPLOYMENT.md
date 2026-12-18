# CYBER INTEL AI — Isolated Worker & Threat Intelligence Platform Deployment Guide

## Architecture Separation
- **Public API Host (Render Staging / Production):** Runs only the FastAPI backend (`backend/app/main.py`) + static dashboard (`backend/app/static/index.html`) connected to PostgreSQL (Neon). Executes **zero** local CLI security tools or untrusted subprocesses.
- **Dedicated Linux Worker Host (Private VPC / VPN):** Runs `docker-compose.workers.yml` (`subfinder-worker`, `bbot-worker`, and optionally `nuclei-active-worker` under `--profile active-assessment`) as non-root `ciaworker` containers with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and strict CPU/RAM limits.
- **Dedicated Threat Intelligence Hosts (Priority 0):**
  - **IntelOwl v6.8.0 (AGPL-3.0):** Minimum 4 vCPU, 8 GB RAM, 40 GB disk (Django + Celery + Redis + Postgres).
  - **OpenCTI v7.261215.0 (Apache-2.0 Community):** Minimum 4–8 vCPU, 16 GB RAM, 100 GB SSD (OpenCTI + Elasticsearch/OpenSearch + Redis + RabbitMQ + MinIO).
  - **MISP v3.0 / v2.5.55 LTS (AGPL-3.0):** Minimum 2–4 vCPU, 4–8 GB RAM, 50 GB disk (PHP + MySQL/MariaDB or PostgreSQL + Redis).

## Service-to-Service Authentication
All requests from the CYBER INTEL AI API to isolated workers are authenticated with:
- `X-CIA-Service: cyber-intel-api`
- `X-CIA-Timestamp: <unix_epoch_seconds>` (300s replay window)
- `X-CIA-Signature: <hex(HMAC-SHA256(WORKER_SHARED_SECRET, timestamp + "." + body))>`
- `Authorization: Bearer <WORKER_SHARED_SECRET>`

## Active Assessment Governance (Nuclei)
Active scanning is **disabled by default** (`ACTIVE_ASSESSMENT_ENABLED=false`). To enable on an authorised staging or production instance:
1. Start the worker host with `docker compose -f docker-compose.workers.yml --profile active-assessment up -d`.
2. Set `ACTIVE_ASSESSMENT_ENABLED=true`, `NUCLEI_WORKER_URL`, and `ACTIVE_SCAN_ALLOWLIST` on the API service.
3. A Cell Admin, HQ Admin, or Super Admin must create an explicit, time-bounded target authorisation record via `POST /api/v1/intel/active-authorisations` citing a lawful authority reference.
4. Both API (`validate_external_target_not_private`) and Nuclei (`-lna -disable-unsigned-templates`) independently block private, loopback, link-local, metadata, and unsigned-template execution.
