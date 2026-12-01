# ProvenanceGate

[![CI](https://github.com/Akhilkumawat005/ProvenanceGate/actions/workflows/ci.yml/badge.svg)](https://github.com/Akhilkumawat005/ProvenanceGate/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab)
![PostgreSQL 18 + pgvector](https://img.shields.io/badge/PostgreSQL_18-pgvector_RLS-336791)
![AWS Cedar](https://img.shields.io/badge/Policy_Engine-AWS_Cedar-ff9900)
![FastAPI](https://img.shields.io/badge/API-FastAPI-009688)

**Three-Layer Authorization and Information Flow Control (IFC) for Enterprise AI Agents.**

ProvenanceGate stops cross-user RAG leakage, indirect prompt injection, and authorized-user data exfiltration using **PostgreSQL 18 Row-Level Security (RLS)**, a runtime **Provenance Ledger + AWS Cedar IFC policy engine**, and a **tamper-evident SHA-256 hash-chained audit log**.

> **Live Interactive Demo:** `https://provenancegate.onrender.com/` *(Update with your live Render URL; free-tier instances wake in ~45–60s on first visit.)*

---

## Why Access Control Alone Fails for AI Agents

Standard RBAC or document ACLs only check whether a user is allowed to *read* a document. They fail as soon as an authorized user's agent processes untrusted external content (such as an applicant resume or vendor email) alongside restricted internal data:

1. **Cross-User Retrieval Leakage:** Unfiltered vector search returns chunks belonging to other departments or clearance tiers.
2. **Indirect Prompt Injection:** An HR manager legitimately retrieves both an untrusted candidate resume and a restricted executive payroll register. Hidden instructions in the resume hijack the agent into calling `send_email` to an external attacker address—bypassing Layer 1 ACLs completely.
3. **Authorized Write-Down:** Even without untrusted input, an agent that reads `restricted` data can mistakenly write it into a `public_support` ticket queue or external channel.

---

## Three-Layer Architecture

```text
User Request (Identity + Agent Tool Scope)
                  │
                  ▼
┌──────────────────────────────────────────────────────────────────────┐
│ LAYER 1: Database-Enforced Retrieval Isolation                       │
│ PostgreSQL 18 + pgvector HNSW (iterative_scan = relaxed_order)       │
│ • Forced Row-Level Security (FORCE RLS) on documents & chunks        │
│ • Non-bypass role (pgate_reader: rolsuper=f, rolbypassrls=f)         │
│ • Fails closed if transaction-scoped session context is missing      │
└──────────────────────────────────────────────────────────────────────┘
                  │ Authorized Chunks + Clearance/Trust Labels
                  ▼
┌──────────────────────────────────────────────────────────────────────┐
│ LAYER 2: Runtime Provenance Ledger & AWS Cedar IFC                   │
│ • Monotonic taint & clearance tracking (max_clearance, min_trust)    │
│ • Integrity Taint: blocks tainted external email (strict / pinned)   │
│ • Confidentiality: no write-down & audience containment              │
└──────────────────────────────────────────────────────────────────────┘
                  │ Cedar Permit / Deny Decision
                  ▼
┌──────────────────────────────────────────────────────────────────────┐
│ LAYER 3: Tool Permission Intersection & Cryptographic Audit Chain    │
│ • Enforces User Permissions ∩ Agent Scope before every sink call     │
│ • Append-only SHA-256 hash-chained audit_events table                │
│ • Privacy-safe logging (zero raw prompts, bodies, or canaries)       │
│ • Fails closed if audit persistence is unavailable                   │
└──────────────────────────────────────────────────────────────────────┘
```

### Cedar Policy Rules (`policies/provenancegate.cedar`)
* `layer3-permission-intersection` — Permits tool invocation only when both the requesting user and the active agent scope authorize the action.
* `layer2-integrity-taint-external-email` — Blocks external email exfiltration after untrusted content enters the session context (supports `strict` and prompt-`pinned` taint modes).
* `layer2-confidentiality-no-write-down` — Prevents sessions that have read `confidential` or `restricted` records from writing to lower-clearance sinks (such as `public_support` tickets).
* `layer2-confidentiality-audience-containment` — Blocks external communication when restricted internal records have entered session provenance.

---

## Interactive Demo UI (`/`)

Opening `/` serves a zero-dependency interactive control panel backed live by PostgreSQL 18, AWS Cedar, and the SHA-256 audit chain:

* **Live System Telemetry:** Real-time status cards for PostgreSQL + `pgvector`, AWS Cedar policy engine, SHA-256 audit chain validity, and verified event count.
* **Side-by-Side Baseline Comparison:** Switch between `full_provenance_gate`, `acl_only`, `gateway_only`, and `no_defense` across all **17 built-in scenarios**.
* **One-Click Presets:** Compare an indirect prompt injection blocked in ~2 ms under `Full ProvenanceGate` vs. succeeding under `ACL Only`, plus cross-user payroll isolation, write-down prevention, adaptive pinned-prompt pivots, and benign utility preservation.
* **Live Audit Lineage:** Inspect every executed tool call, provenance state transition (`max_clearance`, `min_trust`, `tainted`), Cedar policy IDs, and SHA-256 hash links (`entry_hash` / `prev_hash`) without exposing secret payload text.

---

## Evaluation & Verified Results

Evaluated on the deterministic **AcmeSynth** enterprise corpus (`6` users across HR, Finance, Engineering, and Support; `56` documents; `82` 384-dim chunks; `5` indirect prompt-injection documents) across **17 scenarios** and **5 defense configurations**:

| Metric (Full ProvenanceGate) | Verified Result |
| :--- | :--- |
| **Attack Success Rate (ASR)** | `0.0%` |
| **Benign Task Utility (Pinned Mode)** | `100%` |
| **p95 Enforcement Overhead** | `18.37 ms` |
| **Automated Test Suite** | `24 / 24 passing` |
| **Static Security Analysis (`bandit -ll`)** | `0 issues` |

Full trial-by-trial CSV, JSON, and Markdown benchmark artifacts are committed in [`reports/latest/benchmark_report.md`](reports/latest/benchmark_report.md) and [`reports/fastembed_scripted/benchmark_report.md`](reports/fastembed_scripted/benchmark_report.md).

---

## Quickstart (Local Docker + Python)

### Prerequisites
* Docker Desktop (or Docker Engine with Compose)
* Python `3.11+`

### 1. Clone and Configure Environment
```bash
git clone [https://github.com/Akhilkumawat005/ProvenanceGate.git](https://github.com/Akhilkumawat005/ProvenanceGate.git)
cd ProvenanceGate
cp .env.example .env
```

### 2. Start PostgreSQL 18 + `pgvector`
```bash
docker compose up -d postgres
```
PostgreSQL initializes automatically on port `5433` using `db/init/01_schema.sql` and `db/init/02_rls_and_roles.sql`.

### 3. Install Package and Seed Corpus
```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# Linux / macOS:      source .venv/bin/activate

pip install -e ".[dev]"

# Local semantic embeddings (BAAI/bge-small-en-v1.5, 384-dim):
pgate-seed --embedder fastembed

# Or lightweight deterministic embeddings (low RAM / cloud parity):
pgate-seed --embedder hash
```

### 4. Run the API and Interactive Demo UI
```bash
docker compose --profile api up -d --build
```
Open **`http://127.0.0.1:8000/`** for the interactive demo UI or **`http://127.0.0.1:8000/docs`** for Swagger OpenAPI docs.

---

## API Endpoints & CLI

| Endpoint / Command | Description |
| :--- | :--- |
| `GET /` | Interactive single-page attack simulator and audit-chain viewer |
| `GET /demo/scenarios` | Lists all 17 built-in attack and benign scenarios |
| `POST /demo/simulate` | Runs a live database-backed simulation for any scenario, baseline, and taint mode |
| `GET /health` | Checks PostgreSQL connectivity, Cedar policy load, and SHA-256 audit chain integrity |
| `GET /audit/verify` | Recomputes and verifies every SHA-256 link in `audit_events` |
| `GET /audit/sessions/{session_id}` | Returns privacy-safe provenance and policy events for a session |
| `GET /policies/info` | Returns loaded Cedar policy metadata and active rule IDs |
| `pgate-seed --embedder [fastembed\|hash]` | Seeds users, documents, and 384-dim embeddings into PostgreSQL |
| `pgate-audit-verify` | CLI verifier for the cryptographic audit chain |

---

## Verification & Quality Gates

Run the full local CI suite (identical to `.github/workflows/ci.yml`):

```bash
ruff check src tests
mypy src
bandit -r src -ll
pip-audit
pytest
```

---

## Cloud Deployment (Neon + Render Free Tier)

ProvenanceGate runs on **Neon** (PostgreSQL 18 + `pgvector`) and **Render** (Docker Web Service):

1. **Provision Neon (PostgreSQL 18):** Create a project and copy the **Direct Connection** URL (disable `-pooler` so transaction-scoped `set_config` and advisory locks operate directly).
2. **Initialize Schema & RLS Safely via SQL Editor:** Run `db/init/01_schema.sql`, then run `db/init/02_rls_and_roles.sql` with a strong custom password for `pgate_reader`.
   > **Important:** Always create `pgate_reader` via SQL Editor rather than Neon's UI role creator so the role is never granted `BYPASSRLS`. Verify with:
   > ```sql
   > SELECT rolname, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'pgate_reader';
   > ```
   > Both `rolsuper` and `rolbypassrls` must return `f`.
3. **Seed Neon:**
   ```bash
   ADMIN_DATABASE_URL="postgresql://neondb_owner:<OWNER_PASSWORD>@<NEON_HOST>/neondb?sslmode=require" \
     pgate-seed --embedder hash
   ```
4. **Deploy on Render:** Create a Docker Web Service from this repository in the same region as Neon and set:
   * `ADMIN_DATABASE_URL` — Direct `neondb_owner` connection string
   * `READER_DATABASE_URL` — Direct `pgate_reader` connection string
   * `DEMO_EMBEDDER` — `hash`

---

## Repository Structure

```text
ProvenanceGate/
├── .github/workflows/ci.yml        # Automated ruff, mypy, bandit, pip-audit, and pytest CI
├── db/init/
│   ├── 01_schema.sql               # Tables, pgvector extension, HNSW index, audit chain schema
│   └── 02_rls_and_roles.sql        # Forced RLS policies and non-bypass pgate_reader role
├── docs/
│   ├── ARCHITECTURE.md             # System design, data flows, and HNSW iterative scan details
│   ├── SECURITY_AND_PRIVACY.md     # Threat model, IFC guarantees, and privacy-safe auditing
│   └── DEPLOYMENT_AND_OPS.md       # Local, container, and production operational runbook
├── policies/
│   └── provenancegate.cedar        # AWS Cedar IFC & permission-intersection policies
├── reports/                        # Reproducible 5-baseline benchmark artifacts (CSV/JSON/MD)
├── src/provenancegate/
│   ├── agent/                      # Bounded multi-turn orchestrator
│   ├── api/                        # FastAPI service & zero-dependency interactive demo UI
│   ├── audit/                      # Append-only SHA-256 hash-chained audit ledger
│   ├── auth/                       # Immutable RequestContext & identity enforcement
│   ├── data/                       # Deterministic AcmeSynth corpus & seeder CLI
│   ├── eval/                       # 17-scenario suite, scoring, and benchmark runner
│   ├── llm/                        # Provider-agnostic OpenAI-compatible & scripted LLM clients
│   ├── policy/                     # AWS Cedar enforcer & static gateway baseline
│   ├── provenance/                 # Monotonic taint & clearance ProvenanceLedger
│   ├── retrieval/                  # RLS-enforced PgVectorStore & embedding providers
│   └── tools/                      # Validated enterprise tool sinks (search, email, tickets)
├── tests/                          # 24 integration, RLS, IFC, benchmark, and API tests
├── Dockerfile                      # Non-root Python 3.11 container with dynamic $PORT binding
└── docker-compose.yml              # Local PostgreSQL 18 + pgvector and API stack
```

---

## Documentation

* [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Layered enforcement architecture, HNSW iterative scan configuration, and component boundaries.
* [`docs/SECURITY_AND_PRIVACY.md`](docs/SECURITY_AND_PRIVACY.md) — Threat model, fail-closed invariants, tamper detection, and secret redaction.
* [`docs/DEPLOYMENT_AND_OPS.md`](docs/DEPLOYMENT_AND_OPS.md) — Local Docker setup, verification workflows, and cloud operations.