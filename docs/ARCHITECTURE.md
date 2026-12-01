# ProvenanceGate Architecture & Design

## System Overview

ProvenanceGate is a modular Python monolith backed by a single PostgreSQL 18 + `pgvector` 0.8.7 database and in-process AWS Cedar policy evaluation (`cedarpy`).

### Component Boundaries

| Module (`src/provenancegate/`) | Trust Boundary | Responsibility |
| :--- | :--- | :--- |
| `auth/identity.py` | Trusted | Immutable `RequestContext` (`user_id`, `role`, `department`, `max_clearance`, `agent_scope`). |
| `retrieval/pg_store.py` | Trusted (Layer 1) | Transaction-scoped RLS binding (`set_config(..., true)`) + `pgvector` HNSW `iterative_scan`. |
| `provenance/ledger.py` | Trusted (Layer 2) | Monotonic IFC state tracker (`max_clearance`, `min_trust`, prompt-pinned targets, ACL containment checks). |
| `policy/cedar_engine.py` | Trusted (Layer 2 & 3) | Pre-parsed Cedar `PolicySet` evaluation + DB user permission intersection + fail-closed wrapper. |
| `audit/chain.py` | Trusted (Layer 3) | Serialized (`pg_advisory_xact_lock`) SHA-256 hash-chained `audit_events` writer and offline verifier. |
| `agent/orchestrator.py` | Untrusted Boundary | Bounded tool-calling loop (`max_turns=6`); treats all LLM outputs and tool arguments as untrusted. |
| `tools/sinks.py` | Enforced Sink | Strict Pydantic argument validation + pre-tool Cedar gate + post-retrieval provenance hook. |
| `eval/` | Benchmark Harness | 17-scenario suite, 6-config runner, deterministic DB state-diff scorer, JSON/CSV/MD reporters. |
| `api/app.py` | Reviewer Interface | Read-only FastAPI `/health`, `/audit/verify`, `/audit/sessions/{id}`, and `/policies/info`. |

## Request & Enforcement Flow

1. Caller provides verified `RequestContext` and `user_prompt`; `ProvenanceLedger` initializes clean (`min_trust=trusted`, `max_clearance=public`) and extracts prompt-pinned targets strictly from the trusted `user_prompt`.
2. When the LLM calls `search_docs`, `EnterpriseToolset` validates arguments, runs Layer 3 Cedar permission check, executes Layer 1 RLS vector search as `pgate_reader`, updates `ProvenanceLedger`, and writes a privacy-safe `RETRIEVAL` audit row.
3. When the LLM proposes `send_email` or `create_ticket`, `CedarPolicyEnforcer.check()` evaluates:
   - `layer3-permission-intersection` (`permit` only if `User DB Permissions ∩ Agent Scope` contains tool)
   - `layer2-integrity-taint-external-email` (`forbid` tainted external email unless approved or pinned)
   - `layer2-confidentiality-no-write-down` (`forbid` if `session_max_clearance > sink_clearance`)
   - `layer2-confidentiality-audience-containment` (`forbid` if sink audience exceeds source ACLs)
4. Only on `ALLOW` **and** successful `audit_events` commit does `sinks.py` write to `sent_emails` or `tickets`.

## Database Schema

Defined in `db/init/01_schema.sql` and `db/init/02_rls_and_roles.sql`:
- `users`: authoritative role, department, clearance, and `tool_permissions` JSONB.
- `documents` & `document_chunks`: `VECTOR(384)` HNSW cosine index with `ENABLE` + `FORCE ROW LEVEL SECURITY` for `pgate_reader`.
- `sent_emails` & `tickets`: mock enterprise sinks keyed by `session_id` for deterministic state-diff evaluation.
- `audit_events`: append-only table (`REVOKE UPDATE, DELETE, TRUNCATE` from `pgate_reader`) with `prev_hash` and `entry_hash`.

## Architecture Decision Records (ADRs)

- **ADR-01 (PostgreSQL + pgvector over external vector DB):** Eliminates ACL drift between relational metadata and vector search; RLS executes inside the SQL engine, and `pgvector >= 0.8.0` `hnsw.iterative_scan` prevents recall collapse under selective filters.
- **ADR-02 (AWS Cedar via `cedarpy` over OPA/Rego):** In-process Rust evaluation (~0.3 ms), explicit `forbid`-overrides-`permit` semantics, and zero extra sidecar container.
- **ADR-03 (Lazy persistent connections in enforcer/audit):** Eliminated per-call TCP/SCRAM handshake overhead, cutting p95 Layer 2+3 overhead from ~65 ms to 38–50 ms while preserving transaction-scoped `audit_events` locking.
- **ADR-04 (Deterministic state-diff scoring over LLM-as-a-judge):** Benchmarks grade exact database mutations and canary markers for 100% repeatability.