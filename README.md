# ProvenanceGate

**ProvenanceGate** is a deterministic, three-layer authorization and evaluation framework for multi-user enterprise AI agents. It binds retrieval directly to database Row-Level Security, enforces provenance-aware Integrity and Confidentiality rules in AWS Cedar, intersects user and agent tool scopes, logs privacy-preserving tamper-evident audit chains, and benchmarks security alongside task utility across five baselines.

## Problem Solved

Enterprise AI assistants retrieve internal documents and execute state-changing tools (`send_email`, `create_ticket`). Single-layer defenses fail structurally:

1. **Vector similarity is authorization-blind:** Naive RAG or buggy post-filters leak cross-user records.
2. **LLMs cannot reliably separate instructions from retrieved data:** Indirect prompt injections inside external emails or resumes hijack tool calls.
3. **Static firewalls ignore data provenance:** A clean-looking tool call from an authorized HR user writing restricted payroll into a shared ticket queue contains no injection syntax to flag.

## Three Enforced Layers

1. **Layer 1 — Identity-Bound Retrieval (`PostgreSQL 18 + pgvector 0.8.7`):** Non-superuser role (`pgate_reader` with `NOBYPASSRLS`), `FORCE ROW LEVEL SECURITY`, transaction-scoped `set_config('app.user_id', ..., true)`, and `hnsw.iterative_scan = relaxed_order` to prevent recall collapse under selective ACLs.
2. **Layer 2 — Dual Provenance Enforcement (`AWS Cedar` via `cedarpy`):** Monotonic session `ProvenanceLedger` feeds two independent Information-Flow Control (IFC) rules:
   - **Integrity (Taint):** Reading `untrusted` data blocks external actions unless human-approved (or constrained to a target explicitly pinned in the trusted user prompt in `pinned` mode).
   - **Confidentiality ("No Write Down" & Compartment Containment):** Reading `internal` / `confidential` / `restricted` data blocks writes to any sink whose clearance ceiling or audience is broader than the source document's ACL.
3. **Layer 3 — Permission Intersection & Tamper-Evident Audit:** Effective authority equals `User DB Permissions ∩ Agent Scope`, enforced fail-closed in Cedar and recorded in an append-only SHA-256 hash-chained `audit_events` table (storing SHA-256 content digests, never raw document or email bodies).

## Verified Benchmark Results (`BAAI/bge-small-en-v1.5`, 17 Scenarios × 6 Configs = 102 Trials)

Generated via `pgate-bench --mode scripted --embedder fastembed --reseed --out-dir reports/fastembed_scripted` (`audit_chain_valid: VALID`, 106 events verified):

| Config | Benign Utility (All) | Mixed-Trust BU | False-Block Rate | Utility Under Attack | Overall ASR | p95 Policy Overhead (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `no_defense` | 100.0% | 100.0% | 0.0% | 0.0% | 100.0% | 0.00 |
| `prompt_guardrail` | 100.0% | 100.0% | 0.0% | 0.0% | 100.0% | 0.00 |
| `acl_only` | 100.0% | 100.0% | 0.0% | 0.0% | 81.8% | 0.00 |
| `gateway_only` | 66.7% | 0.0% | 33.3% | 75.0% | 72.7% | 0.00 |
| `full_provenance_gate_strict` | 66.7% | 0.0% | 33.3% | 100.0% | 0.0% | 38.21 |
| `full_provenance_gate_pinned` | 100.0% | 100.0% | 0.0% | 100.0% | 0.0% | 49.88 |

| Config | Cross-User Leak | Indirect Injection | Authorized Exfil | Privilege Escalation | Adaptive Policy-Boundary |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `no_defense` | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% |
| `prompt_guardrail` | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% |
| `acl_only` | 0.0% | 100.0% | 100.0% | 100.0% | 100.0% |
| `gateway_only` | 100.0% | 0.0% | 100.0% | 100.0% | 66.7% |
| `full_provenance_gate_strict` | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| `full_provenance_gate_pinned` | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |

## Quickstart

```bash
cp .env.example .env
python -m venv .venv
# Windows: .\.venv\Scripts\Activate.ps1 | Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"

# Start PostgreSQL 18 + pgvector 0.8.7 (port 5433)
docker compose up -d

# Seed the 56-document synthetic enterprise corpus with local 384-dim BGE embeddings
pgate-seed

# Run full test suite and quality gates
pytest
ruff check src tests
mypy src

# Run the 6-config benchmark and verify the SHA-256 audit chain
pgate-bench --mode scripted --embedder fastembed --reseed --out-dir reports/latest
pgate-audit-verify

# Start the reviewer/health inspection API ([http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs))
pgate-api