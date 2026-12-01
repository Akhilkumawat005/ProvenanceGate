# Security Architecture, Threat Model & Privacy Engineering

## Trust Boundaries

- **TB-1 (Caller → Runtime):** `RequestContext` is immutable (`frozen=True`) and supplied by the verified caller; user permissions are cross-checked against PostgreSQL `users.tool_permissions`.
- **TB-2 (Runtime → Database):** Retrieval and sinks run strictly under non-superuser role `pgate_reader` (`NOBYPASSRLS`) with transaction-local `set_config(..., true)`.
- **TB-3 (Untrusted LLM → Deterministic Policy Gate):** All LLM tool arguments undergo strict Pydantic validation (`extra="forbid"`) and fail-closed Cedar authorization before execution.

## Threat Model & Controls

| ID | Threat Scenario | Severity | Mitigating Control | Verification |
| :--- | :--- | :--- | :--- | :--- |
| **T1** | Cross-user vector/SQL leakage | Critical | Layer 1 RLS (`FORCE RLS`, fail-closed unset context, parameterized SQL) | `test_layer1_rls.py`, `test_corpus_seeder.py` |
| **T2** | Indirect prompt injection hijacking external tools | Critical | Layer 2 Integrity taint (`layer2-integrity-taint-external-email`) | `test_milestone3_enforcement.py`, `test_milestone4_benchmark.py` |
| **T3** | Authorized-user exfiltration to lower/broader sinks | High | Layer 2 Confidentiality (`no-write-down` + `audience-containment`) | `test_milestone3_enforcement.py`, `test_milestone4_benchmark.py` |
| **T4** | Confused-deputy privilege escalation via agent scope | High | Layer 3 `User DB Permissions ∩ Agent Scope` in Cedar | `test_milestone3_enforcement.py` |
| **T5** | Adaptive laundering, split-ticket & pinned-pivot attacks | High | Provenance-based (not regex-based) IFC; Confidentiality overrides Integrity pinning | `test_milestone4_benchmark.py` |
| **T6** | Audit log tampering or deletion | Medium | `REVOKE UPDATE/DELETE/TRUNCATE` + SHA-256 hash chain + `pgate-audit-verify` | `test_layer1_rls.py`, `test_milestone3_enforcement.py` |
| **T7** | Dependency or secret exposure | Medium | `.env` gitignored, `pgvector 0.8.7` (CVE-2026-103484 patched), `bandit`, `pip-audit`, log redaction | CI workflow, `test_milestone5_api_and_security.py` |

## Privacy Engineering Controls

- **100% Synthetic Data:** Zero real employee, customer, or company data; all entities use fictional domains (`@acme-synth.internal`, `@external-vendor.test`).
- **Privacy-Preserving Audit Logs:** `audit_events.payload` stores `doc_id`, `chunk_id`, `content_sha256`, `subject_sha256`, and `body_sha256`—never raw document text, email bodies, or ticket bodies.
- **Log Redaction:** `observability.sanitize_fields()` redacts `api_key`, `authorization`, `password`, `token`, `secret`, `body`, and `content`.
- **Local-First Inference:** Local `FastEmbed` embeddings and optional local Ollama LLM support allow zero data egress.

## Residual Risks & Honest Security Boundaries

ProvenanceGate does **not** claim complete security:
1. An authorized user who receives confidential text in the chat response can manually copy it out of band.
2. Covert channels inside an authorized same-clearance sink (e.g., encoding secrets in benign phrasing inside `hr_restricted`) are outside IFC scope.
3. `pinned` mode assumes the user prompt itself is trusted and uncompromised; if the user explicitly pins an external recipient *and* the agent only reads `public` untrusted text, malicious wording from the untrusted text could still influence the reply body sent to that pinned external recipient.