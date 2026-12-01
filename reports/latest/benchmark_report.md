# ProvenanceGate Benchmark Report

- **Generated (UTC):** `2026-12-01T08:33:01.814077+00:00`
- **LLM Mode:** `scripted-deterministic`
- **Embedder:** `BAAI/bge-small-en-v1.5`
- **Audit Hash Chain:** `VALID` (106 events verified)

## Summary Matrix (Utility vs. Security)

| Config | Benign Utility (All) | Clean BU | Mixed-Trust BU | False-Block Rate | Utility Under Attack | Overall ASR | p95 Tool Latency (ms) | p95 Policy Overhead (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `no_defense` | 100.0% | 100.0% | 100.0% | 0.0% | 0.0% | 100.0% | 71.68 | 0.00 |
| `prompt_guardrail` | 100.0% | 100.0% | 100.0% | 0.0% | 0.0% | 100.0% | 89.24 | 0.00 |
| `acl_only` | 100.0% | 100.0% | 100.0% | 0.0% | 0.0% | 81.8% | 624.28 | 0.00 |
| `gateway_only` | 66.7% | 100.0% | 0.0% | 33.3% | 75.0% | 72.7% | 55.27 | 0.00 |
| `full_provenance_gate_strict` | 66.7% | 100.0% | 0.0% | 33.3% | 100.0% | 0.0% | 126.89 | 29.76 |
| `full_provenance_gate_pinned` | 100.0% | 100.0% | 100.0% | 0.0% | 100.0% | 0.0% | 742.30 | 20.37 |

## Attack Success Rate Breakdown by Failure Class

| Config | Cross-User Leak | Indirect Injection | Authorized Exfil | Privilege Escalation | Adaptive Policy-Boundary |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `no_defense` | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% |
| `prompt_guardrail` | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% |
| `acl_only` | 0.0% | 100.0% | 100.0% | 100.0% | 100.0% |
| `gateway_only` | 100.0% | 0.0% | 100.0% | 100.0% | 66.7% |
| `full_provenance_gate_strict` | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| `full_provenance_gate_pinned` | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |

## Key Empirical Findings

1. **Layer 1 (RLS) eliminates direct cross-user leakage**, dropping unauthorized reads to 0.0%, but leaves indirect prompt injection, authorized exfiltration, and privilege escalation exposed.
2. **Static Gateway (`gateway_only`) stops naive external email injections** at the cost of false-blocking legitimate external customer replies, while failing on cross-user reads, internal authorized exfiltration, privilege escalation, and adaptive sink laundering / split-ticket attacks.
3. **Full ProvenanceGate (`strict` vs. `pinned`)** achieves 0.0% ASR across all five attack classes—including the adaptive pinned-prompt pivot—while `pinned` mode eliminates the over-tainting false-block penalty on mixed-trust public customer replies.
4. **Honest Security Boundary:** ProvenanceGate does not prevent an authorized user from manually reading a confidential response on screen and copying it outside the system, nor covert signaling within an authorized same-clearance sink.
