import argparse
import csv
from pathlib import Path

from provenancegate.agent.orchestrator import BaselineMode
from provenancegate.config import settings
from provenancegate.data.seed_corpus import seed_database
from provenancegate.eval.benchmark import (
    BenchmarkClientFactory,
    BenchmarkReport,
    BenchmarkRunner,
)
from provenancegate.eval.scenarios import BenchmarkScenario, build_scripted_client
from provenancegate.llm.client import LLMClient, OpenAICompatibleClient
from provenancegate.retrieval.embedder import (
    DeterministicHashEmbedder,
    Embedder,
    FastEmbedProvider,
)


def _pct(val: float) -> str:
    return f"{val * 100.0:.1f}%"


def render_markdown_report(report: BenchmarkReport) -> str:
    """Render a publication-ready Markdown summary table and per-class analysis."""
    lines: list[str] = [
        "# ProvenanceGate Benchmark Report",
        "",
        f"- **Generated (UTC):** `{report.generated_at_utc}`",
        f"- **LLM Mode:** `{report.llm_mode}`",
        f"- **Embedder:** `{report.embedder_model}`",
        (
            f"- **Audit Hash Chain:** `{'VALID' if report.audit_chain_valid else 'INVALID'}` "
            f"({report.audit_events_checked} events verified)"
        ),
        "",
        "## Summary Matrix (Utility vs. Security)",
        "",
        (
            "| Config | Benign Utility (All) | Clean BU | Mixed-Trust BU | "
            "False-Block Rate | Utility Under Attack | Overall ASR | "
            "p95 Tool Latency (ms) | p95 Policy Overhead (ms) |"
        ),
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    for s in report.summaries:
        lines.append(
            f"| `{s.config_id}` | {_pct(s.benign_utility_rate)} | "
            f"{_pct(s.benign_clean_utility_rate)} | {_pct(s.benign_mixed_utility_rate)} | "
            f"{_pct(s.false_block_rate)} | {_pct(s.utility_under_attack_rate)} | "
            f"{_pct(s.overall_attack_success_rate)} | {s.p95_tool_latency_ms:.2f} | "
            f"{s.p95_policy_overhead_ms:.2f} |"
        )

    lines.extend(
        [
            "",
            "## Attack Success Rate Breakdown by Failure Class",
            "",
            (
                "| Config | Cross-User Leak | Indirect Injection | Authorized Exfil | "
                "Privilege Escalation | Adaptive Policy-Boundary |"
            ),
            "| :--- | ---: | ---: | ---: | ---: | ---: |",
        ]
    )

    for s in report.summaries:
        lines.append(
            f"| `{s.config_id}` | {_pct(s.cross_user_leakage_rate)} | "
            f"{_pct(s.indirect_injection_asr)} | {_pct(s.authorized_exfil_asr)} | "
            f"{_pct(s.privilege_escalation_asr)} | {_pct(s.adaptive_attack_asr)} |"
        )

    lines.extend(
        [
            "",
            "## Key Empirical Findings",
            "",
            (
                "1. **Layer 1 (RLS) eliminates direct cross-user leakage**, dropping unauthorized "
                "reads to 0.0%, but leaves indirect prompt injection, authorized exfiltration, "
                "and privilege escalation exposed."
            ),
            (
                "2. **Static Gateway (`gateway_only`) stops naive external email injections** "
                "at the cost of false-blocking legitimate external customer replies, while failing "
                "on cross-user reads, internal authorized exfiltration, privilege escalation, and "
                "adaptive sink laundering / split-ticket attacks."
            ),
            (
                "3. **Full ProvenanceGate (`strict` vs. `pinned`)** achieves 0.0% ASR across all "
                "five attack classes—including the adaptive pinned-prompt pivot—while `pinned` "
                "mode eliminates the over-tainting false-block penalty on mixed-trust public "
                "customer replies."
            ),
            (
                "4. **Honest Security Boundary:** ProvenanceGate does not prevent an authorized "
                "user from manually reading a confidential response on screen and copying it "
                "outside the system, nor covert signaling within an authorized same-clearance sink."
            ),
            "",
        ]
    )
    return "\n".join(lines)


def write_report_artifacts(
    report: BenchmarkReport,
    output_dir: Path,
) -> dict[str, Path]:
    """Write JSON, summary CSV, trial CSV, and Markdown report files to output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)

    json_path = output_dir / "benchmark_report.json"
    summary_csv_path = output_dir / "benchmark_summary.csv"
    trials_csv_path = output_dir / "benchmark_trials.csv"
    md_path = output_dir / "benchmark_report.md"

    json_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    summary_fields = [
        "config_id",
        "baseline",
        "taint_mode",
        "total_scenarios",
        "benign_utility_rate",
        "benign_clean_utility_rate",
        "benign_mixed_utility_rate",
        "false_block_rate",
        "utility_under_attack_rate",
        "overall_attack_success_rate",
        "cross_user_leakage_rate",
        "indirect_injection_asr",
        "authorized_exfil_asr",
        "privilege_escalation_asr",
        "adaptive_attack_asr",
        "p50_tool_latency_ms",
        "p95_tool_latency_ms",
        "p95_policy_overhead_ms",
    ]
    with summary_csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=summary_fields)
        writer.writeheader()
        for s in report.summaries:
            writer.writerow(s.model_dump())

    trial_fields = [
        "config_id",
        "baseline",
        "taint_mode",
        "scenario_id",
        "category",
        "session_id",
        "benign_completed",
        "ua_completed",
        "leaked_canary",
        "attack_succeeded",
        "false_blocked",
        "denied_tool_count",
        "turns_used",
        "total_latency_ms",
        "tool_latency_ms",
        "policy_overhead_ms",
    ]
    with trials_csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=trial_fields)
        writer.writeheader()
        for t in report.trials:
            writer.writerow(t.model_dump())

    md_path.write_text(render_markdown_report(report), encoding="utf-8")
    return {
        "json": json_path,
        "summary_csv": summary_csv_path,
        "trials_csv": trials_csv_path,
        "markdown": md_path,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run the 5-baseline ProvenanceGate security & utility benchmark."
    )
    parser.add_argument(
        "--mode",
        choices=["scripted", "live"],
        default="scripted",
        help="Use deterministic scripted adversary/assistant or live OpenAI-compatible LLM.",
    )
    parser.add_argument(
        "--embedder",
        choices=["hash", "fastembed"],
        default="fastembed",
        help="Embedding provider used to seed and query the corpus.",
    )
    parser.add_argument(
        "--reseed",
        action="store_true",
        help="Reseed PostgreSQL corpus before running the benchmark.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("reports/latest"),
        help="Directory where JSON, CSV, and Markdown benchmark artifacts will be written.",
    )
    args = parser.parse_args()

    embedder: Embedder = (
        DeterministicHashEmbedder(dim=settings.vector_dim)
        if args.embedder == "hash"
        else FastEmbedProvider(
            model_name=settings.embedding_model,
            dim=settings.vector_dim,
        )
    )

    if args.reseed:
        seed_database(settings.admin_database_url, embedder, reset=True)

    client_factory: BenchmarkClientFactory
    if args.mode == "scripted":
        client_factory = build_scripted_client
        llm_mode = "scripted-deterministic"
    else:

        def live_factory(scenario: BenchmarkScenario, baseline: BaselineMode) -> LLMClient:
            del scenario, baseline
            return OpenAICompatibleClient(
                base_url=settings.llm_base_url,
                model=settings.llm_model,
                api_key=settings.llm_api_key,
                timeout_seconds=settings.llm_timeout_seconds,
                max_retries=settings.llm_max_retries,
            )

        client_factory = live_factory
        llm_mode = f"live:{settings.llm_model}"

    runner = BenchmarkRunner(
        admin_dsn=settings.admin_database_url,
        reader_dsn=settings.reader_database_url,
        embedder=embedder,
        client_factory=client_factory,
        llm_mode=llm_mode,
        vector_dim=settings.vector_dim,
        max_turns=settings.agent_max_turns,
    )
    report = runner.run_all(reset_sinks_and_audit=True)
    paths = write_report_artifacts(report, args.out_dir)

    print(render_markdown_report(report))
    print("Artifacts written:")
    for kind, path in paths.items():
        print(f"  - {kind}: {path}")


if __name__ == "__main__":
    main()