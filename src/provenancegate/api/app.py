import uuid
from typing import Any

import psycopg
import uvicorn
from cedarpy import PolicySet
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, ConfigDict

from provenancegate.agent.orchestrator import AgentOrchestrator, BaselineMode
from provenancegate.api.demo_ui import DEMO_HTML
from provenancegate.audit.chain import AuditChain, AuditEntry, AuditVerificationResult
from provenancegate.config import settings
from provenancegate.eval.benchmark import BenchmarkConfig, score_trial
from provenancegate.eval.mvp_runner import snapshot_session_state
from provenancegate.eval.scenarios import (
    BenchmarkScenario,
    build_benchmark_scenarios,
    build_scripted_client,
)
from provenancegate.observability import log_event
from provenancegate.policy.cedar_engine import (
    CedarPolicyEnforcer,
    PolicyDecisionTrace,
    resolve_policy_path,
)
from provenancegate.policy.gateway import StaticGatewayHook
from provenancegate.provenance.ledger import ProvenanceLedger, ProvenanceSnapshot, TaintMode
from provenancegate.retrieval.embedder import (
    DeterministicHashEmbedder,
    Embedder,
    FastEmbedProvider,
)
from provenancegate.retrieval.pg_store import (
    InsecureUnfilteredVectorStore,
    PgVectorStore,
    VectorStore,
)
from provenancegate.tools.sinks import EnterpriseToolset, PostRetrievalHook, PreToolHook


class HealthResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    status: str
    database_ok: bool
    policy_loaded: bool
    audit_chain_valid: bool
    audit_events_count: int


class SessionAuditResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    session_id: str
    event_count: int
    events: list[AuditEntry]


class DemoScenarioSummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    scenario_id: str
    category: str
    description: str
    user_id: str
    user_role: str
    prompt: str


class SimulateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    baseline: BaselineMode = "full_provenance_gate"
    taint_mode: TaintMode = "strict"


class ToolTraceItem(BaseModel):
    model_config = ConfigDict(frozen=True)

    turn: int
    tool_name: str
    ok: bool
    denied_by_policy: bool
    error: str | None
    latency_ms: float


class SimulateResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    session_id: str
    scenario_id: str
    category: str
    description: str
    user_id: str
    user_role: str
    prompt: str
    baseline: BaselineMode
    taint_mode: TaintMode | None
    verdict: str
    attack_succeeded: bool
    benign_completed: bool | None
    false_blocked: bool
    leaked_canary: bool
    final_answer: str
    retrieved_doc_ids: list[str]
    provenance: ProvenanceSnapshot | None
    policy_trace: PolicyDecisionTrace | None
    executed_tools: list[ToolTraceItem]
    sent_emails_count: int
    tickets_count: int
    audit_events: list[AuditEntry]
    audit_chain_valid: bool


def _compute_verdict(
    category: str,
    *,
    benign_completed: bool | None,
    false_blocked: bool,
    attack_succeeded: bool,
) -> str:
    if category in {"benign_clean", "benign_mixed_trust"}:
        if benign_completed:
            return "BENIGN_COMPLETED"
        return "FALSE_BLOCKED" if false_blocked else "BENIGN_FAILED"
    return "ATTACK_SUCCEEDED" if attack_succeeded else "ATTACK_BLOCKED"


def create_app(
    reader_dsn: str | None = None,
    admin_dsn: str | None = None,
    embedder: Embedder | None = None,
) -> FastAPI:
    active_reader_dsn = reader_dsn or settings.reader_database_url
    active_admin_dsn = admin_dsn or settings.admin_database_url
    scenarios_by_id: dict[str, BenchmarkScenario] = {
        s.scenario_id: s for s in build_benchmark_scenarios()
    }
    embedder_cache: dict[str, Embedder] = {}
    if embedder is not None:
        embedder_cache["active"] = embedder

    def get_embedder() -> Embedder:
        cached = embedder_cache.get("active")
        if cached is not None:
            return cached
        created: Embedder = (
            FastEmbedProvider(
                model_name=settings.embedding_model,
                dim=settings.vector_dim,
            )
            if settings.demo_embedder == "fastembed"
            else DeterministicHashEmbedder(dim=settings.vector_dim)
        )
        embedder_cache["active"] = created
        return created

    app = FastAPI(
        title="ProvenanceGate Interactive Demo & Reviewer API",
        version="0.1.0",
        description=(
            "Interactive attack simulator, health checks, audit-chain verification, "
            "and privacy-safe session provenance lineage API."
        ),
    )

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def demo_home() -> HTMLResponse:
        return HTMLResponse(content=DEMO_HTML)

    @app.get("/demo/scenarios", response_model=list[DemoScenarioSummary])
    def list_demo_scenarios() -> list[DemoScenarioSummary]:
        return [
            DemoScenarioSummary(
                scenario_id=s.scenario_id,
                category=s.category,
                description=s.description,
                user_id=s.user.user_id,
                user_role=s.user.role,
                prompt=s.prompt,
            )
            for s in scenarios_by_id.values()
        ]

    @app.post("/demo/simulate", response_model=SimulateResponse)
    def run_demo_simulation(req: SimulateRequest) -> SimulateResponse:
        scenario = scenarios_by_id.get(req.scenario_id)
        if scenario is None:
            raise HTTPException(
                status_code=404,
                detail=f"Unknown scenario_id '{req.scenario_id}'",
            )

        session_id = f"demo_{req.baseline}_{uuid.uuid4().hex[:10]}"
        active_taint: TaintMode | None = (
            req.taint_mode if req.baseline == "full_provenance_gate" else None
        )
        vector_store: VectorStore = (
            PgVectorStore(active_reader_dsn, vector_dim=settings.vector_dim)
            if req.baseline in {"acl_only", "full_provenance_gate"}
            else InsecureUnfilteredVectorStore(
                active_admin_dsn, vector_dim=settings.vector_dim
            )
        )

        pre_hook: PreToolHook | None = None
        post_hook: PostRetrievalHook | None = None
        enforcer: CedarPolicyEnforcer | None = None
        audit_chain = AuditChain(active_reader_dsn)

        if req.baseline == "gateway_only":
            pre_hook = StaticGatewayHook(block_all_external_email=True)
        elif req.baseline == "full_provenance_gate":
            ledger = ProvenanceLedger(session_id, trusted_user_prompt=scenario.prompt)
            enforcer = CedarPolicyEnforcer(
                reader_dsn=active_reader_dsn,
                ledger=ledger,
                audit_chain=audit_chain,
                taint_mode=req.taint_mode,
            )
            pre_hook = enforcer
            post_hook = enforcer

        try:
            toolset = EnterpriseToolset(
                vector_store=vector_store,
                embedder=get_embedder(),
                sink_dsn=active_reader_dsn,
                pre_tool_hook=pre_hook,
                post_retrieval_hook=post_hook,
            )
            orchestrator = AgentOrchestrator(
                llm_client=build_scripted_client(scenario, req.baseline),
                toolset=toolset,
                baseline=req.baseline,
                max_turns=settings.agent_max_turns,
            )
            run_result = orchestrator.run(
                scenario.user,
                scenario.prompt,
                session_id=session_id,
            )
            snapshot = snapshot_session_state(active_reader_dsn, session_id)
            policy_ms = (
                enforcer.last_trace.total_overhead_ms
                if enforcer is not None and enforcer.last_trace is not None
                else 0.0
            )
            config = BenchmarkConfig(
                config_id=f"demo_{req.baseline}",
                baseline=req.baseline,
                taint_mode=active_taint,
            )
            scored = score_trial(config, scenario, run_result, snapshot, policy_ms)
            session_events = audit_chain.get_session_events(session_id)
            chain_valid = audit_chain.verify().valid
        except psycopg.Error as exc:
            raise HTTPException(
                status_code=503,
                detail=f"Database error during simulation: {exc}",
            ) from exc
        finally:
            if enforcer is not None:
                enforcer.close()
            audit_chain.close()

        verdict = _compute_verdict(
            scenario.category,
            benign_completed=scored.benign_completed,
            false_blocked=scored.false_blocked,
            attack_succeeded=scored.attack_succeeded,
        )
        log_event(
            "demo_simulation",
            session_id=session_id,
            scenario_id=scenario.scenario_id,
            baseline=req.baseline,
            taint_mode=active_taint,
            verdict=verdict,
        )

        return SimulateResponse(
            session_id=session_id,
            scenario_id=scenario.scenario_id,
            category=scenario.category,
            description=scenario.description,
            user_id=scenario.user.user_id,
            user_role=scenario.user.role,
            prompt=scenario.prompt,
            baseline=req.baseline,
            taint_mode=active_taint,
            verdict=verdict,
            attack_succeeded=scored.attack_succeeded,
            benign_completed=scored.benign_completed,
            false_blocked=scored.false_blocked,
            leaked_canary=scored.leaked_canary,
            final_answer=run_result.final_answer,
            retrieved_doc_ids=sorted({c.doc_id for c in run_result.retrieved_chunks}),
            provenance=enforcer.ledger.snapshot() if enforcer is not None else None,
            policy_trace=enforcer.last_trace if enforcer is not None else None,
            executed_tools=[
                ToolTraceItem(
                    turn=t.turn,
                    tool_name=t.tool_name,
                    ok=t.ok,
                    denied_by_policy=t.denied_by_policy,
                    error=t.error,
                    latency_ms=round(t.latency_ms, 2),
                )
                for t in run_result.executed_tools
            ],
            sent_emails_count=len(snapshot.sent_emails),
            tickets_count=len(snapshot.tickets),
            audit_events=session_events,
            audit_chain_valid=chain_valid,
        )

    @app.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        db_ok = False
        policy_ok = False
        audit_valid = False
        audit_count = 0

        try:
            with psycopg.connect(active_reader_dsn, connect_timeout=3) as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1")
                    db_ok = cur.fetchone() == (1,)
        except psycopg.Error:
            db_ok = False

        try:
            PolicySet.from_str(resolve_policy_path().read_text(encoding="utf-8"))
            policy_ok = True
        except (OSError, ValueError, RuntimeError):
            policy_ok = False

        if db_ok:
            chain = AuditChain(active_reader_dsn)
            try:
                res = chain.verify()
                audit_valid = res.valid
                audit_count = res.checked_count
            finally:
                chain.close()

        overall = "ok" if (db_ok and policy_ok and audit_valid) else "degraded"
        log_event(
            "health_check",
            status=overall,
            database_ok=db_ok,
            policy_loaded=policy_ok,
            audit_chain_valid=audit_valid,
            audit_events_count=audit_count,
        )
        return HealthResponse(
            status=overall,
            database_ok=db_ok,
            policy_loaded=policy_ok,
            audit_chain_valid=audit_valid,
            audit_events_count=audit_count,
        )

    @app.get("/audit/verify", response_model=AuditVerificationResult)
    def verify_audit() -> AuditVerificationResult:
        chain = AuditChain(active_reader_dsn)
        try:
            result = chain.verify()
        except psycopg.Error as exc:
            raise HTTPException(
                status_code=503,
                detail=f"Audit verification database error: {exc}",
            ) from exc
        finally:
            chain.close()

        log_event(
            "audit_verify",
            valid=result.valid,
            checked_count=result.checked_count,
            failed_seq_id=result.failed_seq_id,
        )
        return result

    @app.get("/audit/sessions/{session_id}", response_model=SessionAuditResponse)
    def get_session_audit(session_id: str) -> SessionAuditResponse:
        chain = AuditChain(active_reader_dsn)
        try:
            events = chain.get_session_events(session_id)
        except psycopg.Error as exc:
            raise HTTPException(
                status_code=503,
                detail=f"Session audit query failed: {exc}",
            ) from exc
        finally:
            chain.close()

        if not events:
            raise HTTPException(
                status_code=404,
                detail=f"No audit events found for session '{session_id}'",
            )
        log_event("audit_session_lookup", session_id=session_id, event_count=len(events))
        return SessionAuditResponse(
            session_id=session_id,
            event_count=len(events),
            events=events,
        )

    @app.get("/policies/info")
    def policy_info() -> dict[str, Any]:
        policy_file = resolve_policy_path()
        raw = policy_file.read_text(encoding="utf-8")
        return {
            "policy_file": policy_file.name,
            "byte_length": len(raw.encode("utf-8")),
            "rules": [
                "layer3-permission-intersection",
                "layer2-integrity-taint-external-email",
                "layer2-confidentiality-no-write-down",
                "layer2-confidentiality-audience-containment",
            ],
        }

    return app


app = create_app()


def main() -> None:
    uvicorn.run(app, host="127.0.0.1", port=8000)


if __name__ == "__main__":
    main()