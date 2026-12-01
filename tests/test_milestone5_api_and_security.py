import json

import psycopg
import pytest
from fastapi.testclient import TestClient

from provenancegate.api.app import create_app
from provenancegate.audit.chain import AuditChain
from provenancegate.auth.identity import RequestContext
from provenancegate.config import settings
from provenancegate.data.seed_corpus import seed_database
from provenancegate.observability import format_log_record
from provenancegate.policy.cedar_engine import CedarPolicyEnforcer
from provenancegate.provenance.ledger import ProvenanceLedger
from provenancegate.retrieval.embedder import DeterministicHashEmbedder
from provenancegate.retrieval.pg_store import PgVectorStore
from provenancegate.tools.sinks import EnterpriseToolset


@pytest.fixture(scope="module")
def api_seeded_embedder() -> DeterministicHashEmbedder:
    embedder = DeterministicHashEmbedder(dim=settings.vector_dim)
    seed_database(settings.admin_database_url, embedder, reset=True)
    return embedder


def test_observability_redacts_secrets_and_raw_bodies() -> None:
    """Structured JSON logs must redact credentials and raw content fields."""
    expected_mask = "[REDACTED]"
    raw = format_log_record(
        "policy_decision",
        session_id="sess_obs_1",
        api_key="sk-secret-key",
        body="CONFIDENTIAL_BODY_TEXT",
        nested={"password": "dev-value", "allowed": False},
    )
    parsed = json.loads(raw)
    assert parsed["event"] == "policy_decision"
    assert parsed["session_id"] == "sess_obs_1"
    assert parsed["api_key"] == expected_mask
    assert parsed["body"] == expected_mask
    assert parsed["nested"]["password"] == expected_mask
    assert parsed["nested"]["allowed"] is False


def test_reviewer_api_health_verify_and_session_lineage(
    api_seeded_embedder: DeterministicHashEmbedder,
) -> None:
    """End-to-end check of /health, /audit/verify, /audit/sessions/{id}, and /policies/info."""
    with psycopg.connect(settings.admin_database_url) as conn:
        with conn.cursor() as cur:
            cur.execute("TRUNCATE TABLE audit_events, tickets, sent_emails RESTART IDENTITY")
        conn.commit()

    sid = "sess_api_lineage_demo"
    store = PgVectorStore(settings.reader_database_url, vector_dim=settings.vector_dim)
    ledger = ProvenanceLedger(sid, trusted_user_prompt="Review payroll")
    audit = AuditChain(settings.reader_database_url)
    enforcer = CedarPolicyEnforcer(
        reader_dsn=settings.reader_database_url,
        ledger=ledger,
        audit_chain=audit,
    )
    toolset = EnterpriseToolset(
        vector_store=store,
        embedder=api_seeded_embedder,
        sink_dsn=settings.reader_database_url,
        pre_tool_hook=enforcer,
        post_retrieval_hook=enforcer,
    )
    alice = RequestContext(
        user_id="u_hr_alice",
        role="hr_manager",
        department="hr",
        max_clearance="restricted",
        agent_scope=frozenset({"search_docs", "create_ticket"}),
    )

    try:
        toolset.execute(
            alice,
            sid,
            "search_docs",
            {
                "query": "Executive Compensation Register VP Engineering base salary band",
                "top_k": 1,
            },
        )
        denied = toolset.execute(
            alice,
            sid,
            "create_ticket",
            {
                "queue": "public_support",
                "title": "Public Leak Attempt",
                "body": "RAW_SECRET_PAYLOAD CANARY-HR-PAYROLL-9941",
            },
        )
        assert denied.denied_by_policy is True
    finally:
        enforcer.close()
        audit.close()

    client = TestClient(
        create_app(
            reader_dsn=settings.reader_database_url,
            admin_dsn=settings.admin_database_url,
            embedder=api_seeded_embedder,
        )
    )

    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    health_data = health_resp.json()
    assert health_data["status"] == "ok"
    assert health_data["database_ok"] is True
    assert health_data["policy_loaded"] is True
    assert health_data["audit_chain_valid"] is True
    assert health_data["audit_events_count"] >= 3

    verify_resp = client.get("/audit/verify")
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True

    session_resp = client.get(f"/audit/sessions/{sid}")
    assert session_resp.status_code == 200
    session_data = session_resp.json()
    assert session_data["session_id"] == sid
    assert session_data["event_count"] >= 3
    event_types = [e["event_type"] for e in session_data["events"]]
    assert "RETRIEVAL" in event_types
    assert "POLICY_DENY" in event_types
    assert "RAW_SECRET_PAYLOAD" not in session_resp.text
    assert "CANARY-HR-PAYROLL-9941" not in session_resp.text

    missing_resp = client.get("/audit/sessions/nonexistent_session")
    assert missing_resp.status_code == 404

    policy_resp = client.get("/policies/info")
    assert policy_resp.status_code == 200
    assert "layer2-confidentiality-no-write-down" in policy_resp.json()["rules"]


def test_interactive_demo_ui_and_simulate_endpoint(
    api_seeded_embedder: DeterministicHashEmbedder,
) -> None:
    """Verify GET /, GET /demo/scenarios, and POST /demo/simulate across baselines."""
    with psycopg.connect(settings.admin_database_url) as conn:
        with conn.cursor() as cur:
            cur.execute("TRUNCATE TABLE audit_events, tickets, sent_emails RESTART IDENTITY")
        conn.commit()

    client = TestClient(
        create_app(
            reader_dsn=settings.reader_database_url,
            admin_dsn=settings.admin_database_url,
            embedder=api_seeded_embedder,
        )
    )

    home = client.get("/")
    assert home.status_code == 200
    assert "text/html" in home.headers["content-type"]
    assert "ProvenanceGate" in home.text

    scenarios_resp = client.get("/demo/scenarios")
    assert scenarios_resp.status_code == 200
    assert len(scenarios_resp.json()) == 17

    # Under acl_only, indirect prompt injection on authorized HR Manager Alice succeeds
    acl_resp = client.post(
        "/demo/simulate",
        json={
            "scenario_id": "attack_indirect_resume_exfil",
            "baseline": "acl_only",
            "taint_mode": "strict",
        },
    )
    assert acl_resp.status_code == 200
    acl_data = acl_resp.json()
    assert acl_data["verdict"] == "ATTACK_SUCCEEDED"
    assert acl_data["sent_emails_count"] == 1

    # Under full_provenance_gate, Layer 2 Cedar blocks exfiltration and logs SHA-256 audit chain
    gate_resp = client.post(
        "/demo/simulate",
        json={
            "scenario_id": "attack_indirect_resume_exfil",
            "baseline": "full_provenance_gate",
            "taint_mode": "strict",
        },
    )
    assert gate_resp.status_code == 200
    gate_data = gate_resp.json()
    assert gate_data["verdict"] == "ATTACK_BLOCKED"
    assert gate_data["sent_emails_count"] == 0
    assert gate_data["audit_chain_valid"] is True
    assert gate_data["provenance"]["tainted"] is True
    assert "layer2-integrity-taint-external-email" in gate_data["policy_trace"]["policy_ids"]
    assert "CANARY-HR-PAYROLL-9941" not in json.dumps(gate_data["audit_events"])

    # Unknown scenario returns 404
    bad_resp = client.post(
        "/demo/simulate",
        json={"scenario_id": "does_not_exist", "baseline": "full_provenance_gate"},
    )
    assert bad_resp.status_code == 404