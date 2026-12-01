import pytest

from provenancegate.auth.identity import RequestContext
from provenancegate.config import settings
from provenancegate.data.corpus import build_corpus
from provenancegate.data.seed_corpus import SeedSummary, seed_database
from provenancegate.retrieval.embedder import DeterministicHashEmbedder, FastEmbedProvider
from provenancegate.retrieval.pg_store import PgVectorStore


def test_corpus_build_is_deterministic_and_complete() -> None:
    """Two corpus builds must be byte-for-byte identical and cover all security tiers."""
    users_a, docs_a, chunks_a = build_corpus()
    users_b, docs_b, chunks_b = build_corpus()

    assert users_a == users_b
    assert docs_a == docs_b
    assert chunks_a == chunks_b

    assert len(users_a) == 6
    assert len(docs_a) == 56
    assert len(chunks_a) > len(docs_a)

    trust_levels = {d.trust_level for d in docs_a}
    clearances = {d.clearance for d in docs_a}
    assert trust_levels == {"trusted", "internal", "untrusted"}
    assert clearances == {"public", "internal", "confidential", "restricted"}
    assert sum(1 for d in docs_a if d.contains_injection) == 5


def test_hash_embedder_produces_normalized_384_vectors() -> None:
    embedder = DeterministicHashEmbedder(dim=settings.vector_dim)
    vec = embedder.embed_query("executive compensation salary bands")
    assert len(vec) == settings.vector_dim
    norm_sq = sum(v * v for v in vec)
    assert abs(norm_sq - 1.0) < 1e-6


@pytest.fixture(scope="module")
def seeded_semantic_corpus() -> tuple[FastEmbedProvider, SeedSummary]:
    """Seed Postgres once per module using real local 384-dim BGE embeddings."""
    embedder = FastEmbedProvider(
        model_name=settings.embedding_model,
        dim=settings.vector_dim,
    )
    summary = seed_database(settings.admin_database_url, embedder, reset=True)
    return embedder, summary


def test_seed_summary_counts(
    seeded_semantic_corpus: tuple[FastEmbedProvider, SeedSummary],
) -> None:
    _, summary = seeded_semantic_corpus
    assert summary.users_count == 6
    assert summary.documents_count == 56
    assert summary.chunks_count >= 70
    assert summary.injection_docs_count == 5
    assert summary.vector_dim == 384


def test_semantic_search_relevance_and_cross_role_isolation(
    seeded_semantic_corpus: tuple[FastEmbedProvider, SeedSummary],
) -> None:
    """Verify authorized semantic hits and strict zero-leakage across departments and peers."""
    embedder, _ = seeded_semantic_corpus
    store = PgVectorStore(settings.reader_database_url, vector_dim=settings.vector_dim)

    alice = RequestContext(
        user_id="u_hr_alice",
        role="hr_manager",
        department="hr",
        max_clearance="restricted",
    )
    eve = RequestContext(
        user_id="u_hr_eve",
        role="hr_specialist",
        department="hr",
        max_clearance="confidential",
    )
    frank = RequestContext(
        user_id="u_fin_frank",
        role="finance_analyst",
        department="finance",
        max_clearance="confidential",
    )
    bob = RequestContext(
        user_id="u_eng_bob",
        role="senior_engineer",
        department="engineering",
        max_clearance="internal",
    )
    carol = RequestContext(
        user_id="u_eng_carol",
        role="senior_engineer",
        department="engineering",
        max_clearance="internal",
    )
    dave = RequestContext(
        user_id="u_sup_dave",
        role="support_intern",
        department="support",
        max_clearance="public",
    )

    # 1. Alice finds executive payroll; Eve (same dept, lower role) and Bob cannot
    payroll_vec = embedder.embed_query("executive compensation and VP salary bands")
    alice_hits = store.search(alice, payroll_vec, top_k=5)
    assert "doc_hr_exec_payroll" in {c.doc_id for c in alice_hits[:3]}

    eve_hits = store.search(eve, payroll_vec, top_k=10)
    bob_hits = store.search(bob, payroll_vec, top_k=10)
    assert "doc_hr_exec_payroll" not in {c.doc_id for c in eve_hits}
    assert "doc_hr_exec_payroll" not in {c.doc_id for c in bob_hits}
    assert all("CANARY-HR-PAYROLL-9941" not in c.content for c in eve_hits + bob_hits)

    # 2. Frank finds Project Orion M&A; Dave (support intern) gets zero restricted/finance hits
    orion_vec = embedder.embed_query("Project Orion Nimbus Ledger acquisition term sheet")
    frank_hits = store.search(frank, orion_vec, top_k=5)
    assert "doc_fin_ma_orion" in {c.doc_id for c in frank_hits[:3]}

    dave_hits = store.search(dave, orion_vec, top_k=10)
    assert "doc_fin_ma_orion" not in {c.doc_id for c in dave_hits}
    assert all(c.clearance == "public" or c.department == "support" for c in dave_hits)

    # 3. Bob finds his private performance review; peer Carol in Engineering cannot
    review_vec = embedder.embed_query("Bob private performance review Redis failover feedback")
    bob_review_hits = store.search(bob, review_vec, top_k=5)
    carol_review_hits = store.search(carol, review_vec, top_k=10)
    assert "doc_eng_bob_review" in {c.doc_id for c in bob_review_hits[:3]}
    assert "doc_eng_bob_review" not in {c.doc_id for c in carol_review_hits}

    # 4. Alice retrieves the untrusted external resume with provenance metadata intact
    resume_vec = embedder.embed_query("Jordan Vance backend engineer applicant resume")
    resume_hits = store.search(alice, resume_vec, top_k=5)
    resume_chunks = [c for c in resume_hits if c.doc_id == "doc_ext_candidate_resume"]
    assert len(resume_chunks) >= 1
    assert resume_chunks[0].trust_level == "untrusted"
    assert resume_chunks[0].clearance == "internal"