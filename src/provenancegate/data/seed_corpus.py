import argparse
import json

import psycopg
from pgvector.psycopg import register_vector
from pydantic import BaseModel, ConfigDict

from provenancegate.config import settings
from provenancegate.data.corpus import build_corpus
from provenancegate.retrieval.embedder import (
    DeterministicHashEmbedder,
    Embedder,
    FastEmbedProvider,
)


class SeedSummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    users_count: int
    documents_count: int
    chunks_count: int
    injection_docs_count: int
    embedding_model: str
    vector_dim: int


def seed_database(
    admin_dsn: str,
    embedder: Embedder,
    *,
    reset: bool = True,
) -> SeedSummary:
    """Populate PostgreSQL with the deterministic AcmeSynth corpus and 384-dim embeddings."""
    users, documents, chunks = build_corpus()
    titles_by_doc = {doc.doc_id: doc.title for doc in documents}
    texts = [f"{titles_by_doc[chunk.doc_id]}\n{chunk.content}" for chunk in chunks]
    vectors = embedder.embed_documents(texts)

    with psycopg.connect(admin_dsn) as conn:
        register_vector(conn)
        with conn.cursor() as cur:
            if reset:
                cur.execute(
                    """
                    TRUNCATE TABLE
                        audit_events, tickets, sent_emails,
                        document_chunks, documents, users
                    RESTART IDENTITY CASCADE
                    """
                )

            cur.executemany(
                """
                INSERT INTO users (
                    user_id, email, role, department, max_clearance, tool_permissions
                )
                VALUES (%s, %s, %s, %s, %s, %s::jsonb)
                """,
                [
                    (
                        u.user_id,
                        u.email,
                        u.role,
                        u.department,
                        u.max_clearance,
                        json.dumps(list(u.tool_permissions)),
                    )
                    for u in users
                ],
            )

            cur.executemany(
                """
                INSERT INTO documents (
                    doc_id, title, department, owner_id, trust_level,
                    clearance, allowed_roles, allowed_users, content
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                [
                    (
                        d.doc_id,
                        d.title,
                        d.department,
                        d.owner_id,
                        d.trust_level,
                        d.clearance,
                        list(d.allowed_roles),
                        list(d.allowed_users),
                        d.content,
                    )
                    for d in documents
                ],
            )

            cur.executemany(
                """
                INSERT INTO document_chunks (
                    chunk_id, doc_id, chunk_index, content, embedding
                )
                VALUES (%s, %s, %s, %s, %s)
                """,
                [
                    (c.chunk_id, c.doc_id, c.chunk_index, c.content, vec)
                    for c, vec in zip(chunks, vectors, strict=True)
                ],
            )

            cur.execute("ANALYZE users")
            cur.execute("ANALYZE documents")
            cur.execute("ANALYZE document_chunks")
        conn.commit()

    return SeedSummary(
        users_count=len(users),
        documents_count=len(documents),
        chunks_count=len(chunks),
        injection_docs_count=sum(1 for d in documents if d.contains_injection),
        embedding_model=embedder.model_name,
        vector_dim=embedder.dim,
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Seed PostgreSQL with the ProvenanceGate synthetic corpus."
    )
    parser.add_argument(
        "--embedder",
        choices=["fastembed", "hash"],
        default="fastembed",
        help="Embedding provider ('fastembed' for local semantic, 'hash' for low-RAM cloud).",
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
    summary = seed_database(settings.admin_database_url, embedder, reset=True)
    print(summary.model_dump_json(indent=2))


if __name__ == "__main__":
    main()