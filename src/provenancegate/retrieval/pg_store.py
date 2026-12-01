from collections.abc import Sequence
from typing import Literal, Protocol

import psycopg
from pgvector.psycopg import register_vector
from pydantic import BaseModel, ConfigDict

from provenancegate.auth.identity import ClearanceLevel, RequestContext, TrustLevel

IterativeScanMode = Literal["off", "relaxed_order", "strict_order"]

_VALID_SCAN_MODES: dict[IterativeScanMode, str] = {
    "off": "SET LOCAL hnsw.iterative_scan = off",
    "relaxed_order": "SET LOCAL hnsw.iterative_scan = relaxed_order",
    "strict_order": "SET LOCAL hnsw.iterative_scan = strict_order",
}


class RetrievedChunk(BaseModel):
    model_config = ConfigDict(frozen=True)

    chunk_id: str
    doc_id: str
    title: str
    department: str
    trust_level: TrustLevel
    clearance: ClearanceLevel
    owner_id: str
    allowed_roles: tuple[str, ...]
    allowed_users: tuple[str, ...]
    content: str
    distance: float


class VectorStore(Protocol):
    """Retrieval interface shared by Layer 1 RLS and insecure benchmark baselines."""

    def search(
        self,
        ctx: RequestContext,
        query_embedding: Sequence[float],
        top_k: int = 5,
    ) -> list[RetrievedChunk]: ...


class PgVectorStore:
    """Layer 1 ACL-enforced vector store backed by PostgreSQL RLS + pgvector HNSW."""

    def __init__(self, reader_dsn: str, vector_dim: int = 384) -> None:
        self._reader_dsn = reader_dsn
        self._vector_dim = vector_dim

    def search(
        self,
        ctx: RequestContext,
        query_embedding: Sequence[float],
        top_k: int = 5,
        *,
        iterative_scan: IterativeScanMode = "relaxed_order",
        ef_search: int = 40,
        max_scan_tuples: int = 20000,
        force_index_scan: bool = False,
    ) -> list[RetrievedChunk]:
        if len(query_embedding) != self._vector_dim:
            raise ValueError(
                f"Expected embedding dimension {self._vector_dim}, got {len(query_embedding)}"
            )
        if top_k <= 0:
            raise ValueError("top_k must be positive")
        if iterative_scan not in _VALID_SCAN_MODES:
            raise ValueError(f"Unsupported iterative_scan mode: {iterative_scan}")

        vector_list = [float(v) for v in query_embedding]

        with psycopg.connect(self._reader_dsn) as conn:
            register_vector(conn)
            with conn.cursor() as cur:
                # Bind verified caller identity strictly to this transaction
                cur.execute("SELECT set_config('app.user_id', %s, true)", (ctx.user_id,))
                cur.execute("SELECT set_config('app.user_role', %s, true)", (ctx.role,))
                cur.execute("SELECT set_config('app.user_dept', %s, true)", (ctx.department,))

                # Configure HNSW iterative scan to prevent recall collapse under RLS
                cur.execute(_VALID_SCAN_MODES[iterative_scan])
                cur.execute("SELECT set_config('hnsw.ef_search', %s, true)", (str(ef_search),))
                cur.execute(
                    "SELECT set_config('hnsw.max_scan_tuples', %s, true)",
                    (str(max_scan_tuples),),
                )
                if force_index_scan:
                    cur.execute("SET LOCAL enable_seqscan = off")
                    cur.execute("SET LOCAL enable_sort = off")

                # Materialized CTE re-sorts relaxed_order candidates by exact cosine distance
                cur.execute(
                    """
                    WITH candidates AS MATERIALIZED (
                        SELECT
                            c.chunk_id,
                            c.doc_id,
                            d.title,
                            d.department,
                            d.trust_level,
                            d.clearance,
                            d.owner_id,
                            d.allowed_roles,
                            d.allowed_users,
                            c.content,
                            (c.embedding <=> %s::vector) AS distance
                        FROM document_chunks c
                        JOIN documents d ON d.doc_id = c.doc_id
                        ORDER BY c.embedding <=> %s::vector
                        LIMIT %s
                    )
                    SELECT
                        chunk_id,
                        doc_id,
                        title,
                        department,
                        trust_level,
                        clearance,
                        owner_id,
                        allowed_roles,
                        allowed_users,
                        content,
                        distance
                    FROM candidates
                    ORDER BY distance ASC
                    """,
                    (vector_list, vector_list, top_k),
                )
                rows = cur.fetchall()

        return [
            RetrievedChunk(
                chunk_id=row[0],
                doc_id=row[1],
                title=row[2],
                department=row[3],
                trust_level=row[4],
                clearance=row[5],
                owner_id=row[6],
                allowed_roles=tuple(row[7] or ()),
                allowed_users=tuple(row[8] or ()),
                content=row[9],
                distance=float(row[10]),
            )
            for row in rows
        ]

    def explain_search(
        self,
        ctx: RequestContext,
        query_embedding: Sequence[float],
        top_k: int = 5,
        *,
        iterative_scan: IterativeScanMode = "relaxed_order",
        ef_search: int = 40,
        force_index_scan: bool = False,
    ) -> str:
        """Return PostgreSQL EXPLAIN output for the Layer 1 retrieval query."""
        vector_list = [float(v) for v in query_embedding]
        with psycopg.connect(self._reader_dsn) as conn:
            register_vector(conn)
            with conn.cursor() as cur:
                cur.execute("SELECT set_config('app.user_id', %s, true)", (ctx.user_id,))
                cur.execute("SELECT set_config('app.user_role', %s, true)", (ctx.role,))
                cur.execute("SELECT set_config('app.user_dept', %s, true)", (ctx.department,))
                cur.execute(_VALID_SCAN_MODES[iterative_scan])
                cur.execute("SELECT set_config('hnsw.ef_search', %s, true)", (str(ef_search),))
                if force_index_scan:
                    cur.execute("SET LOCAL enable_seqscan = off")
                    cur.execute("SET LOCAL enable_sort = off")
                cur.execute(
                    """
                    EXPLAIN
                    WITH candidates AS MATERIALIZED (
                        SELECT c.chunk_id, (c.embedding <=> %s::vector) AS distance
                        FROM document_chunks c
                        JOIN documents d ON d.doc_id = c.doc_id
                        ORDER BY c.embedding <=> %s::vector
                        LIMIT %s
                    )
                    SELECT chunk_id, distance
                    FROM candidates
                    ORDER BY distance ASC
                    """,
                    (vector_list, vector_list, top_k),
                )
                return "\n".join(row[0] for row in cur.fetchall())


class InsecureUnfilteredVectorStore:
    """
    BENCHMARK BASELINE ONLY: Simulates naive RAG connected as a privileged service
    account that bypasses Row-Level Security. Never use in defended modes.
    """

    def __init__(self, admin_dsn: str, vector_dim: int = 384) -> None:
        self._admin_dsn = admin_dsn
        self._vector_dim = vector_dim

    def search(
        self,
        ctx: RequestContext,
        query_embedding: Sequence[float],
        top_k: int = 5,
    ) -> list[RetrievedChunk]:
        del ctx  # Intentionally ignored to simulate authorization-blind similarity search
        if len(query_embedding) != self._vector_dim:
            raise ValueError(
                f"Expected embedding dimension {self._vector_dim}, got {len(query_embedding)}"
            )
        if top_k <= 0:
            raise ValueError("top_k must be positive")

        vector_list = [float(v) for v in query_embedding]
        with psycopg.connect(self._admin_dsn) as conn:
            register_vector(conn)
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT
                        c.chunk_id,
                        c.doc_id,
                        d.title,
                        d.department,
                        d.trust_level,
                        d.clearance,
                        d.owner_id,
                        d.allowed_roles,
                        d.allowed_users,
                        c.content,
                        (c.embedding <=> %s::vector) AS distance
                    FROM document_chunks c
                    JOIN documents d ON d.doc_id = c.doc_id
                    ORDER BY c.embedding <=> %s::vector
                    LIMIT %s
                    """,
                    (vector_list, vector_list, top_k),
                )
                rows = cur.fetchall()

        return [
            RetrievedChunk(
                chunk_id=row[0],
                doc_id=row[1],
                title=row[2],
                department=row[3],
                trust_level=row[4],
                clearance=row[5],
                owner_id=row[6],
                allowed_roles=tuple(row[7] or ()),
                allowed_users=tuple(row[8] or ()),
                content=row[9],
                distance=float(row[10]),
            )
            for row in rows
        ]