import hashlib
import json
import sys
from typing import Any

import psycopg
from pydantic import BaseModel, ConfigDict

from provenancegate.config import settings

GENESIS_HASH = "0" * 64
_AUDIT_CHAIN_LOCK_KEY = 884210


class AuditEntry(BaseModel):
    model_config = ConfigDict(frozen=True)

    seq_id: int
    session_id: str
    user_id: str
    event_type: str
    payload: dict[str, Any]
    prev_hash: str
    entry_hash: str


class AuditVerificationResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    valid: bool
    checked_count: int
    failed_seq_id: int | None = None
    reason: str = ""


def canonical_json(payload: dict[str, Any]) -> str:
    """Deterministic compact JSON serialization for reproducible SHA-256 hashing."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def content_sha256(text: str) -> str:
    """Privacy-preserving digest for logging content references without storing raw bodies."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def compute_entry_hash(
    *,
    prev_hash: str,
    session_id: str,
    user_id: str,
    event_type: str,
    payload: dict[str, Any],
) -> str:
    material = f"{prev_hash}|{session_id}|{user_id}|{event_type}|{canonical_json(payload)}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


class AuditChain:
    """Append-only SHA-256 hash-chained audit logger backed by PostgreSQL."""

    def __init__(self, dsn: str) -> None:
        self._dsn = dsn
        self._conn: psycopg.Connection[Any] | None = None

    def _get_conn(self) -> psycopg.Connection[Any]:
        if self._conn is None or self._conn.closed:
            self._conn = psycopg.connect(self._dsn, autocommit=True)
        return self._conn

    def warmup(self) -> None:
        """Open and validate the pooled PostgreSQL connection ahead of latency measurements."""
        conn = self._get_conn()
        with conn.cursor() as cur:
            cur.execute("SELECT 1")

    def close(self) -> None:
        if self._conn is not None and not self._conn.closed:
            self._conn.close()
        self._conn = None

    def append(
        self,
        *,
        session_id: str,
        user_id: str,
        event_type: str,
        payload: dict[str, Any],
    ) -> AuditEntry:
        """Atomically chain and insert one audit event under a transaction advisory lock."""
        payload_json = canonical_json(payload)
        try:
            conn = self._get_conn()
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute("SELECT pg_advisory_xact_lock(%s)", (_AUDIT_CHAIN_LOCK_KEY,))
                    cur.execute(
                        "SELECT entry_hash FROM audit_events ORDER BY seq_id DESC LIMIT 1"
                    )
                    tail = cur.fetchone()
                    prev_hash = str(tail[0]) if tail is not None else GENESIS_HASH
                    entry_hash = compute_entry_hash(
                        prev_hash=prev_hash,
                        session_id=session_id,
                        user_id=user_id,
                        event_type=event_type,
                        payload=payload,
                    )
                    cur.execute(
                        """
                        INSERT INTO audit_events (
                            session_id, user_id, event_type, payload, prev_hash, entry_hash
                        )
                        VALUES (%s, %s, %s, %s::jsonb, %s, %s)
                        RETURNING seq_id
                        """,
                        (session_id, user_id, event_type, payload_json, prev_hash, entry_hash),
                    )
                    row = cur.fetchone()
                    if row is None:
                        raise RuntimeError("Audit event INSERT RETURNING produced no row")
                    seq_id = int(row[0])
        except psycopg.Error:
            self.close()
            raise

        return AuditEntry(
            seq_id=seq_id,
            session_id=session_id,
            user_id=user_id,
            event_type=event_type,
            payload=payload,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def get_session_events(self, session_id: str) -> list[AuditEntry]:
        """Return chronological privacy-safe audit lineage for a single agent session."""
        conn = self._get_conn()
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT seq_id, session_id, user_id, event_type, payload, prev_hash, entry_hash
                FROM audit_events
                WHERE session_id = %s
                ORDER BY seq_id ASC
                """,
                (session_id,),
            )
            rows = cur.fetchall()

        entries: list[AuditEntry] = []
        for row in rows:
            raw_payload = row[4]
            payload = (
                json.loads(raw_payload)
                if isinstance(raw_payload, str)
                else dict(raw_payload)
            )
            entries.append(
                AuditEntry(
                    seq_id=int(row[0]),
                    session_id=str(row[1]),
                    user_id=str(row[2]),
                    event_type=str(row[3]),
                    payload=payload,
                    prev_hash=str(row[5]),
                    entry_hash=str(row[6]),
                )
            )
        return entries

    def verify(self) -> AuditVerificationResult:
        """Walk the entire audit_events table in seq_id order and verify every hash link."""
        conn = self._get_conn()
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT seq_id, session_id, user_id, event_type, payload, prev_hash, entry_hash
                FROM audit_events
                ORDER BY seq_id ASC
                """
            )
            rows = cur.fetchall()

        expected_prev = GENESIS_HASH
        for row in rows:
            seq_id = int(row[0])
            session_id = str(row[1])
            user_id = str(row[2])
            event_type = str(row[3])
            raw_payload = row[4]
            payload = (
                json.loads(raw_payload)
                if isinstance(raw_payload, str)
                else dict(raw_payload)
            )
            prev_hash = str(row[5])
            stored_hash = str(row[6])

            if prev_hash != expected_prev:
                return AuditVerificationResult(
                    valid=False,
                    checked_count=seq_id,
                    failed_seq_id=seq_id,
                    reason=(
                        f"Chain link broken at seq_id={seq_id}: "
                        f"expected prev_hash={expected_prev[:12]}..., got {prev_hash[:12]}..."
                    ),
                )

            recomputed = compute_entry_hash(
                prev_hash=prev_hash,
                session_id=session_id,
                user_id=user_id,
                event_type=event_type,
                payload=payload,
            )
            if recomputed != stored_hash:
                return AuditVerificationResult(
                    valid=False,
                    checked_count=seq_id,
                    failed_seq_id=seq_id,
                    reason=(
                        f"Payload hash mismatch at seq_id={seq_id}: "
                        f"expected {recomputed[:12]}..., stored {stored_hash[:12]}..."
                    ),
                )
            expected_prev = stored_hash

        return AuditVerificationResult(
            valid=True,
            checked_count=len(rows),
            reason="Audit hash chain intact.",
        )


def main() -> None:
    chain = AuditChain(settings.reader_database_url)
    try:
        result = chain.verify()
    finally:
        chain.close()
    print(result.model_dump_json(indent=2))
    if not result.valid:
        sys.exit(1)


if __name__ == "__main__":
    main()