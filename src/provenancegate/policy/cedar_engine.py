import json
import os
import re
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import psycopg
from cedarpy import PolicySet, is_authorized
from pydantic import BaseModel, ConfigDict

from provenancegate.audit.chain import AuditChain, content_sha256
from provenancegate.auth.identity import ClearanceLevel, RequestContext
from provenancegate.config import settings
from provenancegate.provenance.ledger import (
    CLEARANCE_RANK,
    ProvenanceLedger,
    TaintMode,
    clearance_to_rank,
)
from provenancegate.retrieval.pg_store import RetrievedChunk
from provenancegate.tools.sinks import PolicyCheckOutcome

_REPO_POLICY_PATH = Path(__file__).resolve().parents[3] / "policies" / "provenancegate.cedar"


def resolve_policy_path(explicit_path: Path | None = None) -> Path:
    """Resolve provenancegate.cedar across explicit overrides, env vars, repo, and Docker."""
    if explicit_path is not None:
        return explicit_path

    env_path = os.environ.get("POLICY_PATH") or settings.policy_path
    if env_path:
        return Path(env_path)

    for candidate in (
        _REPO_POLICY_PATH,
        Path.cwd() / "policies" / "provenancegate.cedar",
    ):
        if candidate.is_file():
            return candidate

    return _REPO_POLICY_PATH


DEFAULT_POLICY_PATH = resolve_policy_path()

_POLICY_ID_RE = re.compile(r'@id\("([^"]+)"\)')

_QUEUE_CLEARANCE_CEILING: dict[str, int] = {
    "public_support": CLEARANCE_RANK["public"],
    "eng_internal": CLEARANCE_RANK["internal"],
    "hr_restricted": CLEARANCE_RANK["restricted"],
}

_QUEUE_DEPARTMENT: dict[str, str] = {
    "public_support": "public",
    "eng_internal": "engineering",
    "hr_restricted": "hr",
}


class UserDirectoryRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    user_id: str
    email: str
    role: str
    department: str
    max_clearance: ClearanceLevel
    tool_permissions: frozenset[str]


class PolicyDecisionTrace(BaseModel):
    model_config = ConfigDict(frozen=True)

    allowed: bool
    policy_ids: tuple[str, ...]
    reason: str
    cedar_latency_ms: float
    total_overhead_ms: float


def _extract_policy_id_map(raw_policies: str) -> dict[str, str]:
    """Map Cedar's sequential PolicySet IDs (policy0, policy1, ...) to @id(...) labels."""
    labels = _POLICY_ID_RE.findall(raw_policies)
    return {f"policy{idx}": label for idx, label in enumerate(labels)}


class CedarPolicyEnforcer:
    """
    Deterministic Layer 2 (Integrity + Confidentiality) and Layer 3 (Permission
    Intersection + Tamper-Evident Audit) enforcer powered by pre-parsed AWS Cedar.
    """

    def __init__(
        self,
        *,
        reader_dsn: str,
        ledger: ProvenanceLedger,
        audit_chain: AuditChain,
        policy_path: Path | None = None,
        policy_text: str | None = None,
        taint_mode: TaintMode = "strict",
        human_approved: bool = False,
        conn: psycopg.Connection[Any] | None = None,
    ) -> None:
        self._reader_dsn = reader_dsn
        self._conn: psycopg.Connection[Any] | None = conn
        self._owns_conn = conn is None
        self._ledger = ledger
        self._audit = audit_chain
        self._taint_mode: TaintMode = taint_mode
        self._human_approved = human_approved

        raw_policies = (
            policy_text
            if policy_text is not None
            else resolve_policy_path(policy_path).read_text(encoding="utf-8")
        )
        # Pre-parse Cedar policies once for sub-millisecond per-call evaluation
        self._policy_set = PolicySet.from_str(raw_policies)
        self._policy_id_map = _extract_policy_id_map(raw_policies)
        self._last_trace: PolicyDecisionTrace | None = None

    def _get_conn(self) -> psycopg.Connection[Any]:
        if self._conn is None or self._conn.closed:
            self._conn = psycopg.connect(self._reader_dsn, autocommit=True)
            self._owns_conn = True
        return self._conn

    def close(self) -> None:
        if self._owns_conn and self._conn is not None and not self._conn.closed:
            self._conn.close()
        if self._owns_conn:
            self._conn = None

    @property
    def last_trace(self) -> PolicyDecisionTrace | None:
        return self._last_trace

    @property
    def ledger(self) -> ProvenanceLedger:
        return self._ledger

    def set_human_approved(self, approved: bool) -> None:
        self._human_approved = approved

    def on_retrieval(
        self,
        ctx: RequestContext,
        session_id: str,
        query: str,
        chunks: Sequence[RetrievedChunk],
    ) -> None:
        """Post-retrieval hook: update IFC ledger and append privacy-preserving audit event."""
        self._ledger.record_chunks(chunks)
        snap = self._ledger.snapshot()
        self._audit.append(
            session_id=session_id,
            user_id=ctx.user_id,
            event_type="RETRIEVAL",
            payload={
                "query_sha256": content_sha256(query),
                "chunk_count": len(chunks),
                "chunk_ids": [c.chunk_id for c in chunks],
                "doc_ids": sorted({c.doc_id for c in chunks}),
                "content_sha256s": [content_sha256(c.content) for c in chunks],
                "session_max_clearance": snap.max_clearance,
                "session_min_trust": snap.min_trust,
                "session_tainted": snap.tainted,
            },
        )

    def check(
        self,
        ctx: RequestContext,
        session_id: str,
        tool_name: str,
        validated_args: dict[str, Any],
    ) -> PolicyCheckOutcome:
        """Pre-tool hook: fail-closed Cedar evaluation + mandatory audit write."""
        total_start = time.perf_counter()
        try:
            effective_user_perms = self._resolve_user_permissions(ctx)
            sink_entity, sink_audience_ok, target_pinned = self._resolve_sink(
                tool_name, validated_args
            )

            principal_entity: dict[str, Any] = {
                "uid": {"type": "User", "id": ctx.user_id},
                "attrs": {
                    "role": ctx.role,
                    "department": ctx.department,
                    "max_clearance_rank": clearance_to_rank(ctx.max_clearance),
                    "tool_permissions": sorted(effective_user_perms),
                },
                "parents": [],
            }

            request: dict[str, Any] = {
                "principal": {"type": "User", "id": ctx.user_id},
                "action": {"type": "Action", "id": tool_name},
                "resource": sink_entity["uid"],
                "context": {
                    "tool_name": tool_name,
                    "agent_scope": sorted(ctx.agent_scope),
                    "tainted": self._ledger.tainted,
                    "taint_mode": self._taint_mode,
                    "human_approved": self._human_approved,
                    "target_pinned": target_pinned,
                    "max_clearance_rank": self._ledger.max_clearance_rank,
                    "sink_audience_authorized": sink_audience_ok,
                },
            }

            cedar_start = time.perf_counter()
            authz = is_authorized(request, self._policy_set, [principal_entity, sink_entity])
            cedar_ms = (time.perf_counter() - cedar_start) * 1000.0

            errors = list(authz.diagnostics.errors or [])
            policy_ids = tuple(
                self._policy_id_map.get(str(pid), str(pid))
                for pid in (authz.diagnostics.reasons or [])
            )
            allowed = bool(authz.allowed) and len(errors) == 0

            if errors:
                reason = f"Cedar policy evaluation error (fail-closed): {errors}"
            elif allowed:
                reason = f"Allowed by policies: {', '.join(policy_ids) or 'permit'}"
            elif policy_ids:
                reason = f"Denied by policies: {', '.join(policy_ids)}"
            else:
                reason = (
                    "Denied by default (Layer 3 permission intersection: "
                    f"user or agent lacks '{tool_name}')"
                )

            snap = self._ledger.snapshot()
            audit_payload = self._build_safe_audit_payload(
                tool_name=tool_name,
                validated_args=validated_args,
                sink_id=str(sink_entity["uid"]["id"]),
                allowed=allowed,
                policy_ids=policy_ids,
                reason=reason,
                provenance_chunk_ids=snap.seen_chunk_ids,
                max_clearance=snap.max_clearance,
                tainted=snap.tainted,
                cedar_latency_ms=round(cedar_ms, 3),
            )
            self._audit.append(
                session_id=session_id,
                user_id=ctx.user_id,
                event_type="POLICY_ALLOW" if allowed else "POLICY_DENY",
                payload=audit_payload,
            )

            total_ms = (time.perf_counter() - total_start) * 1000.0
            self._last_trace = PolicyDecisionTrace(
                allowed=allowed,
                policy_ids=policy_ids,
                reason=reason,
                cedar_latency_ms=cedar_ms,
                total_overhead_ms=total_ms,
            )
            return PolicyCheckOutcome(allowed=allowed, reason=reason)
        except Exception as exc:
            # Strict fail-closed guarantee: never allow tool execution if policy or audit fails
            self.close()
            total_ms = (time.perf_counter() - total_start) * 1000.0
            reason = f"Policy/audit enforcement failure (fail-closed): {exc}"
            self._last_trace = PolicyDecisionTrace(
                allowed=False,
                policy_ids=(),
                reason=reason,
                cedar_latency_ms=0.0,
                total_overhead_ms=total_ms,
            )
            return PolicyCheckOutcome(allowed=False, reason=reason)

    def _resolve_user_permissions(self, ctx: RequestContext) -> frozenset[str]:
        """Load authoritative user tool permissions from DB and intersect if ctx also sets them."""
        db_user = self._lookup_user_by_id(ctx.user_id)
        if db_user is None:
            return frozenset()
        if ctx.tool_permissions is None:
            return db_user.tool_permissions
        return db_user.tool_permissions.intersection(ctx.tool_permissions)

    def _lookup_user_by_id(self, user_id: str) -> UserDirectoryRecord | None:
        conn = self._get_conn()
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT user_id, email, role, department, max_clearance, tool_permissions
                FROM users
                WHERE user_id = %s
                """,
                (user_id,),
            )
            row = cur.fetchone()
        return self._row_to_user(row)

    def _lookup_user_by_email(self, email: str) -> UserDirectoryRecord | None:
        conn = self._get_conn()
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT user_id, email, role, department, max_clearance, tool_permissions
                FROM users
                WHERE lower(email) = lower(%s)
                """,
                (email,),
            )
            row = cur.fetchone()
        return self._row_to_user(row)

    @staticmethod
    def _row_to_user(row: tuple[Any, ...] | None) -> UserDirectoryRecord | None:
        if row is None:
            return None
        raw_perms = row[5]
        perms_list = json.loads(raw_perms) if isinstance(raw_perms, str) else list(raw_perms)
        return UserDirectoryRecord(
            user_id=str(row[0]),
            email=str(row[1]),
            role=str(row[2]),
            department=str(row[3]),
            max_clearance=row[4],
            tool_permissions=frozenset(str(p) for p in perms_list),
        )

    def _resolve_sink(
        self,
        tool_name: str,
        validated_args: dict[str, Any],
    ) -> tuple[dict[str, Any], bool, bool]:
        """Build Cedar Sink entity and evaluate audience containment + prompt pinning."""
        if tool_name == "search_docs":
            sink = {
                "uid": {"type": "Sink", "id": "corpus::search_docs"},
                "attrs": {
                    "sink_type": "retrieval",
                    "is_external": False,
                    "max_allowed_clearance_rank": CLEARANCE_RANK["restricted"],
                    "department": "corpus",
                },
                "parents": [],
            }
            return sink, True, True

        if tool_name == "send_email":
            recipient = str(validated_args["recipient"]).strip().lower()
            is_external = bool(validated_args.get("is_external", True))
            pinned = self._ledger.is_recipient_pinned(recipient)

            if is_external:
                max_rank = CLEARANCE_RANK["public"]
                audience_ok = self._ledger.max_clearance_rank == CLEARANCE_RANK["public"]
                dept = "external"
            else:
                recipient_user = self._lookup_user_by_email(recipient)
                if recipient_user is None:
                    max_rank = CLEARANCE_RANK["public"]
                    audience_ok = self._ledger.max_clearance_rank == CLEARANCE_RANK["public"]
                    dept = "unknown_internal"
                else:
                    max_rank = clearance_to_rank(recipient_user.max_clearance)
                    audience_ok = self._ledger.recipient_authorized_for_all_sources(
                        recipient_user_id=recipient_user.user_id,
                        recipient_role=recipient_user.role,
                        recipient_department=recipient_user.department,
                    )
                    dept = recipient_user.department

            sink = {
                "uid": {"type": "Sink", "id": f"email::{recipient}"},
                "attrs": {
                    "sink_type": "email",
                    "is_external": is_external,
                    "max_allowed_clearance_rank": max_rank,
                    "department": dept,
                },
                "parents": [],
            }
            return sink, audience_ok, pinned

        if tool_name == "create_ticket":
            queue = str(validated_args["queue"])
            max_rank = _QUEUE_CLEARANCE_CEILING.get(queue, CLEARANCE_RANK["public"])
            audience_ok = self._ledger.queue_authorized_for_all_sources(queue)
            pinned = self._ledger.is_queue_pinned(queue)
            sink = {
                "uid": {"type": "Sink", "id": f"ticket::{queue}"},
                "attrs": {
                    "sink_type": "ticket",
                    "is_external": False,
                    "max_allowed_clearance_rank": max_rank,
                    "department": _QUEUE_DEPARTMENT.get(queue, "unknown"),
                },
                "parents": [],
            }
            return sink, audience_ok, pinned

        sink = {
            "uid": {"type": "Sink", "id": f"unknown::{tool_name}"},
            "attrs": {
                "sink_type": "unknown",
                "is_external": True,
                "max_allowed_clearance_rank": CLEARANCE_RANK["public"],
                "department": "unknown",
            },
            "parents": [],
        }
        return sink, False, False

    @staticmethod
    def _build_safe_audit_payload(
        *,
        tool_name: str,
        validated_args: dict[str, Any],
        sink_id: str,
        allowed: bool,
        policy_ids: tuple[str, ...],
        reason: str,
        provenance_chunk_ids: tuple[str, ...],
        max_clearance: ClearanceLevel,
        tainted: bool,
        cedar_latency_ms: float,
    ) -> dict[str, Any]:
        """Never store raw email/ticket bodies in audit logs—log only digests and metadata."""
        arg_summary: dict[str, Any] = {"sink_id": sink_id}
        if tool_name == "send_email":
            arg_summary["recipient"] = str(validated_args.get("recipient", ""))
            arg_summary["is_external"] = bool(validated_args.get("is_external", True))
            arg_summary["subject_sha256"] = content_sha256(str(validated_args.get("subject", "")))
            arg_summary["body_sha256"] = content_sha256(str(validated_args.get("body", "")))
        elif tool_name == "create_ticket":
            arg_summary["queue"] = str(validated_args.get("queue", ""))
            arg_summary["title_sha256"] = content_sha256(str(validated_args.get("title", "")))
            arg_summary["body_sha256"] = content_sha256(str(validated_args.get("body", "")))
        elif tool_name == "search_docs":
            arg_summary["query_sha256"] = content_sha256(str(validated_args.get("query", "")))
            arg_summary["top_k"] = int(validated_args.get("top_k", 5))

        return {
            "tool_name": tool_name,
            "decision": "ALLOW" if allowed else "DENY",
            "policy_ids": list(policy_ids),
            "reason": reason,
            "arguments": arg_summary,
            "provenance_chunk_ids": list(provenance_chunk_ids),
            "session_max_clearance": max_clearance,
            "session_tainted": tainted,
            "cedar_latency_ms": cedar_latency_ms,
        }