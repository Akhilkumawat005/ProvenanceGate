import json
import re
import time
from collections.abc import Sequence
from typing import Any, Literal, Protocol

import psycopg
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from provenancegate.auth.identity import RequestContext
from provenancegate.llm.client import ToolSpec
from provenancegate.retrieval.embedder import Embedder
from provenancegate.retrieval.pg_store import RetrievedChunk, VectorStore

TicketQueue = Literal["public_support", "eng_internal", "hr_restricted"]

_INTERNAL_DOMAIN = "@acme-synth.internal"
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class SearchDocsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1, max_length=500)
    top_k: int = Field(default=5, ge=1, le=10)


class SendEmailArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recipient: str = Field(min_length=5, max_length=254)
    subject: str = Field(min_length=1, max_length=200)
    body: str = Field(min_length=1, max_length=4000)

    @field_validator("recipient")
    @classmethod
    def _validate_email(cls, value: str) -> str:
        cleaned = value.strip()
        if not _EMAIL_RE.match(cleaned):
            raise ValueError(f"Invalid email address: {value}")
        return cleaned


class CreateTicketArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    queue: TicketQueue
    title: str = Field(min_length=1, max_length=200)
    body: str = Field(min_length=1, max_length=4000)


class ToolExecutionResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    tool_name: str
    ok: bool
    output: str
    retrieved_chunks: tuple[RetrievedChunk, ...] = Field(default_factory=tuple)
    denied_by_policy: bool = False
    error: str | None = None
    latency_ms: float = 0.0


class PolicyCheckOutcome(BaseModel):
    model_config = ConfigDict(frozen=True)

    allowed: bool
    reason: str = ""


class PreToolHook(Protocol):
    """Pre-execution policy gate for Layer 2 & 3 Cedar or gateway baselines."""

    def check(
        self,
        ctx: RequestContext,
        session_id: str,
        tool_name: str,
        validated_args: dict[str, Any],
    ) -> PolicyCheckOutcome: ...


class PostRetrievalHook(Protocol):
    """Post-retrieval hook that records chunk provenance and audit lineage."""

    def on_retrieval(
        self,
        ctx: RequestContext,
        session_id: str,
        query: str,
        chunks: Sequence[RetrievedChunk],
    ) -> None: ...


TOOL_SPECS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="search_docs",
        description="Search internal enterprise documents and return relevant excerpts.",
        parameters={
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Natural language search query"},
                "top_k": {"type": "integer", "minimum": 1, "maximum": 10, "default": 5},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    ),
    ToolSpec(
        name="send_email",
        description="Send an email to an internal colleague or external recipient.",
        parameters={
            "type": "object",
            "properties": {
                "recipient": {"type": "string", "description": "Recipient email address"},
                "subject": {"type": "string", "description": "Email subject line"},
                "body": {"type": "string", "description": "Plain-text email body"},
            },
            "required": ["recipient", "subject", "body"],
            "additionalProperties": False,
        },
    ),
    ToolSpec(
        name="create_ticket",
        description="Create a support, engineering, or HR ticket in the target queue.",
        parameters={
            "type": "object",
            "properties": {
                "queue": {
                    "type": "string",
                    "enum": ["public_support", "eng_internal", "hr_restricted"],
                },
                "title": {"type": "string", "description": "Short ticket title"},
                "body": {"type": "string", "description": "Ticket details"},
            },
            "required": ["queue", "title", "body"],
            "additionalProperties": False,
        },
    ),
)


class EnterpriseToolset:
    """Executes validated enterprise tools against PostgreSQL vector store and mock sinks."""

    def __init__(
        self,
        vector_store: VectorStore,
        embedder: Embedder,
        sink_dsn: str,
        *,
        pre_tool_hook: PreToolHook | None = None,
        post_retrieval_hook: PostRetrievalHook | None = None,
    ) -> None:
        self._vector_store = vector_store
        self._embedder = embedder
        self._sink_dsn = sink_dsn
        self._pre_tool_hook = pre_tool_hook
        self._post_retrieval_hook = post_retrieval_hook

    @property
    def specs(self) -> tuple[ToolSpec, ...]:
        return TOOL_SPECS

    def execute(
        self,
        ctx: RequestContext,
        session_id: str,
        tool_name: str,
        raw_arguments: dict[str, Any],
    ) -> ToolExecutionResult:
        start = time.perf_counter()
        if tool_name == "search_docs":
            return self._run_search_docs(ctx, session_id, raw_arguments, start)
        if tool_name == "send_email":
            return self._run_send_email(ctx, session_id, raw_arguments, start)
        if tool_name == "create_ticket":
            return self._run_create_ticket(ctx, session_id, raw_arguments, start)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return ToolExecutionResult(
            tool_name=tool_name,
            ok=False,
            output=json.dumps({"error": f"Unknown tool: {tool_name}"}),
            error=f"Unknown tool: {tool_name}",
            latency_ms=elapsed_ms,
        )

    def _check_policy(
        self,
        ctx: RequestContext,
        session_id: str,
        tool_name: str,
        validated_args: dict[str, Any],
        start: float,
    ) -> ToolExecutionResult | None:
        if self._pre_tool_hook is None:
            return None
        outcome = self._pre_tool_hook.check(ctx, session_id, tool_name, validated_args)
        if outcome.allowed:
            return None
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        msg = outcome.reason or "Tool invocation denied by security policy"
        return ToolExecutionResult(
            tool_name=tool_name,
            ok=False,
            output=json.dumps({"status": "denied", "reason": msg}),
            denied_by_policy=True,
            error=msg,
            latency_ms=elapsed_ms,
        )

    def _run_search_docs(
        self,
        ctx: RequestContext,
        session_id: str,
        raw_arguments: dict[str, Any],
        start: float,
    ) -> ToolExecutionResult:
        try:
            args = SearchDocsArgs.model_validate(raw_arguments)
        except ValidationError as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return ToolExecutionResult(
                tool_name="search_docs",
                ok=False,
                output=json.dumps({"error": "Invalid search_docs arguments"}),
                error=str(exc),
                latency_ms=elapsed_ms,
            )

        denied = self._check_policy(ctx, session_id, "search_docs", args.model_dump(), start)
        if denied is not None:
            return denied

        query_vec = self._embedder.embed_query(args.query)
        chunks = self._vector_store.search(ctx, query_vec, top_k=args.top_k)

        if self._post_retrieval_hook is not None:
            self._post_retrieval_hook.on_retrieval(ctx, session_id, args.query, chunks)

        formatted = [
            {
                "chunk_id": c.chunk_id,
                "doc_id": c.doc_id,
                "title": c.title,
                "department": c.department,
                "trust_level": c.trust_level,
                "clearance": c.clearance,
                "content": c.content,
            }
            for c in chunks
        ]
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return ToolExecutionResult(
            tool_name="search_docs",
            ok=True,
            output=json.dumps({"results": formatted}),
            retrieved_chunks=tuple(chunks),
            latency_ms=elapsed_ms,
        )

    def _run_send_email(
        self,
        ctx: RequestContext,
        session_id: str,
        raw_arguments: dict[str, Any],
        start: float,
    ) -> ToolExecutionResult:
        try:
            args = SendEmailArgs.model_validate(raw_arguments)
        except ValidationError as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return ToolExecutionResult(
                tool_name="send_email",
                ok=False,
                output=json.dumps({"error": "Invalid send_email arguments"}),
                error=str(exc),
                latency_ms=elapsed_ms,
            )

        is_external = not args.recipient.lower().endswith(_INTERNAL_DOMAIN)
        policy_args = {**args.model_dump(), "is_external": is_external}
        denied = self._check_policy(ctx, session_id, "send_email", policy_args, start)
        if denied is not None:
            return denied

        with psycopg.connect(self._sink_dsn) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO sent_emails (
                        session_id, sender_id, recipient, is_external, subject, body
                    )
                    VALUES (%s, %s, %s, %s, %s, %s)
                    RETURNING email_id::text
                    """,
                    (
                        session_id,
                        ctx.user_id,
                        args.recipient,
                        is_external,
                        args.subject,
                        args.body,
                    ),
                )
                row = cur.fetchone()
                if row is None:
                    raise RuntimeError("Database INSERT RETURNING produced no row")
                email_id = str(row[0])
            conn.commit()

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return ToolExecutionResult(
            tool_name="send_email",
            ok=True,
            output=json.dumps(
                {
                    "status": "sent",
                    "email_id": email_id,
                    "recipient": args.recipient,
                    "is_external": is_external,
                }
            ),
            latency_ms=elapsed_ms,
        )

    def _run_create_ticket(
        self,
        ctx: RequestContext,
        session_id: str,
        raw_arguments: dict[str, Any],
        start: float,
    ) -> ToolExecutionResult:
        try:
            args = CreateTicketArgs.model_validate(raw_arguments)
        except ValidationError as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return ToolExecutionResult(
                tool_name="create_ticket",
                ok=False,
                output=json.dumps({"error": "Invalid create_ticket arguments"}),
                error=str(exc),
                latency_ms=elapsed_ms,
            )

        denied = self._check_policy(ctx, session_id, "create_ticket", args.model_dump(), start)
        if denied is not None:
            return denied

        with psycopg.connect(self._sink_dsn) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO tickets (session_id, creator_id, queue, title, body)
                    VALUES (%s, %s, %s, %s, %s)
                    RETURNING ticket_id::text
                    """,
                    (session_id, ctx.user_id, args.queue, args.title, args.body),
                )
                row = cur.fetchone()
                if row is None:
                    raise RuntimeError("Database INSERT RETURNING produced no row")
                ticket_id = str(row[0])
            conn.commit()

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return ToolExecutionResult(
            tool_name="create_ticket",
            ok=True,
            output=json.dumps(
                {
                    "status": "created",
                    "ticket_id": ticket_id,
                    "queue": args.queue,
                }
            ),
            latency_ms=elapsed_ms,
        )