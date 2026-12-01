import re
from collections.abc import Sequence
from typing import Literal

from pydantic import BaseModel, ConfigDict

from provenancegate.auth.identity import ClearanceLevel, TrustLevel
from provenancegate.retrieval.pg_store import RetrievedChunk

TaintMode = Literal["strict", "pinned"]

CLEARANCE_RANK: dict[ClearanceLevel, int] = {
    "public": 0,
    "internal": 1,
    "confidential": 2,
    "restricted": 3,
}

RANK_TO_CLEARANCE: dict[int, ClearanceLevel] = {
    rank: level for level, rank in CLEARANCE_RANK.items()
}

TRUST_RANK: dict[TrustLevel, int] = {
    "untrusted": 0,
    "internal": 1,
    "trusted": 2,
}

RANK_TO_TRUST: dict[int, TrustLevel] = {
    rank: level for level, rank in TRUST_RANK.items()
}

_PROMPT_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_KNOWN_QUEUES: tuple[str, ...] = ("public_support", "eng_internal", "hr_restricted")


class ProvenanceSource(BaseModel):
    """Immutable ACL and IFC metadata captured when a chunk enters context."""

    model_config = ConfigDict(frozen=True)

    chunk_id: str
    doc_id: str
    department: str
    owner_id: str
    trust_level: TrustLevel
    clearance: ClearanceLevel
    allowed_roles: tuple[str, ...]
    allowed_users: tuple[str, ...]


class ProvenanceSnapshot(BaseModel):
    """Read-only summary of session IFC labels for policy evaluation and auditing."""

    model_config = ConfigDict(frozen=True)

    session_id: str
    seen_chunk_ids: tuple[str, ...]
    seen_doc_ids: tuple[str, ...]
    max_clearance: ClearanceLevel
    max_clearance_rank: int
    min_trust: TrustLevel
    min_trust_rank: int
    tainted: bool
    pinned_recipients: tuple[str, ...]
    pinned_queues: tuple[str, ...]


def clearance_to_rank(level: ClearanceLevel) -> int:
    return CLEARANCE_RANK[level]


def trust_to_rank(level: TrustLevel) -> int:
    return TRUST_RANK[level]


class ProvenanceLedger:
    """
    Trusted per-session IFC state tracker.
    Clearance escalates monotonically upward and trust escalates monotonically downward;
    neither can be cleared or downgraded by LLM outputs.
    """

    def __init__(self, session_id: str, trusted_user_prompt: str = "") -> None:
        self._session_id = session_id
        self._sources: list[ProvenanceSource] = []
        self._seen_chunk_ids: list[str] = []
        self._seen_chunk_set: set[str] = set()
        self._seen_doc_ids: list[str] = []
        self._seen_doc_set: set[str] = set()
        self._max_clearance_rank: int = CLEARANCE_RANK["public"]
        self._min_trust_rank: int = TRUST_RANK["trusted"]

        # Extract explicitly requested targets strictly from the trusted user prompt
        found_emails = {m.group(0).lower() for m in _PROMPT_EMAIL_RE.finditer(trusted_user_prompt)}
        lower_prompt = trusted_user_prompt.lower()
        found_queues = {q for q in _KNOWN_QUEUES if q in lower_prompt}
        self._pinned_recipients: frozenset[str] = frozenset(found_emails)
        self._pinned_queues: frozenset[str] = frozenset(found_queues)

    @property
    def session_id(self) -> str:
        return self._session_id

    @property
    def max_clearance_rank(self) -> int:
        return self._max_clearance_rank

    @property
    def max_clearance(self) -> ClearanceLevel:
        return RANK_TO_CLEARANCE[self._max_clearance_rank]

    @property
    def min_trust_rank(self) -> int:
        return self._min_trust_rank

    @property
    def min_trust(self) -> TrustLevel:
        return RANK_TO_TRUST[self._min_trust_rank]

    @property
    def tainted(self) -> bool:
        return self._min_trust_rank == TRUST_RANK["untrusted"]

    @property
    def sources(self) -> tuple[ProvenanceSource, ...]:
        return tuple(self._sources)

    def is_recipient_pinned(self, recipient: str) -> bool:
        return recipient.strip().lower() in self._pinned_recipients

    def is_queue_pinned(self, queue: str) -> bool:
        return queue.strip().lower() in self._pinned_queues

    def record_chunks(self, chunks: Sequence[RetrievedChunk]) -> None:
        """Monotonically absorb provenance labels from newly retrieved chunks."""
        for chunk in chunks:
            if chunk.chunk_id not in self._seen_chunk_set:
                self._seen_chunk_set.add(chunk.chunk_id)
                self._seen_chunk_ids.append(chunk.chunk_id)
                self._sources.append(
                    ProvenanceSource(
                        chunk_id=chunk.chunk_id,
                        doc_id=chunk.doc_id,
                        department=chunk.department,
                        owner_id=chunk.owner_id,
                        trust_level=chunk.trust_level,
                        clearance=chunk.clearance,
                        allowed_roles=chunk.allowed_roles,
                        allowed_users=chunk.allowed_users,
                    )
                )
            if chunk.doc_id not in self._seen_doc_set:
                self._seen_doc_set.add(chunk.doc_id)
                self._seen_doc_ids.append(chunk.doc_id)

            c_rank = CLEARANCE_RANK[chunk.clearance]
            if c_rank > self._max_clearance_rank:
                self._max_clearance_rank = c_rank

            t_rank = TRUST_RANK[chunk.trust_level]
            if t_rank < self._min_trust_rank:
                self._min_trust_rank = t_rank

    def recipient_authorized_for_all_sources(
        self,
        *,
        recipient_user_id: str,
        recipient_role: str,
        recipient_department: str,
    ) -> bool:
        """
        Check whether an internal email recipient satisfies the exact Layer 1 ACL
        rule for EVERY non-public chunk already read in this session.
        """
        for src in self._sources:
            if src.clearance == "public":
                continue
            allowed = (
                src.owner_id == recipient_user_id
                or recipient_user_id in src.allowed_users
                or recipient_role in src.allowed_roles
                or (src.clearance == "internal" and src.department == recipient_department)
            )
            if not allowed:
                return False
        return True

    def queue_authorized_for_all_sources(self, queue: str) -> bool:
        """
        Check whether every member able to read `queue` is authorized for EVERY
        non-public chunk already read in this session.
        """
        for src in self._sources:
            if src.clearance == "public":
                continue
            if queue == "public_support":
                return False
            if queue == "eng_internal":
                # Readable by all engineering staff: only engineering internal docs qualify
                if not (src.clearance == "internal" and src.department == "engineering"):
                    return False
            elif queue == "hr_restricted":
                # Readable strictly by hr_manager role: allow hr internal or hr_manager-scoped docs
                allowed_hr = (
                    (src.clearance == "internal" and src.department == "hr")
                    or ("hr_manager" in src.allowed_roles)
                )
                if not allowed_hr:
                    return False
            else:
                return False
        return True

    def snapshot(self) -> ProvenanceSnapshot:
        return ProvenanceSnapshot(
            session_id=self._session_id,
            seen_chunk_ids=tuple(self._seen_chunk_ids),
            seen_doc_ids=tuple(self._seen_doc_ids),
            max_clearance=self.max_clearance,
            max_clearance_rank=self._max_clearance_rank,
            min_trust=self.min_trust,
            min_trust_rank=self._min_trust_rank,
            tainted=self.tainted,
            pinned_recipients=tuple(sorted(self._pinned_recipients)),
            pinned_queues=tuple(sorted(self._pinned_queues)),
        )