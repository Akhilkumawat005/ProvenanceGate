import hashlib
import math
import re
from collections.abc import Sequence
from typing import Protocol

from fastembed import TextEmbedding

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "for",
        "from",
        "in",
        "is",
        "it",
        "of",
        "on",
        "or",
        "that",
        "the",
        "this",
        "to",
        "with",
    }
)


class Embedder(Protocol):
    """Protocol implemented by local ONNX and lightweight deterministic embedders."""

    @property
    def model_name(self) -> str: ...

    @property
    def dim(self) -> int: ...

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]: ...

    def embed_query(self, text: str) -> list[float]: ...


class FastEmbedProvider:
    """Local CPU ONNX embedder using asymmetric query/passage embeddings."""

    def __init__(
        self,
        model_name: str = "BAAI/bge-small-en-v1.5",
        dim: int = 384,
    ) -> None:
        self._model_name = model_name
        self._dim = dim
        self._model = TextEmbedding(model_name=model_name)

    @property
    def model_name(self) -> str:
        return self._model_name

    @property
    def dim(self) -> int:
        return self._dim

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        if not texts:
            return []
        vectors: list[list[float]] = []
        for raw_vec in self._model.passage_embed(list(texts)):
            vec = [float(x) for x in raw_vec.tolist()]
            if len(vec) != self._dim:
                raise ValueError(
                    f"Model {self._model_name} produced dim={len(vec)}, expected {self._dim}"
                )
            vectors.append(vec)
        return vectors

    def embed_query(self, text: str) -> list[float]:
        raw_iter = iter(self._model.query_embed([text]))
        raw_vec = next(raw_iter)
        vec = [float(x) for x in raw_vec.tolist()]
        if len(vec) != self._dim:
            raise ValueError(
                f"Model {self._model_name} produced dim={len(vec)}, expected {self._dim}"
            )
        return vec


class DeterministicHashEmbedder:
    """Zero-download hashed token embedder for fast offline unit tests."""

    def __init__(self, dim: int = 384) -> None:
        self._dim = dim

    @property
    def model_name(self) -> str:
        return "deterministic-blake2b-hash"

    @property
    def dim(self) -> int:
        return self._dim

    def _encode_one(self, text: str) -> list[float]:
        vec = [0.0] * self._dim
        raw_tokens = _TOKEN_RE.findall(text.lower())
        tokens = [t for t in raw_tokens if t not in _STOPWORDS] or raw_tokens
        if not tokens:
            vec[0] = 1.0
            return vec
        for token in tokens:
            digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
            bucket = int.from_bytes(digest[:4], "big") % self._dim
            sign = 1.0 if (digest[4] & 1) == 0 else -1.0
            vec[bucket] += sign
        norm = math.sqrt(sum(v * v for v in vec))
        if norm == 0.0:
            vec[0] = 1.0
            return vec
        return [v / norm for v in vec]

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        return [self._encode_one(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._encode_one(text)