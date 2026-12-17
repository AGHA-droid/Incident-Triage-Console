from __future__ import annotations

import hashlib
import math
import os
import re
from pathlib import Path
from typing import Any

import chromadb
from chromadb.api.types import Documents, EmbeddingFunction, Embeddings

from src.rag.ingest import NormalizedLogRecord, RunbookChunk


class LocalHashingEmbeddingFunction(EmbeddingFunction[Documents]):
    """Deterministic offline embedding function with no ONNX/tokenizers dependency."""

    def __init__(self, dim: int = 384) -> None:
        self.dim = dim

    def name(self) -> str:
        return "local_hashing_embedding_v1"

    def __call__(self, input: Documents) -> Embeddings:
        vectors: Embeddings = []
        for text in input:
            vec = [0.0] * self.dim
            tokens = re.findall(r"[a-z0-9_.-]+", text.lower())
            if not tokens:
                tokens = ["empty"]
            for tok in tokens:
                digest = hashlib.sha256(tok.encode("utf-8")).digest()
                idx = int.from_bytes(digest[:4], "big") % self.dim
                sign = 1.0 if (digest[4] % 2 == 0) else -1.0
                vec[idx] += sign
            norm = math.sqrt(sum(v * v for v in vec)) or 1.0
            vectors.append([v / norm for v in vec])
        return vectors


class SecurityVectorStore:
    """ChromaDB wrapper for indexing and querying security logs and runbooks."""

    LOGS_COLLECTION = "security_logs_v2"
    RUNBOOKS_COLLECTION = "incident_runbooks_v2"

    def __init__(
        self,
        persist_dir: str | Path | None = None,
        embedding_function: EmbeddingFunction[Documents] | None = None,
    ) -> None:
        resolved_dir = Path(
            persist_dir or os.getenv("CHROMA_PERSIST_DIR", "./chroma_data")
        )
        resolved_dir.mkdir(parents=True, exist_ok=True)
        self.persist_dir = resolved_dir
        self.client = chromadb.PersistentClient(path=str(self.persist_dir))
        self.embedding_function = embedding_function or LocalHashingEmbeddingFunction()
        self.logs_collection = self.client.get_or_create_collection(
            name=self.LOGS_COLLECTION,
            embedding_function=self.embedding_function,
        )
        self.runbooks_collection = self.client.get_or_create_collection(
            name=self.RUNBOOKS_COLLECTION,
            embedding_function=self.embedding_function,
        )

    @staticmethod
    def _clean_metadata(meta: dict[str, Any]) -> dict[str, str | int | float | bool]:
        """ChromaDB requires scalar metadata values (no None or nested dicts)."""
        cleaned: dict[str, str | int | float | bool] = {}
        for key, value in meta.items():
            if value is None:
                continue
            if isinstance(value, (str, int, float, bool)):
                cleaned[key] = value
            else:
                cleaned[key] = str(value)
        return cleaned

    def upsert_logs(self, logs: list[NormalizedLogRecord]) -> int:
        if not logs:
            return 0
        self.logs_collection.upsert(
            ids=[item.log_id for item in logs],
            documents=[item.text for item in logs],
            metadatas=[self._clean_metadata(item.metadata) for item in logs],
        )
        return len(logs)

    def upsert_runbooks(self, chunks: list[RunbookChunk]) -> int:
        if not chunks:
            return 0
        self.runbooks_collection.upsert(
            ids=[item.chunk_id for item in chunks],
            documents=[item.text for item in chunks],
            metadatas=[self._clean_metadata(item.metadata) for item in chunks],
        )
        return len(chunks)

    @staticmethod
    def _build_where(filters: dict[str, Any]) -> dict[str, Any] | None:
        active = {k: v for k, v in filters.items() if v is not None and v != ""}
        if not active:
            return None
        if len(active) == 1:
            key, val = next(iter(active.items()))
            return {key: val}
        return {"$and": [{k: v} for k, v in active.items()]}

    def query_logs(
        self,
        query: str,
        limit: int = 8,
        host: str | None = None,
        source_ip: str | None = None,
        severity: str | None = None,
        user: str | None = None,
    ) -> list[dict[str, Any]]:
        where = self._build_where(
            {
                "host": host,
                "source_ip": source_ip,
                "severity": severity.lower() if severity else None,
                "user": user,
            }
        )
        count = self.logs_collection.count()
        if count == 0:
            return []
        effective_limit = min(limit, count)
        kwargs: dict[str, Any] = {
            "query_texts": [query],
            "n_results": effective_limit,
        }
        if where:
            kwargs["where"] = where

        try:
            results = self.logs_collection.query(**kwargs)
        except Exception:
            return []

        return self._format_query_results(results)

    def query_runbooks(
        self,
        query: str,
        limit: int = 4,
        mitre_tactic: str | None = None,
    ) -> list[dict[str, Any]]:
        where = self._build_where(
            {"mitre_tactic": mitre_tactic.lower() if mitre_tactic else None}
        )
        count = self.runbooks_collection.count()
        if count == 0:
            return []
        effective_limit = min(limit, count)
        kwargs: dict[str, Any] = {
            "query_texts": [query],
            "n_results": effective_limit,
        }
        if where:
            kwargs["where"] = where

        try:
            results = self.runbooks_collection.query(**kwargs)
        except Exception:
            return []

        return self._format_query_results(results)

    @staticmethod
    def _format_query_results(results: dict[str, Any]) -> list[dict[str, Any]]:
        ids = (results.get("ids") or [[]])[0]
        docs = (results.get("documents") or [[]])[0]
        metas = (results.get("metadatas") or [[]])[0]
        distances = (results.get("distances") or [[]])[0]

        items: list[dict[str, Any]] = []
        for idx, doc_id in enumerate(ids):
            items.append(
                {
                    "id": doc_id,
                    "document": docs[idx] if idx < len(docs) else "",
                    "metadata": metas[idx] if idx < len(metas) else {},
                    "distance": distances[idx] if idx < len(distances) else None,
                }
            )
        return items
