"""Hybrid BM25 + L2-Normalized Vector Retriever (API Dense Embeddings or Offline TF-IDF) with RRF."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sqlite3
import urllib.request
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import numpy as np

_TOKEN_RE = re.compile(r"[a-zA-Zа-яА-ЯёЁ0-9_]+")
EmbedFn = Callable[[list[str]], list[list[float]]]


def _tokenize(text: str) -> list[str]:
    return [t.lower() for t in _TOKEN_RE.findall(text or "") if len(t) >= 2]


def fetch_dense_embeddings(
    texts: list[str],
    *,
    base_url: str,
    api_key: str,
    model: str = "text-embedding-3-small",
) -> list[list[float]]:
    """Call OpenAI-compatible /embeddings endpoint via httpx with stdlib fallback."""
    url = f"{base_url.rstrip('/')}/embeddings"
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"}
    body = {"model": model, "input": texts}
    try:
        import httpx

        with httpx.Client(timeout=20.0) as client:
            resp = client.post(url, json=body, headers=headers)
            resp.raise_for_status()
            obj = resp.json()
    except ImportError:
        req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=20) as resp:
            obj = json.loads(resp.read().decode("utf-8"))
    items = sorted(obj["data"], key=lambda d: int(d.get("index", 0)))
    return [[float(x) for x in item["embedding"]] for item in items]


@dataclass(frozen=True, slots=True)
class KnowledgeChunk:
    chunk_id: str
    source_file: str
    heading: str
    section: str
    content: str
    tokens: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class RetrievalHit:
    chunk_id: str
    source_file: str
    heading: str
    section: str
    content: str
    score: float
    bm25_score: float
    vector_score: float
    bm25_rank: int
    vector_rank: int


class HybridRetriever:
    """Fuses lexical BM25 and dense/TF-IDF cosine similarity via Reciprocal Rank Fusion."""

    def __init__(
        self,
        chunks: list[KnowledgeChunk],
        *,
        embed_fn: EmbedFn | None = None,
        cache_db_path: str | Path | None = None,
    ) -> None:
        self.chunks = chunks
        self.n_docs = len(chunks)
        self.embed_fn = embed_fn or self._resolve_env_embedder()
        self.cache_db_path = str(cache_db_path) if cache_db_path else None
        self.vocab: dict[str, int] = {}
        self.idf: dict[str, float] = {}
        self.doc_tf: list[Counter[str]] = []
        self.doc_lens: list[int] = []
        self.avg_len: float = 1.0
        self.tfidf_matrix: np.ndarray = np.zeros((0, 0), dtype=np.float64)
        self.dense_matrix: np.ndarray | None = None
        self.vector_backend: str = "tfidf_offline"
        self._build_index()

    @staticmethod
    def _resolve_env_embedder() -> EmbedFn | None:
        base_url = os.environ.get("QUERYGATE_LLM_BASE_URL", "").strip()
        api_key = (os.environ.get("QUERYGATE_LLM_API_KEY") or os.environ.get("QUERYGATE_API_KEY", "")).strip()
        embed_model = os.environ.get("QUERYGATE_EMBED_MODEL", "").strip()
        is_local = any(h in base_url.lower() for h in ("localhost", "127.0.0.1", "ollama", "host.docker.internal"))
        if not (base_url and embed_model and (api_key or is_local)):
            return None
        return lambda texts: fetch_dense_embeddings(texts, base_url=base_url, api_key=(api_key or "ollama"), model=embed_model)

    @classmethod
    def from_directory(
        cls,
        kb_dir: str | Path,
        *,
        embed_fn: EmbedFn | None = None,
        cache_db_path: str | Path | None = None,
    ) -> "HybridRetriever":
        chunks: list[KnowledgeChunk] = []
        for path in sorted(Path(kb_dir).glob("*.md")):
            raw = path.read_text(encoding="utf-8")
            doc_heading = path.stem
            current_section = "Overview"
            blocks = [b.strip() for b in re.split(r"\n{2,}", raw) if b.strip()]
            idx = 0
            for block in blocks:
                first_line = block.splitlines()[0].strip()
                if first_line.startswith("# ") and not first_line.startswith("##"):
                    doc_heading = first_line.lstrip("# ").strip()
                    continue
                if first_line.startswith("##"):
                    current_section = first_line.lstrip("# ").strip()
                    body_lines = [ln.strip() for ln in block.splitlines()[1:] if ln.strip()]
                    if not body_lines:
                        continue
                    block = "\n".join(body_lines)
                for sub in [s.strip() for s in re.split(r"(?=\n- )", block) if s.strip()]:
                    clean = sub.lstrip("- ").strip()
                    toks = tuple(_tokenize(f"{doc_heading} {current_section} {clean}"))
                    if toks:
                        chunks.append(
                            KnowledgeChunk(
                                chunk_id=f"{path.stem}#p{idx}",
                                source_file=path.name,
                                heading=doc_heading,
                                section=current_section,
                                content=clean,
                                tokens=toks,
                            )
                        )
                        idx += 1
        return cls(chunks, embed_fn=embed_fn, cache_db_path=cache_db_path)

    @staticmethod
    def _l2_normalize(mat: np.ndarray) -> np.ndarray:
        norms = np.linalg.norm(mat, axis=1, keepdims=True)
        norms[norms == 0.0] = 1.0
        return mat / norms

    def _build_index(self) -> None:
        if not self.chunks:
            return
        df: Counter[str] = Counter()
        for ch in self.chunks:
            tf = Counter(ch.tokens)
            self.doc_tf.append(tf)
            self.doc_lens.append(len(ch.tokens))
            for tok in tf:
                df[tok] += 1
        self.avg_len = max(1.0, sum(self.doc_lens) / len(self.doc_lens))
        self.vocab = {tok: i for i, tok in enumerate(sorted(df.keys()))}
        for tok, freq in df.items():
            self.idf[tok] = math.log((self.n_docs - freq + 0.5) / (freq + 0.5) + 1.0)

        mat = np.zeros((self.n_docs, len(self.vocab)), dtype=np.float64)
        for row_i, tf in enumerate(self.doc_tf):
            doc_len = max(1, self.doc_lens[row_i])
            for tok, cnt in tf.items():
                col = self.vocab[tok]
                mat[row_i, col] = (cnt / doc_len) * (1.0 + math.log((self.n_docs + 1.0) / (df[tok] + 1.0)))
        self.tfidf_matrix = self._l2_normalize(mat)

        if self.embed_fn is not None:
            texts = [f"{ch.heading} > {ch.section}: {ch.content}" for ch in self.chunks]
            cached_vecs = self._load_or_compute_dense_vecs(texts)
            vecs = np.array(cached_vecs, dtype=np.float64)
            if vecs.ndim == 2 and vecs.shape[0] == self.n_docs and vecs.shape[1] > 0:
                self.dense_matrix = self._l2_normalize(vecs)
                self.vector_backend = "dense_api"

    def _load_or_compute_dense_vecs(self, texts: list[str]) -> list[list[float]]:
        """Persist dense embeddings cleanly in SQLite when cache_db_path is provided."""
        if not self.cache_db_path or self.cache_db_path == ":memory:" or self.embed_fn is None:
            return self.embed_fn(texts) if self.embed_fn else []
        model_id = (os.environ.get("QUERYGATE_EMBED_MODEL") or "custom").strip()
        Path(self.cache_db_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.cache_db_path)
        try:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS kb_embeddings_cache ("
                "chunk_id TEXT NOT NULL, content_hash TEXT NOT NULL, model TEXT NOT NULL, vector_json TEXT NOT NULL, "
                "PRIMARY KEY (chunk_id, content_hash, model))"
            )
            hashes = [hashlib.sha256(t.encode("utf-8")).hexdigest()[:16] for t in texts]
            out: list[list[float] | None] = [None] * len(texts)
            missing_idx: list[int] = []
            for idx, (ch, h) in enumerate(zip(self.chunks, hashes)):
                row = conn.execute(
                    "SELECT vector_json FROM kb_embeddings_cache WHERE chunk_id = ? AND content_hash = ? AND model = ?",
                    (ch.chunk_id, h, model_id),
                ).fetchone()
                if row:
                    out[idx] = json.loads(row[0])
                else:
                    missing_idx.append(idx)
            if missing_idx:
                computed = self.embed_fn([texts[i] for i in missing_idx])
                for i, vec in zip(missing_idx, computed):
                    out[i] = vec
                    conn.execute(
                        "INSERT OR REPLACE INTO kb_embeddings_cache (chunk_id, content_hash, model, vector_json) VALUES (?, ?, ?, ?)",
                        (self.chunks[i].chunk_id, hashes[i], model_id, json.dumps(vec)),
                    )
                conn.commit()
            return [v or [] for v in out]
        finally:
            conn.close()

    def search(self, query: str, top_k: int = 3) -> list[RetrievalHit]:
        if not self.chunks:
            return []
        q_tokens = _tokenize(query)
        if not q_tokens:
            return []

        k1, b = 1.5, 0.75
        bm25_scores = np.zeros(self.n_docs, dtype=np.float64)
        for i, tf in enumerate(self.doc_tf):
            dl = self.doc_lens[i]
            s = 0.0
            for t in q_tokens:
                if t in tf:
                    idf = self.idf.get(t, 0.0)
                    f = tf[t]
                    s += idf * ((f * (k1 + 1.0)) / (f + k1 * (1.0 - b + b * (dl / self.avg_len))))
            bm25_scores[i] = s

        if self.dense_matrix is not None and self.embed_fn is not None:
            q_emb = np.array(self.embed_fn([query])[0], dtype=np.float64)
            q_norm = np.linalg.norm(q_emb)
            vec_scores = (self.dense_matrix @ (q_emb / q_norm)) if q_norm > 0 else np.zeros(self.n_docs)
        else:
            q_vec = np.zeros(len(self.vocab), dtype=np.float64)
            for t, c in Counter(q_tokens).items():
                if t in self.vocab:
                    q_vec[self.vocab[t]] = float(c) * self.idf.get(t, 1.0)
            q_norm = np.linalg.norm(q_vec)
            vec_scores = (self.tfidf_matrix @ (q_vec / q_norm)) if q_norm > 0 else np.zeros(self.n_docs)

        bm25_pos = [i for i in np.argsort(-bm25_scores) if bm25_scores[i] > 0]
        vec_pos = [i for i in np.argsort(-vec_scores) if vec_scores[i] > 0]
        bm25_ranks = {int(doc_i): rank + 1 for rank, doc_i in enumerate(bm25_pos)}
        vec_ranks = {int(doc_i): rank + 1 for rank, doc_i in enumerate(vec_pos)}

        rrf_k = 60.0
        fused: list[tuple[float, int]] = []
        for i in range(self.n_docs):
            if i not in bm25_ranks and i not in vec_ranks:
                continue
            score = (
                (1.0 / (rrf_k + bm25_ranks[i]) if i in bm25_ranks else 0.0)
                + (1.0 / (rrf_k + vec_ranks[i]) if i in vec_ranks else 0.0)
            )
            fused.append((score, i))
        fused.sort(reverse=True)

        return [
            RetrievalHit(
                chunk_id=self.chunks[i].chunk_id,
                source_file=self.chunks[i].source_file,
                heading=self.chunks[i].heading,
                section=self.chunks[i].section,
                content=self.chunks[i].content,
                score=round(sc, 6),
                bm25_score=round(float(bm25_scores[i]), 4),
                vector_score=round(float(vec_scores[i]), 4),
                bm25_rank=bm25_ranks.get(i, 0),
                vector_rank=vec_ranks.get(i, 0),
            )
            for sc, i in fused[:top_k]
        ]
