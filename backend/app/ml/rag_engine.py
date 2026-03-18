"""
RAG Engine using sentence-transformers + FAISS (or pure numpy cosine similarity as fallback).
Zero external API cost for embeddings.
"""
import json, pathlib, numpy as np
from typing import List

try:
    from sentence_transformers import SentenceTransformer
    # We use a lightweight model suitable for CPU
    _model = SentenceTransformer("all-MiniLM-L6-v2")  # ~80MB
    USE_ST = True
except ImportError:
    USE_ST = False

_KB: list = []
_EMBEDDINGS: np.ndarray = None

def _load_kb():
    global _KB, _EMBEDDINGS
    if _KB:
        return
    path = pathlib.Path(__file__).parent.parent.parent / "data" / "knowledge_base.json"
    if not path.exists():
        _KB = []
        return
    _KB = json.loads(path.read_text())
    if USE_ST and _KB:
        texts = [f"{e['title']} {e['content']}" for e in _KB]
        _EMBEDDINGS = _model.encode(texts, normalize_embeddings=True)

def _cosine_fallback(query: str, top_k: int = 3) -> List[dict]:
    """Keyword-overlap fallback when sentence-transformers not installed."""
    q_words = set(query.lower().split())
    scored = []
    for entry in _KB:
        doc_words = set((entry["title"] + " " + entry["content"]).lower().split())
        # Jaccard similarity / Keyword overlap
        score = len(q_words & doc_words) / (len(q_words | doc_words) + 1e-9)
        scored.append((score, entry))
    scored.sort(key=lambda x: -x[0])
    return [e for _, e in scored[:top_k]]

def retrieve_context(query: str, top_k: int = 3) -> str:
    """Return formatted context string for LLM prompt."""
    _load_kb()
    if not _KB:
        return ""

    if USE_ST and _EMBEDDINGS is not None:
        q_emb = _model.encode([query], normalize_embeddings=True)
        scores = (q_emb @ _EMBEDDINGS.T)[0]
        indices = scores.argsort()[-top_k:][::-1]
        results = [_KB[i] for i in indices]
    else:
        results = _cosine_fallback(query, top_k)
    
    ctx = []
    for r in results:
        ctx.append(f"### {r['title']}\n{r['content']}")
    return "\n\n---\n\n".join(ctx)

def retrieve_entries(query: str, top_k: int = 3) -> List[dict]:
    """Return raw knowledge base entries matching the query."""
    _load_kb()
    if not _KB:
        return []

    if USE_ST and _EMBEDDINGS is not None:
        q_emb = _model.encode([query], normalize_embeddings=True)
        scores = (q_emb @ _EMBEDDINGS.T)[0]
        indices = scores.argsort()[-top_k:][::-1]
        return [_KB[i] for i in indices]
    else:
        return _cosine_fallback(query, top_k)

if __name__ == "__main__":
    # Simple test
    test_q = "How do we detect brute force attacks?"
    print(f"Query: {test_q}")
    print("-" * 50)
    print(retrieve_context(test_q))
