"""Lazy-loading FAISS retrieval service for JWT and OAuth logic notes."""

import threading
from pathlib import Path

from app.domain.models.http_transaction import HttpTransaction
from app.rag.jwt_oauth_query import build_jwt_oauth_observation
from app.rag.logic_notes import jwt_oauth_corpus, load_logic_notes


class JwtOauthRetrievalService:
    """Loads the embedding model on the first retrieval, not at process startup."""

    def __init__(
        self,
        index=None,
        index_dir: Path | None = None,
        notes_dir: Path | None = None,
    ):
        corpus = jwt_oauth_corpus()
        self._index = index
        self._index_dir = corpus.index_dir if index_dir is None else index_dir
        self._notes_dir = corpus.notes_dir if notes_dir is None else notes_dir
        self._index_filename = corpus.index_filename
        self._corpus_name = corpus.name
        self._lock = threading.Lock()

    def retrieve(self, transaction: HttpTransaction, top_k: int = 5):
        index = self._loaded_index()
        query = build_jwt_oauth_observation(transaction)
        return index.search(query, top_k=top_k)

    def _loaded_index(self):
        if self._index is not None:
            return self._index
        with self._lock:
            if self._index is None:
                from app.rag.logic_index import LogicIndex

                notes = load_logic_notes(self._notes_dir)
                self._index = LogicIndex.load(
                    self._index_dir,
                    notes,
                    index_filename=self._index_filename,
                    corpus_name=self._corpus_name,
                )
        return self._index
