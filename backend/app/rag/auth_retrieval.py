import threading
from pathlib import Path

from app.domain.models.http_transaction import HttpTransaction
from app.rag.auth_query import build_observation_query
from app.rag.logic_notes import INDEX_DIR, load_logic_notes


class AuthenticationRetrievalService:
    """Loads the embedding model on the first retrieval, not at process startup."""

    def __init__(
        self,
        index=None,
        index_dir: Path | None = None,
        notes_dir: Path | None = None,
    ):
        self._index = index
        self._index_dir = INDEX_DIR if index_dir is None else index_dir
        self._notes_dir = notes_dir
        self._lock = threading.Lock()

    def retrieve(self, transaction: HttpTransaction, top_k: int = 5):
        index = self._loaded_index()
        query = build_observation_query(transaction)
        return index.search(query, top_k=top_k)

    def _loaded_index(self):
        if self._index is not None:
            return self._index
        with self._lock:
            if self._index is None:
                from app.rag.logic_index import LogicIndex

                notes = (
                    load_logic_notes()
                    if self._notes_dir is None
                    else load_logic_notes(self._notes_dir)
                )
                self._index = LogicIndex.load(self._index_dir, notes)
        return self._index
