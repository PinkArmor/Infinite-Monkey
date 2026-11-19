import threading

from app.domain.models.http_transaction import HttpTransaction
from app.rag.authorization_query import build_authorization_observation
from app.rag.logic_index import LogicIndex
from app.rag.logic_notes import authorization_corpus, load_logic_notes


class AuthorizationRetrievalService:
    """Embedding plus FAISS. This step does not call Qwen."""

    def __init__(self, index=None):
        self._index = index
        self._lock = threading.Lock()
        self._corpus = authorization_corpus()

    def retrieve(self, transaction: HttpTransaction, top_k: int = 5):
        query = build_authorization_observation(transaction)
        return self._loaded_index().search(query, top_k=top_k)

    def search(self, text: str, top_k: int = 3):
        return self._loaded_index().search(text, top_k=top_k)

    def _loaded_index(self):
        if self._index is not None:
            return self._index
        with self._lock:
            if self._index is None:
                notes = load_logic_notes(self._corpus.notes_dir)
                self._index = LogicIndex.load(
                    self._corpus.index_dir,
                    notes,
                    self._corpus.index_filename,
                    self._corpus.name,
                )
        return self._index
