import json
from dataclasses import dataclass
from pathlib import Path

import faiss
import numpy as np
from sentence_transformers import SentenceTransformer

from app.rag.logic_notes import (
    INDEX_DIR,
    LogicIndexError,
    LogicNote,
    corpus_hash,
)

_MODEL_NAME = "BAAI/bge-small-en-v1.5"
_QUERY_PREFIX = "Represent this sentence for searching relevant passages: "


@dataclass(frozen=True)
class LogicHit:
    logic_id: str
    category: str
    source_url: str
    text: str
    score: float


class LogicIndex:
    def __init__(self, model: SentenceTransformer, notes: list[LogicNote], index):
        self._model = model
        self._notes = notes
        self._index = index

    @classmethod
    def build(cls, notes: list[LogicNote]) -> "LogicIndex":
        model = SentenceTransformer(_MODEL_NAME)
        vectors = _encode(model, [note.text for note in notes], query=False)
        index = faiss.IndexFlatIP(vectors.shape[1])
        index.add(vectors)
        return cls(model, notes, index)

    def search(self, query: str, top_k: int = 5) -> list[LogicHit]:
        if top_k <= 0:
            raise ValueError("top_k must be positive")
        vector = _encode(self._model, [query], query=True)
        scores, row_ids = self._index.search(vector, top_k)
        hits: list[LogicHit] = []
        for score, row_id in zip(scores[0], row_ids[0], strict=True):
            if row_id < 0:
                continue
            note = self._notes[int(row_id)]
            hits.append(
                LogicHit(
                    logic_id=note.logic_id,
                    category=note.category,
                    source_url=note.source_url,
                    text=note.text,
                    score=float(score),
                )
            )
        return hits

    def save(
        self,
        directory: Path = INDEX_DIR,
        index_filename: str = "authentication.faiss",
        corpus_name: str | None = None,
    ) -> None:
        directory.mkdir(parents=True, exist_ok=True)
        faiss.write_index(self._index, str(directory / index_filename))
        metadata = [
            {
                "logic_id": note.logic_id,
                "category": note.category,
                "source_url": note.source_url,
                "text": note.text,
            }
            for note in self._notes
        ]
        _write_json(directory / "metadata.json", metadata)
        manifest = {
            "embedding_model": _MODEL_NAME,
            "dimension": int(self._index.d),
            "note_count": len(self._notes),
            "corpus_hash": corpus_hash(self._notes),
        }
        if corpus_name:
            manifest["corpus"] = corpus_name
        _write_json(directory / "manifest.json", manifest)

    @classmethod
    def load(
        cls,
        directory: Path,
        notes: list[LogicNote],
        index_filename: str = "authentication.faiss",
        corpus_name: str | None = None,
    ) -> "LogicIndex":
        manifest = _read_manifest(directory, notes, index_filename, corpus_name)
        metadata = json.loads((directory / "metadata.json").read_text(encoding="utf-8"))
        by_id = {note.logic_id: note for note in notes}
        ordered: list[LogicNote] = []
        for row in metadata:
            note = by_id.get(row.get("logic_id"))
            if (
                note is None
                or note.text != row.get("text")
                or note.category != row.get("category")
                or note.source_url != row.get("source_url")
            ):
                raise LogicIndexError("Index metadata does not match the logic notes.")
            ordered.append(note)
        if len(ordered) != len(notes):
            raise LogicIndexError("Index metadata does not match the logic notes.")
        model = SentenceTransformer(_MODEL_NAME)
        index = faiss.read_index(str(directory / index_filename))
        if index.d != manifest["dimension"] or index.ntotal != len(ordered):
            raise LogicIndexError("Index does not match its manifest.")
        return cls(model, ordered, index)


def _read_manifest(
    directory: Path,
    notes: list[LogicNote],
    index_filename: str = "authentication.faiss",
    corpus_name: str | None = None,
) -> dict:
    path = directory / "manifest.json"
    faiss_path = directory / index_filename
    metadata_path = directory / "metadata.json"
    if not path.is_file() or not faiss_path.is_file() or not metadata_path.is_file():
        raise LogicIndexError("Logic index is missing. Rebuild the index.")
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if (
        manifest.get("embedding_model") != _MODEL_NAME
        or manifest.get("note_count") != len(notes)
        or manifest.get("corpus_hash") != corpus_hash(notes)
    ):
        raise LogicIndexError(
            "Logic index does not match the logic notes. Rebuild the index."
        )
    recorded = manifest.get("corpus")
    if corpus_name and recorded not in {None, corpus_name}:
        raise LogicIndexError("Logic index corpus does not match the notes.")
    return manifest


def _write_json(path: Path, payload) -> None:
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _encode(model: SentenceTransformer, texts: list[str], *, query: bool):
    prepared = [_QUERY_PREFIX + text for text in texts] if query else texts
    vectors = model.encode(prepared, normalize_embeddings=True)
    return np.asarray(vectors, dtype=np.float32)
