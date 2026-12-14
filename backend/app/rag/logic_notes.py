import hashlib
from dataclasses import dataclass
from pathlib import Path

_KNOWLEDGE_DIR = (
    Path(__file__).resolve().parents[2] / "data" / "knowledge" / "authentication"
)

PARSER_FAMILY = frozenset({"parser_content_type", "missing_field_loose_comparison"})
INDEX_DIR = Path(__file__).resolve().parents[2] / "data" / "indexes" / "authentication"


class LogicIndexError(Exception):
    """The on-disk index is missing or does not match the logic notes."""


AuthenticationIndexError = LogicIndexError


@dataclass(frozen=True)
class KnowledgeCorpus:
    name: str
    notes_dir: Path
    index_dir: Path
    index_filename: str


def authentication_corpus() -> KnowledgeCorpus:
    return KnowledgeCorpus(
        "authentication",
        _KNOWLEDGE_DIR,
        INDEX_DIR,
        "authentication.faiss",
    )


def authorization_corpus() -> KnowledgeCorpus:
    root = _KNOWLEDGE_DIR.parent
    indexes = INDEX_DIR.parent
    return KnowledgeCorpus(
        "authorization",
        root / "authorization",
        indexes / "authorization",
        "authorization.faiss",
    )


def jwt_oauth_corpus() -> KnowledgeCorpus:
    root = _KNOWLEDGE_DIR.parent
    indexes = INDEX_DIR.parent
    return KnowledgeCorpus(
        "jwt_oauth",
        root / "jwt_oauth",
        indexes / "jwt_oauth",
        "jwt_oauth.faiss",
    )


def context_access_control_corpus() -> KnowledgeCorpus:
    root = _KNOWLEDGE_DIR.parent
    indexes = INDEX_DIR.parent
    return KnowledgeCorpus(
        "context_access_control",
        root / "context_access_control",
        indexes / "context_access_control",
        "context_access_control.faiss",
    )


@dataclass(frozen=True)
class LogicNote:
    logic_id: str
    category: str
    source_url: str
    text: str


def corpus_hash(notes: list[LogicNote]) -> str:
    digest = hashlib.sha256()
    for note in sorted(notes, key=lambda item: item.logic_id):
        digest.update(note.logic_id.encode())
        digest.update(b"\0")
        digest.update(note.text.encode())
        digest.update(b"\0")
    return digest.hexdigest()


def load_logic_notes(directory: Path = _KNOWLEDGE_DIR) -> list[LogicNote]:
    paths = sorted(directory.glob("LOGIC-*.md"))
    if not paths:
        raise FileNotFoundError(f"No logic notes in {directory}")
    return [_parse_note(path) for path in paths]


def _parse_note(path: Path) -> LogicNote:
    raw = path.read_text(encoding="utf-8")
    if not raw.startswith("---\n"):
        raise ValueError(f"{path.name} is missing front matter")
    end = raw.find("\n---\n", 4)
    if end < 0:
        raise ValueError(f"{path.name} has unclosed front matter")
    fields: dict[str, str] = {}
    for line in raw[4:end].splitlines():
        key, separator, value = line.partition(": ")
        if not separator or not key:
            raise ValueError(f"{path.name} has an unreadable field")
        fields[key] = value.strip()
    text = raw[end + 5 :].strip()
    if not text:
        raise ValueError(f"{path.name} has an empty logic note")
    try:
        return LogicNote(
            logic_id=fields["logic_id"],
            category=fields["category"],
            source_url=fields["source_url"],
            text=text,
        )
    except KeyError as exc:
        raise ValueError(f"{path.name} is missing {exc.args[0]}") from exc
