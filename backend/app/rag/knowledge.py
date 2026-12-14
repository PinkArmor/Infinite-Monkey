"""Knowledge-base ingestion: load family notes and split them into chunks.

Corpus files live in ``app/rag/corpus/<family>/*.md``, one file per weakness or
variant. Each file starts with a small front matter block (``family``, ``title``,
``sources`` list, optional ``weaknesses`` list) followed by ``## `` sections:
Mechanism, Trigger conditions and Confirmation. One section becomes one chunk; a
long section is split at paragraph boundaries so every chunk stays under
``max_chars``. Only the subset of YAML used by the corpus is parsed, so no YAML
dependency is needed.

``weaknesses`` names the analyzer weaknesses a note explains. Retrieval does not
read it: it labels the note for the retrieval benchmark and for the test that
every weakness a family can report has a note.
"""

import re
import textwrap
from dataclasses import dataclass
from pathlib import Path

CORPUS_DIR = Path(__file__).resolve().parent / "corpus"
MAX_CHUNK_CHARS = 1200
_SLUG = re.compile(r"[^a-z0-9]+")


class CorpusError(ValueError):
    """A corpus file is malformed; the message names the file."""


@dataclass(frozen=True)
class KnowledgeChunk:
    id: str
    family: str
    title: str
    heading: str
    text: str
    sources: tuple[str, ...]
    weaknesses: tuple[str, ...] = ()

    @property
    def note(self) -> str:
        """Id of the file the chunk comes from: ``<family>/<file stem>``."""
        return self.id.split("#", 1)[0]

    def render(self) -> str:
        """Text handed to the model: heading, body and where it came from."""
        source = f" (source: {self.sources[0]})" if self.sources else ""
        return f"[{self.title} - {self.heading}] {self.text}{source}"


def _slug(text: str) -> str:
    return _SLUG.sub("-", text.lower()).strip("-")


def _front_matter(path: Path, text: str) -> tuple[dict[str, object], str]:
    if not text.startswith("---\n"):
        raise CorpusError(f"{path}: missing front matter")
    end = text.find("\n---\n", 4)
    if end < 0:
        raise CorpusError(f"{path}: unterminated front matter")
    meta: dict[str, object] = {}
    current_list: list[str] | None = None
    for line in text[4:end].splitlines():
        if not line.strip():
            continue
        if line.startswith("  - ") and current_list is not None:
            current_list.append(line[4:].strip())
            continue
        key, sep, value = line.partition(":")
        if not sep or not key.strip():
            raise CorpusError(f"{path}: bad front matter line {line!r}")
        if value.strip():
            meta[key.strip()] = value.strip()
            current_list = None
        else:
            current_list = []
            meta[key.strip()] = current_list
    return meta, text[end + 5 :]


def _pack(paragraphs: list[str], max_chars: int) -> list[str]:
    """Join paragraphs into pieces no longer than ``max_chars`` when possible."""
    pieces: list[str] = []
    current = ""
    bounded = [
        part
        for paragraph in paragraphs
        for part in textwrap.wrap(
            paragraph, width=max_chars, break_long_words=True, break_on_hyphens=False
        )
    ]
    for paragraph in bounded:
        candidate = f"{current}\n\n{paragraph}" if current else paragraph
        if current and len(candidate) > max_chars:
            pieces.append(current)
            current = paragraph
        else:
            current = candidate
    if current:
        pieces.append(current)
    return pieces


def chunk_document(
    path: Path, text: str, max_chars: int = MAX_CHUNK_CHARS
) -> list[KnowledgeChunk]:
    if max_chars <= 0:
        raise CorpusError(f"{path}: max_chars must be positive")
    meta, body = _front_matter(path, text)
    family, title = meta.get("family"), meta.get("title")
    sources = meta.get("sources", [])
    if not isinstance(family, str) or not isinstance(title, str):
        raise CorpusError(f"{path}: front matter needs family and title")
    if not isinstance(sources, list) or not sources:
        raise CorpusError(f"{path}: front matter needs a sources list")
    weaknesses = meta.get("weaknesses", [])
    if not isinstance(weaknesses, list):
        raise CorpusError(f"{path}: weaknesses must be a list")
    if path.parent.name != family:
        raise CorpusError(f"{path}: folder must match family {family!r}")
    sections = re.split(r"^## +", body, flags=re.MULTILINE)
    if sections[0].strip():
        raise CorpusError(f"{path}: text before the first '## ' section")
    chunks: list[KnowledgeChunk] = []
    for section in sections[1:]:
        heading, _, content = section.partition("\n")
        paragraphs = [
            " ".join(p.split()) for p in re.split(r"\n\s*\n", content) if p.strip()
        ]
        if not heading.strip() or not paragraphs:
            raise CorpusError(f"{path}: empty section {heading.strip()!r}")
        pieces = _pack(paragraphs, max_chars)
        base = f"{family}/{path.stem}#{_slug(heading)}"
        for index, piece in enumerate(pieces):
            chunks.append(
                KnowledgeChunk(
                    id=base if len(pieces) == 1 else f"{base}-{index + 1}",
                    family=family,
                    title=title,
                    heading=heading.strip(),
                    text=piece,
                    sources=tuple(sources),
                    weaknesses=tuple(weaknesses),
                )
            )
    return chunks


def load_corpus(
    root: Path = CORPUS_DIR, max_chars: int = MAX_CHUNK_CHARS
) -> list[KnowledgeChunk]:
    """Every chunk under ``root``, in path order; ids are unique."""
    chunks: list[KnowledgeChunk] = []
    for path in sorted(root.glob("*/*.md")):
        chunks.extend(chunk_document(path, path.read_text(encoding="utf-8"), max_chars))
    ids = [chunk.id for chunk in chunks]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        raise CorpusError(f"duplicate chunk ids: {', '.join(duplicates)}")
    return chunks
