from app.rag.logic_index import LogicIndex
from app.rag.logic_notes import authorization_corpus, load_logic_notes


def main() -> None:
    corpus = authorization_corpus()
    notes = load_logic_notes(corpus.notes_dir)
    LogicIndex.build(notes).save(
        corpus.index_dir,
        corpus.index_filename,
        corpus.name,
    )
    print(f"Wrote {len(notes)} notes to {corpus.index_dir}")


if __name__ == "__main__":
    main()
