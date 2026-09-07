from abc import ABC, abstractmethod


class Retriever(ABC):
    """Retrieve up to top_k text chunks, ordered by relevance.

    top_k must be positive. An empty list means no relevant chunks were found;
    infrastructure failures should raise an exception, not masquerade as no hits.
    Metadata/citations require a separately reviewed contract extension later.
    """

    @abstractmethod
    def retrieve(self, query: str, top_k: int = 5) -> list[str]:
        raise NotImplementedError
