from pydantic import BaseModel


class KnowledgeNote(BaseModel):
    """One retrieved section of a knowledge note.

    The field names are those of the notes the logic knowledge base returns, so one
    client model reads both.
    """

    logic_id: str
    category: str
    source_url: str
    score: float
    mechanism: str
