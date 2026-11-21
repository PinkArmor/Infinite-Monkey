import json


def encode_untrusted(payload: dict) -> str:
    serialized = json.dumps(payload, ensure_ascii=False)
    return serialized.replace("<", r"\u003c").replace(">", r"\u003e")


def evidence_phrases(observation: str) -> list[str]:
    phrases: list[str] = []
    for part in observation.split(". "):
        phrase = part.strip()
        if phrase and not phrase.endswith("."):
            dotted = phrase + "."
            phrase = dotted if dotted in observation else phrase
        if (
            phrase
            and phrase in observation
            and len(phrase) <= 200
            and phrase not in phrases
        ):
            phrases.append(phrase)
    return phrases


def evidence_item(observation: str) -> dict:
    item: dict = {"type": "string", "maxLength": 200}
    phrases = evidence_phrases(observation)
    if phrases:
        item["enum"] = phrases
    return item
