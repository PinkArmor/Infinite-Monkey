"""Families of the second knowledge base (Tài): every family analyzer may retrieve.

Until ADR 008 the two injection families were excluded (ADR 002). The other injection
families (XSS, SSTI, OS command injection, XXE) have no family analyzer here and still
use rules and prompts only.
"""

RAG_FAMILIES = frozenset(
    {
        "sql_injection",
        "nosql_injection",
        "mfa",
        "password_reset",
        "vertical_access_control",
    }
)
