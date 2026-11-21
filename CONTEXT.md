# Authentication knowledge

The language for authentication and authorization source material, their
retrieval notes, research provenance, and evaluation artifacts. Authentication
and Authorization each have a separate knowledge corpus and FAISS index. This
file does not cover injection analyzers.

## Language

**Knowledge note**:
One short retrieval unit in the authentication corpus. One note is one chunk.
_Avoid_: blog post, article, extracted document, source document

**Corpus**:
The set of knowledge notes the authentication index is built from.
_Avoid_: source collection, extracted documents

**Source document**:
An original article or guide kept as collected, in whatever format it arrived.
_Avoid_: knowledge note, corpus entry, research backlog

**Extracted document**:
The normalized text of one source document. Missing sections stay missing.
_Avoid_: knowledge note, chunk

**Source**:
The publisher or origin of a document, such as Medium, PortSwigger, OWASP, or a personal blog.
_Avoid_: topic, category

**Topic**:
A technical subject assigned while reading a source document.
_Avoid_: category, source

**Category**:
One of the six retrieval labels on a knowledge note.
_Avoid_: topic, source

**Research backlog**:
A deferred authentication scenario that is not in the current lab.
_Avoid_: source document, source collection
