---
logic_id: LOGIC-IDOR-009
category: file_object_reference
source_url: https://medium.com/@a13h1/900-idor-unauthorized-access-to-form-attachments-via-direct-api-2eb6fed81030
---

Files, attachments, exports, and static resources can also be protected objects. A direct API or storage URL may accept a filename, attachment identifier, or object key without checking the current actor's relationship to the file. Guessing is not required when the reference is numeric, sequential, disclosed, or accepted as a filename. Authorization belongs at the object lookup, including direct download paths.
