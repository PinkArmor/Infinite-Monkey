---
logic_id: LOGIC-JWT-006
category: jwt_weak_hmac_or_alg_confusion
source_url: https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html
---

Symmetric HMAC JWT algorithms such as HS256 rely on a high-entropy secret shared by issuer and verifier. Weak, default, or short signing secrets allow offline brute-force recovery and arbitrary token forgery. A captured HS256 token does not prove weak key entropy; verification requires checking secret strength against bounded known test keys or reviewing server key management.
