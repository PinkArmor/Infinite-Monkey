---
logic_id: LOGIC-CTX-008
category: context_referer_origin_trust
source_url: https://cwe.mitre.org/data/definitions/290.html
---

Context-dependent location or network-origin checks that inspect X-Forwarded-For, X-Real-IP, or X-Client-IP headers instead of authenticated server context allow external callers to impersonate 127.0.0.1 or internal gateway addresses. Spoofing loopback or corporate proxy headers unlocks restricted admin, debug, or export actions.
