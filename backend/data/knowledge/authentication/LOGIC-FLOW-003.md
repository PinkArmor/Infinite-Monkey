---
logic_id: LOGIC-FLOW-003
category: authentication_workflow
source_url: https://medium.com/@mohamedramadan.mh7/how-i-got-a-free-order-by-bypassing-login-my-first-real-world-bug-38798b79a9d7
---

A multi-step workflow can trust a completion value supplied by the client, such as a paid flag, verified flag, approval state, or step number. The server then performs the next business action without proving that the earlier check actually ran. The observable signal is a success response or changed protected state even though the request contains only client-controlled workflow state. Server-side step transitions must be bound to the authenticated principal and reconstructed from trusted state rather than accepted as input.
