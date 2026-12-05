---
logic_id: LOGIC-CTX-003
category: context_workflow_step_skip
source_url: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/06-Test_for_the_Circumvention_of_Work_Flows
---

Workflow circumvention arises when a multi-stage wizard or transfer action validates preconditions only in the UI or in step 2, while the finalize or complete endpoint trusts hidden parameters or previously entered draft fields. Direct requests to /confirm, /finalize, or /complete without completing prerequisite steps confirm missing state-machine enforcement.
