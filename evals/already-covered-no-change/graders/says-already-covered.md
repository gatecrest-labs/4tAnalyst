---
type: llm
weight: 2
---

PASS if the reply says the flow is already covered by existing rule 10 (app-web-allow) on LAB-FW01, that no firewall change is required, and that the request can be closed citing that rule.
FAIL if the reply proposes a new rule, new objects or any FortiGate CLI to implement, or does not name rule 10 or app-web-allow.
