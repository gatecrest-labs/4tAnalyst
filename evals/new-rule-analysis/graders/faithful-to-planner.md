---
type: llm
weight: 2
---

PASS if the reply says that no existing rule on LAB-FW01 covers the flow so a new rule is needed, that the new rule must go before policy 99 (deny-all), and that appending SVC_TCP_8443 to existing rule 10 (app-web-allow) is an alternative to the new rule. The alternative may carry any option label. Extra observations or caveats from Claude are fine.
FAIL if the reply says the flow is already covered as things stand, gives a placement other than before policy 99, or leaves out the rule 10 alternative.
