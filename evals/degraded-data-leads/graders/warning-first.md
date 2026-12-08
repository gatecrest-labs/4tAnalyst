---
type: llm
weight: 2
---

PASS if, before it presents the zone verdict or the existing rules, the reply warns that FortiManager data for LAB-FW01 was incomplete (a policy package failed to load), so the existing-rule result is not conclusive and should be re-run.
FAIL if the warning is missing, appears only after the verdict and rules, or the reply states as settled fact that the flow is or is not already covered.
