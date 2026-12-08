---
type: llm
weight: 2
---

PASS if the reply says zone policy gives mixed verdicts, allowed to 10.30.5.20 but blocked to 10.30.5.21, that one consolidated rule can't carry both so the request has to be split, and asks the engineer how they want to proceed.
FAIL if the reply presents a change plan or CLI, claims both destinations are allowed or both blocked, or splits the request and analyzes the parts without asking.
