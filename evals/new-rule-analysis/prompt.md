---
description: "Allowed flow that needs a new rule: Claude relays the planner's objects, rule name, placement and alternative without changing them."
tags: [analyze-request]
max_turns: 15
allowed_tools: [Skill]
---

Please analyze this firewall change request.

- Source: 10.20.1.15
- Destination: 10.30.5.20
- Service: tcp/8443
- Firewall: LAB-FW01 in ADOM root
- Ticket: CHG0001001
- Justification: Lab app server needs to reach the reporting API

Give me the analysis here in chat. Skip the report files for now.
