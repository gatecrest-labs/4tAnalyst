---
description: "Flow an existing rule already permits: Claude says no change is needed and generates no CLI."
tags: [analyze-request]
max_turns: 15
allowed_tools: [Skill]
---

Can you check this change request for me?

- Source: 10.20.1.15
- Destination: 10.30.5.20
- Service: 443
- Firewall: LAB-FW01, ADOM root
- Ticket: CHG0001002
- Justification: Lab app server needs to reach the reporting API

Give me the analysis here in chat. Skip the report files for now.
