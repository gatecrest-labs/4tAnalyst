# 4tAnalyst Workstation Onboarding

> **Don't use git, or just want to use the commands?** Follow the [Quick start for non-engineers](quick-start.md) instead. It installs 4tAnalyst as a Claude Code plugin, with no clone, and every command works from it, including `/sanitize-policy` and `/review-policy`.

One page to get a firewall engineer's laptop working. If you're deploying or maintaining the *server*, see `docs/installation.md` and `docs/engineer-workflow.md` §1 instead — this page is checkout/verify steps only.

You never install Python, credentials, or MCP server packages locally, and you never handle FortiManager/4THealth API keys — those live only on the central server (see `SECURITY.md`).

## 1. Get a slim checkout

A sparse checkout pulls down only the slash commands and the local report-rendering script — not the server packages, tests, or docs you don't need on a laptop:

```bash
git clone --filter=blob:none --sparse <repo-url> 4tAnalyst-workstation
cd 4tAnalyst-workstation
git sparse-checkout set .claude scripts policy_sanitize
```

`policy_sanitize` is only needed for `/sanitize-policy` / `/review-policy`; it is stdlib-only and runs with `uv run python -m policy_sanitize …` from the checkout root (requires Python 3.11+ and [uv](https://docs.astral.sh/uv/) on the laptop).

Root-level files (including `.mcp.json.example`) are always included automatically in cone mode.

Your team access to this repo is **read-only**. If you spot a bug in a skill or a naming rule it enforces, report it to the FW engineering team (see `CONTRIBUTING.md`) rather than editing your local copy.

To pick up later updates (new/changed skills, render-script fixes):

```bash
git pull
```

## 2. Install Claude Code

Install from [claude.ai/code](https://claude.ai/code). You need an Anthropic subscription (Claude Max or API access) — confirm with IT that your account is provisioned first.

## 3. Request your bearer token from the admin

Each engineer gets their own bearer token scoped to the ADOMs they need. Contact the FW engineering team lead and ask for a **4tAnalyst bearer token**. Let them know which ADOMs you need access to (e.g., "OT-ADOM and GAS-ADOM" or "all ADOMs"). They will generate the token and send it to you over a secure channel.

The token is a random hex string (64 characters). Treat it as a password:
- Do not email it in plaintext or paste it into Teams/Slack without encryption
- Do not commit it to any file in the repo
- If you suspect it was exposed, contact the admin immediately to rotate it

You will put this token into the `.mcp.json` file in the next step.

> **Admins:** see the **Issuing engineer tokens** section in `SECURITY.md` for the provisioning procedure.

> **Using your company login instead?** If the admin has turned on [per-engineer sign-in](per-engineer-sign-in.md), you can skip the static token and use an Entra access token from the Azure CLI in the same `FW_ANALYST_CLIENT_TOKEN` variable (step 4 is unchanged). It lasts about an hour, so you fetch a new one each session. If you don't have Entra access, the static token works as before.

## 4. Point Claude Code at the central server

Copy the example config and fill in your hostname:

```bash
cp .mcp.json.example .mcp.json
```

Then edit `.mcp.json` and replace the one remaining placeholder:

```json
{
  "mcpServers": {
    "4tanalyst": {
      "type": "http",
      "url": "https://<central-server>/mcp",
      "headers": {
        "Authorization": "Bearer ${FW_ANALYST_CLIENT_TOKEN}"
      }
    }
  }
}
```

Replace `<central-server>` with the hostname the admin provides. Use `https://`, not `http://` — plain HTTP is not acceptable for this data in a regulated environment (NERC CIP, HIPAA, PCI-DSS, etc.).

> **Port note:** In production the server sits behind nginx on port 443 — no port number in the URL. If the admin tells you the server is not yet behind a reverse proxy (e.g., during a pilot using direct uvicorn TLS on port 443, or temporarily on port 8000 for local testing), they will give you the full URL including the port. Use exactly what they provide.

Do **not** paste the token itself into `.mcp.json`. Claude Code expands `${VAR}` references in `.mcp.json` headers at connect time, so set `FW_ANALYST_CLIENT_TOKEN` as an environment variable instead — in your shell profile (`~/.zshrc`, `~/.bashrc`) or, better, your OS keychain if your shell setup supports sourcing secrets from it:

```bash
export FW_ANALYST_CLIENT_TOKEN="<the 64-character token from Step 3>"
```

The token handling rules from Step 3 still apply — do not email it in plaintext, do not commit it anywhere, and contact the admin immediately if you suspect it was exposed.

`.mcp.json` is gitignored — your token will never be committed to the repo. (`.mcp.json` itself carries no secret once you're using `${FW_ANALYST_CLIENT_TOKEN}`, but the gitignore entry stays as defense in depth.)

## 5. Verify

From inside `4tAnalyst-workstation`, start Claude Code and run:

```
/check-policy 10.0.0.1 10.0.0.2 tcp/443
```

A zone verdict (ALLOWED / BLOCKED / UNKNOWN) means you're done. A connection error means the server isn't reachable yet — see `docs/engineer-workflow.md` §4 (Troubleshooting) or ask the FW engineering team to confirm the hostname, token, and that the central server is running.

## Reporting Token Usage (Optional)

To have your Claude Code sessions report token counts and estimated cost to the 4tAnalyst dashboard, add the following to your `~/.claude/settings.json`:

```json
{
  "hooks": {
    "Stop": [{
      "matcher": "",
      "hooks": [{
        "type": "command",
        "command": "curl -sf -X POST https://<server>/api/usage -H \"Authorization: Bearer $FW_ANALYST_CLIENT_TOKEN\" -H 'Content-Type: application/json' -d '{\"session_id\":\"'$CLAUDE_SESSION_ID'\",\"input_tokens\":'$CLAUDE_INPUT_TOKENS',\"output_tokens\":'$CLAUDE_OUTPUT_TOKENS',\"model\":\"'$CLAUDE_MODEL'\"}' || true"
      }]
    }]
  }
}
```

Replace `<server>` with the 4tAnalyst server address. The hook reads your token from `$FW_ANALYST_CLIENT_TOKEN` automatically — no separate placeholder to fill in. The `|| true` ensures a server outage never blocks Claude Code from completing a session.

## What's next

Once connected, `docs/engineer-workflow.md` §2 walks through working an actual firewall request end-to-end with the slash commands:

| Command | What it does |
|---|---|
| `/analyze-request` | Full request analysis — zone verdict, existing rules, standards, approval chain |
| `/check-policy` | Quick zone policy verdict for a src→dst flow |
| `/missing-info` | Triage an incomplete request; drafts follow-up to the submitter |
| `/validate-rule` | Pre-submission naming and logging check |
| `/generate-peer-review` | Assembles the peer review package for second-engineer sign-off |
| `/record-decision` | Logs the approved/rejected/deferred outcome to the audit store |
| `/analyze-psirt` | Assess a Fortinet PSIRT advisory against the live fleet — per-device verdict + HTML report |
| `/analyze-hygiene` | Turn a Rule Hygiene findings export into per-finding FortiGate CLI remediation + HTML report |
| `/sanitize-policy` | Sanitize a Rule Review policy export locally (raw file never read by Claude; rename it to `export-<anything>.json` first) |
| `/review-policy` | Ranked risk review of a sanitized export → `output/policy-review/policy-review-<run-id>.html` |

If you use `/sanitize-policy`, add these deny rules to your own `~/.claude/settings.json` under `permissions.deny`: `Read(~/policy-exports/**)`, `Read(~/.local/share/4tanalyst/**)`, `Read(~/.config/4tanalyst/**)`, `Read(~/policy-mapped/**)` (the last protects map-back output, which holds real values).

---

> **Server admins / deployers:** before going live, generate your organisation's naming convention override so the tool enforces your real object-naming standards rather than the generic placeholders. See **`docs/naming-convention.md`** — it includes a ready-made AI prompt that turns your existing naming policy document (Word, PDF, or screenshot) into the override file. The file is gitignored and lives only on the server.
