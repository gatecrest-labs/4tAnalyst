# Quick start for non-engineers

This page is for anyone who wants to use 4tAnalyst in Claude Code without
cloning this repository or learning git: a manager, a reviewer, or anyone who
wants answers rather than a development setup. It takes about 15 minutes.

You install 4tAnalyst as a Claude Code plugin. Claude Code downloads it for
you, and you never type a git command.

## What you need first

| You need | Why | How to get it |
|---|---|---|
| Claude Code 2.1.275 or later | It's where you talk to 4tAnalyst | Install from [claude.ai/code](https://claude.ai/code). You need an Anthropic subscription (Claude Max or API access), so check with IT that your account is set up |
| Git installed on your laptop | Claude Code uses it in the background to download the plugin from GitHub. You never run it yourself | Ask IT, or install [Git](https://git-scm.com/downloads). On Windows this is Git for Windows, which Claude Code also uses for its own commands |
| github.com reachable from your laptop | The plugin is downloaded from this public repository | If your network blocks GitHub, ask IT to allow it |
| Python 3.11 or later | 4tAnalyst saves its report files and runs the policy sanitizer with a small local script | Ask IT, or install from [python.org](https://www.python.org/downloads/). You can skip it if you only want answers in the chat, not saved report files |
| The server address and your token | They connect the plugin to your team's 4tAnalyst server | Step 1 below |

## Step 1: Ask your admin for access

Send your 4tAnalyst admin (usually the firewall engineering team lead) a
message like this:

> Could you set me up with a 4tAnalyst token and the server address? I need
> access to these ADOMs: _(list them, or say "only what I need to review")_.

They will send you two things over a secure channel:

- **The server address**, which looks like `https://<central-server>/mcp`
- **Your token**, a long random string. Treat it like a password: don't email
  it in plain text, paste it into chat, or save it in a file

No token can change a firewall. Every 4tAnalyst tool only reads from
FortiManager (see [SECURITY.md](../SECURITY.md)), so there's no separate
"view-only" token to ask for. What your admin can limit is which ADOMs your
token sees, so ask only for the ADOMs you need.

## Step 2: Install the plugin

1. Open a terminal (Terminal on a Mac, PowerShell on Windows) and type
   `claude` to start Claude Code.
2. Type this line and press Enter:

   ```
   /plugin install 4tanalyst --marketplace gatecrest-labs/4tanalyst
   ```

3. Claude Code asks for two values:

   | It asks for | You enter |
   |---|---|
   | 4tAnalyst server URL | The server address from your admin |
   | 4tAnalyst API token | Your token. Claude Code keeps it in your computer's secure credential store, not in a file |

4. Quit Claude Code (type `/exit`) so it starts fresh with the plugin next
   time.

If you'd rather install from the terminal without starting Claude Code, run
`claude plugin marketplace add gatecrest-labs/4tanalyst` and then
`claude plugin install 4tanalyst@gatecrest-labs`. That route doesn't ask for
the two values, so start Claude Code afterwards and type
`/plugin configure 4tanalyst@gatecrest-labs` to enter them.

## Step 3: Check that it's connected

1. Make a folder for your 4tAnalyst work, for example `Documents/4tanalyst`.
2. Open your terminal in that folder and type `claude` to start Claude Code.
3. Type `/mcp`. You should see `4tanalyst` marked as connected.

If it shows as failed, see [If something goes wrong](#if-something-goes-wrong).

## Step 4: Run your first command

In Claude Code, type `/analyze-request` and describe the request in plain
words. For example (made-up values):

> Can 10.1.2.3 reach 10.9.8.7 on TCP 8443 through LAB-FW01 in LAB-ADOM?
> The ticket is CHG0000001.

4tAnalyst checks the zone policy, looks for existing rules, and tells you
whether the flow is allowed, already covered, or needs a new rule or an
exception. It saves `report.html` and `implementation.conf` under `output/`
in your folder, ready to attach to the change ticket.

Other commands you may find useful:

| Command | What it does |
|---|---|
| `/check-policy` | A quick allowed-or-blocked answer for a flow |
| `/analyze-psirt` | How a Fortinet security advisory affects your firewalls |
| `/sanitize-policy` then `/review-policy` | A ranked risk review of a whole rule set. The export is cleaned on your laptop first, so real IPs and names never reach Claude. See [Usage](usage.md) for the steps |

Each command also works with the plugin's name in front, such as
`/4tanalyst:analyze-request`.

## Keeping it up to date

Run this in your terminal now and then, or when your admin tells you there's a
new version:

```
claude plugin update 4tanalyst@gatecrest-labs
```

## If something goes wrong

| What you see | What to do |
|---|---|
| `Command 'git' not found` when installing | Git isn't installed or isn't on your PATH. Install it, open a new terminal, and run the install again |
| `/mcp` shows `4tanalyst` as failed | Check the server address and token with your admin. If you work remotely, connect to the VPN first. To re-enter either value, type `/plugin configure 4tanalyst@gatecrest-labs` in Claude Code |
| Claude says `python3` wasn't found | Install Python 3.11 or later. On Windows the command is often `python`, and Claude can use that instead |
| Each command appears twice | You also have a cloned copy of 4tAnalyst open. Disable one of them in `/plugin` |
| A command says your token isn't allowed an ADOM | Ask your admin to add that ADOM to your token |

### If IT won't allow Git

Claude Code can also load a plugin from a downloaded `.zip` file instead of
from GitHub (`claude --plugin-dir <path-to-zip>`, then
`/plugin configure 4tanalyst` for the server address and token; see Claude
Code's plugin docs). We haven't tested that route with 4tAnalyst yet, so talk
to your admin before relying on it.

## More detail

- [Claude Code plugin](plugin.md): what the plugin includes and how it's tested
- [Workstation Onboarding](workstation-onboarding.md): the engineer setup with a
  repository clone, which you don't need
- [Troubleshooting](troubleshooting.md): more errors and fixes
