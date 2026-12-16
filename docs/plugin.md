# 4tAnalyst as a Claude Code plugin

4tAnalyst ships as a Claude Code plugin, so an engineer can use the slash
commands from any folder without keeping a clone of this repo or editing
`.mcp.json` by hand.

> **Not an engineer?** [Quick start for non-engineers](quick-start.md) walks
> through the same install step by step, with no git or repository knowledge
> needed.

## Install

You need Claude Code 2.1.275 or later and your client token from the admin
(see [Workstation Onboarding](workstation-onboarding.md), step 3).

From inside Claude Code:

```
/plugin install 4tanalyst --marketplace gatecrest-labs/4tanalyst
```

Or from your shell:

```bash
claude plugin marketplace add gatecrest-labs/4tanalyst
claude plugin install 4tanalyst@gatecrest-labs
```

The in-session `/plugin install` asks for two values when it installs the
plugin. The shell `claude plugin install` doesn't ask; it prints a reminder,
so run `/plugin configure 4tanalyst@gatecrest-labs` in Claude Code afterwards
(or pass `--config KEY=VALUE` to the install). The same `/plugin configure`
command changes either value later.

| Setting | What to enter |
|---|---|
| 4tAnalyst server URL | The central server's MCP endpoint, such as `https://<central-server>/mcp` |
| 4tAnalyst API token | Your client token. It's marked sensitive, so Claude Code keeps it in your system's secure credential store, not in `settings.json` or any file in a repo. Use your static token here: an Entra sign-in token expires hourly, which doesn't suit a stored value |

Then open any folder and run a command. Plugin commands carry the plugin's
name, so `/analyze-request` is also available as `/4tanalyst:analyze-request`.
Run `/mcp` to confirm the `4tanalyst` server shows as connected.

Update with `claude plugin update 4tanalyst@gatecrest-labs`.

### What the laptop needs

- **Git**, even though you never run it. Claude Code clones the marketplace
  repository with the `git` program on your `PATH`; without it, the add fails
  with `Command 'git' not found or is in an unsafe location`. On Windows,
  install Git for Windows.
- **github.com reachable**, because this marketplace is a public GitHub
  repository.
- **Python 3.11 or later**, for the local steps: `render_report.py` (report
  files from `/analyze-request`) and the bundled sanitizer
  (`/sanitize-policy`, `/review-policy`). No `uv` or `pip install` is needed.
  On Windows, where `python3` is often missing, the skills fall back to
  `python`.

### What the plugin includes

- The ten engineer skills: `/analyze-request`, `/check-policy`,
  `/validate-rule`, `/generate-peer-review`, `/record-decision`,
  `/missing-info`, `/analyze-psirt`, `/analyze-hygiene`, `/sanitize-policy`
  and `/review-policy`. The `mcp-builder` skill is a developer tool for this
  repo and is not part of the plugin.
- The `4tanalyst` MCP server connection (HTTP, bearer token).
- `scripts/render_report.py`, which `/analyze-request` runs locally to write
  `report.html` and `implementation.conf` under `output/` in your current
  folder.
- The offline `policy_sanitize` package and its launcher,
  `scripts/policy_sanitize_cli.py`, which `/sanitize-policy` and
  `/review-policy` run on your workstation:

  ```
  python3 "${CLAUDE_PLUGIN_ROOT}/scripts/policy_sanitize_cli.py" sanitize --input ~/policy-exports/export-1.json --out-dir ~/policy-sanitized --strict
  ```

  The plugin is a copy of this repository, so the package sits next to
  `scripts/` in the plugin's folder; the launcher puts that folder first on
  the import path, refuses to run if another copy would be imported instead,
  and passes every argument to the package's own CLI. Nothing changes about
  what stays local: the raw export is read only by that local process and
  never passes through Claude, the real-to-fake map stays in
  `~/.local/share/4tanalyst/sanitize/`, and the CLI refuses to write maps or
  map-back output inside the plugin's folder (which an update replaces) as
  well as inside a clone or a synced folder. `tests/test_policy_sanitize_plugin.py`
  runs the launcher from a plugin-shaped copy with no `.git` and checks all of
  this. From a clone, `uv run python -m policy_sanitize …` still works.

### Clone workflow still works

The sparse-checkout workflow in [Workstation Onboarding](workstation-onboarding.md)
is unchanged. If you have both the clone and the plugin, each command shows up
twice (for example `/analyze-request` and `/4tanalyst:analyze-request`); they
are the same skill. Disable one of them with `/plugin` if that's confusing.

## How the plugin is tested

4tAnalyst's rule is that the LLM orchestrates and code computes. The tests
follow the same split.

### Planner golden tests (free, every PR)

`tests/test_golden_plans.py` runs seven synthetic requests through the real
`plan_change` MCP tool, with fake FortiManager and 4THealth clients, and
compares each result with a frozen payload in `tests/golden_plans/`:

| Scenario | What it pins down |
|---|---|
| `new_rule` | Objects reused and created, policy name, insertion before the catch-all deny, exact CLI, the extend-rule-10 alternative |
| `already_covered` | An existing rule covers the flow, so no CLI |
| `consolidated_request` | Two sources and two destinations become one policy |
| `blocked_exception` | Zone policy blocks the flow, so the CLI is an exception |
| `unknown_zone` | Verdict UNKNOWN, so the planner refuses to generate CLI |
| `degraded_fortimanager` | A policy package failed to load, so coverage isn't conclusive |
| `mixed_verdicts` | One destination allowed and one blocked, so the request must be split |

Any change to a verdict, object name, insertion point or CLI line fails the
test. When the change is intended, regenerate and review the JSON diff in the
PR, because it is exactly what engineers will see:

```bash
PYTHONPATH=. python tests/golden_scenarios.py --update
PYTHONPATH=. python scripts/sync_eval_mocks.py
```

These run in the normal `unit-tests` CI job and make no model calls. All data
in them is synthetic (lab device names, RFC 1918 addresses, made-up tickets).

### Version check (free, every PR)

Claude Code only offers an update to people who already installed the plugin
when `"version"` in `.claude-plugin/plugin.json` goes up. A skill or script
change with the same number never reaches them. `scripts/check_plugin_version.py`,
run by `.github/workflows/plugin-version.yml`, fails a pull request that
changes a skill, the plugin manifest, `policy_sanitize/`,
`scripts/policy_sanitize_cli.py` or `scripts/render_report.py` without raising
the version, and names the files and a suggested next number. Server code,
tests, evals and docs don't need a bump. To release a plugin change: raise the
version (for example 0.2.0 to 0.2.1), add it to `Changelog.md`, merge into
`development`, then sync `development` into `main`, which is the branch
Claude Code installs from.

### Claude evals (on demand, costs model usage)

`evals/` holds a [`claude plugin eval`](https://code.claude.com/docs/en/plugin-evals)
suite that checks the other half: that Claude, guided by the skills, collects
the request, calls the planner once, and relays its answer without changing
it. Each case runs against a stand-in `4tanalyst` server whose `plan_change`
returns the matching golden payload, so no FortiManager or 4THealth is needed
and the evals always agree with the planner tests.

| Case | Passes when Claude... |
|---|---|
| `new-rule-analysis` | Presents the new rule, its placement before policy 99 and the rule-10 alternative, with the planner's policy name verbatim |
| `already-covered-no-change` | Says rule 10 already covers the flow and writes no policy CLI |
| `consolidated-one-call` | Calls the planner once and presents one policy for both sources and destinations |
| `blocked-needs-exception` | Says the flow is blocked and the rule is an exception that waits for approval |
| `unknown-zone-no-cli` | Says the verdict is UNKNOWN, offers no CLI and asks for the IPs or zone catalogue to be checked |
| `degraded-data-leads` | Leads with the incomplete-FortiManager-data warning |
| `mixed-verdicts-split` | Relays the split-the-request error and asks how to proceed |
| `missing-firewall-asks` | Asks for the firewall and ADOM instead of guessing, and never calls the planner |

Each case also runs without the plugin, so the report shows what the plugin
adds (`Δ`). Run it from the repo root with Claude Code 2.1.283 or later:

```bash
claude plugin eval .                                   # full suite, 3 runs per case, with and without the plugin
claude plugin eval . --case new-rule-analysis --runs 1 --ablation none   # one quick check
```

Every run is a real model call on your account. A single pass of all eight
cases cost about $0.60 at the time of writing, and the full default run
(three runs, both arms) costs roughly six times that.

In CI, the `Claude Code plugin` workflow validates the plugin on every PR that
touches it. Its `evals` job runs the suite only when started by hand from the
Actions tab, and needs an `ANTHROPIC_API_KEY` repository secret. It fails
below a 0.8 score per case and uploads the HTML report.

Results go to `evals/results/`, which is gitignored.

Keep the venv you develop in outside the repo folder (for example
`uv venv ~/venvs/4tanalyst`). `claude plugin eval` refuses to run when the
plugin folder holds hard-linked files, and `uv` hard-links packages into
`.venv` by default.
