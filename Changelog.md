# Changelog

All notable changes to this project are documented here.

---

## [Unreleased] — 2026-12-31

### Dependencies
- **MCP SDK 2.4.1 and PyYAML 6.0.5** (Dependabot PRs #116, #117, #118). `feedback_mcp` now needs `mcp[cli]>=2.4.1` and `pyyaml>=6.0.5`; `planner` needs `pyyaml>=6.0.5`. The MCP release carries security fixes for its HTTP transport (see the Dec 26 review).
- **`constraints.txt` moves the matching pins** (`mcp`, `mcp-types` 2.4.1, `pyyaml` 6.0.5). The Dependabot PRs failed CI on their own because pip couldn't satisfy the new floors against the old pins.
- **`evals/mocks/4tanalyst/_tools.json` regenerated** with `scripts/sync_eval_mocks.py`: MCP 2.4.1 no longer puts `title` fields in tool schemas. Tool behaviour is unchanged.

## [Unreleased] — 2026-12-18

### Security

#### No exception text in admin and report-download responses (CodeQL `py/stack-trace-exposure`)
- **`mcp_common/errors.py`** gains `public_message(exc, fallback)`, which returns the sentence an app-raised error was written with (never the exception type, repr or traceback), and `internal_error(logger, message, exc)`, which logs the full exception server-side and returns a fixed sentence ending "Details are in the server log."
- The admin user API (`POST /api/admin/users`, `DELETE /api/admin/users/{username}`, `PUT /api/admin/users/{username}/password`) now builds its `detail` with `public_message` instead of `str(e)`. The messages are the same app-written sentences; a missing user now reads `User 'ghost' not found.` without the extra pair of quotes `str(KeyError)` used to add.
- PSIRT report rendering (`build_report`, used by the `render_psirt_report` tool and `GET /api/psirt/{advisory_id}/report`) no longer returns `render failed: <exception text>`. A render failure is logged with its traceback under `psirt_mcp` and the caller gets `Report rendering failed. Details are in the server log.` Payload validation messages, written by `scripts/render_report.py`, are still shown.

#### FortiManager backup-host loop no longer looks like it logs the API key (CodeQL `py/clear-text-logging-sensitive-data`)
- `psirt_mcp/server.py` `_build_extra_fmg_clients` unpacked `(host, api_key)` pairs out of `enumerate()`, which static analysis could not tell apart, so the host name that `FortiManagerClient.login()` logs ("API key verified against <host>", "<host> auth/connection failed") was reported as the API key. Nothing logged the key: the request's `Authorization` header is never logged and error messages carry only the host and the FortiManager status. The loop now keeps each host entry as its config dict and reads `api_key` only where it is handed to the client. Hosts missing a name or a key are still skipped.

### Tests
- `tests/test_mcp_common_errors.py`, `tests/test_admin_routes.py`, `tests/test_psirt_mcp_server.py` and `tests/test_usage_endpoint.py` cover the new helpers, the admin API messages, a render failure through the tool and the download route (fixed message out, details in the log), and that each backup FortiManager client gets its own host and key.

### Not changed
- Three CodeQL `py/incomplete-url-substring-sanitization` results remain in tests (`tests/test_fqdn_matching.py`, `tests/test_policy_sanitize_scrub.py`, `tests/test_render_report.py`). Each is an `assert "<fqdn>" in <list, set or generated config>` check in a unit test, not URL sanitization, so they are false positives and were left as they are.

---

## [Unreleased] — 2026-12-16

### Added

#### Plugin version check
- **`.github/workflows/plugin-version.yml`** runs **`scripts/check_plugin_version.py`** on every pull request. It fails when a file shipped in the Claude Code plugin changed but `"version"` in `.claude-plugin/plugin.json` did not go up, lists the files, and suggests the next number. Claude Code only offers an update to existing installs when that version rises, so a forgotten bump means nobody who already installed the plugin gets the change.
- Plugin files are the skills in `.claude/skills/`, `.claude-plugin/plugin.json`, `policy_sanitize/`, `scripts/policy_sanitize_cli.py` and `scripts/render_report.py`. Server packages, tests, evals and docs need no bump. The check compares against where the branch started, so a `development` to `main` sync passes when `development` already carries the bump. Stdlib only; a version going down also fails.
- **`tests/test_check_plugin_version.py`** runs the check against throwaway git repos and also fails if a skill starts running a script through `${CLAUDE_PLUGIN_ROOT}` that the check doesn't cover.
- `CONTRIBUTING.md` lists the new gate, and `docs/plugin.md` explains how to release a plugin change.

#### Quick start for non-engineers
- **`docs/quick-start.md`**: one page for managers and reviewers who want to use 4tAnalyst in Claude Code without cloning this repo or learning git. It covers what the laptop needs, asking the admin for a token, installing the plugin with `/plugin install 4tanalyst --marketplace gatecrest-labs/4tanalyst`, checking the connection with `/mcp`, a first `/analyze-request`, updating, and common errors. Linked from the top of README.md, the README docs table, `docs/plugin.md`, `docs/workstation-onboarding.md`, `docs/installation.md` and `docs/troubleshooting.md`.
- The page states two requirements found while writing it: Claude Code needs the `git` program on `PATH` to download the plugin, even though the user never runs git, and Python 3.11+ for the local report and sanitizer scripts. It also says plainly that there is no separate view-only token, because every 4tAnalyst tool only reads from FortiManager; what the admin can limit is the token's ADOMs.

#### `/sanitize-policy` and `/review-policy` work from the plugin, with no clone
- **`scripts/policy_sanitize_cli.py`** runs the offline `policy_sanitize` package that already ships inside the plugin (the plugin is a copy of the repo). It puts the plugin folder first on the import path, refuses to run if another copy would be imported instead, and hands every argument to the package's own CLI, so no `uv`, `pip install` or clone is needed. Stdlib only.
- Both skills now run `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/policy_sanitize_cli.py" …` and fall back to `uv run python -m policy_sanitize …` in a clone. `/review-policy` still allows exactly one render command, in one of those two forms.
- The raw export still never leaves the workstation or passes through Claude. **`tests/test_policy_sanitize_plugin.py`** runs the launcher from a plugin-shaped copy with no `.git`, from an unrelated folder, and checks that no raw value reaches stdout, stderr or the sanitized output, that the map lands in `~/.local/share/4tanalyst/sanitize/`, that nothing is written into the plugin folder, and that errors don't echo argument values.
- The engineer's own deny rules are unchanged: `Read(~/policy-exports/**)`, `Read(~/.local/share/4tanalyst/**)`, `Read(~/.config/4tanalyst/**)`, `Read(~/policy-mapped/**)`.
- Plugin version is now `0.2.0`, so `claude plugin update 4tanalyst@gatecrest-labs` delivers these changes to existing installs.

### Security

#### Maps and map-back output refused inside the installed plugin folder
- `policy_sanitize/store.py` treated only a folder with `.git` as the repository. A plugin install can be a copy with no `.git`, so a map or a map-back file with real values could have been written inside the plugin folder (which an update also replaces). The check now also stops at a folder holding `.claude-plugin/plugin.json`, so the plugin folder is refused like a clone or a synced folder.

### Documentation
- `docs/plugin.md`: the shell `claude plugin install` doesn't ask for the server URL and token, so the page now says to run `/plugin configure 4tanalyst@gatecrest-labs` afterwards (also how to change either value later), lists what the laptop needs, and describes the bundled sanitizer.
- `/analyze-request`, `/sanitize-policy` and `/review-policy` tell Claude to use `python` when `python3` isn't found, which is common on Windows.
- `docs/usage.md`, `docs/engineer-workflow.md` and the README mention that the sanitizer runs from a plugin install too.

---

## [Unreleased] — 2026-12-14

### Security

#### Shared security checks
- **`.github/workflows/security-checks.yml`** runs the Gatecrest Labs shared security workflow (kept in `gatecrest-labs/.github`) on every pull request, on pushes to `main` and `development`, and every Monday: CodeQL for Python, JavaScript and the workflow files, a gitleaks secret scan, and dependency review on pull requests. The checks warn instead of failing for now, so they do not hold up a pull request.
- The secret scan looks at a pull request's own commits, a push's own commits, or the current files on the weekly run. It does not rescan the old history, which `scripts/check-sensitive-strings.sh` and the history-rewrite plan cover separately.

---

## [Unreleased] — 2026-12-09

### Added

#### Per-engineer sign-in (OIDC / Entra ID)
- **Engineers can sign in with their company account** instead of a shared or static token. Set `server.oidc` in `credentials.yaml`; the server validates each OAuth access token (signature from the provider's published keys, issuer, audience, expiry, required scope) in `fwanalyst_server/oidc.py`. Off unless configured; a broken config stops startup.
- **ADOM access from roles or groups** via `server.oidc.adom_map`. A role that maps to nothing gets no ADOMs, never full access.
- **Discovery for MCP clients:** `/.well-known/oauth-protected-resource` (RFC 9728) is served unauthenticated, and 401s carry `WWW-Authenticate: Bearer resource_metadata="…"`.
- **Audit identity:** when an engineer signed in this way, `record_feedback` and `flag_for_review` record their verified identity in place of the supplied `engineer_id`; access logs show it too.
- Static tokens keep working during the move (`allow_static_tokens: true`, the default). Setup guide: [docs/per-engineer-sign-in.md](docs/per-engineer-sign-in.md). Tests: `tests/test_oidc_auth.py`.
- **Fallback rules:** sign-in is optional and decided per request. A valid Entra token or a static token is accepted; an invalid or expired Entra token is refused (401) and never swapped for a static token; `allow_static_tokens: false` turns static tokens off. `/api/usage` and report upload still take static tokens only.

### Documentation

#### Per-engineer sign-in docs
- `docs/per-engineer-sign-in.md` now covers how sign-in and static tokens coexist (per-request table), every `server.oidc` key, fetching a token with the Azure CLI into the existing `FW_ANALYST_CLIENT_TOKEN` variable, the not-yet-verified browser sign-in, and a laptop test against the dev container with a free Entra tenant.
- README gains a "Signing in" section and a docs-table row; `docs/configuration.md`, `docs/workstation-onboarding.md`, `docs/troubleshooting.md` and `docs/plugin.md` point to the guide where tokens come up.

---

## [Unreleased] — 2026-12-08

### Added

#### README report screenshots
- `docs/assets/screenshots/report-verdict.png` and `report-cli.png`, rendered by `scripts/render_report.py` from the synthetic `new_rule` golden scenario, shown under "What the report looks like" in the README.

#### Claude Code plugin, planner golden tests and Claude evals

- **4tAnalyst installs as a Claude Code plugin.** `.claude-plugin/plugin.json` packages the ten engineer skills and the `4tanalyst` MCP connection; `.claude-plugin/marketplace.json` makes this repo the `gatecrest-labs` marketplace. Engineers run `/plugin install 4tanalyst --marketplace gatecrest-labs/4tanalyst` and enter the server URL and their token when asked; the token is marked sensitive and kept in the OS credential store. The clone workflow is unchanged. See [docs/plugin.md](docs/plugin.md).
- `/analyze-request` now runs `render_report.py` from the plugin's folder (`${CLAUDE_PLUGIN_ROOT}`), falling back to `scripts/render_report.py` in a clone.
- **Planner golden tests** (`tests/test_golden_plans.py`): seven synthetic requests run through the real `plan_change` tool with fake FortiManager and 4THealth clients and must match the frozen payloads in `tests/golden_plans/`. Covers new rule, already covered, consolidated request, blocked exception, unknown zone, degraded FortiManager data and mixed verdicts. Runs in the existing `unit-tests` job with no model calls.
- **Claude-layer evals** (`evals/`): eight `claude plugin eval` cases check that Claude calls the planner once, relays verdicts, object names, placement and CLI without changing them, leads with degraded-data warnings, relays the split-the-request error and asks for a missing firewall. A stand-in `4tanalyst` server returns the golden payloads (`scripts/sync_eval_mocks.py` keeps them in step, and a unit test fails if they drift).
- **`Claude Code plugin` workflow** (`.github/workflows/plugin.yml`): validates the plugin on PRs that touch it; the evals job runs only when started by hand and needs an `ANTHROPIC_API_KEY` secret.

---

## [Unreleased] — 2026-12-03

### Fixed

#### `/analyze-psirt` fleet scans no longer drop the connection mid-call

`assess_fleet_exposure` could run for many minutes and then fail with `transport dropped mid-call` on the client / `ASGI callable returned without completing response` on the server. What changed:

- **The scan is now a background job, decoupled from the MCP request.** A 1,017-device fleet scan takes ~35 minutes, longer than any request/proxy/client timeout, and a dropped connection used to lose the result. `assess_fleet_exposure` now starts the scan (or attaches to one already running for the same advisory) and waits up to `psirt.wait_seconds` (default 420 s). It returns `status: "complete"` with the summary, or `status: "running"` with `progress` — *not* an error: the scan keeps running on the server and calling the tool again attaches to it. A finished scan is cached for `psirt.result_ttl_seconds` (default 3600 s) and served to repeat calls (`cached: true`); `refresh=true` forces a new scan. Only one scan runs at a time, a changed advisory never reuses another's result, a failed scan does not block retries, and the job thread never touches the MCP connection, so a dead client can no longer abort or lose a scan.
- **Scan progress is logged for `journalctl`:** `psirt <id> started`, `psirt <id> <done>/<total>` every 25 devices, `done in <s>s`, and `failed` with a traceback.
- `render_psirt_report(advisory_id=…)` now says when the scan is still running instead of reporting a missing cache.
- The `/analyze-psirt` skill loops on `status: "running"` and no longer references `html_content`/`html_error` on the assess result.
- **Per-device evaluation is now concurrent.** The scan was fully serial (ADOM → device → several FortiManager calls per in-range device). Devices are now evaluated through a bounded pool — `psirt.max_workers` in `credentials.yaml`, default **6**; set `1` for the old one-at-a-time behaviour. Findings keep the same ADOM/device order and the same verdicts regardless of worker count. A worker exception still aborts the scan, and queued devices are cancelled rather than left hitting FortiManager.
- **Progress notifications.** The tool now emits MCP `notifications/progress` (devices done / total) when the caller supplied a progress token, and the notifications also keep the connection from looking idle to intermediate proxies. Progress is best-effort and can never fail a scan.
- **MCP requests get their own timeout ceiling.** The 540 s request-timeout middleware was cancelling long MCP tool calls mid-stream. The MCP app now uses `FW_ANALYST_MCP_TIMEOUT` (default 1800 s, `0` disables).
- **The PSIRT report is a summary by default.** A 1,000-device detail report is ~650 KB — too large to relay through the model. `render_psirt_report` now returns fleet totals, feature exposure, a per-ADOM table, a firmware-version table and the devices needing manual check, with no per-device rows. Pass `adom="<name>"` for that ADOM's devices, or fetch every device with `GET /api/psirt/<advisory_id>/report?detail=all` (bearer token; `&adom=` also works; ADOM-restricted tokens are limited to their ADOMs) and save it straight to disk. Inline responses over `psirt.max_inline_report_bytes` (default 200000) are refused with a pointer to that route.
- **Generic "VPN" no longer implies IPsec.** An advisory that only said "SSL VPN" was also checked for IPsec, so a device with SSL-VPN off but IPsec on was never downgraded to "No changes required". The bare "VPN" keyword is now ignored when a specific VPN feature is named.
- **The "workaround verification time budget exceeded" warning/degraded flag only appears when a check was actually skipped.**
- `assess_fleet_exposure` no longer returns `html_content`; it caches the assessment server-side and `render_psirt_report(advisory_id=…)` renders it (the inline `assessment` argument still works).

---

## [Unreleased] — 2026-11-25

### Added

#### Offline policy-export sanitizer (`policy_sanitize/`)

New stdlib-only package that sanitizes a Rule Review policy JSON export on the engineer's workstation so an AI review never sees real identifiers.

- `uv run python -m policy_sanitize sanitize --input … --out-dir … [--terms PATH | --no-terms] [--strict]` — keyed, prefix-preserving remap of private IPv4 (RFC 1918 ranges into disjoint reserved blocks, subnet structure kept); public IPv4 allocated sequentially from a fake pool (equality only); IPv6 literals replaced with sequential `2001:db8::` fakes; FQDNs replaced with `host-NNN.example.test`; terms from `~/.config/4tanalyst/sanitize-terms.txt` replaced with `ORG` / `SITE-n` placeholders; rule comments dropped; package/ADOM names become `PKG-n` / `ADOM-n`.
- Fail-closed verifier: every original value (including alternate IP spellings) is searched for in the output; any hit means exit 3 and nothing is written. Violations report JSON paths only, never values.
- `unmatched-identifiers` safety net: counts letter+digit identifiers (for example device names) left in the output that no term covered; `--strict` refuses to write (exit 4) while any remain.
- Local map store (`~/.local/share/4tanalyst/sanitize/`, override with `FW_ANALYST_SANITIZE_DIR`): mode 0600 files in a 0700 directory, refused inside the repo or any synced folder, expires after 30 days. `map-back` restores real values into a report locally (output refused inside the repo or a synced folder); `purge` deletes expired maps.
- `render-review --input FINDINGS.json --out-dir DIR` — validates `/review-policy` findings and writes a self-contained HTML report (`policy-review-<run-id>.html`, mode 0600, atomic write): inline CSS only, no JavaScript, no external resources, Content-Security-Policy meta tag, every value HTML-escaped, severity-ranked sections with counts, mandatory scope limits, and fix text that looks like FortiGate CLI is rejected.
- Error output is fixed text plus an exception class name — never file contents, argument values, or tracebacks.

#### New skills `/sanitize-policy` and `/review-policy`

- `/sanitize-policy` runs the sanitizer and relays only its summary lines. Claude never reads, prints, moves, or renames the raw export; the engineer saves it under `~/policy-exports/` and renames it to a neutral `export-<anything>.json` name first (the original file name carries the real package name). Sanitized files go to `~/policy-sanitized/`.
- `/review-policy` accepts only `sanitized-<16 hex>-<N>.json` paths (resolved, no `..` or symlinks, never under the export, map, or config directories), reads only that file, writes only `output/policy-review/<run-id>.findings.json`, and runs only the `render-review` command. The deliverable is `output/policy-review/policy-review-<run-id>.html`. File contents are treated as untrusted data; fixes are prose only.
- Recommended user-level deny rules: `Read(~/policy-exports/**)`, `Read(~/.local/share/4tanalyst/**)`, `Read(~/.config/4tanalyst/**)`, `Read(~/policy-mapped/**)`.

### Fixed

#### `policy_sanitize` — final-review hardening

- Raw export file name: neutral `export-*.json` rule; the skill stops without repeating the original name.
- FQDNs with any alphabetic top-level label (not just a fixed TLD list) are replaced; common file extensions are exempt.
- IPv6 literals are replaced, verified, and mapped back.
- Terms of 4+ characters now match as case-insensitive substrings inside longer words, in both the scrubber and the verifier; shorter terms stay whole-token.
- Short device-style identifiers are now counted by `unmatched-identifiers`.
- `/review-policy` path validation and explicit tool limits; deny rules extended to the map and config directories.
- CLI serializes every document before writing and removes all outputs and the stored map if any write fails.
- Map directory permissions are only tightened on directories the tool created; more synced-storage locations are refused; stored maps are shape-validated on read.
- A CIDR wider than its private block maps through the public pool; two originals that would share one fake fail closed.

#### `policy_sanitize` — second review pass

- `--strict` no longer fails on ordinary exports: `srcintf`/`dstintf` values are still scrubbed but not counted as unmatched identifiers, and generic interface-name shapes (`port1`, `wan1`, `VLAN100`, `npu0_vlink0`, `loopback0`, …) are exempt everywhere. A realistic synthetic fixture now passes `--strict`.
- Host-with-prefix object names (`10.1.1.7/24`, `H_10.1.1.7_22`) map the address itself (prefix text kept, still inside the fake network) instead of colliding with the network's fake; the collision check remains only as an internal fail-closed assertion with a fixed message.
- FQDN matches extend over a `_`-joined stem (`scada_01.plant.ca` is replaced and recorded whole).
- The verifier ignores term matches inside the tool's own placeholders (`host-NNN.example.test`, `SITE-n`, `ORG`, `PKG-n`, `ADOM-n`, `2001:db8::n`), so terms like `host` or `site` no longer force exit 3.
- Fourth recommended deny rule `Read(~/policy-mapped/**)`; both skills refuse paths under `~/policy-mapped/` (map-back output with real values).

#### `policy_sanitize` — third review pass

- Host-with-prefix addresses now use `IpMapper.map_host_in_net`: the network part comes from the network's own fake and the host bits go through a keyed bijection that maps zero to zero, so a host can never land on its network's fake under any key (previously `/31`, `/30` and occasionally `/24` pairs could still collide). Tests run across 300 random keys.
- FQDN labels may contain underscores anywhere (`_scada_01.plant.ca`, `scada.db_hmi.plant.ca` are replaced and recorded whole).

---

## [Unreleased] — 2026-09-25

### Fixed

#### PSIRT feature exposure checks — code review fixes (`psirt/feature_checks.py`, `psirt/engine.py`, tests)

**Critical:**
- `_check_dns` — changed `return "inactive"` to `return "unknown"` when both DNS server addresses are `0.0.0.0` or absent. DHCP/PPPoE-assigned DNS produces exactly this state; the device is resolving names but the static config fields are empty. Returning "inactive" could incorrectly downgrade a DNS-advisory verdict to `no_action`.

**Important:**
- `detect_affected_features` — added `_KEYWORD_RE_OVERRIDE` with a negative lookbehind regex for `VPN` (`(?<![A-Za-z-])\bVPN\b`). Previously `\bVPN\b` matched the "VPN" inside "SSL-VPN" (hyphen is a non-word char, making a valid word boundary), spuriously adding `ipsec` to `affected_features` for pure SSL-VPN advisories.
- `psirt/engine.py` FortiManager self-evaluation — changed `affected_features=affected_features` to `affected_features=[]` for the FortiManager product path. FortiOS feature checks (SSL-VPN, IPS, etc.) don't apply to FortiManager; passing the full list caused a burst of failing API calls with an invalid device path containing spaces.
- `psirt/engine.py` advisory text scan — replaced dead code `advisory.title if hasattr(advisory, "title") else ""` (Advisory has no `title` field) with `advisory.workaround_text`, so the advisory's workaround text is also scanned for feature keywords.
- Engine integration tests — added `_FeatureCheckFMGClient` and 4 end-to-end tests in `test_psirt_engine.py` covering: full feature-inactive downgrade, unknown-does-not-downgrade invariant, active-stays-upgrade-required, no-feature-keywords-skips-checks.
- Removed stale `test_ntp_returns_unknown_no_check_implemented` (NTP does have a check; test passed for wrong reason and was duplicated by `test_ntp_unknown_when_config_empty`).
- `test_dns_inactive_when_both_zero` / `test_dns_inactive_when_config_empty` renamed and updated to assert `"unknown"` per the `_check_dns` fix above.

**Minor:**
- `_check_fortiguard` — added explicit `status == "disable"` → `"inactive"` path; previously the function could never return "inactive", asymmetric with all other global checks.
- `_check_ips`, `_check_antivirus`, `_check_webfilter`, `_check_app_control` — added NOTE comments explaining the factory-profile limitation (factory profiles are always present; these checks are conservatively true-positive biased and cannot distinguish "applied in a policy" from "exists only").
- Feature-inactive `no_action` reason string — clarified that the device IS in the affected range but the vulnerable feature is absent, to avoid confusion with the out-of-range `no_action` path.
- `CLAUDE.md` — added `psirt/feature_checks.py` to the psirt architecture section (was missing).
- `Changelog.md` — fixed prior entry: `check_feature_exposure(client, adom, device, feature_keys)` → `detect_affected_features(text)` + `check_feature_active(feature_key, client, adom, device)`.

---

## [Unreleased] — 2026-09-08

### Added

#### PSIRT feature exposure checks (`psirt/feature_checks.py`, `fortimanager_mcp/client.py`, `psirt_mcp/server.py`)

Extended the PSIRT assessment engine with deterministic feature-exposure checks: when an advisory targets a specific service/feature, the engine now reads live device config to determine whether each affected device actually runs that service, allowing potential downgrade of `upgrade_required` verdicts to `no_action` when the vulnerable feature is confirmed inactive.

**`psirt/feature_checks.py`** — `detect_affected_features(text)` scans advisory text (description + workaround) with whole-word regex to produce a feature key list. `check_feature_active(feature_key, client, adom, device)` dispatches to the appropriate check function in `_FEATURE_REGISTRY` (now 29 entries) and returns the feature status (active / inactive / unknown). Conservative aggregation: "unknown" never permits downgrade; only all-inactive permits downgrade; any-active means the feature is in use.

**New check functions implemented (13 total this cycle):**
- Global (non-VDOM): `_check_ntp`, `_check_dns`, `_check_ha`, `_check_fortiguard`, `_check_fgfm`, `_check_vdom`
- Per-VDOM (iterated across all VDOMs, aggregated): `_check_ips`, `_check_antivirus`, `_check_webfilter`, `_check_app_control`, `_check_two_fa`, `_check_captive_portal`, `_check_lldp`
- No clean deterministic check (remain `None` in registry): `wad`, `arp`

**`fortimanager_mcp/client.py`** — 11 new read-only methods for feature config reads: `get_ntp_config`, `get_dns_config`, `get_ha_config`, `get_fortiguard_config`, `get_central_management` (global paths); `get_local_users`, `get_user_settings`, `get_ips_sensors`, `get_av_profiles`, `get_webfilter_profiles`, `get_app_sensors` (per-VDOM paths).

**`psirt_mcp/server.py`** — `assess_fleet_exposure` return dict now includes `affected_features` (list of feature keys detected in the advisory) and `feature_exposure_summary` (aggregated active/inactive/unknown counts across findings where features were checked). Docstring updated accordingly.

**`.claude/skills/analyze-psirt/SKILL.md`** — Step 4 return field docs and Step 6 presentation guidance updated to surface `affected_features` and `feature_exposure_summary`.

**Tests** — 40 new tests in `tests/test_psirt_feature_checks.py` covering all 13 new check functions, including exception-path (always returns "unknown") and per-VDOM iteration. Full suite: 92 passing for feature_checks; overall project suite count unchanged from prior run.

---

## [Unreleased] — 2026-09-04

### Added

#### Rule Hygiene fix assessment (`hygiene/`, `hygiene_mcp/`, `.claude/skills/analyze-hygiene/`)

New deterministic rule hygiene fix assessment system. Given a completed FortiManager Rule Hygiene run (JSON or CSV findings export), the `/analyze-hygiene` workflow produces per-finding FortiGate CLI remediation for a single firewall policy package and an HTML report — no auto-remediation, deterministic analysis only.

**`hygiene/` — deterministic core**
- `models.py` — `Finding`, `FixOption`, `PolicyFix`, `HygieneResult`, `HygieneParseError` (findings text couldn't be parsed), `HygieneDataError` (a data source failed outright, never "no results").
- `tag.py` — `[HygieneFix YYYY-MM-DD]` / `[HygieneFix EXEMPT YYYY-MM-DD]` traceability tag helpers. Tags are appended to a rule's comment by any fix that disables or annotates it; `find_tag()` recovers the tag date for the `disabled` check's 90-day-age branch.
- `parse.py` — parses Rule Hygiene findings from pasted/uploaded JSON or CSV, including the scheduled-job CSV export's `#`-comment metadata rows and trailing unused-object sections.
- `fix_logic.py` — one `_fix_<check>()` deterministic fix generator per Rule Hygiene check (9 total), dispatched via `_FIX_FNS`. Each generator produces `list[FixOption]` against the raw FortiManager policy dict. Checks covered: `unnamed`, `disabled`, `shadow`, `over_permissive`, `redundant`, `expired_schedule`, `unused_object`, `missing_log`, `any_service`.
- `engine.py` — `assess(findings, live_policies_by_pkg, device, adom, pkg, now=None) -> HygieneResult`. Single entry point: cross-references parsed findings against a live policy package snapshot, runs each applicable fix generator, and segregates stale findings (policy_id no longer present in the live package).
- `report.py` — stdlib-only HTML report renderer. Zero external dependencies, matching `scripts/render_report.py`'s convention.

**`hygiene_mcp/` — FastMCP wrapper**
- `parse_hygiene_findings` — validates and parses the calling model's findings input (JSON text, CSV text, or file path); returns a structured findings list or a typed error.
- `assess_hygiene_fixes` — re-fetches the live policy package for the named ADOM/device/package from FortiManager, runs `hygiene.engine.assess()`, and returns per-finding fix options, stale findings, and the rendered HTML report string. ADOM-guarded (calls `_require_adom`).
- `render_hygiene_report` — retry-only renderer; called when `assess_hygiene_fixes` returns `html_error`. Takes the assessment struct and re-renders the HTML.

**`fwanalyst_server`** — `parse_hygiene_findings`, `assess_hygiene_fixes`, `render_hygiene_report` registered (total tools: 47).

**`.claude/skills/analyze-hygiene/SKILL.md`** — 6-step engineer workflow: collect findings + scope → `parse_hygiene_findings` → `assess_hygiene_fixes` → write HTML report locally → present stale findings then fix options to engineer → mention `/record-decision`.

**Tests** — 7 new test files covering all layers: `test_hygiene_parse.py`, `test_hygiene_tag.py`, `test_hygiene_models.py`, `test_hygiene_fix_logic.py`, `test_hygiene_engine.py`, `test_hygiene_report.py`, `test_hygiene_mcp.py`. Full suite: 582 passing.

#### `fortimanager_mcp/matching.py` — VIP object resolution in `AddressCatalog`

`AddressCatalog` now accepts a `vip_objects` list (Central DNAT / `firewall/vip` objects) in its constructor. VIPs are stored separately from address objects and resolved via a new `_networks_for_vip()` static method that handles FMG's variable `extip` encoding (single IP, hyphenated range, or list). FortiGate allows VIP names to appear in policy `dstaddr` exactly like normal address objects; without this, any policy line that references a VIP by name resolved to `None` (silent non-match).

---

## [Unreleased] — 2026-10-31

### Changed

#### Migrated to `mcp` 2.x (`FastMCP` → `MCPServer`) — PRs #85, #86

All eight servers now run on `mcp[cli]>=2.3.0,<3.0.0`. mcp 2.x removes `mcp.server.fastmcp`, so this was a code migration, not just a version bump.

- **Rename** — `from mcp.server.fastmcp import FastMCP` → `from mcp.server.mcpserver import MCPServer` in every `server.py` and in the tests.
- **Types** — `ToolAnnotations` fields are snake_case (`readOnlyHint` → `read_only_hint`, `destructiveHint` → `destructive_hint`); tests read `tool.input_schema`. The wire format is unchanged (clients still see `readOnlyHint`).
- **Transport settings** — `mcp.settings.host`/`.port`/`.transport_security` no longer exist. The per-package `__main__.py` modules (`feedback`, `standards`, `zone`, `intake`, `fortimanager`) pass `host`/`port` to `mcp.run()`; `fwanalyst_server/__main__.py` passes `host` and `transport_security` to `streamable_http_app()`. `FASTMCP_HOST`/`FASTMCP_PORT`/`MCP_TRANSPORT` are still read by our own code, so deployments need no change. The DNS-rebinding allowlist (`FW_ANALYST_ALLOWED_HOSTS` / `server.allowed_hosts`) behaves as before.
- **`constraints.txt`** — regenerated from the package `pyproject.toml` files (`uv pip compile … --python-version 3.11`); now pins `mcp 2.3.0` and `httpx2` and drops `httpx-sse`. `pip-audit` clean.
- **Docs/examples** — removed the obsolete `mcp run … --transport sse --port N` invocations (the v2 CLI dropped those flags) from the `server.py` docstrings and `docker-compose.example.yml` in favour of `MCP_TRANSPORT=sse FASTMCP_PORT=N python -m <pkg>`; CLAUDE.md and `docs/installation.md` updated; corrected the stale tool count in CLAUDE.md (47).
- **Verified** — 599 tests passing and `pip-audit` clean on Python 3.11; unified server exercised over real streamable-HTTP in a container against a lab FortiManager 7.6.8 and 4THealth (smoke check, 47 tools, ADOM guard for restricted tokens, `get_system_status`, `search_policies`, `get_zones`, `check_ip_traffic`, `plan_change`). Not exercised: `new_rule` plans / insertion / CLI generation (lab FMG has an empty package), and a real Claude Code client.

#### Dependabot / dependency handling

- `planner` — `httpx>=0.28.1` (PR #78).
- Dependabot PR #84 (`mcp>=2.3.0` in `feedback_mcp` only) was stuck: `psirt_mcp`/`hygiene_mcp` still pinned `mcp<2`, so the resolver fell back to `mcp 1.29.0` and `pip-audit` failed on its CVEs. Closed in favour of first aligning every package on `mcp>=1.30.0,<2.0.0` (the CVE fix), then the 2.x migration above.
- `constraints.txt` interim refresh: `mcp 1.30.0`, `pyjwt 2.15.1`, `urllib3 2.8.0`, `certifi 2026.10.23` (all had `pip-audit` findings).

### Fixed

- **`zone_mcp` tools return structured errors** — on mcp 2.x an uncaught tool exception reaches the client as a bare "Error executing tool X". `query_zone_policy`, `get_zones`, `get_policies`, `find_zone_for_ip` and `check_ip_traffic` now catch failures and return a sanitized `{error, error_code, error_source: "4thealth"}` (`upstream_error` for `ZonePolicyError`, `internal_error` otherwise; hostnames/IPs/paths scrubbed via `mcp_common.errors.safe_error`, full exception logged server-side). Same shape family as `fortimanager_mcp` and `plan_change`. The two list-returning tools now declare `list | dict`. 8 new tests in `tests/test_zone_server_errors.py`.

---

## [Unreleased] — 2026-08-24

### Added

#### PSIRT advisory assessment (`psirt/`, `psirt_mcp/`, `.claude/skills/analyze-psirt/`)

New deterministic PSIRT advisory assessment system. Given a Fortinet PSIRT advisory email, the `/analyze-psirt` workflow produces a per-device verdict (no-action / config-change-required / upgrade-required) across the fleet with exploit-aware priority scoring and an HTML report — no auto-remediation, analysis only.

**`psirt/` — deterministic core**
- `models.py` — `Advisory`, `AffectedRange`, `DeviceFinding`, `PsirtAssessment`, `PsirtDataError` dataclasses, all with `.to_dict()`.
- `version_match.py` — `parse_version`, `version_in_range`, `compare_versions`. Unparseable version syntax raises `VersionMatchError`, never defaults to "not affected". Missing patch component returns empty string so the device routes to `unknown_needs_manual_check` rather than silently padding to `.0`.
- `scoring.py` — `compute_priority(cvss_score, fortinet_severity, exploited_in_wild_text, kev_hit, any_device_in_range)`. CVSS bands: ≥9.0→critical, ≥7.0→high, ≥4.0→medium, else→low. KEV hit or non-empty exploitation text forces ≥high. Zero in-range devices → informational; degraded scan with no successfully-checked devices → unknown (never claims "nothing to act on" when no devices were actually checked).
- `workaround_checks.py` — registry mapping advisory workaround text patterns to FortiManager config checks. Currently implements one check: HTTP/HTTPS admin-access interface restriction via `get_device_interface_config`. Returns `manual_verification_required` when zero valid interface dicts are returned (empty config never reads as "workaround applied"). Unrecognized patterns return `manual_verification_required`, never a guessed result.
- `enrich.py` — best-effort fortiguard.com advisory page fetch + CISA KEV catalog cross-check; never raises, sets `enrichment_degraded` on failure.
- `engine.py` — `assess(advisory, fmg_client, http_client, kev_url) -> PsirtAssessment`. Iterates ADOMs → devices via FortiManager; evaluates FortiManager itself against FortiManager-product affected ranges. All external calls wrapped in try/except — per-ADOM, per-device, and workaround-check failures degrade gracefully without aborting the assessment.

**`psirt_mcp/` — FastMCP wrapper**
- `parse_advisory` — validates the calling model's structured extraction (advisory_id, cve_ids, affected_ranges; optional cvss_score coerced to float with error on non-numeric, advisory_id validated against `[A-Za-z0-9._-]+`).
- `assess_fleet_exposure` — runs `psirt.engine.assess()` against the live fleet; returns `PsirtAssessment` dict with `plan_type: psirt_advisory`.
- `render_psirt_report` — writes HTML to `output/<advisory_id>/psirt_report.html`; advisory_id validated with regex and `Path.is_relative_to()` to prevent path traversal.

**`scripts/render_report.py`** — extended with `validate_psirt_payload`, `render_psirt_html`; dispatches on `plan_type == "psirt_advisory"`.

**`fwanalyst_server`** — `parse_advisory`, `assess_fleet_exposure`, `render_psirt_report` registered (total tools: 42).

**`credentials.yaml.example`** — added `psirt:` block (`fortiguard_advisory_fetch`, `kev_feed_url`, `fetch_timeout_seconds`).

**`.claude/skills/analyze-psirt/SKILL.md`** — 7-step engineer workflow: extract advisory fields → `parse_advisory` → `assess_fleet_exposure` → `render_psirt_report` → present per-device verdict table.

**Tests** — 52 new tests across `test_psirt_models.py`, `test_psirt_version_match.py`, `test_psirt_scoring.py`, `test_psirt_workaround_checks.py`, `test_psirt_enrich.py`, `test_psirt_engine.py`, `test_render_psirt_report.py`, `test_psirt_mcp_server.py`. Full suite: 446 passing.

---

## [Unreleased] — 2026-08-14

### Added

#### Web admin UI (`fwanalyst_server/admin_app.py`, `fwanalyst_server/admin_auth.py`, `fwanalyst_server/admin_cli.py`)

Full browser-based administration interface at `/admin`, served alongside the MCP endpoint on the same port:

- **Login/logout** — session-based auth with bcrypt password hashing, configurable session lifetime (`web_admin.session_lifetime_hours` in `credentials.yaml`).
- **Dashboard** — system health (CPU, memory, disk), server uptime, active MCP sessions, and token usage summary.
- **Token usage analytics** — per-engineer tool call counts and estimated cost, bucketed by time range (1h / 24h / 7d / 30d). Powered by `analytics.db`.
- **ADOM management** — list configured ADOMs and their assigned engineer tokens.
- **User management** — admin can create/delete web admin accounts and assign roles (`admin` / `viewer`).
- Role enforcement: `viewer` role has read-only access; `admin` role can modify users and configuration.

CLI for user management (`python -m fwanalyst_server.admin create-user <username> --role admin|viewer`).

#### Analytics and usage tracking (`fwanalyst_server/analytics.py`, `fwanalyst_server/usage_middleware.py`)

- `analytics.py` — async-safe SQLite backend (WAL mode, background writer thread). Tables: `tool_calls`, `usage_events`, `system_metrics`. Retention configurable via `web_admin.analytics_retention_days` (default 90 days); daily purge job runs as a daemon thread.
- `UsageMiddleware` — ASGI middleware that eagerly reads the request body, logs `tools/call` invocations to `analytics.db` (tool name, ADOM, token label), then replays the body to the downstream app.
- `_start_metrics_collector()` in `__main__.py` — daemon thread collecting CPU/memory/disk every 60 seconds via `psutil`.

#### URL path dispatcher (`fwanalyst_server/path_dispatcher.py`)

`PathDispatcher` ASGI app: routes `/admin` and `/api` prefixes to the FastAPI admin app and all other paths (including `/mcp`) to the MCP ASGI stack. Enables both the MCP server and admin UI to share a single port and TLS termination point.

#### Hot-reload token registry (`fwanalyst_server/context.py`)

`TokenRegistry` — thread-safe, hot-reloadable store for `server.tokens` entries. `token_registry.load(creds)` replaces the in-memory token list without a server restart. `get_tokens()` returns `None` before first load (signals auth.py to fall back to the static creds dict), enabling zero-downtime token additions.

### Fixed

#### `UsageMiddleware.replay_receive()` blocks asyncio event loop after first MCP connection (`fwanalyst_server/usage_middleware.py`)

After replaying the request body, `replay_receive()` was returning `last_msg` (an `http.request` dict) on every subsequent call. The MCP streamable-HTTP transport calls `receive()` in a loop waiting for `http.disconnect`; it never arrived, the coroutine looped forever, and the entire asyncio event loop blocked — making all subsequent connections time out with HTTP 000.

Fix: after body replay, check `last_msg.get("type")` — if it is not `"http.request"` (i.e. a disconnect event was already consumed during body reading), return it directly; otherwise proxy subsequent `receive()` calls through to the real `receive` so the transport gets the actual `http.disconnect` signal.

### Changed

#### Unified server startup (`fwanalyst_server/__main__.py`)

- Analytics DB initialised at startup; path controlled by `DATA_DIR` env var (default `<repo>/data/analytics.db`).
- Token registry loaded from `credentials.yaml` at startup for hot-reload support.
- Admin web app (`create_admin_app`) conditionally mounted when `web_admin.secret_key` is present in `credentials.yaml`; gracefully disabled (with a startup warning) when the key is absent — MCP continues to serve normally.
- `PathDispatcher` wires admin and MCP apps to the same port when admin is enabled.
- `_start_retention_job()` daemon thread added alongside the existing metrics collector.
- New dependencies: `fastapi>=0.111`, `python-multipart>=0.0.9`, `psutil>=6.0`, `bcrypt>=4.0`, `itsdangerous>=2.0`, `jinja2>=3.0`.

### Tests

- `tests/test_admin_auth.py` — bcrypt hash/verify, `load_users`/`save_users`, `authenticate`, rate limiting, `clear_failures`.
- `tests/test_admin_cli.py` — CLI `create-user` and `delete-user` commands.
- `tests/test_admin_routes.py` — login/logout flow, dashboard auth, role enforcement (`admin` vs `viewer`).
- `tests/test_analytics.py` — `AnalyticsDB` schema, write/query, bucket aggregation, retention purge.
- `tests/test_path_dispatcher.py` — prefix routing to correct downstream app.
- `tests/test_usage_endpoint.py` — `/api/usage` response shape and auth.
- `tests/test_usage_middleware.py` — tool call logging, non-tool-call passthrough, non-HTTP scope passthrough.

---

## [Unreleased] — 2026-08-09

### Added

#### `mcp_common` shared library (`mcp_common/`)

New package providing shared infrastructure for all MCP servers:
- `validation.py` — `validate_adom`, `validate_device_name`, `validate_object_name`: shape-only identifier validation (charset, length, non-empty) used to reject path-traversal / injection inputs before they reach URL path segments.
- `errors.py` — `safe_error(exc)`: converts exceptions to caller-safe `(message, category_code)` pairs, scrubbing internal URL paths, IPv4 addresses, and hostnames before surfacing. `ValidationError` (bad input) returns close-to-verbatim; all other exceptions get a generic fallback.
- `logging.py` — `sanitize_for_logging(data)`: recursively masks sensitive-looking fields (`password`, `token`, `api_key`, `authorization`, etc.) in dicts/lists before log emission.

#### Four new FortiManager tools (`fortimanager_mcp/server.py`, `fortimanager_mcp/query.py`)

- `get_device_interface_config(adom, device, vdom)` — Device-DB interface configuration with optional VLAN filtering.
- `get_device_client_location(adom, device, ip, mac, hostname)` — Locate a client in detected-client inventory by IP, MAC, or hostname.
- `get_device_sdwan(adom, device, vdom)` — Device-DB SD-WAN configuration (zones, members, health-checks).
- `get_device_sdwan_monitor(adom, device)` — Live SD-WAN runtime status (link state, bandwidth, SLA health).

All four new tools use `mcp_common.validation` for input sanitization and `mcp_common.errors.safe_error` for consistent error surfacing.

#### Access logging (`fwanalyst_server/context.py`, `fwanalyst_server/auth.py`, `fwanalyst_server/server.py`)

- `token_label_var: ContextVar[str]` added to `context.py` — stores the human-readable label for the caller's token (`"admin"` for the primary token, the `server.tokens` `label` field for named tokens, `"-"` in stdio/dev mode).
- `fwanalyst_server/auth.py` — resolves and injects the token label into `token_label_var` for the duration of each request.
- Every tool invocation now emits one `INFO` log line: `tool_call tool=<name> token=<label>` — never logs arguments (they carry internal IPs) or the token itself.

#### Direct TLS termination (`fwanalyst_server/__main__.py`)

- `_ssl_files(creds)` — reads `FW_ANALYST_SSL_CERTFILE`/`FW_ANALYST_SSL_KEYFILE` env vars (or `server.ssl_certfile`/`server.ssl_keyfile` in `credentials.yaml`) and passes them to uvicorn, enabling TLS without a reverse proxy.
- `_load_creds(http_mode)` — credentials file permissions are now checked: in HTTP mode, file permissions looser than 0600 cause a hard exit (`chmod 600` message); in stdio mode, a warning is logged.

---

## [Unreleased] — 2026-08-05 (3)

### Fixed

#### Policy package cache + startup warm-up to prevent cold-cache MCP transport drops (`fortimanager_mcp/query.py`, `planner/fetch.py`, `fwanalyst_server/__main__.py`)

`plan_change` on a cold cache fetches thousands of address/service objects **and** iterates every policy package in the ADOM before evaluating anything — typically 2–3 minutes total on a large ADOM. The MCP SSE stream has no data to write during that window; the client-side SSE reader (or a network TCP-idle timer) drops the connection with `ClosedResourceError` in `standalone_sse_writer`, surfacing as "MCP transport dropped" on the Claude Code workstation.

**`fortimanager_mcp/query.py` — `build_policy_snapshot()`** (new function)
- Fetches and caches all policy packages and their policies for an ADOM using a 6-parallel `ThreadPoolExecutor` (one fetch per package).
- Cache TTL: 300 seconds (5 minutes) — shorter than the address/service catalog TTL because policies change more often than address objects.
- A `None` value for a package in the returned dict means the fetch failed (so callers degrade correctly); `[]` means the package was successfully fetched but is empty. Never conflates the two.

**`planner/fetch.py` — `fetch_device_snapshot()`**
- Now calls `build_policy_snapshot()` instead of fetching packages and policies inline. Per-package `None` entries (failed fetches) are propagated as `failures` so the snapshot is marked `degraded`.

**`fwanalyst_server/__main__.py` — `_start_catalog_warmup()`**
- Extended to also call `build_policy_snapshot()` for each ADOM alongside `build_catalogs()`. After a service restart, both caches are populated before any engineer request arrives.
- Runs as a persistent daemon loop: initial warm-up at startup, then refreshes every 45 minutes — well before the 1-hour TTL — so the cache never goes cold between requests.
- Per-ADOM failures are logged as warnings and do not abort other ADOMs or the server.
- Skipped in `stdio` mode and when no `fortimanager.hosts` are configured.

**Cache TTL increased** (`fortimanager_mcp/query.py`)
- `_CATALOG_TTL` and `_POLICY_TTL` both raised from 600s/300s to 3600s (1 hour). The periodic refresh loop makes expiry-driven cold-fetches impossible in normal operation; the 1-hour TTL is now a safety backstop only.

**Cache HIT/MISS logging** (`fortimanager_mcp/query.py`)
- `build_catalogs()` and `build_policy_snapshot()` now emit `INFO` log lines on cache MISS and `DEBUG` on HIT, making it easy to confirm whether a `plan_change` call was served from cache or triggered a live FortiManager fetch.

**`tests/conftest.py`** — autouse fixture extended to also clear `_policy_cache` (same CPython id-reuse risk as `_catalog_cache`).

---

## [Unreleased] — 2026-08-05 (2)

### Fixed

#### Existing Rules section: ICMP noise, disabled rules, and blocked recommendation (`fortimanager_mcp/matching.py`, `planner/engine.py`)

Three issues made the Existing Rules section misleading and the recommendation unhelpful when zone policy blocks a flow.

**`fortimanager_mcp/matching.py` — `ServiceCatalog._ranges_for_object()`**
- Fixed: FortiManager service objects with `protocol=IP` and a `protocol-number` field (e.g. `icmp-proto` with `protocol-number: 1`) were incorrectly resolved to the `WILDCARD_RANGE` (`PortRange("ip", 0, 65535)`) — making them appear to cover every TCP/UDP port. Only objects with `protocol=IP` and **no** `protocol-number` are the true ALL wildcard. Objects with a known `protocol-number` (currently ICMP=1) are now resolved to their actual protocol type; objects with an unknown protocol-number return `None` (unresolvable) rather than a false wildcard.
- Fixed: `exact_match_name()` would raise `TypeError` when `_ranges_for_object()` returned `None`. Added a `None` guard.

**`planner/engine.py` — `_plan_firewall()` partial_matches filter**
- Fixed: Disabled rules were appearing in partial matches. Rules with `status=disable` now skip the `partial_matches` list entirely — a disabled rule has no effect on traffic and should not appear in analysis.
- Fixed: Rules whose service dimension has no overlap with the requested service (e.g. an ICMP rule when tcp/22 was requested) were appearing as partial matches. Partial matches are now filtered to only include rules where `matcher.svc_side()` returns `matched=True`, eliminating service-irrelevant noise.

**`planner/engine.py` — `_recommendation()`**
- Fixed: When zone policy blocks a flow, the recommendation now names the specific blocking policy (e.g. `Blocked by: "NSS OT and CIP-H To and From Internet and IT".`), making it immediately clear to the engineer which policy governs the exception path.

**`tests/conftest.py`** (new)
- Added `autouse` fixture that clears the `fortimanager_mcp.query._catalog_cache` before and after each test. The cache is keyed on `id(client)` for non-real clients; CPython recycles object ids after GC, causing fake-client instances in one test to hit stale catalogs from prior tests in the same session.

**Tests added** (`tests/test_matching.py`, `tests/test_engine.py`)
- `test_catalog_icmp_protocol_resolves_to_icmp_range` — ICMP-typed service resolves to `PortRange("icmp", …)`
- `test_catalog_ip_protocol_no_number_is_wildcard` — bare IP-typed service is the ALL wildcard
- `test_catalog_ip_protocol_with_icmp_number_resolves_to_icmp` — `icmp-proto` resolves to ICMP range, not wildcard
- `test_catalog_ip_protocol_with_unknown_number_is_unresolvable` — unknown protocol-number returns None
- `test_icmp_proto_service_does_not_match_tcp22` — end-to-end: icmp-proto does not match a tcp/22 request
- `test_disabled_rule_not_in_partial_matches` — disabled rules absent from both covering_rules and partial_matches
- `test_non_overlapping_service_rule_not_in_partial_matches` — rules with no service overlap excluded from partial_matches
- `test_blocked_recommendation_names_governing_policy` — blocking policy name present in recommendation text

---

## [Unreleased] — 2026-08-05

### Changed

#### Existing Rules section in `report.html` now shows rule detail tables (`scripts/render_report.py`, `planner/engine.py`)

Engineers can now verify "already covered" claims directly in the report instead of having to query FortiManager separately. The Existing Rules section previously showed only `#ID "name"` per rule — insufficient to confirm whether the found rule actually covered the requested source, destination, and service.

**`planner/engine.py` — `to_report_payload()`**
- The `existing_rules[fw]` payload dict now emits two additional keys alongside the existing merged `"rules"` list:
  - `"covering_rules"` — rules where every requested flow pair is fully covered (enabled, unconditional, no unknown refs)
  - `"partial_matches"` — rules that overlap the request but do not fully cover it (e.g. an ICMP rule found when SSH/SNMP were requested, or a rule covering a sub-range of the requested CIDR)

**`scripts/render_report.py` — `render_html()`**
- Each rule is now rendered as a detail table showing: Policy ID, name, package, enabled/disabled status, source address objects, destination address objects, and service objects
- Covering rules (green badge) and partial/overlapping matches (amber badge, separate section) are visually distinct
- Partial matches include a note: "This rule overlaps the request but does not fully cover it — it is not sufficient on its own"
- Optional rows surface `covered_pairs` (when only some src×dst pairs are covered) and `unknown_refs` (when address/service objects could not be resolved)
- `status` field handles both string (`"enable"`/`"disable"`) and integer (`1`/`0`) values from FortiManager
- **Backward compatible:** payloads with only the legacy `"rules"` key are split on `full_cover` at render time — no re-generation required for existing saved payloads

---

## [Unreleased] — 2026-07-27

### Added

#### Per-engineer ADOM access control (`fwanalyst_server`, `fortimanager_mcp`)

Engineers now connect with individual bearer tokens, each scoped to one or more ADOMs. This replaces the previous single-shared-token model where every caller had unrestricted access to all ADOMs on FortiManager.

**New module — `fwanalyst_server/context.py`**
Thin shared module exporting a single `ContextVar[set[str]]` (`allowed_adoms_var`). Lives outside both `fwanalyst_server` and `fortimanager_mcp` to avoid a circular import between the two packages.

**`fwanalyst_server/auth.py`**
- Added `_resolve_allowed_adoms(token, creds)` — resolves a named token from `server.tokens` to its allowed ADOM set. The legacy `auth_token` is intentionally excluded here (handled by the primary `hmac.compare_digest` check) to prevent the YAML credential from acting as a backdoor after `FW_ANALYST_TOKEN` env-var rotation.
- `require_bearer` now accepts an optional `creds` dict; when provided, it injects the resolved ADOM set into `allowed_adoms_var` for the duration of each request (reset via `try/finally`).
- Named tokens from `server.tokens` are accepted in addition to the primary admin token.

**`fortimanager_mcp/server.py`**
- Added `_require_adom(adom)` helper — returns an error dict if the caller's token does not include the requested ADOM, or `None` if permitted. Defaults to full access in stdio/dev mode (no ContextVar set).
- Every tool that accepts an `adom` parameter now calls `_require_adom` as its first line (hard error on deny): `get_devices`, `search_devices`, `search_policies`, `get_address_object`, `search_address_objects`, `get_service_object`, `get_policy`, `get_interface_map`, `get_routing_table`, `list_device_vdoms`.
- `get_adoms()` silently filters the returned list to the caller's allowed ADOM set.

**`credentials.yaml.example`**
- Added `server.adom_restriction` toggle (`true`/`false`).
- Added `server.tokens` list schema with `token`, `label`, and `adoms` fields.
- `adoms: ["*"]` grants full access; `adoms: ["OT-ADOM", "GAS-ADOM"]` restricts to those ADOMs.
- Setting `adom_restriction: false` lifts ADOM filtering for all recognized tokens; unrecognized tokens still receive 401.

**New tests**
- `tests/test_fwanalyst_auth.py` — 6 new cases: `_resolve_allowed_adoms` with restriction disabled, restricted named token, wildcard token, legacy auth_token exclusion, unknown token, ContextVar injection, and named-token-differs-from-primary acceptance.
- `tests/test_fortimanager_adom_guard.py` (new file) — 6 cases: `_require_adom` permitted/denied/wildcard, `get_adoms` filtering/wildcard, and stdio dev-mode full-access default.

#### Engineer token provisioning documentation

- **`SECURITY.md`** — new "Issuing engineer tokens" section: `openssl rand -hex 32` generation, `credentials.yaml` schema, server restart procedure, secure token delivery guidance, revocation steps, and notes on disabling ADOM filtering for single-team deployments.
- **`docs/workstation-onboarding.md`** — new Step 3 "Request your bearer token from the admin" — tells engineers what to ask for, how to treat the token as a credential, and where to find the admin-side procedure.
- **`docs/engineer-workflow.md`** — troubleshooting note updated to distinguish `401 Unauthorized` (bad/revoked token) from the new `ADOM not in your allowed list` error; links to `SECURITY.md` provisioning guide for each case.

### Security

- Fixed: `_resolve_allowed_adoms` no longer resolves the YAML `auth_token` as a named token. Previously, if `FW_ANALYST_TOKEN` env var overrode the admin token, the old YAML value would still match as a named token and receive `{"*"}` access — bypassing token rotation. Now only `server.tokens` entries are resolved here.
