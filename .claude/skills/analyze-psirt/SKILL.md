---
name: analyze-psirt
description: Assess a Fortinet PSIRT advisory email against the live fleet (FortiGate + FortiManager) — per-device no-action/config-change/upgrade verdicts, exploit-aware priority, HTML report.
---

# Analyze PSIRT Advisory

## Purpose

Turn a Fortinet PSIRT advisory notification email into a concrete,
per-device disposition across the fleet. All matching, scoring, and
verdicts are computed deterministically by `psirt.engine.assess()` — your
job is to extract structured fields from the email, call the tools, and
present the result faithfully.

**You must never recompute, second-guess, or edit anything
`assess_fleet_exposure` returns** — not the verdict, not the priority, not
the workaround status. If something looks wrong, say so to the engineer
and flag it with `flag_for_review`; do not "fix" it yourself.

## Workflow

### Step 1 — Get the advisory email
Ask the engineer to paste the PSIRT email text, or give you a `.eml` file
path, if they haven't already.

### Step 2 — Extract structured fields yourself
Read the email/eml content and extract:
- `advisory_id` — Fortinet's advisory ID (e.g. `FG-IR-24-001`)
- `advisory_url` — link to the fortiguard.com advisory page, if present
- `cve_ids` — list of CVE identifiers (format `CVE-YYYY-NNNN`)
- `published_date`, `fortinet_severity`, `cvss_score` (float, if stated)
- `description` — one-line summary of the vulnerability
- `affected_ranges` — list of `{product, min_version, max_version,
  fixed_version, notes}`. `product` should be `"FortiOS"` or
  `"FortiManager"` for anything you want matched against the fleet — use
  the exact product name from the email for anything else (it will be
  reported as out-of-scope, not silently dropped). Leave `min_version`/
  `max_version` empty for an open-ended bound (e.g. "7.4.0 and below" →
  `min_version=""`, `max_version="7.4.0"`).
- `workaround_text` — the vendor's workaround/mitigation text, verbatim,
  if any
- `exploited_in_wild_text` — Fortinet's own exploitation language,
  verbatim, if any (empty string if the advisory doesn't mention it)

Do not guess at a value you can't find in the email — leave it empty/None
and let `parse_advisory` and the assessment surface it as missing.

### Step 3 — Call parse_advisory
```
parse_advisory(email_text=<pasted text or "">, eml_path=<path or "">,
                extracted={...the fields from Step 2...})
```
If it returns `{"error": ...}`, tell the engineer what's missing and ask
for it — never invent a value to make the call succeed.

### Step 4 — Call assess_fleet_exposure
```
assess_fleet_exposure(advisory=<the dict parse_advisory returned>)
```

A fleet scan can take tens of minutes, so it runs as a **background job on the
server**. The call starts the scan (or attaches to one already running for the
same advisory) and waits several minutes. It returns one of:

- **`status: "complete"`** — the summary (fields below). If this exact advisory
  was scanned recently the result is served from cache (`cached: true`); pass
  `refresh=true` only if the engineer asks for a fresh scan.
- **`status: "running"`** — **not a failure.** The scan is still going on the
  server; `progress` gives `{done, total}` devices. Tell the engineer the
  progress in one line, then **call `assess_fleet_exposure` again with the same
  advisory** to keep waiting. It attaches to the running scan and never starts
  a second one, so repeating it is safe. Keep going until `complete`.
- **`{"error": ...}`** — the scan failed, or a different advisory's scan is
  already running. Relay the message; do not retry blindly.

The summary contains:
- `verdict_counts` — dict of verdict → device count
- `total_findings`, `priority`, `priority_rationale`, `kev_hit`, `degraded`, `warnings`
- `affected_features` — list of feature/service keys detected in the advisory text
  (e.g. `["ssl_vpn", "radius"]`); empty list means no known features found
- `feature_exposure_summary` — counts of `active`/`inactive`/`unknown` feature_status
  across findings where features were checked; empty if no features were detected
- `status`, `cached`, `scan_seconds`, `completed_at`

The summary does **not** include the HTML; the full assessment is cached on the
server for Step 5.

### Step 5 — Render and write the HTML report locally
Once `assess_fleet_exposure` returned `complete`, fetch the **summary** report
(fleet totals, feature exposure, per-ADOM and per-firmware tables, and any
devices needing manual check — no per-device rows):
```
render_psirt_report(advisory_id=<advisory_id from Step 4>)
```
Then use the Write tool to save the returned `html_content` locally:
```
Write(
  file_path="output/PSIRT/<advisory_id>/<advisory_id>.html",
  content=<html_content from render_psirt_report>
)
```
Create the directory if needed. Report the saved path to the engineer.

**Device detail (only if the engineer asks to see individual devices):**
- One ADOM: `render_psirt_report(advisory_id=..., adom="<ADOM name>")` — summary
  plus that ADOM's device table. Save it as
  `output/PSIRT/<advisory_id>/<advisory_id>-<ADOM>.html`.
- ALL ADOMs: a full report is too large to pass through the conversation, so
  download it straight to disk with the engineer's MCP bearer token (never echo
  the token):
  ```
  curl -sS -f -H "Authorization: Bearer $TOKEN" \
    "<server base URL>/api/psirt/<advisory_id>/report?detail=all" \
    -o output/PSIRT/<advisory_id>/<advisory_id>-all-devices.html
  ```
  (`&adom=<name>` works there too.) Tokens restricted to certain ADOMs can only
  fetch those ADOMs. If `render_psirt_report` returns a size-limit error, use
  this route.

If `render_psirt_report` returns `{"error": ...}` saying the scan is still
running, go back to Step 4. If it says no assessment is cached (e.g. the server
restarted), call `assess_fleet_exposure` again to repopulate it, then retry.

### Step 6 — Present the result
Present in this order, verbatim (reformat into tables/headers, never alter
values):
1. **Warnings first** — if `warnings` is non-empty or `degraded` is true,
   lead with it: some devices may not have been fully checked.
2. **Priority** — `priority` and `priority_rationale`, and call out
   `kev_hit` prominently if true.
3. **Fleet summary** — `verdict_counts` table and `total_findings`.
   Do not enumerate hundreds of devices in chat; point to the report's per-ADOM
   table and offer ADOM or all-ADOM device detail (Step 5).
   If `affected_features` is non-empty, note which features were detected and
   summarise `feature_exposure_summary` (e.g. "3 devices have SSL-VPN active,
   2 inactive") so the engineer understands the feature-exposure context.
4. **Local HTML report path** — show the path you wrote in Step 5.

### Step 7 — Record the decision
For each device with a non-`no_action` verdict (or on engineer request for
all), call `record_feedback` with:
- `request_id` = the advisory ID
- `recommendation_id` = `"<advisory_id>-<device>"`
- `decision` = one of `ACCEPTED`/`MODIFIED`/`REJECTED` per the engineer's
  actual disposition (ask them — do not assume ACCEPTED)
- `recommendation_json` = the device's finding as JSON
- `platform` = `"FortiOS"` or `"FortiManager"`
