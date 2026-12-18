"""
PSIRT advisory assessment MCP server.

Exposes three tools:
  - parse_advisory        : validate/shape the LLM's structured extraction
                             of a PSIRT email into an Advisory dict
  - assess_fleet_exposure : run the deterministic psirt.engine.assess()
                             against the live fleet
  - render_psirt_report   : render the assessment to an HTML report via
                             scripts/render_report.py

parse_advisory does NOT call an LLM itself — the calling model (Claude
Code, orchestrating via the /analyze-psirt skill) is expected to read the
raw email/eml text and pass its own structured extraction in `extracted`.
This mirrors intake_mcp.parse_manual_entry_tool, which normalises
conversationally-entered data rather than parsing it itself.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sys
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import anyio.from_thread
from mcp.server.mcpserver import Context, MCPServer

from psirt.engine import DEFAULT_MAX_WORKERS, assess
from psirt.models import Advisory, AffectedRange

mcp = MCPServer(name="psirt")

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_REPO_ROOT = Path(__file__).parent.parent

# ---------------------------------------------------------------------------
# In-process assessment cache
# ---------------------------------------------------------------------------
# assess_fleet_exposure stores the full payload here so render_psirt_report
# can retrieve it by advisory_id — the caller never has to re-send the entire
# (potentially large) findings list in a second MCP call.  Plain dict; oldest
# entry is evicted when _CACHE_MAX is reached.

_assessment_cache: dict[str, dict] = {}
_CACHE_MAX = 20


def _cache_put(advisory_id: str, payload: dict) -> None:
    """Insert payload into the cache, evicting the oldest entry if full."""
    _assessment_cache.pop(advisory_id, None)   # move to most-recent if already present
    if len(_assessment_cache) >= _CACHE_MAX:
        oldest_key = next(iter(_assessment_cache))
        _assessment_cache.pop(oldest_key)
    _assessment_cache[advisory_id] = payload


# ---------------------------------------------------------------------------
# Tool: parse_advisory
# ---------------------------------------------------------------------------

@mcp.tool()
def parse_advisory(
    email_text: str = "",
    eml_path: str = "",
    extracted: dict[str, Any] | None = None,
) -> dict:
    """
    Validate and shape a structured PSIRT advisory extraction.

    Parameters
    ----------
    email_text : str  — raw PSIRT email text (paste), for context/audit only
    eml_path    : str  — path to a saved .eml file, for context/audit only
    extracted   : dict — the structured fields YOU (the calling model) pulled
                  out of the email/eml. Required keys: advisory_id, cve_ids,
                  affected_ranges (list of {product, min_version, max_version,
                  fixed_version, notes}). Optional: advisory_url,
                  published_date, fortinet_severity, cvss_score, description,
                  workaround_text, exploited_in_wild_text.

    Returns the validated Advisory as a dict, or {"error": ...} if a
    required field is missing or malformed — ask the engineer to supply it
    rather than guessing.
    """
    if extracted is None:
        return {"error": "extracted is required — parse the email/eml text and pass structured fields"}

    advisory_id = str(extracted.get("advisory_id", "")).strip()
    if not advisory_id:
        return {"error": "extracted.advisory_id is required"}
    if not re.match(r'^[A-Za-z0-9._-]+$', advisory_id):
        return {"error": f"advisory_id contains invalid characters: {advisory_id!r} (allowed: A-Z a-z 0-9 . _ -)"}

    cve_ids = extracted.get("cve_ids", [])
    if not isinstance(cve_ids, list) or not cve_ids:
        return {"error": "extracted.cve_ids must be a non-empty list"}
    for cve in cve_ids:
        if not _CVE_RE.match(str(cve)):
            return {"error": f"malformed CVE id: {cve!r} (expected CVE-YYYY-NNNN)"}

    raw_ranges = extracted.get("affected_ranges", [])
    if not isinstance(raw_ranges, list) or not raw_ranges:
        return {"error": "extracted.affected_ranges must be a non-empty list"}
    ranges = []
    for r in raw_ranges:
        if not isinstance(r, dict) or not r.get("product"):
            return {"error": f"malformed affected_ranges entry: {r!r} (product is required)"}
        ranges.append(AffectedRange(
            product=str(r.get("product", "")),
            min_version=str(r.get("min_version", "")),
            max_version=str(r.get("max_version", "")),
            fixed_version=str(r.get("fixed_version", "")),
            notes=str(r.get("notes", "")),
        ))

    raw_cvss = extracted.get("cvss_score")
    cvss_score = None
    if raw_cvss is not None:
        try:
            cvss_score = float(raw_cvss)
        except (TypeError, ValueError):
            return {"error": f"cvss_score must be a number, got: {raw_cvss!r}"}

    advisory = Advisory(
        advisory_id=advisory_id,
        advisory_url=str(extracted.get("advisory_url", "")),
        cve_ids=[str(c) for c in cve_ids],
        published_date=str(extracted.get("published_date", "")),
        fortinet_severity=str(extracted.get("fortinet_severity", "")),
        cvss_score=cvss_score,
        description=str(extracted.get("description", "")),
        affected_ranges=ranges,
        workaround_text=str(extracted.get("workaround_text", "")),
        exploited_in_wild_text=str(extracted.get("exploited_in_wild_text", "")),
    )
    return advisory.to_dict()


# ---------------------------------------------------------------------------
# FortiManager / HTTP client wiring — mirrors fwanalyst_server's
# _build_fmg_client(): reads this repo's own credentials.yaml, no clients
# baked in by default.
# ---------------------------------------------------------------------------

def _load_credentials() -> dict:
    import os

    import yaml

    creds_path = Path(os.getenv("CREDENTIALS_FILE", str(_REPO_ROOT / "credentials.yaml")))
    if creds_path.exists():
        with open(creds_path, encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}
    return {}


def _build_fmg_client():
    from fortimanager_mcp.client import FortiManagerClient

    cfg = _load_credentials().get("fortimanager", {})
    hosts = [(h.get("host", ""), h.get("api_key", "")) for h in cfg.get("hosts", [])]
    hosts = [(h, k) for h, k in hosts if h and k]
    if not hosts:
        raise RuntimeError("fortimanager.hosts is empty in credentials.yaml")
    primary = hosts[0]
    secondary = hosts[1] if len(hosts) > 1 else ("", "")
    client = FortiManagerClient(
        primary_host=primary[0], primary_key=primary[1],
        secondary_host=secondary[0], secondary_key=secondary[1],
        port=cfg.get("port", 443),
        verify_ssl=cfg.get("verify_ssl", True),
        version=str(cfg.get("version", "7.4")),
    )
    client.login()
    return client


def _build_extra_fmg_clients() -> list:
    """Return (label, client) pairs for every backup FortiManager host beyond the first.

    Each backup is built as a standalone client (no cross-failover) so that the
    PSIRT engine can assess each instance independently. An unreachable backup is
    still included in the list so the engine can flag it as degraded.
    """
    from fortimanager_mcp.client import FortiManagerClient

    cfg = _load_credentials().get("fortimanager", {})
    # Keep each host entry as its config dict. Unpacking (host, api_key) pairs
    # out of enumerate() made the host name indistinguishable from the key to
    # static analysis (CodeQL py/clear-text-logging-sensitive-data); the key
    # is read only where it is handed to the client and is never logged.
    entries = [h for h in cfg.get("hosts", []) if h.get("host") and h.get("api_key")]
    extra = []
    for i, entry in enumerate(entries[1:], 1):
        host = entry["host"]
        label = f"FortiManager (backup {i}: {host})"
        try:
            client = FortiManagerClient(
                primary_host=host, primary_key=entry["api_key"],
                port=cfg.get("port", 443),
                verify_ssl=cfg.get("verify_ssl", True),
                version=str(cfg.get("version", "7.4")),
            )
            client.login()
        except Exception:
            client = None  # engine will flag as degraded when get_system_status() fails
        extra.append((label, client))
    return extra


def _build_http_client():
    import httpx

    return httpx.Client()


def _psirt_config() -> dict:
    return _load_credentials().get("psirt", {})


# ---------------------------------------------------------------------------
# Scan jobs — single-flight background scans decoupled from the MCP request
# ---------------------------------------------------------------------------
# A fleet scan on a large fleet takes tens of minutes, longer than any sane
# request / proxy / client timeout. So the scan runs as a background job whose
# lifetime is independent of the MCP call that started it:
#   * the first call starts the job and waits up to psirt.wait_seconds;
#   * if that call returns, drops, or is cancelled, the job keeps running and
#     caches its result when done;
#   * a repeat call for the same advisory attaches to the running job, or is
#     answered from the cached result — it never starts a second scan.
# Only the waiting call talks to the MCP client; the job thread never does, so
# a dead connection can no longer abort (or lose the result of) a scan.

logger = logging.getLogger("psirt_mcp")

_DEFAULT_WAIT_SECONDS = 420.0        # stays under every proxy/ceiling in front of us
_DEFAULT_RESULT_TTL_SECONDS = 3600.0
_POLL_SECONDS = 5.0
_LOG_EVERY = 25                      # devices between "psirt <id> n/total" log lines
_MAX_RESULTS = 20


@dataclass
class _Result:
    fingerprint: str
    completed_at: float              # time.time()
    scan_seconds: float
    summary: dict


@dataclass
class _Job:
    advisory_id: str
    fingerprint: str
    started: float = field(default_factory=time.monotonic)
    done: threading.Event = field(default_factory=threading.Event)
    progress: tuple[int, int, str] = (0, 0, "starting")
    result: _Result | None = None
    error: str | None = None


_jobs: dict[str, _Job] = {}          # running jobs by advisory_id
_results: dict[str, _Result] = {}    # completed scans by advisory_id
_state_lock = threading.Lock()


def _fingerprint(advisory: dict[str, Any]) -> str:
    """Stable hash of the advisory content, so a *changed* advisory that reuses
    an ID is never answered from a stale scan."""
    return hashlib.sha256(
        json.dumps(advisory, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()


def _advisory_from_dict(advisory: dict[str, Any]) -> Advisory:
    ranges = [
        AffectedRange(
            product=r.get("product", ""),
            min_version=r.get("min_version", ""),
            max_version=r.get("max_version", ""),
            fixed_version=r.get("fixed_version", ""),
            notes=r.get("notes", ""),
        )
        for r in advisory.get("affected_ranges", [])
    ]
    return Advisory(
        advisory_id=advisory.get("advisory_id", ""),
        advisory_url=advisory.get("advisory_url", ""),
        cve_ids=advisory.get("cve_ids", []),
        published_date=advisory.get("published_date", ""),
        fortinet_severity=advisory.get("fortinet_severity", ""),
        cvss_score=advisory.get("cvss_score"),
        description=advisory.get("description", ""),
        affected_ranges=ranges,
        workaround_text=advisory.get("workaround_text", ""),
        exploited_in_wild_text=advisory.get("exploited_in_wild_text", ""),
    )


def _summarize(advisory_id: str, payload: dict) -> dict:
    """Compact summary of a full assessment payload (the tool's return value)."""
    findings = payload.get("findings", [])
    return {
        "advisory_id": advisory_id,
        "priority": payload.get("priority"),
        "priority_rationale": payload.get("priority_rationale"),
        "kev_hit": payload.get("kev_hit"),
        "degraded": payload.get("degraded"),
        "warnings": payload.get("warnings", []),
        "total_findings": len(findings),
        "verdict_counts": dict(Counter(f["verdict"] for f in findings)),
        "affected_features": payload.get("affected_features", []),
        # Aggregate feature_status across findings where features were checked.
        "feature_exposure_summary": dict(Counter(
            f.get("feature_status", "not_checked")
            for f in findings
            if f.get("features_checked")
        )),
        "plan_type": "psirt_advisory",
    }


def _run_job(job: _Job, adv: Advisory) -> None:
    """Body of the background scan thread. Always settles the job."""
    advisory_id = job.advisory_id
    logger.info("psirt %s started", advisory_id)
    try:
        cfg = _psirt_config()
        kev_url = (cfg.get("kev_feed_url", "")
                   if cfg.get("fortiguard_advisory_fetch", True) is not False else "")
        fmg_client = _build_fmg_client()
        extra_fmg = _build_extra_fmg_clients()
        http_client = _build_http_client()
        workaround_timeout = float(cfg.get("workaround_check_timeout", 90))
        deadline = time.monotonic() + workaround_timeout if workaround_timeout > 0 else None
        max_workers = max(1, int(cfg.get("max_workers", DEFAULT_MAX_WORKERS)))

        def _progress(done: int, total: int, message: str) -> None:
            job.progress = (done, total, message)
            if done == 0 or done == total or done % _LOG_EVERY == 0:
                logger.info("psirt %s %d/%d", advisory_id, done, total)

        assessment = assess(adv, fmg_client, http_client, kev_url, extra_fmg_clients=extra_fmg,
                            workaround_check_deadline=deadline,
                            max_workers=max_workers, progress=_progress)
        payload = assessment.to_dict()
        payload["plan_type"] = "psirt_advisory"

        elapsed = time.monotonic() - job.started
        result = _Result(job.fingerprint, time.time(), elapsed, _summarize(advisory_id, payload))
        with _state_lock:
            # Full payload cached for render_psirt_report(advisory_id=...).
            _cache_put(advisory_id, payload)
            _results.pop(advisory_id, None)
            while len(_results) >= _MAX_RESULTS:
                _results.pop(next(iter(_results)))
            _results[advisory_id] = result
        job.result = result
        logger.info("psirt %s done in %ds", advisory_id, elapsed)
    except Exception as exc:
        job.error = f"{type(exc).__name__}: {exc}"
        logger.exception("psirt %s failed", advisory_id)
    finally:
        if job.result is None and job.error is None:
            job.error = "scan ended without a result"
        with _state_lock:
            if _jobs.get(advisory_id) is job:
                del _jobs[advisory_id]
        job.done.set()


def _emit_progress(ctx: Context | None, done: int, total: int, message: str) -> None:
    """Send an MCP progress notification from the (sync) tool thread. A no-op if
    the caller supplied no progress token; never allowed to fail the call."""
    if ctx is None:
        return
    try:
        anyio.from_thread.run(ctx.report_progress, done, total or None, message)
    except Exception:
        pass


def _wait_for_job(job: _Job, wait_seconds: float, ctx: Context | None) -> bool:
    """Block up to wait_seconds for the job, relaying progress. True if it settled."""
    deadline = time.monotonic() + max(0.0, wait_seconds)
    last_done = -1
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return job.done.is_set()
        if job.done.wait(timeout=min(_POLL_SECONDS, remaining)):
            return True
        done, total, message = job.progress
        if done != last_done:           # MCP progress values must strictly increase
            last_done = done
            _emit_progress(ctx, done, total, message)


def _complete_response(result: _Result, *, cached: bool) -> dict:
    return {
        **result.summary,
        "status": "complete",
        "cached": cached,
        "scan_seconds": round(result.scan_seconds),
        "completed_at": datetime.fromtimestamp(result.completed_at, tz=timezone.utc)
                                .isoformat(timespec="seconds"),
    }


# ---------------------------------------------------------------------------
# Tool: assess_fleet_exposure
# ---------------------------------------------------------------------------

@mcp.tool()
def assess_fleet_exposure(
    advisory: dict[str, Any],
    refresh: bool = False,
    ctx: Context | None = None,
) -> dict:
    """
    Assess the fleet's exposure to a PSIRT advisory.

    A fleet scan can take tens of minutes, so it runs as a background job on the
    server. This call starts it (or attaches to one already running for the same
    advisory) and waits up to psirt.wait_seconds (default 420) relaying progress.
    It returns one of:

      - status "complete" — the summary below. If a finished scan for this exact
        advisory is cached (psirt.result_ttl_seconds, default 3600) it is returned
        immediately with cached=true instead of re-scanning; pass refresh=true to
        force a fresh scan.
      - status "running"  — the scan is still going: progress {done, total,
        message}. This is NOT a failure. Call assess_fleet_exposure again with
        the same advisory to keep waiting; it never starts a second scan.
      - {"error": ...}    — the scan failed, or a different scan is in progress.

    Parameters
    ----------
    advisory : dict — the output of parse_advisory (or matching shape).
    refresh  : bool — ignore a cached result and scan again.

    Devices are evaluated concurrently (psirt.max_workers, default 6).

    The summary dict includes:
      - advisory_id, priority, priority_rationale, kev_hit, degraded, warnings
      - total_findings, verdict_counts — fleet-wide verdict breakdown
      - affected_features — list of service/feature keys detected in the advisory
        text (e.g. ["ssl_vpn", "radius"]); empty list means no known features found
      - feature_exposure_summary — per-finding aggregated feature_status counts
        (active/inactive/unknown) for findings where features were checked
      - status, cached, scan_seconds, completed_at

    The full assessment is cached server-side under advisory_id. After a
    "complete" response call render_psirt_report(advisory_id=<id>) to get the
    HTML report and write it to the local workstation.
    """
    adv = _advisory_from_dict(advisory)
    advisory_id = adv.advisory_id or "unknown-advisory"
    if not re.match(r'^[A-Za-z0-9._-]+$', advisory_id):
        return {"error": f"advisory_id contains invalid characters: {advisory_id!r}"}

    cfg = _psirt_config()
    wait_seconds = float(cfg.get("wait_seconds", _DEFAULT_WAIT_SECONDS))
    ttl = float(cfg.get("result_ttl_seconds", _DEFAULT_RESULT_TTL_SECONDS))
    fingerprint = _fingerprint(advisory)

    with _state_lock:
        cached = _results.get(advisory_id)
        if (not refresh and cached is not None and cached.fingerprint == fingerprint
                and time.time() - cached.completed_at <= ttl):
            return _complete_response(cached, cached=True)

        job = _jobs.get(advisory_id)
        if job is not None:
            if job.fingerprint != fingerprint:
                return {"error": (
                    f"A scan for {advisory_id!r} is already running with different "
                    "advisory content. Let it finish (or wait for it to end) before "
                    "submitting a changed advisory."
                )}
        else:
            other = next(iter(_jobs.values()), None)
            if other is not None:
                done, total, _ = other.progress
                return {"error": (
                    f"Another fleet scan is already running ({other.advisory_id!r}, "
                    f"{done}/{total} devices). Only one runs at a time to limit load "
                    "on FortiManager; call again once it finishes."
                )}
            job = _Job(advisory_id, fingerprint)
            _jobs[advisory_id] = job
            threading.Thread(target=_run_job, args=(job, adv),
                             name=f"psirt-scan-{advisory_id}", daemon=True).start()

    if not _wait_for_job(job, wait_seconds, ctx):
        done, total, message = job.progress
        return {
            "status": "running",
            "advisory_id": advisory_id,
            "progress": {"done": done, "total": total, "message": message},
            "elapsed_seconds": round(time.monotonic() - job.started),
            "message": (
                "Scan is still running on the server and will keep running. Call "
                "assess_fleet_exposure again with the same advisory to keep waiting; "
                "it attaches to this scan and does not start a new one."
            ),
        }
    if job.error is not None or job.result is None:
        return {"error": f"Fleet scan failed: {job.error}", "advisory_id": advisory_id}
    return _complete_response(job.result, cached=False)


# ---------------------------------------------------------------------------
# Tool: render_psirt_report
# ---------------------------------------------------------------------------

def build_report(
    assessment: dict[str, Any] | None = None,
    advisory_id: str = "",
    detail: str = "summary",
    adom: str = "",
) -> dict:
    """Render the report; return {"html_content", "advisory_id"} or {"error"}.

    Shared by the render_psirt_report tool and the HTTP download route.
    """
    sys.path.insert(0, str(_REPO_ROOT / "scripts"))
    from render_report import PayloadError, render_psirt_html, validate_psirt_payload

    from mcp_common.errors import internal_error, public_message

    if detail not in ("summary", "adom", "all"):
        return {"error": "detail must be 'summary', 'adom' or 'all'"}
    if adom and detail == "summary":
        detail = "adom"
    if detail == "adom" and not adom:
        return {"error": "detail='adom' requires the adom name"}

    if assessment is not None:
        payload = dict(assessment)
    elif advisory_id:
        cached = _assessment_cache.get(advisory_id)
        if cached is None:
            with _state_lock:
                running = _jobs.get(advisory_id)
            if running is not None:
                done, total, _ = running.progress
                return {
                    "error": (
                        f"The scan for {advisory_id!r} is still running "
                        f"({done}/{total} devices). Call assess_fleet_exposure "
                        "again to keep waiting, then render once it completes."
                    )
                }
            return {
                "error": (
                    f"No cached assessment for {advisory_id!r}. "
                    "Run assess_fleet_exposure first, or pass the assessment dict inline."
                )
            }
        payload = dict(cached)
    else:
        return {"error": "Either advisory_id or assessment dict is required"}

    payload.setdefault("plan_type", "psirt_advisory")

    try:
        validate_psirt_payload(payload)
    except PayloadError as exc:
        # Validator messages are written by this repo for the caller.
        return {"error": public_message(exc, "The assessment payload is not valid.")}

    if detail == "adom":
        known = sorted({f.get("adom", "") for f in payload.get("findings", [])})
        if adom not in known:
            return {"error": f"ADOM {adom!r} not in this assessment. Known ADOMs: {', '.join(known)}"}

    try:
        html_content = render_psirt_html(payload, detail=detail, adom=adom)
    except Exception as exc:
        return {"error": internal_error(logger, "Report rendering failed", exc)}

    adv_id = payload.get("advisory", {}).get("advisory_id", "") or advisory_id or "unknown-advisory"
    return {"html_content": html_content, "advisory_id": adv_id}


_DEFAULT_MAX_INLINE_REPORT_BYTES = 200_000


@mcp.tool()
def render_psirt_report(
    assessment: dict[str, Any] | None = None,
    advisory_id: str = "",
    detail: str = "summary",
    adom: str = "",
) -> dict:
    """
    Render a PsirtAssessment to an HTML string (summary by default).

    Returns html_content so the calling Claude Code session can write it to a
    local path on the workstation using its Write tool.

    Preferred usage after assess_fleet_exposure:
        render_psirt_report(advisory_id="FG-IR-26-287")                 # summary
        render_psirt_report(advisory_id="FG-IR-26-287", adom="OT-ADOM") # + that ADOM's devices

    Parameters
    ----------
    advisory_id : str — advisory ID whose payload was cached by assess_fleet_exposure.
    adom        : str — include the per-device table for this one ADOM.
    detail      : "summary" (default; fleet/ADOM/version/feature tables, no device
                  rows), "adom" (needs adom), or "all" (every device — large; for
                  big fleets the inline size guard rejects it and the report must be
                  downloaded from /api/psirt/<advisory_id>/report?detail=all instead).
    assessment  : dict — inline full assessment payload; only when the cached
                  payload is unavailable (e.g. server restart between calls).
    """
    result = build_report(assessment, advisory_id, detail, adom)
    if "html_content" not in result:
        return result
    limit = int(_psirt_config().get("max_inline_report_bytes", _DEFAULT_MAX_INLINE_REPORT_BYTES))
    size = len(result["html_content"].encode("utf-8"))
    if limit and size > limit:
        adv = result["advisory_id"]
        return {
            "error": (
                f"Report is {size:,} bytes, over the {limit:,}-byte inline limit. "
                f"Use detail='summary' or a single adom here, or download the full "
                f"report straight to disk: GET /api/psirt/{adv}/report?detail=all "
                "(or &adom=<name>) with the bearer token."
            )
        }
    return result
