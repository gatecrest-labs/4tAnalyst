"""
The PSIRT assessment engine: given a structured Advisory, determines the
verdict for every FortiGate + the FortiManager itself. This is the
deterministic core other packages call — it never asks an LLM anything.

Fleet scan strategy: iterate every ADOM the caller's FortiManager client
can see, list every device in each, and evaluate FortiOS findings for each
device plus one FortiManager-itself finding (if the advisory names
FortiManager as a product). A per-ADOM device-list failure degrades the
assessment (those devices become unknown_needs_manual_check) rather than
being silently skipped — same discipline as planner/fetch.py.
"""

from __future__ import annotations

import dataclasses
import re
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from psirt.enrich import enrich_advisory
from psirt.feature_checks import (
    check_feature_active,
    detect_affected_features,
    feature_description,
)
from psirt.models import Advisory, DeviceFinding, PsirtAssessment
from psirt.scoring import compute_priority
from psirt.version_match import VersionMatchError, version_in_range
from psirt.workaround_checks import check_workaround, match_workaround_pattern

_SUPPORTED_PRODUCTS = {"fortios", "fortigate", "fortimanager"}
_VERSION_EXTRACT = re.compile(r"\d+\.\d+\.\d+")

# Concurrent per-device evaluations during a fleet scan. Each in-range device
# costs several serial FortiManager calls, so the scan is latency-bound and a
# modest pool cuts wall-clock time substantially without hammering the FMG.
# Overridable per deployment via credentials.yaml psirt.max_workers.
DEFAULT_MAX_WORKERS = 6


def _fmg_version(raw: str) -> str:
    """Extract a clean X.Y.Z version from a FortiManager get_system_status() Version string.

    FortiManager returns strings like "v7.4.5,build2360,240702 (GA)" or "7.4.5-buildNNN".
    Strip the leading 'v', take the first X.Y.Z component found.
    Returns "" if no valid three-part version is found.
    """
    m = _VERSION_EXTRACT.search(raw)
    return m.group(0) if m else ""


def _device_firmware(device: dict) -> str:
    # FortiManager stores versions across three fields:
    #   os_ver  — major version, sometimes returned as "7.0" where the trailing
    #             ".0" is a legacy branch suffix, NOT the minor release.
    #             Take only the leading integer.
    #   mr      — the actual minor/feature release (e.g. 4 for FortiOS 7.4.x)
    #   patch   — the patch level (e.g. 11 for 7.4.11); -1 means no specific
    #             patch is tracked, treat as unknown.
    os_ver_raw = str(device.get("os_ver", "")).strip()
    major_str = os_ver_raw.split(".")[0] if os_ver_raw else ""
    mr_str = str(device.get("mr", "")).strip()
    patch_str = str(device.get("patch", "")).strip()
    if not major_str or not mr_str or not patch_str:
        return ""  # incomplete → treat as unknown
    try:
        major = int(major_str)
        mr = int(mr_str)
        patch = int(patch_str)
    except ValueError:
        return ""
    if patch < 0:
        return ""  # -1 = no patch tracked → treat as unknown
    return f"{major}.{mr}.{patch}"


def _evaluate_device(
    advisory: Advisory,
    ranges: list,
    device_name: str,
    adom: str,
    product_label: str,
    firmware: str,
    fmg_client: Any,
    skip_workaround_check: bool = False,
    affected_features: "list[str] | None" = None,
    skipped_out: "list[bool] | None" = None,
) -> DeviceFinding:
    if not firmware:
        return DeviceFinding(
            device=device_name, adom=adom, product=product_label,
            current_version="", in_range=False,
            workaround_status="not_applicable", verdict="unknown_needs_manual_check",
            reason="No firmware version reported by FortiManager for this device.",
        )

    in_range = False
    matched_range = None
    try:
        for rng in ranges:
            if version_in_range(firmware, rng):
                in_range = True
                matched_range = rng
                break
    except VersionMatchError as exc:
        return DeviceFinding(
            device=device_name, adom=adom, product=product_label,
            current_version=firmware, in_range=False,
            workaround_status="not_applicable", verdict="unknown_needs_manual_check",
            reason=f"Could not compare firmware version: {exc}",
        )

    if not in_range:
        return DeviceFinding(
            device=device_name, adom=adom, product=product_label,
            current_version=firmware, in_range=False,
            workaround_status="not_applicable", verdict="no_action",
            reason=f"Firmware {firmware} is outside the advisory's affected range(s).",
        )

    # --- Feature exposure check ---
    # For each service/feature named in the advisory, verify whether it is
    # actually running on this device. All features inactive → not exposed,
    # downgrade to no_action. Unknown results are conservative (do not downgrade).
    features_to_check = list(affected_features) if affected_features else []
    feature_results: dict[str, str] = {}
    if features_to_check:
        for fkey in features_to_check:
            feature_results[fkey] = check_feature_active(fkey, fmg_client, adom, device_name)

        all_inactive = all(v == "inactive" for v in feature_results.values())
        if all_inactive:
            descriptions = ", ".join(
                feature_description(k) for k in features_to_check
            )
            return DeviceFinding(
                device=device_name, adom=adom, product=product_label,
                current_version=firmware, in_range=True,
                # workaround_status is not_applicable here because the vulnerable
                # feature is absent — not because the device is out-of-range.
                # feature_status="inactive" is the authoritative field for this case.
                workaround_status="not_applicable", verdict="no_action",
                reason=(
                    f"Firmware {firmware} is in the affected range, but the vulnerable "
                    f"feature(s) are not active on this device ({descriptions}). "
                    "No action required unless the feature is enabled in future."
                ),
                feature_status="inactive",
                features_checked=features_to_check,
            )

        # Determine aggregated feature_status for the finding
        if any(v == "active" for v in feature_results.values()):
            agg_feature_status = "active"
        else:
            agg_feature_status = "unknown"
    else:
        agg_feature_status = "not_checked"

    pattern_key = match_workaround_pattern(advisory.workaround_text)
    if pattern_key is None:
        if advisory.workaround_text.strip():
            return DeviceFinding(
                device=device_name, adom=adom, product=product_label,
                current_version=firmware, in_range=True,
                workaround_status="manual_verification_required",
                verdict="config_change_required",
                reason=(
                    f"Firmware {firmware} is affected. A workaround is published "
                    f"but not automatically verifiable: {advisory.workaround_text!r}. "
                    "Manually confirm it's applied, or upgrade to "
                    f"{matched_range.fixed_version or 'the fixed version'}."
                ),
                feature_status=agg_feature_status,
                features_checked=features_to_check,
            )
        return DeviceFinding(
            device=device_name, adom=adom, product=product_label,
            current_version=firmware, in_range=True,
            workaround_status="not_applicable", verdict="upgrade_required",
            reason=(
                f"Firmware {firmware} is affected and no workaround is published. "
                f"Upgrade to {matched_range.fixed_version or 'the fixed version'}."
            ),
            feature_status=agg_feature_status,
            features_checked=features_to_check,
        )

    if skip_workaround_check:
        # Tell the caller a verification was *actually* skipped (only reached
        # when the advisory's workaround is verifiable), so a time-budget
        # warning is raised only when it cost something.
        if skipped_out is not None:
            skipped_out.append(True)
        return DeviceFinding(
            device=device_name, adom=adom, product=product_label,
            current_version=firmware, in_range=True,
            workaround_status="manual_verification_required",
            verdict="config_change_required",
            reason=(
                f"Firmware {firmware} is affected. Workaround check deferred: "
                f"fleet scan time budget exceeded. Manual verification required."
            ),
            feature_status=agg_feature_status,
            features_checked=features_to_check,
        )

    try:
        status = check_workaround(pattern_key, fmg_client, adom, device_name)
    except Exception as exc:
        return DeviceFinding(
            device=device_name, adom=adom, product=product_label,
            current_version=firmware, in_range=True,
            workaround_status="manual_verification_required",
            verdict="config_change_required",
            reason=f"Firmware {firmware} is affected. Workaround check failed: {exc}. Manual verification required.",
            feature_status=agg_feature_status,
            features_checked=features_to_check,
        )
    if status == "in_place":
        return DeviceFinding(
            device=device_name, adom=adom, product=product_label,
            current_version=firmware, in_range=True,
            workaround_status="in_place", verdict="no_action",
            reason=(
                f"Firmware {firmware} is affected, but the workaround is already "
                f"in place: {advisory.workaround_text}"
            ),
            feature_status=agg_feature_status,
            features_checked=features_to_check,
        )
    elif status == "not_in_place":
        return DeviceFinding(
            device=device_name, adom=adom, product=product_label,
            current_version=firmware, in_range=True,
            workaround_status="not_in_place",
            verdict="config_change_required",
            reason=(
                f"Firmware {firmware} is affected and the workaround is NOT in place: "
                f"{advisory.workaround_text}"
            ),
            feature_status=agg_feature_status,
            features_checked=features_to_check,
        )
    else:  # manual_verification_required
        return DeviceFinding(
            device=device_name, adom=adom, product=product_label,
            current_version=firmware, in_range=True,
            workaround_status="manual_verification_required",
            verdict="config_change_required",
            reason=(
                f"Firmware {firmware} is affected and the workaround status is unknown "
                f"(manual verification required): {advisory.workaround_text}"
            ),
            feature_status=agg_feature_status,
            features_checked=features_to_check,
        )


def assess(
    advisory: Advisory,
    fmg_client: Any,
    http_client: Any,
    kev_url: str,
    extra_fmg_clients: "list[tuple[str, Any]] | None" = None,
    workaround_check_deadline: "float | None" = None,
    max_workers: int = DEFAULT_MAX_WORKERS,
    progress: "Callable[[int, int, str], None] | None" = None,
) -> PsirtAssessment:
    """
    Main entry point. Enriches the advisory, scans every ADOM/device the
    FortiManager client can see, evaluates each against the advisory ranges,
    and returns a PsirtAssessment.

    Args:
        advisory:   Structured advisory (from the LLM parse step or tests).
        fmg_client: FortiManager client (live or fake).
        http_client: HTTP client for enrichment (httpx.Client or fake).
        kev_url:    CISA KEV catalog URL (empty string disables KEV check).
        max_workers: Upper bound on concurrent per-device evaluations (each
                    in-range device costs several serial FortiManager calls,
                    so a fleet scan is latency-bound). Values < 1 are treated
                    as 1. Findings are returned in the same ADOM/device order
                    regardless of completion order.
        progress:   Optional callback progress(done, total, message), invoked
                    only from the calling thread (never from a worker), so it
                    need not be thread-safe. Exceptions it raises are
                    swallowed — progress reporting must never fail a scan.

    Returns:
        PsirtAssessment with findings, priority, and warnings.
    """
    advisory = enrich_advisory(advisory, http_client, kev_url)
    kev_hit = getattr(advisory, "_kev_hit", False)

    # Detect which services/features the advisory mentions (keyword scan).
    # This runs once on the full advisory text and is passed into every
    # per-device evaluation so config reads happen only for affected devices.
    advisory_text = " ".join(filter(None, [advisory.description, advisory.workaround_text]))
    affected_features = detect_affected_features(advisory_text)

    out_of_scope = sorted({
        r.product for r in advisory.affected_ranges
        if r.product.strip().lower() not in _SUPPORTED_PRODUCTS
    })

    findings: list[DeviceFinding] = []
    warnings: list[str] = []
    degraded = advisory.enrichment_degraded

    fortios_ranges = [
        r for r in advisory.affected_ranges
        if r.product.strip().lower() in ("fortios", "fortigate")
    ]
    fmg_ranges = [
        r for r in advisory.affected_ranges
        if r.product.strip().lower() == "fortimanager"
    ]

    # Evaluate every FortiManager instance if the advisory names it as a product.
    # Primary is always checked; extra_fmg_clients carries (label, client) for backups.
    if fmg_ranges:
        fmg_advisory_no_workaround = dataclasses.replace(advisory, workaround_text="")
        all_fmg = [("FortiManager (primary)", fmg_client)] + list(extra_fmg_clients or [])
        for fmg_label, fmg_inst in all_fmg:
            try:
                status = fmg_inst.get_system_status()
            except Exception as exc:
                degraded = True
                warnings.append(f"Could not reach {fmg_label}: {exc}")
                continue
            fmg_version = _fmg_version(str(status.get("Version", "")))
            findings.append(_evaluate_device(
                fmg_advisory_no_workaround, fmg_ranges,
                fmg_label, "-", "FortiManager", fmg_version, fmg_inst,
                # FortiOS feature checks (SSL-VPN, IPS, etc.) don't apply to
                # FortiManager — pass an empty list to skip them entirely.
                affected_features=[],
            ))

    # Evaluate every FortiGate device in every ADOM.
    if fortios_ranges:
        try:
            adoms = [a.get("name", "") for a in fmg_client.get_adoms() if isinstance(a, dict)]
        except Exception as exc:
            degraded = True
            warnings.append(f"Could not list ADOMs: {exc}")
            adoms = []

        # Phase 1 (serial, cheap): enumerate devices. A per-ADOM failure
        # degrades the assessment but never aborts the scan.
        work: list[tuple[str, dict]] = []
        for adom in adoms:
            try:
                devices = fmg_client.get_devices(adom)
            except Exception as exc:
                degraded = True
                warnings.append(f"Could not list devices in ADOM {adom!r}: {exc}")
                continue
            work.extend((adom, d) for d in devices if isinstance(d, dict))

        # Phase 2 (bounded-parallel): evaluate each device. Out-of-range
        # devices return immediately; in-range ones issue several serial
        # FortiManager calls (VDOM list + per-VDOM feature reads), which is
        # what makes a large fleet slow when done one device at a time.
        def _evaluate_one(item: tuple[str, dict]) -> tuple[DeviceFinding, bool]:
            adom, d = item
            # Evaluated at task start, so once the deadline passes every
            # not-yet-started device skips its workaround API calls.
            over_budget = (
                workaround_check_deadline is not None
                and time.monotonic() > workaround_check_deadline
            )
            skipped: list[bool] = []
            finding = _evaluate_device(
                advisory, fortios_ranges, d.get("name", ""), adom, "FortiOS",
                _device_firmware(d), fmg_client,
                skip_workaround_check=over_budget,
                affected_features=affected_features,
                skipped_out=skipped,
            )
            # True only if a workaround verification was really skipped — being
            # past the deadline is not a problem for an advisory with nothing
            # verifiable (or for a device that never reaches the check).
            return finding, bool(skipped)

        def _report(done: int, message: str) -> None:
            if progress is None:
                return
            try:
                progress(done, len(work), message)
            except Exception:
                pass

        _report(0, f"Evaluating {len(work)} devices")
        results: list[tuple[DeviceFinding, bool] | None] = [None] * len(work)
        budget_exceeded = False
        if work:
            with ThreadPoolExecutor(max_workers=max(1, int(max_workers))) as pool:
                futures = {pool.submit(_evaluate_one, item): i for i, item in enumerate(work)}
                done = 0
                try:
                    for fut in as_completed(futures):
                        i = futures[fut]
                        results[i] = fut.result()  # re-raises a worker's exception
                        done += 1
                        _report(done, f"{done}/{len(work)} devices (last: {work[i][1].get('name', '')})")
                except BaseException:
                    # Don't leave queued devices running after a failure.
                    for f in futures:
                        f.cancel()
                    raise

        # Every future has completed here (an exception would have propagated
        # above), so no slot is None; the guard just keeps the loop total.
        for res in results:
            if res is None:
                continue
            finding, over_budget = res
            findings.append(finding)
            budget_exceeded = budget_exceeded or over_budget
        if budget_exceeded:
            degraded = True
            warnings.append(
                "Workaround verification time budget exceeded; "
                "remaining devices marked for manual review."
            )

    any_in_range = any(f.in_range for f in findings)

    # If the assessment is degraded and no devices were successfully checked at all,
    # do not emit "informational" — nothing was checked, so we don't know.
    if degraded and not findings:
        return PsirtAssessment(
            advisory=advisory,
            findings=findings,
            out_of_scope_products=out_of_scope,
            priority="unknown",
            priority_rationale=(
                "Fleet assessment is degraded and no devices could be checked. "
                "Manual verification required."
            ),
            kev_hit=kev_hit,
            degraded=degraded,
            warnings=warnings,
            affected_features=affected_features,
        )

    priority, rationale = compute_priority(
        cvss_score=advisory.cvss_score,
        fortinet_severity=advisory.fortinet_severity,
        exploited_in_wild_text=advisory.exploited_in_wild_text,
        kev_hit=kev_hit,
        any_device_in_range=any_in_range,
    )

    return PsirtAssessment(
        advisory=advisory,
        findings=findings,
        out_of_scope_products=out_of_scope,
        priority=priority,
        priority_rationale=rationale,
        kev_hit=kev_hit,
        degraded=degraded,
        warnings=warnings,
        affected_features=affected_features,
    )
