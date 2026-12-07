"""Autonomous surface-discovery chaining. Stage 6 retains execution authority.

After a sealed WPT *enumeration* result is available for a task, this outbox
derives and submits a round-1 discovery intake; after the round-1 discovery
result is sealed, it derives and submits round-2. Identities are deterministic
(``wptreq-disc1-*`` / ``wptreq-disc2-*``), so re-running the sweep is idempotent:
``WPTIntakeService.submit`` and the per-task budget reservation coalesce retries,
and a round advances only once its parent result is sealed. This module creates
governed, scope-checked proposals only; it never grants execution authority and
performs no target I/O (Stage 6.5 owns authorization and the collector).

Default gating is LAB-only: discovery chaining runs automatically only in a LAB
environment unless ``APTS_WPT_SURFACE_DISCOVERY`` explicitly overrides it.
"""
from __future__ import annotations

import logging
import os

from execution_subsystem.discovery_followup_contract import (
    build_discovery_round1_intake, build_discovery_round2_intake,
)
from execution_subsystem.wpt_intake_service import WPTIntakeService

LOGGER = logging.getLogger(__name__)

_OFF = {"0", "", "false", "off", "no"}


def enabled(environment: str | None = None) -> bool:
    """Default ON only for a LAB environment; the env var overrides either way."""
    flag = os.getenv("APTS_WPT_SURFACE_DISCOVERY")
    if flag is not None:
        return flag.strip().lower() not in _OFF
    return str(environment or "").upper() == "LAB"


def _mission_environment(scope: dict) -> str | None:
    """Resolve the mission environment from its scope targets (LAB when any LAB URL)."""
    try:
        targets = (scope.get("scope") or {}).get("targets") or scope.get("targets") or []
        for item in targets:
            if isinstance(item, dict) and str(item.get("environment", "")).upper() == "LAB":
                return "LAB"
    except (AttributeError, TypeError):
        pass
    return None


def _drive(wpt: WPTIntakeService, request: dict) -> dict:
    """Submit the governed discovery intake and attempt the Stage 6.5 runtime drive.

    Degrades to a durable, replayable proposal (never inferring authorization or
    target I/O) exactly like the enumeration outbox when the runtime is not
    reachable or the capability/task is not executable.
    """
    from .mission_wpt_preparation import _start_stage6_runtime, _reconcile_stage6_result
    from .mission_wpt_inbox_delivery import deliver as inbox_deliver
    submitted = wpt.submit(request)
    admission = submitted.get("stage6_admission") or {}
    record = submitted["record"]
    # Mirror the governed discovery intake to the WPT UI inbox (proposal only, no
    # target I/O) so the Stage 6 job/result callbacks have an intake row to bind to.
    try:
        inbox_deliver(request)
    except Exception as exc:
        LOGGER.info("WPT discovery inbox delivery pending intake=%s reason=%s",
                    request["intake_id"], type(exc).__name__)
    state = {"intake_id": request["intake_id"], "created": submitted["created"],
             "profile": request["profile"], "discovery_round": request["discovery_round"],
             "capability_status": record["authority_snapshot"]["execution_status"],
             "stage6_admission": admission, "execution_status": "AWAITING_AUTHORIZATION",
             "reason_code": admission.get("reason_code"),
             "execution_authorized": False, "target_io_performed": False}
    if record["authority_snapshot"]["execution_status"] != "EXECUTABLE":
        state.update(execution_status="BLOCKED", reason_code="WPT_DISCOVERY_ADAPTER_UNAVAILABLE")
        return state
    if admission.get("status") != "REQUEST_CREATED":
        state.update(execution_status="BLOCKED" if admission.get("status") == "BLOCKED" else "AWAITING_AUTHORIZATION",
                     reason_code=admission.get("reason_code") or "STAGE6_REQUEST_PENDING")
        return state
    job = wpt._publish_stage6_job(request, admission)
    if job.get("status") != "DELIVERED":
        state.update(reason_code="WPT_JOB_DELIVERY_PENDING")
        return state
    state["wpt_job_id"] = job.get("job_id")
    runtime = _start_stage6_runtime(request, admission)
    state.update(execution_status={"SUCCEEDED": "AWAITING_RESULT", "RUNNING": "RUNNING",
        "FAILED": "FAILED", "TIMEOUT": "FAILED", "ABORTED": "BLOCKED", "BLOCKED": "BLOCKED",
        "DENIED": "BLOCKED", "CANCELLED": "CANCELLED"}.get(runtime.get("status"), "AWAITING_AUTHORIZATION"),
        reason_code=runtime.get("reason_code"),
        target_io_performed=bool(runtime.get("target_io_performed")))
    result = _reconcile_stage6_result(wpt, request, runtime)
    state["stage6_result_delivery"] = result
    if result.get("status") == "DELIVERED":
        state.update(execution_status="RESULT_RECEIVED", reason_code=None)
    return state


def deliver(service, mission_id: str, *, wpt: WPTIntakeService | None = None) -> list[dict]:
    """Chain discovery rounds off sealed WPT results for one RUNNING mission's tasks."""
    try:
        if service.get_mission_state(mission_id)["mission_state"]["state"] != "RUNNING":
            return [{"status": "deferred", "reason": "MISSION_NOT_RUNNING"}]
        scope = service.get_mission_scope_contract(mission_id)["contract"]
    except Exception as exc:
        return [{"status": "deferred", "reason": type(exc).__name__}]
    if not enabled(_mission_environment(scope)):
        return [{"status": "deferred", "reason": "SURFACE_DISCOVERY_DISABLED"}]
    wpt = wpt or WPTIntakeService()
    outcomes: list[dict] = []
    for intake_record in _sealed_enumeration_intakes(wpt, mission_id):
        enum_intake = intake_record["record"]["intake"]
        enum_result = wpt.repository.get_result(enum_intake["intake_id"])
        if not enum_result:
            continue
        outcomes.extend(_chain_from_enumeration(wpt, enum_intake, enum_result["record"]))
    return outcomes


def _sealed_enumeration_intakes(wpt: WPTIntakeService, mission_id: str) -> list[dict]:
    """Every enumeration intake for the mission (across all tasks)."""
    return [row for row in wpt.repository.list_for_mission(mission_id)
            if row["record"]["intake"].get("profile") == "enumeration"]


def _chain_from_enumeration(wpt: WPTIntakeService, enum_intake: dict, enum_result_record: dict) -> list[dict]:
    outcomes: list[dict] = []
    try:
        disc1_request = build_discovery_round1_intake(enum_intake, enum_result_record)
    except ValueError as exc:
        LOGGER.info("Surface discovery round 1 not derivable for intake=%s reason=%s",
                    enum_intake["intake_id"], str(exc)[:120])
        return outcomes
    try:
        outcomes.append(_drive(wpt, disc1_request))
    except Exception as exc:
        outcomes.append({"intake_id": disc1_request["intake_id"], "execution_status": "PENDING",
                         "reason_code": type(exc).__name__})
        return outcomes
    disc1_result = wpt.repository.get_result(disc1_request["intake_id"])
    if not disc1_result:
        return outcomes
    try:
        disc2_request = build_discovery_round2_intake(disc1_request, disc1_result["record"])
    except ValueError as exc:
        LOGGER.info("Surface discovery round 2 not derivable for intake=%s reason=%s",
                    disc1_request["intake_id"], str(exc)[:120])
        return outcomes
    try:
        outcomes.append(_drive(wpt, disc2_request))
    except Exception as exc:
        outcomes.append({"intake_id": disc2_request["intake_id"], "execution_status": "PENDING",
                         "reason_code": type(exc).__name__})
    return outcomes


def sweep(service) -> None:
    if os.getenv("APTS_WPT_SURFACE_DISCOVERY_SWEEP", "1").strip() in _OFF:
        return
    offset = 0
    while True:
        page = service.list_missions(state="RUNNING", limit=100, offset=offset)
        for mission in page["missions"]:
            try:
                deliver(service, mission["mission_id"])
            except Exception:
                LOGGER.exception("Surface discovery sweep deferred mission=%s", mission["mission_id"])
        offset += len(page["missions"])
        if not page["missions"] or offset >= page["mission_count"]:
            break
