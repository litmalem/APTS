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
    if admission.get("status") == "RESULT_STORED":
        # The sealed result is already stored; re-admission is refused by design.
        # Only the WPT result callback may still be missing (e.g. it was rejected
        # once), so replay it from the stored record: no new run, no target I/O.
        delivery = _replay_stored_result(wpt, request)
        state["stage6_result_delivery"] = delivery
        if delivery.get("status") == "DELIVERED":
            state.update(execution_status="RESULT_RECEIVED", reason_code=None)
        else:
            state.update(execution_status="AWAITING_RESULT",
                         reason_code=delivery.get("reason_code") or "WPT_RESULT_CALLBACK_PENDING")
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
    state["wpt_job_status_delivery"] = _publish_runtime_job_status(request, runtime)
    result = _reconcile_stage6_result(wpt, request, runtime)
    state["stage6_result_delivery"] = result
    if result.get("status") == "DELIVERED":
        state.update(execution_status="RESULT_RECEIVED", reason_code=None)
    return state


# Stage 6.5 runtime status -> WPT job status (mirrors the enumeration outbox).
# An authoritative GSS DENY surfaces from the runtime as BLOCKED (HTTP 409,
# reason AUTHORITATIVE_DENY); without this mirror the WPT job stays at
# AWAITING_STAGE6 forever. Authorized lifecycle states are only published with
# the authorization provenance the WPT callback contract requires.
_RUNTIME_TO_WPT_JOB = {"SUCCEEDED": "RUNNING", "AUTHORIZED": "AUTHORIZED", "DISPATCHED": "DISPATCHED",
                       "RUNNING": "RUNNING", "FAILED": "FAILED", "TIMEOUT": "FAILED",
                       "ABORTED": "FAILED", "BLOCKED": "BLOCKED", "DENIED": "BLOCKED",
                       "CANCELLED": "CANCELLED"}


def _publish_runtime_job_status(request: dict, runtime: dict) -> dict:
    """Report the runtime outcome to the WPT job (status only, no target I/O)."""
    job_status = _RUNTIME_TO_WPT_JOB.get(str(runtime.get("status") or "").upper())
    if not job_status or not runtime.get("execution_id"):
        return {"status": "NOT_APPLICABLE"}
    if job_status in {"AUTHORIZED", "DISPATCHED", "RUNNING"} and not runtime.get("authorization_id"):
        return {"status": "NOT_APPLICABLE", "reason_code": "AUTHORIZATION_PROVENANCE_REQUIRED"}
    try:
        from execution_subsystem.wpt_job_callback import publish_job_status
        return publish_job_status(request, runtime, job_status)
    except Exception as exc:
        LOGGER.info("Discovery WPT job status deferred intake=%s status=%s reason=%s",
                    request["intake_id"], job_status, type(exc).__name__)
        return {"status": "PENDING", "error_code": type(exc).__name__[:80]}


# (intake_id, record_sha256) whose WPT result callback was accepted in this process;
# avoids re-posting every sweep. A restart replays once (WPT answers idempotently).
_RESULT_REPLAYED: set = set()


def _replay_stored_result(wpt: WPTIntakeService, request: dict) -> dict:
    """Re-deliver an already sealed discovery result to the WPT job (read-only replay)."""
    stored = wpt.repository.get_result(request["intake_id"])
    if not stored:
        return {"status": "PENDING", "reason_code": "WPT_RESULT_NOT_STORED"}
    key = (request["intake_id"], (stored["record"].get("integrity") or {}).get("canonical_sha256"))
    if key in _RESULT_REPLAYED:
        return {"status": "DELIVERED", "replayed": False}
    from execution_subsystem.wpt_job_callback import publish_stage6_result, publish_job_status
    from .mission_wpt_preparation import _runtime_authorization_provenance
    try:
        callback = publish_stage6_result(request, stored["record"])
    except Exception as exc:
        callback = {"status": "PENDING", "reason_code": type(exc).__name__[:80]}
    if callback.get("status") != "DELIVERED":
        # WPT refuses a result until the job carries authorization provenance;
        # replay it from the terminal attempt (same rule as the enumeration outbox).
        provenance = _runtime_authorization_provenance(stored["record"].get("execution_id"))
        if provenance:
            try:
                publish_job_status(request, provenance, "RUNNING")
                callback = publish_stage6_result(request, stored["record"])
            except Exception as exc:
                callback = {"status": "PENDING", "reason_code": type(exc).__name__[:80]}
    if callback.get("status") == "DELIVERED":
        _RESULT_REPLAYED.add(key)
        return {**callback, "replayed": True}
    LOGGER.info("Discovery WPT result replay deferred intake=%s reason=%s",
                request["intake_id"], callback.get("reason_code"))
    return callback


def _binding_has_discovery(service, mission_id: str) -> bool | None:
    """Whether the mission's current governance binding carries discovery.

    ``None`` when the binding cannot be read (caller keeps its prior behaviour).
    Read-only: the binding itself is created by the routing handoff from the
    explicit GSS scope and is never widened here.
    """
    repository = getattr(service, "repository", None)
    if repository is None:
        return None
    try:
        binding = (repository.get_current_governance_binding(mission_id) or {}).get("binding")
    except Exception:
        return None
    if binding is None:
        return None
    return any(c.get("capability_id") == "web_surface_discovery"
               for c in binding.get("capabilities") or [])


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
    capability_bound = _binding_has_discovery(service, mission_id) is not False
    outcomes: list[dict] = []
    for intake_record in _sealed_enumeration_intakes(wpt, mission_id):
        enum_intake = intake_record["record"]["intake"]
        enum_result = wpt.repository.get_result(enum_intake["intake_id"])
        if not enum_result:
            continue
        outcomes.extend(_chain_from_enumeration(wpt, enum_intake, enum_result["record"],
                                                capability_bound=capability_bound))
    return outcomes


def _sealed_enumeration_intakes(wpt: WPTIntakeService, mission_id: str) -> list[dict]:
    """Every enumeration intake for the mission (across all tasks)."""
    return [row for row in wpt.repository.list_for_mission(mission_id)
            if row["record"]["intake"].get("profile") == "enumeration"]


def _not_bound(request: dict) -> dict:
    return {"intake_id": request["intake_id"], "profile": request["profile"],
            "discovery_round": request["discovery_round"], "execution_status": "BLOCKED",
            "reason_code": "WPT_DISCOVERY_CAPABILITY_NOT_BOUND",
            "execution_authorized": False, "target_io_performed": False}


def _chain_from_enumeration(wpt: WPTIntakeService, enum_intake: dict, enum_result_record: dict,
                            *, capability_bound: bool = True) -> list[dict]:
    outcomes: list[dict] = []
    try:
        disc1_request = build_discovery_round1_intake(enum_intake, enum_result_record)
    except ValueError as exc:
        LOGGER.info("Surface discovery round 1 not derivable for intake=%s reason=%s",
                    enum_intake["intake_id"], str(exc)[:120])
        return outcomes
    # A binding without the discovery capability (older binding, or a scope that
    # does not permit the technique) can only be DENIED by GSS (TECHNIQUE). Do not
    # mint a new intake that would strand at AWAITING_STAGE6; an already-recorded
    # one is still driven so its BLOCKED outcome reaches the WPT job.
    if not capability_bound and wpt.repository.get(disc1_request["intake_id"]) is None:
        outcomes.append(_not_bound(disc1_request))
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
    if not capability_bound and wpt.repository.get(disc2_request["intake_id"]) is None:
        outcomes.append(_not_bound(disc2_request))
        return outcomes
    try:
        outcomes.append(_drive(wpt, disc2_request))
    except Exception as exc:
        outcomes.append({"intake_id": disc2_request["intake_id"], "execution_status": "PENDING",
                         "reason_code": type(exc).__name__})
    return outcomes


# How long Stage-5.4 correlation may wait for a sealed round-1 discovery result
# (which can carry a bundle framework version) after the enumeration result was
# sealed. Bounded so correlation is never starved; after the window it proceeds
# version-unknown exactly as before. Timing only decides WHEN, never the content.
_DEFAULT_ROUND1_WAIT_SECONDS = 900


def _round1_wait_seconds() -> int:
    try:
        return max(0, int(os.getenv("APTS_VH_DISCOVERY_WAIT_SECONDS", str(_DEFAULT_ROUND1_WAIT_SECONDS))))
    except ValueError:
        return _DEFAULT_ROUND1_WAIT_SECONDS


def _age_seconds(stored_at: str, now) -> float | None:
    from datetime import datetime, timezone
    try:
        ts = datetime.fromisoformat(str(stored_at).replace("Z", "+00:00"))
    except ValueError:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ((now or datetime.now(timezone.utc)) - ts).total_seconds()


def _round1_script_imports(disc1_result: dict) -> list:
    observation = (((disc1_result or {}).get("record") or {}).get("result") or {}).get("observation")
    return list((observation or {}).get("script_imports") or []) if isinstance(observation, dict) else []


def round1_readiness(service, mission_id: str, *, wpt: WPTIntakeService | None = None, now=None) -> str:
    """Whether Stage-5.4 should still wait for surface-discovery round 1.

    ``PENDING`` only when discovery is enabled for the mission, the bounded wait
    window has not elapsed, and either (a) a sealed enumeration result exists whose
    deterministic round-1 intake is derivable but not sealed yet, or (b) an
    enumeration intake is still awaiting its Stage 6 result (round 1 will follow).
    Otherwise ``READY`` (round 1 sealed) or ``NOT_APPLICABLE``. Read-only; never
    raises for ordinary ineligibility (fails open to NOT_APPLICABLE so Stage-5.4 is
    never blocked by this helper).
    """
    try:
        scope = service.get_mission_scope_contract(mission_id)["contract"]
        if not enabled(_mission_environment(scope)):
            return "NOT_APPLICABLE"
        # A mission whose governance binding never carried the discovery capability
        # (older bindings, or a source scope that does not permit the technique)
        # can never seal round 1: do not hold Stage-5.4 for the window.
        repository = getattr(service, "repository", None)
        binding = ((repository.get_current_governance_binding(mission_id) or {}).get("binding")
                   if repository is not None else None)
        if binding is not None and not any(
                c.get("capability_id") == "web_surface_discovery" for c in binding.get("capabilities") or []):
            return "NOT_APPLICABLE"
        wpt = wpt or WPTIntakeService()
        window = _round1_wait_seconds()
        status = "NOT_APPLICABLE"
        for intake_record in _sealed_enumeration_intakes(wpt, mission_id):
            enum_intake = intake_record["record"]["intake"]
            enum_result = wpt.repository.get_result(enum_intake["intake_id"])
            if not enum_result:
                # Race close (live 2026-12-30): Stage-5.4 can run on the
                # fingerprint-derived enumeration run while its follow-up
                # enumeration intake is still in flight — round 1 is not even
                # derivable yet. Wait (bounded by the same window, measured from
                # the intake's own seal) instead of proceeding version-unknown.
                age = _age_seconds(intake_record.get("stored_at"), now)
                if age is not None and age < window:
                    status = "PENDING"
                continue
            try:
                disc1 = build_discovery_round1_intake(enum_intake, enum_result["record"])
            except ValueError:
                continue
            disc1_result = wpt.repository.get_result(disc1["intake_id"])
            if disc1_result:
                # AV-C: round 1 found no version but recorded statically imported
                # chunks; round 2 fetches them, so wait for it as well (same window,
                # measured from the round-1 seal).
                if _round1_script_imports(disc1_result):
                    try:
                        disc2 = build_discovery_round2_intake(disc1, disc1_result["record"])
                    except ValueError:
                        disc2 = None
                    if disc2 is not None and not wpt.repository.get_result(disc2["intake_id"]):
                        age = _age_seconds(disc1_result.get("stored_at"), now)
                        if age is not None and age < window:
                            status = "PENDING"
                            continue
                status = "READY" if status != "PENDING" else status
                continue
            age = _age_seconds(enum_result.get("stored_at"), now)
            if age is not None and age < window:
                status = "PENDING"
        return status
    except Exception as exc:  # fail open: correlation proceeds version-unknown
        LOGGER.info("Surface discovery readiness unavailable mission=%s reason=%s",
                    mission_id, type(exc).__name__)
        return "NOT_APPLICABLE"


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
