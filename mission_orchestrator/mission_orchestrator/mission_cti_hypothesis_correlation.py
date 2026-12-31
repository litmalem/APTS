"""Autonomous Enumeration -> Vulnerability Hypothesis correlation (Stage 5.4).

Closes the hop that mission_cti_enumeration_delivery deliberately stops short of
("does NOT advance Vulnerability Hypothesis"): once an enumeration run is
COMPLETED (authoritative enumerated-asset model), this worker pulls real CVE
advisories from the local VulnDesk Pentest Enrichment API for the asset's CPEs,
projects them into Stage-5.4 knowledge_items -- plus surface-gated CWE weakness
seeds (knowledge_packs.weakness_seeds, same source as the operator UI path) for
CVE-less targets -- and runs the Vulnerability
Hypothesis correlation -- without an operator click.

Safety posture (why full-auto is acceptable here):
  * Modeling only. Never accesses a target, mints no authorization, performs no
    network I/O against a target, and creates no finding. Every hypothesis is
    OPEN/UNVALIDATED; controlled validation remains a Stage-6 authority.
  * The only outbound call is a loopback POST to VulnDesk resolve-cpe (read).
  * run_vulnerability_hypothesis re-validates boundary == immutable task,
    enumeration lineage hashes, and knowledge contracts server-side, so this
    worker cannot bypass a guard; a bad candidate is rejected, not executed.
  * Idempotent: exactly one hypothesis run per orchestration.

Enablement (this is the safest hop in the pipeline, so it defaults ON; opt-out):
  * APTS_AUTONOMOUS_CTI_HYPOTHESIS_CORRELATION=0  -> disable this sweep
  * APTS_CTI_HYPOTHESIS_CORRELATION_MODE=draft    -> compute knowledge_items but
    do NOT run the correlation; default mode 'auto' runs it.
"""
from __future__ import annotations

import hashlib
import logging
import os
from urllib.error import URLError

LOGGER = logging.getLogger(__name__)


def enabled() -> bool:
    return os.getenv("APTS_AUTONOMOUS_CTI_HYPOTHESIS_CORRELATION", "1").strip() != "0"


def _draft_mode() -> bool:
    return os.getenv("APTS_CTI_HYPOTHESIS_CORRELATION_MODE", "auto").strip() == "draft"


def _pentest_service(pentest):
    if pentest is not None:
        return pentest
    from pentest_subsystem.agentic_pentest_acceptance_service import AgenticPentestAcceptanceService
    return AgenticPentestAcceptanceService()


def _record_knowledge_absence(pentest, run, knowledge_run, orchestration_id, mission_id):
    """Seal NO_APPLICABLE_KNOWLEDGE for this orchestration (additive, idempotent).

    Non-fatal and fail-closed: on any error nothing is recorded and the orchestration
    keeps its previous non-terminal status. Re-sweeps re-derive the same id (no-op);
    a changed CTI basis yields a new id. A later hypothesis run always wins.
    """
    try:
        from pentest_subsystem import knowledge_absence_contract as kc
        from pentest_subsystem.knowledge_absence_repository import repository_for
        repo = repository_for(pentest)
        if repo is None:
            return None
        record = kc.build_absence(
            orchestration_id=orchestration_id, mission_id=mission_id,
            enumeration_run_id=run["enumeration_run_id"],
            output_sha256=run["output"]["integrity"]["canonical_sha256"],
            basis=kc.basis_from_run(knowledge_run))
        if repo.save(record):
            LOGGER.info("Enumeration -> Hypothesis NO_APPLICABLE_KNOWLEDGE orch=%s absence=%s",
                        orchestration_id, record["absence_id"])
        return record["absence_id"]
    except Exception as exc:  # noqa: BLE001
        LOGGER.warning("knowledge absence not recorded orch=%s reason=%s", orchestration_id, exc)
        return None


def _weakness_knowledge_items(knowledge_run, surface_supplement=None) -> list[dict]:
    """CWE WEAKNESS_PATTERN seeds for CVE-less targets — same source as the operator UI
    path (pentest_subsystem.web_ui). Every seed is gated against the observed
    enumeration surface, so a run exposing no matching surface yields [] (unchanged
    behaviour). Modeling only: no target I/O, no authorization; hypotheses stay
    OPEN/UNVALIDATED until Stage-6 controlled validation."""
    from pentest_subsystem.cti_hypothesis_adapter import build_weakness_knowledge_items
    from pentest_subsystem.knowledge_packs import weakness_seeds
    return build_weakness_knowledge_items(knowledge_run, weakness_seeds(),
                                          surface_supplement=surface_supplement) or []


def _surface_supplement_for(pentest, run):
    """S4: sealed surface supplement for the STORED run (lineage-verified, persisted
    idempotently in its sidecar). Fail-open: None keeps today's behaviour."""
    try:
        from pentest_subsystem.surface_supplement_service import ensure_for_run
        return ensure_for_run(pentest, run)
    except Exception as exc:  # noqa: BLE001
        LOGGER.info("surface supplement unavailable enum=%s reason=%s", run.get("enumeration_run_id"), exc)
        return None


def supplement_ref_if_used(knowledge_run, knowledge_items, supplement):
    from pentest_subsystem.surface_supplement_service import supplement_ref_if_used as _ref
    return _ref(knowledge_run, knowledge_items, supplement)


def deliver(service, mission_id: str, *, pentest=None, discovery_readiness=None,
            enrich=None) -> list[dict]:
    """Run (or draft) exactly one Stage-5.4 hypothesis correlation per eligible
    enumeration run of this mission. Never raises for ordinary ineligibility."""
    if service.get_mission_state(mission_id)["mission_state"]["state"] != "RUNNING":
        return [{"status": "deferred", "reason": "MISSION_NOT_RUNNING"}]

    from pentest_subsystem.vulnerability_hypothesis import (
        VULNERABILITY_HYPOTHESIS_RUN_REQUEST_SCHEMA_VERSION,
        VULNERABILITY_HYPOTHESIS_RUN_REQUEST_SCHEMA_VERSION_V2,
        VulnerabilityHypothesisAgentValidationError,
        VulnerabilityHypothesisAgentConflict,
        VulnerabilityHypothesisAgentRepositoryError,
        VulnerabilityHypothesisAgentIntegrityError,
    )
    from pentest_subsystem.cti_hypothesis_adapter import build_knowledge_items

    # Bounded wait for governed surface-discovery round 1 (it may carry a JS-bundle
    # framework version that narrows CVEs to the installed version). Correlation runs
    # once per orchestration, so starting it before round 1 is sealed would lock in a
    # version-unknown result. Fails open; after the window it proceeds as before.
    if discovery_readiness is None:
        from .mission_surface_discovery_wpt_delivery import round1_readiness as discovery_readiness
    if discovery_readiness(service, mission_id) == "PENDING":
        return [{"status": "waiting", "reason": "SURFACE_DISCOVERY_ROUND1_PENDING"}]

    from pentest_subsystem.wpt_profile_source import enrich_run_with_sealed_profiles

    pentest = _pentest_service(pentest)
    runs = pentest.list_enumeration_runs(mission_id=mission_id, limit=500)
    if len(runs) > 500:
        return [{"status": "deferred", "reason": "ENUMERATION_RUN_LIMIT_EXCEEDED"}]

    outcome: list[dict] = []
    for summary in runs:
        if summary.get("run_status") != "COMPLETED":
            continue
        enumeration_run_id = summary.get("enumeration_run_id")
        orchestration_id = summary.get("orchestration_id")
        if not enumeration_run_id or not orchestration_id:
            continue
        # Idempotency: exactly one hypothesis run per orchestration.
        try:
            if pentest.get_orchestration_vulnerability_hypothesis_run(orchestration_id) is not None:
                outcome.append({"status": "replayed", "orchestration_id": orchestration_id})
                continue
        except VulnerabilityHypothesisAgentIntegrityError as exc:
            outcome.append({"status": "deferred", "orchestration_id": orchestration_id, "reason": str(exc)})
            continue

        run = pentest.get_enumeration_run(enumeration_run_id)
        if run is None or not (run.get("output", {}) or {}).get("enumerated_assets"):
            continue

        # AEP seam (same as the operator UI path): an EPHEMERAL enriched copy is used
        # only to build knowledge_items; the payload below still binds the stored run.
        knowledge_run = (enrich or enrich_run_with_sealed_profiles)(run)
        try:
            knowledge_items = build_knowledge_items(knowledge_run)
            weakness_count = 0
            supplement = _surface_supplement_for(pentest, run)
            weakness_items = _weakness_knowledge_items(knowledge_run, supplement)
            if weakness_items:
                seen_ids = {it.get("knowledge_id") for it in knowledge_items}
                extra = [it for it in weakness_items if it.get("knowledge_id") not in seen_ids]
                knowledge_items = knowledge_items + extra
                weakness_count = len(extra)
        except (URLError, TimeoutError, ValueError, VulnerabilityHypothesisAgentValidationError) as exc:
            outcome.append({"status": "waiting", "enumeration_run_id": enumeration_run_id, "reason": str(exc)})
            LOGGER.info("Enumeration -> Hypothesis waiting enum=%s reason=%s", enumeration_run_id, exc)
            continue
        if not knowledge_items:
            entry = {"status": "no_knowledge", "orchestration_id": orchestration_id,
                     "enumeration_run_id": enumeration_run_id}
            if not _draft_mode():
                entry["absence_id"] = _record_knowledge_absence(
                    pentest, run, knowledge_run, orchestration_id, mission_id)
            outcome.append(entry)
            continue
        if _draft_mode():
            outcome.append({"status": "drafted", "orchestration_id": orchestration_id,
                            "enumeration_run_id": enumeration_run_id,
                            "knowledge_item_count": len(knowledge_items)})
            continue

        digest = hashlib.sha256(("vh-auto:" + str(orchestration_id)).encode("utf-8")).hexdigest()[:48]
        supplement_ref = supplement_ref_if_used(knowledge_run, knowledge_items, supplement)
        payload = {
            "schema_version": (VULNERABILITY_HYPOTHESIS_RUN_REQUEST_SCHEMA_VERSION_V2 if supplement_ref
                               else VULNERABILITY_HYPOTHESIS_RUN_REQUEST_SCHEMA_VERSION),
            "request_id": "hypreq-" + digest,
            "idempotency_key": "idem-hypreq-" + digest,
            "actor": "mission-auto-cti-hypothesis",
            "boundary": run["request"]["boundary"],
            "enumeration_context": {
                "enumeration_run_id": run["enumeration_run_id"],
                "output_sha256": run["output"]["integrity"]["canonical_sha256"],
                "evidence_bundle_sha256": run["evidence_bundle"]["integrity"]["canonical_sha256"],
            },
            "knowledge_items": knowledge_items,
            "metadata": {"source": "mission_auto_cti_hypothesis", "bridge": "vulndesk_resolve_cpe"},
        }
        if weakness_count:
            # Only when CWE seeds contributed: a CVE-only payload stays byte-identical.
            from pentest_subsystem.knowledge_packs import WEAKNESS_SEED_REGISTRY_VERSION
            payload["metadata"]["weakness_seed_registry"] = WEAKNESS_SEED_REGISTRY_VERSION
            payload["metadata"]["weakness_item_count"] = weakness_count
        if supplement_ref:
            payload["surface_supplement"] = supplement_ref
        try:
            result = pentest.run_vulnerability_hypothesis(orchestration_id, payload)
        except (VulnerabilityHypothesisAgentConflict, VulnerabilityHypothesisAgentValidationError,
                VulnerabilityHypothesisAgentRepositoryError, VulnerabilityHypothesisAgentIntegrityError,
                ValueError) as exc:
            LOGGER.warning("Enumeration -> Hypothesis deferred enum=%s reason=%s", enumeration_run_id, exc)
            outcome.append({"status": "deferred", "enumeration_run_id": enumeration_run_id, "reason": str(exc)})
            continue

        run_obj = result.get("run") or {}
        output = run_obj.get("output") or {}
        outcome.append({
            "status": result.get("status"),
            "orchestration_id": orchestration_id,
            "enumeration_run_id": enumeration_run_id,
            "vulnerability_hypothesis_run_id": run_obj.get("vulnerability_hypothesis_run_id"),
            "knowledge_item_count": len(knowledge_items),
            **({"surface_supplement_id": supplement_ref["supplement_id"]} if supplement_ref else {}),
            "hypothesis_count": len(output.get("vulnerability_hypotheses", []) or []),
            "created": result.get("created", False),
            "target_actuation": False,
            "authorization_minted": False,
        })
        LOGGER.info("Enumeration -> Hypothesis %s enum=%s hyp=%s count=%s",
                    result.get("status"), enumeration_run_id,
                    run_obj.get("vulnerability_hypothesis_run_id"),
                    len(output.get("vulnerability_hypotheses", []) or []))
    return outcome


def sweep(service) -> None:
    """Replay-safe sweep over RUNNING missions; defaults on, opt-out via env."""
    if not enabled():
        return
    offset, ids = 0, []
    while True:
        page = service.list_missions(state="RUNNING", limit=100, offset=offset)
        ids.extend(row["mission_id"] for row in page["missions"])
        offset += len(page["missions"])
        if not page["missions"] or offset >= page["mission_count"]:
            break
    for mission_id in ids:
        try:
            deliver(service, mission_id)
        except Exception:
            LOGGER.exception("Enumeration -> Hypothesis correlation deferred mission=%s", mission_id)
