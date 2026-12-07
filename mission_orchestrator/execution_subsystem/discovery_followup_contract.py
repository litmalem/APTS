"""Surface-discovery follow-up intakes. No execution authority or arbitrary probes.

A round-1 discovery intake is derived deterministically from a sealed WPT
*enumeration* result; a round-2 intake is derived from the sealed round-1
discovery result. This mirrors ``enumeration_followup_contract.build_intake``
exactly: a pure, idempotent projection that carries only a bounded, re-derivable
``discovery_context`` (for round 2 also the sealed round-1 result it plans from),
never scope/RoE/credentials, and never authorizes Stage 6 execution. The
deterministic identities are ``wptreq-disc1-*`` (round 1) and ``wptreq-disc2-*``
(round 2), mirroring ``wptreq-enum-* <- wptreq-auto-*``.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
from typing import Any

DISC_SCHEMA = "apts-wpt-governed-intake-v5"

# Exactly the projection keys ``derive_discovery_context`` emits.
_CONTEXT_FIELDS = {"source_enumeration_result_sha256", "target", "scope_prefix",
                   "script_paths", "html_links", "form_actions", "well_known_present",
                   "discovery_context_sha256"}


def _seed(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode("utf-8")).hexdigest()[:40]


def validate_discovery_context(value: Any) -> dict[str, Any]:
    """Strict, bounded structural check plus a determinism re-seal of the context.

    The context is a pure function of the sealed enumeration observation, so its
    own ``discovery_context_sha256`` must match a fresh canonical re-seal. This
    rejects any hand-edited or non-deterministic context before it is stored.
    """
    from adapters.surface_discovery_engine import (
        APTS_WPT_DISCOVERY_CONTEXT_V1, MAX_SCRIPT_PATHS, sha256_hex,
    )
    if not isinstance(value, dict) or set(value) != _CONTEXT_FIELDS:
        raise ValueError("Invalid discovery context fields")
    for field in ("source_enumeration_result_sha256", "discovery_context_sha256"):
        digest = value[field]
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("Invalid discovery context digest: " + field)
    for field in ("target", "scope_prefix"):
        text = value[field]
        if not isinstance(text, str) or len(text) > 2048:
            raise ValueError("Invalid discovery context text: " + field)
    for field, cap in (("script_paths", MAX_SCRIPT_PATHS), ("html_links", 256), ("form_actions", 256)):
        items = value[field]
        if not isinstance(items, list) or len(items) > cap:
            raise ValueError("Invalid discovery context list: " + field)
        for item in items:
            if not isinstance(item, str) or len(item) > 2048:
                raise ValueError("Invalid discovery context path: " + field)
    well_known = value["well_known_present"]
    if not isinstance(well_known, dict) or len(well_known) > 16:
        raise ValueError("Invalid discovery context well_known_present")
    for key, status in well_known.items():
        # The engine records the observed HTTP status code for each well-known/root
        # path (an int), never raw response material.
        if (not isinstance(key, str) or len(key) > 256
                or type(status) is not int or not 0 <= status <= 599):
            raise ValueError("Invalid discovery context well_known entry")
    # Determinism: the stored digest must equal a fresh canonical re-seal.
    core = {k: value[k] for k in _CONTEXT_FIELDS if k != "discovery_context_sha256"}
    if value["discovery_context_sha256"] != sha256_hex(
            {"hash_domain": APTS_WPT_DISCOVERY_CONTEXT_V1, "core": core}):
        raise ValueError("Discovery context seal mismatch")
    return deepcopy(value)


def _enumeration_observation(result_record: dict[str, Any]) -> dict[str, Any]:
    observation = (result_record.get("result") or {}).get("observation")
    if (not isinstance(observation, dict)
            or observation.get("schema_version") not in ("web-technology-observation-v4", "web-technology-observation-v5")
            or observation.get("mode") != "enumeration"):
        raise ValueError("Surface discovery requires a sealed bounded enumeration observation")
    return observation


def _discovery_observation(result_record: dict[str, Any], *, round_no: int) -> dict[str, Any]:
    observation = (result_record.get("result") or {}).get("observation")
    if (not isinstance(observation, dict)
            or observation.get("schema_version") != "web-surface-discovery-v1"
            or observation.get("mode") != "discovery" or observation.get("round") != round_no):
        raise ValueError("Surface discovery round chaining requires the matching sealed discovery result")
    return observation


def _result_digest(result_record: dict[str, Any]) -> str:
    digest = (result_record.get("result") or {}).get("result_sha256")
    if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise ValueError("Sealed WPT result is missing its canonical result digest")
    return digest


def build_discovery_round1_intake(enum_intake: dict[str, Any],
                                  enum_result_record: dict[str, Any]) -> dict[str, Any]:
    """Derive exactly one round-1 discovery identity from a sealed enumeration result."""
    from adapters.surface_discovery_engine import derive_discovery_context, _target_prefix
    if enum_intake.get("profile") != "enumeration":
        raise ValueError("Surface discovery round 1 chains from an enumeration intake")
    target = enum_intake["target"]
    if target.get("target_type") != "URL":
        raise ValueError("Surface discovery requires a URL enumeration target")
    if (enum_result_record.get("profile_id") != "wpt.bounded-enumeration.v1"
            or enum_result_record.get("intake_id") != enum_intake["intake_id"]
            or enum_result_record.get("mission_id") != enum_intake["mission_id"]
            or enum_result_record.get("task_id") != enum_intake["task_id"]
            or enum_result_record.get("target") != target):
        raise ValueError("Enumeration result does not bind to this enumeration intake")
    observation = _enumeration_observation(enum_result_record)
    scope_prefix = _target_prefix(target["target_value"])
    context = validate_discovery_context(
        derive_discovery_context(target["target_value"], scope_prefix, observation))
    seed = _seed(enum_intake["intake_id"], _result_digest(enum_result_record), "disc1")
    return {
        "schema_version": DISC_SCHEMA,
        "intake_id": "wptreq-disc1-" + seed,
        "idempotency_key": "idem-wpt-disc1-" + seed,
        "mission_id": enum_intake["mission_id"],
        "task_id": enum_intake["task_id"],
        "target": deepcopy(target),
        "profile": "discovery",
        "discovery_round": 1,
        "discovery_source_intake_id": enum_intake["intake_id"],
        "discovery_context": context,
    }


def build_discovery_round2_intake(round1_intake: dict[str, Any],
                                  round1_result_record: dict[str, Any]) -> dict[str, Any]:
    """Derive exactly one round-2 discovery identity from a sealed round-1 result."""
    from adapters.surface_discovery_contract import validate_discovery
    if round1_intake.get("profile") != "discovery" or round1_intake.get("discovery_round") != 1:
        raise ValueError("Surface discovery round 2 chains from a round-1 discovery intake")
    target = round1_intake["target"]
    if (round1_result_record.get("profile_id") != "wpt.bounded-surface-discovery.v1"
            or round1_result_record.get("intake_id") != round1_intake["intake_id"]
            or round1_result_record.get("mission_id") != round1_intake["mission_id"]
            or round1_result_record.get("task_id") != round1_intake["task_id"]
            or round1_result_record.get("target") != target):
        raise ValueError("Round-1 discovery result does not bind to this discovery intake")
    observation = _discovery_observation(round1_result_record, round_no=1)
    # The sealed round-1 result is already a validated web-surface-discovery-v1
    # document; re-validate before it is carried verbatim into the round-2 intake.
    round1_result = validate_discovery(observation)
    context = validate_discovery_context(round1_intake["discovery_context"])
    seed = _seed(round1_intake["intake_id"], _result_digest(round1_result_record), "disc2")
    return {
        "schema_version": DISC_SCHEMA,
        "intake_id": "wptreq-disc2-" + seed,
        "idempotency_key": "idem-wpt-disc2-" + seed,
        "mission_id": round1_intake["mission_id"],
        "task_id": round1_intake["task_id"],
        "target": deepcopy(target),
        "profile": "discovery",
        "discovery_round": 2,
        "discovery_source_intake_id": round1_intake["intake_id"],
        "discovery_context": context,
        "discovery_round1_result": deepcopy(round1_result),
    }
