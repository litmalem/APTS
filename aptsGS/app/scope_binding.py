"""Scope-to-mission binding rules (docs/CTI_STANDING_SCOPE_DESIGN.md).

Pure, deterministic functions only: no I/O, no clock reads except where a
``now`` is passed in. Two binding modes exist:

* ``MISSION``       - the scope applies to exactly one mission_id (legacy, default).
* ``STANDING_CTI``  - a human-approved, time-boxed scope that applies to many
                      CTI source-read missions whose ID carries a fixed prefix.

A standing scope never authorizes anything except ``CTI_SOURCE_READ`` by
``CTI-A02`` against allowlisted CTI sources, and only when the request names
the scope explicitly. Every other gate (emergency stop, active policy, source
allowlist, action constraint, risk ceiling, revalidation) still applies.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping, Optional

SCOPE_BINDING_MISSION = "MISSION"
SCOPE_BINDING_STANDING_CTI = "STANDING_CTI"
SCOPE_BINDING_MODES = frozenset({SCOPE_BINDING_MISSION, SCOPE_BINDING_STANDING_CTI})

STANDING_CTI_ACTION_CLASS = "CTI_SOURCE_READ"
STANDING_CTI_SUBJECT = "CTI-A02"
STANDING_CTI_RESOURCE_TYPE = "CTI_SOURCE"
STANDING_CTI_MAX_VALIDITY = timedelta(days=90)
STANDING_CTI_PREFIX_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,40}-$")
# Machine identities that may never act as the human approver of a standing scope.
STANDING_CTI_FORBIDDEN_APPROVERS = frozenset({
    "cti-a02", "cti-adaptive-scheduler", "vulndesk web", "vulndesk-web", "system", "scheduler",
    "gov-plane", "gov-s04", "apts-mo01",
})

SCOPE_HASH_SCHEMA_STANDING = "gss-scope-contract-hash-v2-standing-cti"


@dataclass(frozen=True)
class BindingResult:
    matched: bool
    reasons: tuple[str, ...] = field(default_factory=tuple)


def binding_mode_of(scope: Optional[Mapping[str, Any]]) -> str:
    return str((scope or {}).get("binding_mode") or SCOPE_BINDING_MISSION).upper()


def _value(obj: Any, name: str) -> str:
    if isinstance(obj, Mapping):
        raw = obj.get(name)
    else:
        raw = getattr(obj, name, None)
    raw = getattr(raw, "value", raw)  # Enum -> value
    return "" if raw is None else str(raw)


def scope_mission_binding(
    scope: Mapping[str, Any],
    *,
    mission_id: str,
    action_class: Any,
    subject_component: Any,
    resource_type: Any,
    named_scope_contract_id: Optional[str],
) -> BindingResult:
    """Decide whether ``scope`` may bind a request for ``mission_id``.

    ``named_scope_contract_id`` is the scope ID the caller named explicitly
    (None when the scope was resolved implicitly from the mission ID).
    """
    mode = binding_mode_of(scope)
    if mode == SCOPE_BINDING_MISSION:
        if str(scope.get("mission_id") or "") != str(mission_id or ""):
            return BindingResult(False, ("SCOPE_MISSION_MISMATCH",))
        return BindingResult(True)
    if mode != SCOPE_BINDING_STANDING_CTI:
        return BindingResult(False, ("SCOPE_BINDING_MODE_INVALID",))

    reasons: list[str] = []
    action = getattr(action_class, "value", action_class)
    if str(action or "") != STANDING_CTI_ACTION_CLASS:
        reasons.append("STANDING_SCOPE_ACTION_CLASS_FORBIDDEN")
    if str(subject_component or "") != STANDING_CTI_SUBJECT:
        reasons.append("STANDING_SCOPE_SUBJECT_FORBIDDEN")
    if str(resource_type or "") != STANDING_CTI_RESOURCE_TYPE:
        reasons.append("STANDING_SCOPE_RESOURCE_TYPE_FORBIDDEN")
    if not named_scope_contract_id or str(named_scope_contract_id) != str(scope.get("scope_contract_id") or ""):
        reasons.append("STANDING_SCOPE_REQUIRES_EXPLICIT_ID")
    prefix = str(scope.get("mission_id_prefix") or "")
    mission = str(mission_id or "")
    if not STANDING_CTI_PREFIX_RE.fullmatch(prefix) or not mission.startswith(prefix) or len(mission) <= len(prefix):
        reasons.append("STANDING_SCOPE_MISSION_PREFIX_MISMATCH")
    return BindingResult(not reasons, tuple(reasons))


def _aware(value: Optional[datetime]) -> Optional[datetime]:
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def standing_scope_problems(
    *,
    binding_mode: str,
    mission_id_prefix: Optional[str],
    valid_from: Optional[datetime],
    valid_until: Optional[datetime],
    approved_by: Optional[str],
    targets: Iterable[Mapping[str, Any]],
    sources: Iterable[Mapping[str, Any]],
    action_constraints: Iterable[Mapping[str, Any]],
    now: datetime,
) -> list[str]:
    """Create-time rules (design §3.2). Empty list means acceptable."""
    mode = str(binding_mode or SCOPE_BINDING_MISSION).upper()
    if mode == SCOPE_BINDING_MISSION:
        return ["MISSION_SCOPE_MUST_NOT_SET_PREFIX"] if mission_id_prefix else []
    if mode != SCOPE_BINDING_STANDING_CTI:
        return ["SCOPE_BINDING_MODE_INVALID"]

    problems: list[str] = []
    if not mission_id_prefix or not STANDING_CTI_PREFIX_RE.fullmatch(mission_id_prefix):
        problems.append("STANDING_PREFIX_INVALID")
    if list(targets):
        problems.append("STANDING_TARGETS_FORBIDDEN")

    sources = list(sources)
    if not sources:
        problems.append("STANDING_SOURCES_REQUIRED")
    for src in sources:
        source_id = _value(src, "source_id").strip()
        constraints = src.get("constraints") if isinstance(src, Mapping) else getattr(src, "constraints", None)
        allowed = src.get("allowed") if isinstance(src, Mapping) else getattr(src, "allowed", None)
        if not source_id or any(ch in source_id for ch in "*?%"):
            problems.append("STANDING_SOURCE_ID_INVALID")
        if _value(src, "source_type").upper() != "CTI":
            problems.append("STANDING_SOURCE_TYPE_NOT_CTI")
        if allowed is not True:
            problems.append("STANDING_SOURCE_NOT_ALLOWED")
        if not isinstance(constraints, Mapping) or constraints.get("read_only") is not True:
            problems.append("STANDING_SOURCE_NOT_READ_ONLY")

    rules = list(action_constraints)
    if not rules:
        problems.append("STANDING_ACTION_CONSTRAINTS_REQUIRED")
    for rule in rules:
        if _value(rule, "action_class") != STANDING_CTI_ACTION_CLASS:
            problems.append("STANDING_ACTION_CLASS_FORBIDDEN")

    start = _aware(valid_from) or _aware(now)
    end = _aware(valid_until)
    if end is None:
        problems.append("STANDING_VALID_UNTIL_REQUIRED")
    elif end <= start:
        problems.append("STANDING_VALIDITY_INTERVAL_INVALID")
    elif end - start > STANDING_CTI_MAX_VALIDITY:
        problems.append("STANDING_VALIDITY_EXCEEDS_90_DAYS")

    approver = str(approved_by or "").strip()
    if not approver:
        problems.append("STANDING_APPROVER_REQUIRED")
    elif approver.lower() in STANDING_CTI_FORBIDDEN_APPROVERS:
        problems.append("STANDING_APPROVER_NOT_HUMAN")

    # Stable order, no duplicates: deterministic error messages.
    return sorted(set(problems))
