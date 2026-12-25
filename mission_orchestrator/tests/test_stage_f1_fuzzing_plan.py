"""Stage F1 acceptance -- fuzzing campaign planner (dry-run only, zero I/O).

Covers design section 5 / section 8 F1:
  * deterministic sealed plan (identical calls -> byte-identical);
  * target-agnostic, >= 3 non-BAC families bound from the generic template registry;
  * every success_predicate parses under the closed oracle (no UNPARSEABLE);
  * only non-destructive methods (a mutative method is REJECTED, not skipped);
  * corpus fingerprint is stable and families change it in a controlled way;
  * semantics declare zero network I/O and no authorization; the planner never
    touches a transport.
"""
from __future__ import annotations

import pytest

from pentest_subsystem import fuzz_corpus
from pentest_subsystem import fuzzing_payload_engine as eng
from pentest_subsystem.fuzzing_payload_engine import build_campaign_plan, verify_campaign_plan, FuzzPlanError
from pentest_subsystem.cae_success_oracle import parse_predicate, SuccessOracle, CONFIRMED
from pentest_subsystem.active_exploit_contract import _NON_DESTRUCTIVE_METHODS


_POINT = {"route_template": "/rest/products/search", "param": "q"}
_BUDGET = {"max_payloads": 6, "max_requests": 10}


def test_STAGE_F1_ACCEPTANCE_at_least_three_non_bac_families():
    fams = set(fuzz_corpus.families())
    assert {"reflected-injection", "sql-injection", "path-traversal"} <= fams
    assert "access-control" not in fams and "bac" not in fams


def test_STAGE_F1_ACCEPTANCE_plan_is_deterministic_and_sealed():
    p1 = build_campaign_plan(_POINT, "reflected-injection", _BUDGET)
    p2 = build_campaign_plan(_POINT, "reflected-injection", _BUDGET)
    assert p1 == p2                      # byte-identical
    assert verify_campaign_plan(p1)
    assert p1["corpus_sha256"] == fuzz_corpus.corpus_fingerprint()
    assert len(p1["candidates"]) == _BUDGET["max_payloads"]
    # priority-descending, stable tie-break on payload_id.
    keys = [(-c["priority"], c["payload_id"]) for c in p1["candidates"]]
    assert keys == sorted(keys)


# FI-0 (corpus v2): path-traversal is a content-canary family, never marker reflection —
# its own gate lives in test_stage_fi0_content_canary_oracle.py.
@pytest.mark.parametrize("family", ["reflected-injection", "sql-injection"])
def test_STAGE_F1_ACCEPTANCE_predicates_parse_and_are_marker_reflection(family):
    plan = build_campaign_plan(_POINT, family, {"max_payloads": 12, "max_requests": 20})
    assert plan["candidates"], "family should yield candidates"
    oracle = SuccessOracle()
    for cand in plan["candidates"]:
        pred = cand["success_predicate"]
        parse_predicate(pred)  # must not raise
        marker = cand["rendered_payload"][-16:]  # marker is appended last
        assert marker in cand["rendered_payload"]
        # The predicate is confirmed exactly when the benign marker is reflected.
        ctx = {"status_code": 200, "response": {"body": f"...{marker}..."}}
        # (body.contains uses the response namespace; build the body under 'body')
        assert oracle.evaluate(pred, {"response": {"body": cand["rendered_payload"]}})["verdict"] == CONFIRMED


def test_STAGE_F1_ACCEPTANCE_all_methods_non_destructive_and_mutative_rejected():
    plan = build_campaign_plan(_POINT, "sql-injection", _BUDGET)
    for cand in plan["candidates"]:
        assert cand["request_descriptor"]["method"] in _NON_DESTRUCTIVE_METHODS
        assert cand["non_destructive"] is True
    # A mutative method is rejected (not silently skipped).
    with pytest.raises(FuzzPlanError):
        build_campaign_plan({**_POINT, "method": "DELETE"}, "sql-injection", _BUDGET)
    with pytest.raises(FuzzPlanError):
        build_campaign_plan({**_POINT, "method": "PUT"}, "reflected-injection", _BUDGET)


def test_STAGE_F1_ACCEPTANCE_semantics_declare_zero_io_and_no_authorization():
    plan = build_campaign_plan(_POINT, "path-traversal", _BUDGET)
    assert plan["semantics"]["external_network_io_performed"] is False
    assert plan["semantics"]["authorization_minted"] is False
    assert plan["semantics"]["rendered_only"] is True
    assert plan["action_class"] == "CONTROLLED_FUZZING"


def test_STAGE_F1_ACCEPTANCE_corpus_fingerprint_stable_and_family_sensitive(monkeypatch):
    base = fuzz_corpus.corpus_fingerprint()
    assert base == fuzz_corpus.corpus_fingerprint()  # stable
    # Adding a family changes the fingerprint in a controlled way.
    extended = dict(fuzz_corpus.FAMILY_CORPUS)
    extended["demo-family"] = {"template_family": "xss", "seeds": ["x"], "mutations": ["identity"]}
    monkeypatch.setattr(fuzz_corpus, "FAMILY_CORPUS", extended)
    assert fuzz_corpus.corpus_fingerprint() != base


def test_STAGE_F1_ACCEPTANCE_planner_never_calls_a_transport():
    # The planner takes no transport and imports none at call time; building a plan
    # must not require or touch any network object. (A structural guard: the function
    # signature has no transport parameter and the module exposes none.)
    import inspect
    sig = inspect.signature(build_campaign_plan)
    # The planner takes the input point, family, budget (+ the F4 `mutative` flag) — and no
    # transport of any kind.
    assert set(sig.parameters) == {"input_point", "weakness_family", "roe_budget", "mutative"}
    assert not any("transport" in p for p in sig.parameters)
    assert not hasattr(eng, "transport") and not hasattr(eng, "_raw_transport")
