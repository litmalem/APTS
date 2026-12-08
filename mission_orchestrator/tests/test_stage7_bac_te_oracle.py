"""WS-BAC-LANE acceptance B2 — tefx-v1 extractor + CS + DMI-AT oracle operators.

Proves: the paper CS example; CS over per-element hashes equals CS over text;
JSON flattening (``last_likes_id:4``) and HTML extraction (structural tags
dropped, table/button/input values kept); a changing CSRF token does not move CS
(volatile filter); the four new oracle operators yield CONFIRMED/REFUTED/
INDETERMINATE and fail-closed on a missing argument; and crawl/candidate record
seal+verify with an unknown mutation enum rejected.

Run: python3 tests/test_stage7_bac_te_oracle.py  (or via pytest)
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import authz_te as te
from pentest_subsystem import authz_matrix_contract as amc
from pentest_subsystem.cae_success_oracle import SuccessOracle, CONFIRMED, REFUTED, INDETERMINATE

STAGE_7_BAC_B2_ACCEPTANCE = "apts-stage7-bac-b2-te-oracle-acceptance-v1"


# --------------------------- CS / tefx-v1 -----------------------------------
def test_paper_cs_example():
    te1 = ["a", "a", "b", "c", "d", "e"]
    te2 = ["a", "a", "b", "d", "e", "f", "g", "g"]
    assert te.cs(te1, te2) == 50.0


def test_cs_over_hashes_equals_cs_over_text():
    for te1, te2 in (
        (["a", "a", "b", "c", "d", "e"], ["a", "a", "b", "d", "e", "f", "g", "g"]),
        (["x", "y"], ["x", "y", "z"]),
        (["only"], ["only"]),
    ):
        assert te.cs(te.hash_elements(te1), te.hash_elements(te2)) == te.cs(te1, te2)


def test_cs_both_empty_is_none():
    assert te.cs([], []) is None


def test_json_flatten_array_index_dropped():
    out = te.extract(None, {"last_likes": [{"id": 4}]}, "application/json")
    assert out == ["last_likes_id:4"]


def test_html_extraction_drops_structural_keeps_content():
    html = ('<nav>NAVTEXT</nav><script>SCRIPTTEXT</script>'
            '<table><tr><td>CELLTEXT</td></tr></table>'
            '<button>BTNTEXT</button><input name="q" value="INPUTVAL">')
    out = te.extract(html, None, "text/html")
    assert "NAVTEXT" not in out
    assert "SCRIPTTEXT" not in out
    assert "CELLTEXT" in out
    assert "BTNTEXT" in out
    assert "INPUTVAL" in out


def test_volatile_csrf_token_does_not_change_cs():
    page1 = '<div>Dashboard</div><input name="user_token" value="TOKEN-AAAA">'
    page2 = '<div>Dashboard</div><input name="user_token" value="TOKEN-BBBB">'
    t1 = te.extract(page1, None, "text/html")
    t2 = te.extract(page2, None, "text/html")
    assert te.cs(t1, t2) == 100.0
    assert "TOKEN-AAAA" not in t1 and "TOKEN-BBBB" not in t2


# --------------------------- oracle operators -------------------------------
def test_cs_ge_confirmed_refuted_indeterminate():
    o = SuccessOracle()
    same = {"te": {"replay": ["x", "y", "z"], "crawl_u1": ["x", "y", "z"]}}
    assert o.verdict({"op": "cs_ge", "lhs": "te.replay", "rhs": "te.crawl_u1", "theta": 80}, same) == CONFIRMED
    diff = {"te": {"replay": ["x", "y", "z"], "crawl_u1": ["p", "q"]}}
    assert o.verdict({"op": "cs_ge", "lhs": "te.replay", "rhs": "te.crawl_u1", "theta": 80}, diff) == REFUTED
    missing = {"te": {"replay": ["x", "y", "z"]}}
    assert o.verdict({"op": "cs_ge", "lhs": "te.replay", "rhs": "te.crawl_u1", "theta": 80}, missing) == INDETERMINATE


def test_cs_max_lt_v5():
    o = SuccessOracle()
    seen = {"te": {"replay": ["x", "y", "z"], "u2": [["x", "y", "z"], ["p"]]}}
    # replay is identical to one of U2's pages -> max CS >= 95 -> not (<95) -> REFUTED
    assert o.verdict({"op": "cs_max_lt", "lhs": "te.replay", "set": "te.u2", "theta": 95}, seen) == REFUTED
    unseen = {"te": {"replay": ["x", "y", "z"], "u2": [["p"], ["q"]]}}
    assert o.verdict({"op": "cs_max_lt", "lhs": "te.replay", "set": "te.u2", "theta": 95}, unseen) == CONFIRMED


def test_location_eq():
    o = SuccessOracle()
    ctx = {"headers": {"location": "/admin/"}, "te": {"u1_loc": "/admin"}}
    assert o.verdict({"op": "location_eq", "a": "headers.location", "b": "te.u1_loc"}, ctx) == CONFIRMED
    ctx2 = {"headers": {"location": "/login"}, "te": {"u1_loc": "/admin"}}
    assert o.verdict({"op": "location_eq", "a": "headers.location", "b": "te.u1_loc"}, ctx2) == REFUTED
    ctx3 = {"headers": {"location": None}, "te": {"u1_loc": "/admin"}}
    assert o.verdict({"op": "location_eq", "a": "headers.location", "b": "te.u1_loc"}, ctx3) == INDETERMINATE


def test_state_delta_v6():
    o = SuccessOracle()
    ctx = {"state": {"delta": {"name": {"before": "old", "after": "IDOR-TEST"}},
                     "expect": {"name": "IDOR-TEST"}}}
    assert o.verdict({"op": "state_delta", "delta": "state.delta", "expect": "state.expect"}, ctx) == CONFIRMED
    ctx2 = {"state": {"delta": {"name": {"before": "old", "after": "unchanged"}},
                      "expect": {"name": "IDOR-TEST"}}}
    assert o.verdict({"op": "state_delta", "delta": "state.delta", "expect": "state.expect"}, ctx2) == REFUTED
    ctx3 = {"state": {"expect": {"name": "IDOR-TEST"}}}  # snapshot missing
    assert o.verdict({"op": "state_delta", "delta": "state.delta", "expect": "state.expect"}, ctx3) == INDETERMINATE


# --------------------------- contract ---------------------------------------
def _candidate_core(verdict="CONFIRMED", mutation="M1"):
    pair = {"u1": "ident-a", "u2": "ident-b", "relation": "BFLA"}
    candidate = {"template": "forced-browse", "method": "GET",
                 "endpoint_template": "/admin/users", "mutation": mutation, "mutated_params": []}
    return {
        "candidate_id": amc.candidate_id(pair, candidate), "pair": pair, "candidate": candidate,
        "validators": [{"id": "V1", "result": "PASS", "metric": 200}],
        "state": {"s0_digest": None, "s0b_digest": None, "s1_digest": None, "delta_fields": []},
        "verdict": verdict,
        "params": {"theta3": 80, "theta5": 95, "tefx_version": te.TEFX_VERSION, "tags_to_remove_digest": ""},
        "rollback_status": "NOT_NEEDED",
        "crawl_refs": {"u1": "crawl-x", "u2": "crawl-y"},
        "parent_reference": "crawl-x",
    }


def test_candidate_seal_verify_and_bad_enum_rejected():
    rec = amc.seal_candidate(_candidate_core())
    assert amc.verify_candidate(rec)
    tampered = dict(rec)
    tampered["verdict"] = "REFUTED"
    assert not amc.verify_candidate(tampered)
    with pytest.raises(amc.AuthzMatrixError):
        amc.seal_candidate(_candidate_core(mutation="M9"))
    with pytest.raises(amc.AuthzMatrixError):
        amc.seal_candidate(_candidate_core(verdict="MAYBE"))


def test_crawl_seal_verify():
    core = {"crawl_id": amc.crawl_id("http://127.0.0.1:3000", "ident-a"),
            "target_origin": "http://127.0.0.1:3000", "identity_id": "ident-a",
            "entries": [{"method": "GET", "url_template": "/admin", "status": 200,
                         "location_digest": None, "te_hashes": [], "ids_observed_digest": [],
                         "content_type": "text/html"}]}
    rec = amc.seal_crawl(core)
    assert amc.verify_crawl(rec)


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
