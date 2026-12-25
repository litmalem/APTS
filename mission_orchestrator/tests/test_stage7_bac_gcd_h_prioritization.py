"""GCD-AB acceptance — fase GCD-H: offline prove-before-claim prioritisation (advisory).

Proves the gate decides BOTH ways on controlled data, is deterministic (Thompson seeds are
recorded; same data -> same sealed evaluation), uses only pre-evaluation features (no
verdict leaks into a feature), and stays advisory: a NOT_PROMOTED evaluation yields no
order at all; a PROMOTED one only returns a recommended order of the caller's own
candidates and declares executes/widens_scope/authorization_minted = False.

Run: python tests/test_stage7_bac_gcd_h_prioritization.py  (or via pytest --basetemp=...)
"""
import copy
import inspect
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from pentest_subsystem import gcd_prioritization as gp

STAGE_7_BAC_GCD_H_ACCEPTANCE = "apts-stage7-bac-gcd-ab-h-prioritization-acceptance-v1"


def _run(app, mission, rid):
    return {"run_id": rid, "tier": "READ", "orchestration_id": mission,
            "target_origin": app + "/x"}


def _attempt(seq, cid, relation, tmpl, verdict, mutation="M1"):
    return {"seq": seq, "candidate_id": cid, "verdict": verdict,
            "pair": {"u1": "a", "u2": "b", "relation": relation},
            "candidate": {"method": "GET", "endpoint_template": tmpl, "mutation": mutation,
                          "mutated_params": []}}


def _dataset(signal=True):
    """3 apps x 2 missions x 1 run. With ``signal=True`` the bypass is the API endpoint
    (``php_or_api``), a feature the Thompson arms (relation|script|static) do NOT see, and it
    sorts LAST in production order -> only a ranker that generalises the feature wins. With
    ``signal=False`` the bypass rotates over look-alike pages (nothing to learn)."""
    runs, att, cands = [], {}, {}
    for a in range(3):
        app = f"http://127.0.0.1:{8000 + a}"
        for m in range(2):
            rid = f"authzrun-{a}{m}"
            runs.append(_run(app, f"orch-{a}{m}", rid))
            rows, seq = [], 0
            for k in range(12):                         # noise first in production order
                cid = f"c-{a}{m}-s{k}"
                rows.append(_attempt(seq, cid, "BFLA", f"/a{k}/readme{k}.md", "REFUTED"))
                seq += 1
            for k in ((1, 2, 0) if signal else range(3)):   # bypass evaluated LAST
                cid = f"c-{a}{m}-p{k}"
                good = (signal and k == 0) or (not signal and k == (a + m) % 3)
                tmpl = ("/zz/api/data.php" if k == 0 else f"/b{k}/page{k}") if signal \
                    else f"/z{k}/page{k}"
                rows.append(_attempt(seq, cid, "UNAUTHENTICATED", tmpl,
                                     "CONFIRMED" if good else "REFUTED"))
                seq += 1
            rows.append(_attempt(seq, f"c-{a}{m}-i", "BOLA", "/q", "INDETERMINATE"))
            att[rid] = rows
    return runs, att, cands


def test_items_grade_and_features_have_no_verdict_leak():
    runs, att, cands = _dataset()
    items = gp.build_items(runs, att, cands)
    assert {it["grade"] for it in items} == {0, 1}
    assert not any(it["candidate_id"].endswith("-i") for it in items)   # INDETERMINATE dropped
    assert set(items[0]["features"]) == set(gp.FEATURES)
    params = inspect.signature(gp.features_of).parameters
    assert list(params) == ["relation", "candidate", "cand_rec"]       # no verdict/validator in
    assert all("verdict" not in str(k) for k in gp.FEATURES)


def test_generalising_signal_is_promoted_and_advisory_only():
    runs, att, cands = _dataset(signal=True)
    ev = gp.evaluate(gp.build_items(runs, att, cands))
    assert ev["decision"] == "PROMOTED", ev["reasons"]
    assert gp.verify_evaluation(ev)
    assert ev["lomo"]["linear"]["ndcg"] > ev["lomo"]["production"]["ndcg"]
    assert ev["loao"]["linear"]["ndcg"] > ev["loao"]["thompson"]["ndcg"]
    assert ev["semantics"] == {"advisory_only": True, "executes": False, "widens_scope": False,
                               "authorization_minted": False, "runtime_sampling": False}
    cand_list = [{"candidate_id": "x-static", "relation": "BFLA", "endpoint_template": "/r.md",
                  "mutation": "M1", "method": "GET"},
                 {"candidate_id": "x-api", "relation": "UNAUTHENTICATED",
                  "endpoint_template": "/v/api/d.php", "mutation": "M1", "method": "GET"}]
    order = gp.advisory_order(ev, cand_list)
    assert order == ["x-api", "x-static"]                               # only reorders input
    assert sorted(order) == sorted(c["candidate_id"] for c in cand_list)


def test_signal_visible_to_thompson_arm_is_a_tie_not_a_promotion():
    # if the bandit arm already captures the signal, the ranker cannot be STRICTLY better
    runs, att, cands = _dataset(signal=True)
    for rid, rows in att.items():
        for a in rows:
            if a["candidate"]["endpoint_template"] == "/zz/api/data.php":
                a["pair"]["relation"] = "BOLA"                 # arm BOLA|0|0 == the bypass
    ev = gp.evaluate(gp.build_items(runs, att, cands))
    assert ev["decision"] == "NOT_PROMOTED"
    assert any("THOMPSON" in r for r in ev["reasons"])


def test_no_generalising_signal_is_not_promoted_and_gives_no_order():
    runs, att, cands = _dataset(signal=False)
    ev = gp.evaluate(gp.build_items(runs, att, cands))
    assert ev["decision"] == "NOT_PROMOTED" and ev["reasons"] and ev["model"] is None
    assert gp.advisory_order(ev, [{"candidate_id": "a", "relation": "BFLA",
                                   "endpoint_template": "/a", "mutation": "M1"}]) is None


def test_single_app_cannot_be_promoted():
    runs, att, cands = _dataset(signal=True)
    one = [r for r in runs if r["target_origin"].startswith("http://127.0.0.1:8000")]
    ev = gp.evaluate(gp.build_items(one, att, cands))
    assert ev["decision"] == "NOT_PROMOTED" and "APPS_LT_2" in ev["reasons"]


def test_deterministic_with_recorded_seeds_and_tamper_detected():
    runs, att, cands = _dataset(signal=True)
    a = gp.evaluate(gp.build_items(runs, att, cands))
    b = gp.evaluate(gp.build_items(copy.deepcopy(runs), copy.deepcopy(att), copy.deepcopy(cands)))
    assert a == b and a["thompson_seeds"] == list(gp.THOMPSON_SEEDS)
    bad = copy.deepcopy(a)
    bad["decision"] = "NOT_PROMOTED" if a["decision"] == "PROMOTED" else "PROMOTED"
    assert not gp.verify_evaluation(bad)
    assert gp.advisory_order(bad, []) is None                           # tampered -> no advice


def test_module_has_no_io_or_gateway_coupling():
    src = inspect.getsource(gp)
    for banned in ("urlopen", "requests.", "socket", "send_authorized", "provider.",
                   "ActiveExploitationGateway", "sqlite3", "open("):
        assert banned not in src, banned


# -- bac-order-v2: deterministic production order (surface tier) -----------------------------
from pentest_subsystem import authz_matrix_service as ams  # noqa: E402


def _c(tmpl, ct=None, ids=(), mutation="M1"):
    return {"relation": "BOLA", "mutation": mutation, "method": "GET", "endpoint_template": tmpl,
            "url": "http://127.0.0.1" + tmpl, "mutated_params": [],
            "_req": {"content_type": ct, "ids": list(ids)}}


def test_surface_tier_classes():
    assert ams.ORDER_VERSION == "bac-order-v2"
    assert ams.surface_tier("/api/x", "application/json; charset=utf-8") == 0
    assert ams.surface_tier("/rest/basket/{id}", None) == 0
    assert ams.surface_tier("/a/get_user_data.php", "text/html") == 1
    assert ams.surface_tier("/compose.yml", "application/json") == 2        # extension wins
    assert ams.surface_tier("/readme", "text/plain") == 2
    assert ams.surface_tier("/x", None) == 1


def test_order_v2_data_before_page_before_static_and_owner_ids_break_ties():
    cands = [_c("/aaa/compose.yml", "application/yaml"), _c("/b/page.php", "text/html"),
             _c("/c/data.php", "application/json"), _c("/b/mine.php", "text/html", ids=["7"]),
             _c("/rest/basket/{id}", "application/json", mutation="M2")]
    got = [c["endpoint_template"] for c in ams.order(cands)]
    assert got == ["/c/data.php", "/rest/basket/{id}", "/b/mine.php", "/b/page.php",
                   "/aaa/compose.yml"]
    assert got == [c["endpoint_template"] for c in ams.order(list(reversed(cands)))]


def test_order_v2_without_req_is_template_only_and_never_reads_verdicts():
    bare = [{k: v for k, v in c.items() if k != "_req"} for c in
            [_c("/z.yml"), _c("/rest/x/{id}"), _c("/p")]]
    assert [c["endpoint_template"] for c in ams.order(bare)] == ["/rest/x/{id}", "/p", "/z.yml"]
    poisoned = [dict(c, verdict="CONFIRMED") if c["endpoint_template"] == "/z.yml" else c for c in bare]
    assert [c["endpoint_template"] for c in ams.order(poisoned)] == ["/rest/x/{id}", "/p", "/z.yml"]


def test_order_offline_check_replays_recorded_order_and_scores_v2():
    run = {"run_id": "authzrun-o", "tier": "READ", "orchestration_id": "o",
           "target_origin": "http://127.0.0.1:80/app"}
    rows = [("/docs/compose.yml", "CONFIRMED", "application/yaml"),
            ("/a/page.php", "REFUTED", "text/html"),
            ("/a/get_user_data.php", "CONFIRMED", "application/json")]
    att = [{"seq": i, "candidate_id": f"c{i}", "verdict": v,
            "pair": {"u1": "u1", "u2": "u2", "relation": "BOLA"},
            "candidate": {"method": "GET", "endpoint_template": t, "mutation": "M1"}}
           for i, (t, v, _ct) in enumerate(rows)]
    crawl = [{"identity_id": "u1", "entries": [{"method": "GET", "url_template": t,
                                                "content_type": ct, "ids_observed_digest": []}
                                               for t, _v, ct in rows]}]
    res = gp.order_offline_check([run], {"authzrun-o": att}, {"authzrun-o": crawl},
                                 public_by_design=["/docs/compose.yml"])
    m = res["metrics"]
    assert m["recorded"]["adjudicated"]["first_hit"] == 3.0
    assert m["current"]["adjudicated"]["first_hit"] == 1.0
    assert m["current"]["raw"]["groups"] == 1


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q", "--basetemp=.pytest-tmp"]))
