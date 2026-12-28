"""Stage 7 BAC Lane — Open Redirect (ROCG-DR) OR-C: target packs + weakness template.

docs/OPEN_REDIRECT_MODULE_DESIGN.md §7/§8. Packs are DATA derived from installed sources
(DVWA ``vulnerabilities/open_redirect``, Juice Shop f356a09 ``routes/redirect.ts`` +
``lib/insecurity.ts``). Offline only: Juice is answered by a transcription of
``isRedirectAllowed`` (substring allowlist). No I/O.
"""
from __future__ import annotations

import pytest

from pentest_subsystem import cae_success_oracle as so
from pentest_subsystem import exploit_primitive_library as lib
from pentest_subsystem import redirect_probe_contract as oc
from pentest_subsystem import redirect_probe_service as svc
from pentest_subsystem import redirect_target_packs as rp
from pentest_subsystem import symbolic_planner as sp
from pentest_subsystem import weakness_templates as wt
from pentest_subsystem.weakness_templates import open_redirect as wor
from tests.or_dvwa_fixtures import DVWA_TARGET, Responder

JUICE_TARGET = "http://127.0.0.1:3000"
# lib/insecurity.ts redirectAllowlist (f356a09)
_JUICE_ALLOWLIST = (
    "https://github.com/juice-shop/juice-shop",
    "https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm",
    "https://explorer.dash.org/address/Xr556RzuwX6hg5EGpkybbv5RanJoZN17kW",
    "https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6",
    "http://shop.spreadshirt.com/juiceshop",
    "http://shop.spreadshirt.de/juiceshop",
    "https://www.stickeryou.com/products/owasp-juice-shop/794",
    "http://leanpub.com/juice-shop",
)


def juice_respond(att):
    v = att["value"] or ""
    if any(a in v for a in _JUICE_ALLOWLIST):          # url.includes(allowedUrl)
        return {"status_code": 302, "location": v, "body": ""}
    return {"status_code": 406, "location": None, "body": "Unrecognized target URL for redirect"}


def _drive(pack, target, send):
    rid = oc.run_id("orch-orc", oc.target_origin(target), pack["pack_id"], "anon", 0)
    plan = svc.plan_attempts(pack, run_id=rid, target_value=target)
    driven = svc.drive_plan(plan, send, run_id=rid, target_value=target)
    return svc.build_run_record(run_id=rid, orchestration_id="orch-orc",
                                target={"target_value": target}, pack=pack, identity_id=None,
                                plan=plan, driven=driven)


# --------------------------------------------------------------------------- #
# packs
# --------------------------------------------------------------------------- #
def test_catalog_shape_and_ids():
    ids = [p["pack_id"] for p in rp.catalog()]
    assert ids == ["dvwa-open-redirect-low", "dvwa-open-redirect-medium", "dvwa-open-redirect-high",
                   "dvwa-open-redirect-impossible", "juice-redirect-to"]
    for p in rp.catalog():
        assert p == oc.normalize_pack(p)                   # already canonical
        assert p["requires_identity"] is False
        assert p["host_axis"] is False                     # §10: R4 OFF
        assert not any(v in oc.R4_VARIANTS for v in p["variants"])
        assert p["cookie_overlay"] == {}                   # DVWA level axis is the path
    assert rp.get_pack("juice-redirect-to")["app"] == "juice"
    assert rp.get_pack("nope") is None
    assert [p["pack_id"] for p in rp.packs_for_app("dvwa")][-1] == "dvwa-open-redirect-impossible"


def test_dvwa_packs_match_index_links():
    for lv in rp.DVWA_LEVELS:
        p = rp.dvwa_pack(lv)
        assert p["sink"]["path"] == f"/dvwa/vulnerabilities/open_redirect/source/{lv}.php"
        assert p["sink"]["param"] == "redirect"
        assert p["sink"]["baseline_value"] == ("1" if lv == "impossible" else "info.php?id=1")
        assert p["level"] == lv and p["reference"] is (lv == "impossible")
    assert sum(p["reference"] for p in rp.packs_for_app("dvwa")) == 1
    assert rp.dvwa_pack("low", base_path="/")["sink"]["path"] == \
        "/vulnerabilities/open_redirect/source/low.php"
    with pytest.raises(oc.OrPackError):
        rp.dvwa_pack("nightmare")


def test_packs_never_carry_canary_or_payload():
    for p in rp.catalog():
        blob = repr(p).lower()
        assert ".invalid" not in blob and "apts-canary" not in blob and "/apts-or-" not in blob


@pytest.mark.parametrize("level,cls", [("low", oc.CONFIRMED_OPEN_REDIRECT),
                                       ("medium", oc.CONFIRMED_OPEN_REDIRECT),
                                       ("high", oc.CONFIRMED_OPEN_REDIRECT),
                                       ("impossible", oc.NOT_APPLICABLE)])
def test_dvwa_catalog_packs_drive_offline(level, cls):
    rec = _drive(rp.dvwa_pack(level), DVWA_TARGET, Responder(level))
    assert oc.verify_run(rec) and rec["classification"] == cls


def test_juice_substring_allowlist_bypass_offline():
    rec = _drive(rp.juice_pack(), JUICE_TARGET, juice_respond)
    assert rec["classification"] == oc.CONFIRMED_OPEN_REDIRECT
    assert rec["confirmed_variants"] == [oc.V_TOKEN_QUERY_FULL]
    assert rec["bypass_profile"] == [oc.V_TOKEN_QUERY_FULL]
    assert rec["baseline"]["attempt_class"] == oc.A_FIXED_OFFSITE   # github.com: legit, not a finding
    assert rec["request_url"] == "http://127.0.0.1:3000/redirect"


def test_juice_strict_allowlist_is_not_applicable():
    def strict(att):   # a correct (startsWith-on-host) fix: only exact allowlisted values pass
        v = att["value"] or ""
        if v in _JUICE_ALLOWLIST:
            return {"status_code": 302, "location": v}
        return {"status_code": 406, "location": None, "body": "nope"}
    rec = _drive(rp.juice_pack(), JUICE_TARGET, strict)
    assert rec["classification"] == oc.NOT_APPLICABLE


def test_pack_from_candidate():
    p = rp.pack_from_candidate(app="generic", path="/login", param="next", baseline_value="/home")
    assert p and p["pack_id"].startswith("gen-or-") and p["sink"]["param"] == "next"
    assert p == rp.pack_from_candidate(app="generic", path="/login", param="next", baseline_value="/home")
    assert rp.pack_from_candidate(app="generic", path="/s", param="q", baseline_value="hello") is None
    # an observed sink lifts any name to 1.0
    assert rp.pack_from_candidate(app="generic", path="/s", param="q", baseline_value="/a",
                                  observed_location="/a?z")
    # contract still refuses bad shapes instead of coercing
    assert rp.pack_from_candidate(app="generic", path="no-slash", param="next", baseline_value="/h") is None
    assert rp.pack_from_candidate(app="generic", path="/x", param="url",
                                  baseline_value="https://or1.apts-canary.invalid/") is None


# --------------------------------------------------------------------------- #
# weakness template
# --------------------------------------------------------------------------- #
def test_template_registered_additively():
    assert "open-redirect" in wt.TEMPLATE_IDS
    assert wt.templates_for_family("open_redirect") == ("open-redirect",)
    assert lib.TEMPLATE_IDS == wt.TEMPLATE_IDS
    t = wt.get_template("open-redirect")
    assert t["cwe"] == "CWE-601" and t["capec"].startswith("CAPEC-") and t["attack"].startswith("T")
    assert t["non_destructive"] is True and t["http_method"] == "GET"


def test_template_instantiates_plan_legal():
    p = wt.instantiate("open-redirect", primitive_id="or-gen", endpoint_template="/redirect")
    assert p["challenge_key"] is None and p["action_class"] in lib.CAE_ACTION_CLASSES
    assert sp.normalize_model(p["planning_model"])["effects"] == ["redirect:offsite_canary"]
    assert wt.conforms(p, "open-redirect")


def test_template_predicate_on_generic_oracle():
    oracle = so.SuccessOracle()
    p = wt.instantiate("open-redirect", primitive_id="o", endpoint_template="/e")
    hit = {"response": {"redirect": {"location_host": "orabc.apts-canary.invalid"},
                        "payload": {"canary_host": "orabc.apts-canary.invalid"}}}
    miss = {"response": {"redirect": {"location_host": "digi.ninja"},
                         "payload": {"canary_host": "orabc.apts-canary.invalid"}}}
    assert oracle.verdict(p["success_predicate"], hit) == so.CONFIRMED
    assert oracle.verdict(p["success_predicate"], miss) != so.CONFIRMED


def test_surface_selector():
    assert wor.SURFACE_SELECTOR["surface"] == "param"
    assert "redirect" in wor.SURFACE_SELECTOR["param_name_in"]
    assert wor.matches_surface("redirect", "info.php?id=1")
    assert wor.matches_surface("to", "https://github.com/juice-shop/juice-shop")
    assert not wor.matches_surface("q", "hello")
    assert not wor.matches_surface("id", "1")
