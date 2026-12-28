"""Stage 7 BAC Lane — Open Redirect probe (ROCG-DR) acceptance, OR-B (resolver + pure service).

docs/OPEN_REDIRECT_MODULE_DESIGN.md §5 + §8: gates A1, A2, A3, A8, A9, A10, A11 (+ A4 self-check,
A7 determinism at service level). Offline only: DVWA responses come from ``tests.or_dvwa_fixtures``
(transcribed PHP sinks bound to the recorded live-probe rows). No I/O, no gateway.
"""
from __future__ import annotations

import pytest

from pentest_subsystem import redirect_probe_contract as oc
from pentest_subsystem import redirect_probe_service as svc
from pentest_subsystem.redirect_location_resolver import resolve_whatwg
from tests.or_dvwa_fixtures import (DVWA_TARGET, LEVELS, RECORDED, Responder, dvwa_pack,
                                    dvwa_respond)

_BASE = "http://example.org/foo/bar"


def _rid(level: str) -> str:
    return oc.run_id("orch-or", "http://127.0.0.1", f"dvwa-open-redirect-{level}", "anon", 0)


def _run(level: str, *, pack=None, responder=None, rid=None):
    rid = rid or _rid(level)
    pack = pack or dvwa_pack(level)
    plan = svc.plan_attempts(pack, run_id=rid, target_value=DVWA_TARGET)
    send = responder or Responder(level)
    driven = svc.drive_plan(plan, send, run_id=rid, target_value=DVWA_TARGET)
    rec = svc.build_run_record(run_id=rid, orchestration_id="orch-or",
                               target={"target_value": DVWA_TARGET}, pack=pack,
                               identity_id=None, plan=plan, driven=driven)
    return rec, send, plan


# --------------------------------------------------------------------------- #
# A2 — WHATWG subset resolver vector table (regression P4)
# --------------------------------------------------------------------------- #
# (input, base, expected href | None for failure | "OPAQUE:<scheme>")
_VECTORS = [
    # relative forms (WHATWG urltestdata subset)
    ("", _BASE, "http://example.org/foo/bar"),
    ("?x", _BASE, "http://example.org/foo/bar?x"),
    ("#x", _BASE, "http://example.org/foo/bar#x"),
    ("./x", _BASE, "http://example.org/foo/x"),
    ("../x", _BASE, "http://example.org/x"),
    (" foo.com  ", _BASE, "http://example.org/foo/foo.com"),
    ("\t   :foo.com   \n", _BASE, "http://example.org/foo/:foo.com"),
    ("http:foo.com", _BASE, "http://example.org/foo/foo.com"),
    ("http::@c:29", _BASE, "http://example.org/foo/:@c:29"),
    ("http:/example.com/", _BASE, "http://example.org/example.com/"),
    ("%2F%2Fh/x", _BASE, "http://example.org/foo/%2F%2Fh/x"),
    # authority forms
    ("https:/example.com/", _BASE, "https://example.com/"),
    ("http://a:b@c:29/d", _BASE, "http://c:29/d"),
    ("http://&a:foo(b]c@d:2/", _BASE, "http://d:2/"),
    ("http://::@c@d:2", _BASE, "http://d:2/"),
    ("http://f:/c", _BASE, "http://f/c"),
    ("http://f:0/c", _BASE, "http://f:0/c"),
    ("http://f:00000000000000/c", _BASE, "http://f:0/c"),
    ("http://ExAmPlE.CoM:80/", _BASE, "http://example.com/"),
    ("http://%41.com", _BASE, "http://a.com/"),
    ("http://ex\tample.com/", _BASE, "http://example.com/"),
    ("http:\\\\www.google.com\\foo", _BASE, "http://www.google.com/foo"),
    ("\\\\server\\file", _BASE, "http://server/file"),
    ("/\\server/file", _BASE, "http://server/file"),
    # failures
    ("http://f:b/c", _BASE, None),
    ("http://f: /c", _BASE, None),
    ("http://f:999999/c", _BASE, None),
    ("http://user@/www.example.com", _BASE, None),
    ("//", _BASE, None),
    ("http://a<b", _BASE, None),
    ("http://GOO goo.com", _BASE, None),
    ("http://%25", _BASE, None),
    # non-special schemes are opaque (never off-site navigation for the oracle)
    ("javascript:void(0)//x", _BASE, "OPAQUE:javascript"),
    ("data:text/html,x", _BASE, "OPAQUE:data"),
]


@pytest.mark.parametrize("value,base,expected", _VECTORS)
def test_A2_resolver_vector_table(value, base, expected):
    got = resolve_whatwg(value, base)
    if expected is None:
        assert got is None
    elif expected.startswith("OPAQUE:"):
        assert got["opaque"] is True and got["host"] is None and got["scheme"] == expected[7:]
    else:
        assert got is not None and got["opaque"] is False and got["href"] == expected


@pytest.mark.parametrize("value,base,host", [
    ("/\\H.test/", "http://127.0.0.1/a/b.php", "h.test"),
    ("\\\\H.test/", "http://127.0.0.1/a/b.php", "h.test"),
    ("/\t/H.test/x", "http://127.0.0.1/a/b.php", "h.test"),
    ("https:H.test/", "http://127.0.0.1/a/b.php", "h.test"),
    ("http:H.test/", "https://127.0.0.1/a/b.php", "h.test"),
    ("http:H.test/", "http://127.0.0.1/a/b.php", "127.0.0.1"),     # same scheme -> relative
    ("//H.test/", "http://127.0.0.1/a/b.php", "h.test"),
    ("https://127.0.0.1@H.test/", "http://127.0.0.1/a/b.php", "h.test"),
    ("HtTpS://H.test/", "http://127.0.0.1/a/b.php", "h.test"),
])
def test_A2_design_bypass_shapes(value, base, host):
    assert resolve_whatwg(value, base)["host"] == host


def test_A2_urllib_disagrees_on_backslash():
    """Documents P4: the stdlib resolver would miss the backslash bypass."""
    from urllib.parse import urljoin, urlsplit
    assert urlsplit(urljoin("http://a/x", "/\\H/")).hostname == "a"
    assert resolve_whatwg("/\\H/", "http://a/x")["host"] == "h"


def test_resolver_rejects_bad_base():
    assert resolve_whatwg("/x", "ftp://a/") is None
    assert resolve_whatwg("/x", "not a url") is None
    assert resolve_whatwg(None, _BASE) is None


# --------------------------------------------------------------------------- #
# fixtures bound to recorded live rows
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("level,value,status,location", RECORDED)
def test_simulator_reproduces_recorded_rows(level, value, status, location):
    r = dvwa_respond(level, value)
    assert r["status_code"] == status
    assert r["location"] == location


@pytest.mark.parametrize("level,value,status,location", [r for r in RECORDED if r[3]])
def test_recorded_locations_resolve_like_a_browser(level, value, status, location):
    req = DVWA_TARGET.rsplit("/dvwa", 1)[0] + f"/dvwa/vulnerabilities/open_redirect/source/{level}.php"
    host = resolve_whatwg(location, req)["host"]
    assert host == ("digi.ninja" if value == "99" else "evil.example")


# --------------------------------------------------------------------------- #
# oracle (§5.1)
# --------------------------------------------------------------------------- #
_REQ = "http://127.0.0.1/dvwa/vulnerabilities/open_redirect/source/impossible.php"


def _cls(resp, rid=None, variant=None):
    return svc.classify_attempt(_REQ, resp, run_id=rid or _rid("impossible"),
                                target_value=DVWA_TARGET, variant_id=variant)


def test_A1_fixed_offsite_is_never_confirmed():
    res = _cls(dvwa_respond("impossible", "99"))
    assert res["attempt_class"] == oc.A_FIXED_OFFSITE
    assert res["evidence"]["resolved_host"] == "digi.ninja"


def test_oracle_canary_onsite_noredirect():
    rid = _rid("impossible")
    H = oc.canary_host(rid)
    assert _cls({"status_code": 302, "location": f"//{H}/x"}, rid)["attempt_class"] == oc.A_OFFSITE_CANARY
    assert _cls({"status_code": 302, "location": f"https://{H.upper()}/x"}, rid)["attempt_class"] == oc.A_OFFSITE_CANARY
    assert _cls({"status_code": 302, "location": "info.php?id=1"}, rid)["attempt_class"] == oc.A_ONSITE
    assert _cls({"status_code": 200, "location": f"https://{H}/"}, rid)["attempt_class"] == oc.A_NO_REDIRECT
    assert _cls({"status_code": 302, "location": ""}, rid)["attempt_class"] == oc.A_NO_REDIRECT
    assert _cls({"status_code": 302, "location": "javascript:alert(1)"}, rid)["reason"] == "NON_HTTP_SCHEME_LOCATION"
    assert _cls(None, rid)["attempt_class"] == oc.A_INDETERMINATE
    assert _cls({"status_code": 0}, rid)["attempt_class"] == oc.A_INDETERMINATE
    # location may also arrive via the transport's headers mapping
    assert _cls({"status_code": 302, "headers": {"location": f"//{H}/"}}, rid)["attempt_class"] == oc.A_OFFSITE_CANARY


def test_oracle_canary_lookalike_is_not_canary():
    rid = _rid("impossible")
    H = oc.canary_host(rid)
    for loc in (f"https://{H}.evil.example/", f"https://x{H}/", f"https://evil.example/{H}",
                f"https://evil.example/?u={H}"):
        assert _cls({"status_code": 302, "location": loc}, rid)["attempt_class"] == oc.A_FIXED_OFFSITE


@pytest.mark.parametrize("loc", ["http://a<b/", "http://exa mple/", "http://h:99999/", "//"])
def test_A8_unparseable_location(loc):
    assert _cls({"status_code": 302, "location": loc})["attempt_class"] == oc.A_UNPARSEABLE


def test_A8_unparseable_run_is_inconclusive_not_confirmed():
    def bad(att):
        return {"status_code": 302, "location": "info.php?id=1"} if att["variant_id"] == svc.N0_BASELINE \
            else {"status_code": 302, "location": "http://a<b/"}
    rec, _s, _p = _run("low", responder=bad)
    assert rec["classification"] == oc.INCONCLUSIVE
    assert rec["reason"] == "UNPROVEN_SIGNAL"
    assert rec["requests_performed"] == 1 + sum(1 for a in rec["attempts"] if a["attempt_class"] != oc.A_SKIPPED)


# --------------------------------------------------------------------------- #
# R5 — client-side indication (never CONFIRMED)
# --------------------------------------------------------------------------- #
def _client_responder(rid, body_for):
    def send(att):
        if att["variant_id"] == svc.N0_BASELINE:
            return {"status_code": 200, "location": None, "body": "<p>ok</p>"}
        return {"status_code": 200, "location": None, "body": body_for(att)}
    return send


@pytest.mark.parametrize("tmpl,kind", [
    ('<script>location.href="{v}"</script>', "LOCATION_ASSIGN"),
    ("<script>window.location = '{v}';</script>", "LOCATION_ASSIGN"),
    ('<script>location.replace("{v}")</script>', "LOCATION_CALL"),
    ('<script>window.open("{v}")</script>', "WINDOW_OPEN"),
    ('<meta http-equiv="refresh" content="0; url={v}">', "META_REFRESH"),
])
def test_A10_client_sink_is_indication_only(tmpl, kind):
    rid = _rid("low")
    rec, _s, _p = _run("low", rid=rid,
                       responder=_client_responder(rid, lambda a: tmpl.format(v=a["value"])))
    assert rec["classification"] == oc.CLIENT_SIDE_INDICATED
    assert rec["classification"] not in oc.CONFIRMED_CLASSES
    sinks = [a["evidence"]["client_sink"] for a in rec["attempts"] if a["evidence"].get("client_sink")]
    assert sinks and sinks[0]["sink_kind"] == kind and len(sinks[0]["excerpt"].encode()) <= oc.EXCERPT_MAX
    assert rec["semantics"]["client_side_is_confirmation"] is False


def test_R5_js_scheme_marks_xss_escalation_only():
    rid = _rid("low")
    body = lambda a: (f'<a href="{a["value"]}">x</a>' if a["variant_id"] == oc.V_JS_SCHEME
                      else "<p>nothing</p>")
    rec, _s, _p = _run("low", rid=rid, responder=_client_responder(rid, body))
    assert rec["escalation_flags"]["xss_indicated"] is True
    assert rec["classification"] == oc.NOT_APPLICABLE


def test_R5_js_scheme_on_3xx_is_not_judged():
    rid = _rid("low")
    v = oc.render_variant(oc.V_JS_SCHEME, run_id=rid, baseline_value="info.php?id=1",
                          request_url=_REQ)["value"]
    res = _cls({"status_code": 302, "location": v}, rid, variant=oc.V_JS_SCHEME)
    assert res["attempt_class"] == oc.A_NO_REDIRECT and res["reason"] == "JS_SCHEME_NOT_JUDGED_ON_3XX"


def test_client_sink_requires_canary_host_not_just_nonce():
    rid = _rid("low")
    n = oc.nonce(rid)
    assert svc.client_sink_signal(f'location.href="/apts-or-{n}"', run_id=rid) is None
    assert svc.client_sink_signal(f'location.href="https://{oc.canary_host(rid)}/"', run_id=rid)


# --------------------------------------------------------------------------- #
# A11 — DVWA 4 levels (offline fixtures) + A9 + A3 axis
# --------------------------------------------------------------------------- #
_EXPECT = {
    "low": (oc.CONFIRMED_OPEN_REDIRECT, set(), [oc.V_R2_ABS_HTTPS]),
    "medium": (oc.CONFIRMED_OPEN_REDIRECT, {oc.V_PROTO_REL}, [oc.V_PROTO_REL]),
    "high": (oc.CONFIRMED_OPEN_REDIRECT, {oc.V_TOKEN_QUERY_SEG}, [oc.V_TOKEN_QUERY_SEG]),
    "impossible": (oc.NOT_APPLICABLE, set(), []),
}


@pytest.mark.parametrize("level", LEVELS)
def test_A11_dvwa_levels(level):
    rec, send, _p = _run(level)
    cls, profile_min, confirmed = _EXPECT[level]
    assert oc.verify_run(rec)
    assert rec["classification"] == cls
    assert profile_min <= set(rec["bypass_profile"])
    assert rec["confirmed_variants"] == confirmed
    assert rec["requests_performed"] == len(send.log)
    assert rec["requests_performed"] <= oc.DEFAULT_BUDGET + 1          # N0 is outside the budget
    # only the gateway would send; every logged value is the exact closed-grammar render
    H = oc.canary_host(_rid(level))
    for entry in send.log[1:]:
        assert H in entry["value"] or entry["variant_id"] in (oc.V_R1_REFLECT, oc.V_JS_SCHEME)
        assert entry["header"] is None                                     # A12: host_axis off


def test_A11_stop_on_first_confirm():
    rec, send, _p = _run("low")
    assert [e["variant_id"] for e in send.log] == [svc.N0_BASELINE, oc.V_R1_REFLECT, oc.V_R2_ABS_HTTPS]
    assert rec["stop_reason"] == "AFTER_CONFIRM"
    tail = [a for a in rec["attempts"] if a["variant_id"] not in (oc.V_R1_REFLECT, oc.V_R2_ABS_HTTPS)]
    assert tail and all(a["attempt_class"] == oc.A_SKIPPED and a["reason"] == "STOPPED_AFTER_CONFIRM"
                        for a in tail)


def test_A11_medium_rejects_absolute_and_case_scheme():
    rec, _s, _p = _run("medium")
    by = {a["variant_id"]: a for a in rec["attempts"]}
    assert by[oc.V_R2_ABS_HTTPS]["attempt_class"] == oc.A_NO_REDIRECT
    assert by[oc.V_ABS_HTTP]["attempt_class"] == oc.A_NO_REDIRECT
    assert by[oc.V_R1_REFLECT]["evidence"]["reflected"] is True


def test_A11_medium_full_profile_without_stop():
    """Driving every medium variant (no stop) shows which filter shapes leak."""
    rid = _rid("medium")
    plan = svc.plan_attempts(dvwa_pack("medium"), run_id=rid, target_value=DVWA_TARGET)
    leaks = set()
    for att in plan["attempts"]:
        if att["value"] is None:
            continue
        res = svc.classify_attempt(plan["request_url"], dvwa_respond("medium", att["value"]),
                                   run_id=rid, target_value=DVWA_TARGET, variant_id=att["variant_id"])
        if res["attempt_class"] == oc.A_OFFSITE_CANARY:
            leaks.add(att["variant_id"])
    assert {oc.V_PROTO_REL, oc.V_SCHEME_NO_SLASH, oc.V_BACKSLASH_REL, oc.V_BACKSLASH_DOUBLE,
            oc.V_TOKEN_PATH, oc.V_TAB_STRIP} <= leaks
    assert not leaks & {oc.V_R2_ABS_HTTPS, oc.V_ABS_HTTP, oc.V_CASE_SCHEME, oc.V_TOKEN_QUERY_SEG,
                        oc.V_USERINFO, oc.V_DOUBLE_ENCODED}


def test_A9_r1_failure_does_not_stop_high():
    rec, _s, _p = _run("high")
    by = {a["variant_id"]: a for a in rec["attempts"]}
    assert by[oc.V_R1_REFLECT]["attempt_class"] == oc.A_NO_REDIRECT
    assert by[oc.V_R1_REFLECT]["evidence"]["status"] == 500
    assert by[oc.V_TOKEN_QUERY_SEG]["attempt_class"] == oc.A_OFFSITE_CANARY
    assert rec["classification"] == oc.CONFIRMED_OPEN_REDIRECT


def test_A1_impossible_with_99_baseline_stays_not_applicable():
    rec, _s, _p = _run("impossible", pack=dvwa_pack("impossible", baseline="99"))
    assert rec["baseline"]["attempt_class"] == oc.A_FIXED_OFFSITE
    assert rec["classification"] == oc.NOT_APPLICABLE


def _axis(runs):
    return svc.axis_divergence(runs, orchestration_id="orch-or")


def test_axis_dvwa_redirect_divergent():
    runs = [_run(lv)[0] for lv in LEVELS]
    ax = _axis(runs)
    assert oc.verify_axis(ax)
    assert ax["classification"] == oc.AXIS_REDIRECT_DIVERGENT
    assert [lv["value"] for lv in ax["levels"]] == sorted(LEVELS)


def test_A3_reference_confirmed_is_reference_inconclusive():
    broken_ref = dvwa_pack("impossible")
    rec_ref, _s, _p = _run("impossible", pack=broken_ref, responder=Responder("low"))
    assert rec_ref["classification"] == oc.CONFIRMED_OPEN_REDIRECT
    ax = _axis([_run("low")[0], rec_ref])
    assert ax["classification"] == oc.AXIS_REFERENCE_INCONCLUSIVE


def test_A3_reference_fixed_offsite_is_oracle_evidence():
    ref = _run("impossible", pack=dvwa_pack("impossible", baseline="99"))[0]
    ax = _axis([_run("low")[0], ref])
    assert ax["classification"] == oc.AXIS_REDIRECT_DIVERGENT
    assert ax["reference_fixed_offsite_seen"] is True


def test_axis_without_reference_is_inconclusive():
    ax = _axis([_run("low")[0], _run("medium")[0]])
    assert ax["classification"] == oc.AXIS_REFERENCE_INCONCLUSIVE


# --------------------------------------------------------------------------- #
# N0 control, self-check (A4), budget, determinism (A7), blocked record
# --------------------------------------------------------------------------- #
def test_baseline_tainted_is_inconclusive_and_sends_nothing_else():
    rid = _rid("low")
    H = oc.canary_host(rid)
    send = Responder("low")

    def tainted(att):
        send.log.append(att)
        return {"status_code": 302, "location": f"https://{H}/"}
    rec, _s, _p = _run("low", rid=rid, responder=tainted)
    assert rec["classification"] == oc.INCONCLUSIVE and rec["reason"] == "BASELINE_TAINTED"
    assert rec["requests_performed"] == 1 and len(send.log) == 1


def test_A4_every_planned_payload_resolves_to_canary_or_target():
    rid = _rid("high")
    plan = svc.plan_attempts(dvwa_pack("high"), run_id=rid, target_value=DVWA_TARGET)
    for att in plan["attempts"]:
        if att["value"] is None or att["tier"] not in (oc.R1_REFLECT_TIER, oc.R2_CANARY_TIER,
                                                       oc.R3_GRAMMAR_TIER):
            continue
        host = resolve_whatwg(att["value"], plan["request_url"])["host"]
        assert host in (oc.canary_host(rid), "127.0.0.1")


def test_A4_payload_resolving_elsewhere_is_refused(monkeypatch):
    rid = _rid("low")
    real = oc.render_variant

    def evil(vid, **kw):
        r = real(vid, **kw)
        if r and vid == oc.V_PROTO_REL:
            r = dict(r, value="//evil.example/x")
        return r
    monkeypatch.setattr(oc, "render_variant", evil)
    with pytest.raises(oc.OrRequestRefused):
        svc.plan_attempts(dvwa_pack("low"), run_id=rid, target_value=DVWA_TARGET)


def test_plan_budget_and_token_skips():
    rid = _rid("low")
    plan = svc.plan_attempts(dvwa_pack("low", budget=4), run_id=rid, target_value=DVWA_TARGET)
    sendable = [a for a in plan["attempts"] if a["value"] is not None]
    assert len(sendable) == 4                                   # N0 control is outside the budget
    assert [a["variant_id"] for a in sendable] == [oc.V_R1_REFLECT, oc.V_R2_ABS_HTTPS, oc.V_ABS_HTTP,
                                                   oc.V_PROTO_REL]
    assert {a["skip_reason"] for a in plan["attempts"] if a["value"] is None} == {"BUDGET"}
    # a baseline with no path token -> token variants SKIPPED, not guessed
    plan2 = svc.plan_attempts(dvwa_pack("low", baseline="?"), run_id=rid, target_value=DVWA_TARGET)
    skipped = {a["variant_id"] for a in plan2["attempts"] if a["skip_reason"] == "NO_BASELINE_TOKEN"}
    assert oc.V_TOKEN_QUERY_SEG in skipped and oc.V_TOKEN_PATH in skipped


def test_plan_refuses_non_http_target():
    with pytest.raises(oc.OrRequestRefused):
        svc.plan_attempts(dvwa_pack("low"), run_id=_rid("low"), target_value="ftp://127.0.0.1/")


def test_A7_service_determinism():
    a, _s1, p1 = _run("high")
    b, _s2, p2 = _run("high")
    assert p1 == p2
    assert a == b
    assert a["integrity"]["canonical_sha256"] == b["integrity"]["canonical_sha256"]
    tampered = dict(a, classification=oc.NOT_APPLICABLE)
    assert not oc.verify_run(tampered)


def test_run_record_semantics_and_bounds():
    rec, _s, _p = _run("medium")
    sem = rec["semantics"]
    assert sem["authorization_minted"] is False and sem["redirects_followed"] is False
    assert rec["weakness_family"] == oc.WEAKNESS_FAMILY and rec["cwe"] == ["CWE-601"]
    for a in rec["attempts"] + [rec["baseline"]]:
        loc = a["evidence"].get("location_excerpt")
        assert loc is None or len(loc.encode()) <= oc.LOCATION_MAX


def test_blocked_record_zero_io():
    rec = svc.build_blocked_record(run_id=_rid("low"), orchestration_id="orch-or",
                                   target={"target_value": DVWA_TARGET}, pack_id="dvwa-open-redirect-low",
                                   identity_id=None, reasons=["L3_MISSING"])
    assert oc.verify_run(rec)
    assert rec["classification"] == oc.BLOCKED and rec["requests_performed"] == 0
    assert svc.classify_run(None, [], run_id="x", blocked_reason="KILL")["classification"] == oc.BLOCKED


# --------------------------------------------------------------------------- #
# R0 candidate scoring
# --------------------------------------------------------------------------- #
def test_R0_scoring():
    s = svc.score_candidate("redirect", "info.php?id=1")
    assert s["score"] == 0.8 and s["reasons"] == ["PARAM_NAME_INDICATOR", "URLISH_BASELINE"]
    assert svc.score_candidate("to", "https://github.com/juice-shop/juice-shop")["score"] == 0.8
    assert svc.score_candidate("q", "hello")["score"] == 0.0
    obs = svc.score_candidate("q", "/home", observed_location="/home?x")
    assert obs["score"] == 1.0 and "OBSERVED_REDIRECT_SINK" in obs["reasons"]
    assert svc.score_candidate("redirect_uri", "https://a/cb")["oauth_context"] is True
    assert svc.score_candidate("redirect", "x")["oauth_context"] is False
