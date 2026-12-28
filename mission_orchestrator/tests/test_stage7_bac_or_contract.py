"""Stage 7 BAC Lane — Open Redirect probe (ROCG-DR) acceptance, OR-A (contract + repository, no I/O).

docs/OPEN_REDIRECT_MODULE_DESIGN.md §6 + §8 (gate A4, A7, A12 at contract level). The service
(OR-B: WHATWG resolver, oracle, fixtures DVWA 4 level) and gateway (OR-D) gates live elsewhere.
"""
from __future__ import annotations

import copy

import pytest

from pentest_subsystem import redirect_probe_contract as oc
from pentest_subsystem.redirect_probe_repository import (
    RedirectProbeRepository, redirect_probe_sidecar_path_for)

_DVWA = "http://127.0.0.1/dvwa/vulnerabilities/open_redirect/source/high.php"
_RID = oc.run_id("orch-1", "http://127.0.0.1", "dvwa-open-redirect-high", "anon", 0)


def _pack(**over):
    p = {
        "pack_id": "dvwa-open-redirect-high",
        "app": "dvwa",
        "sink": {"path": "/dvwa/vulnerabilities/open_redirect/source/high.php",
                 "param": "redirect", "baseline_value": "info.php?id=1"},
        "level": "high",
        "requires_identity": False,
    }
    p.update(over)
    return p


def _render(v, rid=_RID, baseline="info.php?id=1", url=_DVWA):
    return oc.render_variant(v, run_id=rid, baseline_value=baseline, request_url=url)


# --------------------------------------------------------------------------- #
# pack schema
# --------------------------------------------------------------------------- #
def test_OR_pack_canonical_defaults():
    p = oc.normalize_pack(_pack())
    assert p["schema_version"] == oc.OR_PACK_SCHEMA_VERSION
    assert p["host_axis"] is False and p["reference"] is False and p["requires_identity"] is False
    # default variants = full grammar minus R4, in canonical grammar order
    assert p["variants"] == [v for v in oc.VARIANTS if v not in oc.R4_VARIANTS]
    assert p["budget"] == oc.DEFAULT_BUDGET
    assert oc.normalize_pack(_pack()) == p                      # deterministic
    assert oc.pack_sha256(p) == oc.pack_sha256(copy.deepcopy(p))


def test_OR_pack_variant_order_is_canonical():
    p = oc.normalize_pack(_pack(variants=["PROTO_REL", "R2_ABS_HTTPS", "R1_REFLECT"]))
    assert p["variants"] == ["R1_REFLECT", "R2_ABS_HTTPS", "PROTO_REL"]


@pytest.mark.parametrize("over,frag", [
    ({"pack_id": "X"}, "pack_id"),
    ({"app": "Bad App"}, "app"),
    ({"sink": None}, "sink"),
    ({"sink": {"path": "/a", "param": "r", "baseline_value": "x", "method": "POST"}}, "GET"),
    ({"sink": {"path": "a", "param": "r", "baseline_value": "x"}}, "path"),
    ({"sink": {"path": "/a/../b", "param": "r", "baseline_value": "x"}}, "path"),
    ({"sink": {"path": "/a", "param": "r r", "baseline_value": "x"}}, "param"),
    ({"sink": {"path": "/a", "param": "r"}}, "baseline"),
    ({"sink": {"path": "/a", "param": "r", "baseline_value": "a b"}}, "baseline"),
    ({"sink": {"path": "/a", "param": "r", "baseline_value": "x\r\nSet-Cookie:a"}}, "baseline"),
    ({"cookie_overlay": {"security": "lo w"}}, "cookie_overlay"),
    ({"level": "HIGH!"}, "level"),
    ({"variants": ["NOPE"]}, "grammar"),
    ({"variants": ["R1_REFLECT"]}, "R2_ABS_HTTPS"),
    ({"budget": 0}, "budget"),
    ({"budget": oc.MAX_BUDGET + 1}, "budget"),
])
def test_OR_pack_errors(over, frag):
    with pytest.raises(oc.OrPackError, match=frag):
        oc.normalize_pack(_pack(**over))


@pytest.mark.parametrize("baseline", [
    "https://x.apts-canary.invalid/", "//evil.invalid/", "/apts-or-deadbeef"])
def test_OR_A4_pack_cannot_carry_canary_or_payload(baseline):
    with pytest.raises(oc.OrPackError, match="canary"):
        oc.normalize_pack(_pack(sink={"path": "/a", "param": "r", "baseline_value": baseline}))


def test_OR_A12_host_axis_default_off():
    with pytest.raises(oc.OrPackError, match="host_axis"):
        oc.normalize_pack(_pack(variants=["R2_ABS_HTTPS", "R4_XFH"]))
    p = oc.normalize_pack(_pack())
    assert not set(p["variants"]) & set(oc.R4_VARIANTS)
    on = oc.normalize_pack(_pack(host_axis=True))
    assert set(oc.R4_VARIANTS) <= set(on["variants"])


# --------------------------------------------------------------------------- #
# deterministic tokens + canary
# --------------------------------------------------------------------------- #
def test_OR_A7_tokens_deterministic_and_canary_is_invalid_tld():
    h = oc.canary_host(_RID)
    assert h == oc.canary_host(_RID) and h.endswith(".apts-canary.invalid")
    assert h != oc.canary_host(oc.run_id("orch-2", "http://127.0.0.1", "p", "anon", 0))
    assert oc.nonce(_RID) == oc.nonce(_RID) and len(oc.nonce(_RID)) == 8
    assert oc.is_canary_host(h.upper(), _RID) and not oc.is_canary_host("digi.ninja", _RID)
    assert _RID == oc.run_id("orch-1", "http://127.0.0.1", "dvwa-open-redirect-high", "anon", 0)
    assert _RID.startswith("orrun-")


def test_OR_baseline_tokens():
    assert oc.baseline_tokens("info.php?id=1") == {"Ts": "info.php", "Tf": "info.php?id=1"}
    assert oc.baseline_tokens("https://github.com/juice-shop/juice-shop")["Ts"] == "juice-shop"
    assert oc.baseline_tokens("/")["Ts"] is None


def test_OR_scheme_no_slash_uses_other_scheme():
    assert oc.other_special_scheme("http") == "https"
    assert oc.other_special_scheme("https") == "http"
    H = oc.canary_host(_RID)
    assert _render("SCHEME_NO_SLASH")["value"].startswith("https:" + H)
    https = _render("SCHEME_NO_SLASH", url=_DVWA.replace("http://", "https://"))
    assert https["value"].startswith("http:" + H)


# --------------------------------------------------------------------------- #
# closed grammar
# --------------------------------------------------------------------------- #
def test_OR_grammar_shapes_match_dvwa_ground_truth():
    H, n = oc.canary_host(_RID), oc.nonce(_RID)
    assert _render("R1_REFLECT")["value"] == f"/apts-or-{n}"
    assert _render("R2_ABS_HTTPS")["value"] == f"https://{H}/apts-or-{n}"
    assert _render("PROTO_REL")["value"] == f"//{H}/apts-or-{n}"            # bypasses medium
    seg = _render("TOKEN_QUERY_SEG")["value"]
    assert seg == f"https://{H}/apts-or-{n}?info.php" and "info.php" in seg  # bypasses high
    assert _render("TOKEN_PATH")["value"].endswith("/info.php")
    assert _render("USERINFO")["value"] == f"https://127.0.0.1@{H}/apts-or-{n}"
    assert _render("BACKSLASH_REL")["value"] == f"/\\{H}/apts-or-{n}"
    assert _render("TAB_STRIP")["value"] == f"/\t/{H}/apts-or-{n}"
    for v in oc.VARIANTS:
        r = _render(v)
        assert r is not None and r["tier"] == oc.variant_tier(v)
        assert "\r" not in r["value"] and "\n" not in r["value"]


def test_OR_token_variants_skipped_without_token():
    assert _render("TOKEN_QUERY_SEG", baseline="/") is None
    assert _render("TOKEN_PATH", baseline="/") is None
    assert _render("TOKEN_QUERY_FULL", baseline="/") is not None


def test_OR_r4_header_carries_only_canary():
    r = _render("R4_XFH")
    assert r["value"] == "info.php?id=1"
    assert r["header"] == ("X-Forwarded-Host", oc.canary_host(_RID))
    assert _render("R4_HOST")["header"][0] == "Host"
    assert _render("PROTO_REL")["header"] is None


def test_OR_A4_guard_accepts_only_exact_render():
    for v in oc.VARIANTS:
        r = _render(v)
        assert oc.check_request_value(v, r["value"], run_id=_RID, baseline_value="info.php?id=1",
                                      request_url=_DVWA, header=r["header"]) == r["value"]
    good = _render("PROTO_REL")["value"]
    kw = dict(run_id=_RID, baseline_value="info.php?id=1", request_url=_DVWA)
    with pytest.raises(oc.OrRequestRefused, match="grammar"):
        oc.check_request_value("PROTO_REL", "//evil.example/", **kw)     # free-form payload
    with pytest.raises(oc.OrRequestRefused, match="grammar"):
        oc.check_request_value("ABS_HTTP", good, **kw)                    # wrong variant shape
    with pytest.raises(oc.OrRequestRefused, match="CR-LF"):
        oc.check_request_value("PROTO_REL", good + "\r\nX: y", **kw)
    with pytest.raises(oc.OrRequestRefused, match="TAB"):
        oc.check_request_value("PROTO_REL", "\t" + good, **kw)
    with pytest.raises(oc.OrRequestRefused, match="panjang"):
        oc.check_request_value("PROTO_REL", "a" * (oc.VALUE_MAX + 1), **kw)
    with pytest.raises(oc.OrRequestRefused, match="header"):
        oc.check_request_value("R4_XFH", "info.php?id=1", header=("X-Forwarded-Host", "evil"), **kw)
    with pytest.raises(oc.OrRequestRefused, match="header"):
        oc.check_request_value("PROTO_REL", good, header=("Host", oc.canary_host(_RID)), **kw)
    with pytest.raises(oc.OrRequestRefused, match="grammar"):
        oc.check_request_value("NOPE", good, **kw)
    with pytest.raises(oc.OrRequestRefused, match="absolut"):
        oc.render_variant("PROTO_REL", run_id=_RID, baseline_value="x", request_url="/rel")


def test_OR_A4_resolved_host_self_check():
    kw = dict(run_id=_RID, target_value=_DVWA)
    assert oc.check_resolved_host(oc.canary_host(_RID), **kw) == oc.canary_host(_RID)
    assert oc.check_resolved_host("127.0.0.1", **kw) == "127.0.0.1"
    for bad in ("digi.ninja", "evil.example", "", None):
        with pytest.raises(oc.OrRequestRefused):
            oc.check_resolved_host(bad, **kw)


def test_OR_excerpts_bounded_single_line():
    assert len(oc.excerpt("x" * 500).encode()) == oc.EXCERPT_MAX
    assert "\n" not in oc.excerpt("a\r\nb")
    assert len(oc.location_excerpt("y" * 1000)) == oc.LOCATION_MAX
    assert oc.location_excerpt(None) is None


# --------------------------------------------------------------------------- #
# sealing + repository
# --------------------------------------------------------------------------- #
def _run(level="high", classification=oc.CONFIRMED_OPEN_REDIRECT, rid=None):
    rid = rid or oc.run_id("orch-1", "http://127.0.0.1", f"dvwa-open-redirect-{level}", "anon", 0)
    return oc.seal_run({
        "schema_version": oc.OR_RUN_SCHEMA_VERSION,
        "method_version": oc.OR_METHOD_VERSION,
        "grammar_version": oc.OR_GRAMMAR_VERSION,
        "run_id": rid,
        "orchestration_id": "orch-1",
        "pack_id": f"dvwa-open-redirect-{level}",
        "level": level,
        "target": {"target_value": _DVWA},
        "canary_host": oc.canary_host(rid),
        "classification": classification,
        "attempts": [],
        "semantics": {"authorization_minted": False, "external_network_io_performed": False},
    })


def test_OR_A7_seal_verify_and_tamper():
    run = _run()
    assert oc.verify_run(run) and run == _run()                  # deterministic seal
    t = copy.deepcopy(run)
    t["classification"] = oc.NOT_APPLICABLE
    assert not oc.verify_run(t)
    minted = copy.deepcopy(run)
    minted["semantics"]["authorization_minted"] = True
    assert not oc.verify_run(oc.seal_run(minted))
    wrong = copy.deepcopy(run)
    wrong["schema_version"] = "x"
    assert not oc.verify_run(oc.seal_run(wrong))
    axis = oc.seal_axis({"schema_version": oc.OR_AXIS_SCHEMA_VERSION, "divergence_id": "d1",
                         "orchestration_id": "orch-1", "axis_name": "level",
                         "classification": oc.AXIS_REDIRECT_DIVERGENT,
                         "semantics": {"authorization_minted": False}})
    assert oc.verify_axis(axis) and not oc.verify_run(axis)


def test_OR_repository_append_only(tmp_path):
    repo = RedirectProbeRepository(tmp_path / "m_bac_or.db")
    runs = [_run(lv) for lv in ("low", "medium", "high", "impossible")]
    for r in runs:
        assert repo.save_run(r) is True
    assert repo.save_run(runs[0]) is False                        # idempotent
    conflict = copy.deepcopy(runs[0])
    conflict["classification"] = oc.INCONCLUSIVE
    with pytest.raises(ValueError, match="append-only"):
        repo.save_run(oc.seal_run(conflict))
    unsealed = copy.deepcopy(runs[1])
    unsealed["integrity"]["canonical_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="tersegel"):
        repo.save_run(unsealed)
    assert [r["level"] for r in repo.list_runs(orchestration_id="orch-1")] == [
        "impossible", "high", "medium", "low"]
    assert repo.get_run(runs[2]["run_id"]) == runs[2]
    assert repo.get_run("nope") is None
    axis = oc.seal_axis({"schema_version": oc.OR_AXIS_SCHEMA_VERSION, "divergence_id": "d1",
                         "orchestration_id": "orch-1", "axis_name": "level",
                         "classification": oc.AXIS_REDIRECT_DIVERGENT,
                         "semantics": {"authorization_minted": False}})
    assert repo.save_axis(axis) is True and repo.save_axis(axis) is False
    assert repo.list_axis(orchestration_id="orch-1") == [axis]
    with pytest.raises(ValueError):
        repo.save_axis(runs[0])
    assert redirect_probe_sidecar_path_for(tmp_path / "mission.db").name == "mission_bac_or.db"


def test_OR_family_and_taxonomy():
    assert oc.WEAKNESS_FAMILY == "open_redirect" and oc.CWE_IDS == ("CWE-601",)
    assert oc.primitive_id("p1") == "or-probe:p1"
    assert set(oc.CONFIRMED_CLASSES) <= set(oc.CLASSIFICATIONS)
    assert oc.CLIENT_SIDE_INDICATED not in oc.CONFIRMED_CLASSES     # R5 never confirms
