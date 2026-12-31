"""WS-BAC-LANE — SSRF-DIAG: why the SSRF auto plan has no pack (observability only).

Root cause seen live on DVNA (paorch-d868…): no Juice preset + no authenticated POST form with a
single pre-filled URL-like field -> ``ssrf_auto_plan`` empty -> ``maybe_server_auto_ssrf`` NO_PACK
with NO ledger row and a stale panel text. SSRF-DIAG adds, strictly additively:
  D1 ``explain_ssrf(view)`` — pure per-form reason, mirrors ``synth_ssrf`` (candidate XOR reason),
     and is NOT part of ``synthesize`` (sealed record / replay unchanged).
  D2 ``ssrf_auto_diagnostics`` — read-only plan_reason + form skips; writes nothing.
  D3 NO_PACK ledger row ``AUTOSSRF_NO_PACK_ROW`` (launched=0): never a pack, never a stop, hidden
     from ``triggers``; launched packs / tier-settled logic unchanged.
  D4 panel renders the diagnostics; cache-bust ssrf-diag-1.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem import bac_surface_pack_synthesis as sp
from pentest_subsystem import bac_surface_synthesis_contract as sc
from pentest_subsystem.bac_lane_repository import BacLaneRepository, bac_lane_sidecar_path_for

STAGE_7_BAC_SSRF_DIAG_ACCEPTANCE = "apts-stage7-bac-ssrf-diag-acceptance-v1"

OID = "paorch-" + "d" * 48
ORIGIN = "http://127.0.0.1:9091"


def _form(path, fields, *, hidden=(), prefilled=(), query=""):
    return {"method": "POST", "url": ORIGIN + path + query, "is_form": True,
            "form_fields": list(fields), "hidden_fields": {h: "v" for h in hidden},
            "form_page": path, "prefilled_fields": list(prefilled), "nonvalue_fields": []}


def _view(forms):
    return sp.build_surface_view(ORIGIN, {"ident-u1": {"requests": list(forms)}})


DVNA_FORMS = [
    _form("/app/useredit", ["cpassword", "email", "id", "name", "password"], hidden=["id"],
          prefilled=["email", "name"]),
    _form("/app/ping", ["address"]),
    _form("/app/calc", ["eqn"]),
    _form("/app/products", ["name"]),
]


def test_d1_explain_mirrors_synth_ssrf_candidate_xor_reason():
    forms = DVNA_FORMS + [
        _form("/profile/image/url", ["imageUrl"], prefilled=["imageUrl"]),          # candidate
        _form("/profile/avatar", ["avatarUrl", "csrf_token"], hidden=["csrf_token"],
              prefilled=["avatarUrl"]),
        _form("/x/feed", ["feed"]),                                                  # not prefilled
        _form("/x/delete", ["url"], prefilled=["url"]),                              # destructive
        _form("/x/q", ["url"], prefilled=["url"], query="?a=1"),
        _form("/x/name", ["nickname"], prefilled=["nickname"]),                      # not URL-like
    ]
    view = _view(forms)
    cands = {p["pack"]["action"]["path"] for p in sp.synth_ssrf(view)}
    skips = {d["observation"].split(" ")[-1]: d["reason"] for d in sp.explain_ssrf(view)}
    assert cands == {"/profile/image/url"}
    assert set(cands).isdisjoint(skips) and len(skips) + len(cands) == len(forms)
    assert skips == {
        "/app/useredit": sp.SSRF_SKIP_MULTI_EDITABLE, "/app/ping": sp.SSRF_SKIP_NOT_PREFILLED,
        "/app/calc": sp.SSRF_SKIP_NOT_PREFILLED, "/app/products": sp.SSRF_SKIP_NOT_PREFILLED,
        "/profile/avatar": sp.SSRF_SKIP_TOKEN, "/x/feed": sp.SSRF_SKIP_NOT_PREFILLED,
        "/x/delete": sp.SSRF_SKIP_DESTRUCTIVE, "/x/q": sp.SSRF_SKIP_QUERY_STRING,
        "/x/name": sp.SSRF_SKIP_NOT_URL_LIKE}


def test_d1_explain_is_pure_names_only_and_outside_synthesis():
    view = _view(DVNA_FORMS)
    a, b = sp.explain_ssrf(view), sp.explain_ssrf(view)
    assert a == b and all(set(d) == {"observation", "reason", "editable_fields",
                                     "url_like_fields"} for d in a)
    rec = sp.synthesize(view)
    assert "explain" not in str(sorted(rec)) and sp.replay(view, rec) is True
    assert rec["tiers"][sc.TIER_SSRF]["packs"] == []


def _svc(tmp_path):
    class _R:
        sqlite_path = str(tmp_path / "pentest_subsystem.db")

    class _S:
        repository = _R()
    return _S()


def _repo(tmp_path):
    return BacLaneRepository(bac_lane_sidecar_path_for(str(tmp_path / "pentest_subsystem.db")))


def _patch(monkeypatch):
    monkeypatch.setattr(bl, "_resolve_campaign_target",
                        lambda s, o, f: {"target_type": "URL", "target_value": ORIGIN})
    monkeypatch.setattr(bl, "synthesized_packs", lambda s, o, t: [])
    calls = []
    monkeypatch.setattr(bl, "request_ssrf", lambda *a, **k: calls.append(k) or {})
    return calls


def test_d3_no_pack_ledger_row_is_inert(tmp_path, monkeypatch):
    calls = _patch(monkeypatch)
    svc = _svc(tmp_path)
    out = bl.maybe_server_auto_ssrf(svc, OID, source="csrf_tier_complete",
                                    preset_getter=lambda s, o: None,
                                    mode_getter=lambda o: ("native", "t"))
    assert out["bac_lane"] == "NO_PACK" and calls == []
    st = bl.ssrf_auto_status(svc, OID)
    assert st["triggers"] == [] and st["stopped"] is None
    assert st["no_pack"]["outcome"] == "NO_PACK" and st["no_pack"]["launched"] == 0
    assert st["no_pack"]["source"] == "csrf_tier_complete"
    assert st["no_pack"]["target_origin"] == ORIGIN
    assert _repo(tmp_path).autossrf_launched_packs(OID) == set()
    # Re-evaluation keeps one row (idempotent per (oid, '-')) and never becomes a stop.
    bl.maybe_server_auto_ssrf(svc, OID, source="running_sweep",
                              preset_getter=lambda s, o: None, mode_getter=lambda o: ("native", "t"))
    rows = _repo(tmp_path).list_autossrf_triggers(OID)
    assert [r["pack_id"] for r in rows] == [bl.AUTOSSRF_NO_PACK_ROW]
    assert bl.maybe_server_auto_ssrf(svc, OID, preset_getter=lambda s, o: None,
                                     mode_getter=lambda o: ("native", "t"))["bac_lane"] == "NO_PACK"
    assert bl.AUTOSSRF_NO_PACK_ROW != bl.AUTOSSRF_STOP_ROW


def test_d2_diagnostics_read_only_reason(tmp_path, monkeypatch):
    _patch(monkeypatch)
    monkeypatch.setattr(bl, "synthesized_overview", lambda s, o: {"available": False})
    svc = _svc(tmp_path)
    d = bl.ssrf_auto_diagnostics(svc, OID, preset_getter=lambda s, o: None,
                                 mode_getter=lambda o: ("native", "t"))
    assert d["plan_reason"] == bl.CSRF_PLAN_NO_SYNTHESIS and d["ssrf_form_skips"] == []
    assert _repo(tmp_path).list_autossrf_triggers(OID) == []          # wrote nothing
    monkeypatch.setattr(bl, "synthesized_overview", lambda s, o: {
        "available": True, "synthesizer_version": sc.SYNTHESIZER_VERSION, "verify": True,
        "replay": True, "tiers": {sc.TIER_SSRF: {"dropped": []}}})
    view = _view(DVNA_FORMS)
    rec = sp.synthesize(view)

    class _SR:
        def latest(self, oid):
            return (view, rec)
    monkeypatch.setattr(bl, "_sdps_repo", lambda db: _SR())
    d = bl.ssrf_auto_diagnostics(svc, OID, preset_getter=lambda s, o: None,
                                 mode_getter=lambda o: ("native", "t"))
    assert d["plan_reason"] == bl.CSRF_PLAN_NO_SYNTH_PACK
    assert {x["reason"] for x in d["ssrf_form_skips"]} == {sp.SSRF_SKIP_MULTI_EDITABLE,
                                                           sp.SSRF_SKIP_NOT_PREFILLED}


def test_d4_panel_renders_ssrf_diag():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    js = open(os.path.join(root, "pentest_web", "bac.js"), encoding="utf-8").read()
    html = open(os.path.join(root, "pentest_web", "bac.html"), encoding="utf-8").read()
    assert "SSRF_PLAN_REASON" in js and "ssrf_form_skips" in js and "res.body.auto_diag" in js
    assert "saat ini Juice" not in js
    # D5: explicit "checked, nothing found" verdict — only when the server really evaluated it
    # (ledger NO_PACK row) against a valid, current synthesis with no eligible sink.
    assert "Sudah dilakukan pengecekan dan tidak ditemukan celah SSRF." in js
    assert 'auto.no_pack && diag && diag.plan_reason === "NO_PRESET_AND_NO_SYNTH_PACK"' in js
    assert "dicek · tidak ditemukan celah" in js
    assert "bac.js?v=ssrf-diag-2" in html
