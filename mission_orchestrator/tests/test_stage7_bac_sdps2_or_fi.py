"""SDPS-2 acceptance — gen-or + gen-fi, persistensi surface view & wiring (target-agnostic lane).

Rancangan: docs/RANCANGAN_BAC_LANE_TARGET_AGNOSTIC.md §4.5, §4.6, §5, §7 (SDPS-2).

  * gen-or: param GET dari crawl, skor R0 (nama / baseline URL-ish / Location yang memantulkan
    nilai). Di bawah R0_MIN_SCORE -> tidak ada pack. Pack lolos kontrak OR asli.
  * gen-fi: param include-like / baseline file-like; param redirect diserahkan ke gen-or kecuali
    nilainya file-like; kanari /robots.txt hanya bila crawl sendiri mengambilnya. Lolos kontrak FI.
  * repository sidecar append-only: view + synthesis ter-seal, synthesis wajib terikat view.
  * gateway READ: ``surface_sink`` menerima view ter-seal dari crawl in-memory (target nyata
    loopback mirip DVNA) -> synthesis menghasilkan pack OR + FI.
  * lane: fi_auto_plan / request_fi / request_redirect memakai pack sintetis HANYA bila tidak
    ada preset; DVWA tetap memakai paket level (byte-identik). L3 per pack tetap dicetak.
"""
from __future__ import annotations

import copy
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pytest

import test_stage7_bac_gateway_read as gr
from pentest_subsystem import active_exploitation_execution as ae
from pentest_subsystem import bac_lane_service as bl
from pentest_subsystem import bac_surface_pack_synthesis as sdps
from pentest_subsystem import bac_surface_synthesis_contract as c
from pentest_subsystem import fi_probe_contract as fc
from pentest_subsystem import fi_target_packs as ftp
from pentest_subsystem import redirect_probe_contract as oc
from pentest_subsystem.approval_broker import ApprovalBroker
from pentest_subsystem.authz_credential_vault import InMemoryVault
from pentest_subsystem.authz_identity_provider import IdentityProvider, PUBLIC_SESSION_REF
from pentest_subsystem.authz_matrix_repository import AuthzMatrixRepository
from pentest_subsystem.authz_transport import RawLoopbackTransport
from pentest_subsystem.bac_surface_synthesis_repository import (
    SurfaceSynthesisRepository, surface_synthesis_sidecar_path_for)
from pentest_subsystem.cae_success_oracle import SuccessOracle

STAGE_7_BAC_SDPS_2_ACCEPTANCE = "apts-stage7-bac-sdps-2-or-fi-acceptance-v1"

O = "http://127.0.0.1:9091"
OID = "paorch-" + "5" * 48


def _page(path, status=200, location=None):
    return {"method": "GET", "url": O + path, "status": status, "location": location,
            "content_type": "text/html", "is_form": False}


def _crawls(*, robots=False):
    a = [_page("/", 302, "/learn"), _page("/learn"),
         _page("/app/redirect?url=/learn", 302, "/learn"),       # reflected -> R0 1.0
         _page("/app/search?q=widgets"),                          # nothing
         _page("/app/next?next=home"),                            # name only -> R0 0.5
         _page("/app/show?page=about.html"),                      # FI name + value
         _page("/app/doc?file=report"),                           # FI name only
         _page("/app/dl?name=a/b.txt"),                           # FI value only
         _page("/app/go?url=docs/x.txt", 302, "/docs/x.txt"),     # redirect name: FI skipped
         _page("/app/tok?page=x.php&user_token=SECRET")]
    if robots:
        a.append(_page("/robots.txt"))
    return {"ident-a": {"requests": a},
            PUBLIC_SESSION_REF: {"requests": [_page("/", 302, "/login"),
                                              _page("/app/redirect?url=/learn", 302, "/learn")]}}


def _view(**kw):
    return sdps.build_surface_view(O, _crawls(**kw))


def _by(tier, rec):
    return {(p["pack"]["sink"]["path"], p["pack"]["sink"]["param"]): p
            for p in rec["tiers"][tier]["packs"]}


# --------------------------------------------------------------------------- gen-or
def test_gen_or_scores_and_contract():
    rec = sdps.synthesize(_view())
    got = _by(c.TIER_OR, rec)
    assert ("/app/redirect", "url") in got and got[("/app/redirect", "url")]["score"] == 100
    assert "OBSERVED_REDIRECT_SINK" in got[("/app/redirect", "url")]["basis"]["reason"]
    assert ("/app/next", "next") in got and got[("/app/next", "next")]["score"] == 50
    assert ("/app/search", "q") not in got
    pack = got[("/app/redirect", "url")]["pack"]
    assert pack == oc.normalize_pack(pack)                  # already contract-normalized
    assert pack["requires_identity"] is False               # public reached it
    assert got[("/app/next", "next")]["pack"]["requires_identity"] is True
    assert all(p["pack_source"] == c.PACK_SOURCE_SYNTHESIZED for p in got.values())
    order = [p["score"] for p in rec["tiers"][c.TIER_OR]["packs"]]
    assert order == sorted(order, reverse=True) and len(order) <= c.TIER_CAPS[c.TIER_OR]


# --------------------------------------------------------------------------- gen-fi
def test_gen_fi_selection_and_contract():
    rec = sdps.synthesize(_view())
    got = _by(c.TIER_FI, rec)
    assert set(got) <= {("/app/show", "page"), ("/app/doc", "file"), ("/app/dl", "name"),
                        ("/app/tok", "page")}
    assert got[("/app/show", "page")]["score"] == 100
    assert ("/app/go", "url") not in got                    # redirect name -> gen-or territory
    assert len(got) == c.TIER_CAPS[c.TIER_FI]               # 4 candidates, cap 3
    dropped = {d["reason"] for d in rec["tiers"][c.TIER_FI]["dropped"]}
    assert dropped == {c.DROP_OVER_CAP}
    pack = got[("/app/show", "page")]["pack"]
    assert pack == fc.normalize_pack(pack)
    assert pack["axis"] == {} and pack["cookie_overlay"] == {}
    assert pack["canaries"]["static_paths"] == [] and pack["canaries"]["self_source"] is True
    assert pack["sink"]["script_name"] == "index.php"
    assert "SECRET" not in sdps.canonical_json(rec)


def test_gen_fi_robots_canary_only_when_crawled():
    got = _by(c.TIER_FI, sdps.synthesize(_view(robots=True)))
    assert all(p["pack"]["canaries"]["static_paths"] == ["/robots.txt"] for p in got.values())


def test_or_fi_deterministic_replay_and_version_in_ids():
    v = _view()
    a, b = sdps.synthesize(v), sdps.synthesize(copy.deepcopy(v))
    assert sdps.canonical_json(a) == sdps.canonical_json(b) and sdps.replay(v, a)
    assert c.SYNTHESIZER_VERSION == "sdps-v6"
    assert all(e["pack_id"] == c.synth_pack_id(e["tier"], O, e["pack"]["sink"]["path"],
                                                e["pack"]["sink"]["param"])
               for t in (c.TIER_OR, c.TIER_FI) for e in a["tiers"][t]["packs"])
    for t in (c.TIER_CSRF, c.TIER_SSRF, c.TIER_WRITE):    # SDPS-3/4 not active yet
        assert a["tiers"][t]["packs"] == []


# --------------------------------------------------------------------------- repository
def test_repository_append_only_and_chain(tmp_path):
    repo = SurfaceSynthesisRepository(tmp_path / "x_bac_sdps.db")
    v = _view()
    rec = sdps.synthesize(v)
    with pytest.raises(ValueError):                        # view not stored yet
        repo.save_synthesis(rec, orchestration_id=OID)
    assert repo.save_view(v, orchestration_id=OID) is True
    assert repo.save_view(v, orchestration_id=OID) is False          # idempotent
    assert repo.save_synthesis(rec, orchestration_id=OID) is True
    view2, rec2 = repo.latest(OID)
    assert view2 == v and rec2 == rec
    bad = copy.deepcopy(v)
    bad["target_origin"] = "http://127.0.0.1:1"
    with pytest.raises(ValueError):
        repo.save_view(bad, orchestration_id=OID)
    tampered = copy.deepcopy(rec)
    tampered["tiers"][c.TIER_OR]["packs"][0]["score"] = 1
    with pytest.raises(ValueError):
        repo.save_synthesis(tampered, orchestration_id=OID)
    assert repo.latest("paorch-none") is None
    assert surface_synthesis_sidecar_path_for(tmp_path / "pentest_subsystem.db").name == \
        "pentest_subsystem_bac_sdps.db"


# --------------------------------------------------------------------------- gateway sink
_SESS = {"SESS-A-SDPS2": "alice", "SESS-B-SDPS2": "bob"}


class _App(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _who(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                if k == "sess":
                    return _SESS.get(v)
        return None

    def _send(self, code, body=b"", ctype="text/html", location=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        if location:
            self.send_header("Location", location)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if p == "/":
            return self._send(302, b"Found.", "text/plain", "/learn" if self._who() else "/login")
        if self._who() is None:
            return self._send(302, b"Found.", "text/plain", "/login")
        if p == "/learn":
            return self._send(200, b'<html><a href="/app/redirect?url=/learn">r</a>'
                                   b'<a href="/app/show?page=about.html">s</a></html>')
        if p.startswith("/app/redirect"):
            return self._send(302, b"Found.", "text/plain", "/learn")
        if p.startswith("/app/show"):
            return self._send(200, b"<html>about</html>")
        return self._send(404)


@pytest.fixture()
def app():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _App)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    yield f"http://127.0.0.1:{port}", port
    httpd.shutdown()


def test_gateway_sink_receives_sealed_view_and_synthesis_has_or_fi(app, tmp_path):
    origin, port = app
    vault, idents = InMemoryVault(), []
    for label, role, rank, cval in (("alice", "admin", 2, "SESS-A-SDPS2"),
                                     ("bob", "user", 1, "SESS-B-SDPS2")):
        rec, cval = gr._identity(origin, label, role, rank, cval)
        vault.put(rec["credential_ref"], {"session": {"carrier": "cookie", "name": "sess",
                                                      "value": cval}})
        idents.append(rec)
    broker = ApprovalBroker()
    gw = ae.ActiveExploitationGateway(gr._roe(port), transport=RawLoopbackTransport(),
                                      oracle_fetcher=lambda: {"data": []},
                                      approval_broker=broker, success_oracle=SuccessOracle())
    ids = {i["label"]: i["identity_id"] for i in idents}
    target = {"target_type": "URL", "target_value": origin}
    sunk = []
    gw.run_authz_matrix_campaign(
        "orch-sdps2", target, identities=idents,
        pairs=[(ids["alice"], ids["bob"]), (ids["alice"], PUBLIC_SESSION_REF)],
        provider=IdentityProvider(vault, RawLoopbackTransport()),
        approval_token=gr._token(broker, target),
        repository=AuthzMatrixRepository(tmp_path / "authz.sqlite3"),
        follow_redirects=True, surface_sink=sunk.append)
    assert len(sunk) == 1 and c.verify_surface_view(sunk[0])
    rec = sdps.synthesize(sunk[0])
    assert ("/app/redirect", "url") in _by(c.TIER_OR, rec)
    assert ("/app/show", "page") in _by(c.TIER_FI, rec)


def test_gateway_sink_failure_never_breaks_campaign(app, tmp_path):
    origin, port = app

    def boom(view):
        raise RuntimeError("store down")
    broker = ApprovalBroker()
    gw = ae.ActiveExploitationGateway(gr._roe(port), transport=RawLoopbackTransport(),
                                      oracle_fetcher=lambda: {"data": []},
                                      approval_broker=broker, success_oracle=SuccessOracle())
    rec, cval = gr._identity(origin, "alice", "admin", 2, "SESS-A-SDPS2")
    vault = InMemoryVault()
    vault.put(rec["credential_ref"], {"session": {"carrier": "cookie", "name": "sess",
                                                  "value": cval}})
    target = {"target_type": "URL", "target_value": origin}
    run = gw.run_authz_matrix_campaign(
        "orch-sdps2b", target, identities=[rec],
        pairs=[(rec["identity_id"], PUBLIC_SESSION_REF)],
        provider=IdentityProvider(vault, RawLoopbackTransport()),
        approval_token=gr._token(broker, target),
        repository=AuthzMatrixRepository(tmp_path / "authz.sqlite3"),
        follow_redirects=True, surface_sink=boom)
    assert run["outcome"] == "COMPLETED"


# --------------------------------------------------------------------------- lane wiring
class _Repo:
    def __init__(self, path):
        self.sqlite_path = str(path)


class _Service:
    def __init__(self, path):
        self.repository = _Repo(path)


@pytest.fixture()
def svc(tmp_path):
    s = _Service(tmp_path / "pentest_subsystem.db")
    bl._sdps_sink(s.repository.sqlite_path, OID)(_view())
    return s


@pytest.fixture(autouse=True)
def _clear():
    bl._INFLIGHT.clear()
    yield
    bl._INFLIGHT.clear()


def test_lane_sink_persists_and_synthesized_packs(svc):
    fi = bl.synthesized_packs(svc, OID, c.TIER_FI)
    assert [p["pack_id"] for p in fi] == [e["pack_id"] for e in
                                          sdps.synthesize(_view())["tiers"][c.TIER_FI]["packs"]]
    assert bl.synthesized_pack(svc, OID, c.TIER_OR, fi[0]["pack_id"]) is None
    assert bl.synthesized_packs(svc, "paorch-other", c.TIER_FI) == []


def test_fi_auto_plan_falls_back_to_synthesized_only_without_preset(svc):
    none = bl.fi_auto_plan(svc, OID, preset_getter=lambda s, o: None)
    assert none["applicable"] and none["preset_basis"] == "surface_synthesized"
    assert none["packs"] == [p["pack_id"] for p in bl.synthesized_packs(svc, OID, c.TIER_FI)]
    dvwa = bl.fi_auto_plan(svc, OID, preset_getter=lambda s, o: "dvwa")
    assert dvwa["packs"] == [p["pack_id"] for p in ftp.packs()]


def test_fi_auto_plan_not_applicable_without_synthesis(tmp_path):
    s = _Service(tmp_path / "pentest_subsystem.db")
    plan = bl.fi_auto_plan(s, OID, preset_getter=lambda s_, o: None)
    assert plan == {"preset": None, "preset_basis": plan["preset_basis"], "applicable": False,
                    "packs": []}


def _ident():
    return {"identity_id": "ident-a", "label": "a", "role_rank": 1, "target_origin": O,
            "state": "APPROVED"}


def _lane_patch(monkeypatch, preset=None):
    monkeypatch.setattr(bl, "write_tier_allowed",
                        lambda origin, **k: {"allowed": True, "reason": None})
    monkeypatch.setattr(bl, "identify_preset", lambda s, o, **k: preset)
    launched = []
    return launched, launched.append


def test_request_fi_sweep_uses_synthesized_packs_one_card_each(svc, monkeypatch):
    launched, launcher = _lane_patch(monkeypatch)
    out = bl.request_fi(svc, OID, identity_id="ident-a", sweep=True, launcher=launcher,
                        identities_getter=lambda: [_ident()])
    synth = [p["pack_id"] for p in bl.synthesized_packs(svc, OID, c.TIER_FI)]
    assert out["bac_lane"] == "AWAITING_L3_FI" and out["pack_ids"] == synth
    assert len(set(out["approval_ids"])) == len(synth) and len(launched) == 1


def test_request_fi_dvwa_preset_keeps_level_sweep(svc, monkeypatch):
    launched, launcher = _lane_patch(monkeypatch, preset="dvwa")
    out = bl.request_fi(svc, OID, identity_id="ident-a", sweep=True, launcher=launcher,
                        identities_getter=lambda: [_ident()])
    assert out["pack_ids"] == [p["pack_id"] for p in ftp.packs()]


def test_request_fi_single_synthesized_pack_and_unknown(svc, monkeypatch):
    launched, launcher = _lane_patch(monkeypatch)
    pid = bl.synthesized_packs(svc, OID, c.TIER_FI)[0]["pack_id"]
    out = bl.request_fi(svc, OID, identity_id="ident-a", pack_id=pid, launcher=launcher,
                        identities_getter=lambda: [_ident()])
    assert out["pack_ids"] == [pid]
    bl._INFLIGHT.clear()
    bad = bl.request_fi(svc, OID, identity_id="ident-a", pack_id="gen-fi-000000000000",
                        launcher=launcher, identities_getter=lambda: [_ident()])
    assert bad["bac_lane"] == "FI_UNKNOWN_PACK"


def test_request_redirect_synthesized_sweep_and_single(svc, monkeypatch):
    launched, launcher = _lane_patch(monkeypatch)
    synth = [p["pack_id"] for p in bl.synthesized_packs(svc, OID, c.TIER_OR)]
    ident = _ident()
    out = bl.request_redirect(svc, OID, target_origin=O, sweep=True, identity_id="ident-a",
                              launcher=launcher, identities_getter=lambda: [ident])
    assert out["bac_lane"] == "AWAITING_L3_REDIRECT" and out["pack_ids"] == synth
    bl._INFLIGHT.clear()
    one = bl.request_redirect(svc, OID, target_origin=O, pack_id=synth[0], identity_id="ident-a",
                              launcher=launcher, identities_getter=lambda: [ident])
    assert one["pack_ids"] == [synth[0]]


def test_request_redirect_preset_app_keeps_level_sweep(svc, monkeypatch):
    launched, launcher = _lane_patch(monkeypatch, preset="dvwa")
    out = bl.request_redirect(svc, OID, target_origin=O, sweep=True, launcher=launcher)
    assert all(not c.is_synth_pack_id(p) for p in out["pack_ids"])
