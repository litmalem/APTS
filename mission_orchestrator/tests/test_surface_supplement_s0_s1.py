"""Stage 5.3-S — sealed Surface Supplement (design docs/RANCANGAN_CELAH_PERMUKAAN_SEED_CWE.md S0–S1).

Acceptance gate: STAGE_5_3_SURFACE_SUPPLEMENT_ACCEPTANCE
  * S0 normalization is pure + deterministic: invalid entries dropped, duplicates
    merged, path_parameterized from syntax, state_changing from method, nothing absent
    inferred (no anti_csrf_token / reflected / differential keys ever emitted);
  * record is sealed (boundary_contract), deterministic id, projection-only; any tamper
    or non-normalized element -> verify False;
  * repository is append-only, refuses unsealed records, drops tampered rows on read,
    binds to the exact orchestration + enumeration run;
  * service builds ONLY when the full lineage holds (own seals, mission, target,
    WPT-enum observation names the run + request sha, discovery source hash ==
    sha256(enum observation)); any broken link -> None (fail-closed, nothing stored).
"""
from __future__ import annotations

import copy
import json
import sqlite3

import pytest

from execution_subsystem.wpt_intake_repository import _seal_result, _verify_result
from pentest_subsystem import surface_supplement_contract as sc
from pentest_subsystem import surface_supplement_service as ss
from pentest_subsystem.boundary_contract import sha256_hex
from pentest_subsystem.surface_supplement_repository import (SurfaceSupplementRepository,
                                                              surface_supplement_sidecar_path_for)

STAGE_5_3_SURFACE_SUPPLEMENT_ACCEPTANCE = "STAGE_5_3_SURFACE_SUPPLEMENT_ACCEPTANCE"
MID, OID, EID = "mission-gmo-s", "paorch-s", "enumrun-s"
REQ_SHA, OUT_SHA = "1" * 64, "2" * 64
TARGET = "http://127.0.0.1:3000"

RAW = [
    {"path": "/rest/basket/:param", "methods": ["GET"], "parameters": ["param"],
     "object_reference_candidate": False, "verification": "UNVERIFIED_PARAMETERIZED"},
    {"path": "/rest/basket/:param/checkout", "methods": ["post"], "parameters": ["param"],
     "object_reference_candidate": False, "verification": "UNVERIFIED_PARAMETERIZED"},
    {"path": "/api/Users/{id}", "methods": ["GET"], "parameters": ["id"],
     "object_reference_candidate": True, "verification": "INCONCLUSIVE"},
    {"path": "/rest/deluxe-membership", "methods": ["GET"], "parameters": [],
     "object_reference_candidate": False, "verification": "INCONCLUSIVE"},
    {"path": "/rest/deluxe-membership", "methods": ["POST"], "parameters": [],
     "object_reference_candidate": False, "verification": "INCONCLUSIVE"},
    {"path": "/../etc", "methods": ["GET"]},              # traversal -> dropped
    {"path": "relative", "methods": ["GET"]},             # not absolute -> dropped
    {"path": "/x", "methods": ["TRACE"]},                 # no allowed method -> dropped
    "junk",
]


# --- S0 -------------------------------------------------------------------------
def test_s0_normalization_pure_and_honest():
    out = sc.normalize_server_endpoints(RAW)
    assert out == sc.normalize_server_endpoints(list(reversed(RAW)))  # order-independent
    assert [e["endpoint"] for e in out] == sorted(e["endpoint"] for e in out)
    by = {e["endpoint"]: e for e in out}
    assert set(by) == {"/rest/basket/:param", "/rest/basket/:param/checkout",
                       "/api/Users/{id}", "/rest/deluxe-membership"}
    assert by["/rest/basket/:param"]["path_parameterized"] and not by["/rest/basket/:param"]["state_changing"]
    assert by["/rest/basket/:param/checkout"]["state_changing"] and by["/rest/basket/:param/checkout"]["methods"] == ["POST"]
    assert by["/api/Users/{id}"]["path_parameterized"] and by["/api/Users/{id}"]["object_reference_candidate"]
    assert by["/rest/deluxe-membership"]["methods"] == ["GET", "POST"] and by["/rest/deluxe-membership"]["state_changing"]
    assert not by["/rest/deluxe-membership"]["path_parameterized"]
    for el in out:  # never infers active-evidence features
        assert set(el) == set(sc.ELEMENT_KEYS)
        assert not {"anti_csrf_token", "reflected", "error_or_differential", "principal_differential"} & set(el)


# --- S1 contract ----------------------------------------------------------------------
def _sources():
    return [{"intake_id": "wptreq-disc2-b", "round": 2, "record_sha256": "4" * 64, "discovery_context_sha256": "5" * 64},
            {"intake_id": "wptreq-disc1-a", "round": 1, "record_sha256": "3" * 64, "discovery_context_sha256": "5" * 64}]


def _rec(**over):
    kw = dict(mission_id=MID, orchestration_id=OID, enumeration_run_id=EID,
              enumeration_request_sha256=REQ_SHA, output_sha256=OUT_SHA,
              enumeration_result_sha256="6" * 64, target=TARGET,
              sources=_sources(), elements=sc.normalize_server_endpoints(RAW))
    kw.update(over)
    return sc.build_supplement(**kw)


class TestContract:
    def test_deterministic_sealed_projection_only(self):
        a, b = _rec(), _rec(sources=list(reversed(_sources())))
        assert a == b and sc.verify_supplement(a)
        assert a["supplement_id"].startswith("surfsup-") and a["integrity"]["hash_domain"] == sc.HASH_DOMAIN
        assert [s["round"] for s in a["sources"]] == [1, 2]
        assert a["semantics"]["authorization_minted"] is False and a["semantics"]["target_io_performed"] is False
        assert a["semantics"]["influences_authorization"] is False

    def test_binding_change_changes_id(self):
        assert _rec()["supplement_id"] != _rec(output_sha256="7" * 64)["supplement_id"]
        assert _rec()["supplement_id"] != _rec(elements=sc.normalize_server_endpoints(RAW[:1]))["supplement_id"]

    @pytest.mark.parametrize("mutate", [
        lambda r: r["elements"][0].__setitem__("state_changing", True),
        lambda r: r["elements"][0].__setitem__("anti_csrf_token", False),
        lambda r: r["parent_reference"].__setitem__("enumeration_run_id", "enumrun-other"),
        lambda r: r["semantics"].__setitem__("authorization_minted", True),
        lambda r: r.__setitem__("element_count", 99),
        lambda r: r["sources"].pop(),
    ])
    def test_tamper_rejected(self, mutate):
        r = _rec()
        mutate(r)
        assert not sc.verify_supplement(r)

    def test_refusals(self):
        with pytest.raises(ValueError):
            _rec(elements=[])
        with pytest.raises(ValueError):
            _rec(sources=[])
        with pytest.raises(ValueError):
            _rec(output_sha256="nothex")
        bad = sc.normalize_server_endpoints(RAW)
        bad[0] = dict(bad[0], methods=["post"])  # not normalized
        with pytest.raises(ValueError):
            _rec(elements=bad)
        dup = _sources()
        dup[1] = dict(dup[1], intake_id=dup[0]["intake_id"])
        with pytest.raises(ValueError):
            _rec(sources=dup)


# --- S1 repository --------------------------------------------------------------------
class TestRepository:
    def test_append_only_bound_and_tamper_dropped(self, tmp_path):
        repo = SurfaceSupplementRepository(tmp_path / "sup.db")
        r = _rec()
        assert repo.save(r) is True and repo.save(r) is False
        assert repo.latest(OID, EID) == r and repo.get(r["supplement_id"]) == r
        assert repo.latest(OID, "enumrun-other") is None and repo.latest("paorch-x", EID) is None
        forged = copy.deepcopy(r)
        forged["elements"][0]["state_changing"] = True
        with pytest.raises(ValueError):
            repo.save(forged)
        conn = sqlite3.connect(tmp_path / "sup.db")
        conn.execute("UPDATE surface_supplements SET record_json=?", (json.dumps(forged),))
        conn.commit()
        conn.close()
        assert repo.latest(OID, EID) is None and repo.get(r["supplement_id"]) is None

    def test_sidecar_path(self, tmp_path):
        assert surface_supplement_sidecar_path_for(tmp_path / "pentest_subsystem.db").name == \
            "pentest_subsystem_surface_supplement.db"


# --- S1 service (lineage, fail-closed) -------------------------------------------------
def _enum_obs():
    return {"schema_version": "web-technology-observation-v5", "target": TARGET,
            "enumeration_context": {"enumeration_run_id": EID, "enumeration_request_sha256": REQ_SHA}}


def _wpt(intake, profile, obs, *, mission=MID, target=TARGET, status="SUCCEEDED"):
    return _seal_result({"intake_id": intake, "mission_id": mission, "profile_id": profile, "target": target,
                         "result": {"status": status, "observation": obs}})


def _disc(intake, rnd, enum_obs, endpoints, **kw):
    obs = {"schema_version": sc.SOURCE_SCHEMA, "round": rnd, "target": TARGET,
           "source_enumeration_result_sha256": sha256_hex(enum_obs),
           "discovery_context_sha256": "9" * 64, "server_endpoints": endpoints}
    return _wpt(intake, ss.DISCOVERY_PROFILE_ID, obs, **kw)


def _store(records):
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE wpt_stage6_results (record_json TEXT, stored_at TEXT)")
    for i, rec in enumerate(records):
        conn.execute("INSERT INTO wpt_stage6_results VALUES (?, ?)", (json.dumps(rec), f"2026-12-31T00:00:{i:02d}Z"))
    return conn


def _run():
    return {"mission_id": MID, "orchestration_id": OID, "enumeration_run_id": EID, "request_sha256": REQ_SHA,
            "output": {"integrity": {"canonical_sha256": OUT_SHA}},
            "request": {"boundary": {"scope": {"targets": [{"target_value": TARGET + "/"}]}}}}


def _good():
    eo = _enum_obs()
    return [_wpt("wptreq-enum-1", "wpt.bounded-enumeration.v1", eo),
            _disc("wptreq-disc1-1", 1, eo, RAW[:3]), _disc("wptreq-disc2-1", 2, eo, RAW[2:5])]


def _build(records, **kw):
    return ss.build_for_run(_run(), connection=_store(records), verify=_verify_result, **kw)


def test_service_builds_on_full_lineage():
    rec = _build(_good())
    assert rec is not None and sc.verify_supplement(rec)
    assert [s["intake_id"] for s in rec["sources"]] == ["wptreq-disc1-1", "wptreq-disc2-1"]
    assert rec["parent_reference"]["enumeration_result_sha256"] == sha256_hex(_enum_obs())
    assert rec["elements"] == sc.normalize_server_endpoints(RAW[:5])
    assert _build(_good()) == rec  # deterministic


@pytest.mark.parametrize("breaker", [
    lambda recs: recs[0].__setitem__("mission_id", "mission-other"),               # seal broken + mission
    lambda recs: recs.__setitem__(0, _wpt("wptreq-enum-1", "wpt.bounded-enumeration.v1",
                                          dict(_enum_obs(), enumeration_context={"enumeration_run_id": "enumrun-x",
                                                                                 "enumeration_request_sha256": REQ_SHA}))),
    lambda recs: recs.__setitem__(0, _wpt("wptreq-enum-1", "wpt.bounded-enumeration.v1",
                                          dict(_enum_obs(), enumeration_context={"enumeration_run_id": EID,
                                                                                 "enumeration_request_sha256": "8" * 64}))),
    lambda recs: recs.__setitem__(0, _wpt("wptreq-enum-1", "wpt.bounded-enumeration.v1", _enum_obs(), status="FAILED")),
    lambda recs: recs.pop(0),                                                        # no enum link
])
def test_service_fails_closed_on_broken_enum_link(breaker):
    recs = _good()
    breaker(recs)
    assert _build(recs) is None


def test_service_ignores_foreign_or_unlinked_discovery():
    eo = _enum_obs()
    other = dict(eo, extra=1)  # different enum observation -> different source hash
    recs = [_wpt("wptreq-enum-1", "wpt.bounded-enumeration.v1", eo),
            _disc("wptreq-disc1-x", 1, other, RAW[:3]),
            _disc("wptreq-disc1-m", 1, eo, RAW[:3], mission="mission-other"),
            _disc("wptreq-disc1-t", 1, eo, RAW[:3], target="http://127.0.0.1:4000")]
    assert _build(recs) is None
    tampered = _good()
    tampered[1]["result"]["observation"]["server_endpoints"].append({"path": "/evil", "methods": ["POST"]})
    rec = _build(tampered)  # tampered disc1 dropped by its own seal; disc2 alone remains
    assert rec is not None and [s["intake_id"] for s in rec["sources"]] == ["wptreq-disc2-1"]
    assert "/evil" not in {e["endpoint"] for e in rec["elements"]}


def test_service_ambiguous_enum_lineage_fails_closed():
    eo = _enum_obs()
    recs = _good() + [_wpt("wptreq-enum-2", "wpt.bounded-enumeration.v1", dict(eo, extra=2))]
    assert _build(recs) is None


def test_ensure_persists_idempotently_and_is_non_fatal(tmp_path, monkeypatch):
    class _Repo:
        sqlite_path = str(tmp_path / "pentest_subsystem.db")

    class _P:
        repository = _Repo()

    kw = {"connection": _store(_good()), "verify": _verify_result}
    rec = ss.ensure_for_run(_P(), _run(), **kw)
    rec2 = ss.ensure_for_run(_P(), _run(), connection=_store(_good()), verify=_verify_result)
    assert rec == rec2
    repo = SurfaceSupplementRepository(surface_supplement_sidecar_path_for(_Repo.sqlite_path))
    assert repo.latest(OID, EID) == rec
    monkeypatch.setattr(SurfaceSupplementRepository, "save",
                        lambda self, r: (_ for _ in ()).throw(OSError("disk")))
    assert ss.ensure_for_run(_P(), _run(), connection=_store(_good()), verify=_verify_result) is None
