"""FI-0 acceptance — path-traversal fuzz oracle is a CONTENT-CANARY, never marker reflection.

docs/BAC_FILE_INCLUSION_PROPOSAL.md §3 P1: with ``display_errors=On`` a PHP include sink
echoes the failed path (``include(../../../aptsfuzz-x): Failed to open stream``), so a
``body.contains(marker)`` predicate CONFIRMED a "path traversal" without any file being read.
Corpus v2 targets a fixed public file and confirms only on that file's content signature,
which must never occur in the request.

Proves:
  * every path-traversal candidate's signature is absent from its payload and the marker is
    not sent;
  * a body that only reflects the request (PHP warning, echoed URL) is never CONFIRMED —
    planner level AND end-to-end through the CONTROLLED_FUZZING gateway;
  * real file content (passwd / win.ini) is CONFIRMED for the matching candidate only;
  * a corpus whose signature leaks into the payload is refused (CorpusInvariantError);
  * marker-reflection families render byte-identically to corpus v1;
  * the corpus version was bumped and the fingerprint is sensitive to the oracle data.
No real network I/O.
"""
from __future__ import annotations

import copy

import pytest

from pentest_subsystem import active_exploitation_execution as ae
from pentest_subsystem import fuzz_corpus
from pentest_subsystem.active_exploit_contract import sha256_hex
from pentest_subsystem.approval_broker import ApprovalError
from pentest_subsystem.cae_success_oracle import CONFIRMED, SuccessOracle, parse_predicate
from pentest_subsystem.fuzzing_payload_engine import build_campaign_plan

_FAMILY = "path-traversal"
_MARKER = "aptsfuzz-0123456789ab"
_POINT = {"route_template": "/dvwa/vulnerabilities/fi/", "param": "page"}
_TARGET = {"target_type": "URL", "target_value": "http://127.0.0.1:80"}

_PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
_WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"


def _php_warning(path: str) -> str:
    # Exact shape printed by PHP 8 (html_errors=On) for a failed include — verified on the LAB.
    return (f"<br />\n<b>Warning</b>:  include({path}): Failed to open stream: No such file or "
            f"directory in <b>C:\\xampp\\htdocs\\dvwa\\vulnerabilities\\fi\\index.php</b> on line "
            f"<b>36</b><br />\n<br />\n<b>Warning</b>:  include(): Failed opening '{path}' for "
            f"inclusion (include_path='.;C:\\xampp\\php\\PEAR') in <b>...</b><br />\n")


def _signature(cand):
    ast = parse_predicate(cand["success_predicate"])
    assert ast["op"] == "contains" and ast["path"] == "body"
    return ast["value"]


def test_FI0_ACCEPTANCE_corpus_version_bumped():
    assert fuzz_corpus.FUZZ_CORPUS_VERSION == "apts-fuzz-corpus-v2"
    assert fuzz_corpus.FAMILY_CORPUS[_FAMILY]["oracle"] == fuzz_corpus.ORACLE_CONTENT_CANARY


def test_FI0_ACCEPTANCE_signature_never_in_payload_and_marker_not_sent():
    cands = fuzz_corpus.rendered_candidates(_FAMILY, _MARKER)
    spec = fuzz_corpus.FAMILY_CORPUS[_FAMILY]
    assert len(cands) == len(spec["seeds"]) * len(spec["mutations"]) * len(spec["canaries"])
    assert len({c["payload_id"] for c in cands}) == len(cands)
    for c in cands:
        sig = _signature(c)
        assert sig.lower() not in c["rendered_payload"].lower()
        assert _MARKER not in c["rendered_payload"]
        assert c["rendered_payload"].endswith(c["canary_target"])
        assert c["oracle"] == fuzz_corpus.ORACLE_CONTENT_CANARY


def test_FI0_ACCEPTANCE_reflection_only_body_is_never_confirmed():
    oracle = SuccessOracle()
    for c in fuzz_corpus.rendered_candidates(_FAMILY, _MARKER):
        payload = c["rendered_payload"]
        for body in (_php_warning(payload), payload, f"...{_MARKER}...{payload}...",
                     _php_warning(payload + _MARKER)):
            ctx = {"status_code": 200, "response": {"status_code": 200, "body": body}}
            assert oracle.evaluate(c["success_predicate"], ctx)["verdict"] != CONFIRMED, (payload, body)


def test_FI0_ACCEPTANCE_file_content_confirms_matching_canary_only():
    oracle = SuccessOracle()
    contents = {"etc/passwd": _PASSWD, "windows/win.ini": _WIN_INI}
    for c in fuzz_corpus.rendered_candidates(_FAMILY, _MARKER):
        for target, content in contents.items():
            ctx = {"status_code": 200, "response": {"status_code": 200, "body": "<pre>" + content + "</pre>"}}
            verdict = oracle.evaluate(c["success_predicate"], ctx)["verdict"]
            assert (verdict == CONFIRMED) == (c["canary_target"] == target)


def test_FI0_ACCEPTANCE_signature_leaking_into_payload_is_refused(monkeypatch):
    bad = copy.deepcopy(fuzz_corpus.FAMILY_CORPUS)
    bad[_FAMILY]["canaries"] = [{"target": "etc/passwd", "signature": "etc/passwd"}]
    monkeypatch.setattr(fuzz_corpus, "FAMILY_CORPUS", bad)
    with pytest.raises(fuzz_corpus.CorpusInvariantError):
        fuzz_corpus.rendered_candidates(_FAMILY, _MARKER)
    with pytest.raises(ValueError):
        build_campaign_plan(_POINT, _FAMILY, {"max_payloads": 4, "max_requests": 20})


def test_FI0_ACCEPTANCE_unknown_oracle_is_refused(monkeypatch):
    bad = copy.deepcopy(fuzz_corpus.FAMILY_CORPUS)
    bad[_FAMILY]["oracle"] = "free_text"
    monkeypatch.setattr(fuzz_corpus, "FAMILY_CORPUS", bad)
    with pytest.raises(fuzz_corpus.CorpusInvariantError):
        fuzz_corpus.rendered_candidates(_FAMILY, _MARKER)


@pytest.mark.parametrize("family", ["reflected-injection", "sql-injection"])
def test_FI0_ACCEPTANCE_marker_families_render_like_v1(family):
    spec = fuzz_corpus.FAMILY_CORPUS[family]
    assert "oracle" not in spec and "canaries" not in spec
    expected = []
    for si, seed in enumerate(spec["seeds"]):
        for mi, rule in enumerate(spec["mutations"]):
            expected.append({
                "payload_id": "fzp-" + sha256_hex([family, seed, rule, _MARKER])[:16],
                "rendered_payload": fuzz_corpus.mutator(rule)(seed) + _MARKER,
                "mutations": [rule], "vector": seed, "marker": _MARKER,
                "success_predicate": f"body.contains('{_MARKER}')",
                "non_destructive": True, "priority": round(1.0 - 0.1 * mi - 0.01 * si, 6),
            })
    assert fuzz_corpus.rendered_candidates(family, _MARKER) == expected


def test_FI0_ACCEPTANCE_fingerprint_sensitive_to_oracle(monkeypatch):
    base = fuzz_corpus.corpus_fingerprint()
    stripped = copy.deepcopy(fuzz_corpus.FAMILY_CORPUS)
    stripped[_FAMILY].pop("oracle")
    monkeypatch.setattr(fuzz_corpus, "FAMILY_CORPUS", stripped)
    assert fuzz_corpus.corpus_fingerprint() != base


# ---- end-to-end through the CONTROLLED_FUZZING gateway (fake transport, no I/O) ---------------

class _Approval:
    def __init__(self):
        self.valid = {"good-token"}

    def validate_and_consume(self, token, *, action_class, primitive_id, target):
        if token not in self.valid:
            raise ApprovalError("spent")
        self.valid.discard(token)
        return {"approver": "approver-1"}


def _gw(transport):
    roe = {
        "active_exploitation_allowed": True,
        "allowed_action_classes": [ae.ACTION_CLASS_FUZZING, ae.ACTION_CLASS_ACTIVE_EXPLOITATION],
        "allowed_http_methods": ["GET", "POST"],
        "payload_catalog_allowlist": [_FAMILY],
        "human_approval_required_for": [ae.ACTION_CLASS_FUZZING],
        "target_allowlist": ["127.0.0.1:80"],
        "environment": "LAB",
        "blast_radius": {"max_mutations": 5, "max_requests": 50, "max_duration_s": 900, "max_payloads": 16},
    }
    return ae.ActiveExploitationGateway(roe, transport=transport, oracle_fetcher=lambda: {"data": []},
                                        approval_broker=_Approval(), success_oracle=SuccessOracle())


def _run(body_for):
    calls = []

    def transport(d):
        calls.append(d["url"])
        return {"status_code": 200, "body": body_for(d["url"])}

    plan = build_campaign_plan(_POINT, _FAMILY, {"max_payloads": 16, "max_requests": 50})
    run = _gw(transport).run_fuzzing_campaign("o", _TARGET, plan, approval_token="good-token")
    return run, calls


def test_FI0_ACCEPTANCE_gateway_warning_echo_confirms_nothing():
    # The LAB failure mode: the sink echoes whatever was requested in a PHP warning.
    run, calls = _run(lambda url: _php_warning(url) + url)
    assert run["outcome"] == "COMPLETED" and len(calls) == run["payloads_sent"] > 0
    assert not run["confirmed_injection_points"]
    assert all(p["injection_point_confirmed"] is False for p in run["payloads"])
    assert ae.verify_ae_fuzz_run(run)


def test_FI0_ACCEPTANCE_gateway_confirms_on_real_file_content():
    # Positive control: a sink that actually serves C:\Windows\win.ini for the win.ini canary.
    run, _ = _run(lambda url: _WIN_INI if "win.ini" in url else _php_warning(url))
    assert run["confirmed_injection_points"]
    confirmed = [p for p in run["payloads"] if p["injection_point_confirmed"]]
    plan = build_campaign_plan(_POINT, _FAMILY, {"max_payloads": 16, "max_requests": 50})
    by_id = {c["payload_id"]: c for c in plan["candidates"]}
    assert confirmed and all("win.ini" in by_id[p["payload_id"]]["rendered_payload"] for p in confirmed)
    assert ae.verify_ae_fuzz_run(run)
