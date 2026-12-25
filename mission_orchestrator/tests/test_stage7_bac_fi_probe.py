"""Stage 7 BAC Lane — File Inclusion probe (SCC-DR) acceptance, FI-A + FI-B (offline, no I/O).

docs/BAC_FILE_INCLUSION_PROPOSAL.md §7 gate A1–A11. The DVWA sink is simulated offline with
the EXACT per-level filters of ``vulnerabilities/fi/source/{low,medium,high,impossible}.php``
and PHP's include semantics on Windows (``display_errors=On``: a failed include echoes the
path). The driver below is a pure stand-in for the future gateway (FI-D): it only calls the
service functions in the documented order.
"""
from __future__ import annotations

import base64
import copy
import fnmatch
import json
import ntpath

import pytest

from pentest_subsystem import fi_probe_contract as fc
from pentest_subsystem import fi_probe_service as fs
from pentest_subsystem.fi_probe_repository import FiProbeRepository, fi_probe_sidecar_path_for

# ---------------------------------------------------------------------------
# DVWA simulator (pure)
# ---------------------------------------------------------------------------
_CWD = r"C:\xampp\htdocs\DVWA\vulnerabilities\fi"
_ROBOTS = "User-agent: *\nDisallow: /\n"
_WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
_INDEX_SRC = "<?php\n\ndefine( 'DVWA_WEB_PAGE_TO_ROOT', '../../' );\nrequire_once 'x';\n?>\n"
_FS = {
    r"c:\xampp\htdocs\dvwa\robots.txt": _ROBOTS,
    r"c:\windows\win.ini": _WIN_INI,
    r"c:\xampp\htdocs\dvwa\vulnerabilities\fi\index.php": _INDEX_SRC,
    r"c:\xampp\htdocs\dvwa\vulnerabilities\fi\file1.php": "<?php echo 'Hello file1'; ?>",
    r"c:\xampp\htdocs\dvwa\vulnerabilities\fi\include.php": "<?php echo 'menu'; ?>",
}
_PAGE = "<html><h1>Vulnerability: File Inclusion</h1>[file1.php] - [file2.php]</html>"
_PORT = 47123


class _Listener:
    """Stand-in for the gateway-owned loopback listener (serve_body on T1 paths only)."""
    def __init__(self):
        self.served: dict[str, bytes] = {}
        self.hits: list[str] = []

    def fetch(self, url: str):
        prefix = f"http://127.0.0.1:{_PORT}"
        if not url.startswith(prefix):
            return None
        path = url[len(prefix):]
        self.hits.append(path)
        body = self.served.get(path)
        return body.decode() if body is not None else None


def _warning(arg: str) -> str:
    return (f"<br />\n<b>Warning</b>:  include({arg}): Failed to open stream: No such file or "
            f"directory in <b>{_CWD}\\index.php</b> on line <b>36</b><br />\n<br />\n"
            f"<b>Warning</b>:  include(): Failed opening '{arg}' for inclusion "
            f"(include_path='.;C:\\xampp\\php\\PEAR') in <b>{_CWD}\\index.php</b> on line <b>36</b><br />\n")


def _read(path: str):
    if any(seg not in (".", "..") and set(seg) == {"."} for seg in path.replace("/", "\\").split("\\")):
        return None   # '....' components: treated as non-existent (conservative)
    full = ntpath.normpath(path if ntpath.isabs(path) or path[1:2] == ":" else ntpath.join(_CWD, path))
    return _FS.get(full.lower())


def _include(v: str, listener: _Listener) -> str:
    if v.startswith("php://filter/convert.base64-encode/resource="):
        content = _read(v.split("resource=", 1)[1])
        return _warning(v) if content is None else base64.b64encode(content.encode()).decode()
    if v.startswith("http://"):
        body = listener.fetch(v)
        return _warning(v) if body is None else body
    if v.startswith("file://"):
        p = v[len("file://"):]
        p = p[1:] if p[:1] == "/" and p[2:3] == ":" else p
        content = _read(p)
    elif "://" in v:
        content = None   # unknown wrapper (e.g. hthttp://tp://...)
    else:
        content = _read(v)
    if content is None:
        return _warning(v)
    return "Hello included" if content.startswith("<?php") else content


def _dvwa(level: str, listener: _Listener):
    def handler(value: str) -> dict:
        v = value
        if level == "medium":
            for s in ("http://", "https://"):
                v = v.replace(s, "")
            for s in ("../", "..\\"):
                v = v.replace(s, "")
        elif level == "high":
            if not fnmatch.fnmatchcase(v, "file*") and v != "include.php":
                return {"status_code": 200, "body": "ERROR: File not found!"}
        elif level == "impossible":
            if v not in ("include.php", "file1.php", "file2.php", "file3.php"):
                return {"status_code": 200, "body": "ERROR: File not found!"}
        return {"status_code": 200, "body": _include(v, listener) + _PAGE}
    return handler


def _pack(level: str, **over):
    p = {
        "pack_id": f"dvwa-fi-page-{level}",
        "title": f"DVWA File Inclusion (security={level})",
        "sink": {"path": "/dvwa/vulnerabilities/fi/", "method": "GET", "param": "page",
                 "baseline_value": "include.php", "script_name": "index.php"},
        "cookie_overlay": {"security": level},
        "canaries": {"static_paths": ["/dvwa/robots.txt"], "os_fixed": ["windows/win.ini", "etc/passwd"],
                     "self_source": True},
        "rfi": {"enabled": True, "callback_host": "127.0.0.1", "path_prefix": "/apts-fi/"},
        "axis": {"name": "security", "value": level, "reference": level == "impossible"},
        "budget": 40,
    }
    p.update(over)
    return p


def _drive(level: str, *, prior_docroot=None, handler=None, static_body=_ROBOTS, transport_fail=False,
           pack=None, listener=None):
    """Pure stand-in for the FI-D gateway flow (documented order in fi_probe_service)."""
    listener = listener or _Listener()
    send = handler or _dvwa(level, listener)
    pack = pack or _pack(level)
    rid = fc.run_id("orch-1", "http://127.0.0.1:80", pack["pack_id"], "ident-1", 0)
    sent = 0

    def go(value):
        nonlocal sent
        sent += 1
        return {"status_code": 0, "body": ""} if transport_fail else send(value)

    baseline = go(pack["sink"]["baseline_value"])
    f1 = go(fc.marker(rid))
    sent += 1   # static canary fetch over HTTP
    can = fs.static_canary("/dvwa/robots.txt", static_body)
    signal = fs.sink_signal(f1.get("body"), fc.marker(rid))
    docroot = fs.derive_docroot((signal or {}).get("script_path"), pack["sink"]["path"], "index.php")
    source = "F1_SINK_SIGNAL" if docroot else None
    if docroot is None and prior_docroot:
        docroot, source = prior_docroot, "AXIS_PRIOR_RUN"
    attempts = fs.plan_attempts(pack, run_id=rid, docroot=docroot, static_canaries=[can] if can else [],
                                rfi_endpoint={"host": "127.0.0.1", "port": _PORT})
    records = []
    for att in attempts:
        resp = ctl = None
        hit = chit = None
        if att["value"] is not None:
            body = fs.served_body(att)
            if body is not None:
                listener.served[att["canary_target"]] = body
            before = len(listener.hits)
            resp = go(att["value"])
            hit = att["canary_target"] in listener.hits[before:]
            mid = len(listener.hits)
            ctl = go(att["control_value"])
            chit = att["canary_target"] in listener.hits[mid:]
        res = fs.evaluate_attempt(att, resp, ctl, baseline=baseline, listener_hit=hit, control_hit=chit)
        records.append(fs.attempt_record(att, res, response=resp, control=ctl))
    run = fs.build_run_record(run_id=rid, orchestration_id="orch-1",
                              target={"target_value": "http://127.0.0.1:80/dvwa/vulnerabilities/fi/"},
                              pack=pack, identity_id="ident-1", signal=signal, docroot=docroot,
                              docroot_source=source, attempts=records, requests_performed=sent)
    return run


def _sweep():
    runs, docroot = {}, None
    for level in ("low", "medium", "high", "impossible"):
        runs[level] = _drive(level, prior_docroot=docroot)
        docroot = docroot or runs[level]["docroot"]
    return runs


def _confirmed(run):
    return {a["variant_id"] for a in run["attempts"] if a["verdict"] == fc.A_CONFIRMED}


# ---------------------------------------------------------------------------
# A11 — DVWA 4-level matrix
# ---------------------------------------------------------------------------
def test_FI_A11_dvwa_low_everything_confirmed():
    run = _sweep()["low"]
    assert run["classification"] == fc.CONFIRMED_RFI
    assert run["confirmed_kinds"] == [fc.CONFIRMED_RFI, fc.CONFIRMED_LFI, fc.CONFIRMED_SOURCE_DISCLOSURE]
    assert {fc.V_PLAIN_REL, fc.V_ABS_PATH, fc.V_FILE_SCHEME_ABS, fc.V_GLOB_PREFIX_DOTDOT,
            fc.V_PHP_FILTER_B64, fc.V_RFI_HTTP} <= _confirmed(run)
    assert run["docroot"] == {"flavor": "windows", "docroot": r"C:\xampp\htdocs"}
    assert run["docroot_source"] == "F1_SINK_SIGNAL"
    assert run["f1"]["signal"]["sink"] == "include"
    assert fc.verify_run(run)


def test_FI_A11_dvwa_medium_single_pass_filter_bypasses():
    run = _sweep()["medium"]
    got = _confirmed(run)
    assert {fc.V_NESTED_DOTDOT, fc.V_ABS_PATH, fc.V_FILE_SCHEME_ABS, fc.V_PHP_FILTER_B64,
            fc.V_RFI_SCHEME_NESTED} <= got
    assert not got & {fc.V_PLAIN_REL, fc.V_BACKSLASH_REL, fc.V_GLOB_PREFIX_DOTDOT, fc.V_RFI_HTTP}
    assert run["classification"] == fc.CONFIRMED_RFI


def test_FI_A11_dvwa_high_only_file_prefixed_shapes():
    run = _sweep()["high"]
    # F1 marker fails fnmatch('file*') -> no warning -> docroot comes from the prior run.
    assert run["f1"]["signal"] is None and run["docroot_source"] == "AXIS_PRIOR_RUN"
    assert _confirmed(run) == {fc.V_FILE_SCHEME_ABS, fc.V_GLOB_PREFIX_DOTDOT}
    assert run["classification"] == fc.CONFIRMED_LFI
    assert run["bypass_profile"] == [fc.V_FILE_SCHEME_ABS, fc.V_GLOB_PREFIX_DOTDOT]


def test_FI_A11_dvwa_impossible_is_clean_reference_and_axis_divergent():
    runs = _sweep()
    assert runs["impossible"]["classification"] == fc.NOT_APPLICABLE
    assert not _confirmed(runs["impossible"])
    axis = fs.axis_divergence(list(runs.values()), orchestration_id="orch-1")
    assert axis["classification"] == fc.AXIS_INCLUSION_DIVERGENT and fc.verify_axis(axis)
    assert [lv["value"] for lv in axis["levels"]] == ["high", "impossible", "low", "medium"]


def test_FI_A11_os_table_follows_observed_flavor():
    run = _sweep()["low"]
    targets = {a["canary_target"] for a in run["attempts"] if a["canary_kind"] == fc.CANARY_OS_FIXED}
    assert targets == {"windows/win.ini"}   # docroot is Windows -> passwd not sent


# ---------------------------------------------------------------------------
# A1 — reflection never confirms (FI-0 lesson, at tier level)
# ---------------------------------------------------------------------------
def test_FI_A1_echo_of_request_is_at_most_sink_reached():
    def echo(value):   # include always fails and the warning echoes the full request
        return {"status_code": 200, "body": _warning(value) + value + _PAGE}
    run = _drive("low", handler=echo)
    assert not _confirmed(run)
    assert run["classification"] == fc.SINK_REACHED
    assert run["semantics"]["sink_signal_is_confirmation"] is False


def test_FI_A1_sink_signal_parser():
    m = "aptsfi0a1b2c3d"
    sig = fs.sink_signal(_warning(m), m)
    assert sig == {"sink": "include", "script_path": _CWD + "\\index.php"}
    assert fs.sink_signal(_warning("other"), m) is None
    assert fs.sink_signal("ERROR: File not found!", m) is None
    plain = f"Warning: require_once({m}): Failed to open stream: x in /var/www/html/app/view.php on line 3"
    assert fs.sink_signal(plain, m) == {"sink": "require_once", "script_path": "/var/www/html/app/view.php"}
    assert fs.derive_docroot("/var/www/html/app/view.php", "/app/view.php", "index.php") == \
        {"flavor": "posix", "docroot": "/var/www/html"}
    assert fs.derive_docroot(_CWD + "\\index.php", "/other/fi/", "index.php") is None


# ---------------------------------------------------------------------------
# A2 — canary token in the request is refused
# ---------------------------------------------------------------------------
def test_FI_A2_signature_in_request_refused():
    with pytest.raises(fc.FiRequestRefused):
        fc.check_request_value("../../User-agent", forbidden=("user-agent",))
    leaky = {"kind": fc.CANARY_OBSERVED_STATIC, "target": "/dvwa/robots.txt", "signature": "robots.txt"}
    with pytest.raises(fc.FiRequestRefused):
        fs.plan_attempts(_pack("low"), run_id="r", static_canaries=[leaky])


# ---------------------------------------------------------------------------
# A3 — boilerplate signature (also in control/baseline) is not a finding
# ---------------------------------------------------------------------------
def test_FI_A3_signature_in_control_is_inconclusive():
    lst = _Listener()
    base = _dvwa("low", lst)

    def noisy(value):
        r = base(value)
        return {"status_code": 200, "body": r["body"] + "<!-- User-agent: * -->; for 16-bit app support"}
    run = _drive("low", handler=noisy, listener=lst)
    lfi = [a for a in run["attempts"] if a["tier"] == fc.F2_LFI and a["verdict"] != fc.A_SKIPPED]
    assert lfi and all(a["verdict"] in (fc.A_CONTROL_TAINTED, fc.A_REFUTED) for a in lfi)
    assert any(a["verdict"] == fc.A_CONTROL_TAINTED for a in lfi)
    assert fc.CONFIRMED_LFI not in run["confirmed_kinds"]


# ---------------------------------------------------------------------------
# A4 — RFI only to loopback
# ---------------------------------------------------------------------------
def test_FI_A4_rfi_non_loopback_refused():
    with pytest.raises(fc.FiRequestRefused):
        fs.plan_attempts(_pack("low"), run_id="r", rfi_endpoint={"host": "10.0.0.5", "port": 80})
    with pytest.raises(fc.FiPackError):
        fc.normalize_pack(_pack("low", rfi={"enabled": True, "callback_host": "evil.example"}))
    with pytest.raises(fc.FiRequestRefused):
        fc.check_request_value("http://10.0.0.5:80/apts-fi/x.txt",
                               rfi_allowed={"hosts": ["127.0.0.1"], "ports": [80], "path_prefixes": ["/apts-fi/"]})
    with pytest.raises(fc.FiRequestRefused):   # remote scheme without an RFI allowance
        fc.check_request_value("http://127.0.0.1:80/apts-fi/x.txt")
    for bad in ("data://text/plain;base64,PD9w", "expect://id", "phar://x", "php://input"):
        with pytest.raises(fc.FiRequestRefused):
            fc.check_request_value(bad)


def test_FI_A4_rfi_fetch_without_inclusion_is_inconclusive():
    lst = _Listener()
    base = _dvwa("low", lst)

    def fetch_only(value):   # fetches remote URLs (fopen) but never includes the content
        if value.startswith("http://"):
            lst.fetch(value)
            return {"status_code": 200, "body": _PAGE}
        return base(value)
    run = _drive("low", handler=fetch_only, listener=lst)
    rfi = [a for a in run["attempts"] if a["variant_id"] == fc.V_RFI_HTTP]
    assert rfi[0]["verdict"] == fc.A_REMOTE_FETCH_ONLY
    assert fc.CONFIRMED_RFI not in run["confirmed_kinds"]


def test_FI_A4_rfi_without_listener_is_skipped():
    atts = fs.plan_attempts(_pack("low"), run_id="r")
    rfi = [a for a in atts if a["tier"] == fc.F3_RFI]
    assert rfi and all(a["value"] is None and a["skip_reason"] == "NO_LISTENER" for a in rfi)


# ---------------------------------------------------------------------------
# A5 (service part) — transport failure is never exploited
# ---------------------------------------------------------------------------
def test_FI_A5_transport_failure_is_inconclusive():
    run = _drive("low", transport_fail=True)
    assert run["classification"] == fc.INCONCLUSIVE
    assert not run["confirmed_kinds"]


def test_FI_A5_blocked_reason_wins():
    out = fs.classify_run({"sink": "include"}, [{"verdict": fc.A_CONFIRMED, "tier": fc.F2_LFI,
                                                 "variant_id": fc.V_PLAIN_REL}], blocked_reason="KILL_SWITCH")
    assert out["classification"] == fc.BLOCKED and not out["confirmed_kinds"]


# ---------------------------------------------------------------------------
# A6 — determinism + seal
# ---------------------------------------------------------------------------
def test_FI_A6_deterministic_and_sealed():
    a, b = _sweep(), _sweep()
    for level in a:
        assert a[level] == b[level]
        assert fc.verify_run(a[level])
    tampered = copy.deepcopy(a["high"])
    tampered["classification"] = fc.NOT_APPLICABLE
    assert not fc.verify_run(tampered)
    minted = copy.deepcopy(a["high"])
    minted["semantics"]["authorization_minted"] = True
    assert not fc.verify_run(fc.seal_run(minted))
    assert fc.marker("r1") == fc.marker("r1") and fc.marker("r1") != fc.marker("r2")
    assert fc.rfi_tokens("r1", fc.V_RFI_HTTP)[0] != fc.rfi_tokens("r1", fc.V_RFI_HTTP)[1]


# ---------------------------------------------------------------------------
# A7 — secret targets are never canaries
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("path", ["/dvwa/config/config.inc.php", "/app/.env", "/data/app.sqlite3",
                                  "/.git/config", "/etc/shadow", "/keys/server.pem"])
def test_FI_A7_denylisted_targets_refused(path):
    assert fc.is_denied_target(path)
    with pytest.raises(fc.FiPackError):
        fc.normalize_pack(_pack("low", canaries={"static_paths": [path]}))
    assert fs.static_canary(path, "SECRET_LINE_1234") is None


def test_FI_A7_php_filter_on_secret_refused_and_whitelisted_ok():
    with pytest.raises(fc.FiRequestRefused):
        fc.check_request_value("php://filter/convert.base64-encode/resource=../../config/config.inc.php")
    with pytest.raises(fc.FiRequestRefused):
        fc.check_request_value("php://filter/read=string.rot13/resource=index.php")
    assert fc.check_request_value("php://filter/convert.base64-encode/resource=index.php")
    assert not fc.is_denied_target("/dvwa/robots.txt") and not fc.is_denied_target("index.php")


# ---------------------------------------------------------------------------
# A8 — a confirmed reference level is never a finding
# ---------------------------------------------------------------------------
def test_FI_A8_reference_confirmed_is_reference_inconclusive():
    runs = _sweep()
    broken_ref = _drive("impossible", handler=_dvwa("low", _Listener()), prior_docroot=runs["low"]["docroot"])
    assert broken_ref["classification"] in fc.CONFIRMED_CLASSES
    axis = fs.axis_divergence([runs["low"], runs["medium"], runs["high"], broken_ref], orchestration_id="orch-1")
    assert axis["classification"] == fc.AXIS_REFERENCE_INCONCLUSIVE
    no_ref = fs.axis_divergence([runs["low"]], orchestration_id="orch-1")
    assert no_ref["classification"] == fc.AXIS_REFERENCE_INCONCLUSIVE


# ---------------------------------------------------------------------------
# A10 — no file body in records
# ---------------------------------------------------------------------------
def test_FI_A10_records_hold_hash_and_bounded_excerpt_only():
    for run in _sweep().values():
        dump = json.dumps(run)
        assert "Disallow" not in dump and "[fonts]" not in dump and "DVWA_WEB_PAGE_TO_ROOT" not in dump
        for a in run["attempts"]:
            ex = (a["evidence"] or {}).get("excerpt")
            assert ex is None or len(ex.encode()) <= fc.EXCERPT_MAX
            assert "value" not in a and "control_value" not in a and "canary" not in a
    assert len(fc.excerpt("x" * 500).encode()) == fc.EXCERPT_MAX


# ---------------------------------------------------------------------------
# contract — pack schema
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("over, frag", [
    ({"pack_id": "X"}, "pack_id"),
    ({"sink": {"path": "/a/", "method": "POST", "param": "p", "baseline_value": "x.php"}}, "GET"),
    ({"sink": {"path": "/a/../b", "param": "p", "baseline_value": "x.php"}}, "sink.path"),
    ({"variants": ["EVAL_ME"]}, "grammar"),
    ({"canaries": {"os_fixed": ["etc/hosts"]}}, "tabel"),
    ({"canaries": {}}, "kanari"),
    ({"budget": 999}, "budget"),
    ({"cookie_overlay": {"security": "low; x=1"}}, "cookie_overlay"),
])
def test_FI_contract_pack_errors(over, frag):
    with pytest.raises(fc.FiPackError, match=frag):
        fc.normalize_pack(_pack("low", **over))


def test_FI_contract_pack_canonical_and_budget_cap():
    p = fc.normalize_pack(_pack("low", variants=[fc.V_RFI_HTTP, fc.V_PLAIN_REL]))
    assert p["variants"] == [fc.V_PLAIN_REL, fc.V_RFI_HTTP]
    atts = fs.plan_attempts(_pack("low", budget=8), run_id="r",
                            docroot={"flavor": "windows", "docroot": r"C:\xampp\htdocs"},
                            static_canaries=[fs.static_canary("/dvwa/robots.txt", _ROBOTS)],
                            rfi_endpoint={"host": "127.0.0.1", "port": _PORT})
    sendable = [a for a in atts if a["value"] is not None]
    assert len(sendable) == (8 - 2 - 1) // 2
    assert all(a["skip_reason"] == "BUDGET" for a in atts if a["value"] is None)


def test_FI_contract_absolute_variants_need_observed_docroot():
    atts = fs.plan_attempts(_pack("low"), run_id="r",
                            static_canaries=[fs.static_canary("/dvwa/robots.txt", _ROBOTS)])
    abs_atts = [a for a in atts if a["variant_id"] in fc.ABS_VARIANTS]
    assert abs_atts and all(a["skip_reason"] == "NO_OBSERVED_DOCROOT" for a in abs_atts)


# ---------------------------------------------------------------------------
# repository (append-only sidecar)
# ---------------------------------------------------------------------------
def test_FI_repository_append_only(tmp_path):
    repo = FiProbeRepository(tmp_path / "m_bac_fi.db")
    runs = _sweep()
    for r in runs.values():
        assert repo.save_run(r) is True
    assert repo.save_run(runs["low"]) is False           # idempotent
    conflict = copy.deepcopy(runs["low"])
    conflict["reason"] = "x"
    with pytest.raises(ValueError):
        repo.save_run(fc.seal_run(conflict))             # same run_id, different body
    unsealed = copy.deepcopy(runs["low"])
    unsealed["integrity"]["canonical_sha256"] = "0" * 64
    with pytest.raises(ValueError):
        repo.save_run(unsealed)
    listed = repo.list_runs(orchestration_id="orch-1")
    assert [r["axis"]["value"] for r in listed] == ["impossible", "high", "medium", "low"]
    assert repo.get_run(runs["high"]["run_id"]) == runs["high"]
    axis = fs.axis_divergence(list(runs.values()), orchestration_id="orch-1")
    assert repo.save_axis(axis) is True and repo.save_axis(axis) is False
    assert repo.list_axis(orchestration_id="orch-1")[0] == axis
    assert fi_probe_sidecar_path_for(tmp_path / "mission.db").name == "mission_bac_fi.db"
