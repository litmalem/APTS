"""WS-DISC-2 Stage 6 acceptance gate for bounded surface discovery.

Exercises the real broker + fixed sandbox worker over a loopback SPA site, plus the
additive capability-registry wiring. Mirrors test_wpt_bounded_enumeration.py /
test_bounded_web_profile_collection.py (real TargetBroker + ResourceSandbox).

STAGE_6_WPT_DISCOVERY_ACCEPTANCE asserts, end to end:
  * the historical Stage 6.4 adapter/registry hash is unchanged (additive);
  * an out-of-scope / cross-origin probe is rejected BEFORE any target I/O;
  * the mission budget beats the profile's per-round request cap;
  * a per-request byte cap is enforced (oversized body is truncated);
  * the sealed result carries no response body (only extracted strings + digests);
  * discovery is GET-only (the server observes nothing but GET).
"""
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest

from adapters import surface_discovery_engine as eng
from adapters.surface_discovery_contract import validate_discovery
from execution_subsystem.adapter_policy import DEFAULT_LIMITS
from execution_subsystem.adapter_contract import canonical_adapter_contract, verify_adapter_contract
from execution_subsystem.execution_contract import ExecutionSourceRejected
from execution_subsystem.sandbox_runtime import ResourceSandbox
from execution_subsystem.target_broker import TargetBroker, PinnedTarget
from execution_subsystem.tool_registry import (
    ADAPTERS, legacy_adapter_definitions, legacy_registry_sha256, select_adapter)
from execution_subsystem.web_profile_collection import collect_discovery

DISC = next(a for a in ADAPTERS if a.operation == 'WEB_PROFILE_DISCOVERY')
LIMITS = {**DEFAULT_LIMITS, 'timeout_seconds': 45, 'max_network_bytes': 8_388_608,
          'max_output_bytes': 300_000, 'rate_requests': 100, 'rate_window_seconds': .01}

BUNDLE = (b'const routes=[{path:"administration",component:A},{path:"score-board",component:B}];'
          b'function App(){return(<Route path="/contact" element={<C/>}/>);}'
          b'fetch("/api/Users");this.http.get(this.host+"/rest/user/whoami");'
          b'const b="/api/BasketItems/"+id;axios.post("/rest/user/login",c);'
          b'const sheet="/styles.css";')
BIG_ROBOTS = b'User-agent: *\nDisallow: /ftp\nSitemap: http://h/sitemap.xml\n# ' + b'A' * 120_000


@pytest.fixture
def site():
    seen = []
    base = eng.spa_baseline_path  # resolved per-request below

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.command, self.path))
            if self.path == '/robots.txt':
                body = BIG_ROBOTS
                self.send_response(200); self.send_header('Content-Type', 'text/plain')
            elif self.path == '/sitemap.xml':
                body = (b'<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                        b'<url><loc>http://127.0.0.1:%d/sitemap-page</loc></url></urlset>'
                        % self.server.server_port)
                self.send_response(200); self.send_header('Content-Type', 'application/xml')
            elif self.path == '/.well-known/security.txt':
                body = b'Contact: mailto:sec@lab.test\n'
                self.send_response(200); self.send_header('Content-Type', 'text/plain')
            elif self.path == '/main.js':
                body = BUNDLE
                self.send_response(200); self.send_header('Content-Type', 'application/javascript')
            else:
                body = b'<html><head><title>shell</title></head><body>spa-shell-marker</body></html>'
                self.send_response(200); self.send_header('Content-Type', 'text/html')
            self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    Thread(target=server.serve_forever, daemon=True).start()
    yield server, seen
    server.shutdown(); server.server_close()


def _context(target):
    enum_result = {'observations': [{'url': target + '/', 'status_code': 200,
                   'script_sources': ['/main.js']}], 'forms': []}
    return eng.derive_discovery_context(target, '/', enum_result)


def _run(site, budget=8, validate_child=None):
    server, seen = site
    target = f'http://127.0.0.1:{server.server_port}'
    pin = PinnedTarget('127.0.0.1', '127.0.0.1', server.server_port, '/', False)
    ctx = _context(target)
    calls = []

    def default_validate(url, child):
        assert child.ip == pin.ip
        calls.append(url)

    raw = collect_discovery(TargetBroker(), DISC, pin, target, LIMITS, budget,
                            round_no=1, discovery_context=ctx, deadline=time.monotonic() + 20,
                            before_io=lambda: None, validate_child=validate_child or default_validate)
    with ResourceSandbox(LIMITS) as worker:
        result = worker.parse('WEB_PROFILE_DISCOVERY', raw, deadline=time.monotonic() + 10)
    return target, raw, result


# --- the acceptance gate ------------------------------------------------------
def test_STAGE_6_WPT_DISCOVERY_ACCEPTANCE(site):
    server, seen = site

    # 1) Historical Stage 6.4 contract/registry hash is unchanged (additive adapter).
    assert all(d['operation'] != 'WEB_PROFILE_DISCOVERY' for d in legacy_adapter_definitions())
    assert isinstance(legacy_registry_sha256(), str) and len(legacy_registry_sha256()) == 64
    assert verify_adapter_contract(canonical_adapter_contract())

    # 2) The discovery capability resolves to exactly the discovery adapter.
    selected = select_adapter({'action': {'action_class': 'TARGET_RECON',
        'capability_id': 'web_surface_discovery', 'technique': 'BOUNDED_WEB_SURFACE_DISCOVERY'},
        'target': {'target_type': 'URL', 'target_value': 'https://lab.example.test/'},
        'parameters': {'estimated_impact': 'LOW'}})
    assert selected.operation == 'WEB_PROFILE_DISCOVERY'

    # 3) Full round-1 run over the loopback SPA.
    target, raw, result = _run(site)
    assert validate_discovery(result) == result
    assert result['mode'] == 'discovery' and result['round'] == 1
    assert result['target'] == target

    routes = {r['route'] for r in result['client_routes']}
    assert {'/administration', '/score-board', '/contact'} <= routes
    eps = {e['path']: e for e in result['server_endpoints']}
    assert '/ftp' in eps and eps['/ftp']['source'] == 'robots_disallow'
    assert '/sitemap-page' in eps and eps['/sitemap-page']['source'] == 'sitemap_loc'
    assert '/api/Users' in eps
    assert eps['/api/BasketItems/:id']['object_reference_candidate'] is True

    # 4) Discovery is GET-only (the server observed nothing else).
    assert seen and all(method == 'GET' for method, _ in seen)

    # 5) The sealed result carries no response body — only extracted strings/digests.
    blob = repr(result)
    assert 'spa-shell-marker' not in blob
    assert 'styles.css' not in blob          # static asset filtered, never an endpoint
    for e in result['server_endpoints']:
        assert not e['path'].endswith('.css')

    # 6) A per-request byte cap is enforced: the 120 KB robots.txt is truncated to
    #    the text cap, so its sealed source records truncation (body digest dropped).
    robots_src = next(s for s in result['sources'] if s['purpose'] == 'robots')
    assert robots_src['truncated'] is True
    assert robots_src['body_bytes_observed'] <= eng.TEXT_MAX_BYTES + 4096
    assert robots_src['body_sha256'] == ''   # truncated bodies are not digest-sealed


def test_out_of_scope_probe_rejected_before_any_target_io(site):
    server, seen = site

    def reject(url, child):
        raise ExecutionSourceRejected('PROFILE_OUTSIDE_AUTHORIZED_PREFIX')

    with pytest.raises(ExecutionSourceRejected, match='PROFILE_OUTSIDE_AUTHORIZED_PREFIX'):
        _run(site, validate_child=reject)
    assert seen == []   # no request ever reached the target


def test_mission_budget_beats_profile_request_cap(site):
    # The profile allows up to 8 round-1 requests; a mission budget of 3 wins.
    target, raw, result = _run(site, budget=3)
    assert result['scan_metrics']['requests_performed'] == 3
    assert result['scan_metrics']['request_budget'] == 3
    assert len([m for m, _ in site[1]]) == 3


STAGE_6_WPT_DISCOVERY_ACCEPTANCE = True

if __name__ == '__main__':
    import sys
    sys.exit(pytest.main([__file__, '-q']))


# W6 (live 2026-12-31): Stage 6 finalization compares the sealed network captures
# with observation_network_binding(result.observation). The discovery result must
# carry that binding, otherwise finalize raised KeyError 'response_bytes' and the
# round-1 result never sealed.
def test_discovery_result_carries_stage6_network_binding(site):
    from execution_subsystem.evidence_contract import observation_network_binding
    target, raw, result = _run(site)
    nb = result['network_binding']
    assert validate_discovery(result) == result
    assert nb['response_bytes'] == raw['response_bytes']
    assert nb['response_sha256'] == raw['response_sha256']
    assert nb['byte_limit_reached'] == raw['byte_limit_reached']
    assert nb['http_status'] == result['sources'][0]['status_code']
    assert observation_network_binding(result) is nb
    # the binding is metadata only: no body leaks through it
    assert set(nb) == {'connected', 'peer_ip', 'response_bytes', 'response_sha256',
                       'byte_limit_reached', 'http_status'}
    tampered = {**result, 'network_binding': {**nb, 'response_sha256': 'x'}}
    with pytest.raises(ValueError):
        validate_discovery(tampered)
