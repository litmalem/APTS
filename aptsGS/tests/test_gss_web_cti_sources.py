"""Scope form CTI source choices: read-only registry proxy in gss_web (BFF)."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from gss_web.server import Server
from test_web_console import TOKEN, login, web  # noqa: F401  (fixture reuse)


class _Registry(BaseHTTPRequestHandler):
    payload = {}
    status = 200
    seen = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        type(self).seen.append(self.path)
        raw = json.dumps(type(self).payload).encode()
        self.send_response(type(self).status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@pytest.fixture
def registry():
    _Registry.payload, _Registry.status, _Registry.seen = {}, 200, []
    httpd = ThreadingHTTPServer(('127.0.0.1', 0), _Registry)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd
    httpd.shutdown(); httpd.server_close(); thread.join()


def _server(registry_port):
    server = Server(0, cti_port=registry_port)
    return server


def test_registry_sources_are_sanitized_sorted_and_deduplicated(registry):
    _Registry.payload = {'items': [
        {'source_id': 'nvd-cve', 'adapter_label': 'NVD CVE 2.0', 'enabled': True, 'trust_tier': 'AUTHORITATIVE_PUBLIC',
         'credential_ref': 'env:NVD_API_KEY', 'endpoint_url': 'https://services.nvd.nist.gov/'},
        {'source_id': 'mitre-attack', 'display_name': 'mitre-attack', 'enabled': False},
        {'source_id': 'nvd-cve', 'adapter_label': 'duplicate'},
        {'source_id': "x'; DROP", 'adapter_label': 'bad id'},
        'not-a-dict',
    ]}
    server = _server(registry.server_port)
    try:
        result = server.cti_sources()
    finally:
        server.server_close()
    assert result['available'] is True and _Registry.seen == ['/api/sources']
    assert [x['source_id'] for x in result['items']] == ['mitre-attack', 'nvd-cve']
    nvd = result['items'][1]
    assert nvd == {'source_id': 'nvd-cve', 'label': 'NVD CVE 2.0', 'enabled': True, 'trust_tier': 'AUTHORITATIVE_PUBLIC'}
    assert result['items'][0]['enabled'] is False


def test_registry_unreachable_degrades_to_manual_entry():
    server = Server(0, cti_port=1)  # nothing listens on port 1
    try:
        result = server.cti_sources()
    finally:
        server.server_close()
    assert result['available'] is False and result['items'] == [] and 'manual' in result['detail']


def test_registry_error_status_degrades(registry):
    _Registry.status = 500
    server = _server(registry.server_port)
    try:
        assert server.cti_sources()['available'] is False
    finally:
        server.server_close()


def test_cti_sources_route_requires_session(web):
    server, url, session, _, _ = web
    server.cti_sources = lambda: {'available': True, 'items': [{'source_id': 'nvd-cve', 'label': '', 'enabled': True, 'trust_tier': ''}]}
    assert session.get(url + '/api/cti/sources').status_code == 401
    login(web)
    response = session.get(url + '/api/cti/sources')
    assert response.status_code == 200 and response.json()['items'][0]['source_id'] == 'nvd-cve'
