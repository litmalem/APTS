"""Strict validator for the ``web-surface-discovery-v1`` result (WS-DISC-1).

Mirrors ``profile_contract.validate_profile``: a tight key whitelist, bounded
lengths/counts, hex-64 digests, same-origin query/fragment/credential-free URLs,
and closed enums. Any violation raises ``ValueError('INVALID_SURFACE_DISCOVERY_RESULT')``.
"""
import re
from urllib.parse import urlsplit

SCHEMA_VERSION = 'web-surface-discovery-v1'

TOP = {'schema_version', 'target', 'mode', 'round', 'discovery_context_sha256',
       'source_enumeration_result_sha256', 'baseline', 'sources', 'client_routes',
       'server_endpoints', 'dropped', 'scan_metrics', 'limitations'}
BASELINE = {'path', 'status_code', 'body_sha256', 'body_bytes', 'content_type'}
SOURCE = {'url', 'path', 'purpose', 'status_code', 'body_sha256',
          'body_bytes_observed', 'truncated', 'extracted'}
EXTRACTED = {'client_routes', 'server_endpoints'}
ROUTE = {'route', 'route_mode', 'source', 'source_url', 'parameters'}
ENDPOINT = {'path', 'methods', 'source', 'parameters', 'object_reference_candidate',
            'verification', 'method_inferred'}
METRICS = {'scan_status', 'requests_planned', 'requests_performed', 'request_budget',
           'bytes_observed', 'client_routes', 'server_endpoints', 'verified',
           'spa_fallback', 'dropped'}

PURPOSES = {'robots', 'sitemap', 'security_txt', 'spa_baseline', 'script', 'root', 'verify'}
ROUTE_MODES = {'hash', 'history', 'unknown'}
ROUTE_SOURCES = {'js_router'}
ENDPOINT_SOURCES = {'js_literal', 'robots_disallow', 'sitemap_loc', 'html_link'}
VERIFICATIONS = {'CONFIRMED', 'SPA_FALLBACK', 'AUTH_REQUIRED', 'REDIRECT', 'NOT_FOUND',
                 'SERVER_ERROR', 'UNVERIFIED_PARAMETERIZED', 'INCONCLUSIVE'}
METHODS = {'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'}
SCAN_STATUS = {'COMPLETED', 'PARTIAL', 'NO_RESPONSE'}


def validate_discovery(v):
    def check(ok):
        if not ok:
            raise ValueError('INVALID_SURFACE_DISCOVERY_RESULT')

    def text(s, n=500):
        check(isinstance(s, str) and len(s) <= n and not any(ord(c) < 32 and c != '\t' for c in s))

    def number(n, cap=100_000_000):
        check(type(n) is int and 0 <= n <= cap)

    def digest(s):
        check(isinstance(s, str) and re.fullmatch('[a-f0-9]{64}', s) is not None)

    def digest_or_empty(s):
        check(isinstance(s, str) and (s == '' or re.fullmatch('[a-f0-9]{64}', s) is not None))

    def status(s):
        check(s is None or (type(s) is int and 100 <= s <= 599))

    def url(s, origin):
        text(s, 2048)
        u = urlsplit(s)
        check(u.scheme in ('http', 'https') and bool(u.hostname) and not u.username
              and not u.password and not u.query and not u.fragment)
        check('%s://%s' % (u.scheme, u.netloc) == origin)

    def path(s):
        text(s, 500)
        check(s.startswith('/') and '#' not in s and '?' not in s)

    check(isinstance(v, dict) and set(v) == TOP)
    check(v['schema_version'] == SCHEMA_VERSION and v['mode'] == 'discovery')
    check(v['round'] in (1, 2))
    u = urlsplit(v['target'])
    check(u.scheme in ('http', 'https') and bool(u.hostname) and not u.username
          and not u.password and not u.query and not u.fragment)
    origin = '%s://%s' % (u.scheme, u.netloc)
    digest(v['discovery_context_sha256'])
    digest(v['source_enumeration_result_sha256'])

    b = v['baseline']
    check(isinstance(b, dict) and set(b) == BASELINE)
    path(b['path'])
    status(b['status_code'])
    digest_or_empty(b['body_sha256'])
    number(b['body_bytes'])
    text(b['content_type'], 200)

    sources = v['sources']
    check(isinstance(sources, list) and len(sources) <= 12)
    for s in sources:
        check(isinstance(s, dict) and set(s) == SOURCE)
        url(s['url'], origin)
        path(s['path'])
        check(s['purpose'] in PURPOSES)
        status(s['status_code'])
        digest_or_empty(s['body_sha256'])
        number(s['body_bytes_observed'])
        check(type(s['truncated']) is bool)
        ex = s['extracted']
        check(isinstance(ex, dict) and set(ex) == EXTRACTED)
        number(ex['client_routes'], 1000)
        number(ex['server_endpoints'], 1000)

    routes = v['client_routes']
    check(isinstance(routes, list) and len(routes) <= 200)
    for r in routes:
        check(isinstance(r, dict) and set(r) == ROUTE)
        path(r['route'])
        check(r['route_mode'] in ROUTE_MODES)
        check(r['source'] in ROUTE_SOURCES)
        check(r['source_url'] == '' or (isinstance(r['source_url'], str) and len(r['source_url']) <= 2048
              and not urlsplit(r['source_url']).query and not urlsplit(r['source_url']).fragment))
        params = r['parameters']
        check(isinstance(params, list) and len(params) <= 30)
        for p in params:
            text(p, 100)

    endpoints = v['server_endpoints']
    check(isinstance(endpoints, list) and len(endpoints) <= 200)
    for e in endpoints:
        check(isinstance(e, dict) and set(e) <= (ENDPOINT | {'status_code'}) and ENDPOINT <= set(e))
        path(e['path'])
        methods = e['methods']
        check(isinstance(methods, list) and 1 <= len(methods) <= 8)
        for m in methods:
            check(m in METHODS)
        check(e['source'] in ENDPOINT_SOURCES)
        check(e['verification'] in VERIFICATIONS)
        check(type(e['object_reference_candidate']) is bool)
        check(type(e['method_inferred']) is bool)
        params = e['parameters']
        check(isinstance(params, list) and len(params) <= 30)
        for p in params:
            text(p, 100)
        if 'status_code' in e:
            status(e['status_code'])

    dropped = v['dropped']
    check(isinstance(dropped, list) and len(dropped) <= 200)
    for d in dropped:
        check(isinstance(d, dict) and set(d) == {'value', 'reason'})
        text(d['value'], 500)
        check(d['reason'] in ('DROPPED_OUT_OF_SCOPE', 'DROPPED_CROSS_ORIGIN',
                              'DROPPED_BUDGET', 'DROPPED_DENYLIST', 'DROPPED_ASSET'))

    m = v['scan_metrics']
    check(isinstance(m, dict) and set(m) == METRICS and m['scan_status'] in SCAN_STATUS)
    for key, n in m.items():
        if key != 'scan_status':
            number(n)

    lim = v['limitations']
    check(isinstance(lim, list) and len(lim) <= 12)
    for s in lim:
        text(s, 300)

    import json
    check(len(json.dumps(v, ensure_ascii=False).encode('utf-8')) <= 262144)
    return v
