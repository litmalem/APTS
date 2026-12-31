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
# AV-1 (docs/RANCANGAN_VERSI_ANGULAR_DARI_BUNDLE_JS.md): OPTIONAL, additive key.
# Present only when a framework version literal was read from a round-1 bundle;
# each entry carries its own explicit schema tag. Absent -> the v1 shape exactly.
TECH_VERSION = {'schema', 'product', 'status', 'version', 'signal', 'source_path',
                'evidence', 'candidates'}
TECH_VERSION_SCHEMA = 'apts-bundle-technology-version-v1'
TECH_VERSION_PRODUCTS = {'Angular'}
TECH_VERSION_STATUS = {'OBSERVED', 'AMBIGUOUS'}
TECH_VERSION_SIGNALS = {'js.angular.ngversion_ref', 'js.angular.ngversion_literal', 'js.angular.license_banner',
                        'js.angular.version_class'}
_SEMVER_RE = re.compile(r'\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[0-9A-Za-z.]{1,40})?')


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

    check(isinstance(v, dict) and TOP <= set(v) <= TOP | {'technology_versions', 'network_binding', 'script_imports'})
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

    if 'technology_versions' in v:
        tvs = v['technology_versions']
        # round 1 (listed scripts) or round 2 (AV-C: statically imported chunks)
        check(v['round'] in (1, 2) and isinstance(tvs, list) and 1 <= len(tvs) <= 8)
        script_paths = {s['path'] for s in sources if s['purpose'] == 'script'}
        seen_products = set()
        for t in tvs:
            check(isinstance(t, dict) and set(t) == TECH_VERSION)
            check(t['schema'] == TECH_VERSION_SCHEMA and t['product'] in TECH_VERSION_PRODUCTS)
            check(t['product'] not in seen_products)
            seen_products.add(t['product'])
            check(t['status'] in TECH_VERSION_STATUS and t['signal'] in TECH_VERSION_SIGNALS)
            path(t['source_path'])
            check(t['source_path'] in script_paths)
            text(t['evidence'], 200)
            cands = t['candidates']
            check(isinstance(cands, list) and 1 <= len(cands) <= 8 and cands == sorted(set(cands)))
            for c in cands:
                check(isinstance(c, str) and _SEMVER_RE.fullmatch(c) is not None)
            if t['status'] == 'OBSERVED':
                check(_SEMVER_RE.fullmatch(t['version']) is not None and cands == [t['version']])
            else:
                check(t['version'] == '' and len(cands) >= 2)

    if 'script_imports' in v:
        # AV-C: same-origin static imports of round-1 scripts, planned by round 2.
        imps = v['script_imports']
        check(v['round'] == 1 and isinstance(imps, list) and 1 <= len(imps) <= 4
              and len(set(imps)) == len(imps))
        fetched = {s['path'] for s in sources if s['purpose'] == 'script'}
        for p in imps:
            path(p)
            check(p.endswith(('.js', '.mjs')) and p not in fetched)
        check(not any(t.get('status') == 'OBSERVED' for t in v.get('technology_versions') or ()))

    if 'network_binding' in v:
        # Stage 6 evidence binding (same shape as the WTP profile result).
        nb = v['network_binding']
        check(isinstance(nb, dict) and set(nb) == {'connected', 'peer_ip', 'response_bytes',
                                                    'response_sha256', 'byte_limit_reached',
                                                    'http_status'})
        check(type(nb['connected']) is bool and type(nb['byte_limit_reached']) is bool)
        check(type(nb['response_bytes']) is int and 0 <= nb['response_bytes'] <= 16777216)
        digest(nb['response_sha256'])
        import ipaddress
        try:
            ipaddress.ip_address(nb['peer_ip'])
        except (TypeError, ValueError):
            check(False)
        check(nb['http_status'] is None or type(nb['http_status']) is int and 100 <= nb['http_status'] <= 599)

    lim = v['limitations']
    check(isinstance(lim, list) and len(lim) <= 12)
    for s in lim:
        text(s, 300)

    import json
    check(len(json.dumps(v, ensure_ascii=False).encode('utf-8')) <= 262144)
    return v
