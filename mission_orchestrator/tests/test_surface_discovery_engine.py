"""WS-DISC-1 unit tests for the pure surface-discovery engine + contract.

Fixtures are synthetic (see fixtures/surface_discovery/); no real bundle is copied.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'adapters'))
sys.path.insert(0, str(ROOT))

import surface_discovery_engine as eng  # noqa: E402
from surface_discovery_contract import validate_discovery  # noqa: E402

FIX = Path(__file__).resolve().parent / 'fixtures' / 'surface_discovery'
TARGET = 'http://127.0.0.1:3000'


def read(name):
    return (FIX / name).read_text(encoding='utf-8')


def make_context(prefix='/'):
    enum_result = {
        'observations': [
            {'url': TARGET + '/', 'status_code': 200, 'script_sources': ['/main.js', '/vendor.js']},
            {'url': TARGET + '/robots.txt', 'status_code': 200},
            {'url': TARGET + '/sitemap.xml', 'status_code': 200},
        ],
        'forms': [{'endpoint': '/login', 'method': 'POST', 'fields': ['email'], 'anti_csrf_token': False}],
    }
    return eng.derive_discovery_context(TARGET, prefix, enum_result)


def round1_responses(ctx):
    sha = 'a' * 64
    by_purpose = {
        'robots': {'content_type': 'text/plain', 'body_text': read('robots.txt')},
        'sitemap': {'content_type': 'application/xml', 'body_text': read('sitemap.xml')},
        'security_txt': {'content_type': 'text/plain', 'body_text': read('security.txt')},
        'spa_baseline': {'content_type': 'text/html', 'body_text': '<html>shell</html>',
                         'body_sha256': sha, 'body_bytes_observed': 1200},
        'script': {'content_type': 'application/javascript', 'body_text': read('main.js'),
                   'body_sha256': 'b' * 64, 'body_bytes_observed': len(read('main.js'))},
    }
    responses = []
    for item in eng.plan_discovery_requests(TARGET, 1, ctx):
        base = {'purpose': item['purpose'], 'url': item['url'], 'path': item['path'],
                'status_code': 200, 'truncated': False, 'body_sha256': '', 'body_bytes_observed': 0}
        base.update(by_purpose[item['purpose']])
        responses.append(base)
    return responses


class SpaBaselineTest(unittest.TestCase):
    def test_deterministic_and_pathlike(self):
        a = eng.spa_baseline_path(TARGET)
        b = eng.spa_baseline_path(TARGET)
        self.assertEqual(a, b)
        self.assertTrue(a.startswith('/') and len(a) == 25)
        self.assertNotEqual(a, eng.spa_baseline_path('http://127.0.0.1:4000'))


class ContextTest(unittest.TestCase):
    def test_context_is_deterministic_and_bounded(self):
        c1 = make_context()
        c2 = make_context()
        self.assertEqual(c1, c2)
        self.assertEqual(c1['script_paths'], ['/main.js', '/vendor.js'])  # main* prioritized
        self.assertEqual(len(c1['discovery_context_sha256']), 64)
        self.assertEqual(len(c1['source_enumeration_result_sha256']), 64)
        self.assertEqual(c1['well_known_present'], {'/': 200, '/robots.txt': 200, '/sitemap.xml': 200})

    def test_script_paths_capped_at_four(self):
        enum_result = {'observations': [{'url': TARGET + '/', 'status_code': 200,
                       'script_sources': ['/z%d.js' % i for i in range(10)] + ['/main.js']}]}
        ctx = eng.derive_discovery_context(TARGET, '/', enum_result)
        self.assertEqual(len(ctx['script_paths']), 4)
        self.assertEqual(ctx['script_paths'][0], '/main.js')


class PlanTest(unittest.TestCase):
    def test_round1_plan_shape(self):
        ctx = make_context()
        plan = eng.plan_discovery_requests(TARGET, 1, ctx)
        purposes = [p['purpose'] for p in plan]
        self.assertEqual(purposes, ['robots', 'sitemap', 'security_txt', 'spa_baseline', 'script', 'script'])
        self.assertTrue(all(p['method'] == 'GET' and p['follow_redirects'] is False for p in plan))
        script = next(p for p in plan if p['purpose'] == 'script')
        self.assertEqual(script['max_response_bytes'], eng.SCRIPT_MAX_BYTES)

    def test_round1_plan_is_pure(self):
        ctx = make_context()
        self.assertEqual(eng.plan_discovery_requests(TARGET, 1, ctx),
                         eng.plan_discovery_requests(TARGET, 1, ctx))

    def test_round2_orders_and_drops_denylist_and_params(self):
        r1 = {'server_endpoints': [
            {'path': '/api/Users', 'source': 'js_literal', 'methods': ['GET'], 'parameters': []},
            {'path': '/ftp', 'source': 'robots_disallow', 'methods': ['GET'], 'parameters': []},
            {'path': '/rest/user/logout', 'source': 'js_literal', 'methods': ['GET'], 'parameters': []},
            {'path': '/api/BasketItems/:id', 'source': 'js_literal', 'methods': ['GET'], 'parameters': ['id']},
        ]}
        plan = eng.plan_discovery_requests(TARGET, 2, make_context(), r1)
        paths = [p['path'] for p in plan]
        self.assertEqual(paths, ['/ftp', '/api/Users'])  # robots first, denylist + param dropped
        self.assertTrue(all(p['purpose'] == 'verify' for p in plan))

    def test_round2_capped(self):
        r1 = {'server_endpoints': [{'path': '/api/x%02d' % i, 'source': 'js_literal',
               'methods': ['GET'], 'parameters': []} for i in range(40)]}
        self.assertEqual(len(eng.plan_discovery_requests(TARGET, 2, make_context(), r1)), 24)


class WellKnownParserTest(unittest.TestCase):
    def test_parse_robots(self):
        r = eng.parse_robots(read('robots.txt'))
        self.assertEqual(r['disallow'], ['/ftp', '/administration'])
        self.assertEqual(r['allow'], ['/public'])
        self.assertEqual(r['sitemaps'], ['http://127.0.0.1:3000/sitemap.xml'])

    def test_parse_sitemap_ok(self):
        r = eng.parse_sitemap(read('sitemap.xml'), 'application/xml')
        self.assertEqual(r['status'], 'OK')
        self.assertIn('http://127.0.0.1:3000/sitemap-page', r['locs'])

    def test_sitemap_html_is_not_a_sitemap(self):
        r = eng.parse_sitemap('<!DOCTYPE html><html><body>shell</body></html>', 'text/html')
        self.assertEqual(r['status'], 'NOT_A_SITEMAP')
        self.assertEqual(r['locs'], [])

    def test_sitemap_with_doctype_entity_is_rejected(self):
        with self.assertRaises(ValueError):
            eng.parse_sitemap(read('sitemap_doctype.xml'), 'application/xml')

    def test_parse_security_txt(self):
        r = eng.parse_security_txt(read('security.txt'))
        self.assertTrue(any('security@' in c for c in r['contact']))


class JsSurfaceTest(unittest.TestCase):
    def setUp(self):
        self.js = read('main.js')
        self.surface = eng.extract_js_surface(self.js)

    def test_deterministic(self):
        self.assertEqual(self.surface, eng.extract_js_surface(self.js))

    def test_routes_from_three_router_styles(self):
        routes = {r['route'] for r in self.surface['client_routes']}
        for expected in ('/administration', '/score-board', '/photo-wall',
                         '/payment/:entity', '/contact', '/about', '/'):
            self.assertIn(expected, routes)

    def test_server_endpoints_and_methods(self):
        eps = {e['path']: e for e in self.surface['server_endpoints']}
        self.assertIn('/api/Users', eps)
        self.assertIn('/rest/user/whoami', eps)
        self.assertIn('/api/BasketItems/:id', eps)
        self.assertIn('POST', eps['/rest/user/login']['methods'])
        self.assertEqual(eps['/api/BasketItems/:id']['parameters'], ['id'])

    def test_assets_and_library_tokens_filtered(self):
        paths = {e['path'] for e in self.surface['server_endpoints']}
        for junk in ('/styles.css', '/assets/vendor.js'):
            self.assertNotIn(junk, paths)
        self.assertFalse(any(p.endswith(('.css', '.js')) for p in paths))

    def test_interpolated_prefix_object_endpoint_reanchored(self):
        # Angular SPA HttpClient template literal with an interpolated host prefix:
        #   this.http.get(`${this.hostServer}/rest/basket/${e}`)
        # tokenizes to ':param/rest/basket/:param'. The real object endpoint must be
        # recovered (re-anchored at the first API-prefix segment), so the DMI-AT
        # own-id (M2) layer can prove horizontal BOLA on View Basket.
        js = 'find(e){return this.http.get(`${this.hostServer}/rest/basket/${e}`)}'
        eps = {e['path']: e for e in eng.extract_js_surface(js)['server_endpoints']}
        self.assertIn('/rest/basket/:param', eps)
        self.assertIn('GET', eps['/rest/basket/:param']['methods'])

    def test_interpolated_prefix_collection_endpoint_reanchored(self):
        js = 'host=`${this.hostServer}/rest/products`;'
        paths = {e['path'] for e in eng.extract_js_surface(js)['server_endpoints']}
        self.assertIn('/rest/products', paths)

    def test_reanchor_rejects_absolute_url_and_plain_substring(self):
        # Must NOT turn a cross-origin absolute URL or an arbitrary literal that merely
        # contains an api-ish word into a same-origin endpoint. Only genuine
        # interpolation-only prefixes (:param / empty) are re-anchored.
        for js in ('x("https://evil.example/rest/secret")', 'x("foo/api/bar")'):
            paths = {e['path'] for e in eng.extract_js_surface(js)['server_endpoints']}
            self.assertEqual(paths, set(), js)

    def test_reanchor_is_deterministic(self):
        js = 'this.http.get(`${this.hostServer}/rest/basket/${e}`)'
        self.assertEqual(eng.extract_js_surface(js), eng.extract_js_surface(js))

    def test_route_mode_hint(self):
        self.assertEqual(eng.route_mode_hint(self.js), 'hash')
        self.assertEqual(eng.route_mode_hint('createWebHistory();'), 'history')
        self.assertEqual(eng.route_mode_hint('nothing here'), 'unknown')


class RouterLinkRouteTest(unittest.TestCase):
    """Additive `js_router_link` route source: Angular routerLink, incl. Ivy AOT
    compiled template instruction arrays. Classic route-config extraction and the
    main.js fixture expectations are untouched (regression-guarded above)."""

    def test_ivy_compiled_routerlink_arrays(self):
        # Shape emitted by an Angular Ivy AOT build (compiled template instructions).
        js = ('var t=[[1,`routerLink`,`/score-board`,`aria-label`,`Open`],'
              '[`mat-list-item`,``,`routerLink`,`/photo-wall`]];')
        routes = {r['route']: r for r in eng.extract_js_surface(js)['client_routes']}
        self.assertIn('/score-board', routes)
        self.assertIn('/photo-wall', routes)
        self.assertEqual(routes['/score-board']['source'], 'js_router_link')

    def test_routerlink_attribute_literals(self):
        # Attribute-style routerLink where the path is its own string literal
        # (not nested inside a template literal, which _literals treats as one token).
        js = 'el(routerLink="/contact");el(routerLink=\'/about\');'
        routes = {r['route'] for r in eng.extract_js_surface(js)['client_routes']}
        self.assertIn('/contact', routes)
        self.assertIn('/about', routes)

    def test_bound_routerlink_and_assets_excluded(self):
        # Bound [routerLink]="expr" carries no literal; an asset after routerLink is junk.
        js = 'x([routerLink]="dynamicRoute");y(`routerLink`,`/logo.png`);z(`routerLink`,`/ok`);'
        routes = {r['route'] for r in eng.extract_js_surface(js)['client_routes']}
        self.assertIn('/ok', routes)
        self.assertNotIn('/logo.png', routes)
        self.assertNotIn('/dynamicRoute', routes)
        self.assertFalse(any(r == '/dynamicroute' for r in routes))

    def test_classic_path_config_still_js_router(self):
        js = 'const r=[{path:"administration",component:A},{path:`score-board`,component:B}];'
        routes = {r['route']: r['source'] for r in eng.extract_js_surface(js)['client_routes']}
        self.assertEqual(routes.get('/administration'), 'js_router')
        self.assertEqual(routes.get('/score-board'), 'js_router')


class ClassifyTest(unittest.TestCase):
    def test_spa_fallback_by_hash(self):
        baseline = {'status_code': 200, 'body_sha256': 'c' * 64, 'content_type': 'text/html', 'body_bytes': 1000}
        resp = {'status_code': 200, 'body_sha256': 'c' * 64, 'content_type': 'text/html', 'body_bytes': 1000}
        self.assertEqual(eng.classify_verification(resp, baseline), 'SPA_FALLBACK')

    def test_spa_fallback_by_length(self):
        baseline = {'status_code': 200, 'body_sha256': 'c' * 64, 'content_type': 'text/html', 'body_bytes': 1000}
        resp = {'status_code': 200, 'body_sha256': 'd' * 64, 'content_type': 'text/html', 'body_bytes': 1010}
        self.assertEqual(eng.classify_verification(resp, baseline), 'SPA_FALLBACK')

    def test_confirmed_auth_redirect_notfound(self):
        baseline = {'status_code': 200, 'body_sha256': 'c' * 64, 'content_type': 'text/html', 'body_bytes': 1000}
        self.assertEqual(eng.classify_verification(
            {'status_code': 200, 'body_sha256': 'e' * 64, 'content_type': 'application/json', 'body_bytes': 50},
            baseline), 'CONFIRMED')
        self.assertEqual(eng.classify_verification({'status_code': 401}, baseline), 'AUTH_REQUIRED')
        self.assertEqual(eng.classify_verification({'status_code': 302}, baseline), 'REDIRECT')
        self.assertEqual(eng.classify_verification({'status_code': 404}, baseline), 'NOT_FOUND')
        self.assertEqual(eng.classify_verification({'status_code': None}, baseline), 'INCONCLUSIVE')


class NormalizeAndContractTest(unittest.TestCase):
    def setUp(self):
        self.ctx = make_context()
        self.result = eng.normalize_discovery(TARGET, 1, self.ctx, round1_responses(self.ctx))

    def test_result_validates(self):
        self.assertEqual(validate_discovery(self.result), self.result)

    def test_deterministic(self):
        again = eng.normalize_discovery(TARGET, 1, self.ctx, round1_responses(self.ctx))
        self.assertEqual(self.result, again)

    def test_no_body_leaks(self):
        import json
        blob = json.dumps(self.result)
        self.assertNotIn('shell', blob)
        self.assertNotIn('AdminComponent', blob)
        self.assertNotIn('profile.title.label', blob)

    def test_object_reference_endpoint(self):
        eps = {e['path']: e for e in self.result['server_endpoints']}
        self.assertTrue(eps['/api/BasketItems/:id']['object_reference_candidate'])

    def test_robots_and_sitemap_endpoints_present(self):
        paths = {e['path'] for e in self.result['server_endpoints']}
        for expected in ('/ftp', '/administration', '/sitemap-page', '/public/report',
                         '/api/Users', '/rest/user/whoami'):
            self.assertIn(expected, paths)

    def test_metrics_counts(self):
        m = self.result['scan_metrics']
        self.assertEqual(m['client_routes'], len(self.result['client_routes']))
        self.assertEqual(m['server_endpoints'], len(self.result['server_endpoints']))

    def test_validator_rejects_cross_origin_source(self):
        bad = eng.normalize_discovery(TARGET, 1, self.ctx, round1_responses(self.ctx))
        bad['sources'][0]['url'] = 'http://evil.example/robots.txt'
        with self.assertRaises(ValueError):
            validate_discovery(bad)

    def test_validator_rejects_query_in_url(self):
        bad = eng.normalize_discovery(TARGET, 1, self.ctx, round1_responses(self.ctx))
        bad['sources'][0]['url'] = bad['sources'][0]['url'] + '?x=1'
        with self.assertRaises(ValueError):
            validate_discovery(bad)

    def test_validator_rejects_bad_round(self):
        bad = dict(self.result)
        bad['round'] = 3
        with self.assertRaises(ValueError):
            validate_discovery(bad)


STAGE_6_WPT_DISCOVERY_ACCEPTANCE = True  # placeholder gate symbol (full gate in Phase 2)

if __name__ == '__main__':
    unittest.main()
