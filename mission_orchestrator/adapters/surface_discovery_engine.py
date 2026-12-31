"""Pure, deterministic surface-discovery parser (WS-DISC-1).

Loaded BEFORE the sandbox filesystem/network lockdown, exactly like
``bounded_profile.py``: this module has NO network client and performs NO I/O.
Every planned request is executed by the authorized Stage 6 broker; this module
only (a) plans the bounded request set as a pure function of the sealed previous
round, and (b) extracts a bounded set of STRINGS from broker-captured bodies. The
bodies themselves never leave the sandbox — only extracted strings, ``body_sha256``
and ``body_bytes_observed`` do.

Determinism (CLAUDE.md invariant 1): identical inputs -> identical outputs. No
randomness; the SPA-baseline path is derived from ``sha256_hex`` of the target. No
``eval``/``exec``/JS engine: JavaScript is scanned with a small closed string-literal
tokenizer plus regexes, with hard bounds on tokens processed and literal length.

Sealing (CLAUDE.md invariant 2) uses the canonical UTF8-sorted-JSON SHA-256 shared
across the repo. ``canonical_json`` / ``sha256_hex`` here are byte-identical to
``pentest_subsystem/boundary_contract`` (the repo's standard per-module copy); this
is NOT a bespoke hash. New domains: ``APTS_WPT_SURFACE_DISCOVERY_V1`` /
``APTS_WPT_DISCOVERY_CONTEXT_V1``.
"""
from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

try:  # package form (sandbox worker / services) or flat adapters/ on sys.path (tests)
    from adapters import bundle_version_signatures as _bvs
except ImportError:  # pragma: no cover - flat import layout
    import bundle_version_signatures as _bvs

SCHEMA_VERSION = 'web-surface-discovery-v1'
APTS_WPT_SURFACE_DISCOVERY_V1 = 'APTS_WPT_SURFACE_DISCOVERY_V1'
APTS_WPT_DISCOVERY_CONTEXT_V1 = 'APTS_WPT_DISCOVERY_CONTEXT_V1'

# Bounded request limits (mirrored by the Stage 6 profile in tool_registry).
MAX_SCRIPT_PATHS = 4
MAX_D2_REQUESTS = 24
# AV-C (live 2026-12-31): Angular core can live in a chunk the entry script imports
# statically (rolldown/esbuild), not listed in the HTML. Round 1 records at most
# this many same-origin static imports; round 2 fetches them (only when round 1
# observed no framework version) before its endpoint verifications.
MAX_SCRIPT_IMPORTS = 4
SCRIPT_MAX_BYTES = 2_097_152
TEXT_MAX_BYTES = 65_536

# Parser bounds so a hostile/huge bundle can never blow up the sealed result.
MAX_JS_TOKENS = 200_000
MAX_LITERAL_LEN = 512
MAX_ROUTES = 200
MAX_ENDPOINTS = 200
MAX_DROPPED = 200

WELL_KNOWN_PATHS = ('/robots.txt', '/sitemap.xml', '/.well-known/security.txt')

# Static asset extensions that are never server endpoints / routes.
_ASSET_EXT = ('.js', '.mjs', '.css', '.map', '.png', '.jpg', '.jpeg', '.gif',
              '.svg', '.ico', '.woff', '.woff2', '.ttf', '.eot', '.webp')

# Deny list for round-2 verification GETs: never request something that reads as a
# state change, even though discovery is GET-only (defense in depth, deterministic).
_D2_DENY = re.compile(r'(?i)(logout|signout|sign-out|delete|remove|reset|destroy|unsubscribe)')

# First-segment allow prefixes that make a "/..."-literal a likely server endpoint
# even without a nearby HTTP-call marker.
_ENDPOINT_PREFIXES = {'api', 'rest', 'graphql', 'auth', 'oauth', 'b2b',
                      'file-upload', 'upload', 'ftp', 'socket.io'}
_VERSION_PREFIX = re.compile(r'(?i)^v[0-9]+$')

# HTTP-call markers; a "/..."-literal within ~80 chars after one of these is an endpoint.
_HTTP_MARKERS = ('fetch(', 'axios', '.get(', '.post(', '.put(', '.patch(',
                 '.delete(', '.request(', 'XMLHttpRequest', 'http.')
_METHOD_CALL = {'.get(': 'GET', '.post(': 'POST', '.put(': 'PUT',
                '.patch(': 'PATCH', '.delete(': 'DELETE'}

# Object-reference parameter names (BAC/IDOR signal), same family as WS3-B.
_OBJECT_REF_PARAM = re.compile(r'(?i)^(?:id|[a-z0-9]*_id|[a-z0-9]*id|uid|guid|uuid|ref|key)$')

_VERIFICATIONS = ('CONFIRMED', 'SPA_FALLBACK', 'AUTH_REQUIRED', 'REDIRECT',
                  'NOT_FOUND', 'SERVER_ERROR', 'UNVERIFIED_PARAMETERIZED', 'INCONCLUSIVE')


# --- canonical sealing (byte-identical to boundary_contract) -------------------
def canonical_json(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def sha256_hex(value) -> str:
    raw = value if isinstance(value, str) else canonical_json(value)
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()


# --- origin / scope helpers ----------------------------------------------------
def _origin(target: str) -> str:
    u = urlsplit(str(target))
    return '%s://%s' % (u.scheme, u.netloc)


def _normalize_prefix(scope_prefix) -> str:
    p = str(scope_prefix or '/')
    if not p.startswith('/'):
        p = '/' + p
    return p


def _same_origin_path(target: str, value: str, scope_prefix: str):
    """Return a same-origin, under-prefix, query/fragment-stripped PATH, or None."""
    if not isinstance(value, str) or not value:
        return None
    u = urlsplit(value)
    if u.netloc:
        # absolute URL: must match target origin
        if '%s://%s' % (u.scheme, u.netloc) != _origin(target):
            return None
        path = u.path or '/'
    else:
        path = value.split('#', 1)[0].split('?', 1)[0]
        if not path.startswith('/'):
            # relative fragment/link: anchor under root
            path = '/' + path.lstrip('./')
    if not path.startswith(scope_prefix):
        return None
    if any(ord(c) < 32 for c in path) or len(path) > 500:
        return None
    return path


def _script_priority(path: str):
    name = path.rsplit('/', 1)[-1].lower()
    if name.startswith('main'):
        return (0, path)
    if name.startswith('app'):
        return (1, path)
    if name.startswith('runtime'):
        return (2, path)
    return (3, path)


def _target_prefix(target: str) -> str:
    """The target's own path prefix (no trailing slash), '' for an origin root."""
    return (urlsplit(str(target)).path or '/').rstrip('/')


def spa_baseline_path(target: str) -> str:
    """Deterministic path, anchored under the target prefix, that practically cannot
    exist on the server (so a 200 means an SPA/soft-404 fallback, not a real page)."""
    digest = sha256_hex({'hash_domain': APTS_WPT_SURFACE_DISCOVERY_V1,
                         'purpose': 'spa-baseline', 'target': str(target)})
    return (_target_prefix(target) or '') + '/' + digest[:24]


# --- discovery context ---------------------------------------------------------
def derive_discovery_context(target: str, scope_prefix, enumeration_result: dict) -> dict:
    """Pure projection of the sealed enumeration (v5) result into a discovery plan seed."""
    if not isinstance(enumeration_result, dict):
        raise ValueError('INVALID_ENUMERATION_RESULT')
    prefix = _normalize_prefix(scope_prefix)

    scripts, links, forms = [], [], []
    well_known = {}
    observations = enumeration_result.get('observations') or []
    for obs in observations:
        if not isinstance(obs, dict):
            continue
        url = obs.get('url') or ''
        path = urlsplit(str(url)).path or '/'
        if path in WELL_KNOWN_PATHS or path == '/':
            if obs.get('status_code') is not None:
                well_known[path] = int(obs['status_code'])
        for src in obs.get('script_sources') or ():
            p = _same_origin_path(target, str(src), prefix)
            if p and p not in scripts:
                scripts.append(p)
    # Optional HTML links (not carried by sealed v5 today; supported additively).
    for link in enumeration_result.get('html_links') or ():
        p = _same_origin_path(target, str(link), prefix)
        if p and p not in links:
            links.append(p)
    for form in enumeration_result.get('forms') or ():
        if not isinstance(form, dict):
            continue
        p = _same_origin_path(target, str(form.get('action') or form.get('endpoint') or ''), prefix)
        if p and p not in forms:
            forms.append(p)

    script_paths = sorted(set(scripts), key=_script_priority)[:MAX_SCRIPT_PATHS]
    core = {
        'source_enumeration_result_sha256': sha256_hex(enumeration_result),
        'target': str(target),
        'scope_prefix': prefix,
        'script_paths': script_paths,
        'html_links': sorted(set(links)),
        'form_actions': sorted(set(forms)),
        'well_known_present': {k: well_known[k] for k in sorted(well_known)},
    }
    core['discovery_context_sha256'] = sha256_hex(
        {'hash_domain': APTS_WPT_DISCOVERY_CONTEXT_V1, 'core': core})
    return core


# --- request planning ----------------------------------------------------------
_STATIC_IMPORT = re.compile(r'(?:\bfrom|\bimport)\s*["\'`]((?:\.{1,2}/|/)[^"\'`\s?#]{1,200}\.m?js)["\'`]')
_RUNTIME_LIKE = re.compile(r'(?i)(runtime|polyfill)')


def extract_script_imports(js_text: str, script_path: str) -> list:
    """Same-origin STATIC import specifiers of one fetched script, resolved to paths.

    Pure and bounded: only ``from"./x.js"`` / ``import"./x.js"`` forms (never
    dynamic ``import(...)`` lazy chunks), relative or root-absolute, ``.js``/``.mjs``.
    Order of first appearance; runtime/polyfill chunks are ranked last (they never
    carry the framework core). Scope filtering happens in ``normalize_discovery``.
    """
    import posixpath
    base = posixpath.dirname(script_path or '/') or '/'
    seen, out = set(), []
    for m in _STATIC_IMPORT.finditer((js_text or '')[:SCRIPT_MAX_BYTES]):
        spec = m.group(1)
        if '..' in spec.split('/'):
            continue  # never climb out of the script's directory
        path = spec if spec.startswith('/') else posixpath.normpath(posixpath.join(base, spec))
        if not path.startswith('/') or '..' in path.split('/') or path in seen:
            continue
        seen.add(path)
        out.append(path)
        if len(out) >= 64:
            break
    return sorted(out, key=lambda p: (bool(_RUNTIME_LIKE.search(p.rsplit('/', 1)[-1])), out.index(p)))


def plan_discovery_requests(target: str, round: int, discovery_context: dict,
                            round1_result: dict = None) -> list:
    if round not in (1, 2):
        raise ValueError('INVALID_DISCOVERY_ROUND')
    if not isinstance(discovery_context, dict):
        raise ValueError('INVALID_DISCOVERY_CONTEXT')
    origin = _origin(target)

    def item(path, purpose, cap):
        return {'method': 'GET', 'url': origin + path, 'path': path,
                'purpose': purpose, 'max_response_bytes': cap, 'follow_redirects': False}

    if round == 1:
        # Anchor well-known probes under the target's own path prefix so a prefixed
        # scope (e.g. /WebGoat) never issues a request at the origin root.
        prefix = _target_prefix(target)
        plan = [item(prefix + p, purpose, TEXT_MAX_BYTES) for p, purpose in (
            ('/robots.txt', 'robots'),
            ('/sitemap.xml', 'sitemap'),
            ('/.well-known/security.txt', 'security_txt'))]
        plan.append(item(spa_baseline_path(target), 'spa_baseline', TEXT_MAX_BYTES))
        for sp in (discovery_context.get('script_paths') or [])[:MAX_SCRIPT_PATHS]:
            plan.append(item(sp, 'script', SCRIPT_MAX_BYTES))
        return plan

    # round 2: static (placeholder-free) endpoint candidates from round 1.
    prefix = _normalize_prefix(discovery_context.get('scope_prefix', '/'))
    source_rank = {'robots_disallow': 0, 'sitemap_loc': 1, 'js_literal': 2, 'html_link': 3}
    candidates = {}
    for ep in (round1_result or {}).get('server_endpoints', []) or []:
        path = ep.get('path')
        if not isinstance(path, str) or ':' in path or '{' in path:
            continue  # never probe a parameterized endpoint
        if not path.startswith(prefix):
            continue
        if _D2_DENY.search(path):
            continue
        rank = source_rank.get(ep.get('source'), 9)
        if path not in candidates or rank < candidates[path]:
            candidates[path] = rank
    imports = [p for p in ((round1_result or {}).get('script_imports') or [])
               if isinstance(p, str) and p.startswith(prefix)][:MAX_SCRIPT_IMPORTS]
    ordered = sorted(candidates, key=lambda p: (candidates[p], p))[:MAX_D2_REQUESTS - len(imports)]
    return ([item(p, 'script', SCRIPT_MAX_BYTES) for p in imports]
            + [item(p, 'verify', TEXT_MAX_BYTES) for p in ordered])


# --- well-known parsers --------------------------------------------------------
def parse_robots(text: str) -> dict:
    disallow, allow, sitemaps = [], [], []
    for raw in str(text or '').splitlines()[:5000]:
        line = raw.split('#', 1)[0].strip()
        if not line or ':' not in line:
            continue
        key, _, value = line.partition(':')
        key = key.strip().lower()
        value = value.strip()
        if key == 'disallow' and value.startswith('/') and value not in disallow:
            disallow.append(value[:500])
        elif key == 'allow' and value.startswith('/') and value not in allow:
            allow.append(value[:500])
        elif key == 'sitemap' and value and value not in sitemaps:
            sitemaps.append(value[:2048])
    return {'disallow': disallow[:MAX_ENDPOINTS], 'allow': allow[:MAX_ENDPOINTS],
            'sitemaps': sitemaps[:50]}


def parse_sitemap(body: str, content_type: str = '') -> dict:
    body = str(body or '')
    if 'html' in str(content_type or '').lower() or re.search(r'(?i)<!doctype\s+html|<html\b', body[:2048]):
        return {'status': 'NOT_A_SITEMAP', 'locs': []}
    if re.search(r'(?i)<!doctype|<!entity', body):
        raise ValueError('UNSAFE_SITEMAP_ENTITY')
    locs = []
    try:
        parser = ET.XMLParser()  # default; no entity resolution of external refs
        root = ET.fromstring(body.encode('utf-8', 'replace'), parser=parser)
    except ET.ParseError:
        return {'status': 'NOT_A_SITEMAP', 'locs': []}
    for el in root.iter():
        tag = el.tag.rsplit('}', 1)[-1].lower()
        if tag == 'loc' and el.text:
            loc = el.text.strip()[:2048]
            if loc and loc not in locs:
                locs.append(loc)
        if len(locs) >= MAX_ENDPOINTS:
            break
    return {'status': 'OK', 'locs': locs}


def parse_security_txt(text: str) -> dict:
    contact, policy = [], []
    for raw in str(text or '').splitlines()[:1000]:
        line = raw.split('#', 1)[0].strip()
        if ':' not in line:
            continue
        key, _, value = line.partition(':')
        key = key.strip().lower()
        value = value.strip()[:500]
        if key == 'contact' and value and value not in contact:
            contact.append(value)
        elif key == 'policy' and value and value not in policy:
            policy.append(value)
    return {'contact': contact[:20], 'policy': policy[:20]}


# --- JavaScript surface extraction (closed string tokenizer + regex) -----------
def _mask_comments(s: str) -> str:
    out = list(s)
    i, n, in_str = 0, len(s), None
    while i < n:
        c = s[i]
        if in_str is not None:
            if c == '\\':
                i += 2
                continue
            if c == in_str:
                in_str = None
            i += 1
            continue
        if c in ('"', "'", '`'):
            in_str = c
            i += 1
            continue
        if c == '/' and i + 1 < n and s[i + 1] == '/':
            while i < n and s[i] not in '\n\r':
                out[i] = ' '
                i += 1
            continue
        if c == '/' and i + 1 < n and s[i + 1] == '*':
            while i < n and not (s[i] == '*' and i + 1 < n and s[i + 1] == '/'):
                if s[i] not in '\n\r':
                    out[i] = ' '
                i += 1
            if i + 1 < n:
                out[i] = ' '
                out[i + 1] = ' '
                i += 2
            continue
        i += 1
    return ''.join(out)


def _literals(s: str):
    """Yield (value, start, end) for "..", '..' and template literals (${..} -> :param)."""
    res = []
    i, n = 0, len(s)
    while i < n and len(res) < MAX_JS_TOKENS:
        c = s[i]
        if c in ('"', "'", '`'):
            q = c
            start = i
            i += 1
            buf = []
            while i < n:
                ch = s[i]
                if ch == '\\':
                    if i + 1 < n:
                        buf.append(s[i + 1])
                        i += 2
                        continue
                    i += 1
                    continue
                if q == '`' and ch == '$' and i + 1 < n and s[i + 1] == '{':
                    depth, j = 1, i + 2
                    while j < n and depth > 0:
                        if s[j] == '{':
                            depth += 1
                        elif s[j] == '}':
                            depth -= 1
                        j += 1
                    buf.append(':param')
                    i = j
                    continue
                if ch == q:
                    i += 1
                    break
                buf.append(ch)
                i += 1
                if len(buf) > MAX_LITERAL_LEN:
                    break
            res.append((''.join(buf)[:MAX_LITERAL_LEN], start, i))
        else:
            i += 1
    return res


def _normalize_path_params(path: str):
    segs = path.split('/')
    out, params = [], []
    for seg in segs:
        if seg == '':
            out.append('')
            continue
        if seg == ':param':
            out.append(':param')
            params.append('param')
            continue
        if seg.startswith(':'):
            name = re.sub(r'[^A-Za-z0-9_]', '', seg[1:]) or 'param'
            out.append(':' + name)
            params.append(name)
            continue
        m = re.fullmatch(r'\{([A-Za-z0-9_]+)\}', seg)
        if m:
            out.append(':' + m.group(1))
            params.append(m.group(1))
            continue
        if re.fullmatch(r'[0-9]+', seg):
            out.append(':id')
            params.append('id')
            continue
        out.append(seg)
    norm = '/'.join(out)
    if len(norm) > 1 and norm.endswith('/'):
        norm = norm.rstrip('/')
    return (norm or '/'), params


def _is_asset(path: str) -> bool:
    low = path.lower().split('?', 1)[0]
    return low.endswith(_ASSET_EXT)


def _valid_endpoint_literal(val: str) -> bool:
    if not val.startswith('/') or '//' in val or ' ' in val:
        return False
    if not re.fullmatch(r'/[A-Za-z0-9._~\-:/{}]+', val):
        return False
    for seg in val.split('/'):
        if ':' in seg and not re.fullmatch(r':[A-Za-z0-9_]+', seg):
            return False  # e.g. socket.io-client:url
    return True


def _looks_like_route(val: str) -> bool:
    """A client-route path literal: absolute, not a protocol-relative URL, not a
    static asset, no whitespace, path-safe chars only. Used for Angular routerLink
    values (classic templates and Ivy AOT compiled instruction arrays)."""
    if not isinstance(val, str) or len(val) < 2 or not val.startswith('/'):
        return False
    if '//' in val or ' ' in val or _is_asset(val):
        return False
    return bool(re.fullmatch(r'/[A-Za-z0-9._~:%{}\-/]+', val))


def extract_js_surface(js_text: str) -> dict:
    s = _mask_comments(str(js_text or ''))
    literals = _literals(s)
    routes, endpoints = {}, {}

    def add_route(value, source='js_router'):
        r = value.strip()
        if r and not r.startswith('/'):
            r = '/' + r
        norm, params = _normalize_path_params(r)
        if norm in routes:
            return
        if len(routes) >= MAX_ROUTES:
            return
        routes[norm] = {'route': norm, 'parameters': params, 'source': source}

    def add_endpoint(path, method, inferred, source='js_literal'):
        norm, params = _normalize_path_params(path)
        entry = endpoints.get(norm)
        if entry is None:
            if len(endpoints) >= MAX_ENDPOINTS:
                return
            entry = endpoints[norm] = {'path': norm, 'methods': set(), 'parameters': params,
                                       'source': source, 'method_inferred': inferred}
        entry['methods'].add(method)
        if inferred:
            entry['method_inferred'] = True

    for val, start, end in literals:
        preceding = s[max(0, start - 48):start]
        nxt = s[end:end + 200]
        before80 = s[max(0, start - 80):start]

        # --- routes ---
        rm = re.search(r'\bpath\s*([:=])\s*$', preceding)
        if rm:
            sep = rm.group(1)
            route_val = val.strip().replace('**', '').replace('*', '')
            if sep == '=':
                add_route(route_val)  # <Route path="...">
            elif re.search(r'\b(component|children|loadChildren|loadComponent|redirectTo|'
                           r'canActivate|element)\b|\bname\s*:|\bcomponent\s*:', nxt):
                add_route(route_val)

        # --- Angular routerLink (additive; covers Ivy AOT compiled templates) ---
        # classic:   routerLink="/administration"   routerLink='/contact'
        # Ivy array: `routerLink`,`/score-board`     [1,`routerLink`,`/photo-wall`]
        # The route path is a static literal immediately preceded by a `routerLink`
        # token/attribute; bound forms ([routerLink]="expr") carry no literal and are
        # correctly skipped. Static-asset and malformed values are filtered.
        if val.startswith('/') and 'routerLink' in before80 and _looks_like_route(val):
            add_route(val, source='js_router_link')

        # --- server endpoints ---
        path = val
        if not path.startswith('/'):
            # Template literal whose dynamic prefix (e.g. `${this.hostServer}`) tokenized
            # to a leading ':param', so the real endpoint begins at the first recognised
            # API-prefix segment: `${host}/rest/basket/${id}` -> ':param/rest/basket/:param'
            # -> /rest/basket/:param. Re-anchor ONLY when everything before that segment is
            # interpolation/empty (a genuine host-prefixed path) and the value is not an
            # absolute URL (keeps cross-origin literals out). Additive: '/'-leading literals
            # keep their exact prior behaviour (path = val). Deterministic, no I/O.
            if '://' in path:
                continue
            segs = path.split('/')
            anchor = None
            for idx, seg in enumerate(segs):
                if seg.lower() in _ENDPOINT_PREFIXES or _VERSION_PREFIX.match(seg):
                    anchor = idx
                    break
            if anchor is None or not all(s in ('', ':param') for s in segs[:anchor]):
                continue
            path = '/' + '/'.join(segs[anchor:])
        # simple concatenation: "/api/BasketItems/" + ident  -> /api/BasketItems/:ident
        if path.endswith('/'):
            cm = re.match(r'\s*\+\s*([A-Za-z_$][\w$]*)', nxt)
            if cm:
                ident = re.sub(r'[^A-Za-z0-9_]', '', cm.group(1).split('.')[-1]) or 'param'
                path = path + ':' + ident
        if not _valid_endpoint_literal(path) or _is_asset(path):
            continue
        first_seg = path.split('/', 2)[1] if len(path.split('/')) > 1 else ''
        prefix_ok = first_seg.lower() in _ENDPOINT_PREFIXES or bool(_VERSION_PREFIX.match(first_seg))
        marker = any(mk in before80 for mk in _HTTP_MARKERS)
        if not (prefix_ok or marker):
            continue
        # method inference
        method, inferred = 'GET', False
        mm = re.search(r'''(?i)['"](GET|POST|PUT|PATCH|DELETE)['"]''', before80)
        for call, verb in _METHOD_CALL.items():
            if call in before80:
                method, inferred = verb, True
        if mm and not inferred:
            method, inferred = mm.group(1).upper(), True
        add_endpoint(path, method, inferred)

    route_list = [routes[k] for k in sorted(routes)]
    endpoint_list = []
    for k in sorted(endpoints):
        e = endpoints[k]
        endpoint_list.append({'path': e['path'], 'methods': sorted(e['methods']),
                              'parameters': e['parameters'], 'source': e['source'],
                              'method_inferred': bool(e['method_inferred'])})
    return {'client_routes': route_list[:MAX_ROUTES], 'server_endpoints': endpoint_list[:MAX_ENDPOINTS]}


def route_mode_hint(js_text: str, root_html: str = '') -> str:
    blob = (str(js_text or '') + '\n' + str(root_html or ''))
    if re.search(r'useHash\b|HashLocationStrategy|createWebHashHistory|HashRouter', blob):
        return 'hash'
    if re.search(r'PathLocationStrategy|createWebHistory|createBrowserHistory|BrowserRouter', blob):
        return 'history'
    return 'unknown'


# --- D2 classification ---------------------------------------------------------
def classify_verification(response: dict, baseline: dict, root: dict = None) -> str:
    if not isinstance(response, dict):
        return 'INCONCLUSIVE'
    status = response.get('status_code')
    if status is None or response.get('error'):
        return 'INCONCLUSIVE'
    status = int(status)
    if status in (401, 403):
        return 'AUTH_REQUIRED'
    if status in (301, 302, 303, 307, 308):
        return 'REDIRECT'
    if status in (404, 410):
        return 'NOT_FOUND'
    if 500 <= status <= 599:
        return 'SERVER_ERROR'
    if 200 <= status < 300:
        baseline = baseline or {}
        ref_hashes = {h for h in (baseline.get('body_sha256'),
                                  (root or {}).get('body_sha256')) if h}
        if status == baseline.get('status_code'):
            if response.get('body_sha256') and response['body_sha256'] in ref_hashes:
                return 'SPA_FALLBACK'
            rct = (response.get('content_type') or '').lower()
            bct = (baseline.get('content_type') or '').lower()
            rb, bb = response.get('body_bytes'), baseline.get('body_bytes')
            if 'text/html' in rct and 'text/html' in bct and rb and bb:
                if abs(rb - bb) <= max(1, int(bb * 0.02)):
                    return 'SPA_FALLBACK'
        return 'CONFIRMED'
    return 'INCONCLUSIVE'


# --- final result assembly -----------------------------------------------------
def _source_entry(resp: dict) -> dict:
    extracted = resp.get('_extracted') or {}
    return {'url': resp.get('url', ''), 'path': resp.get('path', ''),
            'purpose': resp.get('purpose', ''),
            'status_code': resp.get('status_code'),
            'body_sha256': str(resp.get('body_sha256') or ''),
            'body_bytes_observed': int(resp.get('body_bytes_observed') or 0),
            'truncated': bool(resp.get('truncated')),
            'extracted': {'client_routes': int(extracted.get('client_routes', 0)),
                          'server_endpoints': int(extracted.get('server_endpoints', 0))}}


def normalize_discovery(target: str, round: int, discovery_context: dict,
                        responses: list, round1_result: dict = None) -> dict:
    """Assemble the sealed-safe ``web-surface-discovery-v1`` result. Bodies never escape."""
    if round not in (1, 2):
        raise ValueError('INVALID_DISCOVERY_ROUND')
    if not isinstance(discovery_context, dict):
        raise ValueError('INVALID_DISCOVERY_CONTEXT')
    if not isinstance(responses, list):
        raise ValueError('INVALID_DISCOVERY_RESPONSES')

    prefix = _normalize_prefix(discovery_context.get('scope_prefix', '/'))
    sources, dropped = [], []
    routes_by_key, endpoints_by_key = {}, {}
    baseline = {'path': spa_baseline_path(target), 'status_code': None,
                'body_sha256': '', 'body_bytes': 0, 'content_type': ''}
    root = None
    route_mode = 'unknown'
    root_html = ''
    bundle_hits = []  # AV-1: (source_path, hits) — strings only, bodies never escape
    import_candidates = []  # AV-C: static import paths of round-1 scripts

    def drop(value, reason):
        if len(dropped) < MAX_DROPPED:
            dropped.append({'value': str(value)[:500], 'reason': reason})

    def keep_path(p):
        q = _same_origin_path(target, p, prefix)
        if q is None:
            drop(p, 'DROPPED_OUT_OF_SCOPE')
        return q

    def add_endpoint(path, methods, source, parameters=None, verification=None,
                     status_code=None, method_inferred=False):
        q = keep_path(path if path.startswith('/') else '/' + path)
        if q is None:
            return
        norm, derived = _normalize_path_params(q)
        params = parameters if parameters is not None else derived
        entry = endpoints_by_key.get(norm)
        if entry is None:
            if len(endpoints_by_key) >= MAX_ENDPOINTS:
                return
            entry = endpoints_by_key[norm] = {
                'path': norm, 'methods': set(), 'source': source,
                'parameters': list(params),
                'object_reference_candidate': any(_OBJECT_REF_PARAM.match(p) for p in params),
                'verification': verification or ('UNVERIFIED_PARAMETERIZED' if params else 'INCONCLUSIVE'),
                'method_inferred': bool(method_inferred)}
        for m in methods:
            entry['methods'].add(m)
        if status_code is not None:
            entry['status_code'] = int(status_code)
        if verification is not None:
            entry['verification'] = verification

    def add_route(route, source, parameters, source_url=''):
        if route in routes_by_key:
            return
        if len(routes_by_key) >= MAX_ROUTES:
            return
        routes_by_key[route] = {'route': route, 'route_mode': route_mode, 'source': source,
                                'source_url': source_url, 'parameters': list(parameters)}

    if round == 1:
        # First pass: establish route mode from scripts + any root html.
        for resp in responses:
            if isinstance(resp, dict) and resp.get('purpose') == 'script':
                route_mode = route_mode_hint(resp.get('body_text') or '', root_html) \
                    if route_mode == 'unknown' else route_mode
        for resp in responses:
            if not isinstance(resp, dict):
                continue
            purpose = resp.get('purpose')
            body = resp.get('body_text') or ''
            ctype = resp.get('content_type') or ''
            if purpose == 'spa_baseline':
                baseline = {'path': resp.get('path', baseline['path']),
                            'status_code': resp.get('status_code'),
                            'body_sha256': str(resp.get('body_sha256') or ''),
                            'body_bytes': int(resp.get('body_bytes_observed') or 0),
                            'content_type': ctype}
                sources.append(_source_entry(resp))
            elif purpose == 'root':
                root = {'body_sha256': str(resp.get('body_sha256') or ''),
                        'body_bytes': int(resp.get('body_bytes_observed') or 0),
                        'content_type': ctype}
                root_html = body
            elif purpose == 'robots':
                parsed = parse_robots(body)
                for d in parsed['disallow']:
                    add_endpoint(d, ['GET'], 'robots_disallow')
                sources.append(_source_entry(resp))
            elif purpose == 'sitemap':
                parsed = parse_sitemap(body, ctype)
                if parsed['status'] == 'OK':
                    for loc in parsed['locs']:
                        q = keep_path(loc)
                        if q is not None:
                            add_endpoint(q, ['GET'], 'sitemap_loc')
                sources.append(_source_entry(resp))
            elif purpose == 'security_txt':
                parse_security_txt(body)
                sources.append(_source_entry(resp))
            elif purpose == 'script':
                surface = extract_js_surface(body)
                spath = resp.get('path') or urlsplit(resp.get('url', '')).path or '/'
                bundle_hits.append((spath, _bvs.scan_bundle(body)))
                if not resp.get('truncated'):
                    import_candidates.extend(extract_script_imports(body, spath))
                resp = dict(resp)
                resp['_extracted'] = {'client_routes': len(surface['client_routes']),
                                      'server_endpoints': len(surface['server_endpoints'])}
                for r in surface['client_routes']:
                    add_route(r['route'], 'js_router', r['parameters'], resp.get('url', ''))
                for e in surface['server_endpoints']:
                    add_endpoint(e['path'], e['methods'], 'js_literal',
                                 parameters=e['parameters'], method_inferred=e['method_inferred'])
                sources.append(_source_entry(resp))
    else:  # round 2 verification
        prior = (round1_result or {})
        for e in prior.get('server_endpoints', []) or []:
            if isinstance(e, dict):
                add_endpoint(e.get('path', ''), e.get('methods', ['GET']), e.get('source', 'js_literal'),
                             parameters=e.get('parameters', []),
                             verification=e.get('verification'),
                             method_inferred=e.get('method_inferred', False))
        for r in prior.get('client_routes', []) or []:
            if isinstance(r, dict):
                add_route(r.get('route', '/'), r.get('source', 'js_router'),
                          r.get('parameters', []), r.get('source_url', ''))
        base = prior.get('baseline') or baseline
        for resp in responses:
            if isinstance(resp, dict) and resp.get('purpose') == 'script':
                # AV-C: imported chunk — version scan only (bodies never escape).
                spath = resp.get('path') or urlsplit(resp.get('url', '')).path or '/'
                bundle_hits.append((spath, _bvs.scan_bundle(resp.get('body_text') or '')))
                sources.append(_source_entry(resp))
        for resp in responses:
            if not isinstance(resp, dict) or resp.get('purpose') != 'verify':
                continue
            path = resp.get('path') or urlsplit(resp.get('url', '')).path
            verdict = classify_verification(
                {'status_code': resp.get('status_code'),
                 'body_sha256': resp.get('body_sha256'),
                 'content_type': resp.get('content_type'),
                 'body_bytes': resp.get('body_bytes_observed'),
                 'error': resp.get('error')}, base, root)
            add_endpoint(path, ['GET'], 'robots_disallow' if path else 'js_literal',
                         verification=verdict, status_code=resp.get('status_code'))
        baseline = base

    client_routes = [routes_by_key[k] for k in sorted(routes_by_key)]
    server_endpoints = []
    for k in sorted(endpoints_by_key):
        e = endpoints_by_key[k]
        item = {'path': e['path'], 'methods': sorted(e['methods']) or ['GET'],
                'source': e['source'], 'parameters': e['parameters'],
                'object_reference_candidate': bool(e['object_reference_candidate']),
                'verification': e['verification'], 'method_inferred': bool(e.get('method_inferred'))}
        if 'status_code' in e:
            item['status_code'] = e['status_code']
        server_endpoints.append(item)

    verified = sum(1 for e in server_endpoints if e['verification'] == 'CONFIRMED')
    spa_fallback = sum(1 for e in server_endpoints if e['verification'] == 'SPA_FALLBACK')
    bytes_observed = sum(s['body_bytes_observed'] for s in sources)
    performed = sum(1 for r in responses if isinstance(r, dict) and r.get('status_code') is not None)

    result = {
        'schema_version': SCHEMA_VERSION,
        'target': str(target),
        'mode': 'discovery',
        'round': int(round),
        'discovery_context_sha256': str(discovery_context.get('discovery_context_sha256') or ''),
        'source_enumeration_result_sha256': str(discovery_context.get('source_enumeration_result_sha256') or ''),
        'baseline': {'path': baseline.get('path', ''),
                     'status_code': baseline.get('status_code'),
                     'body_sha256': str(baseline.get('body_sha256') or ''),
                     'body_bytes': int(baseline.get('body_bytes') or 0),
                     'content_type': str(baseline.get('content_type') or '')},
        'sources': sources[:MAX_SCRIPT_PATHS + len(WELL_KNOWN_PATHS) + 2],
        'client_routes': client_routes,
        'server_endpoints': server_endpoints,
        'dropped': dropped,
        'scan_metrics': {
            'scan_status': 'COMPLETED' if performed >= len(responses) and responses else 'PARTIAL',
            'requests_planned': len(responses),
            'requests_performed': performed,
            'request_budget': len(responses),
            'bytes_observed': int(bytes_observed),
            'client_routes': len(client_routes),
            'server_endpoints': len(server_endpoints),
            'verified': verified,
            'spa_fallback': spa_fallback,
            'dropped': len(dropped)},
        'limitations': ['static extraction only; routes built at runtime may be missed',
                        'no JavaScript executed',
                        'parameterized endpoints not requested',
                        'non-GET methods recorded, never requested'],
    }
    # AV-1: framework versions read from bundles already captured above (no extra
    # request). Emitted only when something was observed, so a result without a
    # version finding stays byte-identical to the pre-AV shape.
    technology_versions = _bvs.decide(bundle_hits)
    if round == 1 and not any(t.get('status') == 'OBSERVED' for t in technology_versions or ()):
        fetched = {s_['path'] for s_ in sources if s_['purpose'] == 'script'}
        imports = []
        for p in import_candidates:
            if p in fetched or p in imports or _same_origin_path(target, p, prefix) is None:
                continue
            imports.append(p)
        imports = sorted(imports, key=lambda p: (bool(_RUNTIME_LIKE.search(p.rsplit('/', 1)[-1])),
                                                 imports.index(p)))[:MAX_SCRIPT_IMPORTS]
        if imports:
            result['script_imports'] = imports
    if technology_versions:
        result['technology_versions'] = technology_versions
        result['limitations'].append('framework version is a literal observed in a same-origin '
                                     'script, not runtime-verified')
    return result


# --- sandbox frame bridge (mirrors bounded_profile.parse_batch, discovery-only) --
def _parse_http_frame(raw: bytes):
    head, _, body = raw.partition(b'\r\n\r\n')
    lines = head.split(b'\r\n')
    status = None
    m = re.match(rb'HTTP/1\.[01] ([1-5][0-9]{2})', lines[0]) if lines else None
    if m:
        status = int(m.group(1))
    ctype = ''
    for line in lines[1:]:
        if line.lower().startswith(b'content-type:'):
            ctype = line.split(b':', 1)[1].strip().decode('latin-1', 'ignore')[:120]
            break
    return status, ctype, body


NETWORK_BINDING_KEYS = ('connected', 'peer_ip', 'response_bytes', 'response_sha256',
                        'byte_limit_reached')


def parse_discovery_batch(observation: dict, data: bytes) -> dict:
    """Decode broker frames into per-purpose responses and assemble the sealed result.

    Runs inside the sandbox worker. Bodies are decoded only to extract bounded
    strings and digests; ``normalize_discovery`` never puts a body in its output.
    Frames may exceed six (discovery round 2 verifies up to 24 endpoints); this is
    independent of ``bounded_profile.parse_batch``'s own 6-frame limit, which is
    untouched.
    """
    if observation.get('mode') != 'discovery':
        raise ValueError('invalid discovery observation')
    target = observation['target']
    round_no = observation['round']
    ctx = observation['discovery_context']
    frames = observation['frames']
    if not isinstance(frames, list) or len(frames) > 64:
        raise ValueError('invalid discovery frames')
    responses = []
    end = 0
    for frame in frames:
        start, size, probe = frame['offset'], frame['length'], frame['probe']
        if (type(start) is not int or type(size) is not int or type(probe) is not int
                or start < end or size < 0 or start + size > len(data)):
            raise ValueError('invalid frame range')
        end = start + size
        status, ctype, body = _parse_http_frame(data[start:start + size])
        truncated = bool(frame.get('truncated'))
        responses.append({
            'purpose': frame['purpose'],
            'url': frame['url'],
            'path': frame.get('path') or urlsplit(frame['url']).path or '/',
            'status_code': status,
            'content_type': ctype,
            'body_text': body.decode('utf-8', 'replace'),
            'body_sha256': '' if truncated else hashlib.sha256(body).hexdigest(),
            'body_bytes_observed': len(body),
            'truncated': truncated,
        })
    result = normalize_discovery(target, round_no, ctx, responses, observation.get('round1_result'))
    # Network binding for the Stage 6 evidence capture (same shape as
    # bounded_profile's): finalization compares it with the sealed
    # NETWORK_OBSERVATION/TARGET_RESPONSE captures (live 2026-12-31: without it the
    # runtime finalizer raised KeyError 'response_bytes' and no result sealed).
    if all(k in observation for k in NETWORK_BINDING_KEYS):
        binding = {k: observation[k] for k in NETWORK_BINDING_KEYS}
        binding['http_status'] = responses[0]['status_code'] if responses else None
        result['network_binding'] = binding
    return result
