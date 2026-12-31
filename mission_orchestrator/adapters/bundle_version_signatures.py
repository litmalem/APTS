"""Pure, deterministic front-end framework version extraction from JS bundles.

Design: docs/RANCANGAN_VERSI_ANGULAR_DARI_BUNDLE_JS.md (AV-1).

Loaded BEFORE the sandbox lockdown together with ``surface_discovery_engine``:
this module has NO network client and performs NO I/O. It scans the text of a
bundle that the authorized Stage 6 broker already captured during the governed
surface-discovery round 1 (no extra request is ever planned for it).

Closed interpreter (CLAUDE.md "Tanpa eval/exec"): a fixed registry of static
regular expressions, applied in a fixed order. No JavaScript is executed.

Fail-closed (CLAUDE.md invariant 5): a version is reported only when the
strongest matching signal yields exactly ONE distinct literal. Disagreeing
literals -> ``AMBIGUOUS`` (no version); nothing -> no entry at all. A version is
never guessed, rounded or inferred from a range.

Scope: Angular only (decision Q2). The registry is the extension point.
"""
from __future__ import annotations

import re

SCHEMA = 'apts-bundle-technology-version-v1'
STATUS_OBSERVED = 'OBSERVED'
STATUS_AMBIGUOUS = 'AMBIGUOUS'

MAX_SCAN_CHARS = 2_097_152          # == surface_discovery_engine.SCRIPT_MAX_BYTES
MAX_CANDIDATES = 8
MAX_EVIDENCE_CHARS = 200
MAX_ENTRIES = 8

_SEMVER = r'(\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[0-9A-Za-z.]{1,40})?)'
_Q = r'["\'`]'
_IDENT = r'[A-Za-z_$][\w$]{0,63}'

# Signal 1 (strongest): the identifier Angular core passes as the host
# ``ng-version`` attribute, resolved to the literal it is constructed from.
#   ["ng-version", Yh.full]  /  setAttribute(e, "ng-version", Yh.full)
_NG_VERSION_REF = re.compile(_Q + r'ng-version' + _Q + r'\s*,\s*(' + _IDENT + r')\.full\b')
# Signal 1b (equally strong): newer builds (Angular >=20 / rolldown, live Juice
# 22.1.1) inline the host attribute pair as a literal:  [`ng-version`,`22.1.1`]
_NG_VERSION_LITERAL = re.compile(_Q + r'ng-version' + _Q + r'\s*,\s*' + _Q + _SEMVER + _Q)
# Signal 2: Angular package license banner (kept by non-esbuild builds).
_LICENSE_BANNER = re.compile(r'@license Angular v' + _SEMVER + r'\b')
# Signal 3 (fallback): the core ``Version`` class (``this.full=<arg>`` and a
# ``.split(".")`` of it), then every ``new <Class>("x.y.z")``.
_VERSION_CLASS = (
    re.compile(r'(?<![\w$.])(' + _IDENT + r')\s*=\s*class\s*\{[^{}]{0,200}?constructor\(\s*(' + _IDENT
               + r')\s*\)\s*\{\s*this\.full\s*=\s*\2\b'),
    re.compile(r'\bclass\s+(' + _IDENT + r')\s*\{[^{}]{0,200}?constructor\(\s*(' + _IDENT
               + r')\s*\)\s*\{\s*this\.full\s*=\s*\2\b'),
    re.compile(r'\bfunction\s+(' + _IDENT + r')\(\s*(' + _IDENT + r')\s*\)\s*\{\s*this\.full\s*=\s*\2\b'),
)

_PLACEHOLDER = re.compile(r'(?i)placeholder')


def _assignment(ident: str) -> re.Pattern:
    return re.compile(r'(?<![\w$.])' + re.escape(ident) + r'\s*=\s*new\s+(' + _IDENT + r')\(\s*'
                      + _Q + _SEMVER + _Q + r'\s*\)')


def _construction(cls: str) -> re.Pattern:
    return re.compile(r'\bnew\s+' + re.escape(cls) + r'\(\s*' + _Q + _SEMVER + _Q + r'\s*\)')


def _clean(version: str) -> str | None:
    v = str(version or '').strip()
    if not v or _PLACEHOLDER.search(v) or v.startswith('0.0.0'):
        return None
    return v


def _snippet(text: str, start: int, end: int) -> str:
    raw = text[max(0, start):min(len(text), end)]
    out = ''.join(c if (32 <= ord(c) < 127) else ' ' for c in raw)
    return out[:MAX_EVIDENCE_CHARS]


def _angular_signals(text: str):
    """Yield (rank, signal, version, snippet) for every Angular hit, rank 0 = strongest."""
    for m in _NG_VERSION_REF.finditer(text):
        ident = m.group(1)
        for a in _assignment(ident).finditer(text):
            v = _clean(a.group(2))
            if v:
                yield 0, 'js.angular.ngversion_ref', v, _snippet(text, a.start(), a.end())
    for m in _NG_VERSION_LITERAL.finditer(text):
        v = _clean(m.group(1))
        if v:
            yield 0, 'js.angular.ngversion_literal', v, _snippet(text, m.start(), m.end())
    for m in _LICENSE_BANNER.finditer(text):
        v = _clean(m.group(1))
        if v:
            yield 1, 'js.angular.license_banner', v, _snippet(text, m.start(), m.end())
    classes = []
    for pattern in _VERSION_CLASS:
        for m in pattern.finditer(text):
            if m.group(1) not in classes:
                classes.append(m.group(1))
    for cls in classes:
        for m in _construction(cls).finditer(text):
            v = _clean(m.group(1))
            if v:
                yield 2, 'js.angular.version_class', v, _snippet(text, m.start(), m.end())


_REGISTRY = (('Angular', _angular_signals),)


def scan_bundle(text: str):
    """Raw per-bundle hits: [(product, rank, signal, version, snippet)] in scan order."""
    if not isinstance(text, str) or not text:
        return []
    text = text[:MAX_SCAN_CHARS]
    hits = []
    for product, fn in _REGISTRY:
        for rank, signal, version, snippet in fn(text):
            hits.append((product, rank, signal, version, snippet))
    return hits


def decide(hits_by_source):
    """Aggregate hits across bundles into sealed-safe entries (deterministic).

    ``hits_by_source``: ordered list of (source_path, hits) where hits come from
    ``scan_bundle``. For each product the strongest rank wins; within it exactly
    one distinct version -> OBSERVED, otherwise AMBIGUOUS with sorted candidates.
    """
    best: dict[str, dict] = {}
    for source_path, hits in hits_by_source or ():
        for product, rank, signal, version, snippet in hits or ():
            cur = best.get(product)
            if cur is None or rank < cur['rank']:
                cur = best[product] = {'rank': rank, 'signal': signal, 'versions': {}, 'first': None}
            if rank != cur['rank']:
                continue
            if version not in cur['versions']:
                cur['versions'][version] = (str(source_path), snippet)
            if cur['first'] is None:
                cur['first'] = (str(source_path), snippet)
    entries = []
    for product in sorted(best):
        b = best[product]
        values = sorted(b['versions'])
        if len(values) == 1:
            path, snippet = b['versions'][values[0]]
            entries.append({'schema': SCHEMA, 'product': product, 'status': STATUS_OBSERVED,
                            'version': values[0], 'signal': b['signal'], 'source_path': path,
                            'evidence': snippet, 'candidates': [values[0]]})
        else:
            path, snippet = b['first']
            entries.append({'schema': SCHEMA, 'product': product, 'status': STATUS_AMBIGUOUS,
                            'version': '', 'signal': b['signal'], 'source_path': path,
                            'evidence': snippet, 'candidates': values[:MAX_CANDIDATES]})
    return entries[:MAX_ENTRIES]


def observed_versions(entries):
    """(product, version, signal) for OBSERVED entries only — the sole AEP input."""
    out = []
    for e in entries or ():
        if isinstance(e, dict) and e.get('status') == STATUS_OBSERVED and e.get('version'):
            out.append((str(e['product']), str(e['version']), str(e.get('signal') or '')))
    return out
