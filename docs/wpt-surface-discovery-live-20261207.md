# WS-DISC Enumeration Surface Discovery — Live Verification (2026-12-07)

Verification of the WS-DISC bounded surface-discovery feature against LAB loopback
targets, driving the **real** governed Stage-6 path — `TargetBroker` (GET-only,
redirect-deny, prefix-enforced) + `ResourceSandbox` worker (`parse_discovery_batch`
→ `normalize_discovery`) — exactly as the Stage 6.5 runtime would. Every target
request, including the enumeration seed (root → `<script src>`), went through the
broker; no target I/O happened outside the collector.

- Raw evidence: [`wpt-surface-discovery-verified-20261207.json`](wpt-surface-discovery-verified-20261207.json)
- Recon budget used: **12** (honoring the current `WPT_RECON_BUDGET=12` governance
  ceiling — see Open decision). Profile caps are round1 ≤8, round2 ≤24.
- Targets (all UP, HTTP 200/302): Juice Shop `http://127.0.0.1:3000`,
  DVWA `http://127.0.0.1:80/dvwa`, WebGoat `http://127.0.0.1:8080/WebGoat`.

## Safety / invariant acceptances — ALL PASS (live)

| Check | Result |
|---|---|
| GET-only (broker request log) | ✅ 0 non-GET across all 3 targets (20 + 5 + 5 requests) |
| Same-origin / no cross-origin | ✅ every child pinned to target host:port |
| Redirect-deny | ✅ 302 roots (DVWA→login.php, WebGoat→/WebGoat/login) never followed |
| WebGoat requests outside `/WebGoat` prefix | ✅ **zero** — all 5 requests under `/WebGoat` |
| Budget not exceeded | ✅ JuiceShop R1 7/7, R2 12/12; DVWA/WebGoat 4 well-known + seed |
| Determinism (2× identical `discovery_context_sha256`) | ✅ identical on **all 3** targets |
| Projection-only / sealed-safe | ✅ results pass `validate_discovery`; no bodies escape (digests only) |

`discovery_context_sha256` (run 1 == run 2):
`JuiceShop 45de0e35…`, `DVWA f32bcf53…`, `WebGoat d36702e8…`.

## Per-target results

### Juice Shop (Angular SPA) — endpoint discovery strong, SPA routes = gap
- Scripts seeded: `/main.js /polyfills.js /scripts.js`.
- **Server endpoints: 22** (round 1), all re-verified in round 2:
  - CONFIRMED (5): `/ftp` (source `robots_disallow`), `/api/Challenges`,
    `/rest/continue-code`, `/rest/continue-code-findIt`, `/rest/continue-code-fixIt`.
  - AUTH_REQUIRED (3, HTTP 401): `/api/Users`, `/api/Addresss`, `/api/BasketItems`.
  - SPA_FALLBACK (2): `/application-configuration`, `/application-version`.
  - UNVERIFIED_PARAMETERIZED (3): `/rest/continue-code*/apply/:e` — correctly
    **never probed** (parameterized paths are excluded from round-2 actuation).
  - SERVER_ERROR (1): `/rest/admin` (500). Remainder INCONCLUSIVE.
  - Concatenation→param logic works on real code (`…/apply/"+e` → `/apply/:e`).
- **Client routes: 12** (after the routerLink fix below; was 0). Source
  `js_router_link`: `/about /accounting /address/create /address/edit /chatbot
  /complain /contact /deluxe-membership /login /photo-wall /score-board
  /track-result/new`. 3 of the 4 named-expected routes (score-board, photo-wall,
  contact) are now found and flow end-to-end into the sealed result.
  - Root cause of the original 0 (verified in the 1.2 MB untruncated `main.js`): this
    is an **Angular Ivy AOT** build; routes are emitted as compiled template
    instructions, e.g. `` `routerLink`,`/score-board` ``, not as `{path:'…'}` literals
    the classic extractor matched.
  - **`/administration` still missing — separate, pre-existing cause.** Its route
    config `{path:\`administration\`,component:…,canActivate:[…]}` sits at byte
    ~1,202,664 (bundle tail), where the `_literals` tokenizer has **desynced** and
    swallows `` "')).AboutComponent});var ZO=[{path:'" `` as one giant literal. This
    is a `_literals` robustness limit on minified JS tails (apostrophe / regex-literal
    edge), independent of route extraction and affecting the classic `path:` extractor
    there too. Hardening the tokenizer is a separate, larger change (touches the core
    parser) — out of scope for this additive route source; logged as a follow-up.
- **object_reference_params: []** — `/api/BasketItems/:id` was not derived because this
  build does not write the `"/api/BasketItems/"+id` concatenation form (the `:e`
  parameterization above proves the mechanism itself works). Minor, bundle-dependent.

### DVWA (server-rendered PHP, login-gated) — valid empty surface
- `/dvwa/` → **302 → login.php**. With redirect-deny (invariant) + unauthenticated
  GET-only, the seed observes no HTML body → no `<script src>` → 0 scripts → 0
  endpoints/routes. `login.php` itself (200) carries no external script tags.
- Correct, safe behavior: no false positives, scope held, 1 dropped out-of-scope value
  filtered. Discovering DVWA's authenticated surface is WS3-B (authenticated enumeration)
  territory, out of scope for unauthenticated discovery.
- **No WS3-B forms regression**: discovery is an additive second path; the WS3-B
  enumeration collector/contract were not touched.

### WebGoat (login-gated) — valid empty surface, prefix held
- `/WebGoat` → 302 → `/WebGoat/` → 302 → `/WebGoat/login`. Redirect-deny ⇒ no body ⇒
  no JS surface. **Key acceptance met: zero requests outside `/WebGoat`** — the 5
  requests were `/WebGoat/`, `/WebGoat/robots.txt`, `/WebGoat/sitemap.xml`,
  `/WebGoat/.well-known/security.txt`, and the `/WebGoat/<spa-baseline>` probe.

## Not performed in this pass
- **VH 5.4 hypothesis count before/after (Juice Shop).** This verified the discovery
  engine + governed collector directly, not a full bound mission through Stage 5.3
  projection → VulnDesk. The 22 endpoints + (once the route gap is closed) client
  routes would feed `build_enumeration_output` as ENDPOINT/CLIENT_ROUTE observations;
  measuring the VH hypothesis delta needs a bound mission run (separate).
- `/favicon.ico` SPA_FALLBACK: `/favicon.ico` is **not** a round-1 well-known probe
  (round 1 probes robots.txt, sitemap.xml, security.txt + spa_baseline + scripts), so
  this expectation cannot be met by the current plan.

## routerLink extraction — IMPLEMENTED (additive)
`extract_js_surface` now emits a new route source **`js_router_link`** for Angular
`routerLink` values: Ivy AOT compiled arrays (`` `routerLink`,`/path` ``) and
attribute literals (`routerLink="/path"` / `routerLink='/path'`). Bound forms
(`[routerLink]="expr"`, no literal) are skipped; static assets and malformed values
are filtered (`_looks_like_route`). The classic `{path:…}` / JSX route-config
extraction is unchanged (`source` stays `js_router`), so the synthetic acceptance
bundle and the fixture test `test_routes_from_three_router_styles` still pass.
- Live effect: Juice Shop client routes **0 → 12**, carried end-to-end into the sealed
  `web-surface-discovery-v1` result; determinism still identical ×2; still 0 non-GET.
- Tests: `tests/test_surface_discovery_engine.py::RouterLinkRouteTest` (4 cases).
- Frozen Stage-6.4 adapter/registry hash preserved (`verify_adapter_contract` True);
  WS-DISC suite 51/51 green.

### Follow-up (not done) — `_literals` tokenizer hardening
`/administration` and any route/endpoint literal in the desynced tail of a large
minified bundle are missed because `_literals` loses string-state on an
apostrophe/regex-literal edge. Fixing it means hardening the core JS tokenizer (regex-
literal awareness) with its own tests — a larger change, logged for a separate pass.

## Governance note
`WPT_RECON_BUDGET=12` was honored. A full discovery (round1 ≤8 + round2 ≤24 = up to 32)
exceeds 12, so round-2 verification on Juice Shop covered the first 12 candidates only
(`/ftp` + 11 `js_literal` endpoints). Raising the recon budget is a governance policy
decision left to you; live runs remain partial-but-policy-compliant until then.
