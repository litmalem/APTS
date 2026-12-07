# Rancangan — Enumeration Surface Discovery (Path, Rute SPA, Endpoint API)

Tanggal: 2026-12-07 · Status: rancangan · Workstream: **WS-DISC** (terpisah dari tugas aktif CSRF)
Terkait: `RANCANGAN_VH_CTI_INDEPENDENT_GENERAL.md` (WS3 enumeration surface), `CLAUDE.md` (invariant 1–5)

---

## 1. Latar belakang dan bukti

Misi `mission-gmo-bc4ab201-bcc5-43de-b3ae-50690f504e68`, target OWASP Juice Shop `http://127.0.0.1:3000`, job WPT
`wpt-59ffa80fb8ad53fb74fcfe5205c29a4d` (profil `wpt.bounded-enumeration.v1`, skema `web-technology-observation-v5`):

| Metrik | Nilai |
|---|---|
| `requests_planned` / `request_budget` | 5 / 5 |
| `surface_candidates` | 5 URL tetap (`/`, `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`, `/favicon.ico`), semua `source: bounded_probe` |
| `forms` / `parameters` / `object_reference_params` | kosong / kosong / kosong |
| False positive | `/sitemap.xml` dan `/favicon.ico` = 200 tetapi isinya `index.html` (SPA fallback) |
| Petunjuk terlewat | `robots.txt` → `Disallow: /ftp` (tidak dibaca karena probe = HEAD, `max_response_bytes: 0`) |

Pembanding (ekstraksi statis dari `main.js` target, 1.206.999 byte): **39 rute client-side** (`administration`,
`accounting`, `score-board`, `photo-wall`, `contact`, `basket`, `order-history`, `payment/:entity`,
`address/edit/:addressId`, `order-completion/:id`, …) dan **±50 endpoint API** (`/rest/user/login`, `/rest/user/whoami`,
`/rest/admin`, `/api/Users`, `/api/BasketItems`, `/api/Feedbacks`, `/file-upload`, `/rest/track-order`, `/rest/memories`, …).

Kesimpulan: tahap Enumeration menghasilkan attack surface yang hampir kosong untuk SPA. Akibatnya Stage 5.4 (VH),
5.5 (Attack-Path Planning) dan Exploitation tidak punya titik masuk yang konkret, untuk semua kelas kerentanan.

## 2. Akar masalah di kode

| # | Lokasi | Temuan |
|---|---|---|
| A1 | `mission_orchestrator/adapters/profile_engine.py:14` | `ENUMERATION_PATHS` di-hardcode lima path. `plan_requests()` hanya menambah `CTI_SURFACE_PROBES` (registry per vendor, maks. 4). Angular/Juice Shop tidak ada di registry, jadi tambahannya 0. |
| A2 | `profile_engine.plan_requests` | Hanya `/` yang `GET` dengan body. Path lain `HEAD` dengan `max_response_bytes: 0`, sehingga isi robots/sitemap tidak pernah dibaca. |
| A3 | `_HTMLSignals` | `self.links` (href) dan `self.scripts` dikumpulkan tetapi **tidak pernah** dijadikan kandidat atau di-fetch. |
| A4 | `normalize_responses` (≈ baris 388) | Kandidat = status ∉ {404, 410}. Tidak ada baseline soft-404/SPA, sehingga fallback SPA dianggap path nyata. |
| A5 | `tool_registry.WPT_CAPABILITY_PROFILES` | `wpt.bounded-enumeration.v1`: `max_requests: 9`, `max_response_bytes: 262144`. `bounded_profile.parse_batch`: frame ≤ 6. Bundle SPA (1,2 MB) tidak muat secara struktural. |
| A6 | `pentest_subsystem/enumeration.py` | Teknik `ENDPOINT_DISCOVERY` dan `endpoint_discovery_enabled: True` dideklarasikan tanpa implementasi penemuan. `_project_surface_contract()` sudah siap, tetapi inputnya kosong. |
| A7 | `WebTechnologyProfiler/adapters/profile_engine.py` | Salinan lama (skema v3, tanpa WS3-B) dari engine di `mission_orchestrator/adapters/`. Rawan drift. |

## 3. Tujuan dan non-tujuan

**Tujuan**
1. Menemukan **path server**, **rute client-side (SPA)** dan **endpoint API** secara target-agnostic (Angular, React, Vue,
   server-rendered), tanpa knowledge pack per target.
2. Membaca petunjuk standar (`robots.txt`, `sitemap.xml`, `security.txt`) dan link `<a href>`/`<form action>`.
3. Membedakan path nyata dari **SPA fallback / soft-404** secara deterministik.
4. Mengisi `parameters` dan `object_reference_params` dari pola path (`:id`, `{id}`, `/<angka>`) dan query.
5. Mengalirkan hasil ke Stage 5.3 sebagai observation `ENDPOINT` sehingga `_project_surface_contract()` terisi, untuk
   semua kelas kerentanan (BAC/IDOR, injection, upload, auth, CSRF), bukan hanya BAC.

**Non-tujuan**
- Brute-force wordlist / fuzzing direktori (itu wilayah Exploitation/fuzzing yang diatur RoE terpisah).
- Request non-idempoten (POST/PUT/DELETE) atau request dengan body selama discovery.
- Menjalankan JavaScript target (headless browser) pada fase ini. Ini dicatat sebagai opsi WS-DISC-6.
- Mengubah jalur read-only Stage 6 yang sudah ada atau hash `wpt.bounded-enumeration.v1`.

## 4. Kepatuhan invariant (CLAUDE.md)

| Invariant | Cara dipenuhi |
|---|---|
| 1. Determinisme | Rencana request ronde-N = **fungsi murni** dari hasil tersegel ronde-(N−1) + target. Pengurutan leksikografis, batas tetap. Path baseline SPA diturunkan dari `sha256_hex(target, domain)`, bukan acak. Tanpa `eval`/`exec`: ekstraksi JS memakai tokenizer string literal tertutup + regex. |
| 2. Hash-chain | Profil, skema, dan domain hash **baru** (`web-surface-discovery-v1`, `APTS_WPT_SURFACE_DISCOVERY_V1`). Enumeration output Stage 5.3 di-bump **v2 → v3** dengan acceptance gate diperbarui. Penyegelan via `boundary_contract.sha256_hex` / `_with_integrity`. |
| 3. Governance tidak dipelajari | `action_class` tetap `TARGET_RECON`. Otorisasi lewat jalur Governance/Stage 6 yang sama (scope + RoE + budget misi). Tidak ada model dalam keputusan. |
| 4. Projection-only Stage 5.x | Semua I/O dilakukan **broker Stage 6** (`target_broker` + `sandbox_worker`). `enumeration.py` hanya memproyeksikan hasil tersegel; tidak ada I/O baru di agent. |
| 5. Fail-closed | Di luar scope prefix / beda origin / melebihi budget → dibuang dan dicatat `DROPPED_OUT_OF_SCOPE` / `DROPPED_BUDGET`, tanpa I/O. Parse gagal → `INCONCLUSIVE`, bukan kandidat. |

## 5. Arsitektur

Pola yang sudah ada: fingerprinting menghasilkan `enumeration_context`, lalu enumeration berjalan. Pola yang sama dipakai
untuk discovery: **enumeration (tersegel) → `discovery_context` → discovery D1 → discovery D2**.

```
Fingerprinting (v5) ──► Enumeration (v5, 5 probe, TIDAK DIUBAH)
                              │ sealed result_sha256
                              ▼
                 derive_discovery_context()   [murni, di Stage 6 intake]
                              │
        ┌─────────────────────┴─────────────────────┐
        ▼                                           ▼
  D1 SEED FETCH (profil baru)               SPA BASELINE (bagian D1)
  GET body robots.txt, sitemap.xml,         GET /<path-deterministik-tak-ada>
  security.txt, ≤4 script same-origin       → body_sha256 & panjang baseline
  → parser sandbox mengekstrak STRING saja
    (body dibuang, tidak disimpan)
        │
        ▼
  D2 VERIFY PROBE (profil yang sama, ronde 2)
  GET tanpa body ke ≤24 server endpoint statis (tanpa :param), urut deterministik
  → klasifikasi: CONFIRMED | SPA_FALLBACK | AUTH_REQUIRED (401/403) | NOT_FOUND | REDIRECT
        │
        ▼
  Hasil tersegel `web-surface-discovery-v1` ──► Stage 5.3 Enumeration Agent (projection)
                                                 observation kind=ENDPOINT / CLIENT_ROUTE
                                                 ──► _project_surface_contract() ──► VH 5.4
```

### 5.1 Profil capability baru (aditif)

`execution_subsystem/tool_registry.py`:

- Adapter: `ToolAdapter("web.profile-discovery.v1", "WEB_PROFILE", "WEB_PROFILE_DISCOVERY", "web_surface_discovery",
  "TARGET_RECON", "BOUNDED_WEB_SURFACE_DISCOVERY", ("URL",), 80, False)`
- Profil `wpt.bounded-surface-discovery.v1`:
  - `request_schema.profile`: `const "discovery"`, plus `round ∈ {1, 2}`
  - `result_schema.schema_version`: `const "web-surface-discovery-v1"`
  - `limits` (usulan awal, dikunci server):
    - D1: `max_requests: 8` (3 well-known + ≤4 script + 1 baseline), `max_response_bytes_per_request: 2_097_152` untuk
      script, `65_536` untuk teks, `max_total_bytes: 8_388_608`, `timeout_seconds: 45`, `redirects: "DENY"`
    - D2: `max_requests: 24`, `max_response_bytes_per_request: 65_536`, `timeout_seconds: 45`, `redirects: "DENY"`
  - `max_concurrency: 1`
- `legacy_adapter_definitions()` dan hash registry lama tidak berubah (pola aditif yang sudah dipakai).
- Budget tetap dibatasi `min(profile_limit, mission_budget, task.max_network_requests)` seperti di
  `wpt_intake_source.py` (≈ baris 170–190). Bila budget misi < kebutuhan D1, D1 berjalan sebagian dengan prioritas
  deterministik (well-known → baseline → script terurut). D2 dilewati dan dicatat `DROPPED_BUDGET`.

### 5.2 `discovery_context` (murni)

Diturunkan dari hasil enumeration tersegel (bukan input operator):

```json
{
  "source_enumeration_result_sha256": "<hex>",
  "target": "http://127.0.0.1:3000",
  "scope_prefix": "/",
  "script_paths": ["/main.js", "/polyfills.js", "/scripts.js"],
  "html_links": ["..."],
  "form_actions": ["..."],
  "well_known_present": {"/robots.txt": 200, "/sitemap.xml": 200, "/.well-known/security.txt": 200}
}
```

Aturan: hanya same-origin, berada di bawah `scope_prefix`, tanpa query/fragment, dinormalisasi lalu diurutkan, dan
dibatasi (`script_paths` ≤ 4, prioritas nama `main*` → `app*` → `runtime*` → lainnya, lalu leksikografis).

### 5.3 Parser D1 di sandbox (tanpa menyimpan body)

Modul baru: `mission_orchestrator/adapters/surface_discovery_engine.py` (pure, dimuat sebelum lockdown, sama seperti
`bounded_profile.py`). Fungsi-fungsinya:

| Fungsi | Sumber | Output |
|---|---|---|
| `parse_robots(text)` | robots.txt | `Disallow`/`Allow` path + `Sitemap:` URL (same-origin saja) |
| `parse_sitemap(xml)` | sitemap.xml | `<loc>` same-origin. Pakai `xml.etree` dengan proteksi entity (tolak DOCTYPE). Bila respons ternyata HTML (SPA fallback) → `NOT_A_SITEMAP` |
| `parse_security_txt(text)` | security.txt | metadata saja (Contact/Policy). Tidak menghasilkan endpoint |
| `extract_js_surface(js_text)` | bundle JS | (a) **rute router** dari pola `path:"…"`/`path:'…'` yang diikuti `component`/`children`/`loadChildren`/`redirectTo`/`canActivate` (Angular), `<Route path=` / `path:` di objek route (React Router, Vue Router); (b) **endpoint server**: literal string yang diawali `/` dan cocok dengan `^/(?:[A-Za-z0-9._~\-]+/?)+` pada konteks `fetch(`, `axios.`, `.get(`/`.post(`/`.put(`/`.delete(`/`.patch(`, `HttpClient`, `XMLHttpRequest`, atau prefix umum `api`/`rest`/`graphql`/`v[0-9]+`; (c) metode HTTP bila literal metode terdekat (≤ 80 karakter) teridentifikasi; (d) placeholder parameter (`:id`, `{id}`, `${…}` → `:param`) |
| `classify_paths(...)` | semua | dedupe, normalisasi, buang path aset statis (`.js .css .png .svg .woff …`), buang string library (`socket.io-client:*`, nama modul npm), batasi total (≤ 200 rute, ≤ 200 endpoint) |

Aturan keamanan parser: tanpa `eval`/`exec`/JS engine, hanya scanning string literal dengan tokenizer kecil yang
memahami `"…"`, `'…'`, template literal sederhana, dan komentar. Batas waktu dan ukuran input ditegakkan sandbox. Yang
keluar dari sandbox **hanya daftar string terbatas + `body_sha256` + `body_bytes_observed`**, bukan body.

### 5.4 Baseline SPA / soft-404

- Path baseline: `"/" + sha256_hex({"target": t, "purpose": "spa-baseline"}, domain=APTS_WPT_SURFACE_DISCOVERY_V1)[:24]`.
  Deterministik dan praktis tidak mungkin ada di server.
- Simpan `baseline = {status, body_sha256, body_bytes, content_type}` dan `root = {body_sha256, …}` (dari `/`).
- Sebuah respons D2 diklasifikasikan **`SPA_FALLBACK`** bila `status == baseline.status` dan (`body_sha256 ∈
  {baseline.body_sha256, root.body_sha256}` atau |panjang − panjang_baseline| ≤ 2% dengan `content-type` sama-sama
  `text/html`).
- Klasifikasi lain: `CONFIRMED` (2xx berbeda dari baseline), `AUTH_REQUIRED` (401/403), `REDIRECT` (3xx, tidak diikuti),
  `NOT_FOUND` (404/410), `SERVER_ERROR` (5xx, dicatat sebagai sinyal `error_or_differential`), `INCONCLUSIVE`
  (error/timeout).
- Baseline yang sama dipakai Stage 5.3 untuk **menandai** `surface_candidates` enumeration lama (`/sitemap.xml`,
  `/favicon.ico`) sebagai `SPA_FALLBACK` dalam proyeksi. Hasil enumeration v5 yang tersegel tidak diubah.

### 5.5 D2: verifikasi endpoint server

- Kandidat = endpoint server **statis** (tanpa placeholder) dari D1 + `Disallow` robots + `<loc>` sitemap + link HTML.
  Urut: sumber (robots → sitemap → js_endpoint → html_link) lalu leksikografis. Ambil ≤ 24 (budget).
- Hanya `GET`, tanpa body, tanpa cookie/kredensial, `redirects: DENY`, body dibaca ≤ 64 KB hanya untuk hash dan
  `content-type`.
- Endpoint berparameter (`/api/BasketItems/:id`, `/rest/track-order/:id`) **tidak** di-probe. Endpoint ini langsung
  dicatat dengan status `UNVERIFIED_PARAMETERIZED` dan menjadi kandidat `object_reference_params`.
- Endpoint yang di dalam JS dipakai dengan metode non-GET dicatat dengan `method` tersebut dan `state_changing=true`
  (untuk CSRF/BAC), tetapi **tidak pernah** di-request pada discovery.

### 5.6 Rute client-side

Rute SPA (`#/score-board`, `#/administration`) **tidak dikirim ke server** (fragment tidak pernah sampai ke server). Rute
dicatat sebagai `client_route` dengan `route_mode: "hash" | "history"`. Mode ditentukan dari indikator `useHash`/
`HashLocationStrategy`/`createWebHashHistory` atau dari `<base href>`, default `"unknown"`. Nilainya untuk pentest:
memetakan fungsi sensitif (admin, accounting, data-export, payment) ke endpoint API yang dipanggilnya, untuk VH dan
Attack-Path Planning.

## 6. Kontrak hasil `web-surface-discovery-v1`

```json
{
  "schema_version": "web-surface-discovery-v1",
  "target": "http://127.0.0.1:3000",
  "mode": "discovery",
  "round": 1,
  "discovery_context_sha256": "<hex>",
  "source_enumeration_result_sha256": "<hex>",
  "baseline": {"path": "/3f…", "status_code": 200, "body_sha256": "<hex>", "body_bytes": 30701, "content_type": "text/html"},
  "sources": [{"url": "http://127.0.0.1:3000/main.js", "kind": "script", "status_code": 200,
               "body_sha256": "<hex>", "body_bytes_observed": 1206999, "truncated": false,
               "extracted": {"client_routes": 39, "server_endpoints": 52}}],
  "client_routes": [{"route": "/administration", "route_mode": "hash", "source": "js_router",
                     "source_url": "…/main.js", "parameters": []}],
  "server_endpoints": [{"path": "/api/BasketItems/:id", "methods": ["GET","PUT","DELETE"], "source": "js_literal",
                        "parameters": ["id"], "object_reference_candidate": true, "verification": "UNVERIFIED_PARAMETERIZED"},
                       {"path": "/ftp", "methods": ["GET"], "source": "robots_disallow", "parameters": [],
                        "verification": "CONFIRMED", "status_code": 200}],
  "dropped": [{"value": "https://cdn.example/x.js", "reason": "DROPPED_CROSS_ORIGIN"}],
  "scan_metrics": {"scan_status": "COMPLETED", "requests_planned": 8, "requests_performed": 8, "request_budget": 8,
                   "bytes_observed": 1300000, "client_routes": 39, "server_endpoints": 52, "verified": 0,
                   "spa_fallback": 0, "dropped": 3},
  "limitations": ["static extraction only; routes built at runtime may be missed",
                  "no JavaScript executed", "parameterized endpoints not requested",
                  "non-GET methods recorded, never requested"]
}
```

Validator ketat yang baru: `adapters/surface_discovery_contract.py` (meniru `profile_contract.validate_profile`).
Isinya: whitelist key, batas panjang, URL tanpa query/fragment/kredensial, same-origin, dan enum status.

## 7. Integrasi Stage 5.3 (projection-only)

`pentest_subsystem/enumeration.py`:

- Menerima hasil discovery tersegel melalui jalur delivery WPT yang sudah ada (`enum_delivery_*` /
  `wpt_intake_service.py`), dengan `evidence_ref` Stage 6.
- Setiap `server_endpoints[i]` → observation `kind="ENDPOINT"` dengan `attributes`:
  `{endpoint, method, parameters, param_is_object_ref, state_changing, verification, source}`.
- Setiap `client_routes[i]` → observation kind baru **`CLIENT_ROUTE`**. Tambahkan ke `ENUMERATION_OBSERVATION_KINDS`;
  ini mengubah kontrak, jadi bump versi: `ENUMERATION_OUTPUT_SCHEMA_VERSION` → `apts-stage5.3-enumeration-output-v3`
  dan `ENUMERATION_AGENT_SCHEMA_VERSION` bila perlu.
- `_project_surface_contract()` tidak perlu logika baru untuk form/param/object-ref (atribut di atas sudah dikenali).
  Tambahkan proyeksi `client_routes` dan `spa_fallback_candidates` pada output v3.
- Confidence (deterministik): `CONFIRMED` 0.9 · `AUTH_REQUIRED` 0.85 · `UNVERIFIED_PARAMETERIZED` 0.6 ·
  `js_literal` tanpa verifikasi 0.5 · `SPA_FALLBACK` → tidak dijadikan ENDPOINT.
- Tetap `external_network_io_performed=False`, `authorization_minted=False`.

Dampak hilir yang diharapkan (tanpa perubahan kode di sana): weakness catalog WS2 dan VH 5.4 mendapat input
`parameters`/`object_reference_params`/`forms` nyata. Attack-Path Planning 5.5 mendapat lebih banyak titik masuk.

## 8. Rencana kerja

| Fase | Isi | Gate |
|---|---|---|
| **WS-DISC-0** | Konsolidasi engine: `WebTechnologyProfiler/adapters/profile_engine.py` menjadi shim yang meng-import dari `mission_orchestrator/adapters/profile_engine.py` (atau ditandai legacy). Hasil `test_profiler.py` lama tidak berubah. | test WPT lama hijau |
| **WS-DISC-1** | `surface_discovery_engine.py` (parser murni) + `surface_discovery_contract.py` (validator) + unit test dengan fixture (bundle Angular/React/Vue sintetis, robots, sitemap, sitemap-palsu-HTML) | `test_surface_discovery_engine.py` |
| **WS-DISC-2** | Profil `wpt.bounded-surface-discovery.v1` + adapter + operasi `WEB_PROFILE_DISCOVERY` di `tool_registry`, `adapter_contract`, `adapter_policy`, `sandbox_runtime`/`sandbox_worker`, `target_broker`, `web_profile_collection` (byte cap per-request & total) | `STAGE_6_WPT_DISCOVERY_ACCEPTANCE` |
| **WS-DISC-3** | `derive_discovery_context()` + chaining otomatis enumeration → D1 → D2 di `wpt_intake_source.py`/`wpt_intake_service.py` (feature-flag, default ON hanya `environment=LAB`) | test chaining + budget |
| **WS-DISC-4** | Proyeksi Stage 5.3 (ENDPOINT/CLIENT_ROUTE, output v3, baseline SPA) + update acceptance gate 5.3 & hash cascade terkait | `STAGE_5_3_DISCOVERY_ACCEPTANCE`, `verify_*` hijau |
| **WS-DISC-5** | UI WPT (:8791): kolom/tab "Discovery" (rute, endpoint, status verifikasi, dropped) | manual |
| **WS-DISC-6** *(opsional, nanti)* | Headless-browser XHR capture sebagai profil terpisah dengan RoE tersendiri | — |

## 9. Kriteria penerimaan (live, Juice Shop & target lain)

1. Juice Shop: `client_routes` ≥ 30 (termasuk `administration`, `score-board`, `photo-wall`, `contact`), `server_endpoints`
   ≥ 30 (termasuk `/rest/user/login`, `/api/Users`, `/file-upload`), `/ftp` dari robots ber-status `CONFIRMED`.
2. `/sitemap.xml` dan `/favicon.ico` pada Juice Shop ditandai `SPA_FALLBACK`.
3. `object_reference_params` Stage 5.3 memuat minimal `id` pada `/api/BasketItems/:id` dan `/rest/track-order/:id`.
4. DVWA (server-rendered PHP): link HTML/form tetap ditemukan, tidak ada regresi `forms` WS3-B. WebGoat (`/WebGoat`
   prefix): tidak ada request di luar prefix scope.
5. Dua run berturut-turut pada target yang sama menghasilkan `discovery_context_sha256` dan daftar terurut identik.
6. Tidak ada request non-GET, cross-origin, atau ber-body di log broker. Budget misi tidak terlampaui.
7. Semua test lama (`mission_orchestrator/tests/`) + `verify_*` tetap hijau. Hash `wpt.bounded-enumeration.v1` tidak
   berubah.

## 10. Risiko dan mitigasi

| Risiko | Mitigasi |
|---|---|
| False positive string di bundle (path library, i18n key) | Konteks pemanggilan HTTP wajib untuk `js_literal` tanpa prefix api/rest; filter ekstensi aset; daftar tolak token modul; verifikasi D2 |
| Bundle sangat besar / di-split (lazy chunks) | Ambil ≤4 script terurut; chunk yang dirujuk via `loadChildren`/`import("./x.js")` masuk kandidat ronde berikut **hanya** bila budget tersisa. Selain itu dicatat `DROPPED_BUDGET` |
| GET ke endpoint berdampak (mis. `/rest/user/logout`) | Daftar tolak deterministik pola `logout|signout|delete|remove|reset|destroy` untuk D2. Endpoint ini dicatat tanpa di-probe |
| Hash cascade Stage 5.x | Bump versi eksplisit + update acceptance gate (invariant 2). Profil Stage 6 baru bersifat aditif |
| Drift dua `profile_engine.py` | WS-DISC-0 |
