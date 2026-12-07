# PROMPT IMPLEMENTASI — Enumeration Surface Discovery (WS-DISC)

> Salin seluruh isi file ini ke Claude Code yang dijalankan di root repo `D:\APTS`.
> Acuan desain: `docs/RANCANGAN_ENUMERATION_SURFACE_DISCOVERY.md` (baca dulu sepenuhnya).

---

## Peran dan konteks

Kamu bekerja di repo APTS. **Patuhi `CLAUDE.md` di atas permintaan ini.** Kalau ada langkah yang menuntut pelanggaran
invariant (determinisme, hash-chain, governance tidak dipelajari, projection-only Stage 5.x, fail-closed), **berhenti dan
laporkan**. Jangan mengakali agar test lewat.

Catatan: `CLAUDE.md` mencantumkan tugas aktif CSRF. Pekerjaan ini adalah **workstream terpisah (WS-DISC)**. Jangan
menyentuh file CSRF (`state_observer.py`, `impact_verification.py`) dan jangan mengubah wiring CSRF di
`active_exploitation_execution.py`.

## Masalah yang diselesaikan

Modul Enumeration (profil `wpt.bounded-enumeration.v1`) hanya menembak 5 path tetap
(`ENUMERATION_PATHS` di `mission_orchestrator/adapters/profile_engine.py`). Akibatnya:
- isi `robots.txt`/`sitemap.xml` tidak dibaca (HEAD, 0 byte);
- `<a href>` dan `<script src>` dikumpulkan `_HTMLSignals` tetapi tidak dipakai;
- tidak ada baseline SPA, sehingga fallback `index.html` dianggap path nyata;
- bundle JS (tempat rute SPA dan endpoint API berada) tidak pernah diambil.

Bukti live: misi `mission-gmo-bc4ab201-bcc5-43de-b3ae-50690f504e68` terhadap Juice Shop menghasilkan
`surface_candidates` = 5 URL tetap, `forms`/`parameters`/`object_reference_params` kosong. Padahal `main.js`
memuat 39 rute dan ±50 endpoint API.

## Aturan kerja

1. Kerjakan **per fase** di bawah ini secara berurutan. Setelah setiap fase: jalankan test terkait, laporkan hasil, lalu
   lanjut. Jangan menggabungkan fase.
2. Semua perubahan **aditif**. Jangan mengubah perilaku atau hash `wpt.bounded-enumeration.v1`,
   `wpt.fingerprinting.v1`, `legacy_adapter_definitions()`, atau jalur read-only Stage 6 yang ada.
3. Penyegelan hanya lewat `boundary_contract.canonical_json` / `sha256_hex` / `_with_integrity(core, domain=...)`.
   Domain hash baru: `APTS_WPT_SURFACE_DISCOVERY_V1`, `APTS_WPT_DISCOVERY_CONTEXT_V1`.
4. **Tanpa `eval`/`exec`/JS engine.** Ekstraksi JS = tokenizer string literal tertutup + regex.
5. **Tanpa keacakan runtime.** Path baseline SPA diturunkan dari hash target.
6. Agent Stage 5.x tidak boleh melakukan I/O jaringan. Semua request lewat broker Stage 6
   (`execution_subsystem/target_broker.py` → `sandbox_worker`).
7. Hanya `GET` tanpa body, tanpa kredensial/cookie, `redirects: DENY`, same-origin, di bawah scope prefix.
8. Pesan error: ikuti gaya file yang diedit (campur Inggris/Indonesia).

---

## FASE 0 — Konsolidasi engine (WS-DISC-0)

- Bandingkan `WebTechnologyProfiler/adapters/profile_engine.py` (salinan lama, skema v3) dengan
  `mission_orchestrator/adapters/profile_engine.py` (dipakai, WS3-B/v5).
- Jadikan salinan di `WebTechnologyProfiler/` **shim tipis** yang meng-import simbol dari versi `mission_orchestrator`,
  **hanya jika** `WebTechnologyProfiler/tests/test_profiler.py` dan `standalone_scan()` di `WebTechnologyProfiler/app.py`
  tetap lulus tanpa perubahan perilaku. Kalau ada perbedaan perilaku yang diandalkan mode Mandiri, **jangan** konsolidasi.
  Cukup tambahkan komentar `LEGACY` + test kecil yang mendeteksi drift konstanta (`ENUMERATION_PATHS`,
  `CTI_SURFACE_PROBES`), lalu laporkan.
- Test: `pytest WebTechnologyProfiler/tests -q` dan `pytest mission_orchestrator/tests/test_profiler.py -q`.

## FASE 1 — Parser murni + kontrak (WS-DISC-1)

Buat file baru:

**`mission_orchestrator/adapters/surface_discovery_engine.py`**: pure (tanpa I/O, tanpa import jaringan), dimuat
sebelum lockdown sandbox seperti `bounded_profile.py`. Fungsi:

- `spa_baseline_path(target) -> str`: `"/" + sha256_hex({"target": target, "purpose": "spa-baseline"}, domain=...)[:24]`
  (sesuaikan dengan signature `sha256_hex` yang ada).
- `derive_discovery_context(target, scope_prefix, enumeration_result) -> dict`: dari hasil enumeration v5 tersegel ambil
  `script_sources`, link HTML, `form` action, status well-known. Normalisasi (same-origin, di bawah prefix, buang
  query/fragment), dedupe, urutkan. `script_paths` ≤ 4 dengan prioritas `main*` → `app*` → `runtime*` → lainnya, lalu
  leksikografis. Sertakan `source_enumeration_result_sha256`. Kembalikan juga `discovery_context_sha256`.
- `plan_discovery_requests(target, round, discovery_context, round1_result=None) -> list[dict]`:
  - round 1: GET `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`, `spa_baseline_path`, dan `script_paths`.
    Tiap item punya `purpose`, `max_response_bytes` (script 2 MiB, lainnya 64 KiB), `follow_redirects: False`.
  - round 2: kandidat endpoint **statis** (tanpa placeholder) dari hasil round 1, urutan sumber
    robots_disallow → sitemap_loc → js_endpoint → html_link, lalu leksikografis. Buang yang cocok daftar tolak
    `(?i)(logout|signout|sign-out|delete|remove|reset|destroy|unsubscribe)`. Maksimal 24.
  - Fungsi murni: input sama → output identik.
- `parse_robots(text)`, `parse_sitemap(body, content_type)` (pakai `xml.etree.ElementTree`; tolak bila ada `<!DOCTYPE`/
  `<!ENTITY`; bila content-type HTML → `NOT_A_SITEMAP`), `parse_security_txt(text)`.
- `extract_js_surface(js_text) -> {"client_routes": [...], "server_endpoints": [...]}`:
  - Tokenizer string literal: `"…"`, `'…'`, template literal tanpa `${}` bersarang (bagian `${…}` → `:param`), lewati
    komentar `//` dan `/* */`. Batasi jumlah token yang diproses (mis. 200.000) dan panjang literal (≤ 512).
  - **Rute**: literal setelah `path:` / `path :` yang dalam ≤ 200 karakter berikutnya diikuti `component`, `children`,
    `loadChildren`, `loadComponent`, `redirectTo`, `canActivate`, `element` (React Router), atau `name:`/`component:`
    (Vue Router). Juga `<Route path="…"`. Rute kosong `""` → `/`. `**`/`*` dibuang.
  - **Endpoint server**: literal yang diawali `/` dan cocok `^/[A-Za-z0-9._~\-:/{}]+$`, dan (a) diawali segmen
    `api|rest|graphql|v[0-9]+|auth|oauth|b2b|file-upload|upload|ftp|socket.io` ATAU (b) muncul dalam ≤ 80 karakter
    setelah `fetch(`, `axios`, `.get(`, `.post(`, `.put(`, `.patch(`, `.delete(`, `.request(`, `XMLHttpRequest`, `http.`.
    Buang aset statis (ekstensi `.js .mjs .css .map .png .jpg .jpeg .gif .svg .ico .woff .woff2 .ttf .eot .webp`) dan
    token yang mengandung `:` di luar placeholder path (mis. `socket.io-client:url`).
  - Metode: literal `GET|POST|PUT|PATCH|DELETE` atau pemanggilan `.get(`/`.post(` terdekat (≤ 80 karakter sebelum
    literal). Default `["GET"]` bila tidak diketahui, dengan flag `method_inferred: false`.
  - Placeholder: `:name`, `{name}`, `${…}` → parameter. Segmen numerik murni → `:id`. Gabungkan literal hasil
    konkatenasi sederhana `"/api/X/" + y` → `/api/X/:param`.
  - Dedupe + urutkan. Batas: ≤ 200 rute, ≤ 200 endpoint.
- `route_mode_hint(js_text, root_html) -> "hash"|"history"|"unknown"`: indikator `useHash`, `HashLocationStrategy`,
  `createWebHashHistory`, `HashRouter`.
- `classify_verification(response, baseline, root) -> str`: `CONFIRMED | SPA_FALLBACK | AUTH_REQUIRED | REDIRECT |
  NOT_FOUND | SERVER_ERROR | INCONCLUSIVE`, sesuai rancangan §5.4 (hash sama ATAU selisih panjang ≤ 2% dengan
  `text/html` di keduanya → `SPA_FALLBACK`).
- `normalize_discovery(target, round, discovery_context, responses, round1_result=None) -> dict`: membangun hasil
  `web-surface-discovery-v1` (rancangan §6). **Body tidak pernah masuk hasil**, hanya string ekstraksi,
  `body_sha256`, `body_bytes_observed`, `truncated`.

**`mission_orchestrator/adapters/surface_discovery_contract.py`**: `validate_discovery(v)` meniru
`profile_contract.validate_profile`: whitelist key ketat, URL tanpa query/fragment/kredensial dan same-origin dengan
`target`, enum status, batas panjang/jumlah, digest hex-64, `round ∈ {1,2}`. Gagal → `ValueError('INVALID_SURFACE_DISCOVERY_RESULT')`.

**Test** `mission_orchestrator/tests/test_surface_discovery_engine.py` dengan fixture sintetis di
`mission_orchestrator/tests/fixtures/surface_discovery/`. **Jangan** menyalin `main.js` Juice Shop. Buat bundle kecil
sendiri yang meniru pola Angular (`{path:"administration",component:X}`), React Router, dan Vue Router, plus
`fetch("/api/Users")`, `this.http.get(this.host+"/rest/user/whoami")`, `"/api/BasketItems/"+id`. Uji:
determinisme (2× panggil = identik), filter aset/token library, placeholder → parameter, robots `Disallow`,
sitemap HTML → `NOT_A_SITEMAP`, sitemap dengan DOCTYPE ditolak, klasifikasi baseline, daftar tolak logout, batas jumlah,
dan validator menolak URL cross-origin/berquery.

## FASE 2 — Profil capability Stage 6 (WS-DISC-2)

Aditif di `mission_orchestrator/execution_subsystem/`:

- `tool_registry.py`: `ToolAdapter("web.profile-discovery.v1", "WEB_PROFILE", "WEB_PROFILE_DISCOVERY",
  "web_surface_discovery", "TARGET_RECON", "BOUNDED_WEB_SURFACE_DISCOVERY", ("URL",), 80, False)` dan profil
  `wpt.bounded-surface-discovery.v1` (rancangan §5.1; `request_schema.profile = "discovery"`, `round` 1|2;
  `result_schema.schema_version = "web-surface-discovery-v1"`; limits D1/D2). Pastikan `legacy_adapter_definitions()`
  dan hash registry historis **tidak berubah**. Ikuti cara adapter enumeration ditambahkan dulu.
- `adapter_contract.py`, `adapter_policy.py`, `adapter_service.py`, `runtime_repository.py`: daftarkan operasi
  `WEB_PROFILE_DISCOVERY` di setiap tempat `WEB_PROFILE_ENUMERATION` didaftarkan (cari dengan `grep -rn
  WEB_PROFILE_ENUMERATION`). Pakai pola yang sama, bukan jalur pintas.
- `sandbox_runtime.py`: di `parse()`, tambahkan cabang `WEB_PROFILE_DISCOVERY` → `validate_discovery(value)` + cek
  `mode == "discovery"`.
- `sandbox_worker.py`: rute operasi baru ke `surface_discovery_engine.normalize_discovery` (parser dimuat sebelum
  lockdown).
- `target_broker.py` / `web_profile_collection.py`: dukung **byte cap per-request** (`max_response_bytes` dari rencana) dan
  **cap total** profil. Hormati `redirects: DENY`, same-origin, prefix scope. Frame untuk discovery boleh > 6 sesuai
  `max_requests` profil, tetapi **jangan** ubah batas 6 frame milik `bounded_profile.parse_batch` (fingerprint/enumeration).
- Governance: action class tetap `TARGET_RECON`. Kalau `governance_contract`/`aptsGS` memerlukan teknik terdaftar,
  tambahkan `BOUNDED_WEB_SURFACE_DISCOVERY` **dengan aturan setara** `BOUNDED_WEB_SURFACE_ENUMERATION`. **Jangan**
  melonggarkan aturan lain. Kalau ini butuh keputusan kebijakan, berhenti dan laporkan.

Test: buat `mission_orchestrator/tests/test_stage6_wpt_surface_discovery.py` dengan acceptance gate
`STAGE_6_WPT_DISCOVERY_ACCEPTANCE` (ikuti pola `test_stage6_wpt_capability_registry.py`,
`test_wpt_bounded_enumeration.py`, `test_wpt_attempt_network_budget.py`). Isi gate: registry hash lama tidak berubah;
request di luar scope/cross-origin ditolak tanpa I/O; budget misi menang atas limit profil; cap byte ditegakkan; hasil
tidak memuat body; non-GET mustahil. Jalankan juga semua test `test_*wpt*` dan `test_stage6_*` yang ada.

## FASE 3 — Chaining otomatis (WS-DISC-3)

- `execution_subsystem/wpt_intake_source.py` + `wpt_intake_service.py`: setelah hasil enumeration tersegel diterima
  (status COMPLETED/PARTIAL), buat intake discovery round 1 dengan `discovery_context =
  derive_discovery_context(...)`. Setelah round 1 tersegel, buat round 2 dari hasilnya. Ikuti pola persis bagaimana
  `enumeration_context` dibangun dari fingerprinting (intake `wptreq-enum-*` ← `wptreq-auto-*`); gunakan prefix ID
  deterministik `wptreq-disc1-*` / `wptreq-disc2-*`.
- Feature flag `APTS_WPT_SURFACE_DISCOVERY` (default ON hanya bila `environment=LAB`; selain itu OFF).
- Budget: hitung reservasi seperti blok `if intake["profile"] == "enumeration"` (≈ baris 180–186):
  `limits["max_requests"] = min(len(plan_discovery_requests(...)), mission_budget)`. Bila budget kurang, potong rencana
  secara deterministik dan catat `DROPPED_BUDGET`. Round 2 tidak dibuat bila budget habis.
- Idempoten: intake yang sama tidak dibuat dua kali (ikuti `test_wpt_duplicate_retirement.py`).

Test: `mission_orchestrator/tests/test_wpt_surface_discovery_chaining.py` (determinisme ID, budget, flag OFF = tidak ada
intake, idempotensi, round 2 bergantung round 1).

## FASE 4 — Proyeksi Stage 5.3 (WS-DISC-4)

`pentest_subsystem/enumeration.py` (projection-only, **tanpa** I/O):

- Terima hasil discovery tersegel lewat jalur delivery WPT yang ada (cek `enum_delivery_*`,
  `test_enumeration_workspace_delivery.py`, `test_mission_cti_enumeration_delivery.py`), dengan `evidence_ref` Stage 6.
- `server_endpoints` → observation `ENDPOINT` dengan atribut `endpoint, method, parameters, param_is_object_ref,
  state_changing, verification, source`. `SPA_FALLBACK` dan `NOT_FOUND` **tidak** menjadi ENDPOINT.
- Tambahkan kind `CLIENT_ROUTE` ke `ENUMERATION_OBSERVATION_KINDS` + validator atributnya
  (`_validate_observation_attributes`).
- Bump: `ENUMERATION_OUTPUT_SCHEMA_VERSION = "apts-stage5.3-enumeration-output-v3"` (dan konstanta terkait bila
  kontrak berubah). Output v3 menambah `client_routes` dan `spa_fallback_candidates` (dari `surface_candidates`
  enumeration yang cocok baseline). v2 historis tetap terverifikasi.
- Confidence deterministik sesuai rancangan §7.
- Telusuri cascade hash Stage 5.3 → 5.4 → … dengan `grep` pada konstanta versi/domain. Perbarui acceptance gate yang
  terdampak secara eksplisit. **Jangan** melemahkan assertion. Kalau sebuah gate gagal karena perubahan hash yang sah,
  perbarui nilai ekspektasinya dengan komentar alasan.
- `ENDPOINT_DISCOVERY` kini punya implementasi nyata; pastikan kontrak agent tidak lagi mengklaim lebih dari yang ada.

Test: `mission_orchestrator/tests/test_stage5_3_surface_discovery_projection.py` dengan gate
`STAGE_5_3_DISCOVERY_ACCEPTANCE`. Isi gate: `external_network_io_performed=False`; `/api/X/:id` → `object_reference_params`
berisi `id`; endpoint POST dari JS → `forms`/`state_changing=True` tanpa request; SPA fallback tidak menjadi ENDPOINT;
determinisme hash output. Jalankan `test_stage5_3_*`, `test_stage5_2_5_3_*`, `test_surface_parsing_ws3b.py`,
`test_stage13_enumeration_stage6_e2e.py`, lalu **seluruh** `pytest mission_orchestrator/tests -q` dan semua `verify_*`.

## FASE 5 — UI WPT (WS-DISC-5)

`WebTechnologyProfiler/app.py` + `app.js`: tampilkan job discovery di tabel "Target Mission" (profil "Discovery
terbatas") dan panel detail: rute client (dengan mode hash/history), endpoint server (metode, parameter, status
verifikasi, sumber), daftar `dropped`, metrik. Read-only, tanpa tombol aksi baru.

## Verifikasi live (setelah semua fase)

Jalankan misi baru dari APTS terhadap target LAB loopback yang sudah di-allowlist: Juice Shop `http://127.0.0.1:3000`,
DVWA `http://127.0.0.1:80//dvwa/`, WebGoat `http://localhost:8080/WebGoat`. Laporkan dalam tabel per target:

- jumlah `client_routes`, `server_endpoints`, `CONFIRMED`, `AUTH_REQUIRED`, `SPA_FALLBACK`, `UNVERIFIED_PARAMETERIZED`, `dropped`;
- Juice Shop wajib: rute `administration`/`score-board`/`photo-wall`/`contact` ada; `/ftp` dari robots = `CONFIRMED`;
  `/sitemap.xml` & `/favicon.ico` = `SPA_FALLBACK`; `object_reference_params` memuat `id` dari `/api/BasketItems/:id`;
- DVWA: tidak ada regresi `forms` WS3-B;
- WebGoat: nol request di luar prefix `/WebGoat`;
- dua run berturut-turut menghasilkan `discovery_context_sha256` dan daftar identik;
- log broker: nol request non-GET / cross-origin / ber-body; budget tidak terlampaui;
- dampak hilir: jumlah hipotesis VH 5.4 sebelum vs sesudah untuk misi Juice Shop.

Simpan laporan ke `docs/wpt-surface-discovery-live-<YYYYMMDD>.md` + JSON bukti terverifikasi, mengikuti pola
`docs/wpt-*-verified-*.json`.

## Larangan (ringkas)

- Mengubah `ENUMERATION_PATHS`, profil/hash enumeration & fingerprinting lama, atau batas 6 frame milik `parse_batch`.
- Menambah I/O ke `pentest_subsystem/*` (Stage 5.x).
- Request selain GET, request ber-body/kredensial, mengikuti redirect, cross-origin, di luar prefix scope.
- Wordlist brute-force / fuzzing direktori.
- `eval`/`exec`/menjalankan JS target; keacakan runtime.
- Melonggarkan RoE/governance "agar test lewat".
