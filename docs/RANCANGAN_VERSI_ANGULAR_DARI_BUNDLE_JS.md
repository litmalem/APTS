# Rancangan — Versi Angular dari Bundle JS untuk Pencocokan CVE

Status: **AV-0..AV-4 DIIMPLEMENTASI** (jalur discovery, belum validasi live) · 2026-12-30

> **Revisi 2026-12-30 — keputusan jalur I/O: DISCOVERY.** Saat implementasi ditemukan bahwa
> ronde *surface-discovery* WS-DISC (`wpt.bounded-surface-discovery.v1`) sudah ter-govern dan
> sudah mengunduh ≤4 bundle same-origin dengan cap 2 MiB. Karena itu V1 (rencana request fase 2)
> dan V4 (byte cap) **dibatalkan**. Versi diekstrak dari bundle yang sudah diunduh ronde 1:
> **tidak ada request baru dan governance tidak berubah.** Lihat §10 untuk implementasi
> sebenarnya. Bagian §3–§6 di bawah dipertahankan sebagai catatan rancangan awal.
Pemicu: orkestrasi `paorch-586023b2…` (Juice Shop, `127.0.0.1:3000`). Ada 10 jalur serangan
berlabel CVE Angular, dan semuanya `PARTIALLY_CONFIRMED` karena token `exact_product_version` =
INCONCLUSIVE ("no version-bearing banner"). Tidak ada CVE yang benar-benar diuji.

---

## 1. Temuan (diverifikasi, bukan asumsi)

| # | Fakta | Bukti |
|---|---|---|
| F1 | WTP hanya membaca HTML `/` (GET) + HEAD path statis. Bundle JS **tidak pernah diunduh**. | `WebTechnologyProfiler/adapters/profile_engine.py` `plan_requests` (`ENUMERATION_PATHS`) |
| F2 | HTML statis Juice **tidak** memuat `ng-version`. Atribut itu baru ditulis Angular saat runtime di browser. Yang terlihat hanya `<app-root>` dan nama skrip. | job terakhir `profiler.sqlite3`: `script_sources = ["polyfills.js","scripts.js","main.js"]`, `ng-version` tidak ada |
| F3 | Signature Angular saat ini (`html.angular.marker`) hanya membuktikan *keberadaan* Angular, bukan versinya. Parser memang menangkap atribut `ng-version`, tetapi nilainya **tidak** dipetakan ke `versions`. | `profile_engine.py:110`, `:240`, `:262` |
| F4 | Rantai hilir **sudah lengkap**: `observed_version` → AEP `versions` → `derive_cpe_candidates` (`angular` → `angular:angular`) → `cti_hypothesis_adapter` jalur *version-anchored* → VulnDesk `resolve-cpe`. | `asset_evidence_package.py:134`, `web_ui.py:498`, `cti_hypothesis_adapter.py:288` |
| F5 | Filter rentang versi VulnDesk **bekerja**: `angular:angular:*` → 19 CVE; versi 15.2.10 / 17.3.12 / 19.2.0 / 20.3.0 → 19 CVE (semua masih dalam rentang rentan); versi 20.3.25 / 21.2.20 / 22.0.1 → **0 CVE**. `cpe_matches` berisi batas `versionStart/End*` dari NVD. | uji langsung ke `:8765/api/pentest/resolve-cpe` |
| F6 | **Celah logika:** walaupun versi ditemukan, *technology fallback* di `build_knowledge_items` tetap menambahkan seluruh CVE produk (tanpa filter versi) untuk teknologi yang sama. Efek perbaikan versi akan hilang. | `cti_hypothesis_adapter.py:315-327` |
| F7 | Batas governance enumeration: `max_requests=12` dan `max_response_bytes=262144` (256 KiB). `main.js` Juice berukuran ~1,2 MB (terukur di BAC B4). | `WebTechnologyProfiler/app.py:522`, memori BAC B4 |

Kesimpulan F4–F6: yang kurang hanya **satu pengamatan versi yang eksplisit**, plus **satu perbaikan
supaya fallback tidak menimpa hasil versi**.

## 2. Soal "tanpa I/O baru": ini tidak bisa nol request

Bukti versi tidak ada di data yang sudah terkumpul (F2). Jadi versi dari bundle **pasti**
butuh GET ke file bundle. Yang bisa dijamin rancangan ini:

- **Tidak ada jalur I/O baru.** Request dikirim lewat **kolektor WTP yang sudah ada** (broker
  otorisasi + governance `TARGET_RECON` / `BOUNDED_WEB_SURFACE_ENUMERATION`), bukan dari agent
  Stage 5.x (invariant 4 tetap aman) dan bukan dari gateway eksploitasi.
- Tambahannya maksimal **3 GET** ke skrip *same-origin* yang sudah tercantum di HTML `/`
  (`<script src>`). Tanpa redirect, tanpa body, hanya di loopback LAB / scope prefix.
- Tidak ada payload, write, atau eksekusi JS.

Alternatif yang benar-benar tanpa request baru ada di §8 (sumber operator / reuse bundle BAC),
lengkap dengan kekurangannya.

## 3. Arsitektur yang diusulkan

```
WTP enumeration (fase 1, tak berubah)  GET /  ──► script_sources (HTML)
        │
        ▼  plan_followup_requests(target, fase1)   [fungsi murni, deterministik]
WTP enumeration (fase 2, BARU)         GET ≤3 bundle same-origin (cap byte, no redirect)
        │
        ▼  extract_bundle_versions(bytes)          [interpreter regex tertutup, tanpa eval]
finding  Angular.observed_version = "X.Y.Z" + evidence {signal, snippet≤200, bundle_sha256}
        │
        ▼  (sudah ada) AEP → derive_cpe_candidates → cpe:2.3:a:angular:angular:X.Y.Z
        ▼  (sudah ada) VulnDesk resolve-cpe  → hanya CVE yang rentangnya memuat X.Y.Z
        ▼  (DIUBAH)   cti_hypothesis_adapter: fallback teknologi dilewati utk produk berversi
        ▼  Stage 5.4/5.5: jalur serangan = hanya CVE yang berlaku
```

## 4. Komponen

### V1 — Rencana request fase 2 (`profile_engine.py`, murni)
`plan_followup_requests(target, phase1_observations) -> list[dict]`
- Input: `script_sources` dari respons `/` yang sudah ter-normalize.
- Filter (urutan deterministik = urutan di HTML):
  1. resolve `urljoin(target, src)`;
  2. **same-origin** (scheme+host+port sama dengan target) dan di bawah scope prefix target;
  3. path berakhiran `.js` / `.mjs`, tanpa query/fragment (konsisten dengan validator `url()` di
     `profile_contract.py`);
  4. buang duplikat, ambil **maks. `MAX_BUNDLE_PROBES = 3`**.
- Prioritas nama (deterministik, bukan ML): `main*` → `vendor*` → `runtime*` → sisanya, lalu
  urutan HTML. `polyfills*` di urutan terakhir, karena isinya zone.js, bukan `@angular/core`.
- Output: `{'method':'GET','purpose':'bundle_version_metadata','follow_redirects':False,
  'max_response_bytes': BUNDLE_SCAN_BYTES}`.
- Mode `fingerprinting` **tidak** berubah. Tanpa `script_sources` → `[]`, sehingga perilakunya
  byte-identik dengan sekarang.

### V2 — Ekstraktor versi (`profile_engine.py` atau `adapters/bundle_version_signatures.py`)
Registry signature **tertutup**: regex statis, tanpa `eval`/`exec`, mengikuti gaya
`cae_success_oracle.py`. Untuk Angular, berurutan dari yang terkuat:

| Signal | Pola (ringkas) | Bobot | Catatan |
|---|---|---|---|
| `js.angular.ngversion_ref` | `"ng-version",\s*([\w$]+)\.full` → resolve `\1\s*=\s*new\s+[\w$]+\("(\d+\.\d+\.\d+[\w.-]*)"\)` | 90 | Dua langkah. Langsung menunjuk `VERSION` milik `@angular/core`, yang dipakai untuk `ng-version`. |
| `js.angular.license_banner` | `@license Angular v(\d+\.\d+\.\d+[\w.-]*)` | 80 | Banner lisensi paket `@angular/*` (sering tetap ada di build non-esbuild). |
| `js.angular.version_class` | kelas dengan `this.full=…split(".")` → semua `new C("semver")` | 60 | Fallback. Material/CDK memakai kelas yang sama. |

Aturan keputusan (fail-closed):
- Ambil kandidat dari signal terkuat yang cocok.
- **Satu nilai unik** → `observed_version` + evidence `{signal, value≤200, bundle_url,
  bundle_sha256, bytes_scanned}`.
- **Lebih dari satu nilai berbeda** pada tingkat terkuat → `version_status=AMBIGUOUS`, **tanpa**
  `observed_version` (versi tidak ditebak).
- Tidak ada kecocokan, atau byte cap tercapai sebelum cocok → `version_status=NOT_OBSERVED`,
  tanpa `observed_version`. Hipotesis tetap memakai jalur fallback seperti sekarang.
- Sebagai bonus, `ng-version="X"` di HTML (target SSR) ikut dipetakan ke `versions`. Ini
  memperbaiki F3.

Isi bundle **tidak disimpan**. Yang disimpan hanya snippet cocok ≤200 karakter dan sha256 bundle
(untuk reproducibility), sama seperti kebijakan "response bodies excluded".

Titik ekstensi: registry ini target-agnostic (React `reconcilerVersion`, Vue `version:"3.x"`,
jQuery `jquery:"x"`). Rancangan ini **hanya** mengaktifkan Angular. Produk lain menyusul tanpa
mengubah kontrak.

### V3 — Kontrak & segel (`profile_contract.py`, `normalize_responses`)
- `normalize_responses` saat ini me-*raise* bila respons > rencana. Rencana total menjadi
  `plan_requests(...) + plan_followup_requests(...)`, dan validator `planned_urls` di
  `profile_contract.py` ikut menghitungnya (cap baru: `ENUMERATION_PATHS + MAX_CTI_SURFACE_PROBES
  + MAX_BUNDLE_PROBES` = 12, masih di dalam `max_requests=12`).
- Observasi bundle: `purpose='bundle_version_metadata'` dan field baru `bundle_version`
  (`status`, `signal`, `sha256`, `bytes_scanned`).
- **Version-bump eksplisit** (invariant 2): skema observasi `web-technology-observation-v5` →
  **`-v6`**. Validator menerima v4/v5/v6. Profil tanpa bundle tetap boleh v5 sehingga job lama
  tetap terverifikasi. Domain hash baru untuk evidence bundle. Penyegelan memakai
  `canonical_json`/`sha256_hex`.
- `limitations` ditambah: *"bundle version is a literal observed in a same-origin script, not
  runtime-verified"*.

### V4 — Byte cap (KEPUTUSAN GOVERNANCE, lihat §7)
Policy enumeration saat ini `max_response_bytes=262144`. Ada dua opsi:
- **V4-a (tanpa ubah governance):** scan bundle hanya sampai 256 KiB pertama. Pada build
  esbuild, kode vendor (termasuk `@angular/core`) biasanya berada di awal `main.js`, jadi peluang
  cocok cukup besar, tetapi **tidak dijamin**. Bila gagal → `NOT_OBSERVED` (aman).
- **V4-b:** tambah batas byte terpisah per-purpose `bundle_version_metadata` (mis. 2 MiB) di
  `policy` yang diajukan ke governance. Ini perubahan policy di `aptsGS`, jadi **harus diputuskan
  manusia** dan tidak boleh dilonggarkan diam-diam dari kode (aturan JANGAN #1).

Rekomendasi: mulai dengan **V4-a**. Ukur hasilnya live. Ajukan V4-b hanya jika terbukti versinya
berada di luar 256 KiB.

### V5 — Perbaikan fallback (`cti_hypothesis_adapter.py`, F6)
Di `build_knowledge_items`, jalur ke-2 (technology-anchored) **melewati teknologi yang punya
versi eksplisit** di `_asset_version_products(enumeration_run)` (pencocokan nama dinormalisasi).
- Versi ada + VulnDesk 0 CVE dalam rentang → **0 hipotesis CVE** untuk Angular. Itu hasil yang
  benar ("versi ini sudah di-patch"), bukan kegagalan.
- Versi tidak ada → perilaku sekarang, byte-identik.
- Ini perubahan data hipotesis, bukan skema. Tetap perlu acceptance gate baru (§6) dan dicatat di
  `knowledge_source` / `match_method` (`cpe_version_range`) supaya terlihat di UI.

### V6 — Stage 6: TIDAK diubah
Probe read-only Stage 6 (`SAFE_VERSION_CONFIGURATION_CONFIRMATION`) tetap membaca respons `/`
saja, sesuai CLAUDE.md ("jangan ubah jalur read-only Stage 6"). Akibatnya token
`exact_product_version` di Stage 6 bisa tetap INCONCLUSIVE. Hal ini bisa diterima, karena perbaikan
utamanya sudah terjadi di hulu: daftar CVE yang masuk ke jalur serangan sudah benar. Menautkan
evidence versi enumeration ke evaluasi Stage 6 = **pertanyaan terbuka** (§7, Q3).

## 5. Invariant (cek per invariant CLAUDE.md)

| Invariant | Status |
|---|---|
| 1 Determinisme | Rencana fase 2 dan ekstraktor adalah fungsi murni dari byte yang diterima. Tanpa sampling. |
| 2 Hash-chain | Skema observasi v6 (bump eksplisit). v4/v5 tetap valid. Acceptance gate baru. |
| 3 Governance | Tidak menyentuh keputusan otorisasi. V4-b hanya lewat persetujuan manusia. |
| 4 Projection-only | I/O di kolektor WTP (sudah ber-broker), bukan di agent Stage 5.x atau gateway. |
| 5 Fail-closed | Ambigu / tak terbaca / terpotong → tanpa versi (= perilaku lama), bukan tebakan. |

## 6. Fase implementasi & pengujian

| Fase | Isi | Uji |
|---|---|---|
| AV-0 | Fixture bundle sintetis (esbuild-like: `ng-version` ref, banner lisensi, kelas Version, dua versi berbeda, terpotong di cap) | — |
| AV-1 | Ekstraktor V2 + pemetaan `ng-version` HTML | unit: tiap signal, AMBIGUOUS, NOT_OBSERVED, cap, tanpa eval |
| AV-2 | `plan_followup_requests` V1 | unit: same-origin, cross-origin ditolak, query ditolak, maks 3, urutan prioritas, kosong → `[]` |
| AV-3 | Kontrak v6 + wiring `app.py` (fase 2 lewat broker yang sama) | validator v4/v5/v6, tamper ditolak, request ≤12 |
| AV-4 | V5 fallback suppression | gate `STAGE_5_4_VERSION_ANCHORED_ACCEPTANCE`: versi → hanya CVE dalam rentang; versi patched → 0; tanpa versi → byte-identik |
| AV-5 | Validasi live LAB Juice (`127.0.0.1:3000`), setelah restart WTP + `:8790` | catat versi + signal + jumlah CVE sebelum (19) vs sesudah |

Regresi wajib tetap hijau: suite `profile_engine` / `profile_contract`, `asset_evidence_package`,
`cti_hypothesis_adapter`, Stage 5.4, dan `verify_*`.

## 7. Pertanyaan terbuka (butuh keputusan)

- **Q1 — Byte cap:** mulai dari V4-a (256 KiB, tanpa ubah governance), atau langsung ajukan V4-b?
  Rekomendasi: V4-a.
- **Q2 — Cakupan:** hanya Angular dulu, atau sekalian registry React/Vue/jQuery? Rekomendasi:
  Angular dulu.
- **Q3 — Stage 6:** biarkan INCONCLUSIVE (rekomendasi), atau buat rancangan terpisah agar Stage 6
  bisa mengutip evidence versi enumeration yang tersegel?

## 8. Alternatif tanpa request tambahan sama sekali

- **Versi dari operator (LAB):** isian manual di panel dengan provenance `OPERATOR_ASSERTED` dan
  confidence rendah. Tanpa I/O, tetapi tidak terverifikasi, sehingga hanya boleh memengaruhi
  prioritas (invariant 3) dan tidak boleh menjadi bukti.
- **Reuse bundle BAC gateway:** `_discover_surface` di Stage 7 sudah mengunduh `main.js` (cap
  8 MiB). Tanpa request baru, tetapi urutannya terbalik (Stage 7 berjalan *setelah* CTI 5.4),
  sehingga butuh loop re-korelasi, dan bundle saat ini tidak disimpan. Tidak direkomendasikan
  sebagai jalur utama.

## 9. Batas klaim (jujur)

Setelah rancangan ini jalan, yang **berubah** adalah *ketepatan daftar CVE* (hanya CVE yang
rentangnya memuat versi terpasang). Yang **tidak** berubah: APTS tetap **tidak punya exploit
spesifik-CVE**. `knowledge_packs/` dan `exploit_primitive_library` tidak memuat ID CVE.
CVE Angular umumnya XSS di sisi klien (compiler/sanitizer), yang hanya bisa dibuktikan bila
aplikasi punya sink yang relevan, dan itu tetap melalui CAE + persetujuan L3 per aksi.

## 10. Implementasi aktual (jalur discovery)

| Komponen | File | Isi |
|---|---|---|
| Ekstraktor (AV-1) | `mission_orchestrator/adapters/bundle_version_signatures.py` | Registry regex tertutup (hanya `re`, tanpa eval/exec/I/O). Signal: `js.angular.ngversion_ref` > `js.angular.license_banner` > `js.angular.version_class`. Satu nilai → OBSERVED; berbeda → AMBIGUOUS (tanpa versi); placeholder/`0.0.0` ditolak; scan ≤2 MiB. |
| Discovery ronde 1 | `adapters/surface_discovery_engine.py` | Tiap respons `script` di-scan; field `technology_versions` **hanya muncul bila ada temuan**. Jika tidak ada temuan, bentuk hasil v1 identik. Isi bundle tidak keluar dari sandbox. |
| Kontrak | `adapters/surface_discovery_contract.py` | Kunci opsional `technology_versions` (≤8, hanya ronde 1). Tiap entri punya tag skema eksplisit `apts-bundle-technology-version-v1`. `source_path` wajib berupa script yang tercatat di `sources`. |
| Resolver | `pentest_subsystem/wpt_profile_source.py` | Role `DISCOVERY` (`wpt.bounded-surface-discovery.v1`). Hanya dipakai bila ronde 1 punya ≥1 OBSERVED **dan** ada profil FP/ENUM dengan target ter-normalisasi yang sama. |
| AEP | `pentest_subsystem/asset_evidence_package.py` | `SOURCE_ROLES` + `DISCOVERY`. Versi diambil hanya dari OBSERVED, dengan provenance `method: js_bundle:<signal>`, lalu CPE `angular:angular:<v>` diturunkan oleh mekanisme yang sudah ada. Discovery tidak boleh berdiri sendiri dan harus ber-target sama (fail-closed). Paket FP/ENUM-only identik seperti sebelumnya. |
| Fallback (AV-4) | `pentest_subsystem/cti_hypothesis_adapter.py` | Teknologi yang punya CPE versi konkret tidak lagi masuk fallback product-level. Versi patched → 0 CVE. |
| Test (AV-0/gate) | `tests/test_bundle_version_av.py` + `tests/fixtures/bundle_version/` | Gate `STAGE_5_4_VERSION_ANCHORED_ACCEPTANCE`, 34 kasus, fixture sintetis. |

**Penyimpangan yang disengaja dari invariant 2 (dicatat):** `schema_version` discovery **tidak**
di-bump ke v2. `tool_registry.registry_sha256()` diikat ke klaim/record adapter, dan
`adapter_contract.py:98` mewajibkan hash registry yang sama untuk ENUMERATION/DISCOVERY.
Mengubah `result_schema` registry akan membuat record enumeration yang sudah ada gagal
verifikasi. Sebagai gantinya: kunci baru bersifat opsional dan hanya muncul bila ada temuan, tiap
entri membawa tag skema sendiri, dan validator v1 menolak bentuk lain apa pun.

**Efek samping AV-4 (disengaja):** berlaku untuk semua produk dengan CPE berversi, bukan hanya
Angular. Contohnya Apache/PHP dari header `Server` di DVWA: hipotesisnya kini hanya CVE yang
rentangnya memuat versi tersebut.

**Belum (prasyarat efek live):**
1. ~~Driver discovery tidak di-import runtime~~ → selesai di §11.
2. `WPT_RECON_BUDGET=12` (aptsGS) bisa memotong ronde discovery. Ini keputusan governance (memori WS-DISC).
3. Validasi live Juice (AV-5): restart `:8790`, jalankan discovery, lalu bandingkan 19 CVE (sebelum) dengan hasil sesudah.

## 11. Wiring driver discovery (AV-W) — 2026-12-30

Saat wiring ditemukan dua celah tambahan. Keduanya harus ditutup supaya versi benar-benar sampai ke hipotesis:

| # | Celah | Perbaikan |
|---|---|---|
| W1 | `mission_surface_discovery_wpt_delivery.sweep` tidak dipanggil di mana pun. | `automatic_pip.sweep` memanggilnya **setelah** `enumeration_wpt_delivery_sweep` dan **sebelum** `cti_hypothesis_correlation_sweep` (non-fatal, dibungkus try). Gating tetap: default ON hanya untuk misi LAB; `APTS_WPT_SURFACE_DISCOVERY` menimpa. |
| W2 | Worker otomatis Stage 5.4 berjalan **sekali per orkestrasi**, jadi bisa mengunci hasil tanpa versi sebelum ronde 1 tersegel. | `round1_readiness()` → `PENDING` selama ronde 1 belum tersegel dan jendela `APTS_VH_DISCOVERY_WAIT_SECONDS` (default 900 s sejak hasil enumeration tersegel) belum lewat. Worker mengembalikan `waiting / SURFACE_DISCOVERY_ROUND1_PENDING`. Fail-open: error/non-LAB/derivasi gagal → `NOT_APPLICABLE`, worker jalan seperti sebelumnya. Waktu hanya menentukan *kapan*, tidak memengaruhi *isi*. |
| W3 | Worker otomatis **tidak** memakai AEP sama sekali (hanya tombol UI yang memakainya). | Helper bersama `wpt_profile_source.enrich_run_with_sealed_profiles(run)` dipakai oleh UI (`web_ui.py`) dan worker. Salinan run hasil pengayaan **bersifat sementara**, hanya untuk membangun knowledge. Payload tetap mengikat hash run enumeration tersimpan. |
| W4 | Stage 5.4 mencocokkan knowledge dengan enumeration **tersimpan** di sisi server. Versi yang hanya berasal dari AEP (bundle) tidak ada di sana, sehingga `match: products+versions` tidak pernah cocok (dengan AV-4, hipotesis Angular malah menjadi 0). | `enrich_enumeration_run` menandai `asset_evidence_binding.aep_only_versions` (hanya di salinan sementara). Untuk versi semacam itu, `build_knowledge_items` jalur 1 memakai `match: {"technologies": [product]}` dengan judul/subjek `"<product> <version>"`. Presisinya tetap dari filter rentang VulnDesk. Versi yang memang ada di run tersimpan tetap memakai selektor versi. |

Test: `tests/test_bundle_version_wiring.py` (12, gate `STAGE_5_4_DISCOVERY_WIRING_ACCEPTANCE`),
termasuk pencocokan sisi server `_match_asset` asli terhadap aset tersimpan tanpa versi.
Regresi 61 file: 917 lolos. 4 merah semuanya sudah ada di HEAD (`test_automatic_pip::test_recovery_sweep`,
`test_mission_pentest_handoff` ×2, `test_p1_cti_stage43_materialization` ×1).

Budget: ronde 1 Juice ≈ 3 well-known + baseline + skrip (`main*` di urutan pertama). Validasi
live WS-DISC 2026-12-07 pada `RECON_BUDGET=12` sudah mengambil skrip ronde 1. Ronde 2 bisa
terpotong; itu tidak memengaruhi versi.

Belum: restart `:8790` (worker memuat modul saat start), misi LAB baru atau ronde 1 untuk misi
Juice, lalu AV-5 (bandingkan 19 CVE sebelum dengan hasil sesudah). Orkestrasi
`paorch-586023b2…` **tidak** berubah, karena hipotesisnya sudah ada (idempoten per orkestrasi).

### 11.1 Live 2026-12-30 — temuan jalur eksekusi

- Setelah restart `:8780`/`:8790`, sweep menurunkan 25 intake `wptreq-disc1-*` (satu per misi LAB RUNNING, termasuk Juice: script_paths `/main.js, /polyfills.js, /scripts.js`).
- **W5:** runtime Stage 6 (`:8792`) menolak dengan `409 Unsupported WPT execution profile`, karena `execution_subsystem/proposal_source._build_wpt` hanya menerima fingerprinting/enumeration (celah WS-DISC: validasi live 2026-12-07 memakai broker/sandbox langsung). Perbaikan aditif: tabel `_WPT_PROPOSING_AGENT`; discovery memakai `PENTEST_WPT_DISCOVERY_AGENT`/`ENUMERATION`; identitas fingerprinting/enumeration tidak berubah. Runtime `:8792` sudah di-restart, dan request (`exec-858b4b5f…`) kini terbentuk.
- **Governance (BENAR, tidak diubah):** aptsGS memutuskan `DENY` dengan `EXECUTION_CHECK_FAILED:TECHNIQUE`. Scope v1 misi Juice (`scope-d6f18e38…`) dibuat sebelum `BOUNDED_WEB_SURFACE_DISCOVERY` masuk `WPT_RECON_TECHNIQUES`, sehingga `allowed_techniques` hanya FP+ENUM. Ke-25 misi lama ditolak dengan cara yang sama; 0 I/O target.
- Untuk melanjutkan diperlukan keputusan governance oleh manusia: scope baru dengan profil `WPT_FINGERPRINT_AUTONOMOUS_V1` yang berlaku sekarang (misi LAB baru, atau versi scope baru untuk misi Juice).

### 11.2 Live 2026-12-30 (2) — koreksi & perbaikan proyeksi binding + race

**Koreksi 11.1:** scope baru **tidak cukup**. Misi Juice baru `mission-gmo-a8aaa444…` (scope GSS `scope-e4847d8f…` mengizinkan `BOUNDED_WEB_SURFACE_DISCOVERY`) tetap menghasilkan `DENY EXECUTION_CHECK_FAILED:TECHNIQUE` untuk disc1. Penyebabnya: Mission Governance Binding membuat scope terikat kedua (`scope-42f1a51d…`). Rute `AUTHORIZE_TARGET_EXECUTION` di scope itu hanya memproyeksikan FP+ENUM, karena:
- `governance_binding.build_governance_scope_payload` memakai daftar tuple ter-hardcode (fingerprint, enumeration);
- `mission_routing_handoff_automation` hanya menambah capability `web_surface_enumeration`.

**Perbaikan (aditif, tighten-only, tidak melonggarkan governance):**
- Fungsi baru `wpt_followup_capabilities(execution_rules)` (murni). Fungsi ini menambah `web_surface_discovery` (profil `wpt.bounded-surface-discovery.v1`, `max_requests` 24 = batas profil Stage 6, GET-only, LOW, tanpa approval) **hanya** bila SETIAP rule eksekusi TARGET_RECON sumber berstatus ALLOW tanpa approval, menyebut teknik itu secara eksplisit, tidak memprohibit-nya, dan mengizinkan GET. Aturan yang sama persis berlaku untuk enumeration (perilaku enumeration tidak berubah).
- `build_governance_scope_payload` kini ikut memproyeksikan `('web_surface_discovery','BOUNDED_WEB_SURFACE_DISCOVERY')` dengan pemeriksaan `permits`/`forbidden` yang ada. Batas rute bersama tetap `min(caps)` (=5 bila enumeration ikut) dan `max_network_requests` mengikuti sumber (12).
- Scope lama yang tidak menyebut DISCOVERY tetap FP+ENUM. Binding yang sudah ada tidak diubah (append-only); efeknya hanya pada binding baru.

**Race readiness:** Stage-5.4 berjalan pada run enumeration turunan fingerprint (13:02:12), sementara intake enumeration lanjutan masih berjalan (hasil 13:03:50). Saat itu round 1 belum bisa diturunkan, sehingga `round1_readiness` mengembalikan NOT_APPLICABLE dan tidak menunggu. Perbaikannya:
- intake enumeration yang belum punya hasil kini dianggap PENDING (dalam jendela yang sama, dihitung dari seal intake);
- binding misi yang tidak memuat capability `web_surface_discovery` langsung mengembalikan NOT_APPLICABLE, agar misi lama tidak menunggu 900 detik sia-sia.

Test yang ditambahkan:
- `tests/test_wpt_execution_scope_projection.py`: gate `STAGE_WS_DISC_BINDING_PROJECTION_ACCEPTANCE`, +5 test.
- `tests/test_bundle_version_wiring.py`: +2 test.

### 11.3 Live 2026-12-31 — W6: finalisasi runtime discovery

Setelah binding diperbaiki, disc1 (`mission-gmo-c83b24e1…`) **ALLOW** dan dieksekusi (GET ke Juice). Namun `runtime_service._execute → repository.finalize → evidence_repository._verified_capture` crash dengan `KeyError: 'response_bytes'`:
- `observation_network_binding` hanya mengenali observasi WTP v4/v5 (`network_binding`);
- hasil discovery tidak membawa binding itu, sehingga perbandingan capture `NETWORK_OBSERVATION`/`TARGET_RESPONSE` gagal dan hasil ronde 1 tidak pernah tersegel.

Ini celah lanjutan WS-DISC: validasi 2026-12-07 memakai broker/sandbox langsung, tidak lewat finalisasi runtime.

Saat restart, attempt itu dipulihkan menjadi `ABORTED RECOVERY_ORPHAN_NO_REDISPATCH` (`target_io_uncertain`, fail-closed, tanpa dispatch ulang).

**Perbaikan aditif:**
- `parse_discovery_batch` menambah `network_binding` dengan bentuk sama seperti `bounded_profile` (connected, peer_ip, response_bytes, response_sha256, byte_limit_reached, http_status) dari capture broker.
- Kontrak menerimanya sebagai field **opsional** yang divalidasi ketat (IP valid, sha256, tipe; hasil lama tanpa binding tetap valid).
- `observation_network_binding` mengenali skema `web-surface-discovery-v1`.
- Test baru: `tests/test_stage6_wpt_surface_discovery.py::test_discovery_result_carries_stage6_network_binding` (loopback nyata + sandbox).

Catatan operasional: misi yang dibuat lewat API wajib mengisi `budgets` (`max_actions`). Tanpa itu `gss_scope_sync` memakai `max_actions=1`, sehingga enumeration `ACTION_BUDGET_EXHAUSTED` (`mission-gmo-f018e049…`, kesalahan pembuatan misi, bukan bug).

### 11.4 AV-C — versi dari chunk yang di-import statis (2026-12-31)

Live `mission-gmo-a9e453a9…`: disc1 tersegel (5 GET, `main.js` 1,2 MB utuh), tetapi `technology_versions` kosong. Pemeriksaan offline (file bundle disalin dari kontainer `juice-shop` dengan `docker cp`, tanpa HTTP) menunjukkan:
- Juice memakai **Angular 22.1.1** (rolldown).
- Angular core ada di `chunk-eYAgyLdn.js`, yang di-import statis oleh `main.js` dan tidak tercantum di HTML.
- Bentuknya literal: `` [`ng-version`,`22.1.1`] `` (tanpa referensi `.full`).
- VulnDesk untuk Angular 22.1.1 mengembalikan **0 CVE**, dibanding 19 CVE tingkat produk.

**Implementasi (aditif):**
- **Signature** `js.angular.ngversion_literal` (rank 0, regex tertutup).
- **Ronde 1:** bila tidak ada versi OBSERVED, ronde 1 mencatat `script_imports`, yaitu ≤4 import STATIS same-origin dari script yang diambil.
  - Hanya bentuk `from"./x.js"` / `import"./x.js"`; tidak pernah `import()` dinamis.
  - Specifier dengan `..` ditolak; chunk runtime/polyfill diletakkan terakhir.
  - Field ini opsional dan divalidasi kontrak.
- **Ronde 2:** chunk itu diambil LEBIH DULU (GET, redirect-deny, batas 2 MiB), baru verifikasi endpoint. Total ronde 2 tetap ≤24 request, dan `technology_versions` boleh dibawa hasil ronde 2.
- **Consumer:** resolver AEP menerima versi dari ronde 2.
- **Readiness:** Stage-5.4 menunggu ronde 2 bila ronde 1 mencatat `script_imports` (jendela sama, dihitung dari seal ronde 1).
- **Budget (keputusan governance operator):** `WPT_RECON_BUDGET` 12 → **16** di `aptsGS/app/workflow_profile.py`, hanya untuk scope baru. Hitungannya FP 2 + ENUM 5 + DISC1 5 = 12, ditambah ≤4 chunk.
- **Test:** `tests/test_bundle_version_chunk.py` (gate `STAGE_5_4_VERSION_CHUNK_ACCEPTANCE`, 13 test) dan `TestRound2Readiness` (3 test) di `test_bundle_version_wiring.py`.
