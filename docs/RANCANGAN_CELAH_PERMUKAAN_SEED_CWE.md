# Rancangan — Menutup Celah Permukaan untuk Seed CWE (Stage 5.3 → 5.4)

Status: **Keputusan diambil (2026-12-31):** D1 = Opsi A, D2 = ketiga seed kandidat, D3 = batas confidence 0.3,
D4 = hanya ranking (tidak memicu dispatch BAC Lane otomatis).
**S0–S1 SELESAI** (belum commit): `pentest_subsystem/surface_supplement_contract.py`,
`surface_supplement_repository.py`, `surface_supplement_service.py`; test
`tests/test_surface_supplement_s0_s1.py` (gate `STAGE_5_3_SURFACE_SUPPLEMENT_ACCEPTANCE`, 21).
Dry-run baca-saja pada mission 453ffb0a: `surfsup-c408b5b41f1a…`, 26 elemen (6 ber-parameter path, 8 mengubah state).
**S2 SELESAI** (belum commit): `vulnerability_hypothesis.py` menambahkan schema request
`apts-stage5.4-vulnerability-hypothesis-run-request-v2` (v1 tetap diterima, normalisasinya identik, dan
v1 menolak `surface_supplement`). Ada field opsional `surface_supplement {supplement_id, canonical_sha256}`.
Server memverifikasi seal, sha, orkestrasi, mission, run id / output sha / request sha Stage 5.3, dan target scope.
Ketidakcocokan berarti `Conflict` dan tidak ada run yang tercatat. Selektor `endpoints` mencoba endpoint tersimpan
dulu, baru elemen suplemen (dimensi `surface_endpoint` + blok `correlation.surface_supplement`). Lineage evidence
tetap memakai EVIDENCE Stage 4.9 milik aset. Test `tests/test_stage5_4_surface_supplement_binding.py`
(gate `STAGE_5_4_SURFACE_SUPPLEMENT_BINDING_ACCEPTANCE`, 19).
*Deviasi sengaja:* `canonical_vulnerability_hypothesis_agent_definition` (`run_request_schema_version`) tidak diubah,
supaya hash kontrak/definisi agen tidak ikut berubah berantai. Konstanta v2 diekspor terpisah.
**S3 SELESAI** (belum commit): registry `weakness-seed-registry-v3-surface-candidate`; katalog
`knowledge-pack-generic-weakness-v2-surface-candidate`, dengan `GENERIC_CANDIDATE_SEEDS`
(`weakness-candidate-object-ref-authz` CWE-639, `…-state-change-authz` CWE-862, `…-state-change-csrf` CWE-352).
Interpreter tertutup di `cti_hypothesis_adapter`: nilai tri-state `"UNOBSERVED"`, `any_of`
(maksimal 8; bentuk rusak tidak pernah cocok), dan fitur `path_parameterized`. Confidence kandidat dibatasi 0.3.
D4 ditegakkan di `exploit_tool_dispatch_service`: path yang **seluruhnya** berisi hipotesis kandidat dicatat
`RANKING_ONLY` (tanpa adapter, tanpa kartu L3); `summary.ranking_only` hanya muncul bila > 0. UI exploitation
menampilkan "Hanya ranking (kandidat permukaan)". Gate `STAGE_5_4_SURFACE_CANDIDATE_SEED_ACCEPTANCE`
(`tests/test_surface_candidate_seeds_s3.py`, 11). Gate WS2/WebGoat/auto-correlation diperbarui secara eksplisit
untuk v3: sebuah form POST kini juga menjadi kandidat CWE-862.
*Batasan:* jalur Stage-6 read-only probe (Jalur 1) dan online loop tidak diubah. D4 hanya berlaku untuk dispatch tool (BAC Lane/CAE).
**S4 SELESAI** (belum commit): worker otomatis dan UI (`analyze_vulnerability_hypothesis_from_ui`) memanggil
`surface_supplement_service.ensure_for_run` untuk run yang tersimpan, membangun seed dengan suplemen, dan
mengirim request v2 + `surface_supplement` **hanya** bila ada endpoint yang bergantung pada suplemen
(`supplement_ref_if_used`). Selain itu request tetap v1. Gate `STAGE_5_4_SURFACE_SUPPLEMENT_WIRING_ACCEPTANCE`
(`tests/test_surface_supplement_wiring_s4.py`, 6, end-to-end terhadap repository Stage 5.4 asli).
Uji coba baca-saja pada data 453ffb0a: 3 item kandidat (6 endpoint object-ref, 8 endpoint yang mengubah state), ref diperlukan.
**S5 LIVE (2026-12-31)**, mission `mission-gmo-6711ad3e-534d-4d79-967b-8ca63d096fac` (Juice, LAB, :3000),
orkestrasi `paorch-65355366…`:
- Suplemen `surfsup-8b3486d992ca…`: 26 elemen dari disc1 r1 dan disc2 r2, seal terverifikasi.
- Stage 5.4: request **v2** dengan ref suplemen; metadata `weakness-seed-registry-v3-surface-candidate`, 3 item.
  `hyprun-fd6d2138…` menghasilkan 3 hipotesis OPEN/UNVALIDATED, confidence 0.3, dimensi `surface_endpoint`
  (object-ref 6 endpoint, state-change-authz 8, state-change-csrf 8); output terverifikasi.
  Ini menggantikan `NO_APPLICABLE_KNOWLEDGE` sebelumnya.
- Hilir: attack path 6 kandidat path. Exploitation: 6 proposal, semuanya `BLOCKED_BY_SCOPE_ROE`.
- Tool dispatch (diputar ulang PLAN-ONLY): 3/3 `RANKING_ONLY`, 0 adapter, 0 L3, jadi D4 terpenuhi di jalur dispatch.
- **Temuan di luar D4 (gap):**
  (1) probe read-only Stage-6 (Jalur 1) tetap berjalan: 1 request GET/HEAD ke loopback, 3 path INCONCLUSIVE;
  (2) seam `exploitation_finalize` BAC Lane auto-READ (`maybe_server_auto_*`) membuat kartu L3
  `l3appr-337aaa51…` (AWAITING_L3, belum ada kirim). Auto-CSRF berstatus `WRITE_NOT_ARMED`.
  Kedua jalur ini dulu tak terjangkau karena pipeline berhenti di 5.4. Kandidat kini membuka jalur tersebut.
  **Keputusan operator (2026-12-31): DIBIARKAN.** Kedua jalur dinilai aman: Jalur 1 hanya read-only GET/HEAD
  ke loopback, sedangkan BAC auto-READ tetap butuh persetujuan L3 manusia sebelum ada kirim. D4 dibatasi pada tool dispatch.
Pemicu: mission `mission-gmo-453ffb0a…` (Juice) berakhir `NO_APPLICABLE_KNOWLEDGE`
walau discovery menemukan 26 endpoint server + 12 route klien. Worker otomatis sudah
memakai seed CWE (perubahan sebelumnya), tetapi hasilnya tetap 0.

---

## 1. Diagnosis: tiga lapis celah

Data nyata dari mission 453ffb0a:

| Sumber | Isi permukaan |
|---|---|
| Run enumeration tersimpan `enumrun-3f2e7b80…` | `endpoints=[]`, `forms=[]`, `parameters=[]`, `object_reference_params=[]` |
| WPT enum `wptreq-enum-3e37…` | `forms=[]`, `parameters=[]` (HTML SPA tidak punya form) |
| Discovery `wptreq-disc1/disc2` | 26 `server_endpoints` (mis. `POST /rest/basket/:param/checkout`, `PUT /rest/basket/:param/coupon/:param`, `POST /rest/user/login`), 12 `client_routes` |

**L1 — Run yang tersimpan tidak punya permukaan, dan urutannya tidak bisa dibalik.**
Run enumeration Stage 5.3 dibangun dari intake CTI (recon) dan ter-seal pada 08:06:08.
WPT enum *diturunkan dari* run itu (`enumeration_context.enumeration_run_id = enumrun-3f2e…`),
dan discovery diturunkan dari hasil WPT enum (`source_enumeration_result_sha256`).
Jadi rantainya: run enum → WPT enum → disc1 → disc2. Discovery **tidak mungkin** dimasukkan ke
run enum yang menjadi leluhurnya, karena itu ketergantungan melingkar.

**L2 — Pencocok Stage 5.4 di sisi server hanya membaca run yang tersimpan.**
`vulnerability_hypothesis._match_asset` (baris ~585) mencocokkan selektor `endpoints`
terhadap `asset["endpoints"]` dari run yang tersimpan. AEP (`enrich_run_with_sealed_profiles`)
hanya membuat salinan EFEMERAL untuk menyusun knowledge item. Ini kendala yang sama seperti
versi Angular dulu (`aep_only_versions`). Seed CWE yang di-anchor ke endpoint dari AEP pasti
gagal dicocokkan di server.

**L3 — Seed CWE generik menuntut bukti aktif yang tidak pernah dihasilkan discovery pasif.**

| Seed (registry v2) | Fitur wajib | Bisa diamati discovery pasif? |
|---|---|---|
| `weakness-generic-csrf` (CWE-352) | form + POST + `state_changing` + `anti_csrf_token=false` | Metode: ya. Token anti-CSRF: **tidak** |
| `weakness-generic-idor` (CWE-639) | `param_is_object_ref` + `principal_differential` | Object-ref: sebagian. Differential: **tidak** (butuh 2 principal) |
| `weakness-generic-xss` (CWE-79) | param + `reflected` | **tidak** (butuh probe) |
| `weakness-generic-sqli` (CWE-89) | param + `error_or_differential` | **tidak** (butuh probe) |

Ada juga celah kecil: `object_reference_candidate` bernilai `false` untuk
`/rest/basket/:param`. Regex `_OBJECT_REF_PARAM` (`adapters/surface_discovery_engine.py:80`)
hanya mengenali nama seperti `id` atau `*_id`. Juice membangun path dengan template literal,
sehingga nama placeholder hilang menjadi `:param`.

**Kesimpulan:** menutup L1+L2 saja **tidak cukup**. Selama seed hanya menerima bukti aktif,
target SPA yang hanya punya permukaan pasif akan tetap 0. Itu jujur, tetapi tidak berguna untuk
prioritisasi. Yang perlu ditutup adalah L2 (pengikatan server) **dan** L3 (seed tingkat kandidat).

---

## 2. Prinsip yang dipegang (CLAUDE.md)

- **Aditif.** Jalur CVE dan seed v2 tidak berubah perilakunya. Payload CVE-only tetap identik byte-per-byte.
- **Tanpa I/O baru.** Hanya memakai hasil disc1/disc2 yang sudah ter-seal; tidak ada GET tambahan.
- **Projection-only.** `external_network_io_performed=False`, `authorization_minted=False`.
- **Governance tidak dipengaruhi.** Hipotesis kandidat hanya memengaruhi prioritas dan skor; keputusan eksekusi tetap L3 per aksi.
- **Hash-chain.** Setiap perubahan record = version-bump eksplisit + acceptance gate baru.
- **Fail-closed.** Suplemen yang tidak terverifikasi diabaikan, dan perilakunya kembali seperti sekarang.

---

## 3. Lapis L1/L2 — opsi pengikatan permukaan ke Stage 5.4

### Opsi A — Suplemen Permukaan ter-seal (DIREKOMENDASIKAN)

Record baru Stage 5.3-S, mengikuti pola contract → repository → service:

- `pentest_subsystem/surface_supplement_contract.py`
  - schema `apts-stage5.3-surface-supplement-v1`, domain `APTS_STAGE5_3_SURFACE_SUPPLEMENT_V1`
  - id deterministik `surfsup-H(enumeration_run_id, output_sha256, sorted(disc_result_sha256…))`
  - `parent_reference`: `enumeration_run_id`, `output_sha256` dari run enum, plus daftar
    `{intake_id, result_sha256, round}` dari disc yang ter-seal (`VALIDATED_AND_STORED`)
  - `elements[]`: hasil normalisasi deterministik dari `server_endpoints`, berisi
    `{endpoint, methods, parameters, path_parameterized, object_reference_candidate, state_changing, verification, source_ref}`.
    `path_parameterized` diturunkan dari adanya segmen `:x` (fakta sintaksis path).
    `state_changing` diturunkan dari metode (fakta protokol).
  - `semantics`: `target_io_performed=false`, `authorization_minted=false`, `influences_authorization=false`
- `surface_supplement_repository.py`: sidecar append-only (`data/pentest_subsystem_surface_supplement.db`), menolak record yang tidak ter-seal, membuang baris yang di-tamper saat dibaca.
- Builder dipanggil worker korelasi setelah `round1_readiness` dan disc2 siap.
- **Stage 5.4:** request run hipotesis mendapat field opsional `surface_supplement: {supplement_id, canonical_sha256}`.
  - Server memverifikasi seal, kecocokan `parent_reference` dengan `enumeration_context`, dan target yang sama.
  - Selektor `endpoints` dicocokkan terhadap `asset.endpoints ∪ supplement.elements`.
  - `evidence_refs` hipotesis diikat ke `supplement_id`.
  - Tanpa field itu, perilakunya identik dengan sekarang.
  - **Version-bump** schema request Stage 5.4 (v_n → v_n+1), dengan v_n tetap diterima.

Pro: endpoint benar-benar diverifikasi server, lineage lengkap, dan bisa di-replay.
Kontra: schema request Stage 5.4 berubah, sehingga perlu acceptance gate baru dan pengecekan
`verify_*` yang membaca request.

### Opsi B — Ikuti preseden `aep_only` (dimensi teknologi)

Item kandidat diberi `match: {technologies: [...]}`, sedangkan endpoint hanya dicantumkan di
`subject`/`evidence`. Ini tidak mengubah schema.

**Tidak direkomendasikan.** Server tidak bisa memverifikasi endpoint, sehingga cakupan
hipotesis melebar ke seluruh aset yang punya teknologi itu. Untuk versi, hal ini masih bisa
diterima karena VulnDesk sudah memfilter rentang versi. Untuk permukaan, tidak ada filter yang
setara.

### Opsi C — Balik urutan (enum menunggu discovery)

**Tidak mungkin.** Discovery adalah turunan dari run enum (lihat L1).

---

## 4. Lapis L3 — seed tingkat kandidat (registry v3)

Registry bump `weakness-seed-registry-v2-generic-surface` → `…-v3-surface-candidate`.
Seed v2 yang berbasis bukti aktif **tetap ada dan tidak diubah**. Yang ditambahkan adalah
tingkat baru `evidence_tier: "SURFACE_CANDIDATE"`, yang hanya memakai fakta pasif:

| Seed baru | CWE | Selektor (fakta pasif saja) | Validasi wajib (Stage 6/7) |
|---|---|---|---|
| `candidate-object-ref-authz` | CWE-639 | endpoint `path_parameterized` atau `object_reference_candidate` | BAC Lane READ/WRITE (differential antar-principal) |
| `candidate-state-change-authz` | CWE-862 | endpoint `state_changing` (POST/PUT/PATCH/DELETE) | BAC Lane WRITE (perbandingan principal) |
| `candidate-state-change-csrf` | CWE-352 | `state_changing` dan `anti_csrf_token` **UNOBSERVED** | BAC CSRF tier (ACCOR-SDO) |

Aturan semantik:
- Selektor tri-state eksplisit: `UNOBSERVED` hanya cocok bila fitur **tidak** teramati. Ini bukan inferensi "rentan"; ketiadaan bukti tidak diubah menjadi `false`.
- Confidence dibatasi (usulan **0.3**), di bawah item berbasis bukti. Ranker tetap mendahulukan bukti nyata.
- Field `required_validation` menamai metode BAC Lane yang berlaku. Hipotesis tetap OPEN/UNVALIDATED.
- Fungsinya murni dan deterministik; urutan output disortir.
- **Tidak ada heuristik nama path** (mis. `/admin`). Itu spesifik aplikasi dan bertentangan dengan WS2.

Perkiraan untuk Juice 453ffb0a (dari data disc yang ada, belum dijalankan):
- `candidate-object-ref-authz`: 6 endpoint ber-`:param` (basket, checkout, coupon, 3× continue-code apply). `/rest/basket/{id}` memang BOLA nyata (sudah dibuktikan BAC Lane), jadi ini titik cek kewarasan yang baik.
- `candidate-state-change-*`: 8 endpoint (checkout, coupon, 3× apply, deluxe-membership POST, login, reset-password).
- Risiko false positive: `login`/`reset-password` memang tidak butuh otorisasi. Di sini kandidat akan **di-refute** oleh BAC Lane, bukan diklaim. Ini konsisten dengan sifat hipotesis.

---

## 5. Fase implementasi (usulan)

| Fase | Isi | Gate |
|---|---|---|
| S0 | Normalisasi murni `server_endpoints` → elements (`path_parameterized`, `state_changing`) | unit test deterministik |
| S1 | Kontrak, repository dan service suplemen permukaan (seal, verifikasi, tamper) | `STAGE_5_3_SURFACE_SUPPLEMENT_ACCEPTANCE` |
| S2 | Stage 5.4: field opsional `surface_supplement` + verifikasi server + union endpoint; version-bump request (v_n tetap diterima) | `STAGE_5_4_SURFACE_SUPPLEMENT_BINDING_ACCEPTANCE` |
| S3 | Seed registry v3 + selektor tri-state `UNOBSERVED` + batas confidence | `STAGE_5_4_SURFACE_CANDIDATE_SEED_ACCEPTANCE` |
| S4 | Wiring worker otomatis dan UI: bangun suplemen, lampirkan ke request, pakai elemen suplemen di `build_weakness_knowledge_items` | regresi: payload tanpa suplemen identik byte-per-byte |
| S5 | Validasi live: mission Juice baru → hipotesis kandidat → ranking → BAC Lane (tetap L3) | laporan live |

Regresi wajib: `verify_*` dan `verify_ae_run` tetap hijau. Test absence dan bundle-version tidak berubah.

---

## 6. Keputusan yang dibutuhkan dari Anda

- **D1** — Pengikatan: Opsi A (suplemen ter-seal + bump request Stage 5.4) atau Opsi B (preseden teknologi, tanpa bump)? *Rekomendasi: A.*
- **D2** — Seed kandidat yang disetujui: ketiganya, atau hanya `candidate-object-ref-authz` dulu (paling kuat sinyalnya)?
- **D3** — Batas confidence kandidat: 0.3, atau nilai lain?
- **D4** — Bolehkah hipotesis kandidat memicu dispatch otomatis BAC Lane (tetap dengan kartu L3 per aksi), atau hanya muncul di ranking dan workspace?

---

## 7. Risiko & batasan

- Endpoint yang diekstrak dari JS bersifat `INCONCLUSIVE`/`UNVERIFIED_PARAMETERIZED`. Ia menunjukkan bahwa sesuatu *ada di kode*, bukan bahwa endpoint itu bisa dijangkau. Hipotesis kandidat harus menampilkan status ini apa adanya.
- Penambahan hipotesis dapat menggeser urutan ranking Fase 2 (LTR/bandit). Gate LOMO perlu dijalankan ulang sebelum mengklaim ranking membaik.
- Route klien (`client_routes`) sengaja **tidak** dipakai, karena itu bukan permukaan server.
- Mission yang sudah ter-seal (453ffb0a) tidak berubah. Efeknya hanya untuk orkestrasi baru.
