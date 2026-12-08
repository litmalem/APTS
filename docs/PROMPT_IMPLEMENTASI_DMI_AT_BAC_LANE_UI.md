# PROMPT IMPLEMENTASI — DMI-AT BAC Lane + UI Identitas (Jalur 2 Tahap 05)

> Salin seluruh isi file ini ke Claude Code yang dijalankan di root repo `D:\APTS`.
> Acuan desain (baca sepenuhnya sebelum mulai, urutan prioritas bila bertentangan):
> 1. `docs/RANCANGAN_DMI_AT_BAC_LANE_UI.md`: **spesifikasi final**
> 2. `docs/Analisa_Integrasi_DMI-AT_Modul_Exploitation_APTS.md` (§3 celah G1–G7, §9 BAC Lane)
> 3. `docs/BAC_DMI_AT_DESIGN.md` (algoritma DMI-AT asli + referensi paper)

---

## Peran dan konteks

Kamu bekerja di repo APTS. **Patuhi `CLAUDE.md` di atas permintaan ini.** Kalau ada langkah yang menuntut pelanggaran
invariant (determinisme, hash-chain, governance tidak dipelajari, projection-only Stage 5.x, fail-closed, gateway-only),
**berhenti dan laporkan**. Jangan mengakali agar test lewat.

`CLAUDE.md` mencantumkan tugas aktif CSRF. Pekerjaan ini adalah **workstream terpisah (WS-BAC-LANE)**:
- Jangan mengubah `state_observer.py` dan `impact_verification.py`. Boleh **meng-import** konstanta/fungsi murni dari keduanya.
- Jangan mengubah wiring CSRF, `run_chain`, `run_fuzzing_campaign`, `_render`, `_oracle_ctx`, maupun `SessionBroker`
  di file yang ada. Semua tambahan di gateway berupa **method baru**.
- Jangan mengubah Online Loop (`online_exploitation_*`, `exploitation_online_first.py`, `exploitation_autorun.py`)
  dan jangan mengubah jalur Stage 6 (`exploitation_execution.py`).
- **Jangan menambah capability** ke `orchestration/autonomy_envelope.CAPABILITY_REQUIRED_LEVEL` atau `CAPABILITY_SEQUENCE`.
  Gunakan capability `exploitation` yang sudah ada.

## Tujuan

DMI-AT (Differential Multi-Identity Authorization Testing) menjadi **BAC Lane**: jalur kedua di Tahap 05 yang
dijalankan APTS sendiri saat ada sinyal BAC, terpisah dari Online Loop. Lane punya UI sendiri di `/pentest/bac/`,
termasuk manajemen identitas uji (user/password atau sesi) yang rahasianya disimpan di vault OS.

## Aturan kerja

1. Kerjakan **per fase B0–B7** secara berurutan. Setelah setiap fase: jalankan test fase itu + regresi wajib, tulis
   ringkasan (file diubah, test lulus/gagal, keputusan yang diambil), lalu lanjut. Jangan menggabungkan fase.
   B8 adalah verifikasi manual di host Windows. Cukup siapkan runner dan instruksinya.
2. Pola lapis wajib: `*_contract.py` → `*_repository.py` → `*_service.py` → `*_api.py`.
3. Penyegelan hanya lewat `boundary_contract.canonical_json` / `sha256_hex` / `_with_integrity(core, domain=...)`
   (lihat cara pakai di `vulnerability_hypothesis.py`, `online_exploitation_contract.py`). Domain hash baru:
   `APTS_STAGE7_BAC_IDENTITY_V1`, `APTS_STAGE7_BAC_DMI_AT_RECORD_V1`, `APTS_STAGE7_BAC_CRAWL_V1`,
   `APTS_STAGE7_BAC_LANE_RUN_V1`, `APTS_STAGE7_AE_AUTHZ_RUN_V1`.
4. **Tanpa `eval`/`exec`.** Operator oracle baru masuk interpreter tertutup `cae_success_oracle.py`.
5. **Tanpa keacakan runtime.** Urutan crawl dan kandidat ditentukan oleh sort. ID deterministik dari hash.
   Satu-satunya nilai acak yang diizinkan adalah token UI per proses (§B7), yang bukan bagian record.
6. **Rahasia** (password, nilai cookie sesi, JWT, username penuh) **tidak boleh** muncul di: record tersegel, RoE,
   SQLite mana pun, respons API, log, pesan exception, maupun repr objek. Tambahkan test "grep rahasia" di setiap fase
   yang menyentuh identitas.
7. Hanya target **loopback** (`127.0.0.0/8`, `::1`, `localhost`). Test memakai fake server `http.server` di
   `127.0.0.1` port acak dalam thread. **Jangan** menembak Juice/DVWA/DVNA/WebGoat dari test otomatis.
8. Pesan error mengikuti gaya file yang diedit (campur Inggris/Indonesia).
9. Jangan commit kecuali diminta. Tunjukkan `git status` di akhir tiap fase.

### Regresi wajib (setiap fase)
```
pytest mission_orchestrator/tests -q -k "stage7 or l3_approval or exploitation_online_first or exploitation_autorun or success_oracle"
```
plus seluruh test baru `test_stage7_bac_*`. Bila ada test lama yang gagal, **hentikan** dan laporkan penyebabnya. Jangan mengubah test lama.

---

## FASE B0 — Vault + identitas (tanpa I/O target)

**File baru**
- `pentest_subsystem/authz_credential_vault.py`
  - `class CredentialVault(Protocol)`: `available() -> bool`, `put(ref, secret: dict)`, `get(ref) -> dict`, `delete(ref)`.
  - `KeyringVault`: memakai `keyring` (service name `apts-dmi-at`, username = `ref`, nilai = JSON). `available()` False
    bila import gagal atau backend `keyring` adalah `fail`/`null` backend.
  - `InMemoryVault`: untuk test saja. Konstruktor menolak dipakai bila env `APTS_ALLOW_INMEMORY_VAULT` tidak `1`.
  - `default_vault()`: `KeyringVault`. **Tidak ada fallback file.**
  - Objek vault tidak boleh punya `__repr__` yang memuat isi.
- `pentest_subsystem/authz_identity_contract.py`
  - Skema `apts-bac-identity-v1`, field sesuai Rancangan §3.2. Enum `state`: `DRAFT, PENDING_APPROVAL, APPROVED, REVOKED`.
    Enum `credential_kind`: `PASSWORD, SESSION_PASTE, SELF_REGISTER`.
  - `normalize_auth_recipe(obj)`: validasi ketat untuk `JSON_BEARER | FORM_COOKIE | SESSION_PASTE` (Rancangan §3.4).
    Semua URL harus same-origin dengan `target_origin` dan loopback. Template body hanya boleh placeholder
    `{username}`, `{password}`, `{csrf}` (validasi dengan `string.Formatter().parse`). Tolak field tak dikenal.
  - `identity_id = "ident-" + sha256_hex([target_origin, label])[:16]`.
  - `mask_username(u)`: tampilkan 2 karakter awal + 2 akhir, sisanya `*`. Minimal 4 `*`.
  - `seal_identity(core)` / `verify_identity(record)`.
- `pentest_subsystem/authz_identity_repository.py`: sidecar SQLite (ikuti pola `online_exploitation_repository.py` +
  `sidecar_path_for`). Menyimpan record tersegel saja.
- `pentest_subsystem/authz_identity_service.py`
  - `upsert(payload, *, vault)`: pisahkan rahasia → `vault.put(credential_ref, …)` → simpan record `DRAFT`
    (bila mengubah recipe/role pada identitas `APPROVED`, state kembali ke `DRAFT`). Kembalikan record tanpa rahasia.
    Bila `vault.available()` False → `IdentityServiceError("credential vault tidak tersedia")`.
  - `request_approval(identity_id, *, broker, orchestration_id, mission_id)`: panggil
    `PersistentApprovalBroker.request_approval(action_class=ACTION_CLASS_ACTIVE_EXPLOITATION,
    primitive_id=f"authz-identity:{identity_id}", target={"target_type":"URL","target_value":origin},
    http_method="POST", reversible=True, ...)` → state `PENDING_APPROVAL`, simpan `approval_id`.
  - `refresh_state(identity_id, *, l3_repo)`: baca status kartu (`APPROVED` / `DENIED` / `EXPIRED`) → state identitas
    (`DENIED`/`EXPIRED` → kembali `DRAFT`). Tidak mencetak token.
  - `revoke(identity_id, *, vault)`: `vault.delete` + state `REVOKED`.
  - `expire_due(now)`: identitas lewat `expires_at` → revoke.
  - `approved_identities(target_origin)`.

**Test** `tests/test_stage7_bac_identity.py`
- seal/verify round-trip; ID deterministik; recipe invalid ditolak (cross-origin, non-loopback, placeholder asing).
- **grep rahasia**: setelah upsert dengan password `S3cr3t-UNIQUE-xyz` dan cookie `COOKIE-UNIQUE-abc`, baca seluruh
  byte file SQLite sidecar + seluruh record + `repr()` service. String rahasia tidak boleh ditemukan.
- vault tidak tersedia → upsert ditolak; tidak ada record tertulis.
- alur state DRAFT → PENDING_APPROVAL → APPROVED memakai repo L3 sidecar sementara; perubahan recipe pada APPROVED → DRAFT.

**Gate** `STAGE_7_BAC_B0_ACCEPTANCE`: semua di atas lulus.

---

## FASE B1 — Transport mentah + IdentityProvider

**File baru**
- `pentest_subsystem/authz_transport.py`: `RawLoopbackTransport`
  - Guard loopback seperti `session_broker.LoopbackHttpTransport` (salin logika, jangan ubah aslinya).
  - Opener tanpa redirect (pola `_NoRedirect` di `exploitation_execution.py`; buat kelasnya sendiri, jangan import privat).
  - Mendukung `json`, `form` (dict → urlencoded), `raw_body`; header dari caller. `Content-Type` hanya diset bila ada body.
  - Cookie: transport **tidak** menyimpan cookie. Caller (IdentityProvider) mengirim header `Cookie` dan menerima
    `set_cookie` mentah lewat channel internal yang **tidak** masuk ke nilai kembalian publik.
    Nilai kembalian publik: `{status_code, headers:{location, content_type, set_cookie_names[]}, body_text, body_json, truncated}`.
    Bentuk internal untuk provider: `_raw_set_cookies` (list) yang dihapus sebelum respons diteruskan ke oracle/record.
  - Body dibaca ≤ 256 KiB (`AUTHZ_BODY_MAX_BYTES`), lalu `truncated=True` bila terpotong. Timeout 5 s.
- `pentest_subsystem/authz_identity_provider.py`: `IdentityProvider(vault, send)`, dengan `send` = transport terhitung dari gateway.
  - `login(identity) -> session_ref`: jalankan recipe:
    - `JSON_BEARER`: POST body template → ambil token di `token_json_path` → sesi `{"headers": {...}}`.
    - `FORM_COOKIE`: GET `login_page_url` (simpan cookie awal) → ekstrak token CSRF dengan `csrf_field_regex`
      dari `<input name=... value=...>` (parser `html.parser`, bukan regex atas HTML penuh) → POST form →
      gabungkan `Set-Cookie` → sesi `{"cookies": {...}}`.
    - `SESSION_PASTE`: sesi langsung dari vault.
    - `success_check` sesuai recipe. Gagal → `IdentityLoginError(code)` dengan code dari enum
      `LOGIN_HTTP_ERROR | LOGIN_CHECK_FAILED | CSRF_TOKEN_NOT_FOUND | VAULT_MISSING | TOKEN_NOT_FOUND`.
    - `principal_probe` (opsional): simpan ID principal di memori (`_principal[session_ref]`) + digest untuk record.
  - `authorize(descriptor, session_ref)`: pasang header/cookie sesi (salinan descriptor baru).
  - `public_session()`: sesi kosong. `reset(identity)`: jalankan recipe reset bila ada.
  - `forget(session_ref)`; rahasia dari vault hanya hidup selama `login()` berjalan.
  - Pesan exception tidak boleh memuat rahasia, username, maupun nilai cookie.

**Test** `tests/test_stage7_bac_transport_identity.py` (fake server multi-route dalam thread):
- 302 dikembalikan apa adanya dengan `location`; host non-loopback ditolak sebelum I/O; body > 256 KiB → `truncated`.
- Login `JSON_BEARER` (pola Juice), `FORM_COOKIE` dengan hidden `user_token` (pola DVWA), `FORM_COOKIE` tanpa CSRF
  (pola DVNA), dan `SESSION_PASTE`. Request berikutnya membawa sesi yang benar.
- Password salah → `IdentityLoginError(LOGIN_CHECK_FAILED)`, pesan tanpa rahasia.
- Nilai kembalian publik transport tidak memuat nilai cookie.

**Gate** `STAGE_7_BAC_B1_ACCEPTANCE`.

---

## FASE B2 — Kontrak DMI-AT, ekstraktor TE, operator oracle

**File baru**
- `pentest_subsystem/authz_te.py`
  - `TEFX_VERSION = "tefx-v1"`, `DEFAULT_TAGS_TO_REMOVE = ("aside","footer","header","link","meta","nav","script","style")`.
  - `extract(body_text, body_json, content_type, *, tags_to_remove=()) -> list[str]` (multiset tersortir).
    HTML via `html.parser`; JSON diratakan dengan awalan kunci induk, indeks array dibuang
    (`{"last_likes":[{"id":4}]}` → `"last_likes_id:4"`); selain itu satu elemen = `sha256_hex(body)`.
  - Filter volatil sebelum ekstraksi: detektor token generik `is_security_param(name)` (regex
    `csrf|xsrf|nonce|_token|user_token|authenticity_token`, case-insensitive), timestamp ISO-8601/epoch 10–13 digit,
    dan nama field di `state_observer.DEFAULT_VOLATILE_FIELDS` (import saja).
  - `hash_elements(te) -> list[str]` dengan `sha256_hex(["tefx-v1", e])`.
  - `cs(a, b) -> float | None`: multiset (`collections.Counter`); keduanya kosong → `None`.
- `pentest_subsystem/authz_matrix_contract.py`: record kandidat + crawl record + run gateway (Rancangan §4).
  Enum: verdict `CONFIRMED|REFUTED|INDETERMINATE|BLOCKED`; relation `BFLA|BOLA|UNAUTHENTICATED`; mutation `M1|M2|M3`;
  validator `V1..V6`; rollback `NOT_NEEDED|DONE_VERIFIED|FAILED`. `seal_*` / `verify_*`.
- `pentest_subsystem/authz_matrix_repository.py`: sidecar SQLite untuk crawl record + record kandidat + run.

**Perluasan** `cae_success_oracle.py` (aditif; leaf ops lama tidak berubah):
- `cs_ge {lhs, rhs, theta}`, `cs_max_lt {lhs, set, theta}`, `location_eq {a, b}`, `state_delta {delta, expect}`.
  Argumen berupa path ke konteks (`te.replay`, `te.crawl_u1`, `te.crawl_u2_all`, `headers.location`, …).
  Path hilang / nilai `None` → `INDETERMINATE` (ikuti mekanisme `_NULL` yang ada).
- Jangan menambah sintaks ke parser string predikat lama. Operator baru hanya untuk bentuk dict/AST.

**Test** `tests/test_stage7_bac_te_oracle.py`:
- contoh paper: `TE1={a,a,b,c,d,e}`, `TE2={a,a,b,d,e,f,g,g}` → CS=50.
- `cs(hash(a), hash(b)) == cs(a, b)` pada beberapa sampel.
- JSON flatten `last_likes_id:4`; HTML: teks di `<nav>`/`<script>` hilang, teks tabel/tombol/`input value` ada.
- nilai CSRF token berbeda tidak mengubah CS (filter volatil).
- operator baru: CONFIRMED/REFUTED/INDETERMINATE sesuai; predikat lama di `test_stage7_1x_success_oracle.py` tetap hijau.
- seal/verify kontrak; mutasi enum tak dikenal → ditolak.

**Gate** `STAGE_7_BAC_B2_ACCEPTANCE`.

---

## FASE B3 — Crawler, filter, mutasi, urutan (P1–P3)

**File baru**
- `pentest_subsystem/authz_crawler.py`: `crawl(send_authorized, start_urls, *, origin, do_not_call, max_pages, max_depth)
  -> CrawlResult`. BFS, antrian di-sort, GET-only, same-origin, patuh `do_not_call` (gabungan RoE + `logout_guard`
  recipe + default `logout|login|signin|signout|signup|register|password`). Ekstraksi `<a href>` dan
  `<form action method>`; form non-GET → template (method, url, field names, hidden fields) **tanpa dikirim**.
  Kumpulkan `ids_observed` (segmen path via `bac_hypothesis_synthesis._ID_SEG` + nilai parameter/field ber-ID).
  Hasil di-seal sebagai crawl record (TE ter-hash, ID observed sebagai digest + nilai mentah hanya di memori kampanye).
  Fungsi ini **dipanggil hanya oleh gateway** (parameter `send_authorized` dari gateway).
- `pentest_subsystem/authz_matrix_service.py` (murni, tanpa I/O):
  - `filter_candidates(crawls: dict[identity_id, CrawlResult], public_id) -> dict[(u1,u2), list[Req]]`, filter 1–5
    (dedup memakai `is_security_param`; tanpa filter kemiripan konten).
  - `relation_of(u1, u2, ranks)`: U2 public → `UNAUTHENTICATED`; rank U1 > U2 → `BFLA`; sama → `BOLA`; U1 < U2 → `None` (pasangan default OFF).
  - `mutate(req, ids_by_identity, u1, u2) -> list[Candidate]` M1/M2/M3 (Rancangan §6.2); parameter keamanan tidak pernah dimutasi.
  - `order(candidates)`: kunci sort Rancangan §6.4.
  - `dry_run_matrix(enum_output, identities, pairs)`: versi tanpa crawl (start dari `endpoint_discoveries` +
    `object_reference_params`) untuk status `DRY_RUN_MATRIX` + estimasi jumlah request.
  - Boleh meng-import fungsi/konstanta dari `bac_hypothesis_synthesis.py` (`_ID_SEG`, `_PRIVILEGED`, `_norm_endpoint`).
    **Jangan mengubah** file itu.

**Test** `tests/test_stage7_bac_matrix_service.py` (fake server untuk crawler):
- crawl dua kali → digest identik; link logout tidak diminta; form POST tidak dikirim.
- fixture sintetis A2CT (admin melihat `/admin/users`, user tidak; publik melihat `/about`) → `F_{admin,user}` tepat.
- M2 hanya memakai ID teramati bertipe sama; token CSRF tidak pernah berubah; urutan deterministik.
- `dry_run_matrix` tanpa I/O (assert send tidak dipanggil).

**Gate** `STAGE_7_BAC_B3_ACCEPTANCE`.

---

## FASE B4 — Gateway: kampanye tier baca

**Perluasan aditif** `active_exploitation_execution.py` (method baru, jangan ubah yang ada):
- Konstanta `AUTHZ_CAMPAIGN_PRIMITIVE_ID = "authz-matrix-campaign"`, `AE_AUTHZ_RUN_SCHEMA_VERSION = "apts-stage7-ae-authz-run-v1"`,
  `AE_AUTHZ_RUN_HASH_DOMAIN = "APTS_STAGE7_AE_AUTHZ_RUN_V1"`.
- `run_identity_login_check(identity, *, provider, approval_token=None) -> dict`: gerbang eligibility
  (`evaluate_active_exploitation_eligibility`, action class `CONTROLLED_ACTIVE_EXPLOITATION`, LAB, loopback), identitas
  wajib `APPROVED`, lalu login + probe. Kembalikan hanya `{ok, error_code, principal_digest}`.
- `run_authz_matrix_campaign(orchestration_id, target, *, identities, pairs, calibration, budget, provider,
  approval_token=None, envelope_in=False, tier="READ") -> dict`:
  1. Gerbang: eligibility RoE; `envelope_in or approval_token` valid (`validate_and_consume` broker dengan
     `primitive_id=AUTHZ_CAMPAIGN_PRIMITIVE_ID`); semua identitas `APPROVED`; kill-switch off. Gagal → run `BLOCKED`
     dengan `failed_rule_ids`, **0 request** (assert di test).
  2. Budget kampanye sendiri: `min(budget.total, RoE authz.max_requests_total)` lewat penghitung terpisah yang tetap
     memakai `_raw_transport` dengan guard yang sama. Habis → sisa kandidat `BLOCKED` (`BUDGET_EXHAUSTED`).
  3. Per identitas (termasuk public): `provider.reset` (bila ada) → `login` → `authz_crawler.crawl`.
  4. `authz_matrix_service.filter_candidates` → `mutate` → `order`. Tier READ hanya kandidat GET.
  5. Per kandidat: login ulang U2 bila sesi hilang → kirim → bangun konteks oracle DMI-AT (fungsi baru
     `_authz_oracle_ctx`) → evaluasi V1–V5 dengan `SuccessOracle` → seal record kandidat (parent = crawl record).
  6. `CONFIRMED` → outcome `EXPLOITED`; `INDETERMINATE` → `INCONCLUSIVE` (bukan exploited); `REFUTED` → `NOT_EXPLOITED`.
  7. Seal run (`verify_ae_authz_run`). Bersihkan semua sesi dari memori (`provider.forget`).
- `verify_ae_authz_run(run) -> bool`.

**Test** `tests/test_stage7_bac_gateway_read.py` (fake app 3 identitas: admin, alice, bob + public; endpoint BFLA rentan,
endpoint BFLA aman 403, endpoint BOLA rentan `/profile/<id>`, endpoint "pesan error 200 Access denied"):
- tanpa envelope dan tanpa token → BLOCKED, penghitung request = 0.
- identitas `DRAFT` → BLOCKED, 0 request.
- host non-loopback → BLOCKED.
- dengan token: endpoint rentan → CONFIRMED; endpoint 403 → REFUTED (V1); 200 + "Access denied" → REFUTED (V3);
  respons tak terparse/kosong → INDETERMINATE dan bukan EXPLOITED.
- budget kecil → sisa kandidat BUDGET_EXHAUSTED; `verify_ae_authz_run` True; ubah satu byte → False.
- grep rahasia atas run + record.
- regresi: `test_stage7_4_active_exploitation_gateway.py` dan `verify_ae_run` tetap hijau.

**Gate** `STAGE_7_BAC_B4_ACCEPTANCE`.

---

## FASE B5 — Tier tulis, V6, rollback

- Di gateway: `tier="WRITE"` memproses kandidat non-GET satu per satu. **Setiap** kandidat memerlukan token L3 sendiri
  (`primitive_id=f"authz-write:{candidate_id}"`, action class `CONTROLLED_STATE_MUTATION`). Class itu harus ada di
  `enable_classes` gateway dan `allowed_action_classes` RoE; bila tidak → kandidat BLOCKED.
- V6: observe pemilik U1 (`object_read_template` dari kandidat, atau GET halaman sumber form) → `s0`, `s0'`
  → kirim sebagai U2 → `s1`. Gunakan `impact_verification.diff` atas proyeksi TE/JSON (import saja). Field yang beda
  antara `s0` dan `s0'` dianggap volatil.
  - Δ memenuhi `intent` (field yang dimutasi berubah ke nilai mutasi) → CONFIRMED.
  - Snapshot gagal → INDETERMINATE.
  - Selain itu → REFUTED.
- Rollback hanya bila Δ teramati: kirim sebagai U1 dengan nilai `s0` → observe `s2` → bandingkan. Hasilnya `DONE_VERIFIED`,
  atau `FAILED` → `self.halt()` + run `HALTED`. Rollback dihitung budget dan memakai token yang sama dengan aksinya.
- Kunci origin: gateway menerima `origin_lock` (context manager) dari Lane; tier WRITE tanpa kunci → BLOCKED.

**Test** `tests/test_stage7_bac_gateway_write.py` (fake app pola DVNA `POST /useredit id=..&name=..`):
- tanpa token per aksi → BLOCKED 0 request; `STATE_MUTATION` tidak di RoE → BLOCKED.
- rentan → CONFIRMED + rollback `DONE_VERIFIED` (state kembali); endpoint aman (cek pemilik) → REFUTED, rollback `NOT_NEEDED`.
- observe gagal → INDETERMINATE; rollback gagal (fake menolak) → `FAILED` + run `HALTED` + gateway halted.
- regresi `test_stage7_6_state_mutation.py`.

**Gate** `STAGE_7_BAC_B5_ACCEPTANCE`.

---

## FASE B6 — BAC Lane (service, hook, status)

**File baru**
- `bac_lane_contract.py`: skema `apts-bac-lane-run-v1`, status enum Rancangan §7.2, seal/verify.
- `bac_lane_repository.py`: sidecar SQLite, binding `orchestration_id`/`mission_id`.
- `bac_lane_service.py`:
  - `evaluate_applicability(vh_output, enum_output) -> {applicable, signals}`: murni (Rancangan §7.1).
  - `lane_status(...)`: hitung status dari applicability, identitas APPROVED, pasangan aktif, envelope, kartu L3.
  - `maybe_run_bac_lane(service, oid, *, enabled=None, envelope=None, launcher=None, ...)`:
    flag `APTS_BAC_LANE` (default ON; nilai `0|false|off|no` → no-op) → baca input misi (gunakan
    `online_exploitation_runtime.load_mission_loop_inputs` untuk target + enum, dan workspace VH untuk hipotesis; read-only)
    → applicability → simpan record status. Bila `NEEDS_IDENTITIES` / `DRY_RUN_MATRIX` → selesai tanpa I/O.
    Bila envelope `exploitation` IN_ENVELOPE (`exploitation_online_first.resolve_mission_envelope` +
    `evaluate_dispatch_envelope`) atau kartu L3 kampanye `APPROVED` → luncurkan worker tier READ di thread daemon
    (pola `_INFLIGHT` + idempoten seperti `exploitation_autorun`).
  - `request_run(oid)`: buat kartu L3 kampanye → `AWAITING_L3`. `request_write(oid, candidate_ids)`: kartu per kandidat.
  - Worker: tunggu keputusan dengan `PersistentApprovalBroker.await_decision` (timeout 600 s, poll 2 s) bila
    `AWAITING_L3`; jalankan gateway (dibangun dengan `RawLoopbackTransport`, `PersistentApprovalBroker`, enable classes dari RoE).
  - Kunci origin `_ORIGIN_LOCKS`. Tier WRITE ditolak bila `OnlineExploitationRepository` punya sesi aktif untuk origin itu.
  - `stop(oid)`: `gateway.halt()` + status `HALTED`.
- `exploitation_roe.py` (aditif): blok default `"authz": {"max_requests_total": 600, "max_requests_per_pair": 150,
  "max_pages_per_identity": 60, "allow_self_registration": false}`. **Jangan** mengubah field lain, dan jangan menambah
  `CONTROLLED_STATE_MUTATION` ke default; itu keputusan governance.
  Bila mengubah record default meng-cascade hash, lakukan version bump `EXPLOITATION_ROE_DEFAULT_VERSION` dan perbarui
  test terkait. Bila cascade menyentuh record Stage 5.8→6.1, **berhenti dan laporkan**.
- Hook di `attack_path_workspace.py`, tepat setelah blok `maybe_autorun_on_planned`, dalam `try/except` terpisah:
  ```python
  try:
      from .bac_lane_service import maybe_run_bac_lane
      maybe_run_bac_lane(service, oid)
  except Exception:
      pass
  ```

**Test** `tests/test_stage7_bac_lane.py`:
- tanpa sinyal → NOT_APPLICABLE; sinyal tanpa identitas → NEEDS_IDENTITIES; identitas tanpa izin → DRY_RUN_MATRIX,
  dan semua record Lane memuat `target_io_performed=False` (launcher dimock, assert tidak dipanggil).
- envelope IN_ENVELOPE (fixture `autonomy_envelope` valid) → launcher dipanggil sekali; panggilan kedua → idempoten.
- flag OFF → no-op. Exception di Lane tidak memecahkan `attack_path_workspace` (test dengan service palsu).
- tier WRITE + sesi Online Loop aktif pada origin sama → BLOCKED.
- regresi `test_exploitation_autorun.py`, `test_exploitation_online_first.py`.

**Gate** `STAGE_7_BAC_B6_ACCEPTANCE`.

---

## FASE B7 — API + UI `/pentest/bac/`

**API** `pentest_subsystem/bac_lane_api.py`, prefix `/api/pentest/ui/bac`, endpoint persis Rancangan §9.
Pola `handle_get` / `handle_post` seperti `l3_approval_api.py`.
- `GET /session` → `{ui_token}` (token per proses `secrets.token_urlsafe`, disimpan di modul, bukan record).
- Semua POST: cek `Origin`/`Referer` = `http://127.0.0.1:<port>` atau `http://localhost:<port>`, header
  `X-APTS-UI-Token` cocok, `Content-Type: application/json`. Gagal → 403 tanpa detail.
- `POST /identities/upsert` menerima `password` / `session_value`, lalu langsung diteruskan ke service.
  Variabel lokal dihapus (`del`) setelah dipakai. Respons memakai record tanpa rahasia.
- `GET /semantics` mendeskripsikan: `authorization_minted: false`, `token_returned_to_caller: false`,
  `secrets_returned: false`, `actuates_targets: "hanya lewat gateway setelah envelope/L3"`.
- Wiring di `web_ui.py` (aditif): ASSETS `/pentest/bac`, `/pentest/bac/`, `/pentest/bac.js`, `/pentest/bac.css`;
  routing GET/POST ke `bac_lane_api` dengan pola import lazy yang sama seperti `l3_approval_api`.
  Pastikan logging HTTP server tidak mencetak body request. Bila `log_message` sudah default (hanya request line), biarkan;
  tambahkan test yang memastikan query string tidak memuat rahasia, karena semua rahasia dikirim lewat body JSON.

**UI** `pentest_web/bac.html`, `bac.js`, `bac.css`: tata letak Rancangan §8.1, drawer §8.2.
Gaya dan komponen mengikuti `exploitation.html` / `exploitation.css` / `l3-approvals.*` (jangan membuat sistem desain baru).
- Field rahasia `type=password autocomplete="off"`. Setelah submit, kosongkan nilainya. Jangan simpan di `localStorage`/`sessionStorage`.
- Tombol "Gunakan saran dari enumerasi" memanggil `/login-suggestions`.
- Matriks hasil: sel berwarna per verdict + teks (bukan warna saja); klik sel → detail V1–V6 + Δ field (nama field saja).
- Tautan ke `/pentest/l3-approvals/` di setiap status yang menunggu persetujuan.
- Tambahkan tombol tautan "BAC Lane (DMI-AT) ↗" di kartu "Konteks eksekusi" `exploitation.html` dan entri di `index.html`.
  Tidak ada perubahan lain di dua file itu.

**Test** `tests/test_stage7_bac_api_ui.py`:
- POST tanpa token / Origin salah / content-type salah → 403.
- upsert → respons tanpa password/username penuh; GET `/identities` tanpa rahasia; grep rahasia atas semua respons.
- ASSETS melayani `bac.html`/`.js`/`.css` (200, content-type benar).
- `bac.js` tidak memuat `localStorage` / `sessionStorage` untuk field rahasia (cek statis sederhana).

**Gate** `STAGE_7_BAC_B7_ACCEPTANCE`.

---

## FASE B8 — E2E host (manual, Windows; jangan dijalankan otomatis)

Buat `mission_orchestrator/run_bac_lane_live.py` + bagian README `README_STAGE7_BAC_LANE.md`:
- `pip install keyring` (sudah di `requirements.txt`); cek `python -c "import keyring; print(keyring.get_keyring())"`.
- Langkah operator per target (Juice :3000, DVWA, DVNA, WebGoat): buka `/pentest/bac/`, tambah identitas, ajukan dan
  setujui di `/pentest/l3-approvals/`, uji login, jalankan tier baca, lalu (opsional) ajukan aksi tulis.
- Kriteria: ≥1 CONFIRMED per target; DVWA level *impossible* dan WebGoat `users-admin-fix` → REFUTED; untuk Juice,
  scoreboard `/api/Challenges` dicatat sebagai korroborator (bukan mekanisme).
- Runner hanya menyiapkan dan mencetak ringkasan. Ia tidak menyimpan kredensial di file.

---

## Laporan akhir yang diminta

1. Daftar file baru/diubah per fase.
2. Hasil test per fase + regresi wajib.
3. Keputusan yang menyimpang dari rancangan beserta alasannya (bila ada).
4. Hal yang sengaja **tidak** dikerjakan (crawl berbasis browser untuk SPA, ranker RL) + saran lanjutan.
5. Konfirmasi eksplisit: tidak ada rahasia di record/log/SQLite/API (sebutkan test yang membuktikannya).
