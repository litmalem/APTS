# Desain Fix — BAC Lane: Enum-Seeded Crawl & Candidate Set (SPA/API-aware)

Status: **DRAFT (desain, belum implementasi)** · Jalur 2 · Tahap 05 · Stage 7 DMI-AT
Tanggal: 2026-12-12
Acuan invariant: `CLAUDE.md` (#1 determinisme, #2 hash-chain, #3 governance tak dipelajari, #4 gateway-only, #5 fail-closed)

---

## 1. Konteks & diagnosis

Run READ-tier BAC Lane untuk OWASP Juice Shop (`paorch-b4b53c58…`, run `authzrun-af0b926e…`)
`COMPLETED` dengan interaksi jaringan nyata tetapi **nol verdict**:

```
requests_performed: 5 · external_network_io_performed: true · loopback_enforced: true
authorization_minted: false · tier: READ
summary: {confirmed:0, refuted:0, indeterminate:0, blocked:0}
authz_record_refs: []    # tak ada sel matriks
crawl entries: tiap principal hanya  GET /  → 200, ids_observed_digest: []
```

**Akar masalah (dua lapis, saling menguatkan):**

1. **Campaign tidak memakai surface enumeration.** `run_authz_matrix_campaign`
   menyemai crawl **hanya** dengan root:
   ```python
   # active_exploitation_execution.py:1075
   result = _acrawl.crawl(send_as(ref), [origin + "/"], origin=origin, ...)
   ```
   lalu kandidat matriks dibangun **hanya** dari hasil spider itu:
   ```python
   # active_exploitation_execution.py:1093
   matrix = _ams.filter_candidates(crawls, PUBLIC_SESSION_REF)
   ```
   Spider-nya berbasis `<a href>` HTML (`authz_crawler.py:59-60,190`). Juice Shop adalah
   SPA Angular: `GET /` hanya shell statis — tanpa `<a href>` ke `/rest/...` dan tanpa
   object-ID di URL/body → `observed_ids()=[]` → `filter_candidates=∅` → matriks kosong.

2. **Surface enumeration untuk target ini memang kosong endpoint.** Delivery enumeration
   (`enumeration_delivery.db`) untuk mission ini: 0 hit `ENDPOINT`/`api/`/`/rest/`/
   `CLIENT_ROUTE`/`spa_fallback`/`object_ref`. WS-DISC (discovery SPA-route/API) belum
   menghasilkan permukaan untuk Juice Shop di sini.

**Ironi penting:** jalur enum→kandidat **sudah ada tetapi hanya dipakai untuk DRY-RUN**:
`authz_matrix_service.dry_run_matrix(enum_output, …)` memanggil `_enum_endpoints(enum_output)`
+ `object_reference_params` untuk mengestimasi matriks tanpa I/O. Fungsi itu **tidak pernah
dipakai oleh campaign live**. Dan `enum_output` **sudah mengalir** sampai lapis Lane
(`bac_lane_service.lane_snapshot` → `inputs.get("enum_output")`, dipakai di
`evaluate_applicability`) — hanya belum diteruskan ke crawl/campaign.

---

## 2. Tujuan & non-tujuan

**Tujuan**
- BAC Lane yang aktif menembak target juga **menguji endpoint SPA/API** hasil enumeration,
  bukan hanya `/`.
- Menyatukan dua sumber kandidat: **enum-derived** (dari `enum_output`) ∪ **crawl-observed**
  (spider hari ini), supaya endpoint JSON murni yang tak tertaut `<a href>` tetap teruji.
- Degradasi mulus: `enum_output` kosong → perilaku persis seperti sekarang (`[origin+"/"]`,
  crawl-only). **Tidak ada regresi.**

**Non-tujuan**
- Tidak mengubah oracle differensial V1–V6 (`cae_success_oracle`, 7.1x).
- Tidak menambah I/O jaringan ke agent Stage 5.x (invariant #4).
- Tidak memperbaiki WS-DISC itu sendiri (lihat §7 — dependency terpisah).
- Tidak mengubah keputusan otorisasi/governance (invariant #3).

---

## 3. Invariant yang dijaga (checklist per invariant)

| Invariant | Cara dijaga |
|---|---|
| #1 Determinisme | Daftar seed di-*dedup*+*sort* deterministik; kandidat lewat `order()` yang sudah ada; tanpa sampling. |
| #2 Hash-chain | Penambahan field provenance pada record **wajib version-bump** `apts-stage7-ae-authz-run-v1` → `-v2` + perbarui acceptance gate (lihat §6). |
| #3 Governance tak dipelajari | Seed hanya **memengaruhi apa yang di-crawl/diuji**, bukan keputusan izin. RoE/scope tetap deterministik. |
| #4 Gateway-only | Semua request seed/kandidat tetap lewat `provider.authorize` → transport gateway. Agent Stage 5.x tak disentuh. |
| #5 Fail-closed | Seed di-filter same-origin + loopback (transport menolak non-loopback); budget `max_pages`/`max_requests_total` tetap mengikat; `enum_output` kosong → fallback aman. |

---

## 4. Desain perubahan (aditif, per lapis)

Pola berlapis repo: `*_contract` → `*_repository` → `*_service` → `*_api`.

### Fase A — Teruskan `enum_output` ke campaign (wiring)

**`bac_lane_service.run_lane_worker`** (bac_lane_service.py:288)
Baca surface dari `inputs` (sudah tersedia) dan teruskan:
```python
enum_output = inputs.get("enum_output") or {}
run = runner(oid, target, identities=list(identities),
             pairs=_default_pairs(identities), provider=provider,
             envelope_in=approval_token is None, approval_token=approval_token,
             tier="READ", repository=repo,
             enum_surface=enum_output)          # <-- baru, keyword-only
```

**`ActiveExploitationGateway.run_authz_matrix_campaign`** (active_exploitation_execution.py:1002)
Tambah parameter keyword-only `enum_surface: Mapping|None = None` (default None → perilaku lama).

### Fase B — Seed crawl dari endpoint enumeration

Ganti seed statis dengan gabungan root + endpoint enumeration, same-origin + budget-bound:
```python
# menggantikan [origin + "/"] di active_exploitation_execution.py:1075
seeds = _authz_seed_urls(origin, enum_surface, max_pages)   # helper deterministik baru
result = _acrawl.crawl(send_as(ref), seeds, origin=origin,
                       do_not_call=block, max_pages=max_pages,
                       max_depth=int(budget.get("max_depth", 4) or 4),
                       identity_id=iid)
```
`_authz_seed_urls(origin, enum_surface, cap)` (helper murni, di `authz_matrix_service` atau
modul util):
- `urls = ["/"] + [ep["path"] for ep in _enum_endpoints(enum_surface) if ep["method"]=="GET"]`
- normalisasi → absolut same-origin; buang path yang kena `do_not_call`/static;
- **dedup + sort**; potong ke `cap` (mis. `min(max_pages, max_seed_endpoints=40)`).
- `enum_surface` kosong → kembalikan `[origin + "/"]` (identik hari ini).

> Catatan: crawler sudah menjaga same-origin (`_same_origin`) dan transport menolak
> non-loopback → tidak ada jalan ke host luar sekali pun seed salah.

### Fase C — Union candidate set (enum-derived ∪ crawl-observed)

Supaya endpoint JSON murni (tanpa `<a href>`, mis. `GET /rest/user/:id`) tetap diuji walau
spider tak menautnya:
```python
# menggantikan active_exploitation_execution.py:1093
crawl_matrix = _ams.filter_candidates(crawls, PUBLIC_SESSION_REF)
enum_matrix  = _ams.enum_candidates(enum_surface, identities, pairs)   # baru, setara dry_run tapi untuk live
matrix = _ams.merge_candidates(crawl_matrix, enum_matrix)              # dedup by candidate key, deterministik
```
- `enum_candidates(...)` = refaktor kecil dari `dry_run_matrix` (sudah ada) agar mengembalikan
  struktur per-pair yang dipakai loop eksekusi, bukan sekadar estimasi.
- `merge_candidates(...)` dedup pakai kunci kanonik yang sudah ada
  (`authz_matrix_service` baris 33–36: method + url_template + param names) → urut via `order()`.
- Eksekusi kandidat **tetap** lewat gateway/transport (GET di-fetch sebagai tiap principal →
  differensial V1–V5; non-GET hanya di tier WRITE dengan L3 + rollback, tak berubah).

### Fase D — Provenance pada record (memicu version-bump)

Tiap kandidat kini bisa berasal dari `CRAWL` atau `ENUM`. Agar jejak jujur & replayable:
- Tambah `candidate_source` pada seal kandidat dan `seed_source`/`seeded_endpoint_count`
  pada seal run.
- Ini **mengubah record** → **version-bump** `apts-stage7-ae-authz-run-v1` → `…-v2` dan
  `apts-stage7-ae-authz-candidate` sesuai, **plus** perbarui acceptance gate terkait
  (invariant #2). `verify_ae_run`/`verify_*` harus tetap hijau dan menerima v2 (serta v1 legacy).

---

## 5. Perubahan file (ringkas)

| File | Perubahan |
|---|---|
| `pentest_subsystem/active_exploitation_execution.py` | param `enum_surface`; seed crawl via `_authz_seed_urls`; union candidate; provenance pada seal run/candidate |
| `pentest_subsystem/authz_matrix_service.py` | tambah `enum_candidates`, `merge_candidates`, `_authz_seed_urls` (refaktor dari `dry_run_matrix`/`_enum_endpoints`, aditif); bump kontrak kandidat |
| `pentest_subsystem/authz_matrix_contract.py` (`_amc`) | version-bump record run/candidate → v2; field `candidate_source`/`seed_source` |
| `pentest_subsystem/bac_lane_service.py` | `run_lane_worker` teruskan `inputs["enum_output"]` → `enum_surface` |
| `pentest_subsystem/bac_lane_api.py` (opsional, §7) | field operator-seed LAB (stopgap) |
| `mission_orchestrator/tests/test_stage7_*` | acceptance gate baru + update gate v2 (lihat §6) |

Semua perubahan **aditif**; jalur read-only Stage 6 tak disentuh.

---

## 6. Pengujian & acceptance gate

Tambah test meniru pola `STAGE_X_Y_ACCEPTANCE` yang ada:

1. **Seed from enum** — `enum_output` berisi `/rest/user/{id}` (GET) → `_authz_seed_urls`
   menghasilkan `["/","/rest/user/{id}"]` (sorted/dedup, cap dihormati).
2. **Union candidate** — crawl kosong + enum punya 1 endpoint × N pair → matriks non-kosong;
   crawl punya endpoint sama → tidak dobel (merge dedup).
3. **Fallback aman** — `enum_surface={}` → seed = `[origin+"/"]`, output **byte-identik** dengan
   jalur lama (bukti non-regresi).
4. **Fail-closed** — seed path non-loopback/absolut asing → ditolak transport; budget
   `max_pages`/`max_requests_total` memotong seed berlebih; kill-switch tetap `BLOCKED`.
5. **Determinisme** — dua run input sama → `canonical_sha256` run identik (seed order stabil).
6. **Version/verify** — `verify_ae_run` menerima record v2 **dan** v1 legacy; gate byte-identik
   lama yang menyentuh schema di-update ke v2 dengan justifikasi di komit.
7. **Governance utuh** — tanpa envelope/L3 → `NO_ENVELOPE_NO_APPROVAL`; `authorization_minted`
   tetap `false`; tier WRITE tetap butuh L3 + rollback.

---

## 7. Dependency & stopgap (lapis sekunder)

Fix di atas membuat BAC Lane **siap** memakai endpoint SPA/API, tetapi untuk Juice Shop
hari ini `enum_output` masih kosong. Dua opsi melengkapi:

- **(Utama, terpisah)** WS-DISC harus mengisi `enum_output.endpoint_discoveries` /
  `object_reference_params` untuk SPA (mis. `/rest/user/whoami`, `/rest/products`,
  `/api/Feedbacks`, object-ref `{id}`). Lihat memori `ws-disc-surface-discovery`
  (CLIENT_ROUTE/`spa_fallback_candidates`, belum commit/validasi live).
- **(Stopgap LAB, opsional)** Field panel "Endpoint seed (LAB)" — operator menempel daftar
  path untuk target loopback. Tetap **intent operator + gateway-only + loopback-guarded**,
  tak melanggar governance; berguna untuk validasi live segera sambil WS-DISC menyusul.

---

## 8. Rencana bertahap

- **B1 — SELESAI (hijau).** Fase A+B: `authz_seed_urls` + `enum_surface` wiring + test non-regresi.
- **B2 — SELESAI (hijau).** Fase C: `enum_candidates` (bypass filter 2/5) + `merge_candidates` + union di gateway.
- **B3 — SELESAI (hijau).** Fase D: provenance `candidate_source`/`seed_source` + version-bump v2; `verify_*` menerima v1 legacy + v2.
- **B4 — TODO.** Validasi live LAB vs Juice Shop (pakai seed operator B5 atau surface WS-DISC); butuh approval L3 manusia + restart :8790.
- **B5 — SELESAI (hijau).** Stopgap operator-seed: field panel "Endpoint seed (LAB)" → `/lane/request-run` → `request_run(seed_endpoints=…)` → di-merge ke `enum_surface` (path-only, same-origin; gateway tetap loopback+LAB). **Butuh restart :8790** agar HTML/JS baru tersaji.

- **B6 — SELESAI (hijau).** **Automated discovery (general)**: discovery sisi-gateway. Di `run_authz_matrix_campaign` (kwarg `discover_surface`, di-set True oleh lane), gateway mengambil `/` + bundle JS same-origin (loopback+LAB, budget-counted) lalu memakai parser WS-DISC yang SUDAH ADA (`adapters/surface_discovery_engine.extract_js_surface`) untuk mengekstrak server-endpoint (heuristik prefix `/api,/rest,/graphql,…` + marker `fetch/axios/.get`), lalu di-union ke `enum_surface`. Fail-open; hanya path GET konkret (parametric `:id` ditinggalkan untuk lapis M2). **General, tanpa aturan per-target, tanpa dependensi enumeration.** `authz_seed_urls` kini juga melewati path `/:param`.

Catatan arsitektur: enumeration (Stage 5.x) **projection-only** (invariant #4) sehingga tak bisa fetch SPA sendiri; discovery diletakkan di **gateway** (eksekutor sah) — reuse parser pure WS-DISC, bukan kode custom. Discovery mengisi endpoint GET konkret; endpoint parametric (`/rest/basket/:id`) dialirkan ke channel `object_endpoints` untuk lapis M2.

- **M2 — SELESAI (hijau).** **Own-id auth-crawl (BOLA ber-id, general).** Tiga tambahan aditif yang membuat seluruh pipeline DMI-AT yang sudah ada (M1/mutate/oracle V1-V6) bisa membuktikan horizontal BOLA otomatis:
  1. **Observasi own-id dari BODY respons** (`authz_crawler._body_ids`): id milik principal (basket/user/order) biasanya ada di JSON body, bukan URL. Baca nilai id-shaped pada key owner (`_ID_OWNER_FIELDS`) dari `body_json`, bounded, tanpa aturan per-target. Disurfacekan via `observed_ids()` TAPI **tidak di-seal** ke crawl record → hash record lama tak berubah (invariant #2).
  2. **Pass-2 probe (`gateway._probe_object_ids`)**: untuk tiap principal, ambil objek MILIKNYA sendiri — template parametric diisi own-id principal itu (mis. `/rest/basket/4`) lewat gateway sebagai principal itu. Memberi oracle baseline pemilik yang tak terjangkau `<a href>` di SPA. Reuse crawler (1 GET/url, ekstraksi TE/id/body-id), bounded `_MAX_OBJECT_PROBES`, budget-counted, fail-open.
  3. **`ownid_candidates`**: emit request own-object U1 per pasangan, **bypass filter 2/5** supaya template `{id}` yang juga di-fetch tiap principal untuk dirinya tak di-drop. Oracle lalu CONFIRM saat U2 me-replay objek U1 dan mendapat konten U1.
  Gateway: kwarg `probe_object_ids` (default False; lane set True). Default False → test gateway lama byte-identical.

Tiap fase: jalankan `pytest mission_orchestrator/tests/` terkait, pastikan `verify_*` hijau,
commit per fase. B1–B3+B5+B6+M2 belum di-commit. Tanpa run live, **tidak ada klaim** "BAC terbukti" sampai B4 hijau (butuh L3 manusia + restart :8790).
