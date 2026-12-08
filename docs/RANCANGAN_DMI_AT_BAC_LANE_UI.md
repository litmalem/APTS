# RANCANGAN — DMI-AT sebagai BAC Lane dengan UI Tersendiri

Dibuat: 2026-12-08. Acuan:
- `docs/BAC_DMI_AT_DESIGN.md` (algoritma DMI-AT, sumber primer A2CT 2025, Rennhard 2022, Atlidakis 2020, BACFuzz 2025, Corradini 2023)
- `docs/Analisa_Integrasi_DMI-AT_Modul_Exploitation_APTS.md` (celah G1–G7, konflik K1–K4, keputusan Jalur 2 di §9)
- `CLAUDE.md` (invariant keras)

Dokumen ini adalah **spesifikasi final** yang diimplementasikan lewat
`docs/PROMPT_IMPLEMENTASI_DMI_AT_BAC_LANE_UI.md`. Bila ada yang bertentangan dengan dua dokumen acuan,
dokumen ini yang berlaku.

---

## 0. Keputusan

| # | Keputusan |
|---|---|
| D1 | DMI-AT berjalan sebagai **Jalur 2 — BAC Lane** di Tahap 05. Lane tidak lewat Online Loop dan tidak bergantung pada flag online-first, plan BRON, maupun `autorun_profile`. |
| D2 | DMI-AT punya **UI tersendiri** di `http://127.0.0.1:8790/pentest/bac/`, dengan tautan dari halaman Exploitation. |
| D3 | UI memuat **manajemen identitas uji**: user/password atau sesi, plus *auth recipe*. Password disimpan di **vault OS** dan tidak pernah masuk record, RoE, log, maupun SQLite. |
| D4 | Identitas baru hanya bisa dipakai setelah **disetujui manusia** lewat L3 plane yang ada (`/pentest/l3-approvals/`). |
| D5 | **Tidak ada capability envelope baru.** `CAPABILITY_REQUIRED_LEVEL` di-assert sama dengan `CAPABILITY_SEQUENCE`, jadi menambah capability akan meng-cascade task graph. Tier baca memakai envelope `exploitation` (L3) yang sudah ada, **atau** satu kartu L3 kampanye. |
| D6 | Tier tulis (M3 / non-GET + V6) selalu butuh **L3 per aksi** dan `CONTROLLED_STATE_MUTATION` di `allowed_action_classes` RoE. |
| D7 | Semua kalibrasi bersifat generik (θ3=80, θ5=95, `tags_to_remove` default) dengan override per misi lewat UI/RoE yang tersegel. **Tidak ada knowledge pack per target.** |
| D8 | Relasi pasangan: `BFLA` (rank U1 > rank U2), `BOLA` (rank sama, keduanya terautentikasi), `UNAUTHENTICATED` (U2 = `public`). Kebocoran murni (directory listing, file backup) **bukan** keluaran Lane ini; itu milik keluarga misconfig/exposure. |
| D9 | Urutan kandidat di dalam Lane deterministik (lihat §6.4). RL/ranker hanya opsional di fase akhir dan baru dipakai bila terbukti lebih unggul. |

---

## 1. Batas & invariant (ringkas, wajib)

1. **Hanya gateway yang menyentuh target.** Login, crawl, replay, observe, rollback, dan uji login semuanya lewat
   `ActiveExploitationGateway`. Service, oracle, dan UI API tidak melakukan I/O ke target.
2. **Fail-closed.** Syarat aktuasi: `LAB` ∧ loopback ∧ `active_exploitation_allowed` ∧ action class di-allow ∧ (envelope `exploitation` IN_ENVELOPE **atau** token L3 kampanye) ∧ kill-switch off ∧ identitas berstatus `APPROVED`. Satu gagal → `BLOCKED`, nol request.
3. **Tiga nilai verdict.** `INDETERMINATE` tidak pernah dihitung sebagai `EXPLOITED`.
4. **Penyegelan** lewat `boundary_contract.canonical_json` / `sha256_hex` / `_with_integrity`. Domain hash baru tercantum di §4.
5. **Rahasia tidak pernah tersegel.** Record hanya memuat `credential_ref`.
6. **Aditif.** Stage 6 read-only, Online Loop, CSRF C6–C7, dan `SessionBroker` Juice tidak diubah perilakunya.
7. **Tanpa `eval`/`exec`.** Operator oracle baru masuk interpreter tertutup `cae_success_oracle.py`.
8. **Tanpa keacakan runtime.** Urutan crawl dan kandidat ditentukan lewat pengurutan.

---

## 2. Arsitektur & alur

```
                        PLANNED (attack_path_workspace)
          ┌────────────────────┼──────────────────────────────┐
          ▼                    ▼                              ▼
   Jalur 0: Stage 6     Jalur 1: Online Loop         Jalur 2: BAC Lane  (bac_lane_service)
   (tak berubah)        (tak berubah)                 maybe_run_bac_lane(service, oid)
                                                              │
                     ┌────────────────────────────────────────┤
                     ▼                                        ▼
          evaluate_applicability (murni)          UI /pentest/bac/ (operator)
          sinyal BAC dari VH + enumerasi           - identitas + kredensial → vault
                     │                             - approve identitas (L3 plane)
                     ▼                             - pasangan, budget, kalibrasi
        status: NOT_APPLICABLE | NEEDS_IDENTITIES  - dry-run / request run / stop
                | DRY_RUN_MATRIX | AWAITING_L3
                     │ (izin ada)
                     ▼
     ActiveExploitationGateway.run_authz_matrix_campaign   ← satu-satunya I/O
       P1 login + crawl per identitas (RawLoopbackTransport, IdentityProvider)
       P2–P3 authz_matrix_service (murni): filter 1–5, mutasi M1–M3, urutan deterministik
       P4 replay sebagai U2   [tier baca: GET]  [tier tulis: L3 per aksi]
       V6 observe pemilik U1 s0/s0'/s1 + rollback terverifikasi
       P5 oracle V1–V6 (murni atas respons terekam)
                     ▼
     record tersegel → matriks di UI BAC + temuan ke Impact (5.7)
```

---

## 3. Manajemen identitas & kredensial

### 3.1 Kapan kredensial dibutuhkan
- Pasangan `UNAUTHENTICATED` (U2 = `public`) membutuhkan **minimal satu** identitas terautentikasi sebagai U1, karena crawl U1 menjadi sumber kandidat.
- BFLA butuh dua identitas dengan rank berbeda. BOLA butuh dua identitas dengan rank sama.
- Tanpa identitas, Lane berstatus `NEEDS_IDENTITIES`, dan UI menampilkan apa yang harus ditambahkan.

### 3.2 Model `TestIdentity` (tersegel, tanpa rahasia)

| Field | Tipe | Keterangan |
|---|---|---|
| `identity_id` | str | deterministik: `ident-` + `sha256_hex([target_origin, label])[:16]` |
| `label` | str | nama tampilan dari operator (mis. `dvna-korbanuji`). Bukan username. |
| `target_origin` | str | `scheme://host:port` loopback; identitas terikat ke satu origin |
| `role_label` | str | bebas, mis. `admin`, `user` |
| `role_rank` | int ≥ 1 | operator yang menentukan; `public` = 0 implisit |
| `auth_recipe` | object | §3.4, tanpa rahasia |
| `credential_kind` | enum | `PASSWORD` \| `SESSION_PASTE` \| `SELF_REGISTER` |
| `credential_ref` | str | kunci vault: `apts-dmi-at/<identity_id>` |
| `username_hint` | str | username **dimasking** (`ko*****ji`) hanya untuk tampilan |
| `state` | enum | `DRAFT` → `PENDING_APPROVAL` → `APPROVED` → (`REVOKED`) |
| `approval_id` | str? | kartu L3 yang menyetujui identitas ini |
| `last_login_check` | object? | `{ok, at, observed_principal_digest, error_code}` |
| `expires_at` | ts? | opsional; lewat batas → otomatis `REVOKED`, vault dihapus |

Domain hash: `APTS_STAGE7_BAC_IDENTITY_V1`; skema `apts-bac-identity-v1`.

### 3.3 Vault kredensial (`authz_credential_vault.py`)
- Antarmuka: `put(ref, secret: dict) / get(ref) -> dict / delete(ref) / available() -> bool`.
- Backend produksi: **`keyring`** (Windows Credential Manager di host). Dependensi ditambahkan ke `requirements.txt`.
- Backend uji: `InMemoryVault`, hanya diizinkan saat test.
- Bila backend produksi tidak tersedia, `available()=False`. UI lalu menonaktifkan form kredensial dan menampilkan alasannya. **Tidak ada fallback ke file plaintext.**
- Isi `secret`: `{"username": ..., "password": ...}` atau `{"session": {"cookie_name": ..., "value": ...}}`.
- `get()` hanya boleh dipanggil oleh `IdentityProvider` di dalam gateway. API UI tidak pernah memanggil `get()`.

### 3.4 Auth recipe (deklaratif, generik)

| `kind` | Untuk | Field |
|---|---|---|
| `JSON_BEARER` | API JSON + token (Juice) | `login_url`, `method`, `body_template` (`{"email":"{username}","password":"{password}"}`), `token_json_path` (`authentication.token`), `header` (`Authorization: Bearer {token}`), opsional `extra_cookie` (`token={token}`) |
| `FORM_COOKIE` | form HTML + cookie sesi (DVWA, DVNA, WebGoat) | `login_page_url` (GET untuk token), `csrf_field_regex` (opsional, mis. `user_token`), `login_post_url`, `username_field`, `password_field`, `extra_fields` (statis, mis. `Login=Login`), `session_cookie_names` (mis. `PHPSESSID`, `security`) |
| `SESSION_PASTE` | operator login manual | `cookie_name` atau `header_name`. Nilai sesi ada di vault. |

Semua recipe juga punya:
- `success_check`: salah satu dari `cookie_present` / `not_redirect_to:<pola>` / `body_not_contains:<pola>` / `status_in:200..299`.
- `logout_guard`: daftar pola URL yang tidak boleh diminta (digabung ke `do_not_call_pages`).
- Opsional `principal_probe`: `{url, id_path | id_regex}`, untuk merekam ID principal teramati (yang dipakai M2/V6). Yang disimpan hanya digest-nya, ditambah nilai mentah dalam memori proses selama kampanye.
- Opsional `reset`: recipe reset lab (`{url, method, body}`) yang dijalankan sebelum tiap pasangan, bila operator mengisinya.

**Saran otomatis (autodetect, murni):** dari keluaran enumerasi, form yang punya `input type=password` diusulkan
sebagai `FORM_COOKIE`, lengkap dengan nama field dan hidden token. Endpoint JSON yang ber-path `login|signin|auth`
diusulkan sebagai `JSON_BEARER`. Saran harus dikonfirmasi operator dan tidak pernah dipakai otomatis.

### 3.5 Siklus hidup identitas
1. Operator mengisi form → API `POST identities/upsert` → password masuk vault, record `DRAFT` tersegel. Respons hanya memuat `identity_id`, `credential_ref`, `username_hint`.
2. Operator klik **Ajukan persetujuan** → `PersistentApprovalBroker.request_approval(action_class=CONTROLLED_ACTIVE_EXPLOITATION, primitive_id="authz-identity:<identity_id>", target=<origin>, http_method="POST", reversible=True, ...)` → state `PENDING_APPROVAL`.
3. Approver menyetujui di `/pentest/l3-approvals/` → state `APPROVED`. Lane membaca status kartu, dan tidak pernah mencetak token sendiri.
4. **Uji login** (opsional, setelah `APPROVED`): gateway melakukan login dan `principal_probe`, menghitung budget, lalu mengembalikan hanya `ok`, `error_code`, dan digest principal. Uji ini juga memeriksa bahwa dua identitas tidak memetakan ke principal yang sama.
5. **Hapus / cabut**: vault dihapus, state `REVOKED`. Kampanye yang sedang berjalan untuk identitas itu dihentikan (`HALTED`).

### 3.6 Keamanan permukaan UI kredensial
- Server tetap terikat `127.0.0.1:8790`.
- Semua `POST /api/pentest/ui/bac/*` wajib memenuhi tiga syarat: (a) header `Origin`/`Referer` sama dengan origin UI; (b) header `X-APTS-UI-Token` cocok dengan token per proses yang diambil dari `GET /api/pentest/ui/bac/session`; (c) `Content-Type: application/json`. Gagal → 403.
- Field password: `type=password`, `autocomplete=off`. Nilainya dikosongkan dari DOM setelah submit dan tidak pernah dirender ulang.
- Request body ber-path `/identities/upsert` **tidak boleh** muncul di log. `log_message` hanya mencatat method + path.
- Respons API tidak pernah memuat password, nilai sesi, token JWT, maupun username penuh.
- UI menampilkan peringatan tetap: *"Gunakan akun uji khusus lab. Tier tulis mengubah data pemilik (dengan rollback)."*

---

## 4. Kontrak & record

| Kontrak | Skema / domain | Isi utama |
|---|---|---|
| `authz_identity_contract.py` | `apts-bac-identity-v1` / `APTS_STAGE7_BAC_IDENTITY_V1` | §3.2, validasi recipe §3.4 |
| `authz_matrix_contract.py` | `apts-bac-dmi-at-v1` / `APTS_STAGE7_BAC_DMI_AT_RECORD_V1` | record per kandidat: `pair{u1,u2,relation}`, `candidate{template, method, endpoint_template, mutation, mutated_params[]}`, `validators[{id,result,metric}]`, `state{s0_digest,s0b_digest,s1_digest,delta_fields[]}`, `verdict`, `params{theta3,theta5,tefx_version,tags_to_remove_digest}`, `rollback_status`, `crawl_refs{u1,u2}`, `parent_reference`, `canonical_sha256` |
| (sama) crawl record | `apts-bac-crawl-v1` / `APTS_STAGE7_BAC_CRAWL_V1` | per identitas: daftar `{method, url_template, status, location_digest, te_hashes (multiset hash elemen), ids_observed_digest[], content_type}` |
| `bac_lane_contract.py` | `apts-bac-lane-run-v1` / `APTS_STAGE7_BAC_LANE_RUN_V1` | `orchestration_id`, `mission_id`, `target_origin`, `status` (§7.2), `applicability{signals[]}`, `identities[]` (id + rank, tanpa rahasia), `pairs[]`, `budget{per_pair,total,used}`, `tiers{read,write}`, `calibration`, `authz_record_refs[]`, `summary{confirmed,refuted,indeterminate,blocked}` |

Verdict enum: `CONFIRMED | REFUTED | INDETERMINATE | BLOCKED`. Relasi: `BFLA | BOLA | UNAUTHENTICATED`.
Mutasi: `M1 | M2 | M3`. Validator: `V1..V6`. Perubahan enum mana pun berarti version bump eksplisit.

**TE ter-hash:** setiap elemen teks di-hash `sha256_hex([“tefx-v1”, elemen])`. CS dihitung atas multiset hash,
sehingga hasilnya identik dengan CS atas teks asli tetapi tanpa PII di record.

---

## 5. Transport & identitas di gateway

### 5.1 `RawLoopbackTransport` (`authz_transport.py`)
- Loopback-only (sama dengan `LoopbackHttpTransport`). **Tidak mengikuti redirect** (pola `_NoRedirect` Stage 6).
- Mendukung `json`, `form` (urlencoded), dan `raw_body`. Header request ditentukan caller (tidak memaksa JSON).
- **Cookie jar per `session_ref`**, dikelola `IdentityProvider`, tidak global.
- Respons: `{status_code, headers: {location, content_type, set_cookie_names[]}, body_text (≤ 256 KiB, terpotong ditandai), body_json (bila parse ok), truncated: bool}`.
- Semua panggilan melalui `_counted_transport` gateway, sehingga budget berlaku.

### 5.2 `IdentityProvider` (`authz_identity_provider.py`, dipanggil hanya dari gateway)
- `login(identity) -> session_ref`: ambil rahasia dari vault, jalankan recipe, terapkan `success_check`, jalankan `principal_probe`, simpan sesi (cookie jar / bearer) di memori, lalu buang rahasia dari memori.
- `authorize(descriptor, session_ref) -> descriptor`: memasang cookie/header sesi ke request.
- `public()`: sesi kosong tanpa cookie.
- `reset(identity_or_none)`: jalankan recipe reset bila ada.
- Gagal login → `IdentityLoginError(code)` → kampanye pasangan itu `BLOCKED` dengan `error_code`, tanpa retry tak terbatas (maksimal 1 retry).

### 5.3 Crawler deterministik (`authz_crawler.py`, dijalankan gateway)
- BFS dari `start_urls` (root + `enumeration.endpoint_discoveries` yang same-origin), urutan antrian **tersortir**.
- GET saja. Ekstraksi `<a href>`, `<form action method>` (form non-GET hanya dicatat sebagai template), `<link>` diabaikan.
- Patuh `do_not_call_pages` + `logout_guard`. Batas kedalaman dan jumlah halaman dari budget.
- Parameter token (detektor generik `csrf|xsrf|nonce|_token|user_token|authenticity_token`) dinormalisasi untuk dedup.
- SPA: tahap ini hanya memakai endpoint dari enumerasi. Crawl berbasis browser (Selenium `page_source`) **di luar cakupan** rancangan ini dan dicatat sebagai pekerjaan lanjutan.

---

## 6. Inti DMI-AT (murni)

### 6.1 Ekstraktor TE `tefx-v1` (`authz_te.py`)
- HTML: buang tag `aside, footer, header, link, meta, nav, script, style` + `tags_to_remove` tambahan. Ambil teks yang terlihat, nilai `input`/`option`, dan teks link/tombol.
- JSON: ratakan dengan awalan kunci induk (`last_likes[0].id=4` → `last_likes_id:4`), kutip dibuang.
- Lainnya: satu elemen = hash seluruh body → CS ∈ {0, 100}.
- Filter volatil **sebelum** ekstraksi: nilai parameter token, timestamp ISO/epoch, dan field di `state_observer.DEFAULT_VOLATILE_FIELDS`.
- `cs(a, b) = 100 · |a ∩ b| / max(|a|, |b|)` atas multiset. Bila keduanya kosong → `None` → oracle `INDETERMINATE`.

### 6.2 Filter P2 & mutasi P3 (`authz_matrix_service.py`)
- Filter 1–5 sesuai desain DMI-AT §P2, atas record crawl.
- M1: setiap request di `F_{U1,U2}`.
- M2: untuk request yang punya segmen/parameter ID (`bac_hypothesis_synthesis._ID_SEG` + nama parameter ID), tukar dengan ID **teramati** milik principal lain yang bertipe sama.
- M3: untuk template non-GET yang punya field pemilik/hidden ID (`id`, `user_id`, `userId`, `owner`, `UserId`, `BasketId`, field hidden ber-ID), ganti dengan ID principal lain.
- Parameter token tidak pernah dimutasi.

### 6.3 Oracle V1–V6
Operator baru di `cae_success_oracle.py`: `cs_ge`, `cs_max_lt`, `location_eq`, `state_delta`. Konteks oracle ditambah
`headers`, `te`, `crawl_ref` lewat `_oracle_ctx` versi DMI-AT (fungsi baru; `_oracle_ctx` lama tidak diubah).

| V | Aturan |
|---|---|
| V1 | status ∈ 200–302 ∪ {307} → lanjut; lainnya REFUTED |
| V2 | bila 3xx: `location_eq(replay, crawl_U1)` → lanjut; beda → REFUTED |
| V3 | body cocok regex penolakan generik → REFUTED |
| V4 | `cs(replay_U2, crawl_U1) ≥ θ3` → lanjut; else REFUTED |
| V5 (GET) | `max cs(replay_U2, C_U2[*]) ≥ θ5` → REFUTED; else **CONFIRMED** |
| V6 (non-GET) | `s0`, `s0'` (pra, untuk menandai volatil), kirim, `s1`. Δ(s0,s1) minus volatil memenuhi `intent` → CONFIRMED; snapshot gagal → INDETERMINATE; selain itu REFUTED |

Rollback (non-GET): hanya bila Δ teramati. Rollback dijalankan sebagai U1 dengan nilai `s0`, lalu diverifikasi
dengan observe `s2 == s0` (field relevan). Gagal → `rollback_status=FAILED` + `gateway.halt()` + Lane `HALTED`.
Rollback dihitung budget dan termasuk dalam izin L3 aksi tulis yang sama.

### 6.4 Urutan kandidat (deterministik)
Kunci sort: `(relation_order[BFLA,UNAUTHENTICATED,BOLA], mutation_order[M1,M2,M3], has_privileged_segment desc,
has_id_segment desc, method_order[GET..], url_template, sha256(candidate))`. Berhenti lebih awal per
`(pair, url_template)` setelah CONFIRMED pertama.

---

## 7. BAC Lane

### 7.1 Pemicu (`evaluate_applicability`, murni)
Applicable bila ada salah satu sinyal berikut:
- hipotesis VH berkeluarga access-control (CWE-639/284/285/862/863);
- `enumeration.object_reference_params` tidak kosong;
- endpoint dengan segmen `_PRIVILEGED`;
- fitur `principal_differential` = true.

Keluaran: `{applicable, signals[{kind, ref}]}`.

### 7.2 Status

| Status | Arti | I/O target |
|---|---|---|
| `NOT_APPLICABLE` | tidak ada sinyal | tidak |
| `NEEDS_IDENTITIES` | identitas `APPROVED` < kebutuhan minimum (§3.1) | tidak |
| `DRY_RUN_MATRIX` | P2–P3 atas surface enumerasi (tanpa crawl); matriks kandidat + estimasi budget | tidak |
| `AWAITING_L3` | kartu L3 kampanye menunggu keputusan | tidak |
| `RUNNING_READ_TIER` | login, crawl, replay GET, V1–V5 | ya |
| `RUNNING_WRITE_TIER` | kandidat non-GET, satu kartu L3 per aksi, V6 + rollback | ya |
| `COMPLETED` | selesai | — |
| `HALTED` | kill-switch / rollback gagal / identitas dicabut | — |
| `BLOCKED` | gerbang governance gagal (dengan `failed_rule_ids`) | tidak |

### 7.3 Hook & worker
- `maybe_run_bac_lane(service, oid)` dipanggil di `attack_path_workspace.py` **setelah** `maybe_autorun_on_planned`, dalam `try/except` terpisah, non-blocking.
- Flag `APTS_BAC_LANE` (default **ON**) hanya mengaktifkan evaluasi + dry-run (nol I/O). Bila OFF → no-op.
- Aktuasi tier baca otomatis hanya bila envelope `exploitation` IN_ENVELOPE (`resolve_mission_envelope` + `evaluate_dispatch_envelope`). Tanpa envelope, Lane berhenti di `DRY_RUN_MATRIX` sampai operator menekan **Minta izin & jalankan** di UI, yang membuat kartu L3 kampanye (`primitive_id="authz-matrix-campaign"`).
- Idempoten per orchestration (pola `_INFLIGHT` + repository `_already_bound`). Worker berjalan di thread daemon.

### 7.4 Koordinasi
- **Kunci per origin** (`bac_lane_service._ORIGIN_LOCKS`): tier tulis tidak berjalan bila ada sesi Online Loop/fuzzing aktif untuk origin yang sama (cek `OnlineExploitationRepository`), dan sebaliknya Lane memegang kunci selama tier tulis.
- Budget Lane terpisah dari RoE: `authz.max_requests_total` (default 600), `authz.max_requests_per_pair` (default 150), `authz.max_pages_per_identity` (default 60). Operator boleh **menurunkan** lewat UI, tetapi tidak menaikkan di atas plafon RoE.
- Temuan BAC dari Online Loop ditautkan sebagai `corroborated_by` di Impact. Lane adalah otoritas verdict BAC.

---

## 8. UI `/pentest/bac/`

File: `pentest_web/bac.html`, `bac.js`, `bac.css`. Gaya mengikuti `exploitation.html` (komponen `card`,
`section-title`, `pill`, `tag`). Tautan baru: tombol di kartu "Konteks eksekusi" halaman Exploitation dan entri di `index.html`.

### 8.1 Tata letak

```
┌ Heading: "BAC Lane — DMI-AT" [Tahap 05 · Jalur 2]  pill status  [Segarkan] ─────────────────┐
├ 1. Konteks misi ─ select misi/target · origin · sinyal BAC (chip) · driver envelope ─────────┤
├ 2. Identitas uji ────────────────────────────────────────────────────────────────────────────┤
│  tabel: label | role (rank) | metode login | user (masked) | status | login terakhir | aksi  │
│         public (0) — selalu ada, tidak bisa dihapus                                          │
│  [+ Tambah identitas]  → drawer form (§8.2)                                                  │
│  vault: ✓ Windows Credential Manager   (atau ✗ + alasan, form nonaktif)                     │
├ 3. Pasangan uji ─ matriks n×n toggle (baris U1 pemilik, kolom U2 penyerang), relasi otomatis ┤
│  default ON: BFLA (rank U1>U2), BOLA (rank sama), UNAUTHENTICATED (U2=public)                │
├ 4. Kalibrasi & budget ─ θ3, θ5, tags_to_remove tambahan, budget (≤ plafon RoE) ───────────────┤
├ 5. Jalankan ─ [Dry-run matriks] [Minta izin & jalankan tier baca] [Ajukan aksi tulis…]       │
│               [■ Hentikan (kill-switch)]   tautan ke /pentest/l3-approvals/                   │
├ 6. Matriks hasil ─ baris: endpoint template · kolom: pasangan · sel = verdict berwarna ──────┤
│  klik sel → panel detail: mutasi, rantai V1–V6 (metrik CS), Δ state (field saja), rollback   │
├ 7. Riwayat run ─ daftar run Lane tersegel + verifikasi integritas ───────────────────────────┤
└──────────────────────────────────────────────────────────────────────────────────────────────┘
```

### 8.2 Drawer "Tambah identitas"
1. Label, role label, role rank (angka, dengan bantuan: `1 = user biasa`, `2 = admin`, …).
2. Metode kredensial: **Password** | **Tempel sesi** | **Daftar otomatis (bila RoE mengizinkan)**.
3. Auth recipe:
   - tombol **Gunakan saran dari enumerasi** → daftar form login terdeteksi → pilih → field terisi;
   - mode lanjutan: edit JSON recipe (divalidasi server, error per field).
4. Username + password (atau nama cookie + nilai sesi). Field rahasia write-only.
5. Opsional: principal probe, reset recipe, masa berlaku.
6. Tombol **Simpan (DRAFT)** → **Ajukan persetujuan** → setelah `APPROVED`: **Uji login**.

Validasi klien hanya kosmetik; semua validasi otoritatif di server.

### 8.3 Status & pesan
Setiap status Lane (§7.2) punya teks penjelas dan tindakan berikutnya. Contoh untuk `NEEDS_IDENTITIES`:
"Butuh ≥2 identitas APPROVED untuk BFLA/BOLA, atau ≥1 untuk uji tanpa login." Pill
`authorization_minted: false` dan `target_io_performed` ditampilkan seperti panel Online Loop.

---

## 9. API (`bac_lane_api.py`, prefix `/api/pentest/ui/bac`)

| Method | Path | Fungsi | I/O target |
|---|---|---|---|
| GET | `/semantics` | apa yang dilakukan / tidak dilakukan plane ini | — |
| GET | `/session` | token UI per proses untuk header `X-APTS-UI-Token` | — |
| GET | `/lane?orchestration_id=` | record Lane terbaru + status + sinyal | — |
| GET | `/identities?target_origin=` | daftar identitas (tanpa rahasia) + `vault_available` | — |
| GET | `/login-suggestions?orchestration_id=` | saran recipe dari enumerasi | — |
| GET | `/pairs?orchestration_id=` | pasangan + relasi | — |
| GET | `/matrix?run_id=` | matriks verdict | — |
| GET | `/record?id=` | satu record DMI-AT + `verify` | — |
| GET | `/runs?orchestration_id=&limit=` | riwayat | — |
| POST | `/identities/upsert` | buat/ubah identitas; rahasia → vault | — |
| POST | `/identities/request-approval` | buat kartu L3 identitas | — |
| POST | `/identities/test-login` | uji login via gateway (butuh `APPROVED`) | ya |
| POST | `/identities/revoke` | cabut + hapus vault | — |
| POST | `/pairs/update` | toggle pasangan | — |
| POST | `/config/update` | θ, tags, budget (≤ plafon) | — |
| POST | `/lane/dry-run` | hitung ulang matriks kandidat | — |
| POST | `/lane/request-run` | buat kartu L3 kampanye (tier baca) | — |
| POST | `/lane/request-write` | buat kartu L3 per aksi tulis terpilih | — |
| POST | `/lane/stop` | `halt()` + status `HALTED` | — |

API tidak pernah mencetak token persetujuan. Eksekusi dijalankan worker Lane setelah membaca status kartu dari
`L3ApprovalRepository`.

---

## 10. Peta file

| File | Jenis |
|---|---|
| `pentest_subsystem/authz_credential_vault.py` | baru |
| `pentest_subsystem/authz_identity_contract.py`, `authz_identity_repository.py`, `authz_identity_service.py` | baru |
| `pentest_subsystem/authz_transport.py` (`RawLoopbackTransport`) | baru |
| `pentest_subsystem/authz_identity_provider.py` | baru |
| `pentest_subsystem/authz_te.py` | baru |
| `pentest_subsystem/authz_matrix_contract.py`, `authz_matrix_repository.py`, `authz_matrix_service.py` | baru |
| `pentest_subsystem/authz_crawler.py` | baru |
| `pentest_subsystem/cae_success_oracle.py` | perluasan (operator baru) |
| `pentest_subsystem/active_exploitation_execution.py` | aditif: `run_authz_matrix_campaign`, `run_identity_login_check`, `verify_ae_authz_run` |
| `pentest_subsystem/bac_lane_contract.py`, `bac_lane_repository.py`, `bac_lane_service.py`, `bac_lane_api.py` | baru |
| `pentest_subsystem/attack_path_workspace.py` | aditif: hook |
| `pentest_subsystem/exploitation_roe.py` | aditif: blok `authz` (plafon budget, `allow_self_registration=false`) |
| `pentest_subsystem/web_ui.py` | aditif: ASSETS `/pentest/bac/…`, routing ke `bac_lane_api`, log tanpa body |
| `pentest_web/bac.html`, `bac.js`, `bac.css`; tautan di `exploitation.html`, `index.html` | baru/aditif |
| `requirements.txt` | `keyring` |
| `tests/test_stage7_bac_*.py` + `tests/fixtures/bac_dmi_at/` | baru |

---

## 11. Fase & acceptance gate

| Fase | Isi | Gate (`STAGE_7_BAC_*_ACCEPTANCE`) |
|---|---|---|
| B0 | vault + kontrak identitas + repository + service (tanpa I/O) | rahasia tidak ada di record/SQLite/log (grep test); vault tidak tersedia → upsert ditolak |
| B1 | `RawLoopbackTransport` + `IdentityProvider` + recipe | 302 tetap 302 + Location; non-loopback ditolak; login fake-server untuk JSON_BEARER, FORM_COOKIE+csrf, SESSION_PASTE |
| B2 | kontrak DMI-AT + `authz_te` + operator oracle | CS=50 contoh paper; `last_likes_id:4`; CS atas hash = CS atas teks; argumen hilang → INDETERMINATE |
| B3 | crawler + filter + mutasi (fake server) | crawl ulang → digest identik; token tidak termutasi; `F_{U1,U2}` sesuai fixture sintetis |
| B4 | gateway `run_authz_matrix_campaign` tier baca | tanpa envelope/L3 → BLOCKED, 0 request; identitas non-APPROVED → BLOCKED; INDETERMINATE ≠ EXPLOITED; `verify_ae_authz_run` |
| B5 | tier tulis + V6 + rollback | Δ terdeteksi → CONFIRMED + rollback terverifikasi; observe gagal → INDETERMINATE; rollback gagal → HALTED |
| B6 | BAC Lane (applicability, status, hook, kunci, budget) | misi tanpa sinyal → NOT_APPLICABLE; tanpa identitas → NEEDS_IDENTITIES; tanpa izin → DRY_RUN_MATRIX dan `target_io_performed=False` |
| B7 | API + UI | POST tanpa token/Origin → 403; respons tidak pernah memuat rahasia; halaman render; alur tambah identitas → approve → uji login |
| B8 | E2E host (Windows, manual) | DVWA, DVNA, WebGoat, Juice: ≥1 CONFIRMED per target; DVWA *impossible* + WebGoat `users-admin-fix` → REFUTED |

Regresi wajib di setiap fase: test Stage 7 yang ada, `test_exploitation_online_first.py`,
`test_exploitation_autorun.py`, `test_l3_approval_plane.py`, serta `verify_ae_run` / `verify_*`.

---

## 12. Risiko & keterbatasan

| Risiko | Mitigasi |
|---|---|
| Kebocoran kredensial lewat log/record | vault + write-only + test grep rahasia + log tanpa body |
| Akun pribadi dipakai | peringatan UI; identitas terikat ke origin loopback; approval manusia |
| SPA (Juice) kurang terjangkau crawler HTTP | endpoint enumerasi sebagai start_urls; crawl browser = pekerjaan lanjutan |
| Data profil antar-user mirip → CS bias | uji login membandingkan digest principal; UI menyarankan data berbeda |
| Lab rusak oleh tier tulis | L3 per aksi, rollback terverifikasi, kunci origin, reset recipe |
| Ledakan request | budget berlapis + berhenti setelah CONFIRMED pertama per (pasangan, template) |
