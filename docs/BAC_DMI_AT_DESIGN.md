# BAC Module — Differential Multi-Identity Authorization Testing (DMI-AT)

Spesifikasi siap-implementasi untuk modul pengujian **Broken Access Control (BAC)** pada
Pentest Subsystem APTS (`mission_orchestrator/pentest_subsystem/`). Dokumen ini menyusun
algoritma **DMI-AT** dari sumber primer (A2CT 2025, Rennhard dkk. 2022, Atlidakis dkk. 2020,
BACFuzz 2025, Corradini dkk. 2023) dan memetakannya ke kontrak, oracle, dan invariant APTS.

Dibuat: 2026-12-08. Bukti lab: pengujian manual terkontrol pada empat target loopback
(OWASP Juice Shop, DVWA, DVNA, WebGoat) — lihat §8.

> **Gap yang ditutup.** Oracle BAC saat ini (`cae_success_oracle.py`) menilai *satu respons*
> (mis. `body.data.UserId != self.userId`). Itu tidak cukup untuk (a) BFLA yang hanya bisa
> dibuktikan dengan membandingkan respons **antar-identitas**, dan (b) aksi tulis (BOLA-write,
> param-tamper) yang hanya terbukti bila **state milik korban benar-benar berubah**.
> DMI-AT menambahkan oracle **diferensial multi-identitas** + **state-namespace** sebagai jalur
> verifikasi tambahan — aditif, tidak mengganti jalur yang ada.

---

## 0. Prinsip (selaras CLAUDE.md)

- **Aditif.** Tidak mengubah jalur Stage 6 read-only, `ChallengeOracle`, maupun predikat
  `cae_success_oracle` yang ada. DMI-AT adalah jalur verifikasi kedua.
- **Gateway-only.** Semua request mutasi/replay dikirim **hanya** lewat
  `active_exploitation_execution.py`. Agent Stage 5.x tetap projection-only
  (`external_network_io_performed=False`, `authorization_minted=False`).
- **Fail-closed.** Satu syarat CAE gagal → `BLOCKED` tanpa I/O. Respons tak terparse atau
  state tak teramati → `INDETERMINATE`, **bukan** exploited.
- **Deterministik & tersegel.** Ekstraksi elemen teks, rumus kemiripan, dan diff state adalah
  fungsi murni. Ambang dan versi ekstraktor direkam di record, disegel `sha256_hex` + `domain`.
- **Governance tidak dipelajari.** Identitas, pasangan uji, dan izin aksi tulis ditetapkan di
  RoE (`aptsGS`). RL/bandit hanya boleh mengurutkan kandidat (§11), tidak pernah memutus verdict.
- **Tanpa `eval`/`exec`.** Operator baru oracle ditambahkan ke interpreter tertutup.

---

## 1. Posisi terhadap oracle yang ada

| Lapis | File | "Differential" atas apa | Kapan dipakai |
|---|---|---|---|
| Scoreboard oracle | `active_exploitation_execution.ChallengeOracle` | flag `solved` di `GET /api/Challenges` | Corroborator lab Juice Shop saja |
| Predikat respons tunggal | `cae_success_oracle.py` | satu respons vs `self.*` | Primitive lama (Stage 7.1x) |
| State-differential CSRF | `state_observer.py`, `impact_verification.py` | snapshot before/after | Modul CSRF (C6–C7) |
| **DMI-AT (baru)** | `authz_matrix_*` + operator baru di `cae_success_oracle.py` | **respons antar-identitas** (V1–V5) + **state milik pemilik** (V6) | Semua kandidat BAC (BFLA, BOLA, tamper) |

---

## 2. Definisi dan model

### 2.1 Kelas kerentanan (A2CT §2; Rennhard 2022 "Access Control Vulnerabilities")
- **Function-level (BFLA, CWE-284/285):** user memperoleh akses tidak sah ke suatu *fungsi*
  (mis. `admin/view-users` dapat dibuka non-admin).
- **Object-level (BOLA/IDOR, CWE-639):** user sah mengakses fungsi, tetapi dapat menjangkau
  *objek* milik principal lain (mis. `edit-product&id=123` → `id=456`).

### 2.2 Asumsi fundamental (A2CT §3; Rennhard 2022 "Solution Approach")
Halaman yang disajikan ke seorang user hanya memuat elemen navigasi (link, tombol) ke fungsi
yang sah baginya; maka hasil crawl per identitas menjadi aproksimasi kebijakan akses yang
dimaksud. DMI-AT mempertahankan asumsi ini **dan** menambahkan model kepemilikan objek
eksplisit (mutasi M2/M3, §4 P3) agar BOLA tetap teruji saat asumsi tidak berlaku.

### 2.3 Notasi
- `U = {public, u1, …, un}` — identitas. `public` (tanpa login) selalu disertakan (A2CT §3.2).
- `C_u` — hasil crawl/enumerasi identitas `u` (pasangan request/response).
- `F_u` — `C_u` setelah filter 1–4; `F_{U1,U2}` — setelah filter 5 (kandidat).
- **Pasangan uji `(U1, U2)`**: menguji apakah **U2 dapat mengakses resource milik U1** secara
  tidak sah (konvensi A2CT Listing 1).
  - Beda role (mis. `admin → user`) → terutama BFLA.
  - Role sama (mis. `user1 → user2`) → terutama BOLA.
- Semua pasangan: `n(n−1)` uji; contoh Rennhard 2022: 3 role + anon → 9 run.

---

## 3. Kontribusi tiap sumber

| Komponen DMI-AT | Sumber | Status |
|---|---|---|
| Crawl per identitas, reset sebelum tiap identitas, 5 filter, replay per pasangan | A2CT §3.3–3.5, Algorithm 1 baris 1–19 | Diadopsi |
| Rantai validator status → redirect → regex → kemiripan-U1 → kemiripan-U2 | A2CT §3.6, Algorithm 1 baris 20–53 | Diadopsi (V1–V5) |
| Rumus CS, ekstraksi elemen teks HTML, perataan JSON berawalan kunci induk, ambang 80/95 | Rennhard 2022, "Content Similarity" | Diadopsi |
| Operator BOLA (tukar ID ke nilai teramati bertipe sama) & BFLA (replay role tinggi dengan role rendah); pemilihan parameter referensi | BACFuzz §(parameter selection) | Diadopsi **sebagai operator**; oracle SQL-nya tidak dipakai |
| Operator tamper field read-only/pemilik (mass assignment) | Corradini dkk. ICSE 2023 | Diadopsi sebagai operator |
| Aturan user-namespace (resource milik namespace satu user tak boleh dapat diakses dari namespace user lain) | Atlidakis dkk. ICST 2020 §III-A, checker §III-B | Dasar **V6** |
| **V6 state-namespace untuk non-GET** (baca ulang oleh pemilik before/after) | — | **Kontribusi DMI-AT**; mengganti A2CT baris 44–45 yang langsung menandai non-GET |

---

## 4. Tahapan algoritma

### P0 — Konfigurasi & RoE
Identitas, pasangan uji, skrip autentikasi & reset, `do_not_call_pages`
(logout|login|signup|password), ekstensi statis, halaman standar, regex penolakan
(mengikuti A2CT Listing 1). Di APTS: disegel di profil scope `aptsGS` bersama allowlist
loopback, master-switch, kelas aksi yang diizinkan, dan kebutuhan approval L3 per aksi tulis.

### P1 — Crawl/enumerasi per identitas (A2CT Alg. 1 baris 1–5)
`reset()` → autentikasi **di dalam** browser crawler → crawl. Autentikasi di dalam browser
membuat cookie/token tersimpan benar dan token CSRF tertangani (A2CT §3.3) — prasyarat untuk
request non-GET. Di APTS: gabungkan hasil crawl dengan surface enumerasi
(`enumeration.endpoint_discoveries`) untuk mengurangi link yang terlewat (lihat §10).

### P2 — Filter (A2CT §3.4, Alg. 1 baris 6–14)
1. **Deduplikasi** — request dianggap sama bila hanya beda nilai token CSRF atau urutan
   parameter/kunci JSON.
2. **Konten publik** — buang apa pun yang juga dijangkau `public`.
3. **Konten statis** — js, css, font, gambar (konfigurable).
4. **Halaman standar** — "About", kontak, dll.
5. **Konten user lain** — `F_{U1,U2} = F_U1 \ F_U2`.

> Jangan menambahkan "content similarity filter": Rennhard 2022 membuangnya karena ikut
> menghapus URL sensitif yang kontennya mirip URL lain.

### P3 — Mutasi kandidat (perluasan DMI-AT)

| Operator | Bentuk | Dasar |
|---|---|---|
| **M1 identity-swap** | request U1 di-replay dengan kredensial U2 | A2CT replay; BACFuzz BFLA |
| **M2 object-id-swap** | ID objek (path/query/body) ditukar ke ID milik identitas lain yang **pernah teramati**, bertipe sama | BACFuzz BOLA |
| **M3 owner-field-tamper** | field pemilik/read-only di body (`UserId`, `BasketId`, `id` hidden) diganti | Corradini dkk. (mass assignment) |

Pemilihan parameter (BACFuzz): target utama = nilai *system-generated* (ID tersembunyi) yang
tak bisa dikendalikan via UI; parameter keamanan (nonce/token CSRF) **tidak pernah** dimutasi.
Di APTS pelabelan deterministik oleh `bac_hypothesis_synthesis.py` (regex `_ID_SEG`, daftar
`_PRIVILEGED`); pelabelan berbantuan LLM opsional, hanya di lapis hipotesis.

### P4 — Replay (A2CT Alg. 1 baris 15–19)
Per pasangan: `reset_if_needed()` → autentikasi U2 → ganti kredensial di request asli dengan
token/cookie segar U2 → kirim **lewat gateway**.

### P5 — Oracle berlapis

| # | Validator | Aturan | Sumber |
|---|---|---|---|
| V1 | Status code | 200–302 atau 307 = *mungkin* berhasil; lainnya = ditolak → REFUTED. 2xx belum bukti (halaman error kustom). | A2CT |
| V2 | Redirect (3xx) | `Location` U2 == `Location` U1 saat crawl → lanjut sebagai potensi rentan; beda (login/error) → REFUTED | A2CT |
| V3 | Regex penolakan | body cocok `access denied|unauthori[sz]ed|…` → REFUTED | A2CT |
| V4 | Kemiripan-U1 | `CS(replay_U2, crawl_U1) ≥ θ3` (default 80), else REFUTED | Rennhard 2022, A2CT |
| V5 | Kemiripan-U2 (**GET saja**) | bila `max CS(replay_U2, crawl_U2[*]) ≥ θ5` (default 95) → REFUTED (U2 memang sah melihatnya) | Rennhard 2022, A2CT |
| **V6** | **State-namespace (non-GET)** | pemilik membaca objek before/after; `CONFIRMED` hanya bila Δ state memenuhi intent mutasi; state tak teramati → `INDETERMINATE` | Atlidakis 2020 + invariant 5 APTS |

**Rumus kemiripan konten** (Rennhard 2022, pers. (1)):

```
CS(TE1, TE2) = 100 · |TE1 ∩ TE2| / max(|TE1|, |TE2|)      # TE = multiset elemen teks
```

Contoh paper: `TE1={a,a,b,c,d,e}`, `TE2={a,a,b,d,e,f,g,g}` → irisan 4, max 8 → `CS=50`.

**Ekstraksi TE (deterministik, versi dikunci `tefx-v1`):**
- **HTML:** hapus seluruh tag `aside, footer, header, link, meta, nav, script` (+
  `tags_to_remove` per target); ambil teks yang terlihat (isi tabel, label, teks tombol/link,
  nilai input).
- **JSON:** ratakan; tiap pasangan kunci-nilai diberi awalan kunci induk
  (`"last_likes":[{"id":4}]` → `last_likes_id:4`). Tanda kutip dibuang.
- **Biner/lain:** satu elemen tunggal → `CS ∈ {0, 100}`.
- Alasan bukan fuzzy hashing (ssdeep/tlsh): kerangka HTML sama membuat halaman berbeda tampak
  mirip; peka urutan; lemah pada JSON kecil (Rennhard 2022).

**Mengapa V6.** Untuk non-GET, A2CT tidak memakai V5 dan langsung menandai rentan setelah V4
(Alg. 1 baris 44–45); A2CT §5 juga mengakui perubahan state selama crawl dapat memengaruhi
hasil. Atlidakis 2020 mendefinisikan user-namespace rule dan checker yang mengeksekusi ulang
request valid terakhir dengan token autentikasi berbeda; keberhasilan = pelanggaran. Karena BAC
"senyap" (BACFuzz: tidak ada crash, status/pesan HTTP tak dapat diandalkan), DMI-AT memperketat
"berhasil" menjadi **perubahan state milik U1 yang teramati dari sisi pemilik**.

### P6 — Verdict, segel, rollback
- `CONFIRMED` — rantai berakhir rentan (dan V6 terbukti untuk non-GET).
- `REFUTED` — salah satu validator menolak.
- `INDETERMINATE` — respons tak terparse / state tak teramati / konteks tak terbukti.
- Hanya `CONFIRMED` → outcome gateway `EXPLOITED`. Setiap record disegel; rollback dijalankan
  untuk aksi tulis (pola `rollback` di knowledge pack + auto-rollback gateway).

---

## 5. Pseudocode

★ = perluasan DMI-AT di atas Algorithm 1 A2CT.

```
Input : RoE(identities U, pairs P, auth/reset scripts, θ3=80, θ5=95, tefx-v1)
Output: sealed verdict records

1  for u in U ∪ {public}: reset(); B_u ← authenticate(u); C_u ← crawl(u, B_u) ∪ enum(u)
2  for u in U: F_u ← standard(static(public(dedup(C_u))))
3  for (U1,U2) in P: F_{U1,U2} ← F_U1 \ F_U2                       # other-user filter
4  for (U1,U2) in P:
5     K ← ⋃_{r∈F_{U1,U2}} {M1(r)} ∪ M2(r, IDs_obs) ∪ M3(r)          ★ mutasi
6     for k in prioritize(K):                                       ★ bandit/ranker (opsional)
7        reset_if_needed(); B_U2 ← authenticate(U2)
8        if k.method ≠ GET: s0 ← observe_state(owner=U1, k.object)  ★ V6 pre (GET-only observer)
9        R ← gateway.send(k, B_U2)                                  # fail-closed, approval L3
10       v ← V1(R) ▸ V2(R, C_U1) ▸ V3(R) ▸ V4(R, C_U1, θ3)
11       if v = PASS and k.method = GET:  v ← CONFIRMED if ¬V5(R, C_U2, θ5) else REFUTED
12       if v = PASS and k.method ≠ GET:                            ★ ganti A2CT baris 45
13            s1 ← observe_state(owner=U1, k.object)
14            v ← CONFIRMED     if Δ(s0,s1) ⊨ k.intent
15                 INDETERMINATE if s0=⊥ or s1=⊥
16                 REFUTED       otherwise
17            rollback(k, s0)
18       seal(record(k, R, v, s0, s1, θ3, θ5, tefx-v1))
```

---

## 6. Kontrak record (usulan `authz_matrix_contract.py`)

| Field | Tipe | Keterangan |
|---|---|---|
| `schema_version` | str | `apts-bac-dmi-at-v1` |
| `pair` | `{u1, u2, relation: BFLA|BOLA}` | identitas disebut via ID RoE, bukan kredensial |
| `candidate` | `{template, method, endpoint_template, mutation: M1|M2|M3, mutated_params[]}` | tanpa nilai rahasia |
| `validators` | `[{id: V1..V6, result, metric}]` | mis. `{id:"V4", cs:97}` |
| `state` | `{s0_digest, s1_digest, delta_fields[]}` | digest, bukan isi mentah PII |
| `verdict` | `CONFIRMED|REFUTED|INDETERMINATE|BLOCKED` | |
| `params` | `{theta3, theta5, tefx_version}` | agar replayable |
| `parent_reference`, `canonical_sha256` | | hash-chain (invariant 2) |

Hash domain: `APTS_BAC_DMI_AT_RECORD_V1`. Perubahan enum = version-bump eksplisit.

---

## 7. Operator oracle baru (interpreter tertutup)

Tambahan pada grammar `cae_success_oracle.py` (tanpa `eval`):
- `cs_ge(lhs, rhs, θ)` — `CS(TE(lhs), TE(rhs)) ≥ θ`.
- `cs_max_lt(lhs, set_ref, θ)` — `max CS(lhs, x∈set) < θ` (V5).
- `location_eq(a, b)` — perbandingan header `Location` ternormalisasi (V2).
- `state_delta(owner_ref, field, expect)` — memanggil hasil `state_observer` yang sudah
  direkam; fungsi murni atas snapshot (V6).

Fail-closed: argumen hilang/tak terparse → `INDETERMINATE`.

---

## 8. Fixture dari pengujian lab (2026-12-08, loopback)

Diuji manual (GET kecuali dinyatakan), lewat browser terautentikasi. Nilai sensitif (hash,
email, isi config) tidak direkam di sini.

| ID | Target | Pasangan | Mutasi | Bukti | Pembanding negatif |
|---|---|---|---|---|---|
| FX-DVWA-1 | DVWA (low) | admin → pablo | M1 | `vulnerabilities/authbypass/` 200; `get_user_data.php` 200 berisi 5 user; menu disembunyikan untuk pablo | Level *impossible*: halaman 403, API `Access denied` (V1/V3 → REFUTED) |
| FX-DVWA-2 | DVWA | public | M1 | `setup.php` 200, `config/config.inc.php.bak` terbaca, `database/sqli.db` 200, directory listing `config/ database/ docs/ hackable/` | `security.php`, modul → redirect login |
| FX-DVNA-1 | DVNA | admin → lit (`role:null`) | M1 | `GET /app/admin/usersapi` 200 `success:true`, berisi semua user termasuk hash bcrypt | `/app/admin` UI menampilkan "You are not an Admin" (cek hanya di UI) |
| FX-DVNA-2 | DVNA | korbanuji → lit | M3 (`id` hidden) | `POST /app/useredit id=2 name=IDOR-TEST` → 200 "Updated successfully"; **V6**: nama korban berubah, email & hash password tetap; rollback terverifikasi | Password kosong tidak mengubah password (diverifikasi dari kode sumber DVNA `userEditSubmit`) |
| FX-WG-1 | WebGoat | admin → dombadomba | M1 + `Content-Type: application/json` | `GET /access-control/users` 200 berisi `username, admin, userHash` | `GET /access-control/users-admin-fix` → 403 (pasangan diferensial ideal) |
| FX-WG-2 | WebGoat | Buffalo Bill → Tom | M2 | `GET /IDOR/profile/2342388` 200, profil Buffalo Bill (role 3) | ID lain 200 tanpa data |
| FX-WG-3 | WebGoat | public | M1 | `/actuator`, `/actuator/env`, `/actuator/configprops` 200 tanpa login (nilai di-mask) | Lesson endpoints → redirect login |
| FX-JS-1 | Juice Shop | public | M1 | `/rest/admin/application-configuration` 200; `/ftp` listing + `acquisitions.md`; `/metrics`; `/api/Recycles` | `/api/Users`, `/rest/basket/1` → 401 |

Belum teruji (butuh sesi): Juice Shop basket/feedback/review/product (FX-JS-2..), DVWA
medium/high & `change_user_details.php`.

**Catatan:** nilai CS untuk tiap fixture belum diukur (respons crawl U1/admin belum direkam);
diukur saat fixture acceptance dibuat (Fase B).

---

## 9. Parameter & kalibrasi

| Parameter | Default | Bukti dari paper |
|---|---|---|
| `theta3` (V4) | 80 | Kimai V1 terdeteksi pada CS=84 (Teamlead melihat konten tak lengkap); ambang ~100 akan melewatkannya |
| `theta5` (V5) | 95 | Kimai FP1 pada CS=92; turun ke 90 menghapus FP tetapi berisiko false negative |
| `tags_to_remove` | kosong | Wajib untuk navigasi non-standar (Bludit: tanpa ini CS≈60 → terlewat) |
| Data uji | — | Profil antar-user harus berbeda nyata (Misago V3: CS 98 → 82 setelah data dibedakan) |

Kalibrasi per target disimpan di knowledge pack (`knowledge_packs/<target>.py`), bukan di kode
engine. Ambang yang dipakai selalu direkam di record.

---

## 10. Keterbatasan & mitigasi

| Keterbatasan (sumber) | Contoh | Mitigasi DMI-AT |
|---|---|---|
| Asumsi fundamental dilanggar → false negative (Rennhard, Bludit V2) | Menu mobile menampilkan link admin ke semua role | M2/M3 dari model kepemilikan, bukan hanya selisih crawl |
| Crawler kehilangan link → false positive (Rennhard, Magento FP2) | `<a>` disisipkan JavaScript | Gabung crawl + surface enumerasi APTS |
| Konten sengaja publik (Rennhard, Mattermost FP1) | status user | V5 + daftar pengecualian di knowledge pack |
| State berubah selama crawl (A2CT §5) | POST saat crawl | Crawl identitas pertama GET-only; V6 + rollback; reset per pasangan |
| Oracle SQL hanya PHP, tak melihat kebocoran SELECT (BACFuzz) | BOLA-read | DMI-AT black-box: V4/V5 menangkap kebocoran baca |
| False positive "borderline" (Rennhard, Misago FP1) | data sama tersedia via URL lain | V5 terhadap seluruh `C_U2` |

---

## 11. Peran RL dan fuzzing

### 11.1 Fuzzing
BAC tidak menimbulkan crash, sehingga oracle coverage/crash klasik tidak berguna (BACFuzz).
Fuzzing dipakai sebagai **generator kandidat** (M1–M3) di P3 — prinsip *BUILD ≠ SEND*
(`RANCANGAN_RL_BRON_ACTIONSPACE_REWARD_FUZZING_20261206.md`). Verdict tetap dari V1–V6.
Budget request per pasangan ditetapkan RoE.

### 11.2 RL / bandit (lapis prioritisasi saja)
- **State/konteks:** template, bentuk path (ID numerik, `admin`, `api`), method, relasi pasangan
  (BFLA/BOLA), teknologi target, fitur BRON.
- **Aksi:** kandidat `k ∈ K` berikutnya.
- **Reward:** +1 bila verdict `CONFIRMED`, 0 bila `REFUTED`/`INDETERMINATE`, −ε per request
  (oracle-only; tidak pernah skor heuristik).
- **Tahapan:** (1) Thompson `learning.py` (seed direkam) sebagai baseline → (2) ranker pointwise
  offline-trained, frozen, version-pinned (pola `fuzz_rl_policy.py`) → (3) `masked_ppo.py`
  hanya bila lolos gate **leave-one-target-out** di empat target.
- **Metrik:** *requests-to-first-CONFIRMED* dan recall@budget; bandingkan statis vs Thompson vs
  ranker vs PPO.
- Analog literatur: ARAT-RL (Kim, Sinha & Orso, ASE 2023) — Q-learning untuk memprioritaskan
  operasi/parameter REST. Belum ada paper yang memakai RL sebagai *penentu* BAC; jangan diklaim.

---

## 12. Roadmap bertahap (pola acceptance gate)

| Fase | Isi | Selesai bila (gate `STAGE_7_BAC_DMI_*_ACCEPTANCE`) |
|---|---|---|
| A — Kontrak | `authz_matrix_contract.py` (§6), hash domain, version | Record round-trip & seal deterministik; enum terkunci |
| B — Ekstraktor & CS | `tefx-v1` + operator `cs_ge`, `cs_max_lt`, `location_eq` | Uji unit memakai contoh paper (CS=50) + JSON flatten `last_likes_id:4`; fixture FX-* dengan respons terekam |
| C — Filter & matriks | repository/service P1–P2, input crawl + enumerasi | Filter 1–5 menghasilkan `F_{U1,U2}` sesuai Gambar 5 A2CT (fixture sintetis) |
| D — Mutasi | M1–M3 di `weakness_templates/access_control.py` + `bac_hypothesis_synthesis.py` | Kandidat plan-legal di `symbolic_planner`; parameter keamanan tidak termutasi |
| E — V6 | `state_delta` di atas `state_observer.py`/`impact_verification.py` | FX-DVNA-2 → CONFIRMED + rollback; observer gagal → INDETERMINATE |
| F — Gateway wiring | jalur DMI-AT di `active_exploitation_execution.py` | Containment probe: non-loopback → BLOCKED; INDETERMINATE ≠ EXPLOITED; tanpa approval L3 → BLOCKED |
| G — E2E lab | mission ber-scope BAC pada 4 target | ≥1 CONFIRMED per target; pembanding negatif (DVWA impossible, WebGoat admin-fix) → REFUTED; scoreboard Juice setuju |
| H — Prioritisasi | Thompson baseline → ranker → (opsional) PPO | Ranker unggul atas baseline pada LOMO; jika tidak, tetap baseline |

---

## 13. Pemetaan file

| Tahap | Modul | Jenis |
|---|---|---|
| P0 | profil scope `aptsGS` + `authz_matrix_contract.py` | baru |
| P1–P2 | `authz_matrix_repository.py`, `authz_matrix_service.py`; input `browser_transport.py` + enumerasi | baru |
| P3 | `weakness_templates/access_control.py`, `bac_hypothesis_synthesis.py` | perluasan |
| P4 | `active_exploitation_execution.py` | wiring aditif |
| P5 | `cae_success_oracle.py` (operator baru); `state_observer.py`, `impact_verification.py` (V6) | perluasan |
| P6 | `boundary_contract` (seal), rollback gateway | pakai ulang |
| API | `authz_matrix_api.py` | baru |
| Knowledge | `knowledge_packs/dvwa.py`, `knowledge_packs/dvna.py` (+ kalibrasi Juice/WebGoat) | baru |
| Tes | `tests/test_stage7_bac_dmi_*.py` | baru |

Urutan lapis wajib: `*_contract.py` → `*_repository.py` → `*_service.py` → `*_api.py`.

---

## 14. Checklist invariant

- [ ] Inferensi/ekstraksi/CS = fungsi murni; tidak ada sampling runtime tanpa seed terekam.
- [ ] Record terikat `parent_reference` + `canonical_sha256`; perubahan skema = version-bump.
- [ ] Identitas & pasangan uji dari RoE; model hanya memengaruhi urutan kandidat.
- [ ] Tidak ada I/O jaringan di Stage 5.x; semua kirim via gateway.
- [ ] CAE hanya bila LAB ∧ loopback ∧ `active_exploitation_allowed` ∧ action_class diizinkan ∧
      approval L3 per aksi ∧ kill-switch off.
- [ ] `INDETERMINATE`/`INCONCLUSIVE` tidak pernah menjadi exploited.
- [ ] Tanpa `eval`/`exec`.
- [ ] `verify_ae_run`/`verify_*` tetap hijau; jalur read-only Stage 6 tidak diubah.

---

## 15. Referensi

1. Schlaubitz, M., Veyisoglu, O., Rennhard, M. (2025). *A2CT: Automated Detection of Function
   and Object-Level Access Control Vulnerabilities in Web Applications.* Proc. 11th ICISSP,
   Vol. 2, pp. 425–436. DOI 10.5220/0013092700003899.
   Kode: https://github.com/ZHAW-Infosec-Research-Group/A2CT
2. Rennhard, M., Kushnir, M., Favre, O., Esposito, D., Zahnd, V. (2022). *Automating the
   Detection of Access Control Vulnerabilities in Web Applications.* SN Computer Science 3(5):376.
   DOI 10.1007/s42979-022-01271-1.
3. Atlidakis, V., Godefroid, P., Polishchuk, M. (2020). *Checking Security Properties of Cloud
   Service REST APIs.* IEEE 13th ICST. DOI 10.1109/ICST46399.2020.00046.
   PDF penulis: https://patricegodefroid.github.io/public_psfiles/icst2020.pdf
4. Dharmaadi, I.P.A., Alhanahnah, M., Pham, V.-T., Mohsen, F., Turkmen, F. (2025). *BACFuzz:
   Exposing the Silence on Broken Access Control Vulnerabilities in Web Applications.*
   arXiv:2507.15984.
5. Corradini, D., Pasqua, M., Ceccato, M. (2023). *Automated Black-box Testing of Mass
   Assignment Vulnerabilities in RESTful APIs.* Proc. 45th ICSE. arXiv:2301.01261.
6. Kushnir, M., Favre, O., Rennhard, M., Esposito, D., Zahnd, V. (2021). *Automated Black Box
   Detection of HTTP GET Request-based Access Control Vulnerabilities in Web Applications.*
   Proc. 7th ICISSP, pp. 204–216.
7. Kim, M., Sinha, S., Orso, A. (2023). *Adaptive REST API Testing with Reinforcement Learning.*
   Proc. 38th IEEE/ACM ASE. DOI 10.1109/ASE56229.2023.00218.
8. OWASP. *Web Security Testing Guide — WSTG-ATHZ-02 Testing for Bypassing Authorization
   Schema; WSTG-ATHZ-04 Testing for IDOR.*
9. Soper, R., Torres, N.N., Almoailu, A. (2023). *Zed Attack Proxy Cookbook*, Ch. 4
   "Authentication and Authorization Testing". Packt.
