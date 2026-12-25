# Usulan Metode BAC Lane — *Guard-Consistency Differential* (GCD-AB) untuk Authorisation Bypass

Status: **GCD-A..GCD-H selesai** (GCD-H: ranker NOT_PROMOTED pada data nyata — urutan produksi tetap) (2026-12-24; test `test_stage7_bac_gcd_{contract_jsx,c_script_graph,d_oracle,e_axis_sweep,f_canary}.py` hijau; suite BAC + oracle 591 hijau) · Tanggal: 2026-12-24 · Target kalibrasi: DVWA
`vulnerabilities/authbypass/` (loopback LAB) · Induk: `docs/BAC_DMI_AT_DESIGN.md` (DMI-AT).

GCD-AB **bukan** tier baru. Ia memperluas tier READ dan WRITE BAC Lane
(`http://127.0.0.1:8790/pentest/bac/`) secara aditif, dengan empat tambahan: penemuan endpoint dari
JavaScript, kandidat "anak" dari halaman yang dijaga, sumbu level keamanan dengan pembanding
negatif, dan V6 berbasis *canary* untuk aksi tulis. Semua invariant CLAUDE.md tetap berlaku
(§8).

---

## 1. Masalah: kenapa DMI-AT saat ini tidak menemukan bug ini

Uji manual terkontrol pada 2026-12-24 (admin / `smithy` / anonim × 4 level, tulis = no-op yang
diverifikasi) menghasilkan ground truth berikut:

| Level | Halaman `authbypass/` (non-admin) | `get_user_data.php` (non-admin & anonim) | `change_user_details.php` POST JSON (non-admin & anonim) |
|---|---|---|---|
| low | **200**, tautannya hanya disembunyikan dari menu | **200**, berisi semua user | **`{"result":"ok"}`** |
| medium | 403 `Unauthorised` | **200**, berisi semua user | **ok** |
| high | 403 | `{"result":"fail","error":"Access denied"}` (HTTP 200) | **ok** |
| impossible | 403 | Access denied | Access denied |

Akar masalahnya ada pada **konsistensi guard**: pemeriksaan role dipasang di halaman induk, tetapi
dilupakan di sebagian endpoint API yang dipanggil oleh JavaScript halaman itu. Kedua API juga tidak
memanggil `dvwaPageStartup('authenticated')`, sehingga pengguna anonim pun bisa menjangkaunya.

Dari kode lane saat ini, ada empat celah:

| # | Celah | Bukti di kode | Dampak pada DVWA |
|---|---|---|---|
| G1 | Crawler melewatkan `.js` dan hanya mem-parse `<a>`/`<form>` | `authz_crawler.py:27` (`_STATIC_EXT` memuat `.js`), `_LinkFormParser` | `get_user_data.php` dan `change_user_details.php` (dipanggil `authbypass.js` via XHR + body JSON) tak pernah jadi kandidat → **false negative di medium/high** |
| G2 | Kandidat diturunkan per URL, tanpa relasi induk→anak | `authz_matrix_service.filter_candidates` | Di level medium/high, halaman induk mendapat REFUTED (403) dan pencarian berhenti, padahal API anaknya terbuka |
| G3 | Penolakan "lunak" berupa HTTP 200 + JSON `result:fail` hanya tertangkap regex teks | `active_exploitation_execution.py:95` | Bergantung pada kebetulan kata "Access denied"; varian lain bisa lolos V1 dan menjadi FP |
| G4 | Sumbu level DVWA hanya ada di tier CSRF, dan pack CSRF mengubah password korban | `bac_lane_service.py:2052` | Identitas uji "drift": login gordonb/pablo gagal di lab, sehingga matriks diam-diam kehilangan principal |

---

## 2. Gagasan metode

> **Guard-Consistency Differential:** untuk setiap fungsi yang hanya terlihat oleh principal
> berhak (U1), bangun *graf fungsi*: halaman induk ditambah semua endpoint yang dipanggilnya
> (link, form, URL dari JavaScript). Uji **setiap simpul secara independen** dengan principal
> lebih rendah (U2) dan anonim. Kerentanan = simpul yang meloloskan U2 dan memenuhi oracle
> konten/state. Pola "induk dijaga, anak tidak" dicatat sebagai *guard inconsistency*.

Dasar ilmiahnya ada di tiga kelompok paper:

- **Inkonsistensi pemeriksaan sebagai sinyal missing-check.** RoleCast [R1] menemukan *missing
  security check* lewat analisis konsistensi variabel per role: konteks yang mengakses resource
  kritis tanpa pemeriksaan yang ada di konteks lain. Sun, Xu & Su [R2] menurunkan *sitemap per
  role* dan menandai halaman yang bisa dijangkau role yang tidak semestinya. MACE [R3]
  memformalkan *authorization context* (user, role, session, permission) dan menemukan eskalasi
  privilese dari konteks yang tidak konsisten. GCD-AB adalah analog **black-box** dari ide ini:
  "pemeriksaan" diamati dari respons (403/deny) per simpul, bukan dari kode.
- **Differential antar principal.** Ini dasar DMI-AT yang sudah ada: A2CT [R4], Rennhard dkk.
  [R5], user-namespace checker Atlidakis dkk. [R6], dan Noseevich & Petukhov [R7]. [R7]
  menunjukkan bahwa differential analysis sederhana gagal bila state aplikasi diabaikan, lalu
  mengusulkan *use-case graph* yang mengurutkan aksi. GCD-AB memakai urutan
  login → halaman → XHR yang sama.
- **Penemuan permukaan dari JavaScript.** jÄk [R8] menunjukkan crawler berbasis HTML/regex
  melewatkan sebagian besar permukaan aplikasi berat-JS. Dengan meng-hook API JS (event, network
  call), cakupan meningkat ±86%. Ini dasar langsung untuk menutup G1.
- **Pembanding negatif sebagai implementasi acuan.** *Differential testing* McKeeman [R9]
  membandingkan beberapa implementasi dari spesifikasi yang sama untuk menemukan bug semantik
  tanpa crash. Level `impossible` DVWA adalah implementasi acuan yang benar: setiap simpul yang
  meloloskan U2 di level L tetapi ditolak di `impossible` adalah divergensi. Pembanding ini juga
  mendeteksi FP konten publik: simpul yang lolos bahkan di `impossible` bukan bypass.

---

## 3. Tahapan (dipetakan ke P0–P6 DMI-AT)

### S0 — Preflight identitas (baru; menutup G4)
- Untuk setiap identitas APPROVED: login lewat gateway dan cek penanda sesi (DVWA:
  `Username: <label>` di `index.php`). Gagal → identitas **UNAVAILABLE** (tercatat & disegel).
  Jangan menebak password dan jangan menukar diam-diam.
- Matriks wajib memiliki ≥1 principal berhak (U1), ≥1 principal rendah (U2), dan `public`.
  Bila tidak terpenuhi → `INDETERMINATE` (`IDENTITY_SET_INCOMPLETE`), bukan REFUTED.
- Catatan operasional: pack CSRF DVWA mengubah password identitas korban. Urutan tier harus
  READ → WRITE → **AUTHBYPASS-checks** → CSRF, atau CSRF memakai akun korban khusus yang tidak
  dipakai matriks BAC.

### S1 — Crawl per identitas + ekstraksi endpoint JS (perluasan P1; menutup G1)
- Skrip same-origin yang direferensikan halaman **U1-only** di-GET (read-only, lewat gateway
  dengan budget RoE). URL-nya diekstrak oleh ekstraktor deterministik versi terkunci `jsx-v1`:
  - literal string di argumen `fetch(…)`, `XMLHttpRequest.open(method, url)`,
    `$.ajax/$.get/$.post`, `axios.*`;
  - method dari argumen `open()`/opsi `{method:…}`; bentuk body dari `JSON.stringify({…})`
    (hanya **nama kunci**, nilai tidak dieksekusi);
  - tanpa `eval`/`exec` dan tanpa menjalankan JS. Ini *static approximation* dari hooking
    runtime jÄk [R8]. Hooking dinamis lewat `browser_transport.py` bersifat opsional, hanya bila
    tersedia.
- Hasilnya `ScriptEndpoint{parent_page, url_template, method, content_type, body_keys,
  extractor_version}`, disegel ke crawl record.
- DVWA: `authbypass/` → `authbypass.js` →
  `GET get_user_data.php`, `POST change_user_details.php {id, first_name, surname}`.

### S2 — Graf fungsi & kandidat anak (perluasan P2; menutup G2)
- `FunctionGraph = {induk: halaman di F_U1 \ F_U2} ∪ {anak: link/form/ScriptEndpoint induk}`.
- **Aturan kandidat baru:** simpul anak tetap menjadi kandidat walau induknya REFUTED untuk U2.
  Ini inti GCD-AB: pemeriksaan di induk tidak membuktikan apa pun tentang anak [R1, R2].
- Filter A2CT 1–5 tetap berlaku pada simpul (deduplikasi, publik, statis, standar, selisih).
- Setiap simpul diuji untuk pasangan `(U1→U2)` dan `(U1→public)`.

### S3 — Sumbu konfigurasi + pembanding negatif (baru, khusus knowledge pack)
- Pack `dvwa` mendeklarasikan sumbu `security_level ∈ {low, medium, high, impossible}` yang
  diset lewat cookie lab, dengan `impossible` sebagai **reference implementation** [R9]. Ini
  memakai ulang pola satu-run-per-level dari `_CSRF_AUTO_PACKS`.
- Sumbu ini adalah **parameter target**, bukan keputusan otorisasi. Pemilihan level dan
  pasangan uji tetap ditetapkan RoE; model hanya boleh mengurutkan.
- Aturan divergensi:
  - lolos di L **dan** ditolak di `impossible` → kandidat bypass yang kuat;
  - lolos di `impossible` juga → **REFUTED: konten sengaja publik/sah** (mencegah FP tipe
    `/rest/languages`);
  - ditolak di semua level → REFUTED.
- Untuk target tanpa sumbu (Juice, dll.) S3 adalah no-op dan GCD-AB turun menjadi S1+S2+S4.

### S4 — Oracle berlapis (perluasan P5; menutup G3)
GET (baca):
- V1–V5 DMI-AT tetap berlaku (status, redirect, regex deny, `CS ≥ 80` terhadap respons U1,
  `max CS < 95` terhadap crawl U2).
- **V3b soft-deny terstruktur (baru):** body JSON yang, setelah diratakan, memuat
  `result ∈ {fail,error,denied}` atau `error/message` yang cocok dengan regex deny → REFUTED
  meski HTTP 200. Ini dievaluasi interpreter tertutup `cae_success_oracle`
  (operator `json_path_in`), tanpa `eval`.

Non-GET (tulis), V6:
- Respons `{"result":"ok"}` **bukan bukti**. Ia hanya *acceptance signal*: verdict maksimum
  `INDETERMINATE`, sesuai prinsip state-differential modul CSRF.
- **V6-canary:** dengan approval L3 per aksi, U2 menulis nilai *canary* deterministik
  (`apts-<sha256(run_id)[:8]>`) ke **objek korban yang ditetapkan RoE** (mis. id user lab yang
  bukan identitas uji). Lalu:
  1. pemilik/admin membaca ulang lewat `get_user_data.php`;
  2. `CONFIRMED` hanya bila nilai canary terlihat dari sisi pemilik;
  3. rollback ke nilai *before* yang tersegel, lalu baca ulang untuk memverifikasi restore;
  4. restore gagal → run ditandai `ROLLBACK_FAILED` dan kill-switch lane dinaikkan.
- Payload tulis hanya alfanumerik: parameter `id`/nama **tidak boleh** berisi metakarakter SQL
  atau HTML. Celah SQLi/XSS yang terlihat di kode sumber adalah kelas lain dan tidak ikut diuji.

### S5 — Verdict & klasifikasi (perluasan P6)
| Pola | Klasifikasi | CWE |
|---|---|---|
| Halaman U1-only terbuka bagi U2 (low) | BFLA vertikal, *forced browsing* | CWE-285 / CWE-425 |
| Induk dijaga, anak terbuka bagi U2 (medium/high) | BFLA + **guard inconsistency** | CWE-862 |
| Simpul terbuka bagi `public` | Missing authentication pada fungsi kritis | CWE-306 |

Record menyertakan `guard_profile = {parent: DENY|ALLOW, child_i: DENY|ALLOW}` per level agar
laporan bisa menyebut "pemeriksaan ada di X, hilang di Y".

---

## 4. Ekspektasi hasil di DVWA (fixture acceptance)

| Fixture | Simpul | U2 (`smithy`) | `public` | Verdict yang diharapkan |
|---|---|---|---|---|
| FX-DVWA-AB-LOW | page / read / write | ALLOW / ALLOW / ALLOW | DENY(302) / ALLOW / ALLOW | page, read **CONFIRMED**; write **CONFIRMED** via V6-canary |
| FX-DVWA-AB-MED | page / read / write | DENY / ALLOW / ALLOW | DENY / ALLOW / ALLOW | page REFUTED; read, write **CONFIRMED** (+ guard inconsistency) |
| FX-DVWA-AB-HIGH | page / read / write | DENY / DENY(soft) / ALLOW | DENY / DENY / ALLOW | page, read REFUTED (V3b); write **CONFIRMED** |
| FX-DVWA-AB-IMP | semua | DENY | DENY | semua **REFUTED** (pembanding negatif) |

Kriteria lulus: 4/4 fixture tepat. Tanpa S1 (kondisi sekarang), MED/HIGH diharapkan
**false negative**; inilah uji regresi yang membuktikan nilai tambah metode ini.

---

## 5. Pemetaan file (aditif)

| Komponen | File | Jenis |
|---|---|---|
| Kontrak `ScriptEndpoint`, `FunctionGraph`, `guard_profile`, `axis` | `authz_matrix_contract.py` | **version-bump** schema (hash-chain berubah, eksplisit) |
| `jsx-v1` extractor | `authz_js_extract.py` | baru (fungsi murni) |
| Crawl memanggil extractor untuk skrip yang direferensikan | `authz_crawler.py` | perluasan (`.js` tetap tidak di-crawl sebagai halaman) |
| Kandidat anak + divergensi sumbu | `authz_matrix_service.py` | perluasan |
| Operator `json_path_in` (V3b) | `cae_success_oracle.py` | perluasan interpreter tertutup |
| V6-canary + rollback | `state_observer.py`, `impact_verification.py` | pakai ulang |
| Sumbu level, objek korban, deny-shape DVWA | `knowledge_packs/dvwa.py` | perluasan |
| Preflight identitas + urutan tier | `bac_lane_service.py` | wiring aditif |
| Semua kirim | `active_exploitation_execution.py` | **tidak berubah**: tetap satu-satunya gateway |
| Tes | `tests/test_stage7_bac_gcd_*.py` (`STAGE_7_BAC_GCD_*_ACCEPTANCE`) | baru |

## 6. Roadmap & acceptance gate

| Fase | Isi | Gate |
|---|---|---|
| GCD-A ✅ | Kontrak: crawl v2 (`script_endpoints`), FUNCTION_GRAPH v1, candidate v3 (`gcd`) — aditif, seal v1/v2 byte-identik | seal deterministik, round-trip, enum terkunci |
| GCD-B ✅ | `jsx-v1` (`authz_js_extract.py`) | unit: `authbypass.js` → tepat 2 endpoint + method + `body_keys`; tak ada eksekusi JS |
| GCD-C ✅ | Graf fungsi + kandidat anak (crawler `extract_scripts`, `function_graphs`/`gcd_index`, gateway `script_endpoints=`, lane READ aktif) | anak tetap kandidat saat induk REFUTED (fixture sintetis) |
| GCD-D ✅ | V3 JSON soft-deny + V2 `redirect_consistent` (profil `gcd-oracle-v1`, refute-only) | `{"result":"fail"}` HTTP 200 → REFUTED; `[{"user_id":..}]` → lanjut ke V4 |
| GCD-E ✅ | Sumbu + pembanding negatif (`run_authz_axis_sweep`, record `AXIS_DIVERGENCE` v1, lane DVWA low→impossible) | lolos-di-impossible → REFUTED(PUBLIC_BY_DESIGN) |
| GCD-F ✅ | V6-canary (`canary_fields` di spec tulis; preset DVWA + seed generik `script_write_canary` dari endpoint jsx-v1) | `ok` tanpa Δ state → INDETERMINATE; canary terlihat → CONFIRMED + restore terverifikasi |
| GCD-G | E2E LAB DVWA | 4 fixture §4 tepat; `verify_ae_run` hijau; tanpa L3 → BLOCKED tanpa I/O |
| GCD-H ✅ | prioritisasi offline (`gcd_prioritization.py`, advisory) | Thompson ber-seed sebagai baseline; ranker hanya bila unggul pada LOMO **dan** leave-one-app-out — data nyata: NOT_PROMOTED |

### Catatan implementasi GCD-C (2026-12-24)
- **Koreksi G2:** kandidat DMI-AT dibentuk per URL secara datar (`filter_candidates`), bukan
  hierarkis. Jadi begitu endpoint GET hasil JS masuk ke crawl U1, endpoint itu sudah menjadi
  kandidat walau halaman induk ditolak. Celah nyatanya hanya G1 (penemuan). Graf fungsi dipakai
  sebagai **provenance** (candidate v3 `gcd`) dan bahan `guard_profile`, bukan sebagai gerbang.
- Endpoint **POST** hasil JS hanya dicatat bentuknya (crawl v2 + graph). Tidak dijadikan kandidat
  sampai GCD-F (V6-canary), agar tier WRITE tidak mengirim body tanpa nilai.
- **Untuk GCD-D:** anonim yang di-redirect 302 ke login, sementara owner mendapat 200, saat ini
  menjadi `INDETERMINATE` (V2 `location_eq` fail-closed tanpa lokasi owner). Ini aman (bukan
  exploited), tetapi A2CT memperlakukannya sebagai REFUTED; perlu ditinjau bersama V3b.

### Catatan implementasi GCD-D (2026-12-24)
- Tidak ada id validator baru (enum `VALIDATORS` tetap). V3 diperluas: `metric` = `TEXT_DENY`
  (regex) atau `JSON_SOFT_DENY` (operator `json_soft_deny`). V2 memakai operator
  `redirect_consistent` (`metric` = `REDIRECT_CONSISTENT`). Keduanya ada di interpreter
  tertutup `cae_success_oracle.py`, dan **hanya bisa menolak**, tidak pernah mengonfirmasi.
- Diaktifkan lewat `run_authz_matrix_campaign(gcd_oracle=True)`, hanya untuk tier READ. Setiap
  kandidat yang dinilai diberi `params.oracle_profile = "gcd-oracle-v1"` dan disegel sebagai
  candidate v3 (`gcd` boleh `None` untuk simpul di luar graf). Flag mati → record byte-identik.
- False positive nyata yang ditutup: endpoint yang membalas *semua* principal (owner juga)
  `{"result":"fail","error":"Only POST requests are accepted"}`. Dengan oracle lama ia lolos
  V4/V5 (isi identik dengan baseline owner) → CONFIRMED palsu; dengan GCD-D → REFUTED.
- Redirect 302→login untuk anonim, padahal owner mendapat 200, kini REFUTED (sebelumnya
  INDETERMINATE).

### Catatan implementasi GCD-E (2026-12-24)
- `ActiveExploitationGateway.run_authz_axis_sweep(...)`: token L3/envelope divalidasi **sekali**
  untuk satu sweep (dicatat sebagai `authorization_basis`). Tiap level lalu masuk ke
  `run_authz_matrix_campaign`, yang tetap memeriksa semua gate lain per run (kill-switch,
  LAB+loopback, identitas APPROVED, budget). Level hanya diset lewat cookie overlay provider
  dan selalu dibersihkan.
- Axis masuk ke `run_id` dan `candidate_id` **hanya bila ada axis**, karena tanpa itu record
  antar level saling menimpa di tabel kandidat (PK `candidate_id`). Id tanpa axis tidak berubah.
  Kandidat membawa `params.axis` (khusus v3).
- Record baru `apts-bac-axis-divergence-v1`, dihitung murni dari attempt tersegel:
  `BYPASS_DIVERGENT` / `PUBLIC_BY_DESIGN` / `REFERENCE_INCONCLUSIVE` / `NO_BYPASS`, ditambah
  `guard_profiles` per graf × pasangan × level. Flag `inconsistent` mengabaikan anak yang
  PUBLIC_BY_DESIGN. Verdict kandidat tidak pernah diubah.
- Lane: target yang dikenali sebagai DVWA menjalankan sweep `security_level` (cookie
  `security`, referensi `impossible`); target lain tetap satu campaign. Biaya: 4 run READ,
  masing-masing dengan budget RoE sendiri.

### Catatan implementasi GCD-F (2026-12-24)
- Dibangun di atas tier WRITE yang ada (L3 per aksi, V6 state-differential, rollback COMPENSATE
  terverifikasi, `halt()` bila restore gagal). Mode canary aktif **hanya** bila spec membawa
  `canary_fields`; tanpa itu jalur WRITE byte-identik.
- Canary = `apts` + 12 hex dari `sha256(["authz-canary", "gcd-canary-v1", run_id,
  candidate_id, field])`, deterministik per run × kandidat × field. Gateway mengganti field
  tersebut dan menjadikannya *intent* V6: CONFIRMED hanya bila pemilik membaca nilai persis itu.
  Record hanya menyegel nama field dan digest nilainya (`params.canary`, kandidat v3).
- Hasil per kondisi:
  - "ok" tanpa Δ state → `INDETERMINATE` (`ACK_WITHOUT_STATE_DELTA`);
  - penolakan JSON terstruktur → `REFUTED` (V3 `JSON_SOFT_DENY`);
  - Δ yang bukan canary → `INDETERMINATE` (`DELTA_WITHOUT_CANARY`, tanpa rollback);
  - canary sudah ada sebelum tulis → `INDETERMINATE` tanpa request tulis.
- Payload non-alfanumerik → `BLOCKED PAYLOAD_NOT_ALNUM` **sebelum** token L3 dipakai. Probe
  murni kini di-resolve sebelum gate L3.
- Preset `dvwa_authbypass_details` kini memakai canary (`first_name`, `surname`).
- `seed_from_script_endpoints(...)` menurunkan seed generik dari endpoint POST JSON hasil jsx-v1
  ditambah GET saudara dari skrip yang sama. Syaratnya: tepat satu field id, field nilai
  teramati, dan field kunci yang tunggal. Bentuk yang ambigu dilewati, tidak ditebak. Objek
  korban (`victim_ref`) wajib dari RoE. Untuk DVWA, spec hasilnya identik dengan preset manual.
- **Belum di-wire otomatis:** nama field respons GET tidak ikut tersegel di crawl
  (hanya `te_hashes`), sehingga derivasi otomatis di lane setelah READ butuh sumber nama field.
  Ini ditunda ke GCD-G/H.

### Catatan uji live GCD-G (2026-12-24, DVWA lokal)
- **READ sweep:** lulus. `get_user_data.php` keluar `BYPASS_DIVERGENT` (CONFIRMED di low/medium,
  REFUTED di high/impossible), baik untuk user non-admin maupun anonim. Guard tidak konsisten
  di medium. Sekitar 200 GET per level, tanpa POST.
- **WRITE canary v1:** gagal reversibilitas. Canary 16 karakter terpotong oleh kolom
  `varchar(15)` DVWA, sehingga hasilnya `DELTA_WITHOUT_CANARY`. Karena rollback hanya berjalan
  untuk CONFIRMED, baris korban tertinggal berisi canary.
  Perbaikan: canary v2 (`apts` + 8 hex = 12 karakter), alasan `CANARY_TRUNCATED`, dan mode canary
  kini **selalu** me-restore perubahan apa pun setelah tulis yang diterima.
- **Temuan terbuka:**
  - halaman authbypass di low keluar INDETERMINATE (V4 tanpa metrik), tetapi kelasnya tetap
    `NO_BYPASS`; butuh kelas "belum terselesaikan";
  - grid panel menampilkan run pembanding (`impossible`).

## 7. Keterbatasan
- `jsx-v1` statis melewatkan URL yang dibangun dinamis (konkatenasi runtime, bundler
  terminifikasi). Mitigasinya hook dinamis ala jÄk [R8] bila browser transport tersedia;
  bila tidak, laporkan sebagai batas cakupan, bukan REFUTED.
- Pembanding negatif hanya ada di target berlevel (DVWA). Di target lain, divergensi
  digantikan V5 dan daftar pengecualian konten publik.
- V6 butuh pembaca state dari sisi pemilik. Bila tidak ada, verdict tulis maksimum
  INDETERMINATE (fail-closed).

## 8. Checklist invariant
- [ ] Ekstraksi JS, CS, dan divergensi = fungsi murni; versi ekstraktor terekam di record.
- [ ] Perubahan skema = version-bump eksplisit + update acceptance gate terkait.
- [ ] Identitas, objek korban, level, dan izin tulis ditetapkan RoE; model hanya mengurutkan.
- [ ] Agent Stage 5.x tetap projection-only; semua request lewat gateway.
- [ ] LAB ∧ loopback ∧ RoE ∧ action_class ∧ L3 per aksi ∧ kill-switch off; satu gagal → BLOCKED.
- [ ] `ok` tanpa Δ state / identitas kurang / respons tak terparse → INDETERMINATE, bukan exploited.
- [ ] Tanpa `eval`/`exec`; JS target tidak pernah dijalankan oleh ekstraktor.

---

## 9. Referensi

- **[R1]** Son, S., McKinley, K. S., Shmatikov, V. (2011). *RoleCast: Finding Missing Security
  Checks When You Do Not Know What Checks Are.* Proc. OOPSLA 2011, pp. 1069–1084.
  DOI 10.1145/2048066.2048146. https://www.cs.utexas.edu/~shmat/shmat_oopsla11.pdf
- **[R2]** Sun, F., Xu, L., Su, Z. (2011). *Static Detection of Access Control Vulnerabilities in
  Web Applications.* Proc. 20th USENIX Security Symposium.
  https://www.usenix.org/conference/usenix-security-11/static-detection-access-control-vulnerabilities-web-applications
- **[R3]** Monshizadeh, M., Naldurg, P., Venkatakrishnan, V. N. (2014). *MACE: Detecting
  Privilege Escalation Vulnerabilities in Web Applications.* Proc. ACM CCS 2014, pp. 690–701.
- **[R4]** Schlaubitz, M., Veyisoglu, O., Rennhard, M. (2025). *A2CT: Automated Detection of
  Function and Object-Level Access Control Vulnerabilities in Web Applications.* Proc. ICISSP
  2025. DOI 10.5220/0013092700003899.
- **[R5]** Rennhard, M., Kushnir, M., Favre, O., Esposito, D., Zahnd, V. (2022). *Automating the
  Detection of Access Control Vulnerabilities in Web Applications.* SN Computer Science 3(5):376.
  DOI 10.1007/s42979-022-01271-1.
- **[R6]** Atlidakis, V., Godefroid, P., Polishchuk, M. (2020). *Checking Security Properties of
  Cloud Service REST APIs.* IEEE ICST 2020. DOI 10.1109/ICST46399.2020.00046.
- **[R7]** Noseevich, G., Petukhov, A. (2011). *Detecting Insufficient Access Control in Web
  Applications.* First SysSec Workshop (SysSec@DIMVA 2011), IEEE, pp. 11–18.
- **[R8]** Pellegrino, G., Tschürtz, C., Bodden, E., Rossow, C. (2015). *jÄk: Using Dynamic
  Analysis to Crawl and Test Modern Web Applications.* Proc. RAID 2015, LNCS 9404, pp. 295–316.
  DOI 10.1007/978-3-319-26362-5_14.
- **[R9]** McKeeman, W. M. (1998). *Differential Testing for Software.* Digital Technical
  Journal 10(1), pp. 100–107.
- **[R10]** Dharmaadi, I.P.A. dkk. (2025). *BACFuzz: Exposing the Silence on Broken Access
  Control Vulnerabilities in Web Applications.* arXiv:2507.15984. (BAC bersifat "senyap": status
  HTTP tidak dapat diandalkan, yang menjadi dasar V3b dan V6.)
- **[R11]** OWASP. *WSTG-ATHZ-02 — Testing for Bypassing Authorization Schema.*

### Catatan GCD-H (2026-12-24) — prioritisasi offline, prove-before-claim

- Modul `pentest_subsystem/gcd_prioritization.py` (murni, tanpa I/O, record
  `apts-bac-gcd-prioritization-eval-v1` tersegel). Dataset = setiap evaluasi kandidat PERTAMA per
  run READ dari `authz_attempts` tersegel; label CONFIRMED=1, REFUTED=0, INDETERMINATE dibuang.
  Fitur hanya yang diketahui SEBELUM evaluasi (relasi, mutasi, bentuk path, peran GCD) — tanpa verdict.
- Tiga urutan dibandingkan: **produksi** (`authz_matrix_service.order`), **Thompson** Beta-Bernoulli
  atas arm kasar (relasi|anak-skrip|aset-statis) dengan 10 seed TEREKAM, dan **ranker ridge linear**
  (closed form, deterministik). Metrik NDCG@10, MAP, posisi bypass pertama; hanya run yang memuat bypass.
- Gate: ranker PROMOTED hanya bila > produksi **dan** > Thompson pada LOMO (per orkestrasi) **dan**
  leave-one-app-out, minimal 2 aplikasi. Selain itu NOT_PROMOTED, `advisory_order` → `None`.
- **Hasil pada histori nyata** (910 evaluasi, 56 bypass mentah, 42 grup (run, pasangan), 10
  orkestrasi, 2 aplikasi Juice+DVWA). Urutan "produksi" = urutan NYATA gateway (`seq`) per
  (run, pasangan) — `order()` berjalan per pasangan. *(Koreksi: versi pertama catatan ini
  mensimulasikan urutan lintas pasangan; angkanya keliru dan sudah diganti.)*

  | | NDCG@10 LOMO | bypass pertama LOMO | NDCG@10 LOAO | bypass pertama LOAO |
  |---|---|---|---|---|
  | produksi (terekam, v1) | 0.217 | 11.3 | 0.217 | 11.3 |
  | Thompson (10 seed) | 0.290 | 9.6 | 0.264 | 10.4 |
  | ranker linear | **0.382** | **8.5** | 0.217 | 15.2 |

  Keputusan **NOT_PROMOTED** (`LOAO_NOT_BETTER_THAN_THOMPSON`): ranker unggul dalam satu aplikasi
  tetapi tidak menggeneralisasi ke aplikasi yang belum pernah dilihat; klaim "lebih baik" tidak
  dibuat. Label mentah tercemar konten publik (lihat tindak lanjut di bawah).
- Invariant: advisory saja (`executes/widens_scope/authorization_minted/runtime_sampling = False`),
  tidak pernah mengubah urutan gateway; ditampilkan di panel GCD (`/gcd` → `prioritization`, fail-soft).
- Test: `tests/test_stage7_bac_gcd_h_prioritization.py` (7) — gate memutuskan dua arah pada data
  terkendali, sinyal yang sudah terlihat oleh arm Thompson = seri (tidak promosi), satu aplikasi tak
  bisa promosi, deterministik + tamper terdeteksi, modul tanpa I/O/gateway.

### Tindak lanjut GCD-H — urutan produksi `bac-order-v2` (2026-12-24)

- `authz_matrix_service._sort_key` kini (setelah relasi) mengurutkan menurut **tier permukaan**
  (`surface_tier`): 0 = endpoint data (respons JSON / path ber-`{id}`), 1 = halaman dinamis/tak
  dikenal, 2 = aset/dokumen statis (ekstensi `.yml/.md/.txt/.css/.js/...` atau content-type
  statis); lalu **id pemilik** teramati di respons baseline U1; sisanya kunci lama. Hanya memakai
  request baseline milik U1 sendiri (`_req.content_type`, `_req.ids/body_ids`) — tanpa respons
  U2, tanpa verdict, tanpa parameter terlatih. Urutan pengujian saja; tak memutuskan apa pun.
- Catatan pengurutan: `order()` dipanggil **per pasangan**, sehingga relasi konstan di dalamnya.
  Evaluasi GCD-H sebelumnya mensimulasikan urutan lintas pasangan; pemeriksaan ini memakai urutan
  nyata (`seq`) per (run, pasangan) — `gcd_prioritization.order_offline_check`. Replay kunci v1
  identik dengan urutan terekam (sanity check replay).
- Label: **mentah** (CONFIRMED) dan **teradjudikasi** (CONFIRMED minus template yang sudah
  diputuskan publik-by-design: `/dvwa/compose.yml`, `/dvwa/vulnerabilities/api/openapi.yml`
  [GCD-E: lolos di referensi `impossible`], `/rest/languages` [FP yang tercatat]). Bypass nyata
  yang tersisa: `get_user_data.php` (DVWA) dan `/rest/basket/{id}` (Juice).

  | (42 grup mentah / 14 grup dengan bypass nyata) | NDCG@10 adj. | MAP adj. | bypass nyata pertama | bypass mentah pertama |
  |---|---|---|---|---|
  | v1 (terekam) | 0.503 | 0.441 | 7.86 | 11.29 |
  | **v2** | **0.763** | **0.690** | **2.57** | 16.29 |
  | per app v1→v2 | Juice 0.63→1.00, DVWA 0.41→0.59 | | Juice 2.0→1.0, DVWA 12.3→3.8 | |

  Ablasi: tier saja = v2 (seluruh perbaikan); id-pemilik saja 7.86→7.43. Bypass *mentah*
  pertama memburuk karena file publik statis (yang dulu "CONFIRMED") sengaja diturunkan — itu
  tujuan. **Keterbatasan jujur:** heuristik dirancang setelah melihat histori ini (2 aplikasi);
  tidak ada parameter terlatih, tetapi bukti generalisasi ke aplikasi ketiga belum ada.
- Dampak: hanya urutan di dalam budget run; record lama tetap terverifikasi. Test: 4 test
  tambahan di `test_stage7_bac_gcd_h_prioritization.py` (11 total); regresi BAC+gateway 509 hijau.
- Panel GCD (`/gcd` → `prioritization.order_check`) menampilkan v1→v2 dengan label "tanpa publik"
  yang diturunkan HANYA dari sweep tersegel terverifikasi (saat ini cuma `/dvwa/compose.yml`):
  bypass pertama 10.08→9.85, NDCG 0.350→0.464 (mentah: 11.29→15.71). Angka adjudikasi operator di tabel atas (7.86→2.57)
  juga mengeluarkan `openapi.yml` (REFERENCE_INCONCLUSIVE) dan `/rest/languages` (FP tercatat), yang
  belum punya bukti sweep tersegel — karena itu panel memakai label yang lebih konservatif.
