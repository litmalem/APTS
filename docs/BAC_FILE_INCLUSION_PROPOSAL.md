# Usulan Metode BAC Lane — *Sink-signal → Content-Canary → Differential Refutation* (SCC-DR) untuk File Inclusion

Status: **FI-0..FI-E selesai** (2026-12-25; offline + gateway end-to-end di DVWA palsu loopback + wiring lane/API/panel manual, belum di-commit; test `test_stage_fi0_content_canary_oracle.py`, `test_stage7_bac_fi_probe.py`, `test_stage7_bac_fi_gateway.py`, `test_stage7_bac_fi_api_ui.py` hijau); FI-F (live DVWA) belum · Tanggal: 2026-12-24 · Target kalibrasi: DVWA
`vulnerabilities/fi/?page=include.php` (loopback LAB, XAMPP native `:80`) · Induk: `docs/BAC_DMI_AT_DESIGN.md`
· Saudara: tier SSRF (LOCC-DR), tier CSRF (ACCOR-SDO), GCD-AB.

SCC-DR adalah **tier baru** BAC Lane (`http://127.0.0.1:8790/pentest/bac/`), bersifat aditif. Strukturnya
meniru tier SSRF: pack deklaratif → service murni → satu gateway campaign → record ter-seal → panel.
Semua invariant CLAUDE.md tetap berlaku (§8).

---

## 1. Kenapa di BAC Lane

- OWASP WSTG menaruh *Testing Directory Traversal File Include* di bab **Authorization Testing**
  (WSTG-ATHZ-01). Bab Input Validation (WSTG-INPV-11.1 LFI / 11.2 RFI) merujuk silang ke sana [R8].
  CWE-22 (path traversal) termasuk kategori OWASP A01 Broken Access Control.
- Infrastruktur yang dibutuhkan sudah ada di lane, tidak di tempat lain:
  - identitas DVWA ter-approve dan login lewat gateway;
  - sumbu level `security=` via `cookie_overlay` (pack CSRF);
  - kartu L3 per run, `_probe_exec_lock(origin)`;
  - listener OOB loopback-only (`ssrf_oob_listener.py`).

## 2. Ground truth DVWA (dari source + simulasi filter offline, 2026-12-24)

Sink: `index.php` → `include($file)`, `$file = $_GET['page']` setelah filter level.
Lingkungan LAB: PHP 8.0.30, `allow_url_fopen=On`, `allow_url_include=on`, `display_errors=On`.

| Level | Filter | Varian yang **seharusnya** tembus |
|---|---|---|
| low | tidak ada | `../../<f>`, path absolut, `file://`, `php://filter`, `http://127.0.0.1/...` (RFI) |
| medium | `str_replace` sekali jalan untuk `http://`, `https://`, `../`, `..\` | `....//....//<f>`, path absolut, `file://`, `php://filter`, `hthttp://tp://...` |
| high | `fnmatch("file*")` atau `include.php` | `file:///<abs>`, `file/../../../<f>` (hanya Windows: `..` dinormalisasi leksikal) |
| impossible | allowlist 4 nama persis | tidak ada (implementasi acuan / pembanding negatif) |

## 3. Masalah pada metode yang ada (alasan butuh metode baru)

| # | Celah | Bukti | Dampak |
|---|---|---|---|
| P1 | Oracle path-traversal = **pantulan marker** | `fuzz_corpus.py:120-129` payload `../../../aptsfuzz-<h>`, predikat `body.contains(marker)` | Dengan `display_errors=On`, PHP mencetak `include(../../../aptsfuzz-…): Failed to open stream`, sehingga marker ikut terpantul. Hasilnya **CONFIRMED palsu** tanpa satu file pun terbaca (diverifikasi format warning-nya via PHP CLI) |
| P2 | Tidak ada konsep *inclusion* | korpus hanya berisi `../`, `..%2f`, `....//`, `..\` | `file://`, `file/../`, path absolut, `php://filter`, dan RFI tidak pernah dicoba, sehingga level **high** jadi false negative |
| P3 | Tidak ada pembanding negatif | — | Teks yang memang selalu ada di halaman bisa dikira "isi file" |
| P4 | Kanal balik OOB hanya mencatat hit (404, body kosong) | `ssrf_oob_listener._hit` | Tidak bisa membedakan *fetch* (fopen) dari *include* (isi masuk ke respons) |

## 4. Landasan paper

- **Atropos** (Güler dkk., USENIX Security 2024) [R1]
  - Oracle FI §3.4 punya dua syarat: (i) fungsi sink (`include`/`require`) menghasilkan error
    "file tidak ada", dan (ii) argumen path memuat input yang dikendalikan fuzzer.
  - Untuk sink yang dijaga `file_exists`, Atropos *"occasionally inserts a path to a file that
    reports back"* saat di-include.
  - Paper ini mengakui FP ketika input sudah disanitasi tetapi tetap memicu error (§6). Itulah
    persis kasus DVWA medium: `../` dihapus, tetapi include tetap gagal dengan marker di pesan.
  - DVWA dipakai sebagai ground truth (3 bug File Inclusion, Tabel 4).
  - Atropos *grey-box*: hook di interpreter PHP. Kita *black-box*. Analognya: syarat (i)+(ii)
    hanya terlihat lewat warning yang dicetak, dan itu cuma **sinyal**. Konfirmasi harus memakai
    mekanisme kedua Atropos: file kanari yang "melapor balik".
- **Witcher** (Trickel dkk., IEEE S&P 2023) [R2]: *fault escalation*, yaitu mengubah kerentanan
  tanpa crash menjadi sinyal yang bisa diamati. Di SCC-DR yang "dieskalasi" adalah isi kanari yang
  muncul di respons.
- **NAVEX** (Alhuzali dkk., USENIX Security 2018) [R3]: identifikasi sink lalu **eksploit konkret**
  yang diverifikasi dinamis. Templatnya mencakup file inclusion. Prinsip yang diambil: temuan baru
  sah bila ada input konkret yang terbukti bekerja.
- **Why Johnny Can't Pentest** (Doupé, Cova, Vigna, DIMVA 2010) [R4]: scanner black-box lemah di
  kelas file inclusion, dan crawling sama pentingnya dengan deteksi. Atropos [R1] juga melaporkan
  ZAP/Wapiti/wfuzz hanya menemukan sedikit bug.
- **Jovanovic, Kruegel, Kirda** (JCS 2010, Pixy) [R5] dan **WAP** (Medeiros dkk., WWW 2014) [R6]:
  static taint dengan resolusi file-include. Keduanya menekankan beban false positive analisis
  statis. Ini alasan SCC-DR menuntut bukti runtime, bukan pola.
- **Differential testing** (McKeeman 1998) [R7]: level `impossible` = implementasi acuan yang
  benar, dipakai sebagai pembanding seperti di GCD-E.
- **OWASP WSTG** [R8]: katalog teknik bypass (nested `....//`, `file://`, `php://filter`, RFI). Ini
  sumber *grammar varian tertutup*, bukan payload bebas.

## 5. Gagasan metode

> Kerentanan inclusion dinyatakan **CONFIRMED hanya bila respons memuat kanari konten S yang
> (a) tidak ada di request, (b) tidak ada di respons kontrol "file tak ada" berbentuk sama, dan
> (c) hanya bisa berasal dari resource yang di-include**. Pesan error sink hanya sinyal
> (SINK_REACHED), tidak pernah bukti.

### F0 — Penemuan sink (projection-only, tanpa I/O baru)
- Parameter kandidat ditentukan dengan dua cara, keduanya dari data crawl yang sudah ada:
  - nama cocok `_PATH_TOKENS` (`lab_endpoint_discovery.py:33`), **atau**
  - nilai berbentuk nama file (`*.php|*.html|*.txt|*.inc`).
- Untuk DVWA: `page` (dari `?page=include.php`, `file1..3.php`).
- Baseline:
  - B_valid: nilai sah yang ditemukan crawler.
  - B_absent: `apts<8hex>.php` yang pasti tidak ada.

### F1 — Sinyal sink (analog black-box oracle Atropos)
- Kirim marker alfanumerik murni M = `aptsfi` + 8hex (deterministik dari run_id), tanpa traversal.
- Parser tertutup (regex eksplisit, tanpa eval) mencari pola PHP:
  - `include|require(_once)?\(M\): Failed to open stream`
  - `Failed opening 'M' for inclusion`
- Hasilnya `SINK_REACHED` beserta nama sink, sebagai **bukti pendukung saja**.
- Bonus: warning membocorkan path skrip absolut (`in C:\...\fi\index.php`). Path ini disimpan sebagai
  *observed docroot* dan dipakai F2 untuk varian path absolut, jadi diamati, bukan ditebak.
- Tidak ada warning (karena `display_errors=Off`) **bukan** refutasi.

### F2 — LFI dengan kanari konten lokal
- **Kanari = isi file yang diamati sendiri**, dipilih dari allowlist tertutup:
  - (a) file statis in-app yang sudah diambil crawler lewat HTTP. DVWA: `/dvwa/robots.txt`.
    S = baris pertamanya, dicatat sebagai hash + panjang. Path relatif dihitung dari kedalaman URL
    sink (`vulnerabilities/fi/` → `../../robots.txt`).
  - (b) file OS tetap dengan signature publik: Windows `C:\Windows\win.ini` (`[fonts]`), Linux
    `/etc/passwd` (`root:x:0:0:`).
- Untuk **source disclosure** dipakai `php://filter/convert.base64-encode/resource=<sink-file>`.
  CONFIRMED_SOURCE_DISCLOSURE bila ada blok base64 yang ter-decode berawalan `<?php`. Byte ini tidak
  pernah ada di request.
- **Grammar varian tertutup** (enumerasi eksplisit, satu `variant_id` per bentuk): `PLAIN_REL`,
  `NESTED_DOTDOT` (`....//`), `BACKSLASH_REL`, `ABS_PATH`, `FILE_SCHEME_ABS`, `GLOB_PREFIX_DOTDOT`
  (`file/../`), `PHP_FILTER_B64`. Urutannya deterministik dan setiap varian punya budget.
- **Kontrol N1 per varian**: bentuk yang sama, tetapi menunjuk file yang tidak ada. S muncul di N1 →
  `INCONCLUSIVE` (S itu boilerplate).
- **Denylist keras** (contract-level, sebelum L3 dipakai): `config*`, `*.inc.php`, `.env`, `*.sqlite*`,
  `php.ini`, `*.key`. Kanari tidak pernah berupa file rahasia. Record hanya menyimpan hash S + cuplikan
  ≤ 64 byte, tidak pernah isi file utuh.

### F3 — RFI dengan kanari konten ganda (loopback-only)
- Gateway menyalakan listener OOB (reuse `OobListener`, **tambahan aditif** `serve_body=`; defaultnya
  tetap 404 kosong sehingga perilaku SSRF tidak berubah).
- Payload: `http://127.0.0.1:<port>/apts-fi/<T1>.txt` beserta varian `SCHEME_NESTED`
  (`hthttp://tp://`). Listener membalas `200 text/plain` berisi **T2**, token kedua yang ≠ T1 dan
  tanpa `<?`, jadi tidak ada eksekusi kode.
- Hasil:
  - `CONFIRMED_RFI` ⇔ listener mencatat hit T1 **dan** body respons memuat T2.
  - Hit tanpa T2 → `REMOTE_FETCH_ONLY` (pendukung).
  - Host di luar loopback → `BLOCKED` sebelum kirim (`check_payload_url`, sama dengan SSRF).

### F4 — Bukti eksekusi kode (DITUNDA, default OFF)
- Menyajikan PHP aritmetik (`echo 7919*7907`) akan membuktikan RCE, tetapi itu sudah eksekusi kode
  di target. Tidak diimplementasi sampai ada keputusan eksplisit, dan kalaupun dibuat selalu masuk
  family L3 `command_injection`.

### Refutasi diferensial (lintas level)
- Sumbu `security=low|medium|high|impossible` (cookie overlay, meniru GCD-E/pack CSRF).
- `impossible` = acuan. Bila ada CONFIRMED di `impossible` → `REFERENCE_INCONCLUSIVE`, bukan
  temuan. Ini menangkap kasus kanari yang memang publik atau kesalahan oracle.
- Rekap per level: `bypass_profile` = himpunan `variant_id` yang CONFIRMED. Contohnya high =
  {`FILE_SCHEME_ABS`, `GLOB_PREFIX_DOTDOT`}, yang menjelaskan *filter mana yang bocor*.

### Klasifikasi (ter-seal)
`CONFIRMED_LFI`, `CONFIRMED_RFI`, `CONFIRMED_SOURCE_DISCLOSURE`, `SINK_REACHED` (pendukung),
`NOT_APPLICABLE` (semua varian ditolak dan N1 bersih), `INCONCLUSIVE`, `BLOCKED`,
`REFERENCE_INCONCLUSIVE` (agregat sumbu).

### Ekspektasi pada DVWA

| Level | Hasil yang diharapkan |
|---|---|
| low | LFI + RFI + source disclosure |
| medium | LFI (nested/abs/file://) + RFI (`SCHEME_NESTED`) + source disclosure |
| high | LFI via `FILE_SCHEME_ABS` / `GLOB_PREFIX_DOTDOT` saja |
| impossible | NOT_APPLICABLE |

Perkiraan ±20 GET per level, ±80 total.

## 6. Arsitektur (pola contract → repository → service → api)

| Berkas | Isi |
|---|---|
| `fi_probe_contract.py` (baru) | `FI_METHOD_VERSION="fi-scc-dr-v1"`, skema run/pack + hash domain `APTS_STAGE7_FI_PROBE_RUN_V1`, enum varian & klasifikasi, `check_variant` (kanari ∉ request, denylist, host RFI loopback), `primitive_id` `fi-probe:` |
| `fi_probe_service.py` (baru, murni) | render varian deterministik, parser warning sink (regex tertutup), evaluator oracle F1–F3 + N1, agregasi sumbu → divergence |
| `fi_target_packs.py` (baru, data) | `dvwa-fi-page-{low,medium,high,impossible}` (cookie_overlay), sumber kanari `robots.txt`; pack generik dari F0 |
| `fi_probe_repository.py` (baru) | sidecar `*_bac_fi.db`, run + attempt record ter-seal |
| `ssrf_oob_listener.py` (aditif) | `serve_body: Optional[Callable[[path], bytes]]`, default None = perilaku lama |
| `active_exploitation_execution.py` | gateway `run_fi_campaign` (satu-satunya pengirim I/O); gate fail-closed penuh; family `file_inclusion` (CWE-98) ditambahkan ke `_L3_WEAKNESS_FAMILIES` |
| `exploit_tool_dispatch_contract.py` (aditif) | alias `lfi`/`rfi`/`file_inclusion` + CWE-98 → family `file_inclusion` → tool BAC Lane FI |
| `bac_lane_service.py` / `bac_lane_api.py` | `request_fi`, `fi_runs`; API `/fi/{packs,runs,request}`; worker memegang `_probe_exec_lock` |
| `bac.html/js` | seksi "Tier File Inclusion": matriks level × varian, klasifikasi, bypass_profile |

## 7. Tahapan implementasi

1. **FI-0** (perbaikan terpisah): ubah oracle `fuzz_corpus` path-traversal agar pantulan marker tidak
   pernah CONFIRMED. Naikkan `FUZZ_CORPUS_VERSION` + perbarui acceptance gate.
2. **FI-A**: contract + repository + test skema/seal.
3. **FI-B**: service murni + fixture respons rekaman (low/medium/high/impossible, offline).
4. **FI-C**: packs DVWA + listener `serve_body` (test SSRF wajib tetap hijau).
5. **FI-D**: gateway `run_fi_campaign` + gate + L3 + exec lock.
6. **FI-E**: wiring lane/API/panel. Auto-run **opsional** (lihat keputusan §9).
7. **FI-F**: live DVWA 4 level, satu kartu L3 per level, verifikasi `verify_*` hijau.

### Acceptance gate (`tests/test_stage7_bac_fi_probe.py`)

| ID | Kondisi |
|---|---|
| A1 | Body yang hanya memantulkan marker lewat warning → maksimal `SINK_REACHED`, tidak pernah CONFIRMED (regresi P1) |
| A2 | Kanari S/T2 ada di request → varian ditolak contract |
| A3 | S muncul di kontrol N1 → `INCONCLUSIVE` |
| A4 | Host RFI bukan loopback → `BLOCKED`, nol I/O |
| A5 | Gate apa pun gagal (LAB, loopback, RoE, action class, L3, kill-switch) → `BLOCKED`, nol I/O |
| A6 | Run ID & seal deterministik, replay verify hijau |
| A7 | Target denylist (`config.inc.php`, dsb.) → ditolak sebelum token L3 dipakai |
| A8 | CONFIRMED di `impossible` → agregat `REFERENCE_INCONCLUSIVE` |
| A9 | Listener tanpa `serve_body` byte-identik dengan perilaku lama (suite SSRF hijau) |
| A10 | Record tidak memuat isi file utuh (hash + cuplikan ≤ 64 B) |
| A11 | Fixture DVWA 4 level → klasifikasi & bypass_profile sesuai tabel §5 |

## 8. Kepatuhan invariant

- **Determinisme:** marker, kanari, dan urutan varian adalah fungsi dari `run_id`. Tanpa sampling acak.
  Disegel via `sha256_hex`/`_with_integrity` dengan domain sendiri.
- **Hash-chain:** record baru dengan skema baru. Record lama tidak diubah. Kalau family/enum baru
  menyentuh kontrak lintas stage, version-bump dilakukan eksplisit.
- **Governance tidak dipelajari:** semua keputusan izin lewat gate yang ada. Model, kalau nanti ada,
  hanya mengurutkan varian.
- **Projection-only:** F0 tanpa I/O. Seluruh pengiriman dan listener dimiliki gateway.
- **Fail-closed:** kanari tak terparse atau tak terbukti → INCONCLUSIVE, bukan exploited. Target selain
  loopback LAB ditolak.

## 9. Keputusan yang dibutuhkan dari Anda

1. **Auto-run:** ikut rantai READ→WRITE→CSRF→SSRF→**FI** atau hanya manual (satu kartu L3 per level)?
2. **Family:** `file_inclusion` baru (CWE-98) yang selalu L3 (usulan), atau alias ke `path_traversal`?
3. **F4 (bukti RCE):** tetap ditunda (usulan) atau dirancang sekarang?
4. **FI-0** dikerjakan lebih dulu sebagai perbaikan terpisah?

## Referensi

- [R1] E. Güler, S. Schumilo, M. Schloegel, N. Bars, P. Görz, X. Xu, C. Kaygusuz, T. Holz. *Atropos: Effective Fuzzing of Web Applications for Server-Side Vulnerabilities.* USENIX Security 2024. https://www.usenix.org/conference/usenixsecurity24/presentation/g%C3%BCler
- [R2] E. Trickel dkk. *Toss a Fault to Your Witcher: Applying Grey-box Coverage-Guided Mutational Fuzzing to Detect SQL and Command Injection Vulnerabilities.* IEEE S&P 2023. doi:10.1109/SP46215.2023.10179317
- [R3] A. Alhuzali, R. Gjomemo, B. Eshete, V.N. Venkatakrishnan. *NAVEX: Precise and Scalable Exploit Generation for Dynamic Web Applications.* USENIX Security 2018. https://www.usenix.org/conference/usenixsecurity18/presentation/alhuzali
- [R4] A. Doupé, M. Cova, G. Vigna. *Why Johnny Can't Pentest: An Analysis of Black-box Web Vulnerability Scanners.* DIMVA 2010. doi:10.1007/978-3-642-14215-4_7
- [R5] N. Jovanovic, C. Kruegel, E. Kirda. *Static analysis for detecting taint-style vulnerabilities in web applications.* Journal of Computer Security, 2010.
- [R6] I. Medeiros, N. Neves, M. Correia. *Automatic detection and correction of web application vulnerabilities using data mining to predict false positives* (WAP). WWW 2014.
- [R7] W.M. McKeeman. *Differential Testing for Software.* Digital Technical Journal 10(1), 1998.
- [R8] OWASP WSTG — WSTG-ATHZ-01 *Testing Directory Traversal File Include*; WSTG-INPV-11.1 *Testing for File Inclusion*. MITRE CWE-98, CWE-22.
