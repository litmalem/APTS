# Desain Modul BAC Lane: *Reflection → Off-site Canary → Grammar → Differential Refutation* (ROCG-DR) untuk Open Redirect

Status: **OR-A..OR-F selesai** (contract + repository + resolver WHATWG + service murni + fixture DVWA + packs DVWA/Juice + template weakness + gateway `run_redirect_campaign` + lane/API/panel manual; 34 + 101 + 14 + 23 + 20 test hijau; **live 2026-12-28 hijau**, lihat §5 "Hasil live"; belum di-commit, server :8790 perlu restart untuk kartu panel) (keputusan §10 ditetapkan 2026-12-25) · Tanggal: 2026-12-25 · Target kalibrasi: DVWA
`vulnerabilities/open_redirect/` (loopback LAB, XAMPP native `:80`) · Target kedua: Juice Shop `/redirect?to=`
· Induk: `docs/BAC_DMI_AT_DESIGN.md` · Saudara: tier SSRF (LOCC-DR), tier CSRF (ACCOR-SDO), tier FI (SCC-DR).

ROCG-DR adalah **tier baru** BAC Lane (`http://127.0.0.1:8790/pentest/bac/`) yang bersifat aditif. Strukturnya
mengikuti tier SSRF dan FI: pack deklaratif → service murni → satu gateway campaign → record ter-seal → panel.
Semua invariant di CLAUDE.md tetap berlaku (§9).

---

## 1. Kenapa di BAC Lane (dan batas klaimnya)

- **Taksonomi.** OWASP Top 10 2021 memetakan CWE-601 ke **A01 Broken Access Control**. Laporan memakai label
  `OWASP A01 / CWE-601`.
- **Mekanisme berbeda.** Open redirect bukan kegagalan keputusan otorisasi, sehingga oracle *differential
  principal* (READ/WRITE) **tidak dipakai**. Di hierarki CWE, CWE-601 berada di bawah CWE-610 (*Externally
  Controlled Reference to a Resource in Another Sphere*), satu keluarga dengan SSRF. Karena itu desain tier
  ini meniru SSRF, bukan READ.
- **Infrastruktur yang dipakai ulang dari lane:**
  - crawl ber-seed enum (link `?redirect=…` ditemukan di sini);
  - `cookie_overlay` level DVWA;
  - kartu L3 campaign dan `_probe_exec_lock(origin)`;
  - transport `authz_transport` yang **tidak mengikuti 3xx** (`_NoRedirect`, baris 37) dan sudah
    mengembalikan `headers.location` (baris 133, 168).
- **Status saat ini:** di APTS baru ada entri katalog `CWE-601` (`cwe_catalog_utils.py:130`). Belum ada
  family, pack, oracle, maupun gateway untuk kelas ini.

## 2. Ground truth DVWA (dari source + probe live loopback, 2026-12-25)

**Endpoint sink** `source/<level>.php?redirect=<v>` → `header("location: " . <v>)`.

- File-file di `source/` **tidak** memanggil `dvwaPageStartup('authenticated')`, sehingga sink bisa diakses
  tanpa sesi.
- **Sumbu level ada di path, bukan di cookie.** `index.php` hanya memilih link sesuai level, sedangkan
  keempat sink selalu bisa diakses langsung.

| Level | Filter (source) | Payload yang terbukti tembus (probe tanpa follow) | Hasil |
|---|---|---|---|
| low | tidak ada | `https://H/`, `//H/` | 302 `Location: https://H/` |
| medium | `preg_match('/http:\/\/\|https:\/\//i')` → 500 | `//H/` (302 `//H/`), `https:H/` (302 `https:H/`) | rentan |
| high | `strpos(v, "info.php") !== false` | `https://H/?info.php`, `//H/info.php` | rentan |
| impossible | `is_numeric` + `intval`: `1→info.php?id=1`, `2→…id=2`, `99→https://digi.ninja` | tidak ada (non-numerik → 200 "Missing redirect target.", angka lain → 200 "Unknown redirect target.") | aman |

> **Jebakan oracle:** `impossible.php?redirect=99` mengirim **302 ke host luar** (`digi.ninja`). Redirect ini
> off-site tetapi tujuannya tetap dan tidak dikendalikan penyerang. Oracle yang hanya memeriksa "Location di
> luar origin" akan menghasilkan **false positive**. Karena itu ROCG-DR mewajibkan **host Location = host
> canary** (§5 R2).

**Juice Shop** (`/redirect?to=`, challenge *Allowlist Bypass*). Source terpasang (commit f356a09):
`routes/redirect.ts` → `res.redirect(toUrl)` bila `isRedirectAllowed`, selain itu 406; `lib/insecurity.ts`
`isRedirectAllowed` = `url.includes(allowedUrl)` (allowlist **substring**). Baseline = tautan frontend
`./redirect?to=https://github.com/juice-shop/juice-shop`. Offline (OR-C, transkripsi `isRedirectAllowed`)
yang tembus pertama adalah `TOKEN_QUERY_FULL`; baseline sendiri = `FIXED_OFFSITE` (github.com, bukan temuan).
Belum diuji live — OR-F.

## 3. Masalah pada metode yang ada

| # | Celah | Bukti | Dampak |
|---|---|---|---|
| P1 | Tidak ada kelas open redirect | grep `redirect` di `fuzz_corpus.py`, `weakness_templates/`, `exploit_tool_dispatch_contract.py`: kosong | Tidak terdeteksi sama sekali |
| P2 | Heuristik nama param `redirect` (0.4) hanya ada di SSRF | `ssrf_probe_service.py:28` | Param redirect dicoba sebagai SSRF (fetch server-side) dan hasilnya NOT_APPLICABLE. Sink redirect sisi klien terlewat |
| P3 | Oracle naif "Location off-site" | §2 kasus `redirect=99` | FP pada allowlist yang memang memuat host luar |
| P4 | Resolusi URL non-WHATWG | `urllib.parse.urljoin("http://a/x", "/\\H/")` → path, padahal browser → host `H` | FN pada bypass backslash, serta salah menilai `https:H` |

## 4. Landasan paper

- **Shue, Kalafut, Gupta** (USENIX WOOT 2008) [R1]: heuristik untuk mengidentifikasi redirect yang dapat
  dieksploitasi, yaitu parameter yang nilainya membentuk tujuan redirect lalu diganti dengan domain asing.
  Ini menjadi dasar **R0 (kandidat) dan R2 (substitusi host asing)**.
- **URFDS, Wang & Wu** (IEEE CNS 2015) [R2]: penemuan *Unvalidated Redirects and Forwards* secara
  black-box dan sistematis (crawl → identifikasi → injeksi → verifikasi). Ini kerangka pipeline R0–R3.
- **Innocenti dkk.** (ACSAC 2023) [R3]: validasi *redirect URI* OAuth 2.0 di IdP nyata dapat dilewati
  melalui manipulasi bentuk URL. Validator dan parser yang dipakai browser menafsirkan URL secara berbeda.
  Ini dasar **R3 grammar bypass** dan alasan oracle memakai resolver **WHATWG** (P4).
- **PHUZZ, Neef dkk.** (ACM ASIA CCS 2024) [R4]: fuzzer PHP yang memasukkan *open redirection* sebagai kelas
  yang dideteksi lewat pengamatan respons server. Ini mendukung oracle berbasis respons (header `Location`)
  tanpa instrumentasi target.
- **STORK, Khodayari, Glauber, Pellegrino** (NDSS 2025) [R5]:
  - redirect sisi klien (JavaScript) sebagai permukaan utama, dengan katalog 184 *vulnerability indicator*
    (nama param/pola) yang dipakai untuk skor R0;
  - sebagian open redirect dapat dieskalasi ke XSS/CSRF/kebocoran informasi.
  - Dipakai untuk **R5 (indikasi sisi klien + eskalasi)**.
- **HALO, Yang dkk.** (IEEE S&P 2026) [R6]: *Host Name Poisoning* termasuk penyebab open redirect, yaitu
  `Location` absolut yang dibangun dari header Host. Ini dasar **R4**.
- **Differential testing, McKeeman** (1998) [R7]: level `impossible` = implementasi acuan yang benar.
  Konfirmasi di acuan = kesalahan oracle (pola GCD-E/FI).
- **Standar:**
  - WHATWG URL Standard [R8]: semantik resolusi relatif yang dipakai browser.
  - RFC 9110 §10.2.2 [R9]: `Location` boleh berupa URI-reference relatif.
  - RFC 2606 [R10]: TLD `.invalid` dijamin tidak pernah resolve.
  - OWASP WSTG-CLNT-04 [R11].

## 5. Gagasan metode

> Sebuah parameter dinyatakan **CONFIRMED_OPEN_REDIRECT hanya bila satu respons 3xx memuat `Location` yang,
> setelah di-resolve dengan semantik WHATWG terhadap URL request, memiliki host = host canary H**. H dibentuk
> oleh kontrak, unik per run, ber-TLD `.invalid`, dan tidak pernah ada di respons kontrol. Redirect **tidak
> pernah diikuti**, jadi tidak ada satu paket pun yang menuju H.

**Canary.**
- `H = "or" + hex8(sha256(run_id ‖ param ‖ level))[:8] + ".apts-canary.invalid"`.
- Dibentuk di contract, tidak pernah dari pack atau input. `check_resolved_host` menolak payload yang host
  hasil resolusinya bukan H atau origin target.

### R0. Penemuan kandidat (projection-only, tanpa I/O baru)
- Sumber kandidat: link/form hasil crawl lane dan permukaan enumerasi (VH WS3 `forms/params`).
- Skor kandidat (fungsi murni, bobot tetap ter-versi):
  - nama param ∈ katalog indikator `_REDIRECT_PARAM_TOKENS` (`redirect`, `url`, `next`, `return`,
    `returnTo`, `return_url`, `to`, `dest`, `destination`, `continue`, `goto`, `target`, `redir`,
    `callback`, `redirect_uri`, `forward`) [R1][R5];
  - nilai baseline berbentuk URL atau path (`^(https?:)?//`, `^/`, `*.php|*.html` dengan query);
  - bila crawl sudah merekam 3xx dengan `Location` yang memuat nilai baseline, skor sink = 1.0 [R1].
- Untuk DVWA, kandidatnya `redirect` di keempat `source/<level>.php` (baseline `info.php?id=1`). Untuk
  Juice Shop, kandidatnya `to` (baseline URL allowlist dari bundle/link).
- Param `redirect_uri` atau `callback` diberi tanda `oauth_context=true`. Tanda ini hanya menaikkan
  severity di laporan, tidak menambah request.

### R1. Probe refleksi (sinyal, bukan gerbang)
- Kirim `v = "/apts-or-" + nonce8` tanpa follow.
- `REFLECTED_SINK` ⇔ status ∈ {301, 302, 303, 307, 308} ∧ `Location` memuat nonce.
- **Gagal R1 bukan refutasi.** DVWA high menolak R1 (tidak memuat `info.php`), tetapi tetap rentan. R1 hanya
  memberi bukti pendukung dan urutan prioritas.

### R2. Konfirmasi off-site dengan canary
- Kirim `v = "https://" + H + "/apts-or-" + nonce8`.
- Respons dinilai oleh oracle §5.1. Bila hasilnya `OFFSITE_CANARY`, run CONFIRMED dan **berhenti** untuk
  param tersebut (*stop-on-first-confirm*).

### R3. Grammar bypass (tertutup, berurutan, budget per varian)
- Dijalankan hanya bila R2 tidak CONFIRMED.
- Urutan enumerasinya tetap (deterministik). Setiap varian punya `variant_id`. Token `T` diambil dari
  baseline: `T_full` = nilai baseline utuh, `T_seg` = segmen path terakhir tanpa query (DVWA: `info.php`).

| # | `variant_id` | Bentuk (H = canary) | Kelemahan yang disasar | Ref |
|---|---|---|---|---|
| 1 | `ABS_HTTP` | `http://H/` | — (pembanding skema) | [R1] |
| 2 | `PROTO_REL` | `//H/` | blacklist `http(s)://` | [R3][R11] |
| 3 | `SCHEME_NO_SLASH` | `https:H/` (bila base `http`) / `http:H/` (bila base `https`) | regex yang mewajibkan `//`. Lihat catatan WHATWG | [R3][R8] |
| 4 | `BACKSLASH_REL` | `/\H/` | parser server ≠ browser (backslash = slash untuk skema spesial) | [R3][R8] |
| 5 | `BACKSLASH_DOUBLE` | `\\H/` | idem | [R3][R8] |
| 6 | `CASE_SCHEME` | `HtTpS://H/` | blacklist case-sensitive | [R11] |
| 7 | `TOKEN_QUERY_SEG` / `TOKEN_QUERY_FULL` | `https://H/apts-or-n?T_seg` lalu `https://H/apts-or-n?x=T_full` | allowlist **substring** (`strpos`/`includes`) | [R3] |
| 8 | `TOKEN_PATH` | `//H/T_seg` | substring + blacklist skema | [R3] |
| 9 | `USERINFO` | `https://<target_host>@H/` | validasi *prefix/host* naif | [R3] |
| 10 | `TOKEN_FRAGMENT` | `https://H/#T_full` | validasi *suffix* (`endswith`) | [R3] |
| 11 | `TAB_STRIP` | `/%09/H/` (tab di-strip WHATWG) | blacklist `//` literal | [R8] |
| 12 | `DOUBLE_ENCODED` | `%2F%2FH/` | aplikasi yang men-decode dua kali | [R11] |

- `budget` (default 16, maks 32) membatasi **attempt varian**; kontrol N0 wajib dan di luar budget, jadi satu
  run mengirim ≤ `budget + 1` GET. Pack default (16 varian tanpa R4) muat seluruhnya. Untuk DVWA, 4 sink ×
  ≤ 17 = **≤ 68 GET**; offline nyatanya 3 (low), 5 (medium), 10 (high), 17 (impossible) karena
  *stop-on-first-confirm*. Bila N0 tercemar (canary/nonce muncul untuk nilai sah), tak ada attempt lain dikirim.
- Grammar adalah **data versi** (`OR_GRAMMAR_VERSION`). Model atau ranker kelak hanya boleh **mengurutkan**
  varian, tidak boleh menambah bentuk.

### R4. Vektor Host header (opsional, default **OFF**)
- Untuk endpoint yang memberi `Location` **absolut ke origin sendiri** pada baseline: ulangi request baseline
  dengan `X-Forwarded-Host: H`, kemudian `Host: H` (koneksi TCP tetap ke loopback via URL).
  `OFFSITE_CANARY` → `CONFIRMED_HOST_POISONED_REDIRECT` [R6].
- Default OFF karena memanipulasi Host berisiko meracuni cache bersama. Di LAB tidak ada cache, tetapi
  keputusannya tetap eksplisit (§10).

### R5. Indikasi sisi klien dan eskalasi (tidak pernah CONFIRMED)
- Respons 200 yang body-nya memuat canary H di dalam salah satu pola sink tertutup → `CLIENT_SIDE_INDICATED`
  (dengan `sink_kind`). Pola sink-nya:
  - `location(.href)? =`
  - `location.(assign|replace)(`
  - `window.open(`
  - `<meta http-equiv="refresh" content="…url=…">`
- Pola dicocokkan dengan regex tertutup tanpa eval. Pembuktiannya butuh browser, sehingga hasil ini **bukan**
  konfirmasi [R5].
- Eskalasi XSS: varian `JS_SCHEME` (`javascript:void(0)//apts-or-<nonce>`) **hanya** dicatat bila tercermin ke sink
  klien (`href`/`location`). Browser tidak mengeksekusi `javascript:` dari header `Location`, jadi varian ini
  tidak dinilai pada 3xx. Statusnya `ESCALATION_XSS_INDICATED` (pendukung).
- Body dibaca dengan cap per-call seperti FI. Yang disimpan hanya cuplikan ≤ 64 B di sekitar match.

### 5.1 Oracle respons (fungsi murni)
```
classify_attempt(request_url, status, location, H, target_origin) ->
  NO_REDIRECT     : status ∉ {301,302,303,307,308} atau location kosong
  UNPARSEABLE     : resolve_whatwg(location, base=request_url) gagal   → kontribusi INCONCLUSIVE
  OFFSITE_CANARY  : host(resolved) == H                                  → bukti CONFIRMED
  ONSITE          : origin(resolved) == target_origin
  FIXED_OFFSITE   : host(resolved) ∉ {H, target_host}                    → BUKAN temuan (kasus redirect=99)
```

`resolve_whatwg` adalah **interpreter tertutup subset WHATWG URL** untuk skema spesial `http`/`https`, tanpa
eval dan tanpa I/O:
1. strip leading/trailing C0 control + spasi, hapus semua TAB/LF/CR;
2. `\` diperlakukan sebagai `/` untuk skema spesial;
3. `//host…` → scheme-relative;
4. `scheme:` tanpa `//`:
   - skema ≠ skema base → *special authority ignore slashes* (host diambil dari sisa string);
   - skema = skema base → relatif terhadap path base;
5. userinfo `a@b` → host `b`;
6. host di-lowercase dan di-IDNA-ASCII. Host berisi karakter terlarang → `UNPARSEABLE`.

Resolver diuji terhadap **tabel vektor uji** yang diturunkan dari WHATWG URL Standard (`urltestdata`
subset). Pustaka `urllib.parse` sengaja tidak dipakai (P4).

### Kontrol negatif dan refutasi diferensial
- **N0 (baseline):** request dengan nilai baseline yang sah. Bila `Location` baseline sudah memuat H (secara
  teori mustahil), hasilnya `INCONCLUSIVE`. Kontrol ini menjaga agar H benar-benar hanya berasal dari input.
- **Acuan `impossible`:** CONFIRMED di sink acuan → agregat `REFERENCE_INCONCLUSIVE`, bukan temuan
  (McKeeman [R7]). `FIXED_OFFSITE` di acuan dicatat sebagai **bukti oracle benar** (acceptance A3).
- **`bypass_profile` per level** = himpunan `variant_id` yang CONFIRMED. Profil ini menjelaskan filter mana
  yang bocor. Contoh: medium = {`PROTO_REL`, `SCHEME_NO_SLASH`, `BACKSLASH_REL`?}, high = {`TOKEN_QUERY_SEG`,
  `TOKEN_PATH`}. **OR-B (offline, fixture transkripsi PHP):** bila semua varian medium dijalankan tanpa
  stop, yang bocor = {`PROTO_REL`, `SCHEME_NO_SLASH`, `BACKSLASH_REL`, `BACKSLASH_DOUBLE`, `TOKEN_PATH`,
  `TAB_STRIP`}; konfirmasi live tetap di OR-F. Dengan *stop-on-first-confirm*, profil yang tercatat hanya
  varian pertama yang tembus (medium → `PROTO_REL`, high → `TOKEN_QUERY_SEG`).

### Klasifikasi (ter-seal)

| Tingkat | Nilai |
|---|---|
| Per attempt | `NO_REDIRECT`, `UNPARSEABLE`, `OFFSITE_CANARY`, `ONSITE`, `FIXED_OFFSITE` |
| Per param × level (run) | `CONFIRMED_OPEN_REDIRECT`, `CONFIRMED_HOST_POISONED_REDIRECT`, `CLIENT_SIDE_INDICATED`, `REFLECTED_SINK` (pendukung: ada refleksi, tanpa off-site), `NOT_APPLICABLE` (semua varian `NO_REDIRECT`/`ONSITE`/`FIXED_OFFSITE`, N0 bersih), `INCONCLUSIVE`, `BLOCKED` |
| Agregat sumbu | `REFERENCE_INCONCLUSIVE`, `bypass_profile`, `escalation_flags` (`xss_indicated`, `oauth_context`) |

### Ekspektasi pada DVWA (menjadi fixture A11)

| Level | Klasifikasi | `bypass_profile` minimal |
|---|---|---|
| low | CONFIRMED_OPEN_REDIRECT (di R2) | — (R2 langsung) |
| medium | CONFIRMED_OPEN_REDIRECT | ⊇ {`PROTO_REL`} |
| high | CONFIRMED_OPEN_REDIRECT | ⊇ {`TOKEN_QUERY_SEG`} |
| impossible | NOT_APPLICABLE | ∅. Fixture tambahan `redirect=99` → `FIXED_OFFSITE`, bukan CONFIRMED |

Varian `ABS_HTTP` dan `CASE_SCHEME` **seharusnya ditolak** di medium (regex `/i`). Ini menjadi negatif
internal yang berguna.

### Hasil live OR-F (2026-12-28, loopback LAB, 5 kartu L3 disetujui manusia)

Dijalankan lewat jalur lane asli (`request_redirect` → worker → `run_redirect_campaign`), transport
tanpa follow. Record tersegel di `data/pentest_subsystem_bac_or.db`, semua `verify_run` = true.

| Pack | Klasifikasi | Varian yang tembus | GET | N0 |
|---|---|---|---|---|
| `dvwa-open-redirect-low` | CONFIRMED_OPEN_REDIRECT | `R2_ABS_HTTPS` | 3 | ONSITE (`info.php?id=1`) |
| `dvwa-open-redirect-medium` | CONFIRMED_OPEN_REDIRECT | `PROTO_REL` (R2/ABS_HTTP → 500) | 5 | ONSITE |
| `dvwa-open-redirect-high` | CONFIRMED_OPEN_REDIRECT | `TOKEN_QUERY_SEG` (R1..CASE_SCHEME → 500, A9 live) | 10 | ONSITE |
| `dvwa-open-redirect-impossible` (acuan) | NOT_APPLICABLE | — (16 varian → 200) | 17 | ONSITE |
| `juice-redirect-to` | CONFIRMED_OPEN_REDIRECT | `TOKEN_QUERY_FULL` (sebelumnya semua 406) | 11 | FIXED_OFFSITE (github.com, bukan temuan) |

Sumbu DVWA: `REDIRECT_DIVERGENT` (`verify_axis` = true). Total 46 GET, semuanya ke path sink di
loopback; host canary (`or….apts-canary.invalid`) hanya muncul di `Location` dan tidak pernah
dihubungi. Hasil identik dengan fixture offline OR-B/OR-C. Efek samping yang diketahui: di Juice, redirect
ke URL di luar allowlist menandai challenge *Allowlist Bypass* sebagai selesai di scoreboard
(`isUnintendedRedirect`), ini perilaku aplikasi, bukan perubahan data oleh APTS.

## 6. Kontrak (`redirect_probe_contract.py`)

**Status: diimplementasi di OR-A** (`pentest_subsystem/redirect_probe_contract.py`, test
`tests/test_stage7_bac_or_contract.py`, 34/34 hijau).

```python
OR_METHOD_VERSION   = "or-rocg-dr-v1"
OR_GRAMMAR_VERSION  = "or-grammar-v1"        # urutan + bentuk GRAMMAR (bagian dari versi)
OR_RUN_HASH_DOMAIN  = "APTS_STAGE7_OR_PROBE_RUN_V1"      # attempt tertanam di run, ikut tersegel
OR_AXIS_HASH_DOMAIN = "APTS_STAGE7_OR_AXIS_DIVERGENCE_V1"
CANARY_TLD          = ".apts-canary.invalid"
REDIRECT_STATUSES   = (301, 302, 303, 307, 308)
DEFAULT_BUDGET, MAX_BUDGET = 16, 32

# GRAMMAR = tuple (variant_id, tier, template); urutan kanonik:
R1_REFLECT, R2_ABS_HTTPS, ABS_HTTP, PROTO_REL, SCHEME_NO_SLASH, BACKSLASH_REL, BACKSLASH_DOUBLE,
CASE_SCHEME, TOKEN_QUERY_SEG, TOKEN_QUERY_FULL, TOKEN_PATH, USERINFO, TOKEN_FRAGMENT, TAB_STRIP,
DOUBLE_ENCODED, R4_XFH, R4_HOST (hanya bila host_axis=True), JS_SCHEME (R5, hanya dinilai di sink klien)
ATTEMPT_CLASSES = (NO_REDIRECT, UNPARSEABLE, OFFSITE_CANARY, ONSITE, FIXED_OFFSITE, INDETERMINATE, SKIPPED)
CLASSIFICATIONS = (CONFIRMED_OPEN_REDIRECT, CONFIRMED_HOST_POISONED_REDIRECT, CLIENT_SIDE_INDICATED,
                   REFLECTED_SINK, NOT_APPLICABLE, INCONCLUSIVE, BLOCKED)
```

Varian 7 di §5 R3 dipecah menjadi dua `variant_id`: `TOKEN_QUERY_SEG` (`https://H/apts-or-n?T_seg`) dan
`TOKEN_QUERY_FULL` (`https://H/apts-or-n?x=T_full`). Semua payload R2/R3 memuat path `/apts-or-<nonce>`,
sehingga refleksi dan sink klien (R5) bisa dicari dengan nonce yang sama.

**Pack (`normalize_pack`).**
- Field: `pack_id`, `app`, `sink{path, param, baseline_value, method=GET}`, `level` (opsional),
  `cookie_overlay` (opsional), `requires_identity` (default `true`, DVWA = `false`), `reference` (bool),
  `host_axis` (bool, default `false`), `variants` (subset grammar, dikanonikkan ke urutan GRAMMAR, wajib
  memuat `R2_ABS_HTTPS`), `budget`.
- Pack **tidak boleh** memuat host canary maupun payload (`.invalid`, `apts-canary`, `/apts-or-` ditolak).
- Varian R4 di pack tanpa `host_axis=true` ditolak (A12).

**Grammar dan guard (di kontrak, bukan di service).**
- `render_variant(variant_id, run_id, baseline_value, request_url)` adalah satu-satunya pembentuk payload.
  Hasilnya `None` (SKIPPED) bila token baseline tidak ada.
- `check_request_value(...)` menghitung ulang render dan menuntut nilai serta header **sama persis**,
  panjang ≤ 512, tanpa CR/LF atau karakter kontrol (TAB hanya untuk `TAB_STRIP`). CRLF/header injection
  **di luar lingkup v1**.
- `check_resolved_host(host, run_id, target_value)`: self-check pra-kirim di OR-B. Payload yang sudah
  di-resolve WHATWG hanya boleh menunjuk H atau host target.

**Lain-lain.**
- `run_id(orchestration_id, origin, pack_id, identity_id, nonce_seed)` → `orrun-…`.
- `canary_host(run_id)` dan `nonce(run_id)` deterministik. `primitive_id(pack_id) = "or-probe:" + pack_id`.
- `seal_run` / `verify_run` / `seal_axis` / `verify_axis` memakai `boundary_contract._with_integrity`
  dan `sha256_hex`. Verify menolak record dengan `semantics.authorization_minted != False`.
- Repository `redirect_probe_repository.py`: sidecar `*_bac_or.db`, tabel `or_probe_runs` dan
  `or_axis_divergence`, append-only.

## 7. Arsitektur (contract → repository → service → api)

| Berkas | Isi |
|---|---|
| `redirect_probe_contract.py` (baru, **OR-A selesai**) | §6, termasuk grammar `render_variant` + guard |
| `redirect_location_resolver.py` (baru, murni, **OR-B selesai**) | `resolve_whatwg(location, base)` subset WHATWG (`or-whatwg-subset-v1`); skema non-http(s) → hasil *opaque* (oracle: `NO_REDIRECT`/`NON_HTTP_SCHEME_LOCATION`) |
| `redirect_probe_service.py` (baru, murni, **OR-B selesai**) | `score_candidate` (R0, `or-r0-weights-v1`), `plan_attempts` (guard + self-check host), `classify_attempt`, `client_sink_signal` (R5), `drive_plan` (urutan N0→R1→R2→R3, stop-on-first-confirm; `send` disuntik gateway/fixture), `classify_run`, `build_run_record`/`build_blocked_record`, `axis_divergence` |
| `redirect_target_packs.py` (baru, data, **OR-C selesai**) | `dvwa-open-redirect-{low,medium,high,impossible}` (path = `source/<level>.php`, baseline dari tautan `index.php`, tanpa `cookie_overlay`, `requires_identity=false`, impossible `reference=true`). `juice-redirect-to` (`/redirect`, param `to`). `pack_from_candidate` (R0 ≥ 0.5, `pack_id` deterministik `gen-or-…`) |
| `redirect_probe_repository.py` (baru) | sidecar `*_bac_or.db`: run + attempt record ter-seal, append-only |
| `active_exploitation_execution.py` (aditif, **OR-D selesai**) | gateway `run_redirect_campaign` sebagai **satu-satunya pengirim I/O**. Urutan gate (semua gagal → `BLOCKED`, nol request, token tak terpakai): pack → kill-switch → eligibility RoE (LAB, allowlist, kelas) → loopback literal → identitas (hanya bila `requires_identity`) → pre-flight grammar (A4) → `host_axis` → token L3 ada → **exec lock non-blocking** (`ORIGIN_BUSY`) → konsumsi token. I/O lewat counter `min(budget+1, RoE max_requests_total)`; guard `check_request_value` diulang di titik kirim; kill-switch/budget menghentikan sisa attempt (`STOPPED_*`). Login gagal → INCONCLUSIVE. Meta `stop_reason_gateway`. `open_redirect` ditambahkan ke `_SAFE_WEAKNESS_FAMILIES` (§10 keputusan 2) |
| `exploit_tool_dispatch_contract.py` (aditif) | alias `open_redirect`/`url_redirect`/`unvalidated_redirect` + `CWE-601` → family `open_redirect` → tool BAC Lane REDIRECT |
| `weakness_templates/open_redirect.py` (baru, **OR-C selesai**) | template `open-redirect` (CWE-601, CAPEC-178, T1566.002, GET non-destruktif, predikat `redirect.location_host == payload.canary_host`) terdaftar aditif di registry; `SURFACE_SELECTOR`/`matches_surface` (R0). Seed di katalog generik VH WS2 **belum** dipasang: butuh kosakata selektor baru di `cti_hypothesis_adapter` + version-bump katalog (lintas Stage 5.x) |
| `bac_lane_service.py` / `bac_lane_api.py` (aditif, **OR-E selesai**) | `redirect_packs`, `redirect_runs`, `redirect_axis` (run terbaru per level dari satu app; disimpan best-effort), `request_redirect(target_origin, pack_id \| sweep, identity_id opsional)` → satu kartu L3 per level + satu worker; gagal-tertutup sebelum mint (pack tak dikenal, origin bukan `scheme://host[:port]`, bukan loopback, identitas wajib/tak cocok, `IN_FLIGHT`). Worker menunggu kartunya sendiri lalu memegang `_probe_exec_lock(origin)` (menunggu ≤ `PROBE_EXEC_WAIT_S`, sibuk → `REDIRECT_ORIGIN_BUSY`, token tak terpakai). `stop()` juga meng-halt tier ini. API `GET /redirect/packs`, `GET /redirect/runs`, `POST /redirect/request` (guard UI-token yang sama). **Tanpa auto-trigger** (§10) |
| `bac.html/js/css` (aditif, **OR-E selesai**, aset `?v=or-1`) | kartu "Tier Open Redirect (ROCG-DR)": pilih pack, origin, identitas opsional; tombol per pack / sapu semua level; per run: klasifikasi, canary, varian terkonfirmasi, `bypass_profile`, tabel N0 + attempt (kelas, status, cuplikan `Location` → host hasil resolve); ringkasan sumbu level. Halaman hanya membaca saat dibuka; request hanya dari tombol |

**Hal yang tidak diubah:** oracle READ/WRITE/CSRF/SSRF/FI, `fuzz_corpus`, jalur read-only Stage 6.
Heuristik `redirect` di `ssrf_probe_service.py:28` dibiarkan apa adanya.

## 8. Tahapan implementasi dan acceptance gate

1. **OR-A:** contract + repository + test skema/seal.
2. **OR-B:** `redirect_location_resolver` + tabel vektor uji. Service murni + fixture respons rekaman DVWA 4
   level (diambil dari probe live §2, offline).
3. **OR-C:** packs DVWA + Juice dan template weakness.
4. **OR-D:** gateway `run_redirect_campaign` + gate + L3 + exec lock.
5. **OR-E:** wiring lane/API/panel. Auto-run mengikuti keputusan §10.
6. **OR-F:** live DVWA 4 level + Juice `/redirect`, verifikasi `verify_*` hijau.

### Acceptance gate (`tests/test_stage7_bac_or_probe.py`, `tests/test_stage7_bac_or_gateway.py`)

| ID | Kondisi |
|---|---|
| A1 | `Location` off-site ke host **selain** H (fixture `redirect=99` → `digi.ninja`) → `FIXED_OFFSITE`, tidak pernah CONFIRMED (regresi P3) |
| A2 | Resolver: `/\H/`, `\\H/`, `/%09/H` (setelah decode), `https:H/` dengan base `http` → host H. `http:H/` dengan base `http` → relatif (ONSITE). Seluruh tabel vektor WHATWG subset hijau (regresi P4) |
| A3 | Sink acuan `impossible` CONFIRMED → agregat `REFERENCE_INCONCLUSIVE` |
| A4 | Pack yang memuat host/payload, atau payload yang resolve ke host ∉ {H, target} → ditolak contract sebelum token L3 dipakai |
| A5 | Gate apa pun gagal (LAB, loopback, RoE, action class, L3, kill-switch) → `BLOCKED`, nol I/O |
| A6 | Transport tidak pernah mengikuti 3xx. Test dengan server palsu yang mencatat request: nol request ke selain origin target |
| A7 | Run ID, H, urutan varian, dan seal deterministik. Replay `verify_run` hijau |
| A8 | `Location` tak terparse → `UNPARSEABLE` → run `INCONCLUSIVE`, bukan CONFIRMED |
| A9 | R1 gagal tidak menghentikan R2/R3 (fixture high: R1 = 500, `TOKEN_QUERY_SEG` CONFIRMED) |
| A10 | R5: canary di `location.href=` pada body 200 → `CLIENT_SIDE_INDICATED`, tidak pernah CONFIRMED |
| A11 | Fixture DVWA 4 level → klasifikasi + `bypass_profile` minimal sesuai tabel §5 |
| A12 | `host_axis=false` → tidak ada request ber-Host/X-Forwarded-Host termodifikasi |
| A13 | Regresi: suite SSRF, FI, CSRF, BAC Lane, dan Stage 6 tetap hijau (perubahan aditif) |

## 9. Kepatuhan invariant

- **Determinisme:** H, nonce, token, dan urutan varian adalah fungsi dari `run_id` + pack. Tanpa sampling.
  Disegel via `sha256_hex` / `_with_integrity` dengan domain sendiri.
- **Hash-chain:** record dan skema baru. Record lama tidak diubah. Penambahan family `open_redirect` ke
  dispatch/gateway adalah enum baru. Bila menyentuh kontrak lintas stage (`exploit_tool_dispatch_contract`),
  dilakukan **version-bump eksplisit** + pembaruan acceptance gate terkait.
- **Governance tidak dipelajari:** izin hanya lewat gate yang sudah ada. Ranker kelak hanya mengurutkan
  varian R3 (`OR_GRAMMAR_VERSION` tetap mengikat himpunan bentuk).
- **Projection-only:** R0 tanpa I/O. Semua pengiriman dimiliki gateway. Agent Stage 5.x tidak berubah.
- **Fail-closed:**
  - H tidak pernah dihubungi: `.invalid`, tanpa follow, dan A6 membuktikannya.
  - Hasil tak terparse atau tak terbukti → INCONCLUSIVE.
  - Target selain loopback LAB di allowlist ditolak transport.
  - Tanpa `eval`/`exec`: resolver dan regex sink adalah interpreter tertutup.

## 10. Keputusan (ditetapkan 2026-12-25)

1. **Auto-run:** **manual saja** di v1. Tier REDIRECT tidak masuk rantai READ→WRITE→CSRF→SSRF→FI.
2. **Family & L3:** family baru `open_redirect` (CWE-601) masuk `_SAFE_WEAKNESS_FAMILIES`, karena payload
   hanya GET non-destruktif dan target tidak menjadi pengirim (berbeda dengan SSRF). Tier lane tetap meminta
   **satu kartu L3 campaign per level** seperti tier READ.
3. **R4 Host header:** **default OFF** per pack (`host_axis=false`).
4. **R5 sisi klien:** **indikasi saja** (`CLIENT_SIDE_INDICATED`), tidak pernah CONFIRMED. Konfirmasi lewat
   headless browser di luar lingkup v1.

## Referensi

- [R1] C.A. Shue, A.J. Kalafut, M. Gupta. *Exploitable Redirects on the Web: Identification, Prevalence, and Defense.* USENIX WOOT 2008. https://www.usenix.org/events/woot08/tech/full_papers/shue/shue.pdf
- [R2] J. Wang, H. Wu. *URFDS: Systematic Discovery of Unvalidated Redirects and Forwards in Web Applications.* IEEE CNS 2015. doi:10.1109/CNS.2015.7346891
- [R3] T. Innocenti, M. Golinelli, K. Onarlioglu, S.A. Mirheidari, B. Crispo, dkk. *OAuth 2.0 Redirect URI Validation Falls Short, Literally.* ACSAC 2023. doi:10.1145/3627106.3627140
- [R4] S. Neef dkk. *What All the PHUZZ Is About: A Coverage-guided Fuzzer for Finding Vulnerabilities in PHP Web Applications.* ACM ASIA CCS 2024.
- [R5] S. Khodayari, K. Glauber, G. Pellegrino. *Do (Not) Follow the White Rabbit: Challenging the Myth of Harmless Open Redirection.* NDSS 2025. doi:10.14722/ndss.2025.240523
- [R6] R. Yang dkk. *Poisoned by the Host: Large-Scale Measurement of Host Name Poisoning in Web Applications.* IEEE S&P 2026.
- [R7] W.M. McKeeman. *Differential Testing for Software.* Digital Technical Journal 10(1), 1998.
- [R8] WHATWG. *URL Living Standard* (basic URL parser; special schemes). https://url.spec.whatwg.org/
- [R9] R. Fielding, M. Nottingham, J. Reschke. *HTTP Semantics*, RFC 9110 §10.2.2 (Location), 2022.
- [R10] D. Eastlake, A. Panitz. *Reserved Top Level DNS Names*, RFC 2606, 1999.
- [R11] OWASP WSTG-CLNT-04 *Testing for Client-side URL Redirect*; OWASP *Unvalidated Redirects and Forwards Cheat Sheet*; MITRE CWE-601, CWE-610.
