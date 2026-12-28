# Rancangan — BAC Lane Target-Agnostic (Surface-Derived Pack Synthesis, SDPS)

Status: **DISETUJUI** 2026-12-28 (D1 auto + batas per tier, D2 credential dikecualikan, D3 urutan §7).
Progres: **SDPS-0 selesai** (crawler `follow_redirects`, aktif di kampanye READ lane; test
`test_stage7_bac_sdps0_follow_redirect.py`; suite BAC 735 hijau; belum validasi live, belum commit).
**SDPS-1 selesai** (kerangka murni, belum di-wire runtime): `bac_surface_synthesis_contract.py`
(skema `apts-bac-surface-view-v1` + `apts-bac-surface-synthesis-v1`, cap D1, eksklusi D2,
`gen-<tier>-<12hex>`) dan `bac_surface_pack_synthesis.py` (`build_surface_view`, `synthesize`,
`replay`, `packs_for_tier`; registry default kosong). Gate `STAGE_7_BAC_SDPS_1_ACCEPTANCE`
(`test_stage7_bac_sdps1_synthesis_skeleton.py`, 22); suite BAC 757 hijau. Catatan: record crawl
ter-seal tidak memuat nama field form, jadi surface view dibangun dari `CrawlResult` in-memory
saat kampanye READ dan disegel sendiri (persistensi + wiring = SDPS-2).
**SDPS-2 selesai**: `synth_or` (skor R0 dari `redirect_probe_service.score_candidate`, min 0.5;
`requires_identity` = public tak mencapai sink) + `synth_fi` (nama include-like / baseline
file-like, skor 50/40/10, min 50; param redirect diserahkan ke gen-or; kanari OS + self-source +
`/robots.txt` hanya bila ter-crawl) aktif; `SYNTHESIZER_VERSION` → `sdps-v2`.
Persistensi: `bac_surface_synthesis_repository.py` (sidecar `*_bac_sdps.db`, append-only, synthesis
wajib terikat view tersimpan). Wiring: gateway `run_authz_matrix_campaign(surface_sink=)` (view
dari `CrawlResult` in-memory, kegagalan sink tak memengaruhi run); lane READ memakai
`_sdps_sink` → simpan view + synthesis. `fi_auto_plan` / `request_fi(sweep|pack_id)` /
`request_redirect(sweep|pack_id)` memakai pack sintetis HANYA bila preset tidak berlaku (DVWA/Juice
byte-identik); FI auto (rantai terakhir) kini bisa jalan di target tanpa preset; OR tetap manual
(keputusan §10). Gate `STAGE_7_BAC_SDPS_2_ACCEPTANCE` (`test_stage7_bac_sdps2_or_fi.py`, 15);
suite BAC 772 hijau. Belum: daftar pack sintetis di panel (`fi_packs()`/`redirect_packs()` belum
per-oid → SDPS-5), validasi live DVNA, commit.
**SDPS-3 selesai**: `synth_csrf` + `synth_ssrf` aktif (`SYNTHESIZER_VERSION` → `sdps-v3`). Aturan
bersama (fail-closed): form POST dari principal terotentikasi, tanpa query, bukan aksi destruktif/
logout, dan **tepat satu field editable yang ter-prefill** di halaman form (state teramati; engine
CSRF/SSRF hanya mengirim field nilai + hidden/submit, jadi form multi-field bisa terhapus → tidak
disintesis). CSRF: oracle FORM_FIELD; form ber-token = kontrol negatif (`token_field_regex`, skor
rendah); D2 membuang form yang memuat field credential. SSRF: field ber-nama URL, form ber-token
dilewati, oracle OOB canary loopback (CONFIRMED hanya dari callback); pack ter-seal = callback
native, varian Docker = proyeksi deterministik `<id>-docker` (pola preset Juice).
Perubahan pendukung: crawler mencatat `form_page`/`prefilled_fields`/`nonvalue_fields` (nama saja,
in-memory; crawl record ter-seal tak berubah); surface view → **v2**; kontrak SSRF menerima probe
`FORM_FIELD` (pack **v2** hanya untuk probe itu; pack HTML_ATTR/Juice tetap v1 byte-identik);
`ssrf_probe_service.state_value` + gateway `run_ssrf_campaign` membaca state lewat dispatch itu.
Wiring: `csrf_auto_plan`/`ssrf_auto_plan`/`request_csrf`/`request_ssrf` memakai pack sintetis hanya
tanpa preset. Gate `STAGE_7_BAC_SDPS_3_ACCEPTANCE` (`test_stage7_bac_sdps3_csrf_ssrf.py`, 15, termasuk
e2e gateway SSRF sintetis CONFIRMED + restore); suite Stage-7 BAC+SSRF+CSRF 789 hijau.
Catatan terbuka: RFI pada FI sintetis masih callback 127.0.0.1 (target Docker → INCONCLUSIVE);
SSRF dari endpoint JSON (JS) belum (kontrak SSRF hanya form-urlencoded).

**SDPS-4 selesai**: `synth_write` aktif (`SYNTHESIZER_VERSION` → `sdps-v4`; semua tier kini
bersintesis). Sumber WRITE sintetis = form POST HTML terotentikasi dengan TEPAT SATU field
id-like (`id`/`*_id`/`*Id`, hidden ataupun visible) + 1..8 field nilai ter-prefill non-rahasia,
preset baru `surface_form_write`. Observe lewat halaman form itu sendiri
(`observe_format=html_form`): gateway `_authz_observe` membaca NILAI field dari HTML (bukan body
JSON); pack JSON/HTML_ATTR lama tak berubah. Model owner: `owner_ref_page` membuat tiap principal
membaca id objeknya SENDIRI dari halaman form (live, GET, sebagai principal itu) di
`_derive_owner_ctx_live` → principal lain menulis id itu, sehingga tulisan lintas-pemilik selalu
menargetkan objek si pengamat dan observe html_form selalu reversibel (COMPENSATE terverifikasi
ke `{prev_<f>}`, gateway isi field nilai dengan canary GCD-F). D2 membuang form ber-field
credential; aksi destruktif / dua id / public-only / tanpa-prefill dilewati. Gate tetap: ARMED +
L3 per-aksi + rollback terverifikasi; auto-write server-side TETAP tergating per-app (tak ada
tulisan lintas-pemilik tanpa pengawasan untuk app tak dikenal). **GCD tanpa axis** sudah berjalan:
app tak dikenal menempuh campaign biasa dengan `gcd_oracle` (V1..V5 + redirect_consistent), sweep
axis hanya untuk preset dikenal (DVWA); laporan GCD terbentuk dengan sweeps kosong + canary-write
sintetis. Gate `STAGE_7_BAC_SDPS_4_ACCEPTANCE` (`test_stage7_bac_sdps4_write_gcd.py`, 10, termasuk
e2e gateway form-write lintas-pemilik CONFIRMED + kedua baris dipulihkan); suite Stage-7 799 hijau.
Catatan terbuka SDPS-4: WRITE dari endpoint JSON JS (`seed_from_script_endpoints`) masih dorman
(butuh field respons GET live + victim_ref); synthesizer WRITE hanya menyintesis dari form HTML.

**SDPS-5 selesai**: panel daftar pack sintetis per-oid + verifier. `bac_lane_service.
synthesized_overview(service, oid)` = proyeksi READ-ONLY synthesis ter-seal terbaru: `verify`
(segel + rantai-hash ke surface view via `verify_synthesis(rec, view)`) + `replay` (sintesis ulang
identik), per-tier {cap, packs[id/score/reason/pack_source], dropped} + counts + total. Fail-closed:
tanpa synthesis → `available=False`; record di-tamper → `repo.latest` menolak (re-verify) →
`available=False` (tak pernah menyajikan pack tak terverifikasi). Route panel read-only
`GET /sdps/packs?orchestration_id=…` (terdaftar di `_GET_PATHS`, bukan POST) memanggil overview itu;
UI `pentest_web/bac.{html,js}` menambah kartu "Pack sintetis dari permukaan (SDPS)" yang dimuat di
`refresh()` (GET-only, tak memicu aksi). Gate `STAGE_7_BAC_SDPS_5_ACCEPTANCE`
(`test_stage7_bac_sdps5_panel_verify.py`, 7, termasuk fail-closed tamper + hash-chain wrong-view);
suite Stage-7 806 hijau. **Semua fase SDPS-0..5 selesai** (lane BAC kini target-agnostik: semua tier
bersintesis saat target tak punya preset, batas per tier + D2 berlaku, integritas ter-verifikasi).
Belum di-commit; validasi live DVNA belum.
Pemicu: orchestration `paorch-ea17f72c…e7b` (DVNA `http://127.0.0.1:9091`) — hanya READ run
(0 evaluasi); WRITE/CSRF/SSRF/FI/OR/GCD tidak run karena `identify_preset` → `None`.

## 1. Tujuan

Semua metode BAC Lane (READ, WRITE, CSRF, SSRF, FI, Open Redirect, GCD-AB) **dapat berjalan pada
target apa pun** di allowlist LAB loopback, tanpa bergantung pada preset `juice`/`dvwa`.
Preset tetap ada sebagai *override berkualitas tinggi*, bukan syarat.

## 2. Akar masalah (temuan)

| Lapis | Kondisi sekarang | Lokasi |
|---|---|---|
| Engine probe | Sudah target-agnostic (gateway + oracle per family) | `*_probe_service.py`, `active_exploitation_execution.py` |
| Pack | Hanya katalog statis per app (Juice/DVWA) | `csrf_/ssrf_/fi_/redirect_target_packs.py`, `bac_write_spec_catalog.py` |
| Gating auto | `preset is None` → `NO_APPLICABLE_PRESET` / `NO_PACK` | `bac_lane_service.py:1551, 2543, 2768, 2892`, `_READ_AXIS_SWEEPS` |
| Permukaan | Crawler tak mengikuti `Location` 302 → 1 entri; enum seed 0 | `authz_crawler.py:330` |

Kesimpulan: yang perlu digeneralisasi adalah **sumber pack**, bukan engine. Blok bangunan generik
sebagian sudah ada: `redirect_target_packs.pack_from_candidate` (R0), `bac_write_spec_catalog.
seed_from_script_endpoints` (`script_write_canary`), `bac_hypothesis_synthesis._classify`
(SSRF/account/privileged heuristics).

## 3. Prinsip (invariant CLAUDE.md tetap)

1. **Aditif.** Pack preset byte-identik; jalur preset tetap dipakai bila app dikenali.
   Pack sintetis hanya fallback ketika preset `None` (atau preset tak punya pack untuk tier itu).
2. **Deterministik.** Synthesizer = fungsi murni dari record crawl ter-seal (+ enum surface).
   `pack_id = "gen-<tier>-" + sha256_hex([domain, origin, path, method, param...])[:12]`,
   urutan kandidat sorted. Tanpa sampling. Pack dapat direproduksi dari `crawl_ref`.
3. **Fail-closed.** Bentuk ambigu → dilewati, tidak ditebak. Pack lolos `normalize_pack` kontrak
   atau dibuang. Oracle tak terbukti → `INDETERMINATE/INCONCLUSIVE`, bukan exploited.
4. **Governance tak berubah.** Pack sintetis tidak menambah izin: tetap LAB ∧ loopback ∧ RoE
   `active_exploitation_allowed` ∧ action_class allow ∧ **L3 per-aksi** ∧ kill-switch off.
   WRITE tetap butuh ARMED eksplisit. Kartu L3 pack sintetis diberi label
   `pack_source=SURFACE_SYNTHESIZED` agar manusia tahu ini hasil inferensi.
5. **Projection-only.** Synthesizer tidak melakukan I/O; hanya gateway yang mengirim.
6. **Hash-chain.** Field baru `pack_source` hanya diisi pada pack sintetis (pack preset tidak
   berubah hash). Record run yang memuat pack sintetis → version-bump skema terkait (lihat §6).

## 4. Desain per metode

### 4.0 Fondasi permukaan (prasyarat semua tier) — **SDPS-0**
- Crawler mengikuti `Location` 30x **same-origin** (enqueue `depth+1`, dihitung dalam
  `max_pages`; cross-origin dicatat saja, tidak dikirim). Ini juga memberi data R0 untuk OR.
- Seed crawl dari gabungan enum surface **dan** halaman landing pasca-login.
- Simpan bentuk form (field, hidden, token-like) & parameter query yang teramati — sudah ada di
  `result.requests` (is_form), cukup diekspos ke synthesizer.
- `identify_preset` tetap; tambah `app_fingerprint` netral (`None` → mode generik).

### 4.1 READ (differential multi-identitas)
Sudah generik; manfaat langsung dari SDPS-0. Axis sweep (`_READ_AXIS_SWEEPS`) tetap hanya untuk
app yang punya axis terdeklarasi; target generik = kampanye tunggal (tanpa reference axis).

### 4.2 WRITE — `gen-write`
Sumber seed, urut prioritas:
1. `seed_from_script_endpoints` (JSON write dari JS) — sudah ada, kini dipanggil juga untuk
   target tak dikenal.
2. **Baru:** form HTML POST pemilik dengan tepat satu field id-like (`id`, `*_id`, `*Id`, hidden
   ataupun visible) + 1..8 field nilai, dan halaman GET sibling yang menampilkan field tersebut
   (observe). Rollback = COMPENSATE ke `{prev_<f>}`.
- `victim_ref` diambil dari objek milik identitas korban yang teramati saat crawl READ.
- **Dikecualikan** (family destruktif, pakai peta WS5): aksi dengan path/field
  `delete|remove|destroy|logout|reset|password|admin/*user*create`, method DELETE.
- Tidak ada seed → `NO_APPLICABLE_SEED` (dicatat, bukan error).

### 4.3 CSRF — `gen-csrf`
Kandidat: form state-changing (POST, atau GET dengan field nilai) milik identitas terotentikasi,
**tanpa** field token (`_TOKEN_PARAM`), field nilai non-rahasia.
- `state_probe = FORM_FIELD` pada halaman yang sama (nilai field ter-prefill = state observable).
  Tanpa prefill teramati → tidak ada pack (oracle tak bisa dibuktikan).
- `attacker_origin` generik `http://apts-attacker.invalid`; tanpa corroborator (corroborator
  hanya korroborasi, bukan oracle).
- Field password/credential **tidak** di-auto (risiko lock-out); hanya manual dari panel.
- Form dengan token → pack tetap dibuat dengan `token_field_regex` sebagai **kontrol negatif**
  (diharapkan REFUTED).

### 4.4 SSRF — `gen-ssrf`
Kandidat: field form/JSON (crawl + JS extract) yang namanya cocok `_SSRF_PARAM`
(`url, uri, imageurl, callback, webhook, ...`) atau nilai baseline berbentuk URL.
- Oracle utama = **OOB canary** ke listener loopback (sudah ada) + differential.
- `callback_host` mode docker/native memakai `callback_basis` yang ada.
- `state_probe` opsional: bila halaman GET menampilkan nilai field → HTML_ATTR; bila tidak,
  pack OOB-only (kontrak perlu varian `state_probe: null` → **version-bump kontrak SSRF**).
- Tanpa `impact` (khusus Juice); impact generik ditunda.

### 4.5 File Inclusion — `gen-fi`
Kandidat: parameter GET yang namanya cocok `page|file|include|template|path|doc|lang|view` atau
nilai baseline berakhiran ekstensi file (`.php .html .txt .inc`).
- Canary: `os_fixed` (`etc/passwd`, `windows/win.ini`) + `self_source` + `/robots.txt` bila crawl
  menemukannya (signature diambil gateway via HTTP, tidak di-hardcode).
- RFI loopback tetap tersedia; tanpa `axis` (tidak ada reference level) → verdict per pack.
- Kontrak FI perlu menerima pack tanpa `axis`/`cookie_overlay` (cek; bila wajib → bump).

### 4.6 Open Redirect — `gen-or`
Pakai `pack_from_candidate` yang sudah ada. Sumber kandidat: parameter query
`redirect|url|next|to|return|returnTo|continue|dest|goto` + 30x yang `Location`-nya memantulkan
nilai parameter (data dari SDPS-0). R0 `min_score` tetap. Tetap mode manual/L3 per keputusan §10
OR (R4 off) — auto-trigger generik ikut keputusan yang sama.

### 4.7 GCD-AB (guard consistency)
Generik secara konsep: bandingkan fungsi yang sama di jalur berbeda (function graph sudah
target-agnostic). Komponen DVWA-spesifik hanya axis sweep + canary-write preset.
Target generik: jalankan GCD tanpa axis (V1–V5 + redirect_consistent); canary write via
`gen-write`. Ranker tetap NOT_PROMOTED/advisory.

## 5. Wiring auto-trigger

Di `maybe_server_auto_{write,csrf,ssrf,fi}`:
```
plan = preset_plan(app)            # perilaku sekarang
if not plan.packs and app is None: # BARU
    plan = synthesized_plan(oid)   # dari crawl ter-seal run READ terakhir
```
- Synthesizer hanya membaca record crawl READ yang sudah ter-seal → READ harus selesai dulu
  (rantai READ→WRITE→CSRF→SSRF→FI tetap).
- Ledger mencatat `preset_basis = "surface_synthesized"` + daftar `pack_id`.
- Batas per tier: maks N pack sintetis per orchestration (usul: WRITE 3, CSRF 4, SSRF 3, FI 3,
  OR 4), urut skor deterministik — mencegah banjir kartu L3.
- Panel: daftar pack sintetis dengan alasan kandidat (field/param yang memicu).

## 6. Dampak kontrak & versi

| Artefak | Perubahan | Bump |
|---|---|---|
| Crawl record | entri hasil follow-redirect (`via_redirect`) | `apts-bac-crawl-v2 → v3` |
| CSRF/FI/OR pack | `pack_source` opsional | tidak (field absen di preset) — verifikasi hash preset tetap |
| SSRF pack | `state_probe` boleh null (OOB-only) | kontrak SSRF minor bump |
| Ledger auto-* | kolom `preset_basis`, `synth_pack_ids` | migrasi aditif sidecar |
| Acceptance gate | gate baru `STAGE_7_BAC_SDPS_ACCEPTANCE` | baru |

## 7. Tahapan implementasi

| Fase | Isi | Validasi |
|---|---|---|
| SDPS-0 | Crawler follow-redirect + exposure form/param ke synthesizer | test crawler; live DVNA READ > 0 evaluasi |
| SDPS-1 | Kerangka synthesizer murni (`bac_surface_pack_synthesis.py`) + gate determinisme | unit test: input sama → pack_id sama |
| SDPS-2 | `gen-or` + `gen-fi` (read-only/GET, risiko terendah) | DVWA regresi byte-identik; DVNA live |
| SDPS-3 | `gen-csrf` + `gen-ssrf` (OOB) | DVNA live; Juice/DVWA regresi |
| SDPS-4 | `gen-write` dari form HTML + wiring GCD tanpa axis | DVNA live, rollback terverifikasi |
| SDPS-5 | Panel + acceptance gate + `verify_*` | suite BAC hijau |

## 8. Keputusan yang butuh persetujuan

- **D1** Pack sintetis boleh di-auto-trigger (tetap L3 per aksi), atau hanya muncul di panel
  sebagai usulan manual? *Usul: auto, dengan batas N per tier.*
- **D2** Field credential/password di CSRF & WRITE generik: *usul: dikecualikan dari auto.*
- **D3** Urutan fase seperti §7 (mulai SDPS-0). 

## 9. Di luar lingkup
- Target non-HTTP / non-loopback (tetap ditolak allowlist).
- Impact SSRF generik (pemetaan endpoint internal) — ditunda.
- Learning/RL untuk pemilihan pack — tetap Fase 2 di lapis prioritisasi.
