# Rancangan — CSRF sintetis untuk form multi-field + credential-blank (CSRF-MF)

Status: **DISETUJUI** 2026-12-30 (D8–D12 sesuai usulan). Progres: **MF-0..MF-5 selesai** (belum di-commit). Suite BAC+CSRF **969 hijau**.
**MF-5 LIVE 2026-12-30** (`paorch-3bb2a359…`, DVNA :9091, :8790 restart PID 24764): READ ulang →
sdps-v6 → pack `gen-csrf-7b0473c5389f`; WRITE `gen-write-a69222e25774` COMPLETED (2 CONFIRMED,
2 INDETERMINATE, health-check OK kedua identitas = validasi live CB); auto-CSRF (source
`write_tier_complete`) → kartu L3 `l3appr-fa9b96f4…` disetujui manusia → run
`csrfrun-f39e1bf2f2c9863b24cc48a5` **CONFIRMED_CSRF**, delivery CONDITIONAL (Chromium 2-menit,
Firefox/Safari SENT), bypass X1–X4, tiap event `restore_verified` + guard tak berubah,
`verify_run` True, 29 request, health-check login korban OK.

- **MF-0** `csrf_probe_contract`: `CSRF_PACK_SCHEMA_VERSION_V2` + `_apply_multifield`
  (carry/credential-blank, fail-closed) + `is_credential_field`; `csrf_probe_service`:
  `build_request(form_carry=)`, `carry_values`, `credential_body_ok`, `hidden_static_fields`
  mengecualikan carry/blank. Preset Juice/DVWA byte-identical dengan HEAD (sha256 di-pin).
  `tests/test_stage7_bac_csrf_mf0_contract.py` (27).
- **MF-1** `run_csrf_campaign`: `carry0` dibaca dari form sah sebelum mutasi (hilang →
  INCONCLUSIVE `ACTION_FORM_CARRY_MISSING`, nol POST); carry0 dipakai di V0/D1/X1–X5/restore
  (bukan dibaca ulang, agar restore tak memakai nilai yang sudah berubah); `observe_g` menjaga
  field carry → `COLLATERAL_FIELD_CHANGED` (INCONCLUSIVE + restore wajib); restore terverifikasi
  bila field probe **dan** semua carry kembali; `guarded_send` → BLOCKED
  `CREDENTIAL_VALUE_REFUSED:<field>` sebelum kirim; event `guard` = digest saja.
  `tests/test_stage7_bac_csrf_mf1_gateway.py` (5, fake pola DVNA userEditSubmit).
- **MF-2** `synth_csrf` varian multi-field + credential-blank (probe bukan email/phone/login;
  multi −10, D12); alasan drop per form (`SKIP_*`, D11) di `tiers.CSRF.dropped`;
  `CREDENTIAL_BLANK_TIERS` ∋ CSRF + `_csrf_credential_blank_ok`; **`sdps-v6`** (sdps-v5 tetap
  verify). Gate SDPS-2..5/CB-0/1/5 diperbarui ke v6. Surface view DVNA tersimpan
  (`surf-98712448…`) → 1 pack `gen-csrf-7b0473c5389f` (name, carry email, blank password/cpassword)
  + 7 alasan drop. `tests/test_stage7_bac_csrf_mf2_synthesis.py` (17, incl. e2e CONFIRMED).
- **MF-3** `run_csrf_worker` → `credential_health_check` korban untuk pack credential-blank yang
  mengirim request; `_chain_after_auto_csrf` FAILED → baris stop `*`
  `AUTO_STOPPED:CREDENTIAL_INTEGRITY_FAILED`; `maybe_server_auto_csrf` hormati latch CB-3.
  `tests/test_stage7_bac_csrf_mf3_health.py` (6).
- **MF-4** `csrf_auto_diagnostics` (read-only: `plan_reason`, `csrf_drops`, `pack_shapes`) →
  `GET /csrf/runs` field `auto_diag`; panel: alasan tanpa pack, daftar form yang ditolak, badge
  carry/kredensial kosong, pesan stop health-check; `bac.js?v=csrf-mf-1`.
  `tests/test_stage7_bac_csrf_mf4_panel.py` (6). Catatan: untuk oid lama, sintesis tersimpan
  masih sdps-v5 → `SYNTHESIS_OUTDATED` sampai READ dijalankan ulang.
Lanjutan dari `RANCANGAN_BAC_LANE_TARGET_AGNOSTIC.md` (SDPS-0..6) dan
`RANCANGAN_BAC_WRITE_CREDENTIAL_BLANK_GENERIC_GATING.md` (CB-0..CB-5). Bersifat **aditif**: pack
preset Juice/DVWA (`csrf_target_packs.py`) dan jalurnya tetap byte-identical; D1/D2/D4–D7 tetap
berlaku.

## 1. Masalah (temuan `paorch-3bb2a359…`, DVNA `127.0.0.1:9091`)

Tier CSRF tidak pernah berjalan otomatis. Rantainya:

1. `csrf_auto_plan` → `identify_preset` = None, `_preset_from_identities` = None (DVNA bukan
   juice/dvwa) → `_CSRF_AUTO_PACKS` kosong.
2. Fallback SDPS: synthesis oid ini **sah** (`verify ∧ replay`, `sdps-v5`) tetapi
   `CSRF: 0` (hanya `WRITE: 1` = `gen-write-61f92e7aff4c` `/app/useredit`).
3. `maybe_server_auto_csrf` → **`NO_PACK`** dan return **sebelum** menulis ledger → panel
   `#bac-csrf-auto` kosong (`triggers: []`, `stopped: null`), tidak terlihat bedanya dengan
   "belum dicoba".

Kenapa `synth_csrf` menghasilkan 0 — 8 form dari surface view `surf-98712448b263fa76`:

| Form | fields | prefilled | Ditolak oleh |
|---|---|---|---|
| `POST /app/useredit` | cpassword,email,id,name,password (hidden=id) | email,name | `_single_observable_field`: 4 editable ≠ 1; dan D2 (`CREDENTIAL_EXCLUDED_TIERS` ∋ CSRF; `CREDENTIAL_BLANK_TIERS` = {WRITE} saja) |
| `POST /app/modifyproduct` | code,id,name,tags | — | tak ada field prefilled (halaman butuh `?id=`) |
| `POST /app/ping` · `calc` · `usersearch` · `products` | 1 field | — | tak prefilled (form input/pencarian, bukan state) |
| `POST /app/bulkproducts*` | products,submit | — | non-value fields |

Penolakan ini **diam** (`dropped: []` untuk CSRF) karena `synth_csrf` men-`continue` sebelum
kandidat terbentuk.

**Satu-satunya target CSRF yang nyata adalah `/app/useredit`** (DVNA tanpa token anti-CSRF; cookie
`connect.sid` = `Path=/; HttpOnly`, **tanpa SameSite** → Chromium Lax-by-default dengan jendela 2
menit untuk POST top-level, Firefox/Safari terkirim → delivery `CONDITIONAL`, sama seperti Juice).

## 2. Kenapa ini bukan sekadar melonggarkan aturan sintesis

Engine CSRF (`csrf_probe_service.build_request` + `run_csrf_campaign`) saat ini:

- mengisi **nilai yang sama** (canary) ke **semua** `action.value_fields`;
- hanya menyertakan field `hidden`/`submit` dari form sah (`hidden_static_fields`);
- `restore()` mengirim ulang `original` lewat jalur yang sama;
- oracle `FORM_FIELD` mengamati **satu** field.

Untuk handler DVNA (`userEditSubmit`, dibaca dari container, lihat rancangan CB §2):

```js
db.User.find({where:{id: req.body.id}}).then(user => {
  if (req.body.password.length > 0) { ... }       // password hilang -> TypeError -> request menggantung
  user.email = req.body.email; user.name = req.body.name; user.save() })
```

Konsekuensi kalau aturan sintesis saja yang dilonggarkan:

| Body yang dikirim engine sekarang | Akibat di DVNA |
|---|---|
| `id`(hidden) + `name=canary` | `password` undefined → **hang** → transport timeout → INCONCLUSIVE, state tak berubah |
| `name=canary, email=canary` (multi value_fields) | email korban ikut ditimpa canary; restore menulis `original` (nilai `name`) ke **email** juga → **restore salah = kerusakan data** |

Maka perlu perubahan di tiga lapis: sintesis, engine (kontrak pack), dan guard gateway.

## 3. Prinsip (invariant tetap)

- **D2 tetap**: tak ada *nilai* kredensial yang diisi/diubah/disimpan/di-canary/diobservasi/
  di-restore. Field kredensial hanya boleh terkirim sebagai `""`, dan hanya bila halaman
  merendernya kosong (D4, sudah disetujui untuk WRITE).
- **D7 tetap**: form yang tujuannya kredensial (login/register/reset/change-password) tak pernah
  disintesis.
- Governance tak disentuh: CSRF tetap `CONTROLLED_STATE_MUTATION`, butuh WRITE **ARMED** + **L3 per
  run**; gateway satu-satunya aktuator; loopback LAB; fail-closed.
- **Satu canary, satu field diamati**: perubahan state hanya pada satu field yang bisa dibuktikan
  dan dipulihkan; field lain dikirim apa adanya dan **dijaga** (harus tak berubah).
- Determinisme: pack_id content-addressed; bump versi eksplisit (synthesizer + schema pack CSRF).

## 4. Desain

### 4.1 Kontrak pack CSRF — `apts-stage7-csrf-pack-v1 → v2` (opsional-aditif)

Dua kunci baru di `action`, absen = perilaku v1 persis:

| Kunci | Arti |
|---|---|
| `carry_fields: [str]` | field editable lain yang **dikirim dengan nilai saat ini dari form sah** (dibaca live dari halaman korban saat itu), tak pernah canary |
| `credential_blank_fields: [str]` | field kredensial yang **selalu** dikirim `""`; harus `is_credential_field` |

Validasi `normalize_pack` (fail-closed, `CsrfPackError`):
- `value_fields` tepat **1** bila `carry_fields`/`credential_blank_fields` ada;
- `value_fields`, `carry_fields`, `credential_blank_fields`, `static_fields`, `current_value_field`
  saling lepas;
- tak ada `is_credential_field` di `value_fields`/`carry_fields`/`static_fields`/`state_probe.field`;
- `credential_blank_fields` ⇒ `value_is_secret=false` dan `state_probe.kind=FORM_FIELD`
  (LOGIN_DIFFERENTIAL tidak boleh dicampur dengan credential-blank);
- `state_probe.field == value_fields[0]`.

`CSRF_PACK_SCHEMA_VERSION` hanya berubah untuk pack yang memakai kunci baru (pack preset tetap
`…-v1` → record run preset byte-identical). Hash domain run tetap `…_RUN_V1`; record run v2
membawa `pack.schema_version` sehingga terbedakan.

### 4.2 Engine — `build_request` & `run_csrf_campaign`

`build_request(..., form_carry=Mapping)`: urutan pengisian body
`form_static → static_fields → carry (nilai live) → credential_blank ("") → value_fields (canary/original) → token`.

Di gateway:

- `page0` → `carry0 = {f: nilai input f di form sah}`; field carry yang **tak ada** di form atau
  tak berisi → `INCONCLUSIVE ACTION_FORM_CARRY_MISSING`, nol request mutasi.
- Kontrol positif V0 & restore: carry dibaca ulang dari halaman terbaru (sama seperti token).
- Varian serangan X1–X5: carry = `carry0` (nilai yang sudah dibaca sebelum varian; lihat D9 untuk
  realisme).
- **Guard field**: `observe()` pada probe FORM_FIELD sekarang juga mengembalikan nilai carry
  (`guard`). Setiap eksperimen: bila ada field carry yang berubah (s0≠s1) → verdict
  `INCONCLUSIVE` + `COLLATERAL_FIELD_CHANGED`, langsung `restore()`; restore terverifikasi hanya
  bila field probe **dan** semua carry kembali ke nilai awal. Gagal → `RESTORE_FAILED` (stop, sama
  seperti sekarang).
- Event hanya merekam **nama** field carry/credential-blank (`field_names` sudah begitu); nilai
  carry tak direkam (bisa data pribadi korban) — cukup digest `sha256` per field di
  `state_before/after.guard`.

### 4.3 Sintesis — `synth_csrf` varian multi-field (+ credential-blank)

Kandidat baru, selain aturan single-field lama (tak berubah):

| Syarat | Alasan |
|---|---|
| `_state_changing_form` (POST, authed, tanpa query, non-destruktif) | sama dengan sekarang |
| Path/form_page bukan `is_credential_flow_path` | D7 |
| Field editable non-kredensial **semuanya prefilled**, 2..8 buah | carry butuh nilai awal; field kosong bisa ditimpa kosong |
| Field kredensial (bila ada) **semuanya** di `blank_credential_fields` | D4 |
| Tepat ≤1 hidden id-like; hidden lain biasa dikirim via `hidden_static_fields` | id korban sendiri (bukan cross-owner) |
| Probe field = field prefilled pertama yang bukan email/phone-like (urut nama); fallback field pertama | hindari validator unik/format |

Pack yang dihasilkan (DVNA):

```
action = {path:/app/useredit, method:POST, encoding:form,
          value_fields:[name], carry_fields:[email],
          credential_blank_fields:[cpassword,password]}
state_probe = {kind:FORM_FIELD, path:/app/useredit, field:name}
basis.fields = [email,id,name]  ;  basis.credential_blank = [cpassword,password]
reason = MULTI_FIELD_CARRY,NO_ANTI_CSRF_TOKEN,CREDENTIAL_BLANK,ACCOUNT_PATH
```

Skor: single-field tetap `80/30 (+10 account)`; multi-field `70/25 (+10 account)` agar single-field
yang lebih sederhana selalu didahulukan. Form ber-token tetap jadi **negative control** (skor rendah).

Gate D2 di `_run_tier`: `CREDENTIAL_BLANK_TIERS` = `{WRITE, CSRF}`; `_credential_blank_ok`
mendapat cabang CSRF (memeriksa `action.credential_blank_fields` == `basis.credential_blank`, tak
ada kredensial di value/carry/static/probe, path bukan credential-flow). Kandidat yang tak memenuhi
→ `CREDENTIAL_FIELD_EXCLUDED` (seperti sekarang).

**Visibilitas penolakan** (lihat D11): `synth_csrf` mengembalikan juga `skipped` — tiap form
POST-authed yang tak menjadi kandidat, dengan alasan: `NOT_PREFILLED`, `MULTI_FIELD_NOT_ALL_PREFILLED`,
`CREDENTIAL_NOT_BLANK`, `CREDENTIAL_FLOW_PATH`, `TOO_MANY_FIELDS`, `NON_VALUE_FIELDS`. Dicatat ke
`tiers.CSRF.dropped` (alasan + `obs_ref`, tanpa nilai).

Bump `SYNTHESIZER_VERSION sdps-v5 → sdps-v6`. Record `sdps-v5` tetap verify via versinya sendiri
(pola CB-1; replay=False untuk record lama).

### 4.4 Guard gateway (defense-in-depth, pengetatan)

Di `run_csrf_campaign`, sebelum request pertama yang mengubah state, **BLOCKED
`CREDENTIAL_VALUE_REFUSED`** bila:
- body hasil `build_request` memuat key `is_credential_field` dengan nilai ≠ `""`, atau key
  kredensial yang tak dideklarasikan di `credential_blank_fields` (kecuali pack
  `value_is_secret=True` preset lama — DVWA change-password LOGIN_DIFFERENTIAL, jalur v1 utuh);
- `state_probe.field` atau `carry_fields` memuat field kredensial.

Diperiksa per descriptor (V0, D1, X1–X5, restore) di fungsi murni `credential_body_ok(pack, desc)`.

### 4.5 Health-check kredensial pasca-run (pakai CB-3)

Pack CSRF dengan `credential_blank_fields` → setelah run selesai (apa pun klasifikasinya, selama
ada request mutasi terkirim) panggil `credential_health_check(service, oid, origin, [victim])`.
Gagal → run diberi `credential_integrity: FAILED`, dan auto CSRF untuk oid itu **AUTO_STOPPED**
(baris `*` di `bac_lane_autocsrf_trigger`, reason `CREDENTIAL_INTEGRITY_FAILED`). Ledger CB-3 yang
sama (`bac_lane_credential_health`) → panel "Integritas kredensial pasca-tulis" otomatis ikut.

### 4.6 Auto-run & visibilitas `NO_PACK`

- `csrf_auto_plan` tidak berubah secara logika: preset dulu, lalu pack sintetis (verify ∧ replay).
  Pack sintetis multi-field ikut urutan skor & cap CSRF = 4.
- `csrf_auto_status` (read-only) menambah `plan_reason` yang dihitung dari plan, **bukan** dari
  ledger: `NO_PRESET_AND_NO_SYNTH_PACK` + ringkasan `tiers.CSRF.dropped` → panel menampilkan
  "tidak ada pack CSRF: <alasan per form>" alih-alih kosong. Tidak ada tulis ledger baru untuk
  NO_PACK (tetap tanpa efek samping).
- Victim tetap `_csrf_victim` (identitas APPROVED role_rank terendah, origin sama).

Perkiraan hasil live DVNA: V0 (sah) mengubah `name`→canary, `email` utuh, password tak tersentuh →
CHANGED → restore OK; X1–X4 (Origin/Referer penyerang, tanpa token) → CHANGED → delivery
`CONDITIONAL` (Chromium 2-menit, Firefox/Safari SENT) → **CONFIRMED_CSRF** (seperti Juice),
health-check login korban OK.

### 4.7 Panel (read-only)

Kartu "Tier CSRF": badge "multi-field (carry: email)" + "kredensial dikirim kosong" per pack
sintetis; daftar alasan drop CSRF; baris health-check. Tanpa endpoint POST baru.

## 5. Dampak kontrak & versi

| Artefak | Perubahan |
|---|---|
| pack CSRF | `apts-stage7-csrf-pack-v1` → **v2** hanya bila memakai `carry_fields`/`credential_blank_fields`; preset tetap v1 |
| record run CSRF | hash domain tetap; isi + `pack.schema_version` v2, `guard` digest, `credential_integrity` |
| synthesizer | `sdps-v5` → **`sdps-v6`** (+ `dropped` CSRF berisi alasan per form) |
| surface view | **tak berubah** (v3 sudah membawa `prefilled_fields` + `blank_credential_fields`) |
| gateway | + guard `CREDENTIAL_VALUE_REFUSED` di CSRF, + guard field carry |
| lane | health-check pasca CSRF; `csrf_auto_status.plan_reason` |
| record ter-seal lama | tidak diubah; verify_* lama tetap hijau |

## 6. Pengujian

`tests/test_stage7_bac_csrf_mf.py` (pola acceptance gate):

- kontrak: v1 preset byte-identical; v2 validasi (value_fields=1, lepas-bersama, kredensial di
  carry/probe → error, credential-blank + LOGIN_DIFFERENTIAL → error);
- `build_request`: urutan isi; kredensial `""`; carry dari form live;
- sintesis: view mirip DVNA → 1 pack `gen-csrf-*` (`value=name`, `carry=email`,
  `blank=password,cpassword`); password dirender berisi → drop; `/account/forgot` → drop (D7);
  field editable tak prefilled → `MULTI_FIELD_NOT_ALL_PREFILLED` tercatat; single-field lama tak
  berubah; replay deterministik;
- gateway: nilai kredensial non-kosong / kredensial tak dideklarasikan → BLOCKED nol request;
  carry hilang dari form → INCONCLUSIVE tanpa mutasi;
- e2e fake-app (pola `userEditSubmit`: tanpa token, id dari body, password `""` dilewati,
  password hilang → hang): **CONFIRMED_CSRF**, `name` & `email` pulih, password utuh,
  health-check OK; fake-app yang ikut mengubah email → `COLLATERAL_FIELD_CHANGED` + restore;
  fake-app "password kosong mengosongkan" → `CREDENTIAL_INTEGRITY_FAILED` + AUTO_STOPPED;
- auto: app tak dikenal + pack sintetis + tidak ARMED → `WRITE_NOT_ARMED` tanpa kartu; ARMED →
  kartu L3; preset juice/dvwa → jalur lama; `plan_reason` muncul saat 0 pack.
- Suite Stage-7 BAC (≈857) tetap hijau; gate SDPS diperbarui untuk `sdps-v6`.
- Live (human-gated): restart :8790 → READ ulang DVNA → ARM WRITE → approve L3 CSRF.

## 7. Tahapan

| Fase | Isi |
|---|---|
| MF-0 | kontrak pack v2 + `build_request(form_carry)` + test murni |
| MF-1 | gateway: carry live, guard field, guard `CREDENTIAL_VALUE_REFUSED` |
| MF-2 | `synth_csrf` multi-field + credential-blank + alasan drop + `sdps-v6` |
| MF-3 | health-check pasca CSRF + AUTO_STOPPED |
| MF-4 | `plan_reason` + panel |
| MF-5 | validasi live DVNA (human-gated) |

## 8. Keputusan yang butuh persetujuan

- **D8 — perluas credential-blank (D4) ke tier CSRF.** *Usul:* ya, dengan syarat identik WRITE
  (kosong hanya bila halaman merender kosong; tak pernah canary/observe) + guard gateway + health
  check. Alternatif: CSRF tetap menolak form ber-field kredensial → `/app/useredit` DVNA tak pernah
  diuji CSRF.
- **D9 — nilai field carry pada varian serangan.** *Usul:* pakai nilai korban yang dibaca sah
  sebelum varian (`carry0`), demi nol kerusakan kolateral; laporan mencatat asumsi
  `ATTACKER_KNOWS_CARRY_VALUES` (penerimaan request lintas-origin tanpa token tak bergantung pada
  pengetahuan nilai itu). Alternatif: canary ke semua field editable (lebih realistis, tapi restore
  multi-field & risiko validator unik naik).
- **D10 — satu field diamati, field lain dijaga.** *Usul:* ya; perubahan pada field carry =
  `COLLATERAL_FIELD_CHANGED` (INCONCLUSIVE) + restore wajib. Alternatif: abaikan field carry
  (lebih sederhana, tapi kerusakan data bisa tak terdeteksi).
- **D11 — catat alasan penolakan form di synthesis & `plan_reason` di panel.** *Usul:* ya (masuk
  record ter-seal `sdps-v6`, nama + alasan saja). Alternatif: hanya di panel (tak ter-seal).
- **D12 — urutan skor single-field vs multi-field.** *Usul:* single-field didahulukan (multi-field
  −10). Alternatif: skor sama, urut pack_id.

## 9. Di luar lingkup

CSRF untuk endpoint JSON / non-simple request; form yang field editable-nya tak prefilled
(`/app/modifyproduct` butuh `?id=` — perlu crawl halaman ber-query, rancangan terpisah); BFLA
vertikal `/app/admin*`; OR parameter kosong `url=`.
