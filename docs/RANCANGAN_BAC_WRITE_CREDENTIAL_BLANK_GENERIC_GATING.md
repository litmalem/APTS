# Rancangan — WRITE sintetis untuk form ber-field kredensial (credential-blank) + gating app generik

Status: **DISETUJUI** 2026-12-30 (D4–D7 sesuai usulan). Progres: **CB-0..CB-5 kode selesai** (857
test BAC hijau, belum di-commit, :8790 belum restart). **Validasi live DVNA masih tertunda** (perlu
restart :8790 + ARM WRITE + approve L3 — keputusan governance manusia).

- **CB-0** crawler `blank_fields` + surface view **v3** (`blank_credential_fields`); record v2
  tetap terverifikasi sebagai legacy read-only; `surface_view_id` v3 mengikat schema.
  `tests/test_stage7_bac_cb0_blank_credential_view.py`.
- **CB-1** `synth_write` varian credential-blank + gate D2 baru (`_credential_blank_ok`) +
  **`sdps-v5`** (record `sdps-v4` tetap verify via versinya sendiri, replay=False). Field kredensial
  dikirim `""` di body write & rollback, tak pernah canary/observe. D7 lewat `is_credential_flow_path`.
  `tests/test_stage7_bac_cb1_credential_blank_write.py` (incl. e2e pola DVNA userEditSubmit:
  CONFIRMED + kedua baris pulih + password tak berubah).
- **CB-2** guard gateway **`CREDENTIAL_VALUE_REFUSED`** (nilai kredensial non-kosong / field tak
  dideklarasikan / kredensial jadi canary/observe → BLOCKED sebelum kirim; probe membawa
  `credential_blank_fields`). `tests/test_stage7_bac_cb2_gateway_credential_guard.py`.
- **CB-3** `credential_health_check` (login ulang tiap identitas pasca write+COMPENSATE) +
  ledger `bac_lane_credential_health`; gagal → `CREDENTIAL_INTEGRITY_FAILED`, `maybe_server_auto_write`
  **AUTO_STOPPED** (latched). `tests/test_stage7_bac_cb3_credential_health.py`.
- **CB-4** gating app generik: app tak dikenali → `_maybe_auto_write_synthesized` pakai pack WRITE
  sintetis dari synthesis **verify ∧ replay** (satu pack/panggilan, urut skor, cap=WRITE cap 3);
  tetap ARMED + L3; ledger per-pack `bac_lane_autowrite_pack_trigger` (latch RUNNING_WRITE_TIER).
  App dikenali (juice/dvwa) tetap jalur preset lama. Tanpa pack sintetis → NO_APPLICABLE_PRESET.
  `tests/test_stage7_bac_cb4_generic_app_gating.py` + e2e in-process (DVNA useredit: CONFIRMED×2,
  baris pulih, password utuh, health OK).
- **CB-5** projeksi panel read-only: `synthesized_overview` WRITE pack membawa `credential_blank`
  (nama saja); `credential_health_overview` + rute GET `/credential-health` (ledger CB-3, ok+kode
  error, `integrity_failed` latch); `pentest_web/bac.{html,js}` badge "kredensial kosong" per pack
  WRITE + kartu "Integritas kredensial pasca-tulis". `tests/test_stage7_bac_cb5_panel.py`.
  **Validasi live DVNA belum dijalankan** (human-gated).
Lanjutan dari `RANCANGAN_BAC_LANE_TARGET_AGNOSTIC.md` (SDPS-0..6). Bersifat **aditif**: pack preset
Juice/DVWA dan jalurnya tetap byte-identical; D1/D2/D3 tetap berlaku.

## 1. Masalah (temuan live DVNA, `paorch-19d5f588…`)

Form `POST /app/useredit` adalah celah BAC nyata di DVNA (IDOR tulis: `id` tersembunyi diambil dari
body, tanpa cek kepemilikan). SDPS sudah melihatnya dengan benar:

```
FORM POST /app/useredit  fields=[cpassword,email,id,name,password]  hidden=[id]
                         prefilled=[email,name]  credential_fields=[cpassword,password]
```

Tetapi WRITE tetap 0 pack, karena dua lapis gate:

1. **Lapis sintesis (D2)**: `synth_write` memasukkan *semua* field form ke `basis.fields`, lalu
   `_synthesize` membuang kandidat yang `basis.fields`-nya memuat field kredensial
   (`CREDENTIAL_FIELD_EXCLUDED`). Padahal pack itu **tidak perlu** mengisi password.
2. **Lapis auto-server**: `maybe_server_auto_write` → `_auto_write_preset_for_app(None)` = None →
   `NO_APPLICABLE_PRESET`. `surface_form_write` (preset generik) ditolak `preset_applicable(app=None)`
   tanpa `allow_unknown_app`. `synthesized_write_seed()` pun belum dipanggil dari jalur mana pun.

## 2. Fakta handler DVNA (dibaca dari container `appsecco/dvna:sqlite`, read-only)

```js
// core/appHandler.js userEditSubmit
db.User.find({where:{id: req.body.id}}).then(user => {      // <- IDOR: id dari body
  if (req.body.password.length > 0) { ... ubah password ... }  // password "" -> dilewati
  user.email = req.body.email; user.name = req.body.name; user.save() ... })
```

- Field password **dihilangkan** dari body → `undefined.length` → TypeError di dalam promise →
  **request menggantung tanpa respons** (timeout → INDETERMINATE, tak ada perubahan state).
- Field password dikirim **kosong (`""`)** → blok password dilewati; hanya `name`/`email` berubah.
  Ini konvensi umum form edit-profil: "kosongkan untuk tidak mengubah".
- Model `User`: `name`/`email` hanya `allowNull:false` (tanpa validator/unique) → canary aman.
- GET `/app/useredit` merender data `req.user` (pemilik sesi) → `owner_ref_page` SDPS-4 tetap tepat
  (tiap principal membaca id-nya sendiri; observer = korban; V6 mengamati halaman korban sebagai korban).

## 3. Prinsip (invariant tetap)

- **D2 tetap**: tidak pernah ada *nilai* kredensial yang diisi, diubah, disimpan, di-canary,
  diobservasi, atau di-rollback. Field kredensial hanya boleh muncul sebagai **string kosong**.
- Governance tidak disentuh: WRITE tetap butuh **ARMED** (keputusan manusia) + **L3 per aksi**;
  gateway tetap satu-satunya aktuator; loopback LAB saja; fail-closed.
- Determinisme: pack_id/synthesis_id content-addressed; versi synthesizer di-bump eksplisit.

## 4. Desain

### 4.1 Crawler — catat field kredensial yang dirender kosong (unsealed)

`authz_crawler._FormParser`: untuk `<input type=password>` (atau nama cocok `is_credential_field`)
dengan atribut `value` kosong/tidak ada → masukkan **nama**-nya ke `form["blank_credential"]`.
Nilai tidak pernah disimpan. Password yang dirender **berisi** nilai (jarang, tanda bahaya) tidak
masuk daftar → form itu tetap di-drop.

Surface view **v2 → v3**: FORM observation + `blank_credential_fields` (nama saja).

### 4.2 `synth_write` — varian credential-blank

Syarat tambahan untuk form yang memuat field kredensial:

| Syarat | Alasan |
|---|---|
| **Semua** field kredensial form ada di `blank_credential_fields` | tak ada nilai kredensial yang terlihat/terkirim |
| Path/form_page bukan pola reset/recovery/login/register/change-password khusus (`_CRED_FLOW_RE`) | form yang *tujuannya* kredensial tidak pernah otomatis |
| Tetap: 1 field id-like + 1..8 value field prefilled non-secret | aturan SDPS-4 tak berubah |

Pack yang dihasilkan:

```
body_template          = {id:"{owner_ref}", name:canary, email:canary, password:"", cpassword:""}
rollback_body_template = {id:"{owner_ref}", name:"{prev_name}", email:"{prev_email}",
                          password:"", cpassword:""}
canary_fields / observe_attributes = [email, name]        # kredensial TIDAK PERNAH di sini
credential_blank_fields = [cpassword, password]          # baru, eksplisit di seed
```

`basis.fields` = field yang **diisi nilai** (id + value fields); field kredensial pindah ke
`basis.credential_blank`. Gate D2 di `_synthesize` diubah menjadi: drop jika ada field kredensial
di `basis.fields` **atau** ada field kredensial yang bukan blank. Kandidat lama (form tanpa
`blank_credential_fields`) tetap di-drop persis seperti sekarang.

Bump: `SYNTHESIZER_VERSION sdps-v4 → sdps-v5` (semua pack_id sintetis berubah — eksplisit, sesuai
invariant 2; tidak ada record ter-seal lama yang ditulis ulang).

### 4.3 Defense-in-depth di gateway (pengetatan, aditif)

`active_exploitation_execution` (jalur WRITE `surface_form_write`): sebelum aktuasi, **BLOCKED**
`CREDENTIAL_VALUE_REFUSED` bila ada key `is_credential_field` di body/rollback body yang nilainya
≠ `""`, atau bila key kredensial ada di `canary_fields`/`observe_attributes`. Mutasi M1 tidak boleh
menyentuh field kredensial (hanya `owner_ref_field`). Hanya mengetatkan; preset lama tak terpengaruh
karena tidak punya field kredensial.

### 4.4 Health-check kredensial pasca-run

Setelah write + COMPENSATE: **test-login** ulang tiap identitas yang terlibat (gateway, loopback).
Gagal login → run ditandai `CREDENTIAL_INTEGRITY_FAILED`, auto-chain berhenti (`AUTO_STOPPED` untuk
WRITE oid ini), kartu ditampilkan ke operator. Ini menangkap app tak dikenal yang memperlakukan
password kosong sebagai "set password = kosong". Hanya akun LAB milik operator yang terlibat.

### 4.5 Gating app generik di auto-server

`maybe_server_auto_write`, saat `preset is None` (app tidak dikenali):

1. Ambil pack WRITE sintetis dari synthesis terbaru oid ini — **hanya** bila `verify ∧ replay` True
   (sama dengan panel SDPS-5) dan synthesis terikat pada surface view oid ini.
2. Jalankan per pack (urut skor, maks `TIER_CAPS[WRITE]=3`), lewat `auto_write(write_seed=seed)`
   yang sama — tetap fail-closed: tidak ARMED → BLOCKED tanpa kartu; L3 per aksi; V6 canary;
   COMPENSATE terverifikasi; self_guard.
3. Ledger per pack: tabel baru append-only `bac_lane_autowrite_pack_trigger`
   (`orchestration_id, pack_id, outcome, launched, …`). Ledger lama tak berubah; `NO_APPLICABLE_PRESET`
   tetap dicatat untuk app tak dikenal **tanpa** pack sintetis.
4. App **dikenali** (juice/dvwa) → jalur preset lama, byte-identical. Pack sintetis tidak pernah
   menggantikan preset app yang dikenali.
5. `preset_applicable(..., allow_unknown_app=True)` hanya dipakai di cabang ini dan hanya untuk
   `surface_form_write` yang berasal dari synthesis ter-verifikasi (`pack_source=SURFACE_SYNTHESIZED`).

Perkiraan hasil live DVNA: user1 menulis `id`=milik user2 dengan canary → V6 (sebagai user2) melihat
canary di `name`/`email` → **CONFIRMED BOLA-write** → COMPENSATE ke nilai awal, terverifikasi →
health-check login kedua identitas OK.

### 4.6 Panel

Kartu SDPS: tampilkan `credential_blank_fields` per pack WRITE + badge "kredensial dikirim kosong".
Laporan tier WRITE: baris health-check. Read-only, tanpa endpoint POST baru.

## 5. Dampak kontrak & versi

| Artefak | Perubahan |
|---|---|
| surface view | v2 → **v3** (`blank_credential_fields`) |
| synthesizer | `sdps-v4` → **`sdps-v5`** |
| seed WRITE `surface_form_write` | + `credential_blank_fields` (opsional; absen = perilaku lama) |
| gateway | + guard `CREDENTIAL_VALUE_REFUSED` (pengetatan) |
| lane repo | + tabel `bac_lane_autowrite_pack_trigger` (aditif) |
| record ter-seal lama | tidak diubah; verify_* lama tetap hijau |

## 6. Pengujian

- `tests/test_stage7_bac_sdps7_credential_blank_write.py`:
  crawler blank-credential (kosong vs berisi); synth: useredit-like → 1 pack, password `""` di body &
  rollback, tidak di canary/observe; form password berisi → drop; form reset/change-password → drop;
  gateway menolak nilai kredensial non-kosong / kredensial di canary; e2e fake-app (pola DVNA:
  id dari body, password kosong dilewati) → CONFIRMED + kedua baris pulih + health-check OK;
  fake-app "password kosong mengosongkan" → `CREDENTIAL_INTEGRITY_FAILED` + auto berhenti;
  auto-server: app=None + pack sintetis + tidak ARMED → BLOCKED tanpa kartu; ARMED → kartu L3 per pack;
  app juice/dvwa → jalur preset tak berubah; replay/verify gagal → tidak ada pack.
- Seluruh suite Stage-7 BAC (≈820) tetap hijau; gate SDPS-1..6 di-update untuk `sdps-v5`/view v3.
- Live: restart :8790 → READ ulang DVNA → ARM WRITE → approve L3 → cek CONFIRMED + restore.

## 7. Tahapan

| Fase | Isi |
|---|---|
| CB-0 | crawler `blank_credential` + surface view v3 + test |
| CB-1 | `synth_write` varian credential-blank + gate D2 baru + `sdps-v5` |
| CB-2 | guard gateway `CREDENTIAL_VALUE_REFUSED` + M1 tak menyentuh kredensial |
| CB-3 | health-check login pasca-run + stop auto |
| CB-4 | gating app generik + ledger per pack |
| CB-5 | panel + validasi live DVNA — **kode selesai**, live tertunda |

## 8. Keputusan yang butuh persetujuan

- **D4 — bentuk pengiriman field kredensial.** *Usul:* kirim `""` hanya bila halaman merendernya
  kosong (credential-blank). Alternatif: hilangkan field sepenuhnya (paling ketat, tapi di DVNA
  request menggantung → INDETERMINATE, celah tak terbukti).
- **D5 — auto untuk app tak dikenal.** *Usul:* ya, hanya untuk pack WRITE sintetis ter-verifikasi,
  tetap ARMED + L3 per aksi, cap 3. Alternatif: tetap manual dari panel (tombol per pack).
- **D6 — health-check login pasca-run.** *Usul:* wajib; gagal → stop auto WRITE oid itu.
- **D7 — form tujuan-kredensial** (reset/change-password/register/login) tetap tidak pernah
  disintesis, walau field kredensialnya kosong. *Usul:* ya.

## 9. Di luar lingkup

BFLA vertikal `/app/admin*` (butuh identitas admin), OR untuk parameter kosong `url=`, JSON-JS write
(`seed_from_script_endpoints`), CSRF untuk form multi-field.
