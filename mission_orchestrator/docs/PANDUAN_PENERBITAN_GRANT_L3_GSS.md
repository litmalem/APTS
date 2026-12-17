# Panduan Menerbitkan Grant L3 (Autonomy Envelope AL-025) di GSS

Runbook operator untuk **menerbitkan grant autonomy-level L3** di GSS lalu memasangnya
sebagai **autonomy envelope** agar modul exploitation (`:8790`) dapat menjalankan jalur
serangan lewat **dispatcher tool otonom** (CAE / BAC Lane), bukan sekadar default
Stage-6 read-only.

> **Ringkas:** grant L3 mengangkat *ceiling* autonomy sebuah mission menjadi L3 sehingga
> leg non-L3 (read-only / read-active) boleh **auto** lewat gateway, dan leg berbahaya
> (fuzzing / mutation / destructive) **mencetak kartu L3 per-aksi** yang tetap **wajib
> disetujui manusia** di panel. Grant **tidak pernah** mencetak otorisasi eksekusi dan
> **tidak pernah** auto-approve aksi L3.

---

## 0. Model keamanan (wajib dipahami sebelum menerbitkan)

- **GSS adalah otoritas.** Grant AL-025 hanya boleh diterbitkan oleh **manusia** di plane
  governance (`aptsGS`). Endpoint pembacaan grant di GSS **menolak principal non-HUMAN**
  by-design, jadi subsystem pentest tidak bisa menerbitkan/membaca grant secara headless.
- **Jalur handoff (Opsi A).** Manusia menerbitkan grant di GSS → operator meng-*install*
  grant itu sebagai **envelope ter-seal** ke store lokal pentest → `resolve_mission_envelope`
  membacanya **fail-closed**. Tidak ada I/O jaringan baru, tidak ada rahasia, tidak ada
  pelonggaran auth GSS.
- **Fail-closed.** File envelope yang hilang / rusak / salah-binding / kedaluwarsa →
  dispatcher kembali ke Stage-6 read-only. Aksi L3 tetap butuh kartu manusia (invariant 5).
- **Satu grant = satu (mission + scope).** Diterbitkan **sekali per-mission** di awal.

---

## 1. Prasyarat

| Hal | Cara cek |
|---|---|
| GSS API hidup (`:8770`), Mission API (`:8780`), **Console BFF (`:8802`)**, pentest (`:8790`) | `netstat -ano \| findstr "8770 8780 8790 8802"` |
| Mission punya **scope contract ACTIVE** di GSS | Console → **Scope & RoE** (lihat langkah 3) |
| Login operator tersedia | Akun governance Anda, atau **login cepat LAB** (`GSS_DEV_QUICK_LOGIN=1`) |
| Wiring pembaca store sudah ada di build `:8790` yang berjalan | Lihat **Lampiran B** (satu kali, jika baru menambahkan seam) |

Catatan: **tidak perlu** mengubah `APTS_EXPLOITATION_ONLINE_FIRST`. Dispatcher
mengaktifkan jalur online-first per-leg di dalam envelope; flag itu hanya untuk mesin
eksekusi standalone.

---

## 2. Masuk ke Console GSS

1. Buka **http://127.0.0.1:8802**.
2. **Mode LAB:** klik **"Masuk cepat — uji coba lokal"** → principal `local-test-operator`
   (role `GOVERNANCE_ADMIN`, `OPERATOR`, `SECURITY_APPROVER`). **Mode produksi:** masuk
   dengan akun governance pribadi Anda (butuh role yang mencakup izin menerbitkan grant).
3. Pastikan banner menampilkan identitas + role Anda. Approver yang tercatat pada grant =
   principal yang login.

---

## 3. Temukan `scope_contract_id` mission

Form penerbitan butuh `scope_contract_id` eksplisit (berbeda dari pembacaan grant yang
bisa auto-resolve).

1. Menu kiri → **Scope & RoE**.
2. (Opsional) ketik `mission_id` di **"Filter mission ID"** → **Terapkan**.
3. Pilih kontrak **ACTIVE** milik mission → **Detail →**.
4. Salin `scope_contract_id` dari JSON detail, mis. `scope-20d48f14-6613-470e-98bd-9f2c67494055`.

> Jika satu mission punya >1 scope ACTIVE, pilih yang sesuai target (mis. "Kontrak owasp juice").
> Untuk jalur store lokal, pilihan scope tidak mengubah resolusi dispatcher (envelope hanya
> terikat ke `orchestration_id`), tapi tetap pilih yang bermakna agar audit rapi.

---

## 4. Terbitkan grant (aksi otorisasi manusia)

1. Menu kiri → **Autonomy Envelope**.
2. Isi:
   - **Mission ID** — mis. `mission-gmo-85b07785-ff73-42ee-8a11-0b7f8c536777`
   - **Scope contract ID** — dari langkah 3
   - **Level** — **L3 (exploitation)** (default; L3 adalah level untuk `validation`/`exploitation`)
   - **Authorization reference** — teks bermakna, mis.
     `L3 autonomy envelope untuk LAB loopback online-exploitation (OWASP Juice Shop 127.0.0.1:3000)`
   - **Berlaku sampai (opsional)** — kosongkan untuk TTL default (**1 tahun**), atau isi
     jangka pendek untuk uji terbatas (**disarankan** untuk LAB).
3. (Opsional) klik **"Periksa grant aktif"** untuk memastikan belum ada grant aktif.
4. Klik **"Terbitkan & setujui"** → setujui dialog konfirmasi. Ini **keputusan otorisasi
   Anda**; approver tercatat = principal yang login.
5. Console menampilkan **"Envelope L3 diterbitkan & disetujui"** beserta JSON grant.
   **Salin seluruh JSON grant** (berisi `grant_id`, `scope_contract_id`, `authorized_level`,
   `approver`, `valid_from`, `valid_until`, `status`, `integrity`, dst).

---

## 5. Install grant sebagai envelope ter-seal (sisi pentest)

Simpan JSON grant ke file (mis. `grant.json`), lalu jalankan bridge **dari direktori
`mission_orchestrator/`**:

```powershell
python install_autonomy_envelope.py `
  --orchestration-id paorch-396d2c41750b1afcc5fa583a7001d412cb457a60cff97439 `
  --grant-json grant.json `
  --expect-mission-id mission-gmo-85b07785-ff73-42ee-8a11-0b7f8c536777
```

- `--orchestration-id` — orchestration dari mission (lihat **Lampiran A** cara menemukannya).
- `--expect-mission-id` — pengaman: bridge menolak jika `mission_id` grant tidak cocok.
- Bridge **tidak** menerbitkan/menyetujui apa pun; ia memetakan grant → envelope ter-seal,
  terikat ke `orchestration_id`, lalu menulisnya ke
  `data/pentest_subsystem_autonomy_envelopes/<orchestration_id>.json`.

Output memuat `summary` dengan `verifies: true` dan `exploitation_in_envelope_now: true`.

Cek kapan saja tanpa menulis:

```powershell
python install_autonomy_envelope.py --orchestration-id paorch-396d2c41... --show
```

---

## 6. Verifikasi dispatcher melihat envelope

Store dibaca **per-request** oleh `:8790` — **tidak perlu restart** jika build yang
berjalan sudah memuat pembaca store (lihat Lampiran B untuk kasus satu-kali).

Cek via workspace exploitation:

```powershell
curl.exe -s "http://127.0.0.1:8790/api/pentest/ui/exploitation/workspace?limit=500"
```

Pada konteks mission tersebut, `tool_dispatch.path_decisions[].envelope_disposition` untuk
leg tool yang menyentuh target harus berubah dari **`DENIED` → `IN_ENVELOPE`**.

Atau buka panel **http://127.0.0.1:8790/pentest/exploitation/** → kartu **"Tool Dispatch
Otonom"**.

---

## 7. Perilaku setelah envelope aktif

Saat jalur exploitation dijalankan **armed** (`POST /api/pentest/ui/exploitation/run`
dengan `{"orchestration_id": "...", "force": true}`, atau lewat orchestrator):

| Jenis leg | Perilaku di dalam envelope |
|---|---|
| Read-only probe (Stage-6) | **Auto** lewat gateway (loopback, GET/HEAD) |
| Read-active / BAC read (non-L3) | **Auto** lewat gateway di dalam envelope |
| Fuzzing / mutation / destructive (L3) | **Mencetak kartu L3 PENDING** → **wajib Anda setujui** di panel `:8790` |

Setelah Anda approve kartu di panel, kartu menjadi **APPROVED** (token single-use tercetak,
`authorization_minted` tetap `false`). **Approve ≠ aktuasi:** payload baru terkirim saat
token dikonsumsi oleh langkah aktuasi (online loop / runner), bukan oleh pencetakan kartu.

> **Jangan pernah** meng-approve kartu L3 selain Anda sendiri. Dispatcher tidak pernah
> auto-approve; approver pada kartu harus principal manusia dengan jeda waktu wajar.

---

## 8. Mencabut / mengakhiri grant

- **Kedaluwarsa:** lewat `valid_until` → `evaluate_dispatch_envelope` gagal di rule
  `ENVELOPE-WINDOW` → dispatcher kembali DENIED (fail-closed).
- **Cabut lebih awal:** di GSS turunkan/cabut grant (downgrade / revoke pada plane AL-025),
  lalu hapus file envelope lokal:
  `data/pentest_subsystem_autonomy_envelopes/<orchestration_id>.json`.
- **Emergency stop** GSS aktif → semua disposition jadi `DENIED`.

---

## 9. Troubleshooting

| Gejala | Kemungkinan sebab | Tindakan |
|---|---|---|
| `envelope_disposition = DENIED` setelah install | `:8790` belum memuat wiring pembaca store | Restart `:8790` **sekali** (Lampiran B), lalu cek lagi |
| `install --show` → `installed: false` | File tidak ada / `orchestration_id` salah / store_dir beda | Pastikan `--orchestration-id` benar; store ada di `data/pentest_subsystem_autonomy_envelopes/` |
| Bridge: "grant did not map to a verifiable autonomy envelope" | JSON grant tidak lengkap / rusak | Salin ulang JSON **utuh** dari console (termasuk blok `integrity`) |
| Bridge: "grant mission_id ... != --expect-mission-id" | Salah mission | Terbitkan grant untuk mission yang benar |
| `REVIEW_REQUIRED` bukan `IN_ENVELOPE` | Level grant < level yang diminta kapabilitas | Terbitkan grant **L3** (bukan L1/L2) |
| Penerbitan 404 "No active scope contract" | Mission tak punya scope ACTIVE di GSS | Buat/aktifkan scope contract mission dulu |

---

## Lampiran A — Menemukan `orchestration_id` sebuah mission

`orchestration_id` (`paorch-...`) muncul di workspace exploitation:

```powershell
curl.exe -s "http://127.0.0.1:8790/api/pentest/ui/exploitation/workspace?limit=500"
```

Cari konteks dengan `mission.mission_id` yang dituju; ambil `orchestration_id`-nya.

---

## Lampiran B — Catatan satu-kali setelah menambah seam pembaca store

Jika proses `:8790` yang berjalan di-restart **sebelum** wiring pembaca store ditulis
(`exploitation_online_first.resolve_mission_envelope` membaca
`autonomy_envelope_store`), ia masih memuat kode lama dan akan tetap `DENIED` meski
envelope sudah di-install. **Restart `:8790` satu kali** agar memuat pembaca store. Setelah
itu store dibaca per-request; penerbitan/instalasi grant berikutnya **tidak** perlu restart.

---

## Lampiran C — Contoh nyata (tervalidasi di LAB)

Mission OWASP Juice Shop, 2026-12-16:

- `mission_id`: `mission-gmo-85b07785-ff73-42ee-8a11-0b7f8c536777`
- `scope_contract_id`: `scope-20d48f14-6613-470e-98bd-9f2c67494055` (Kontrak owasp juice)
- `orchestration_id`: `paorch-396d2c41750b1afcc5fa583a7001d412cb457a60cff97439`
- Grant: `glevel-1243b357-...`, level **L3**, approver `local-test-operator`, status ACTIVE.

Hasil: envelope `IN_ENVELOPE`; run armed → 4 leg read-only **auto** + **6 kartu L3
fuzzing** PENDING; operator menyetujui 6 kartu di panel (jeda ~17 dtk, approver manusia);
`authorization_minted=false`, `l3_auto_approved=false`; payload fuzzing **belum** terkirim
(`consumed_at=null`). Sesuai seluruh invariant.

---

### File terkait
- `pentest_subsystem/autonomy_envelope_store.py` — store ter-seal (read/write/verify, fail-closed).
- `install_autonomy_envelope.py` — bridge install grant → envelope.
- `pentest_subsystem/gss_autonomy_client.py` — mapper grant → envelope (`grant_to_autonomy_envelope`).
- `pentest_subsystem/orchestration/autonomy_envelope.py` — kontrak + `evaluate_dispatch_envelope` (AL-025 fail-closed).
- `pentest_subsystem/exploitation_online_first.py` — `resolve_mission_envelope` (membaca store).
- Sisi GSS: `aptsGS/app/main.py` (POST/GET `/api/governance/authorization-level/grant`), `aptsGS/app/governance_service.py` (`issue_authorization_level_grant`), console **Autonomy Envelope**.
