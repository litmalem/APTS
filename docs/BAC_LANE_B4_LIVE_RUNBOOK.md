# BAC Lane — B4 Live Validation Runbook (Juice Shop, LAB)

Validasi hidup lapis **B1–B6 + M2** terhadap OWASP Juice Shop di loopback. Tujuan: BAC
Lane menemukan & membuktikan Broken Access Control **secara otomatis & general** (discovery
SPA/API otomatis + observasi own-id + oracle DMI-AT), bukan dengan seed/aturan per-target.

> **Batas tegas (invariant #5 fail-closed).** Claude TIDAK bisa & tidak boleh:
> memberi persetujuan **L3** (itu aksi manusia Anda), me-mint otorisasi, atau menembak
> selain target loopback LAB. Run hidup di bawah kendali Anda; Claude hanya menyiapkan.

---

## 0. Pre-flight (sudah dicek 2026-12-12)

| Item | Status |
|---|---|
| Juice Shop `http://127.0.0.1:3000/` | **UP (HTTP 200)** |
| Pentest web `http://127.0.0.1:8790/` | **UP (HTTP 200)** — tapi memuat **kode lama** (pra-edit) |
| Wiring lane→gateway | `run_lane_worker(... discover_surface=True, probe_object_ids=True)` ✔ |
| Test | 22 acceptance + 184 regression **hijau** |

**Karena :8790 yang berjalan memuat kode lama, WAJIB restart dulu** agar discovery otomatis
+ probe own-id (M2) aktif. Tanpa restart, panel masih berperilaku lama.

---

## 1. Restart layanan :8790

Jalankan di satu **terminal khusus** (proses ini memblokir/menyajikan; biarkan terbuka).

Hentikan instance lama (yang listen di :8790):

```powershell
Get-NetTCPConnection -LocalPort 8790 -State Listen | Select-Object -Expand OwningProcess -Unique | ForEach-Object { Stop-Process -Id $_ -Force }
```

Jalankan ulang dengan kode baru:

```powershell
cd D:\APTS\mission_orchestrator; python run\pentest_subsystem.py --port 8790
```

Verifikasi hidup kembali (terminal lain):

```powershell
curl.exe -s -o NUL -w "HTTP %{http_code}`n" http://127.0.0.1:8790/
```

---

## 2. Buka panel BAC Lane

Buka orchestration yang sudah punya ≥2 identitas DMI-AT ter-APPROVE terhadap Juice:

```
http://127.0.0.1:8790/pentest/bac/?orchestration_id=paorch-b4b53c58421c2102da015fda4241eed21b45c296ae218c20
```

Pastikan di panel:
- **≥2 identitas** berstatus **APPROVED** (DMI-AT butuh minimal 2 principal; idealnya 2 user
  rank sama untuk horizontal BOLA, mis. dua akun user Juice yang Anda daftarkan di LAB).
- Status lane bukan `NEEDS_IDENTITIES`.
- **Tidak perlu** isi "Endpoint seed (LAB)" — biarkan kosong; discovery mengisi otomatis.

---

## 3. Jalankan tier BACA (READ) + setujui L3

1. Klik **jalankan tier baca / request-run** (READ tier).
2. Lane akan: discovery sisi-gateway (ambil `/` + bundle JS Juice, ekstrak endpoint) →
   crawl ter-autentikasi per principal → **pass-2 probe own-id** (ambil objek milik tiap
   principal, mis. `/rest/basket/<id-sendiri>`) → evaluasi oracle DMI-AT.
3. Saat diminta **persetujuan L3** (envelope READ), **Anda** yang menyetujui di panel.
   Jangan minta Claude menyetujui.

---

## 4. Yang diharapkan (indikator sukses)

- `external_network_io_performed: true`, `loopback_enforced: true`, **`authorization_minted: false`**.
- `schema_version` run = **v2** (`...authz-run-v2`), `seed_source = ENUM_SURFACE`,
  `seeded_endpoint_count > 0` (bukti discovery mengisi permukaan).
- Matriks hasil terisi (bukan lagi "Belum ada run"): ada kandidat pada endpoint objek
  Juice, mis. `endpoint_template = /rest/basket/{id}`, `/api/Users/{id}`, dll.
- **≥1 verdict `CONFIRMED`** pada endpoint BOLA/BFLA → BAC terbukti differensial
  (bukan pencocokan string), dengan `candidate_source = ENUM`.
- Bandingkan dengan scoreboard Juice (kategori Broken Access Control) untuk konteks.

Catat untuk laporan: `run_id`, `summary` (confirmed/refuted/indeterminate/blocked),
jumlah `authz_record_refs`, dan endpoint yang CONFIRMED.

---

## 5. Kalau matriks tetap kosong / 0 verdict — diagnosa

| Gejala | Kemungkinan sebab | Tindakan |
|---|---|---|
| Panel masih perilaku lama | :8790 belum restart | Ulangi langkah 1 |
| `seeded_endpoint_count = 0` | Bundle JS tak ter-fetch (CSP/relatif aneh) atau `/` bukan SPA shell | Cek log :8790; pastikan Juice `/` memuat `<script src>` same-origin |
| Discovery isi endpoint, tapi 0 own-id | own-id tak muncul di body endpoint konkret (whoami/list) | Gap bootstrap own-id (lihat §gap) — perlu login-response capture |
| Semua `INDETERMINATE` | respons tak terparse / oracle tak yakin | normal fail-closed; bukan exploited |
| `BLOCKED`, requests 0 | gate fail-closed gagal (bukan LAB / bukan loopback / L3 belum / kill-switch) | cek RoE `active_exploitation_allowed`, environment=LAB, allowlist `127.0.0.1:3000`, approve L3 |

---

## Gap jujur yang masih ada (bukan blocker B4, tapi catat di laporan)

- **WRITE-tier BOLA** (ubah objek milik orang lain, non-GET) butuh L3 per-aksi + rollback
  terverifikasi; masih berbasis form/hidden-id, belum body-id.
- **Bootstrap own-id**: own-id hanya teramati bila ada endpoint konkret (login/whoami/list)
  yang mengembalikannya di field owner. Bila Juice hanya mengekspos own-id di dalam
  panggilan parametric terproteksi, ada celah bootstrap.
- Belum ada kode yang di-commit (B1–B6+M2 masih di working tree).

---

## Ringkas: urutan yang Anda lakukan
1. Restart :8790 (langkah 1).
2. Buka panel orchestration (langkah 2), pastikan ≥2 identitas APPROVED.
3. Jalankan READ tier, **setujui L3** (langkah 3).
4. Baca matriks + verdict; cari `CONFIRMED` (langkah 4). Catat run_id & summary.
