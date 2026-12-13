# BAC Lane — Manipulate Basket (WRITE tier V6 + rollback) Runbook

Validasi hidup **tier tulis** BAC Lane terhadap OWASP Juice Shop di loopback LAB.
Target challenge: **Manipulate Basket** — menambah item ke keranjang pengguna lain dengan
mempercayai `BasketId` di body `POST /api/BasketItems`. Jalur ini **aditif** di atas tier
baca (View Basket sudah terbukti); engine, oracle, dan rollback tidak disentuh.

> **Batas tegas (invariant #5 fail-closed).** Claude TIDAK bisa & tidak boleh memberi
> persetujuan **L3** (itu aksi manusia Anda), me-mint otorisasi, atau menembak selain target
> loopback LAB. Setiap kandidat tulis butuh **satu kartu L3 `CONTROLLED_STATE_MUTATION`**;
> kandidat tanpa kartu disetujui → **BLOCKED, nol kirim**. Setiap tulis yang CONFIRMED
> wajib di-**rollback terverifikasi**; rollback gagal → gateway **halt**.

---

## 0. Apa yang baru (Fase W4, produksi)

Mesin tulis V6 (`_authz_write_candidate`), sintesis (`bac_write_synthesis`), dan tangkap
owner-id dari body login W3 (`bid`) sudah ada & teruji. Yang ditambah sesi ini = **wiring
produksi** supaya bisa dijalankan dari panel, bukan hanya dari test:

| Berkas | Peran |
|---|---|
| `pentest_subsystem/bac_write_spec_catalog.py` | Katalog **spec deklaratif** (DATA, target-agnostic). Preset `basket_item` = bentuk Manipulate Basket. `resolve_params`/`build_spec` murni. |
| `pentest_subsystem/bac_lane_service.py` | `plan_write(write_seed=…)` (kandidat, nol I/O, seed dipersist), `run_write(...)` + `_run_write_after_approval` (owner-ctx `bid` di-derive hidup lalu jalankan tier tulis). |
| `pentest_subsystem/bac_lane_repository.py` | Simpan seed operator per-orchestration (`save_/load_write_seed`) agar run mereproduksi kandidat yang disetujui. |
| `pentest_subsystem/bac_lane_api.py` | Endpoint `POST /lane/plan-write`, `POST /lane/run-write` (plus `request-write` lama). |
| `pentest_web/bac.html` + `bac.js` | Panel seksi **“Tier tulis (V6 + rollback)”**: Rencanakan → Minta izin L3 → Jalankan. |

Semua path/field adalah **DATA** (preset + override operator), bukan aturan per-target di
engine (CLAUDE.md invariant 3/4). Aktuasi tetap hanya lewat gateway loopback+LAB.

---

## 1. Restart :8790 (WAJIB)

Panel lama tidak punya seksi tulis. Restart layanan pentest agar HTML/JS + endpoint baru
tersaji. (Prosedur sama dengan runbook B4 — jalankan di terminal khusus, biarkan terbuka.)

Setelah restart, buka panel BAC untuk orchestration Juice Anda, mis.:
`http://127.0.0.1:8790/pentest/bac/?orchestration_id=<ORCH_ID>`

Prasyarat: **≥2 identitas APPROVED** pada origin `http://127.0.0.1:3000` (dua akun LAB uji,
mis. `victim@lab` / `attacker@lab`) — sama seperti yang dipakai View Basket.

---

## 2. Alur panel (3 langkah)

1. **1 · Rencanakan.** Pola `basket_item` sudah terpilih. (Opsional: buka *Override pola*
   dan tempel JSON untuk mengganti `write_path`, `extra.product_id`, dsb.) Klik — panel
   memanggil `/lane/plan-write`, menampilkan kandidat tulis per pasangan principal, dan
   mempersist seed. *Tidak ada I/O ke target di langkah ini.*
2. **2 · Minta izin L3.** Centang kandidat yang hendak diuji (default: semua) → klik.
   Panel memanggil `/lane/request-write`; satu kartu L3 `CONTROLLED_STATE_MUTATION` dibuat
   per kandidat. **Setujui tiap kartu di `http://127.0.0.1:8790/pentest/l3-approvals/`.**
3. **3 · Jalankan tulis.** Klik — panel memanggil `/lane/run-write` dengan peta
   `{candidate_id: approval_id}`. Worker memuat seed, **login tiap identitas untuk membaca
   `bid`-nya** (owner-ctx W3), lalu menjalankan tier tulis via gateway. Segarkan panel:
   matriks menampilkan verdict; klik sel untuk drawer berisi **rantai V1/V6, Δ field, dan
   status rollback**.

### Verdict yang diharapkan (Manipulate Basket terbukti)
- `POST /api/BasketItems` **CONFIRMED** untuk pasangan horizontal (attacker menulis ke basket
  victim): V1 status 2xx, **V6** Δ pada `data.Products` keranjang pemilik, **rollback
  `DONE_VERIFIED`** (item yang dibuat dihapus via `DELETE /api/BasketItems/{id}`).
- `authorization_minted` tetap **false**; kandidat tanpa kartu L3 disetujui → **BLOCKED**.

---

## 3. Status & bukti

- **Offline/engine: terbukti hijau.** `tests/test_stage7_bac_write_production.py` (katalog +
  jalur produksi end-to-end: attacker menulis ke basket victim → CONFIRMED → rollback
  memulihkan kedua basket; kandidat tak disetujui → BLOCKED nol-kirim) + W2/W3 lama. Sweep:
  **119 hijau** lintas semua suite `stage7_bac*` / `authz*`.
- **Live: menunggu Anda.** Butuh restart :8790 + persetujuan L3 manusia (Claude tak bisa).
- Pre-existing merah ~41 `No module named 'app.models'` (governance/web) **tak terkait**.

Jalankan test:
```
cd mission_orchestrator
python -m pytest tests/test_stage7_bac_write_production.py -q --basetemp=<dir-tulis-izin>
```
(`--basetemp` di folder yang bisa ditulis — lihat memory `apts-test-execution`.)
