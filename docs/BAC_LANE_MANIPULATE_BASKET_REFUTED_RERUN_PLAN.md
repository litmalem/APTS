# BAC Lane — Rencana Re-run Ter-arm untuk Membuktikan Sebab `REFUTED` (Manipulate Basket)

Status: **rencana** (belum dieksekusi). Tujuan: membuktikan secara deterministik **mana** dari
tiga perilaku live yang membuat run WRITE dua-langkah (`basket_item_reassign`) selalu `REFUTED`
di OWASP Juice Shop, padahal engine hijau di test.

Konteks hasil diagnosa (read-only):
- Mission `mission-gmo-9aa5cebc-22ea-4023-97e5-ca7b27c2b66b`
  (`paorch-1f452e38c26fa399b79552d9e1b2569a1339fb4c95d3bdcf`), target `http://127.0.0.1:3000`.
- 2 identitas APPROVED: `ident-df0f6e4745320856`, `ident-e719dced6a859ace`.
- Seed sudah benar: `basket_item_reassign`. Mission ini **belum ARMED** → semua kandidat
  `WRITE_INELIGIBLE` (zero send). Mission saudara yang ter-arm → terkirim tapi `refuted:2`.
- Keputusan verdict (intent=None), `active_exploitation_execution.py:957-1026`:
  V1 FAIL (create/reassign non-2xx) **atau** delta `Products` basket korban kosong → `REFUTED`.

## Hipotesis yang akan diuji
1. **PUT solve-on-attempt tanpa persist** — `PUT /api/BasketItems/:id` memicu solve
   `basketManipulateChallenge` pada percobaannya, tapi tidak memindahkan `BasketId` lintas-pemilik
   → basket korban tak berubah → delta kosong → `REFUTED`. (paling mungkin)
2. **V1 FAIL** — step create atau reassign balas non-2xx di build Juice ini.
3. **Mismatch bentuk observasi** — item benar pindah, tapi bentuk `data.Products` di
   `/rest/basket/:id` tidak terproyeksi sebagai delta oleh `StateObserver`.

## Mekanisme capture (tanpa melonggarkan invariant)
Gateway hanya menyimpan evidence hash-only dan digest `s0/s1` tertimpa (PK=`candidate_id`), jadi
tambahkan **tracing transport ber-gate ENV** yang hanya *mencatat* lalu-lintas yang sudah lewat
gateway (read-only, tidak mengubah perilaku, tidak mint, LAB/loopback tetap).

Edit (aditif, sementara) di `mission_orchestrator/pentest_subsystem/bac_lane_service.py`,
`run_write_lane_worker` — ganti dua instansiasi `RawLoopbackTransport()` jadi:

```python
import os, json, time
class _TracingTransport(RawLoopbackTransport):
    _PATH = os.environ.get("APTS_BAC_WRITE_TRACE")  # set → aktif; unset → inert
    def request(self, *a, **kw):
        resp = super().request(*a, **kw)
        if self._PATH:
            try:
                with open(self._PATH, "a", encoding="utf-8") as f:
                    f.write(json.dumps({
                        "t": time.time(),
                        "method": kw.get("method") or (a[0] if a else None),
                        "url": kw.get("url") or (a[1] if len(a) > 1 else None),
                        "status": getattr(resp, "status_code", None) or (resp.get("status_code") if isinstance(resp, dict) else None),
                        "body": (resp.get("body_json") if isinstance(resp, dict) else None),
                    }, default=str)[:4000] + "\n")
            except Exception:
                pass
        return resp
```
(Sesuaikan signature `request(...)` dengan `RawLoopbackTransport` yang sebenarnya; kalau methodnya
bukan `request`, bungkus method kirim yang dipakai `IdentityProvider.authorize`.)
Aktif hanya bila `APTS_BAC_WRITE_TRACE` di-set ke sebuah path di scratchpad. **Hapus edit ini
setelah diagnosa.** Jangan commit.

## Langkah eksekusi (berurutan)

### 0. Prasyarat
- Juice Shop hidup di `http://127.0.0.1:3000`, environment LAB, kill-switch off.
- Restart `:8790` **setelah** menambah tracing transport, dengan ENV:
  `APTS_BAC_WRITE_TRACE=C:/Users/litma/AppData/Local/Temp/claude/s/429363776378/scratchpad/bac_write_trace.jsonl`
- Kosongkan file trace sebelum run.

### 1. Snapshot baseline basket (read-only, di luar gateway OK karena hanya GET)
Sebelum run, catat isi basket **penyerang** dan **korban** sebagai pembanding manual:
login tiap identitas → `GET /rest/basket/{bid}` → simpan `data.Products`. (bid didapat dari
field `bid` respons `POST /rest/user/login`.) Catat juga status challenge:
`GET /api/Challenges?name=Manipulate%20Basket` → `solved` true/false.

### 2. ARM WRITE tier (langkah governance manusia)
`POST /api/pentest/ui/bac/lane/arm-write`
```json
{"orchestration_id":"paorch-1f452e38c26fa399b79552d9e1b2569a1339fb4c95d3bdcf",
 "target_origin":"http://127.0.0.1:3000","actor":"<nama aktor governance>","reason":"diagnose refuted"}
```
Verifikasi: `plan-write` mengembalikan `write_tier_arming.state == "ARMED"`.

### 3. Plan → Request L3 → Run (tiga tombol, atau auto-write)
Tombol 1·2·3 di panel, atau satu panggilan:
`POST /api/pentest/ui/bac/lane/auto-write`
```json
{"orchestration_id":"paorch-1f452e38c26fa399b79552d9e1b2569a1339fb4c95d3bdcf",
 "target_value":"http://127.0.0.1:3000","write_seed":{"preset":"basket_item_reassign"}}
```

### 4. Approve kartu L3 (langkah manusia)
Di `/pentest/l3-approvals/`, approve 2 kartu `CONTROLLED_STATE_MUTATION` untuk kandidat M1 BOLA
(`cand-b69239d5a31bafe4`, `cand-49b7fa455a69be58`) sebelum await timeout. Worker otomatis
mengaktuasi tiap kandidat yang di-approve lewat gateway.

### 5. Snapshot sesudah + ambil trace
- Ulangi langkah 1 (basket penyerang & korban + status challenge).
- Baca `bac_write_trace.jsonl`: urutan per kandidat harus
  `GET /rest/basket/{victim}` (s0 ×2) → `POST /api/BasketItems` (create) →
  `PUT /api/BasketItems/{id}` (reassign) → `GET /rest/basket/{victim}` (s1).

## Matriks keputusan (apa yang membuktikan apa)

| Observasi di trace / snapshot | Kesimpulan |
|---|---|
| `POST /api/BasketItems` **non-2xx** atau tak ada `data.id` | Hipotesis 2 (create gagal) |
| `PUT /api/BasketItems/:id` **non-2xx** | Hipotesis 2 (reassign gagal, V1 FAIL) |
| PUT **2xx**, challenge `solved=true`, tapi `GET /rest/basket/{victim}` **tidak** bertambah produk | **Hipotesis 1** (solve-on-attempt, tak persist lintas-pemilik) |
| PUT 2xx, `GET /rest/basket/{victim}` **bertambah** produk, tapi verdict tetap `REFUTED` | **Hipotesis 3** (mismatch proyeksi `Products` di `StateObserver`) — lihat `state_observer.py` `abstract()` + `impact_verification.diff` |
| PUT 2xx + basket korban bertambah + verdict `CONFIRMED` | Bukan refute lagi — arming + preset sudah cukup |

## Tindak lanjut per hasil
- **Hipotesis 1**: by-design V6 jujur menolak (scoreboard ≠ dampak teramati). Pilihan: (a) terima
  bahwa Manipulate Basket tak punya dampak state lintas-pemilik yang teramati di build ini →
  dokumentasikan; (b) tambah jalur observasi alternatif (mis. observasi item milik penyerang
  hilang / berpindah) sebagai bukti dampak — **tetap state-differential, bukan scoreboard**.
- **Hipotesis 2**: perbaiki body/urutan step (mis. `quantity`, header, `created_id_path`) agar
  cocok dengan kontrak Juice build ini; tambah preset varian di `bac_write_spec_catalog.py`
  (DATA, bukan aturan engine).
- **Hipotesis 3**: perbaiki `observe_attributes`/`observation_root`/`volatile` preset supaya
  perubahan nyata terproyeksi; ini perubahan DATA preset, oracle 7.1x tak disentuh.

## Pembersihan
- Unset `APTS_BAC_WRITE_TRACE`, hapus tracing transport, restart `:8790`.
- Pertimbangkan **disarm-write** mission bila tak dipakai lagi (`/lane/disarm-write`).
- Trace di scratchpad bisa dibuang.

## Batasan invariant yang dijaga
- Semua write tetap lewat **gateway** (inv. 4); tracing hanya membaca lalu-lintas yang sudah
  lewat gateway. Tidak ada I/O jaringan ditambah ke agent Stage 5.x.
- Arming + L3 tetap **keputusan manusia** (inv. 3 & 5); tidak ada token di-mint otomatis.
- LAB ∧ loopback ∧ RoE ∧ per-aksi L3 ∧ kill-switch tetap jadi syarat aktuasi.
- Perubahan diagnostik bersifat **aditif, ber-gate ENV, sementara, tidak di-commit**.
