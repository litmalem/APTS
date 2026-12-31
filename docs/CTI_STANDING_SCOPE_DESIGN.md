# Desain: Standing Scope untuk CTI_SOURCE_READ

Status: **S1–S5 diimplementasi (2026-12-31), belum di-commit.** S6 (live) menyusul.
Migrasi `sql/05_*` **sudah** diterapkan ke DB live (2026-12-31, backup `aptsGS/data/governance.before-standing-cti-20261231100840.sqlite3`); GSS sudah di-restart dengan kode baru.
Tanggal: 2026-12-31

Implementasi: `app/scope_binding.py` (fungsi murni), `app/models.py` (`binding_mode`,
`mission_id_prefix`), `app/governance_service.py` (create/evaluate/revalidate),
`app/repositories.py`, `app/console_api.py` (revisi wajib mempertahankan mode),
`sql/05_standing_cti_scope.sql` + `_sqlite.sql`, `scripts/apply_standing_cti_scope_migration.py`,
`tests/test_standing_cti_scope.py` (37 test). S5: `gss_web/static/app.js` + `style.css` (mode binding, prefix, badge STANDING CTI), `tests/test_standing_cti_scope_console.py` (4 test).

**S6 LIVE tervalidasi (2026-12-31):** scope `scope-2aabcfc2-6ce3-4de7-9197-a8fec58b2427` (6 sumber, s/d 2027-01-31) dibuat manusia; ke-6 sumber Vulndesk `auto_update=true`. Misi `auto-cti-ctid-cve-attack-20261231132505-a7874bd3`: GSS ALLOW (ACTION_CONSTRAINT_ALLOW, SOURCE_ALLOWLIST_MATCH) + revalidasi lolos → COMPLETED, `last_success_at` 2026-12-31T13:25:14Z, HEALTHY.

## 1. Masalah

Adaptive scheduler Vulndesk Web (`Vulndesk/Vulndesk_Web/adaptive_scheduler.py`) mendeteksi
perubahan sumber (mis. nvd-cve: 16 CVE berubah, 2026-12-31) tetapi tidak bisa menyinkronkan
secara otonom:

1. Tidak ada scope contract di GSS yang mengizinkan `CTI_SOURCE_READ` (DB `apts_governance`).
2. Walaupun dibuat, scope contract terikat ke **satu** `mission_id`:
   - `governance_service.py:328` → `SCOPE_MISSION_MISMATCH` saat evaluate.
   - `governance_service.py:960` → `CURRENT_SCOPE_MISSION_MISMATCH` saat revalidate (pre-dispatch).
   - Scheduler membuat mission ID baru tiap sync (`auto-cti-<source>-<stamp>-<hash>`), dan
     Vulndesk menolak mission ID yang dipakai ulang. Jadi satu scope = maksimum satu sync.

Hasilnya: sejak 2026-08-29 nvd-cve tidak pernah sukses sync (`last_success_at = null`).

## 2. Tujuan & non-tujuan

Tujuan: satu scope contract yang disetujui manusia sekali, berlaku untuk banyak misi sync CTI
otomatis, **hanya** untuk pembacaan sumber CTI publik yang di-allowlist.

Non-tujuan / tidak boleh berubah:
- Scope mission-bound yang sudah ada (pentest, recon, delegation, execution) — perilaku identik.
- Invariant 3 CLAUDE.md: keputusan otorisasi tetap deterministik di GSS; scheduler tidak
  memutuskan apa pun, tidak memanggil `SourceSyncConnector` langsung.
- Fail-closed: semua gate lain (emergency stop, policy aktif, allowlist sumber, action
  constraint, risk ≤ max_risk_level, revalidasi pre-dispatch) tetap berlaku.

## 3. Desain yang diusulkan

### 3.1 Mode ikatan baru pada scope contract

Tambah kolom eksplisit (bukan di `metadata_json`, agar otoritas tidak hidup di field bebas):

| Kolom | Tipe | Default | Arti |
|---|---|---|---|
| `binding_mode` | `ENUM('MISSION','STANDING_CTI')` | `'MISSION'` | `MISSION` = perilaku sekarang |
| `mission_id_prefix` | `VARCHAR(64) NULL` | `NULL` | wajib untuk `STANDING_CTI`, mis. `auto-cti-` |

Untuk `STANDING_CTI`, kolom `mission_id` tetap diisi (NOT NULL) dengan ID label, mis.
`standing-cti-nvd`, agar skema & audit lama tetap valid. Migrasi untuk MariaDB
(`sql/`) **dan** SQLite (`03_governance_sqlite_schema.sql` + migrasi), default `MISSION`
sehingga semua baris lama tidak berubah makna.

### 3.2 Validasi saat pembuatan (`ScopeContractCreate`)

Scope `STANDING_CTI` ditolak saat dibuat bila salah satu tidak terpenuhi:

- `targets` kosong (tidak ada target jaringan apa pun).
- Semua `action_constraints` ber-`action_class = CTI_SOURCE_READ`; kelas lain → error.
- `sources` tidak kosong; setiap sumber `source_type = CTI`, `allowed = true`,
  `constraints.read_only = true`. Wildcard sumber tidak diizinkan.
- `valid_until` wajib dan ≤ `valid_from + 90 hari` (perpanjangan = revisi baru, disetujui ulang).
- `approved_by` wajib dan berbeda dari actor sistem (bukan `CTI-A02`, bukan scheduler).
- `mission_id_prefix` wajib, cocok `^[a-z0-9][a-z0-9-]{2,40}-$`.

`binding_mode` dan `mission_id_prefix` masuk ke core yang di-hash untuk `contract_hash`
(version-bump eksplisit skema hash scope; scope lama dihitung dengan core lama/`MISSION`
sehingga hash-nya tidak berubah).

### 3.3 Aturan evaluasi (`_evaluate_authorization_tx`)

Ganti pemeriksaan tunggal di baris 328 dengan fungsi murni `scope_mission_binding(scope, request)`:

```
MISSION      : ok  ⇔ scope.mission_id == request.mission_id            (perilaku lama)
STANDING_CTI : ok  ⇔ request.action_class      == CTI_SOURCE_READ
                   ∧ request.subject_component == "CTI-A02"
                   ∧ request.resource_type     == "CTI_SOURCE"
                   ∧ request.scope_contract_id == scope.scope_contract_id   (wajib eksplisit)
                   ∧ request.mission_id.startswith(scope.mission_id_prefix)
```

Kode alasan DENY baru (deterministik): `STANDING_SCOPE_ACTION_CLASS_FORBIDDEN`,
`STANDING_SCOPE_SUBJECT_FORBIDDEN`, `STANDING_SCOPE_MISSION_PREFIX_MISMATCH`,
`STANDING_SCOPE_REQUIRES_EXPLICIT_ID`. Catatan: `find_active_scope_for_mission` **tidak**
pernah mengembalikan scope standing (filter `binding_mode='MISSION'`), jadi scope standing
hanya terpakai bila dirujuk eksplisit.

Gate lain tidak berubah: `_scope_active`, `source_allowed`, `find_action_constraint`, risk,
emergency stop, `_policy_active`, AL-025 level gate.

### 3.4 Revalidasi pre-dispatch (baris 960)

Pakai fungsi `scope_mission_binding` yang sama → `CURRENT_SCOPE_MISSION_MISMATCH` hanya bila
binding gagal. Revoke/suspend/versi berubah pada scope standing langsung memblok semua misi
yang belum dispatch (perilaku `CURRENT_SCOPE_NOT_ACTIVE` / `CURRENT_SCOPE_VERSION_CHANGED`
yang sudah ada).

### 3.5 Audit & UI

- Event audit `POLICY_DECISION_ISSUED` menambah `scope_binding_mode` di payload.
- Konsol GSS: badge "STANDING CTI" + kolom "misi yang memakai scope ini" (query
  `gov_authorization_requests` by `scope_contract_id`).

### 3.6 Sisi Vulndesk / CTI

Tidak ada perubahan kode yang diperlukan:
- `PolicyDecisionBinding` di `cti_subsystem_orchestrator.py:531` mengikat decision ke
  `runtime.mission_id` (misi auto itu sendiri) — tetap cocok.
- Operator men-set di **API Eksternal → Ubah** untuk nvd-cve: `auto_update = true`,
  `auto_scope_contract_id = <id scope standing>`.
- Scheduler sudah mencegah sync paralel per sumber (`SYNC_IN_PROGRESS`) dan interval
  minimum = SLA/8 (nvd-cve: 3 jam).

## 4. Contoh scope (setelah implementasi)

```json
{
  "mission_id": "standing-cti-public",
  "binding_mode": "STANDING_CTI",
  "mission_id_prefix": "auto-cti-",
  "name": "Standing CTI public source read",
  "policy_set_id": "default-policy",
  "valid_from": "2027-01-01T00:00:00Z",
  "valid_until": "2027-03-31T23:59:59Z",
  "created_by": "<operator>",
  "approved_by": "<approver manusia>",
  "targets": [],
  "sources": [
    {"source_id": "nvd-cve", "source_type": "CTI", "allowed": true, "constraints": {"read_only": true}},
    {"source_id": "nvd-cpe", "source_type": "CTI", "allowed": true, "constraints": {"read_only": true}},
    {"source_id": "mitre-attack", "source_type": "CTI", "allowed": true, "constraints": {"read_only": true}}
  ],
  "action_constraints": [
    {"action_class": "CTI_SOURCE_READ", "action_name": "INCREMENTAL_FETCH", "effect": "ALLOW",
     "max_risk_level": "LOW", "requires_approval": false,
     "constraints": {"read_only": true, "target_actuation": false}}
  ]
}
```

Scope ini dibuat oleh manusia lewat konsol GSS, bukan oleh Claude/kode.

## 5. Risiko & mitigasi

| Risiko | Mitigasi |
|---|---|
| Scope standing dipakai untuk aksi non-CTI | Validasi create (hanya CTI_SOURCE_READ, targets kosong) + gate evaluate per-request |
| Persetujuan "selamanya" | `valid_until` wajib ≤ 90 hari; perpanjangan = revisi yang disetujui ulang |
| Komponen lain meniru prefix mission | Wajib `subject_component = CTI-A02` + `scope_contract_id` eksplisit; sumber tetap allowlist |
| Banjir sync | Interval adaptif scheduler + `SYNC_IN_PROGRESS` + `max_pages` sumber |
| Regresi scope lama | Default `MISSION`; semua test `SCOPE_MISSION_MISMATCH` lama harus tetap hijau |

## 6. Rencana implementasi (setelah disetujui)

1. **S1 — Skema**: migrasi MariaDB + SQLite (`binding_mode`, `mission_id_prefix`), repository
   membaca kolom; `find_active_scope_for_mission` filter `MISSION`.
2. **S2 — Model & validasi create**: field baru di `ScopeContractCreate` + validator §3.2;
   core hash ber-version.
3. **S3 — Gate**: fungsi murni `scope_mission_binding` dipakai di evaluate (328) dan
   revalidate (960); kode alasan baru.
4. **S4 — Test** (`aptsGS/tests/`, pola acceptance gate): scope lama tak berubah; standing
   ALLOW untuk CTI-A02/prefix cocok; DENY untuk tiap kondisi §3.3; revoke → revalidasi DENY;
   create ditolak untuk tiap pelanggaran §3.2.
5. **S5 — Konsol GSS**: form pilih mode + badge.
6. **S6 — Live**: operator membuat scope standing → set nvd-cve `auto_update` →
   tunggu probe berikut → misi `auto-cti-nvd-cve-*` COMPLETED, `last_success_at` terisi.

## 7. Catatan terpisah

Konfigurasi nvd-cve saat ini `cwe_id = CWE-20`, `max_pages = 1`, `page_size = 500`:
sync incremental hanya akan mengambil CVE CWE-20, ≤ 500 per run. Perlu ditinjau sebelum S6
agar auto-update benar-benar memperbarui data NVD.
