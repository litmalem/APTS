# Rancangan — RL memakai BRON KG sebagai *action space* & *reward*, memanggil Fuzzing saat perlu

**Tanggal:** 2026-12-06
**Konteks acuan live:** `paorch-25c9e4313886ca9e6770593e716a8efca6ec76c2ea998ce5` (Juice Shop @ `127.0.0.1:3000`, 10 jalur CVE Angular)
**Dokumen induk:** `docs/RANCANGAN_MODUL_EXPLOITATION_RL_BRON_KG_FUZZING.md` (rancangan asli, sebagian besar sudah diimplementasi E1–E3 / F1–F4 / O1–O6). Dokumen ini **bukan** desain dari nol — ini **analisa gap + rancangan penyambungan (wiring)** agar niat "RL ber-BRON + fuzzing" benar-benar aktif di jalur produksi.

---

## 0. TL;DR

1. **Mekanisme yang Anda minta sudah 90% ADA di kode, tapi belum tersambung di entrypoint produksi.** Lapisan RL (`OnlineExploitationSession`), environment ber-BRON (`GatewayBackedEnvironment`), dan fuzzing-sebagai-macro-action (`online_exploitation_fuzzing`) semuanya sudah dibangun. Yang kurang: entrypoint `run_online_exploitation_lab` **masih merakit action space dari `exploit_primitive_library`** dan **tidak mengisi `prior_offset`/`bron_features`**, serta **tidak memasang dispatch fuzzing**. Akibatnya di run live Anda, BRON tidak benar-benar menggerakkan RL.
2. **"BRON sebagai reward" harus di-*reframe* agar tidak melanggar invariant.** BRON bersifat **deskriptif & non-kausal** (inv. 3/4). Jadi BRON **boleh** masuk reward sebagai **prior + potential-based shaping (`F_shape`)** — yang *policy-invariant* dan tidak mengubah kebijakan optimal — **tetapi reward ground-truth tetap oracle nyata** (`R_oracle`: CONFIRMED/REFUTED dari gateway). Membuat skor BRON jadi reward terminal = dilarang (`planning_score_as_reward` dipaksa `False`).
3. **Peran Fuzzing — jawaban tegas:** modul fuzzing **HANYA membuat & memeringkat payload (zero-I/O)**. **Pengiriman payload BUKAN tugas fuzzing** — pengiriman dilakukan **hanya oleh gateway** (`ActiveExploitationGateway.run_fuzzing_campaign`) di balik rantai fail-closed (dry-run → L3 approval → blast-radius budget → reversible-first → kill-switch). Lihat §5.

---

## 1. Analisa keadaan sekarang (grounded di kode)

### 1.1 Action space RL — *sumbernya salah*
`run_online_exploitation_lab()` memanggil `build_problem_from_primitives(primitive_ids)` di
[`online_exploitation_runtime.py:124`](../mission_orchestrator/pentest_subsystem/online_exploitation_runtime.py). Fungsi itu ([`:83`](../mission_orchestrator/pentest_subsystem/online_exploitation_runtime.py)) menyusun aksi dari `exploit_primitive_library` dan **hanya** mengisi `action_id, preconditions, effects, action_class, estimated_impact, http_method`.

> **Gap:** `prior_offset` dan `bron_features` **tidak diisi** → di `GatewayBackedEnvironment`, `prior()` mengembalikan offset 0 dan `Φ` memakai `chain_mapping_strength=technique_criticality=0`. BRON de facto **mati** di loop produksi walau environment-nya mendukung penuh.

### 1.2 Environment SUDAH siap BRON
[`gateway_backed_environment.py`](../mission_orchestrator/pentest_subsystem/gateway_backed_environment.py) sudah menyediakan:
- `build_problem()` menerima `prior_offset` + `bron_features={chain_mapping_strength, technique_criticality}` ([`:77`](../mission_orchestrator/pentest_subsystem/gateway_backed_environment.py)).
- `prior(mode="graph")` → offset asosiasi BRON, `is_success_probability=False` ([`:164`](../mission_orchestrator/pentest_subsystem/gateway_backed_environment.py)).
- `_potential()` (Φ) = kombinasi `chain_mapping_strength`, `technique_criticality`, `estimated_impact`, `goal_reachable_fraction` ([`:170`](../mission_orchestrator/pentest_subsystem/gateway_backed_environment.py)).
- Dinamika transisi **dari outcome nyata** (`produced_facts`), **bukan** dari STRIPS effects (effects hanya untuk masking). BRON "supplies the action menu, the prior offsets and the potential Φ — never the transition" ([`:14-19`](../mission_orchestrator/pentest_subsystem/gateway_backed_environment.py)).

### 1.3 Reward SUDAH berbentuk oracle + shaping BRON
Reward dihitung lewat kontrak O1: `R_oracle + F_shape − c·sent` (`decompose_reward`, [`gateway_backed_environment.py:213`](../mission_orchestrator/pentest_subsystem/gateway_backed_environment.py)). Aksi ter-BLOCK governance → reward **tepat 0**, non-eksekusi ([`online_exploitation_loop.py:65`](../mission_orchestrator/pentest_subsystem/online_exploitation_loop.py)).

### 1.4 Fuzzing-sebagai-macro-action SUDAH ada, tapi tak dipasang
[`online_exploitation_fuzzing.py`](../mission_orchestrator/pentest_subsystem/online_exploitation_fuzzing.py) menyediakan:
- `fuzzing_action(...)` → spec macro-action kelas `CONTROLLED_FUZZING` (+`bron_features`, `prior_offset`).
- `make_fuzzing_dispatch(base_dispatch, campaign_runner)` → rute descriptor fuzzing ke `campaign_runner`, lainnya ke base.
- `campaign_outcome_to_transition()` → kolaps hasil `run_fuzzing_campaign` jadi SATU outcome outer-MDP (confirmed→EXPLOITED/+α; sweep tanpa konfirmasi→REFUTED/−β; DRY_RUN/BLOCKED_*→non-result reward 0).

> **Gap:** `run_online_exploitation_lab` memakai `build_gateway_dispatch` **polos** (tanpa `make_fuzzing_dispatch`), jadi RL tak pernah bisa memilih aksi fuzzing di produksi.

### 1.5 Ringkas gap

| Komponen | Status | Gap untuk niat Anda |
|---|---|---|
| Environment ber-BRON | ✅ lengkap | — |
| Reward oracle + shaping BRON | ✅ lengkap | — |
| Loop + governance gate | ✅ lengkap | — |
| Fuzzing macro-action & dispatch | ✅ lengkap | belum dipasang di entrypoint |
| **Action space dari BRON** | ❌ dari primitive library | **perlu builder baru dari jalur BRON** |
| **Pengisian `prior_offset`/`bron_features`** | ❌ nol | **perlu ekstraksi dari snapshot BRON** |
| **Wiring fuzzing ke runtime** | ❌ | **pasang `make_fuzzing_dispatch`** |

---

## 2. Tujuan rancangan

Menutup 3 gap di §1.5 secara **aditif** (inv. "Perubahan harus aditif"), tanpa menyentuh:
- jalur read-only Stage 6 yang ada,
- kontrak O1 reward & seal,
- gateway (`run_chain` / `run_fuzzing_campaign`) — dipakai apa adanya.

Hasil akhir: satu entrypoint LAB baru yang **mengubah snapshot BRON + rencana Attack-Path (10 jalur) menjadi action space RL**, dengan prior & potential ter-isi dari metrik rantai BRON, dan fuzzing tersedia sebagai macro-action ber-governance.

---

## 3. Formulasi: BRON sebagai action space & reward (sesuai invariant)

### 3.1 Action space `A` — diturunkan dari jalur BRON
Untuk tiap jalur `p` pada rencana Attack-Path (mis. ke-10 jalur CVE Angular), dan/atau tiap keluarga injection yang punya endpoint teramati, bentuk satu aksi:

```
action = {
  action_id      : "validate:<hyp>" | "fuzz:<family>@<route>"   # stabil, deterministik
  action_class   : <CAE class dari capability/primitive>        # mis. CONTROLLED_VALIDATION / CONTROLLED_FUZZING
  preconditions  : [ "observed:<enumasset>" ]                   # dari path.steps[].preconditions (masking saja)
  effects        : [ "validated:<hyp>" ] | [ "injection_confirmed:<family>" ]
  estimated_impact : <severity_projection → LOW/MEDIUM/HIGH/CRITICAL>
  http_method    : <GET untuk validasi, POST untuk fuzzing>
  prior_offset   : f(chain_mapping_strength, confidence)        # lihat §3.3
  bron_features  : { chain_mapping_strength, technique_criticality }   # lihat §3.2
}
```

Sumber data per aksi (semua sudah ada di workspace planning, lihat analisa live):
- `path.steps[].chain_mapping_strength` dan `attack_mapping_level_norm` → ada (contoh live: `0.33`).
- `path.steps[].knowledge_graph_snapshot_id` + `source_path_refs` → menunjuk ke snapshot BRON v2 (`apts-bron-knowledge-graph-v2`) yang memuat rantai `CVE→CWE→CAPEC→TECHNIQUE→TACTIC`.
- `path.confidence`, `path.steps[].impact`, `validation.estimated_impact`.

### 3.2 `bron_features` ∈ [0,1] (menyuapi potential Φ)
- `chain_mapping_strength` = `path.steps[].chain_mapping_strength` (verbatim; sudah ter-normalisasi [0,1]).
- `technique_criticality` = fungsi deterministik dari taktik/teknik ATT&CK pada rantai — mis. bobot tetap per `tactic_id` (Impact/Credential-Access > Resource-Development), **tabel konstanta ter-seal**, bukan dipelajari. Nilai tak dikenal → 0 (omitted, bukan ditebak — konsisten dgn kontrak BRON).

### 3.3 `prior_offset` (menyuapi ordering/argmax)
```
prior_offset = w_cms · chain_mapping_strength + w_conf · confidence
```
dengan `w_*` konstanta ter-record. **Tegas:** `is_success_probability=False` — offset ini **urutan/asosiasi**, bukan probabilitas sukses. Prior hanya menggeser **urutan** argmax (Mode-1 beku) atau logit awal (Mode-2 LAB), **tak pernah** jadi keputusan otorisasi.

### 3.4 Reward (tetap oracle-dominant)
```
R = R_oracle(outcome nyata)  +  F_shape(Φ_before, Φ_after)  −  c · requests_sent
```
- `R_oracle`: satu-satunya optimum ground-truth — **CONFIRMED → +α, REFUTED → −β**, dari gateway (inv. 5: INDETERMINATE/DRY_RUN/BLOCKED = non-result = 0).
- `F_shape`: potential-based (Ng-Harada-Russell) memakai Φ ber-BRON → **policy-invariant**: mempercepat belajar, **tak mengubah** kebijakan optimal. **Inilah bentuk sah "BRON sebagai reward".**
- **Dilarang:** memakai `planning_score`/skor BRON sebagai reward terminal (flag `planning_score_as_reward` wajib tetap `False`).

> Alasan invariant: jika skor BRON jadi reward terminal, RL bisa "berhasil" tanpa bukti nyata di target → melanggar inv. 3 (model tak boleh jadi keputusan) & inv. 5 (fail-closed: tak terbukti ≠ exploited). Potential-based shaping aman karena kontribusinya teleskopik (Σ γΦ′−Φ) dan nol pada episode penuh terhadap kebijakan optimal.

---

## 4. Peran Fuzzing (jawaban pertanyaan inti)

### 4.1 Pembagian tegas: **BUILD ≠ SEND**

| Lapis | Modul | Tugas | I/O jaringan? |
|---|---|---|---|
| **Korpus & payload** | `fuzz_corpus`, `fuzzing_payload_engine` | Membuat payload + request descriptor + predikat oracle | **Tidak** (`external_network_io_performed=false`, [`fuzzing_payload_engine.py:202`](../mission_orchestrator/pentest_subsystem/fuzzing_payload_engine.py)) |
| **RL-B (inner)** | `fuzz_rl_policy` | **Memeringkat/memilih** payload (frozen, corpus-pinned, LOMO-gated) | **Tidak** (hanya `import fuzz_corpus`) |
| **Macro-action (outer)** | `online_exploitation_fuzzing` | Menandai aksi fuzzing, kolaps hasil → 1 outcome RL | **Tidak** (I/O-free bridge) |
| **PENGIRIMAN** | `ActiveExploitationGateway.run_fuzzing_campaign` | **Mengirim** payload lewat transport ter-budget | **Ya — dan HANYA di sini** |

**Kesimpulan:** Fuzzing (sebagai subsistem payload) **hanya membuat & memeringkat payload**. Fuzzing **tidak** mengirim. Pengiriman nyata adalah hak eksklusif gateway (`run_fuzzing_campaign`, [`active_exploitation_execution.py:618`](../mission_orchestrator/pentest_subsystem/active_exploitation_execution.py)) — "dry run returns the predicted request descriptors (hash-only) without any transport", dan transport nyata (`_counted_transport`) baru jalan setelah rantai fail-closed lolos.

### 4.2 Kapan RL "memanggil fuzzing"
Fuzzing = **macro-action** (options framework). Alur satu langkah outer-MDP saat RL memilih aksi `fuzz:<family>@<route>`:

```
RL outer memilih aksi fuzzing  (karena prior/Φ BRON menandai family injection bernilai)
        │
        ▼  governance gate (L3): CONTROLLED_FUZZING butuh approval token → tanpa token = BLOCK (reward 0)
        ▼  ALLOW
   make_fuzzing_dispatch → campaign_runner(descriptor)
        │
        ▼  gateway.run_fuzzing_campaign:
             dry-run (engine build payloads) ─► RL-B rank ─► L3 ─► blast-radius ─► reversible-first ─► kill-switch
             └── transport mengirim payload ter-ranking (loopback-only, budget)
        │
        ▼  campaign_outcome_to_transition → 1 outcome:
             injection confirmed → EXPLOITED (+α) | sweep gagal → REFUTED (−β) | blocked/dry → 0
        │
        ▼  reward O1 + update belief (hanya dari label oracle nyata)
```

Jadi: **RL memutuskan *apakah & family mana* yang di-fuzz** (dipandu BRON); **engine fuzzing menyusun & memeringkat payload**; **gateway yang mengirim** di balik L3. RL tak pernah menyentuh jaringan (inv. 4).

---

## 5. Perubahan konkret (semuanya aditif)

### 5.1 Builder action space baru — `build_problem_from_bron_plan()`
**File:** `online_exploitation_runtime.py` (fungsi baru, di samping `build_problem_from_primitives`).
- Input: rencana Attack-Path (`revision.plan.paths`) + resolver snapshot BRON (read-only).
- Untuk tiap jalur → `action` dgn `prior_offset`/`bron_features` terisi (§3.2–3.3).
- Untuk family injection dgn endpoint teramati → tambahkan `fuzzing_action(...)` (dari `online_exploitation_fuzzing`).
- `goal_facts` = `validated:<hyp>` ∪ `injection_confirmed:<family>`.
- Output lewat `gbe.build_problem(...)` yang sudah memvalidasi `bron_features`.

### 5.2 Entrypoint LAB baru — `run_online_exploitation_bron_lab()`
**File:** `online_exploitation_runtime.py` (di samping `run_online_exploitation_lab`, tak mengubah yang lama).
```python
dispatch_base = build_gateway_dispatch(gateway, target, approval_tokens=..., parameters=...)
campaign_runner = lambda d: gateway.run_fuzzing_campaign(orch_id, target, d, approval_tokens=..., ...)
dispatch = make_fuzzing_dispatch(dispatch_base, campaign_runner)   # ← wiring fuzzing
problem = build_problem_from_bron_plan(plan, bron_resolver)        # ← action space BRON
gate = human_approval_gate(roe, approval_tokens)                   # L3 untuk fuzzing/mutation
session = OnlineExploitationSession(problem, dispatch, governance=gate, belief=EpisodicBeliefState(...))
```
- Mode-1 (frozen argmax + prior BRON) default; Mode-2 LAB (LabLearningSession) tetap opsional & ber-gate seperti sekarang.
- Semua seal/hash-chain & `authorization_minted=False` ikut dari `OnlineExploitationSession` — tak berubah.

### 5.3 Resolver snapshot BRON (read-only)
**File:** kecil, di `bron_graph_service` sudah ada `build_snapshot`/`node`. Builder cukup membaca `chain_mapping_strength` dari `plan.steps` (sudah tersedia) + tabel kritikalitas taktik ter-seal. **Tak perlu** query graf baru untuk MVP (hindari I/O & jaga determinisme).

### 5.4 Tabel konstanta ter-seal
**File baru:** konstanta `TACTIC_CRITICALITY` + bobot `w_cms/w_conf/phi_weights` → masuk kontrak O1 / `online_exploitation_contract` dengan **version-bump eksplisit** bila mengubah seal (inv. 2). Untuk MVP, pakai `phi_weights` yang sudah ada; hanya tambahkan `TACTIC_CRITICALITY` (aditif, enum tertutup).

---

## 6. Alur data end-to-end (target)

```
Enumeration (WPT) ─► VH (hipotesis CVE) ─► BRON KG v2 (CVE→CWE→CAPEC→ATT&CK→TACTIC, snapshot ter-seal)
        │                                            │
        ▼                                            ▼
Attack-Path Planning (10 jalur, chain_mapping_strength, confidence, impact)
        │
        ▼  build_problem_from_bron_plan()   ← BRON jadi: menu aksi + prior_offset + bron_features(Φ)
        ▼
OnlineExploitationSession (Mode-1 argmax | Mode-2 LAB)
   SELECT (skor = scorer + prior BRON)
   → GOVERNANCE GATE (L3; CONTROLLED_FUZZING & mutation butuh token) ──BLOCK──► reward 0, mask, re-select
   → ALLOW → GatewayBackedEnvironment.step()
                 ├─ aksi validasi  → gateway.run_chain (read-only probe)
                 └─ aksi fuzzing   → gateway.run_fuzzing_campaign (build→rank→L3→budget→reversible→send)
        │
        ▼  outcome NYATA → R_oracle + F_shape(Φ BRON) − c·sent  ; belief update dari label oracle saja
        ▼
View ter-seal (authorization_minted=false, governance_learned=false, policy_role=PROPOSAL_ORDERING_ONLY)
```

---

## 7. Kepatuhan invariant (checklist)

| Invariant | Cara dipenuhi |
|---|---|
| **1. Determinisme** | Argmax Mode-1 tanpa sampling; Mode-2 sampling hanya dgn seed ter-record; `prior_offset`/Φ fungsi murni dari data ter-seal. |
| **2. Hash-chain** | Tambah `TACTIC_CRITICALITY`/bobot = version-bump eksplisit + update acceptance gate; seal langkah/episode/sesi tak diubah formatnya. |
| **3. Governance tak dipelajari** | BRON hanya prior/Φ/menu; gate L3 deterministik (`human_approval_gate`), tak pernah dipengaruhi model. |
| **4. Projection-only Stage 5.x / gateway satu-satunya eksekutor** | Loop & environment nol I/O; `make_fuzzing_dispatch` merute ke gateway; `authorization_minted=false` di tiap seal. |
| **5. Fail-closed** | Tanpa token L3 → fuzzing/mutation BLOCK (reward 0); dry-run/indeterminate = non-result; blast-radius & kill-switch milik gateway. |

---

## 8. Roadmap bertahap (pola acceptance-gate APTS)

> **Status 2026-12-06:** **B1, B2 & B3 SUDAH DIIMPLEMENTASI** (aditif). B1/B2 di `online_exploitation_runtime.py` (`build_problem_from_bron_plan`, `run_online_exploitation_bron_lab`, `make_bron_campaign_runner`). **B3**: konstanta `ACTION_SPACE_PRIOR_WEIGHTS` + `TACTIC_CRITICALITY` dipindah & di-seal di `online_exploitation_contract.py` dengan versi eksplisit `apts-online-exploitation-bron-actionspace-v1` via `action_space_constants_record()` (di-referensikan `contract_record()`); runtime kini re-export dari kontrak (single source of truth). Pendekatan **aditif** (bukan bump SCHEMA loop) karena konstanta ini provenance, tak masuk seal STEP, jadi tak me-reseal trajectory mana pun. Gate `tests/test_online_exploitation_bron.py` 13 hijau. **B4** (uji policy-invariance shaping): `tests/test_online_exploitation_shaping.py` 7 hijau — buktikan identitas teleskoping `Σ γ^t F_t = γ^T Φ_T − Φ_0` (⇒ shaping = konstanta per start, argmax/ranking tak berubah), plus guard bahwa bonus non-potential MEMANG membalik argmax (uji tak hampa), plus clamp Φ∈[0,1]. Catatan kejujuran: invariansi berlaku pada return **ter-diskon/optimal-policy** (`Q'=Q−Φ`), bukan pada jumlah return mentah yang dicatat loop. Total **79 hijau**. **B5** (UI panel Online Loop, read-only): provenance action-space (`SOURCE_BRON_PLAN`/`SOURCE_PRIMITIVE_LIBRARY`) disimpan di **tabel sidecar terpisah** `online_loop_source` (sealed view **tak disentuh**, tetap byte-identik & verify); `run_online_exploitation_bron_lab` menandai simpanannya `BRON_PLAN`; `summarize`/`list`/`get`/`/sessions`/`/session` membawa `action_space_source` (default `PRIMITIVE_LIBRARY`); panel menambah filter "Sumber action space" + badge. Gate `test_online_exploitation_ui.py` 10 hijau (3 B5 baru); panel ter-render tanpa error JS. **B1–B5 LENGKAP**. Belum di-commit.

> **Validasi live LAB 2026-12-06** (target hidup Juice Shop @127.0.0.1:3000, via `run_online_exploitation_bron_lab.py --arm`, 116 challenge, 2 solved sebelum run):
> - **Sesi A** (action space BRON → primitive read-active `forced-browse-easter-egg`, tanpa L3): loop mencapai `GOAL_SOLVED` lewat gateway nyata — `outcome=EXPLOITED`, `r_oracle=+1.00`, `f_shape=−0.280` (shaping BRON aktif), `prior=+0.720` (cms 0.80 / crit 0.40), `authorization_minted=False`. Scoreboard **2 → 4 solved** (challenge nyata ter-solve).
> - **Sesi B** (macro-action fuzzing BRON, RoE wajib L3, TANPA token): `BLOCKED_GOVERNANCE` di gate loop (`REQUIRES_L3_APPROVAL:CONTROLLED_FUZZING`), **0 request terkirim** (fail-closed terbukti), `authorization_minted=False`. Saya TIDAK mencetak/menyetujui approval — jalur L3 positif (kirim payload nyata) menunggu approval manusia.
> - Persistensi: kedua sesi tersimpan di sidecar `data/pentest_subsystem_online_exploitation_loop.db` dengan tag `BRON_PLAN` (terverifikasi di DB). Panel live belum menampilkannya karena server 8790 masih memuat kode pra-B5 → perlu restart server untuk memuat kode repository/API baru.

> **Keputusan desain B5:** provenance adalah anotasi monitor, **bukan** bagian evidence ter-seal — maka ia hidup di sidecar terpisah, bukan di dalam view. Ini menjaga inv.2 (seal trajectory utuh) sambil memberi UI label/filter yang diminta.

- **B1 — Action-space BRON:** `build_problem_from_bron_plan` + ekstraksi `prior_offset`/`bron_features`. Test: menu & prior deterministik untuk 10 jalur live; `bron_features` ter-isi (bukan 0).
- **B2 — Entrypoint ber-wiring:** `run_online_exploitation_bron_lab` + `make_fuzzing_dispatch`. Test: aksi validasi lewat `run_chain`; aksi fuzzing tanpa token → BLOCK/reward 0; dengan token (LAB) → EXPLOITED/REFUTED sesuai oracle.
- **B3 — Konstanta ter-seal:** `TACTIC_CRITICALITY` + version-bump + verify hijau. Test: replay byte-identik, `planning_score_as_reward=false`.
- **B4 — Shaping check:** uji policy-invariance F_shape (return urutan kebijakan tak berubah oleh shaping pada fixture).
- **B5 (opsional) — UI:** tambahkan sumber "BRON-plan" di panel Online Loop (read-only) untuk memilih sesi ber-BRON.

**Validasi live** (LAB, loopback, L3 manual) dilakukan terpisah setelah suite hijau; tak ada klaim "lebih unggul dari Thompson/bandit" sebelum dibuktikan (inv. Fase 2).

---

## 9. Risiko & batas

- **CPE kosong** (run live): CVE di-resolve via nama teknologi → `chain_mapping_strength` bisa seragam (0.33). Prior jadi kurang diskriminatif; tetap valid, hanya kurang tajam sampai versi/CPE terdeteksi.
- **Endpoint belum di jalur CVE:** aksi fuzzing butuh endpoint/route teramati; jalur CVE-vs-teknologi hanya membawa root URL. Family injection perlu input-point dari enumerasi (ENDPOINT node), bukan dari jalur CVE.
- **Sparse reward:** banyak jalur "validasi versi" → oracle MEDIUM, confirm jarang. Shaping BRON + warm-start/HER (sudah ada flag) membantu, tapi hanya offline.
- **Jangan over-claim:** ini menyambung mekanisme yang ada; superioritas RL atas baseline wajib lewat LOMO sebelum diklaim.

---

## 10. Pemetaan file

| Peran | File |
|---|---|
| Action space & entrypoint (ubah: aditif) | `online_exploitation_runtime.py` |
| Environment BRON (pakai apa adanya) | `gateway_backed_environment.py` |
| Loop + governance gate (pakai) | `online_exploitation_loop.py` |
| Fuzzing macro-action & dispatch (pasang) | `online_exploitation_fuzzing.py` |
| Payload build (pakai, zero-I/O) | `fuzzing_payload_engine.py`, `fuzz_corpus.py` |
| Payload rank RL-B (pakai) | `fuzz_rl_policy.py` |
| **Pengirim payload (satu-satunya)** | `active_exploitation_execution.py :: run_fuzzing_campaign` |
| Kontrak reward/seal + konstanta baru | `online_exploitation_contract.py` |
| BRON snapshot (read-only) | `bron_graph_service.py`, `bron_graph_contract.py` |
