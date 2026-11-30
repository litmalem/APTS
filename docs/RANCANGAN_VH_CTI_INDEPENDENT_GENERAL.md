# Vulnerability Hypothesis Tanpa-Ketergantungan-CTI & Lintas-Kelas — Rancangan Implementasi

Spesifikasi **siap-implementasi** untuk menjadikan modul **Vulnerability Hypothesis (VH)** APTS
bekerja ketika **data CTI tidak ada atau tidak lengkap**, dengan mekanisme yang **target-agnostic**
(bukan per-target) dan **lintas-kelas kerentanan** (bukan BAC-only).
Dibuat dari pembacaan kode `mission_orchestrator/pentest_subsystem/`, `aptsGS/app/`, dan
snapshot DB `data/pentest_subsystem.db` per 2026-11-30.

> **Status gap terverifikasi (dari kode + DB runtime).**
> 1. **`AWAITING_CTI` adalah status terminal yang salah kaprah.** Di
>    `vulnerability_hypothesis_workspace.py:~209` `cti_available = len(knowledge_refs) > 0`,
>    dan cascade `:224-237` menetapkan `AWAITING_CTI` **hanya karena knowledge kosong** —
>    tanpa membedakan "CTI tak ada" vs "tak ada permukaan teramati". Nama variabel & label
>    sama-sama "CTI" padahal knowledge bisa berasal dari CWE non-CVE.
> 2. **Seam penggabungan sudah ada tapi sumbernya per-target.** `web_ui.py:434-441` sudah
>    menggabung `build_weakness_knowledge_items(run, weakness_seeds())` ke `knowledge_items`
>    sebelum cek `if not knowledge_items`. Jadi run **bisa** terbentuk tanpa advisory CVE —
>    TETAPI `knowledge_packs/__init__.py:_WEAKNESS_SEED_SOURCES` hanya memuat `owasp_webgoat`
>    (per-target), bertentangan dengan tujuan general.
> 3. **Katalog exploitation BAC-only.** `bac_primitive_templates.py:_TEMPLATES` berisi 8
>    template inti access-control (+ SSRF/CSRF tempelan). Tidak ada injection/XSS/auth/crypto/
>    traversal/deserialisasi.
> 4. **Oracle sukses SUDAH general.** `cae_success_oracle.py` (Stage 7.1x) adalah evaluator
>    grammar tertutup (`eq,ne,lt,le,gt,ge,in_range,contains,exists,not_null` + `all`/`any` +
>    dotted-path). Tidak perlu diubah; ia bisa mengekspresikan sukses kelas apa pun.
> 5. **Enumeration terlalu tipis.** Untuk mission uji `e9a7e1ab`, enumeration hanya memeriksa
>    `/login` → `endpoint_discoveries=[]`, `configuration_observations=[]`, `services=[]`,
>    `cpe_candidates=[]`; satu-satunya sinyal cookie `JSESSIONID` → "Java Servlet" (tanpa versi).

Perubahan di dokumen ini **aditif** dan **tidak menyentuh jalur governance/otorisasi**.

---

## 0. Prinsip (selaras CLAUDE.md — WAJIB)

1. **Determinisme & reproducibility.** Seed, pencocokan selektor, dan pembentukan knowledge_item
   harus fungsi murni deterministik; urutan seed tetap; tidak ada sampling runtime.
2. **Hash-chain & version-bump.** Setiap perubahan skema record (knowledge_item, enumerated-asset,
   primitive) di-version-bump eksplisit + perbarui acceptance gate terkait. Pakai
   `boundary_contract.sha256_hex` + `_with_integrity(core, domain=...)`.
3. **Governance tidak pernah dipelajari.** VH tetap projection-only (`authorization_minted=False`,
   `external_network_io_performed=False`). CTI/CWE hanya memengaruhi hipotesis/skor — **tidak pernah**
   keputusan scope/RoE/otorisasi.
4. **Aktuasi hanya via gateway.** Hanya `active_exploitation_execution.py` yang mengaktuasi. Tidak
   menambah I/O jaringan ke agent Stage 5.x.
5. **Fail-closed.** Kelas kerentanan yang tak bisa dikonfirmasi non-destruktif secara aman tetap
   `INDETERMINATE`/hipotesis, bukan "exploited".
6. **Tanpa `eval`/`exec`.** Predikat sukses dievaluasi oleh oracle tertutup yang sudah ada.

---

## 1. Dua sumbu generalisasi (berbeda, keduanya wajib)

| Sumbu | Masalah sekarang | Sasaran |
|---|---|---|
| **A. Target-agnostic** | seed weakness per-aplikasi (owasp_webgoat/juice_shop) | katalog CWE general yang selektornya mencocokkan **fitur permukaan**, bukan path aplikasi |
| **B. Lintas-kelas** | katalog template & primitive BAC-only | registry weakness-family (injection, XSS, SSRF, auth, crypto/misconfig, traversal, …) di atas oracle general yang sama |

Keduanya memakai fondasi yang **sudah general**: oracle 7.1x, `instantiate()`→`symbolic_planner`→gateway,
provenance CWE→CAPEC→ATT&CK (BRON, `cti_attack_chain.py` `entry="CWE"`), dan knowledge-pack-sebagai-DATA.

---

## 2. Arsitektur sasaran (alur)

```
Enumeration (permukaan generik; incl. terautentikasi)
   endpoints, params, forms{method,token?}, auth-transitions, object-refs, differentials
        │
        ▼
Katalog weakness GENERAL (WS2)  ──enrich (opsional)──  CTI/VulnDesk (CVE/CPE)
   selektor match = fitur permukaan                    naikkan confidence, lampirkan primitive
        │                                                      │ (tidak pernah jadi gerbang)
        ▼                                                      ▼
build_weakness_knowledge_items  +  build_knowledge_items  →  knowledge_items (gabung)
        │
        ▼
run_vulnerability_hypothesis  →  knowledge_refs  →  status (WS1: bukan "AWAITING_CTI" lagi)
        │
        ▼
Weakness-Family Template Registry (WS4)  →  instantiate primitive per hipotesis
        │
        ▼
cae_success_oracle (7.1x, TAK berubah)  →  verdict  →  gateway (WS5: fail-closed per family)
```

---

## 3. Workstream

### WS1 — Semantik status VH (hapus `AWAITING_CTI` sebagai terminal)
- **File:** `pentest_subsystem/vulnerability_hypothesis_workspace.py` (cascade `:224-237`, `cti_available` `:~209`).
- **Perubahan (aditif):**
  - Ganti makna `cti_available` → `knowledge_available = knowledge_count > 0`, dan tambah rincian
    sumber `knowledge_source = {"cve": n_cve, "weakness": n_weakness}` (dibaca dari `knowledge_refs[].knowledge_type`).
  - Pecah status menjadi:
    - `COMPLETED` / `COMPLETED_NO_MATCH` — run selesai, ada hipotesis (dari CVE **atau** CWE).
    - `CTI_ENRICHMENT_UNAVAILABLE` — **non-terminal, informasional**: run terbentuk dari weakness,
      CTI tak menambah apa-apa. (menggantikan pemakaian `AWAITING_CTI` saat knowledge weakness ada)
    - `NO_OBSERVABLE_SURFACE` — enumeration selesai tetapi tak ada endpoint/param/form untuk dijangkar
      (ini kondisi "honest empty" yang benar; gantikan `AWAITING_CTI` saat permukaan kosong).
    - Pertahankan `AWAITING_ENUMERATION`, `AWAITING_CORRELATION`, `LINEAGE_MISMATCH`, `FAILED`.
  - UI (`:8790`) menampilkan label baru + `knowledge_source`.
- **Acceptance test** (pola `STAGE_X_Y_ACCEPTANCE`): run dengan `knowledge_refs` hanya CWE → status `COMPLETED`
  (bukan `AWAITING_CTI`); enumeration berisi endpoint tapi 0 knowledge → `NO_OBSERVABLE_SURFACE`;
  mapping lama tetap kompatibel (uji regresi status existing).
- **Guardrail:** hanya pelabelan status + metadata; tak mengubah otorisasi. Version-bump skema workspace output.

### WS2 — Katalog weakness GENERAL berbasis selektor-permukaan (target-agnostic)
- **File:** `pentest_subsystem/cti_hypothesis_adapter.py` (`build_weakness_knowledge_items:335`),
  `pentest_subsystem/knowledge_packs/__init__.py` (`weakness_seeds`, `_WEAKNESS_SEED_SOURCES`).
- **Perubahan (aditif):**
  - File baru `knowledge_packs/generic_weakness_catalog.py` berisi seed **general** (DATA deklaratif),
    `technology` dikosongkan (sehingga technology-gate tidak menggigit), `match` menunjuk **fitur permukaan**:
    ```
    {"cwe":"CWE-352","capec":"CAPEC-62","family":"csrf",
     "match":{"surface":"form","method":"POST","state_changing":true,"anti_csrf_token":false},
     "confidence":0.5,"estimated_impact":"MEDIUM"}
    {"cwe":"CWE-639","family":"idor",
     "match":{"surface":"endpoint","param_is_object_ref":true,"principal_differential":true}, ...}
    {"cwe":"CWE-79","family":"xss","match":{"surface":"param","reflected":true}, ...}
    {"cwe":"CWE-89","family":"sqli","match":{"surface":"param","error_or_differential":true}, ...}
    ```
  - Set `_WEAKNESS_SEED_SOURCES = (("generic_weakness_catalog","GENERIC_WEAKNESS_SEEDS"),)`.
    Pack per-target (`owasp_webgoat`/`owasp_juice_shop`) **dinonaktifkan dari default** (biarkan file ada
    untuk referensi/uji, tapi JANGAN jadi mekanisme).
  - `build_weakness_knowledge_items` mengevaluasi `match` terhadap **observasi permukaan** enumeration
    (bukan sekadar technology), deterministik; seed tanpa dukungan permukaan di-skip (honest scoping).
- **Acceptance test:** target dengan endpoint/form teramati tapi 0 advisory CVE → ≥1 weakness item;
  enumeration tanpa permukaan → byte-identical kosong; determinisme (urutan seed tetap, hash stabil).
- **Guardrail:** seed DATA murni; tanpa jaringan/eksekusi; version-bump registry seed.

### WS3 — Kontrak observasi permukaan (perkuat enumeration) — *prasyarat cakupan nyata*
- **File:** adapter enumeration (`adapters/bounded_profile.py`, `adapters/profile_engine.py`,
  `adapters/profile_contract.py`), skema enumerated-asset Stage 5.3.
- **Perubahan (aditif):** enumeration harus mengisi, secara generik untuk target apa pun:
  `endpoint_discoveries[]`, `parameters[]`, `forms[]{method,fields,anti_csrf_token?}`,
  `auth_state_transitions[]`, `object_reference_params[]`, `response_differentials[]`.
  Dukung **enumeration terautentikasi** memakai kredensial LAB dari RoE (tetap read-only, dalam budget,
  dalam allowlist loopback). Ini yang membuat target seperti WebGoat (permukaan di balik login) punya
  bahan untuk dijangkar.
- **Acceptance test:** run terhadap target lab menghasilkan `endpoint_discoveries`/`forms` non-kosong;
  tetap projection-only; budget & allowlist dihormati; version-bump skema enumerated-asset.
- **Guardrail:** tidak menambah I/O ke agent Stage 5.x di luar jalur recon/enumeration yang sudah ber-RoE.

### WS4 — Weakness-Family Template Registry (lintas-kelas, de-BAC)
- **File:** refaktor `pentest_subsystem/bac_primitive_templates.py` → paket
  `pentest_subsystem/weakness_templates/` dengan modul family; `exploit_primitive_library.py` wiring.
- **Perubahan (aditif):**
  - `weakness_templates/access_control.py` = isi `_TEMPLATES` BAC sekarang (pindah, perilaku identik).
  - Tambah `injection.py` (CWE-89/78), `xss.py` (CWE-79), `ssrf.py` (CWE-918), `auth_session.py`
    (CWE-287/384), `misconfig_crypto.py` (CWE-16/327/200), `path_traversal.py` (CWE-22). Tiap template:
    `cwe/capec/attack`, `action_class`, skeleton STRIPS (`preconditions/effect/cost`), dan **structured
    success_predicate** terhadap namespace oracle yang sama.
  - `_default_predicate()` sekarang BAC-only (owner-boundary). Tambah **predicate-builder per family**
    (mis. XSS: `{"path":"response.body","op":"contains","ref":"payload.marker"}`; SSRF:
    `{"path":"oob.callback_received","op":"eq","value":true}`; SQLi-buta:
    `{"path":"timing.delta_ms","op":"ge","value":5000}`). Pertahankan API `instantiate()`/`conforms()`.
  - Perluas kosakata fakta/efek planner di luar `F_SESSION_AUTH/ADMIN` (mis. `input:reflected`,
    `sink:db_query`, `oob:channel_available`).
  - **Oracle 7.1x TIDAK diubah.**
- **Acceptance test:** `instantiate()` sebuah template injection/xss/ssrf menghasilkan primitive berbentuk
  sama (lolos `symbolic_planner` + gateway); oracle mengevaluasi predikatnya; `conforms()` benar per family;
  BAC existing tetap byte-identical. Version-bump `WEAKNESS_TEMPLATES_VERSION`.
- **Guardrail:** primitive tetap non-aktuasi sampai gateway; provenance CWE/CAPEC/ATT&CK wajib ada.

### WS5 — Peta keamanan validasi per-family (fail-closed)
- **File:** `active_exploitation_execution.py` (gateway), kontrak RoE/governance (read-only di sisi APTS).
- **Perubahan (aditif):** klasifikasikan tiap family:
  - **Auto-confirm aman** (read-only/differential/OOB/timing): idor-read, forced-browse, missing-func-AC,
    xss-reflected (marker), ssrf (OOB), header/misconfig. → boleh divalidasi otonom-terukur bila RoE allow.
  - **Butuh L3 / tetap hipotesis**: injection-write, command injection, privileged-delete, destructive. →
    `INDETERMINATE` atau persetujuan manusia per-aksi; gateway menolak tanpa itu.
- **Acceptance test:** family destruktif/command tidak pernah auto-exploit (gateway BLOCKED tanpa L3);
  family aman lolos hanya saat semua syarat fail-closed benar.
- **Guardrail:** tidak melonggarkan RoE dari kode; semua keputusan otorisasi tetap di `aptsGS/`.

---

## 4. Urutan rollout

1. **WS1 + WS2** — membuka VH tanpa CTI pada permukaan yang **sudah** teramati; risiko rendah (projection-only).
2. **WS3** — memperkuat enumeration agar permukaan tersedia untuk target seperti WebGoat (kunci kasus `e9a7e1ab`).
3. **WS4** — perluas katalog validasi lintas-kelas (projection/planning dulu).
4. **WS5** — aktifkan validasi aktif per-family dengan fail-closed.

Catatan kasus `e9a7e1ab`: pengikat utamanya **WS3** (enumeration hanya menyentuh `/login`). WS1+WS2 menghapus
ketergantungan CTI, tetapi tanpa permukaan teramati statusnya menjadi `NO_OBSERVABLE_SURFACE` — jujur, bukan buntu CTI.

---

## 5. Verifikasi (host Windows, py3.13, dari `mission_orchestrator`)

1. Jalankan `pytest` acceptance gate baru tiap WS + gate lama (regresi hijau).
2. Picu korelasi VH dari UI `:8790` pada mission dengan permukaan teramati → status `COMPLETED`/
   `CTI_ENRICHMENT_UNAVAILABLE`, **bukan** `AWAITING_CTI`; `knowledge_source.weakness > 0`.
3. Mission berpermukaan tipis → `NO_OBSERVABLE_SURFACE`.
4. `verify_ae_run`/`verify_*` tetap hijau; hash-chain konsisten setelah version-bump.

---

## 6. JANGAN

- Menjadikan seed per-target sebagai mekanisme (hapus dari default; WS2 adalah sumber kebenaran).
- Menautkan kelayakan VH ke keberadaan CVE/CTI (CTI = pengaya, bukan gerbang).
- Melonggarkan RoE/governance dari kode, menambah I/O ke agent Stage 5.x, mengaktuasi di luar gateway,
  atau memakai `eval`/`exec`.
- Mengubah oracle 7.1x (sudah general) atau jalur read-only Stage 6 yang ada; semua perubahan aditif + version-bump.

---

## 7. Prompt ringkas untuk Claude Code (jalankan per-WS, berurutan)

> Ikuti `docs/RANCANGAN_VH_CTI_INDEPENDENT_GENERAL.md` dan CLAUDE.md. Implementasikan **WS1** dulu
> (semantik status VH di `vulnerability_hypothesis_workspace.py`: pisahkan `AWAITING_CTI` menjadi
> `CTI_ENRICHMENT_UNAVAILABLE` non-terminal + `NO_OBSERVABLE_SURFACE`, tambah `knowledge_source`),
> bersifat aditif, version-bump skema, tambah acceptance test meniru pola `STAGE_X_Y_ACCEPTANCE`,
> jalankan `pytest` terkait sampai hijau. Berhenti dan laporkan jika ada invariant yang menuntut
> pelanggaran. Jangan lanjut ke WS berikutnya sampai saya setujui.
