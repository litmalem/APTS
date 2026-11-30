# Prompt Implementasi — VH Tanpa-Ketergantungan-CTI & Lintas-Kelas (untuk Claude Code)

Tempel **satu blok per sesi** Claude Code saat berada di repo `D:\APTS`. Spesifikasi otoritatif:
`docs/RANCANGAN_VH_CTI_INDEPENDENT_GENERAL.md`. Urutan: WS1 → WS2 → WS3 → WS4 → WS5.
Jangan lanjut ke WS berikutnya sebelum sesi sebelumnya disetujui pengguna.

**Prinsip yang berlaku di SEMUA blok** (jangan diulang-ulang, tapi wajib dipatuhi): aditif; TDD
(kode → test pola `STAGE_X_Y_ACCEPTANCE`/`verify_*` di `mission_orchestrator/tests/` → `pytest` hijau →
lanjut); deterministik (tanpa `eval`/`exec`, tanpa randomness runtime, segel `boundary_contract.sha256_hex`
+ domain); projection-only (tanpa I/O jaringan baru di agent Stage 5.x); governance/RoE tak disentuh;
version-bump tiap perubahan skema record; bila ada langkah menuntut pelanggaran INVARIANT `CLAUDE.md` →
HENTIKAN & laporkan, jangan "akali agar test lewat". Commit aditif terpisah per tahap.

---

## WS1 — Semantik status VH (hapus `AWAITING_CTI` sebagai terminal)

```
# TUGAS: Pisahkan status AWAITING_CTI di Vulnerability Hypothesis workspace

## Acuan WAJIB (baca dulu)
1. docs/RANCANGAN_VH_CTI_INDEPENDENT_GENERAL.md §3 WS1 + §0 Prinsip.
2. CLAUDE.md INVARIANT KERAS.

## Lingkup file
- pentest_subsystem/vulnerability_hypothesis_workspace.py (cascade status ~:224-237; cti_available ~:209)
- UI pentest (:8790) pada bagian yang menampilkan correlation_status.

## Langkah
1. Ganti makna `cti_available` -> `knowledge_available = knowledge_count > 0`. Tambah
   `knowledge_source = {"cve": n_cve, "weakness": n_weakness}` dihitung dari knowledge_refs[].knowledge_type
   (CVE vs WEAKNESS_PATTERN). Deterministik.
2. Perbarui cascade status, pertahankan urutan presedennya:
   - run COMPLETED & ada hipotesis -> COMPLETED / COMPLETED_NO_MATCH (dari CVE ATAU CWE).
   - run COMPLETED dari weakness, CTI tak menambah apa pun -> CTI_ENRICHMENT_UNAVAILABLE (NON-terminal).
   - enumeration selesai & ADA permukaan teramati tapi 0 knowledge -> NO_OBSERVABLE_SURFACE.
   - AWAITING_ENUMERATION / AWAITING_CORRELATION / LINEAGE_MISMATCH / FAILED tetap.
   Catatan: "ada permukaan" sementara boleh didekati dari sinyal enumeration yang ada (endpoint/asset);
   definisi penuh menyusul di WS3 — jangan buat WS1 bergantung pada WS3.
3. UI :8790 menampilkan label baru + knowledge_source. Version-bump skema output workspace.
4. Test (tiru STAGE_X_Y_ACCEPTANCE): (a) knowledge_refs hanya CWE -> COMPLETED, bukan AWAITING_CTI;
   (b) permukaan ada + 0 knowledge -> NO_OBSERVABLE_SURFACE; (c) regresi: status existing tetap kompatibel.

## Definition of Done
- Tak ada lagi jalur yang melabeli run berisi knowledge weakness sebagai AWAITING_CTI.
- pytest terkait + verify_* hijau; perubahan aditif; otorisasi tak tersentuh.
- Lapor: file diubah, konstanta versi di-bump, test baru.

## JANGAN
- Menautkan kelayakan status ke keberadaan CVE/CTI; mengubah otorisasi; memakai eval/exec.
```

---

## WS2 — Katalog weakness GENERAL berbasis selektor-permukaan (target-agnostic)

```
# TUGAS: Ganti sumber weakness-seed per-target dengan katalog general surface-driven

## Acuan WAJIB
1. docs/RANCANGAN_VH_CTI_INDEPENDENT_GENERAL.md §3 WS2 + §1 (sumbu target-agnostic).
2. CLAUDE.md INVARIANT KERAS.

## Lingkup file
- pentest_subsystem/knowledge_packs/__init__.py (weakness_seeds, _WEAKNESS_SEED_SOURCES)
- pentest_subsystem/knowledge_packs/generic_weakness_catalog.py (BARU)
- pentest_subsystem/cti_hypothesis_adapter.py (build_weakness_knowledge_items ~:335)

## Langkah
1. Buat generic_weakness_catalog.py berisi GENERIC_WEAKNESS_SEEDS: DATA deklaratif, `technology` kosong,
   `match` = fitur permukaan (bukan path aplikasi). Minimal seed awal: CWE-352 (form POST state-changing
   tanpa anti-CSRF), CWE-639/284 (param object-ref + principal differential), CWE-79 (param reflected),
   CWE-89 (param error/differential). Sertakan cwe/capec/family/confidence/estimated_impact.
2. Set _WEAKNESS_SEED_SOURCES = (("generic_weakness_catalog","GENERIC_WEAKNESS_SEEDS"),).
   Nonaktifkan owasp_webgoat/owasp_juice_shop dari DEFAULT (biarkan file ada untuk uji/referensi).
3. build_weakness_knowledge_items: evaluasi `match` terhadap OBSERVASI PERMUKAAN enumeration (deterministik);
   seed tanpa dukungan permukaan di-skip (honest scoping). Jangan bergantung pada versi/CPE.
   Catatan: field permukaan penuh baru ada setelah WS3; sampai itu, cocokkan terhadap field permukaan yang
   sudah tersedia dan perlakukan yang belum ada sebagai "tak terdukung" (skip) — JANGAN meng-hardcode target.
4. Version-bump registry seed. Test: target dgn endpoint/form teramati + 0 advisory CVE -> >=1 weakness item;
   tanpa permukaan -> kosong byte-identik; determinisme (urutan tetap, hash stabil).

## Definition of Done
- weakness_seeds() general (tidak lagi bersumber pack per-target).
- pytest terkait + verify_* hijau; aditif.

## JANGAN
- Menjadikan seed per-target sebagai mekanisme; memakai technology/versi sebagai syarat; eval/exec.
```

---

## WS3 — Kontrak observasi permukaan (perkuat enumeration) [prasyarat cakupan nyata]

```
# TUGAS: Enumeration mengumpulkan permukaan serangan generik (incl. terautentikasi)

## Acuan WAJIB
1. docs/RANCANGAN_VH_CTI_INDEPENDENT_GENERAL.md §3 WS3.
2. CLAUDE.md INVARIANT KERAS (projection-only Stage 5.x; RoE/allowlist loopback).

## Lingkup file
- adapters/bounded_profile.py, adapters/profile_engine.py, adapters/profile_contract.py
- skema enumerated-asset Stage 5.3 (tambah field permukaan)

## Langkah
1. Perluas skema enumerated-asset (version-bump) agar enumeration mengisi secara generik:
   endpoint_discoveries[], parameters[], forms[]{method,fields,anti_csrf_token?}, auth_state_transitions[],
   object_reference_params[], response_differentials[].
2. Tambah ENUMERATION TERAUTENTIKASI memakai kredensial LAB dari RoE: tetap read-only, dalam budget,
   dalam allowlist loopback; jangan menambah kelas tindakan baru di luar recon/enumeration ber-RoE.
3. Test: run terhadap target lab (mis. target di allowlist loopback) menghasilkan endpoint_discoveries/forms
   non-kosong; projection-only terjaga; budget & allowlist dihormati; regenerasi fixtures + gate Stage 5.3.

## Definition of Done
- Permukaan generik terisi untuk target ber-login; WS2 kini punya bahan untuk dicocokkan.
- pytest + verify_* hijau; aditif; tak ada I/O di agent Stage 5.x di luar jalur ber-RoE.

## JANGAN
- Menambah kelas tindakan/aktuasi; keluar dari allowlist loopback; menyimpan kredensial di luar boundary.
```

---

## WS4 — Weakness-Family Template Registry (lintas-kelas, de-BAC)

```
# TUGAS: Pindahkan BAC templates ke registry family dan tambah family non-BAC

## Acuan WAJIB
1. docs/RANCANGAN_VH_CTI_INDEPENDENT_GENERAL.md §3 WS4 + §1 (sumbu lintas-kelas).
2. CLAUDE.md INVARIANT KERAS. Oracle cae_success_oracle.py (7.1x) TIDAK BOLEH diubah.

## Lingkup file
- Refaktor pentest_subsystem/bac_primitive_templates.py -> paket pentest_subsystem/weakness_templates/
- exploit_primitive_library.py (wiring)

## Langkah
1. Pindahkan _TEMPLATES BAC apa adanya ke weakness_templates/access_control.py (perilaku byte-identik).
   Pertahankan API instantiate()/conforms()/get_template().
2. Tambah family baru (tiap satu file): injection.py (CWE-89/78), xss.py (CWE-79), ssrf.py (CWE-918),
   auth_session.py (CWE-287/384), misconfig_crypto.py (CWE-16/327/200), path_traversal.py (CWE-22).
   Tiap template: cwe/capec/attack, action_class, skeleton STRIPS, dan structured success_predicate
   terhadap NAMESPACE ORACLE yang sama.
3. _default_predicate() tetap BAC (owner-boundary). Tambah predicate-builder per family (contoh di §3 WS4:
   XSS contains ref marker; SSRF oob.callback_received; SQLi-buta timing.delta_ms). Perluas kosakata
   fakta/efek planner di luar F_SESSION_AUTH/ADMIN (input:reflected, sink:db_query, oob:channel_available).
4. Version-bump WEAKNESS_TEMPLATES_VERSION. Test: instantiate injection/xss/ssrf -> primitive berbentuk sama
   (lolos symbolic_planner + gateway); oracle mengevaluasi predikatnya; conforms() benar per family;
   BAC existing byte-identik.

## Definition of Done
- Registry family multi-kelas; BAC = satu family; oracle tak berubah; provenance CWE/CAPEC/ATT&CK ada.
- pytest + verify_* hijau; aditif.

## JANGAN
- Mengubah oracle 7.1x; mengaktuasi di luar gateway; memakai eval/exec; menghilangkan provenance.
```

---

## WS5 — Peta keamanan validasi per-family (fail-closed)

```
# TUGAS: Klasifikasi keamanan validasi aktif per weakness-family di gateway

## Acuan WAJIB
1. docs/RANCANGAN_VH_CTI_INDEPENDENT_GENERAL.md §3 WS5 + §0 Prinsip #4/#5 (gateway-only, fail-closed).
2. CLAUDE.md INVARIANT KERAS (CAE fail-closed; otorisasi hanya di aptsGS/).

## Lingkup file
- pentest_subsystem/active_exploitation_execution.py (gateway)
- pembacaan kontrak RoE/governance (read-only di sisi APTS; JANGAN melonggarkan)

## Langkah
1. Tetapkan peta family -> mode validasi:
   - AUTO-CONFIRM AMAN (read-only/differential/OOB/timing): idor-read, forced-browse, missing-func-AC,
     xss-reflected (marker), ssrf (OOB), header/misconfig. Boleh divalidasi otonom-terukur bila RoE allow.
   - BUTUH L3 / TETAP HIPOTESIS: injection-write, command injection, privileged-delete, destructive.
     -> INDETERMINATE atau persetujuan manusia per-aksi; gateway menolak tanpa itu.
2. Gateway memberlakukan peta ini sebagai bagian cek fail-closed (tambahan, tidak menggantikan cek lama).
3. Test: family destruktif/command tidak pernah auto-exploit (gateway BLOCKED tanpa L3); family aman lolos
   HANYA saat semua syarat fail-closed benar (LAB + loopback + RoE allow + action_class allowed + kill-switch off).

## Definition of Done
- Kelas berbahaya tak pernah diaktuasi otomatis; keputusan otorisasi tetap di aptsGS/.
- pytest + verify_* hijau; aditif.

## JANGAN
- Melonggarkan RoE/governance dari kode; auto-exploit kelas destruktif; aktuasi di luar gateway.
```

---

## Cara pakai
- Satu blok = satu sesi Claude Code. Selesaikan, minta pengguna review, baru lanjut WS berikutnya.
- WS1+WS2 membuka VH tanpa CTI pada permukaan yang SUDAH teramati. WS3 adalah kunci agar target
  ber-login (mis. WebGoat) punya permukaan. WS4/WS5 memperluas & mengamankan validasi lintas-kelas.
- Jika sebuah langkah bertabrakan dengan INVARIANT CLAUDE.md, Claude Code HARUS berhenti & melapor.
