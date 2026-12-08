# Stage 7 — BAC Lane (DMI-AT), live host walkthrough (manual, Windows)

**WS-BAC-LANE** adds *Differential Multi-Identity Authorization Testing* (DMI-AT) as
"Jalur 2 / BAC Lane" in Tahap 05. It proves Broken Access Control by **comparing
principals** (validators V1–V6), not by matching response strings. This document is
the manual, operator-driven walkthrough. Nothing here runs automatically.

> **Safety.** Loopback + LAB only. The gateway is the only executor;
> `authorization_minted` stays `false`. Secrets (passwords / session values) go to the
> OS credential vault via write-only fields and **never** appear in a record, SQLite,
> API response, log, or exception. Use **dedicated lab test accounts** only. The write
> tier changes owner data (with verified rollback) and requires a per-action L3 grant.

## 0. Prerequisites

```powershell
pip install keyring          # already in requirements.txt
python -c "import keyring; print(keyring.get_keyring())"
```

If `keyring` reports a null/fail backend, the vault is unavailable and identity upsert
is refused (fail-closed). On a headless box you can set a supported backend, or run the
unit tests (which use an in-memory vault behind `APTS_ALLOW_INMEMORY_VAULT=1`) — never
put a real credential through the in-memory vault.

Start the panels (from `mission_orchestrator/`):

```powershell
python run_web.py            # serves /pentest/… on 127.0.0.1:8790
```

## 1. Prep summary (read-only, no target I/O)

```powershell
python run_bac_lane_live.py --orchestration-id paorch-XXXX
python run_bac_lane_live.py --mission-id <fragment> --target-origin http://127.0.0.1:3000
```

It prints applicability (§7.1), the Lane status (§7.2), the APPROVED identities already
in the vault-backed sidecar (secret-free), and a dry-run candidate estimate. It contacts
no target and stores no credential.

## 2. Operator steps in the panel (`/pentest/bac/`)

1. Select the orchestration and the **loopback** target origin.
2. Add **≥2 test identities** (lab accounts). For BFLA set different `role_rank`
   (e.g. admin=2, user=1); for BOLA use equal ranks. Secret fields are write-only.
3. **Ajukan persetujuan**, then **APPROVE** each identity card at
   `/pentest/l3-approvals/` (the only place a human mint happens).
4. **Uji login** — confirms each identity authenticates. Only a principal *digest* is
   shown; the session value never leaves the vault.
5. **Minta izin & jalankan (baca)** → approve the campaign card → the gateway runs the
   **READ tier** (crawl GET-only, replay, V1–V5). `INDETERMINATE ≠ EXPLOITED`.
6. *(optional)* Select non-GET candidates → **request-write** → approve **one L3 card per
   action** → the gateway runs the **WRITE tier**: V6 state-namespace differential
   (owner reads before/after, runtime-volatile fields masked) and a **verified rollback**.
   A failed rollback halts the Lane (`HALTED`). The origin is locked against any active
   Online Loop / fuzzing session for the same origin.

## 3. Expected results (informational, per target)

| Target (loopback) | Expectation |
|---|---|
| OWASP Juice Shop `:3000` | ≥1 CONFIRMED (BFLA/BOLA). `/api/Challenges` is recorded as a **corroborator**, not the mechanism. |
| DVWA | ≥1 CONFIRMED at low/medium; level **impossible** → REFUTED. |
| DVNA | `POST /app/useredit` id-tamper → CONFIRMED by V6 (victim name changes, email/hash unchanged), rollback verified. |
| WebGoat | the `users-admin-fix` lesson → REFUTED. |

## 4. What this deliberately does NOT do

- **No browser-based SPA crawl.** The crawler is GET-only over `<a href>`/forms; a
  JS-rendered SPA surface is out of scope here (use the enumeration surface discovery
  path to seed endpoints). Non-GET forms are recorded as templates, never sent at crawl.
- **No RL payload ranker** in this lane — candidate ordering is the deterministic
  §6.4 sort. Any learning stays advisory/offline per CLAUDE.md inv. 3.
- The live runner only prepares and prints; it never actuates and never writes a
  credential to disk.

## 5. Where it lives

- Engine/contracts: `pentest_subsystem/authz_*` (`authz_identity_*`, `authz_transport`,
  `authz_crawler`, `authz_te`, `authz_matrix_*`), oracle ops in `cae_success_oracle.py`,
  gateway methods in `active_exploitation_execution.py` (`run_authz_matrix_campaign`,
  `run_identity_login_check`, `verify_ae_authz_run`).
- Lane: `bac_lane_contract.py`, `bac_lane_repository.py`, `bac_lane_service.py`,
  `bac_lane_api.py`; hook in `attack_path_workspace.py`; default `authz` caps in
  `exploitation_roe.py`; UI in `pentest_web/bac.{html,js,css}`.
- Tests: `tests/test_stage7_bac_*.py`.
