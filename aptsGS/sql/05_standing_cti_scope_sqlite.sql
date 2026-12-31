-- GSS Standing CTI scope (docs/CTI_STANDING_SCOPE_DESIGN.md, S1) - SQLite.
-- Additive: existing rows default to binding_mode='MISSION' (unchanged semantics).
-- Apply once after 03_governance_sqlite_schema.sql; use
-- scripts/apply_standing_cti_scope_migration.py for an idempotent, backed-up apply.
ALTER TABLE "gov_scope_contracts" ADD COLUMN "binding_mode" TEXT COLLATE NOCASE NOT NULL DEFAULT 'MISSION' CHECK ("binding_mode" IN ('MISSION','STANDING_CTI'));
ALTER TABLE "gov_scope_contracts" ADD COLUMN "mission_id_prefix" TEXT COLLATE NOCASE DEFAULT NULL CHECK ("mission_id_prefix" IS NULL OR length("mission_id_prefix")<=64);
