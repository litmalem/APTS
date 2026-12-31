-- GSS Standing CTI scope (docs/CTI_STANDING_SCOPE_DESIGN.md, S1) - MariaDB/MySQL.
-- Additive: existing rows default to binding_mode='MISSION' (unchanged semantics).
-- Apply once after 01_governance_schema.sql.
ALTER TABLE gov_scope_contracts
    ADD COLUMN binding_mode ENUM('MISSION','STANDING_CTI') NOT NULL DEFAULT 'MISSION' AFTER mission_id,
    ADD COLUMN mission_id_prefix VARCHAR(64) NULL AFTER binding_mode;
