SET FOREIGN_KEY_CHECKS=0;
DROP TABLE IF EXISTS `cti_wpt_verified_evidence`;
CREATE TABLE `cti_wpt_verified_evidence` (
  `intake_id` varchar(192) NOT NULL,
  `mission_id` varchar(192) NOT NULL,
  `task_id` varchar(192) NOT NULL,
  `recon_run_id` varchar(192) NOT NULL,
  `input_sha256` char(64) NOT NULL,
  `evidence_manifest_sha256` char(64) NOT NULL,
  `result_json` longtext NOT NULL CHECK (json_valid(`result_json`)),
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`intake_id`),
  KEY `idx_cti_wpt_mission` (`mission_id`,`created_at`),
  KEY `idx_cti_wpt_recon` (`recon_run_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
INSERT INTO `cti_wpt_verified_evidence` VALUES ('wptreq-auto-6deec5abe0b3d1a98a18656dc7d9ed9eb2fc99e2','mission-gmo-dc4b999a-1e31-4e48-bc97-db015aa01950','ptask-1f6585e5-dba2-4b91-87e7-09bd8ed8db2f','reconrun-9eb8c44c4a3d20737c0c70521ed87a3b2cb8d6fd83425c65','027a27ad0b7a4843fddf1676274bfab1f95204b653ab241289fa4f702bc02149','d22fba6a4e5e460cde20aa5d3f56e2bac769fbc92f078ddbbc5307be874534fa','{\"mission_id\": \"mission-gmo-dc4b999a-1e31-4e48-bc97-db015aa01950\", \"task_id\": \"ptask-1f6585e5-dba2-4b91-87e7-09bd8ed8db2f\", \"recon_run_id\": \"reconrun-9eb8c44c4a3d20737c0c70521ed87a3b2cb8d6fd83425c65\", \"intake_id\": \"wptreq-auto-6deec5abe0b3d1a98a18656dc7d9ed9eb2fc99e2\", \"evidence_manifest_sha256\": \"d22fba6a4e5e460cde20aa5d3f56e2bac769fbc92f078ddbbc5307be874534fa\", \"source_result_sha256\": \"1df40e03c9e5d5f31d24cf4183457d340b2b058506ea5385d1f528633b60217d\", \"enrichment_version\": 2, \"matching_revision\": 3, \"enriched_at\": \"2026-12-18T08:09:08.172333+00:00\", \"technology_resolution\": [{\"name\": \"Angular\", \"version\": \"\", \"status\": \"VERSION_UNKNOWN\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\", \"status\": \"PRODUCT_NOT_FOUND\"}], \"target\": {\"target_type\": \"URL\", \"target_value\": \"http://127.0.0.1:3000\"}, \"observed_technologies\": [{\"name\": \"Angular\", \"version\": \"\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\"}], \"technologies\": [{\"name\": \"Angular\", \"version\": \"\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\"}], \"evidence_status\": \"SEALED\", \"pipeline_status\": {\"evidence\": \"SEALED\", \"cpe_resolution\": \"COMPLETED_WITH_CANDIDATES\", \"vulnerability_correlation\": \"NOT_RUN\", \"attack_mapping\": \"NOT_RUN\", \"risk_prioritization\": \"NOT_RUN\", \"pip_assembly\": \"NOT_RUN\"}, \"technology_count\": 2, \"cpe_candidates\": [{\"cpe23_uri\": null, \"reference_cpe23_uri\": \"cpe:2.3:a:angular:angular:11.0.1:*:*:*:*:node.js:*:*\", \"vendor\": \"angular\", \"product\": \"angular\", \"match_level\": \"PRODUCT\", \"version_verified\": false, \"technology_name\": \"Angular\", \"technology_version\": \"\", \"match_confidence\": null, \"match_method\": \"official_dictionary_product_identity\", \"reason\": \"Produk ditemukan; versi target belum diketahui.\", \"status\": \"VERSION_UNKNOWN\", \"exploitability_confirmed\": false}], \"verified_vulnerability_count\": 0, \"target_io_performed_by_cti\": false, \"classification\": \"CTI_CONTEXT_ENRICHMENT_NOT_CONFIRMED_VULNERABILITIES\"}','2026-12-18 15:09:08');
SET FOREIGN_KEY_CHECKS=1;
