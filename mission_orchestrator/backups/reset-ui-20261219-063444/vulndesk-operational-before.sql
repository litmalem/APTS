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
INSERT INTO `cti_wpt_verified_evidence` VALUES ('wptreq-auto-37cd9f8656adcfd2f2d127e43dae7f592e898d5c','mission-gmo-aaa80857-1a1b-4821-9f45-02e9d98eb697','ptask-09bd6ea7-eb97-4d8a-810f-0a8172b1bb20','reconrun-9bf9bf09b12de87450acbc7f899a9075f9f8dd694df3358b','c77565b97d1e86c6df851691582a881b032d06b242f88236a894d5ce06b12261','489ad200f537f4179f45607a61d12d9e10905dcc6e25faa8b9ae675a57810d2d','{\"mission_id\": \"mission-gmo-aaa80857-1a1b-4821-9f45-02e9d98eb697\", \"task_id\": \"ptask-09bd6ea7-eb97-4d8a-810f-0a8172b1bb20\", \"recon_run_id\": \"reconrun-9bf9bf09b12de87450acbc7f899a9075f9f8dd694df3358b\", \"intake_id\": \"wptreq-auto-37cd9f8656adcfd2f2d127e43dae7f592e898d5c\", \"evidence_manifest_sha256\": \"489ad200f537f4179f45607a61d12d9e10905dcc6e25faa8b9ae675a57810d2d\", \"source_result_sha256\": \"bdd6f1ba474169659dbce2e430afe05cee8c31e736c20031897587b1c071c7c8\", \"enrichment_version\": 2, \"matching_revision\": 3, \"enriched_at\": \"2026-12-18T09:37:02.430375+00:00\", \"technology_resolution\": [{\"name\": \"Angular\", \"version\": \"\", \"status\": \"VERSION_UNKNOWN\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\", \"status\": \"PRODUCT_NOT_FOUND\"}], \"target\": {\"target_type\": \"URL\", \"target_value\": \"http://127.0.0.1:3000\"}, \"observed_technologies\": [{\"name\": \"Angular\", \"version\": \"\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\"}], \"technologies\": [{\"name\": \"Angular\", \"version\": \"\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\"}], \"evidence_status\": \"SEALED\", \"pipeline_status\": {\"evidence\": \"SEALED\", \"cpe_resolution\": \"COMPLETED_WITH_CANDIDATES\", \"vulnerability_correlation\": \"NOT_RUN\", \"attack_mapping\": \"NOT_RUN\", \"risk_prioritization\": \"NOT_RUN\", \"pip_assembly\": \"NOT_RUN\"}, \"technology_count\": 2, \"cpe_candidates\": [{\"cpe23_uri\": null, \"reference_cpe23_uri\": \"cpe:2.3:a:angular:angular:11.0.1:*:*:*:*:node.js:*:*\", \"vendor\": \"angular\", \"product\": \"angular\", \"match_level\": \"PRODUCT\", \"version_verified\": false, \"technology_name\": \"Angular\", \"technology_version\": \"\", \"match_confidence\": null, \"match_method\": \"official_dictionary_product_identity\", \"reason\": \"Produk ditemukan; versi target belum diketahui.\", \"status\": \"VERSION_UNKNOWN\", \"exploitability_confirmed\": false}], \"verified_vulnerability_count\": 0, \"target_io_performed_by_cti\": false, \"classification\": \"CTI_CONTEXT_ENRICHMENT_NOT_CONFIRMED_VULNERABILITIES\"}','2026-12-18 16:37:02');
SET FOREIGN_KEY_CHECKS=1;
