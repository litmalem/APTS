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
INSERT INTO `cti_wpt_verified_evidence` VALUES ('wptreq-auto-c1527e9674aa51559016bfd4b56d9e8aff9c0699','mission-gmo-813d02ba-653d-4efa-be7a-be4915444752','ptask-1b65aa7c-08f8-49d9-8bb5-57fa06a024dc','reconrun-414bc3d05c555853768d66fc4499011539149e9db930ab9f','d1f44a2a15cad432c205f4c1f8cb59ac4525ba4aff5416b5f6ffffa660f5a89d','153c0724f7fbbce3115ea8e1947ada199e55401c41b8bdaf9ff2861a3c4f947a','{\"mission_id\": \"mission-gmo-813d02ba-653d-4efa-be7a-be4915444752\", \"task_id\": \"ptask-1b65aa7c-08f8-49d9-8bb5-57fa06a024dc\", \"recon_run_id\": \"reconrun-414bc3d05c555853768d66fc4499011539149e9db930ab9f\", \"intake_id\": \"wptreq-auto-c1527e9674aa51559016bfd4b56d9e8aff9c0699\", \"evidence_manifest_sha256\": \"153c0724f7fbbce3115ea8e1947ada199e55401c41b8bdaf9ff2861a3c4f947a\", \"source_result_sha256\": \"d583791043f0431a0a9d1269508ab8654adc6bba887aba1072339acfe7e3b7a4\", \"enrichment_version\": 2, \"matching_revision\": 3, \"enriched_at\": \"2026-12-19T04:47:23.753388+00:00\", \"technology_resolution\": [{\"name\": \"Angular\", \"version\": \"\", \"status\": \"VERSION_UNKNOWN\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\", \"status\": \"PRODUCT_NOT_FOUND\"}], \"target\": {\"target_type\": \"URL\", \"target_value\": \"http://127.0.0.1:3000\"}, \"observed_technologies\": [{\"name\": \"Angular\", \"version\": \"\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\"}], \"technologies\": [{\"name\": \"Angular\", \"version\": \"\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\"}], \"evidence_status\": \"SEALED\", \"pipeline_status\": {\"evidence\": \"SEALED\", \"cpe_resolution\": \"COMPLETED_WITH_CANDIDATES\", \"vulnerability_correlation\": \"NOT_RUN\", \"attack_mapping\": \"NOT_RUN\", \"risk_prioritization\": \"NOT_RUN\", \"pip_assembly\": \"NOT_RUN\"}, \"technology_count\": 2, \"cpe_candidates\": [{\"cpe23_uri\": null, \"reference_cpe23_uri\": \"cpe:2.3:a:angular:angular:11.0.1:*:*:*:*:node.js:*:*\", \"vendor\": \"angular\", \"product\": \"angular\", \"match_level\": \"PRODUCT\", \"version_verified\": false, \"technology_name\": \"Angular\", \"technology_version\": \"\", \"match_confidence\": null, \"match_method\": \"official_dictionary_product_identity\", \"reason\": \"Produk ditemukan; versi target belum diketahui.\", \"status\": \"VERSION_UNKNOWN\", \"exploitability_confirmed\": false}], \"verified_vulnerability_count\": 0, \"target_io_performed_by_cti\": false, \"classification\": \"CTI_CONTEXT_ENRICHMENT_NOT_CONFIRMED_VULNERABILITIES\"}','2026-12-19 11:47:23');
SET FOREIGN_KEY_CHECKS=1;
