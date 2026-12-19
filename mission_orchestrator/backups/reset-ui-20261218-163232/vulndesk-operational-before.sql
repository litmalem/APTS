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
INSERT INTO `cti_wpt_verified_evidence` VALUES ('wptreq-auto-78accbdd9ed4926db2aa7734b5ec18e84c6cd995','mission-gmo-f151ec39-03df-4f32-9dff-0b6f86d2f0fc','ptask-cbf85420-0e7a-4613-92fc-035949b52c8d','reconrun-0e9da84801a6e6a61a1e6e589c1718311058cb9f86e95e0d','e16d58f90000e4b7ab37bf4d598e694e46a75abc9ae364535b2cf05f66404fda','3aa2da74e844d22ea6e25a661f25bbd3f5a9b3a28d3deef84fbdb934164e2b8a','{\"mission_id\": \"mission-gmo-f151ec39-03df-4f32-9dff-0b6f86d2f0fc\", \"task_id\": \"ptask-cbf85420-0e7a-4613-92fc-035949b52c8d\", \"recon_run_id\": \"reconrun-0e9da84801a6e6a61a1e6e589c1718311058cb9f86e95e0d\", \"intake_id\": \"wptreq-auto-78accbdd9ed4926db2aa7734b5ec18e84c6cd995\", \"evidence_manifest_sha256\": \"3aa2da74e844d22ea6e25a661f25bbd3f5a9b3a28d3deef84fbdb934164e2b8a\", \"source_result_sha256\": \"f300e18ee6e83288a829f105a5a6c1b414a4d1ef70900380d88ffd1e477a7b27\", \"enrichment_version\": 2, \"matching_revision\": 3, \"enriched_at\": \"2026-12-18T09:13:07.366643+00:00\", \"technology_resolution\": [{\"name\": \"Angular\", \"version\": \"\", \"status\": \"VERSION_UNKNOWN\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\", \"status\": \"PRODUCT_NOT_FOUND\"}], \"target\": {\"target_type\": \"URL\", \"target_value\": \"http://127.0.0.1:3000\"}, \"observed_technologies\": [{\"name\": \"Angular\", \"version\": \"\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\"}], \"technologies\": [{\"name\": \"Angular\", \"version\": \"\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\"}], \"evidence_status\": \"SEALED\", \"pipeline_status\": {\"evidence\": \"SEALED\", \"cpe_resolution\": \"COMPLETED_WITH_CANDIDATES\", \"vulnerability_correlation\": \"NOT_RUN\", \"attack_mapping\": \"NOT_RUN\", \"risk_prioritization\": \"NOT_RUN\", \"pip_assembly\": \"NOT_RUN\"}, \"technology_count\": 2, \"cpe_candidates\": [{\"cpe23_uri\": null, \"reference_cpe23_uri\": \"cpe:2.3:a:angular:angular:11.0.1:*:*:*:*:node.js:*:*\", \"vendor\": \"angular\", \"product\": \"angular\", \"match_level\": \"PRODUCT\", \"version_verified\": false, \"technology_name\": \"Angular\", \"technology_version\": \"\", \"match_confidence\": null, \"match_method\": \"official_dictionary_product_identity\", \"reason\": \"Produk ditemukan; versi target belum diketahui.\", \"status\": \"VERSION_UNKNOWN\", \"exploitability_confirmed\": false}], \"verified_vulnerability_count\": 0, \"target_io_performed_by_cti\": false, \"classification\": \"CTI_CONTEXT_ENRICHMENT_NOT_CONFIRMED_VULNERABILITIES\"}','2026-12-18 16:13:07');
SET FOREIGN_KEY_CHECKS=1;
