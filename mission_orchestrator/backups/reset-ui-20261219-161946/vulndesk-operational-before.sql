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
INSERT INTO `cti_wpt_verified_evidence` VALUES ('wptreq-auto-0801a0737c44c3cc8a8ed850ee3e8526fcf24e52','mission-gmo-28b1dc16-028f-4faf-9751-9fe6bc23686c','ptask-c548d476-30e8-41c6-bf29-214ddd2f3572','reconrun-d2373ced82bbaff1a733c7835c9482bf5eb855f01318516b','636537ca46d62576c2b34ea5ee942ef5a8564f08b1533c86bbf7f3fccb3a4e9e','7b5e3068a2806426d4f31c50b0b1ed60ba90c93dfb6b5cdf42da73043ef9f0e1','{\"mission_id\": \"mission-gmo-28b1dc16-028f-4faf-9751-9fe6bc23686c\", \"task_id\": \"ptask-c548d476-30e8-41c6-bf29-214ddd2f3572\", \"recon_run_id\": \"reconrun-d2373ced82bbaff1a733c7835c9482bf5eb855f01318516b\", \"intake_id\": \"wptreq-auto-0801a0737c44c3cc8a8ed850ee3e8526fcf24e52\", \"evidence_manifest_sha256\": \"7b5e3068a2806426d4f31c50b0b1ed60ba90c93dfb6b5cdf42da73043ef9f0e1\", \"source_result_sha256\": \"dc916db6d3c9b362ca97dc8dd1a1db64816d85bf719f22e28fc2f9743baaff5e\", \"enrichment_version\": 2, \"matching_revision\": 3, \"enriched_at\": \"2026-12-19T07:32:16.513663+00:00\", \"technology_resolution\": [{\"name\": \"Angular\", \"version\": \"\", \"status\": \"VERSION_UNKNOWN\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\", \"status\": \"PRODUCT_NOT_FOUND\"}], \"target\": {\"target_type\": \"URL\", \"target_value\": \"http://127.0.0.1:3000\"}, \"observed_technologies\": [{\"name\": \"Angular\", \"version\": \"\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\"}], \"technologies\": [{\"name\": \"Angular\", \"version\": \"\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\"}], \"evidence_status\": \"SEALED\", \"pipeline_status\": {\"evidence\": \"SEALED\", \"cpe_resolution\": \"COMPLETED_WITH_CANDIDATES\", \"vulnerability_correlation\": \"NOT_RUN\", \"attack_mapping\": \"NOT_RUN\", \"risk_prioritization\": \"NOT_RUN\", \"pip_assembly\": \"NOT_RUN\"}, \"technology_count\": 2, \"cpe_candidates\": [{\"cpe23_uri\": null, \"reference_cpe23_uri\": \"cpe:2.3:a:angular:angular:11.0.1:*:*:*:*:node.js:*:*\", \"vendor\": \"angular\", \"product\": \"angular\", \"match_level\": \"PRODUCT\", \"version_verified\": false, \"technology_name\": \"Angular\", \"technology_version\": \"\", \"match_confidence\": null, \"match_method\": \"official_dictionary_product_identity\", \"reason\": \"Produk ditemukan; versi target belum diketahui.\", \"status\": \"VERSION_UNKNOWN\", \"exploitability_confirmed\": false}], \"verified_vulnerability_count\": 0, \"target_io_performed_by_cti\": false, \"classification\": \"CTI_CONTEXT_ENRICHMENT_NOT_CONFIRMED_VULNERABILITIES\"}','2026-12-19 14:32:16');
SET FOREIGN_KEY_CHECKS=1;
