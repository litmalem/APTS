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
INSERT INTO `cti_wpt_verified_evidence` VALUES ('wptreq-auto-a98cc90d4e0bc875d0109cee8b75aac1d99ada7c','mission-gmo-8a97bb10-8181-4b3c-b048-ce0b8163a87a','ptask-83b34f1e-cff5-407a-ad1f-7f1ab1dff145','reconrun-f02e4054ac0436c9d7d53c5a6e5769e3dbdd293d17c6f82c','b414ed47988cf6b295a89749bc800ca2caa1b35cf79b66ef9d896e98dc372d92','a9985740ae2be39a31d0d7620fc0c6fe3695d903e2554421e9e5bd5505e2ac19','{\"mission_id\": \"mission-gmo-8a97bb10-8181-4b3c-b048-ce0b8163a87a\", \"task_id\": \"ptask-83b34f1e-cff5-407a-ad1f-7f1ab1dff145\", \"recon_run_id\": \"reconrun-f02e4054ac0436c9d7d53c5a6e5769e3dbdd293d17c6f82c\", \"intake_id\": \"wptreq-auto-a98cc90d4e0bc875d0109cee8b75aac1d99ada7c\", \"evidence_manifest_sha256\": \"a9985740ae2be39a31d0d7620fc0c6fe3695d903e2554421e9e5bd5505e2ac19\", \"source_result_sha256\": \"61d80a87e6018a8d5c9c3eb554c00729a890b6e4f683f26cac6983f99599e408\", \"enrichment_version\": 2, \"matching_revision\": 3, \"enriched_at\": \"2026-12-19T09:45:50.373047+00:00\", \"technology_resolution\": [{\"name\": \"Angular\", \"version\": \"\", \"status\": \"VERSION_UNKNOWN\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\", \"status\": \"PRODUCT_NOT_FOUND\"}], \"target\": {\"target_type\": \"URL\", \"target_value\": \"http://127.0.0.1:3000\"}, \"observed_technologies\": [{\"name\": \"Angular\", \"version\": \"\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\"}], \"technologies\": [{\"name\": \"Angular\", \"version\": \"\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\"}], \"evidence_status\": \"SEALED\", \"pipeline_status\": {\"evidence\": \"SEALED\", \"cpe_resolution\": \"COMPLETED_WITH_CANDIDATES\", \"vulnerability_correlation\": \"NOT_RUN\", \"attack_mapping\": \"NOT_RUN\", \"risk_prioritization\": \"NOT_RUN\", \"pip_assembly\": \"NOT_RUN\"}, \"technology_count\": 2, \"cpe_candidates\": [{\"cpe23_uri\": null, \"reference_cpe23_uri\": \"cpe:2.3:a:angular:angular:11.0.1:*:*:*:*:node.js:*:*\", \"vendor\": \"angular\", \"product\": \"angular\", \"match_level\": \"PRODUCT\", \"version_verified\": false, \"technology_name\": \"Angular\", \"technology_version\": \"\", \"match_confidence\": null, \"match_method\": \"official_dictionary_product_identity\", \"reason\": \"Produk ditemukan; versi target belum diketahui.\", \"status\": \"VERSION_UNKNOWN\", \"exploitability_confirmed\": false}], \"verified_vulnerability_count\": 0, \"target_io_performed_by_cti\": false, \"classification\": \"CTI_CONTEXT_ENRICHMENT_NOT_CONFIRMED_VULNERABILITIES\"}','2026-12-19 16:45:50');
SET FOREIGN_KEY_CHECKS=1;
