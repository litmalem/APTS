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
INSERT INTO `cti_wpt_verified_evidence` VALUES ('wptreq-auto-a89918f8a8ba09bbdf437d59ed3df0b2015cee05','mission-gmo-6b60f5c8-3810-47c3-a93e-c4e261356719','ptask-2c74bf3b-513f-4b0e-98f4-363634a38ac1','reconrun-a46f54b63bfe8e33c61bc42b24e3de528c98d09373e22c29','814bafa4d82eea837b0921c50ba2b3f446388ab79339285d7d8d7cdf1bded552','23604383dbb0f446e0ee2c4402222b2034c901dcbe555c08478c03b689d57e43','{\"mission_id\": \"mission-gmo-6b60f5c8-3810-47c3-a93e-c4e261356719\", \"task_id\": \"ptask-2c74bf3b-513f-4b0e-98f4-363634a38ac1\", \"recon_run_id\": \"reconrun-a46f54b63bfe8e33c61bc42b24e3de528c98d09373e22c29\", \"intake_id\": \"wptreq-auto-a89918f8a8ba09bbdf437d59ed3df0b2015cee05\", \"evidence_manifest_sha256\": \"23604383dbb0f446e0ee2c4402222b2034c901dcbe555c08478c03b689d57e43\", \"source_result_sha256\": \"9bc9e15f19f6a255e1ccbce7f9ab3aedb27b19ae2a9f91503d82dd3b0a3a3203\", \"enrichment_version\": 2, \"matching_revision\": 3, \"enriched_at\": \"2026-12-19T00:13:52.222468+00:00\", \"technology_resolution\": [{\"name\": \"Angular\", \"version\": \"\", \"status\": \"VERSION_UNKNOWN\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\", \"status\": \"PRODUCT_NOT_FOUND\"}], \"target\": {\"target_type\": \"URL\", \"target_value\": \"http://127.0.0.1:3000\"}, \"observed_technologies\": [{\"name\": \"Angular\", \"version\": \"\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\"}], \"technologies\": [{\"name\": \"Angular\", \"version\": \"\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\"}], \"evidence_status\": \"SEALED\", \"pipeline_status\": {\"evidence\": \"SEALED\", \"cpe_resolution\": \"COMPLETED_WITH_CANDIDATES\", \"vulnerability_correlation\": \"NOT_RUN\", \"attack_mapping\": \"NOT_RUN\", \"risk_prioritization\": \"NOT_RUN\", \"pip_assembly\": \"NOT_RUN\"}, \"technology_count\": 2, \"cpe_candidates\": [{\"cpe23_uri\": null, \"reference_cpe23_uri\": \"cpe:2.3:a:angular:angular:11.0.1:*:*:*:*:node.js:*:*\", \"vendor\": \"angular\", \"product\": \"angular\", \"match_level\": \"PRODUCT\", \"version_verified\": false, \"technology_name\": \"Angular\", \"technology_version\": \"\", \"match_confidence\": null, \"match_method\": \"official_dictionary_product_identity\", \"reason\": \"Produk ditemukan; versi target belum diketahui.\", \"status\": \"VERSION_UNKNOWN\", \"exploitability_confirmed\": false}], \"verified_vulnerability_count\": 0, \"target_io_performed_by_cti\": false, \"classification\": \"CTI_CONTEXT_ENRICHMENT_NOT_CONFIRMED_VULNERABILITIES\"}','2026-12-19 07:13:52');
SET FOREIGN_KEY_CHECKS=1;
