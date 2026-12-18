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
INSERT INTO `cti_wpt_verified_evidence` VALUES ('wptreq-auto-ad44998dc15da3f0067152b563150918e46f5b1f','mission-gmo-6fb2c05d-a4f1-4b21-b5c9-527278befd90','ptask-5ceb60fc-1cea-4554-9103-4d85e01d9d97','reconrun-192c3c86da3c09cd76e636222ae403b84d06c64f36ae1fa3','317cb19170db95df3568f3ab0de1a44cbc463de21c9273e03d9216a48d2a66b2','06193d137273ac19dbcadc8a17d08c02fd82e299829fc3baef6c081bbab0cfc6','{\"mission_id\": \"mission-gmo-6fb2c05d-a4f1-4b21-b5c9-527278befd90\", \"task_id\": \"ptask-5ceb60fc-1cea-4554-9103-4d85e01d9d97\", \"recon_run_id\": \"reconrun-192c3c86da3c09cd76e636222ae403b84d06c64f36ae1fa3\", \"intake_id\": \"wptreq-auto-ad44998dc15da3f0067152b563150918e46f5b1f\", \"evidence_manifest_sha256\": \"06193d137273ac19dbcadc8a17d08c02fd82e299829fc3baef6c081bbab0cfc6\", \"source_result_sha256\": \"1f49d4d9b47496c1dae8796ef06d5d5d200cdc42db8c070c5786ab4723c38d24\", \"enrichment_version\": 2, \"matching_revision\": 3, \"enriched_at\": \"2026-12-18T07:54:33.509473+00:00\", \"technology_resolution\": [{\"name\": \"Angular\", \"version\": \"\", \"status\": \"VERSION_UNKNOWN\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\", \"status\": \"PRODUCT_NOT_FOUND\"}], \"target\": {\"target_type\": \"URL\", \"target_value\": \"http://127.0.0.1:3000\"}, \"observed_technologies\": [{\"name\": \"Angular\", \"version\": \"\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\"}], \"technologies\": [{\"name\": \"Angular\", \"version\": \"\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\"}], \"evidence_status\": \"SEALED\", \"pipeline_status\": {\"evidence\": \"SEALED\", \"cpe_resolution\": \"COMPLETED_WITH_CANDIDATES\", \"vulnerability_correlation\": \"NOT_RUN\", \"attack_mapping\": \"NOT_RUN\", \"risk_prioritization\": \"NOT_RUN\", \"pip_assembly\": \"NOT_RUN\"}, \"technology_count\": 2, \"cpe_candidates\": [{\"cpe23_uri\": null, \"reference_cpe23_uri\": \"cpe:2.3:a:angular:angular:11.0.1:*:*:*:*:node.js:*:*\", \"vendor\": \"angular\", \"product\": \"angular\", \"match_level\": \"PRODUCT\", \"version_verified\": false, \"technology_name\": \"Angular\", \"technology_version\": \"\", \"match_confidence\": null, \"match_method\": \"official_dictionary_product_identity\", \"reason\": \"Produk ditemukan; versi target belum diketahui.\", \"status\": \"VERSION_UNKNOWN\", \"exploitability_confirmed\": false}], \"verified_vulnerability_count\": 0, \"target_io_performed_by_cti\": false, \"classification\": \"CTI_CONTEXT_ENRICHMENT_NOT_CONFIRMED_VULNERABILITIES\"}','2026-12-18 14:54:33');
SET FOREIGN_KEY_CHECKS=1;
