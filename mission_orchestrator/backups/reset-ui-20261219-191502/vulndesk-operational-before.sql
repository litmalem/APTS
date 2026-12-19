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
INSERT INTO `cti_wpt_verified_evidence` VALUES ('wptreq-auto-9a3e70595fc2b085b1051aa2b4a1323ec26dbed6','mission-gmo-80cbf216-7d6e-48a9-81c3-6aa6d9a33d5d','ptask-0fa70f6f-9daf-44a7-9c42-647296ca9dc8','reconrun-36e6a79668a150e1e4cc7ef6827b990f739e43ce8c4799f6','aefaada719159e3d3d604dcaf78ae03bb1c5fb93e1fc97e81a6213db832b7a68','aa5110e89668c7dea492036a69a03c520e190a54b047534450a5fcec1d379db4','{\"mission_id\": \"mission-gmo-80cbf216-7d6e-48a9-81c3-6aa6d9a33d5d\", \"task_id\": \"ptask-0fa70f6f-9daf-44a7-9c42-647296ca9dc8\", \"recon_run_id\": \"reconrun-36e6a79668a150e1e4cc7ef6827b990f739e43ce8c4799f6\", \"intake_id\": \"wptreq-auto-9a3e70595fc2b085b1051aa2b4a1323ec26dbed6\", \"evidence_manifest_sha256\": \"aa5110e89668c7dea492036a69a03c520e190a54b047534450a5fcec1d379db4\", \"source_result_sha256\": \"8b6217c4851541119eae9e59c0ad1781894e6267dff9f407cf2397955ed94218\", \"enrichment_version\": 2, \"matching_revision\": 3, \"enriched_at\": \"2026-12-19T09:56:29.375601+00:00\", \"technology_resolution\": [{\"name\": \"Angular\", \"version\": \"\", \"status\": \"VERSION_UNKNOWN\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\", \"status\": \"PRODUCT_NOT_FOUND\"}], \"target\": {\"target_type\": \"URL\", \"target_value\": \"http://127.0.0.1:3000\"}, \"observed_technologies\": [{\"name\": \"Angular\", \"version\": \"\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\"}], \"technologies\": [{\"name\": \"Angular\", \"version\": \"\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\"}], \"evidence_status\": \"SEALED\", \"pipeline_status\": {\"evidence\": \"SEALED\", \"cpe_resolution\": \"COMPLETED_WITH_CANDIDATES\", \"vulnerability_correlation\": \"NOT_RUN\", \"attack_mapping\": \"NOT_RUN\", \"risk_prioritization\": \"NOT_RUN\", \"pip_assembly\": \"NOT_RUN\"}, \"technology_count\": 2, \"cpe_candidates\": [{\"cpe23_uri\": null, \"reference_cpe23_uri\": \"cpe:2.3:a:angular:angular:11.0.1:*:*:*:*:node.js:*:*\", \"vendor\": \"angular\", \"product\": \"angular\", \"match_level\": \"PRODUCT\", \"version_verified\": false, \"technology_name\": \"Angular\", \"technology_version\": \"\", \"match_confidence\": null, \"match_method\": \"official_dictionary_product_identity\", \"reason\": \"Produk ditemukan; versi target belum diketahui.\", \"status\": \"VERSION_UNKNOWN\", \"exploitability_confirmed\": false}], \"verified_vulnerability_count\": 0, \"target_io_performed_by_cti\": false, \"classification\": \"CTI_CONTEXT_ENRICHMENT_NOT_CONFIRMED_VULNERABILITIES\"}','2026-12-19 16:56:29');
SET FOREIGN_KEY_CHECKS=1;
