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
INSERT INTO `cti_wpt_verified_evidence` VALUES ('wptreq-auto-6747d2ed292fcf2eecd8d4e0d05c6dd6831ded97','mission-gmo-ddadc4ad-502c-4d1e-b844-b1e2e0e94422','ptask-10ecac7f-25d4-4dd9-93d9-39990064787f','reconrun-c25323e6f0731328e3094d04cdbfa29d103622cadf48d885','acdea5299f01f8c926a47c738ad27f93918fb55f7f57b06e8803e256468d8e56','9ddec3ee9eac06e6719a2d1721976456e20e60b9a5ea48dba9c95d80285fa04e','{\"mission_id\": \"mission-gmo-ddadc4ad-502c-4d1e-b844-b1e2e0e94422\", \"task_id\": \"ptask-10ecac7f-25d4-4dd9-93d9-39990064787f\", \"recon_run_id\": \"reconrun-c25323e6f0731328e3094d04cdbfa29d103622cadf48d885\", \"intake_id\": \"wptreq-auto-6747d2ed292fcf2eecd8d4e0d05c6dd6831ded97\", \"evidence_manifest_sha256\": \"9ddec3ee9eac06e6719a2d1721976456e20e60b9a5ea48dba9c95d80285fa04e\", \"source_result_sha256\": \"a641097522616f48bd47f59bf3ac1b3155b6d261adbb5c2b8a4530142acdf9a7\", \"enrichment_version\": 2, \"matching_revision\": 3, \"enriched_at\": \"2026-12-19T09:21:50.667869+00:00\", \"technology_resolution\": [{\"name\": \"Angular\", \"version\": \"\", \"status\": \"VERSION_UNKNOWN\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\", \"status\": \"PRODUCT_NOT_FOUND\"}], \"target\": {\"target_type\": \"URL\", \"target_value\": \"http://127.0.0.1:3000\"}, \"observed_technologies\": [{\"name\": \"Angular\", \"version\": \"\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\"}], \"technologies\": [{\"name\": \"Angular\", \"version\": \"\"}, {\"name\": \"OWASP Juice Shop\", \"version\": \"\"}], \"evidence_status\": \"SEALED\", \"pipeline_status\": {\"evidence\": \"SEALED\", \"cpe_resolution\": \"COMPLETED_WITH_CANDIDATES\", \"vulnerability_correlation\": \"NOT_RUN\", \"attack_mapping\": \"NOT_RUN\", \"risk_prioritization\": \"NOT_RUN\", \"pip_assembly\": \"NOT_RUN\"}, \"technology_count\": 2, \"cpe_candidates\": [{\"cpe23_uri\": null, \"reference_cpe23_uri\": \"cpe:2.3:a:angular:angular:11.0.1:*:*:*:*:node.js:*:*\", \"vendor\": \"angular\", \"product\": \"angular\", \"match_level\": \"PRODUCT\", \"version_verified\": false, \"technology_name\": \"Angular\", \"technology_version\": \"\", \"match_confidence\": null, \"match_method\": \"official_dictionary_product_identity\", \"reason\": \"Produk ditemukan; versi target belum diketahui.\", \"status\": \"VERSION_UNKNOWN\", \"exploitability_confirmed\": false}], \"verified_vulnerability_count\": 0, \"target_io_performed_by_cti\": false, \"classification\": \"CTI_CONTEXT_ENRICHMENT_NOT_CONFIRMED_VULNERABILITIES\"}','2026-12-19 16:21:50');
SET FOREIGN_KEY_CHECKS=1;
