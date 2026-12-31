"""STAGE_6_WPT_DISCOVERY_RESULT_ACCEPTANCE (WPT side).

Live 2026-12-31 (mission-gmo-0d61cc40): every web-surface-discovery-v1 result
callback was answered 400 because the contract's integer byte counters
(``baseline.body_bytes``, ``sources[].body_bytes_observed``) matched the raw
``body`` substring rule, so the jobs stayed RUNNING. The counters are allowed
only as non-negative integers; raw material is still rejected.
"""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault('WTP_DB_PATH', str(Path(tempfile.mkdtemp()) / 'test.sqlite3'))
spec = importlib.util.spec_from_file_location('wtp_app_disc_bytes', ROOT / 'app.py')
app = importlib.util.module_from_spec(spec); spec.loader.exec_module(app)

STAGE_6_WPT_DISCOVERY_RESULT_ACCEPTANCE = True


def _result(**overrides):
    result = {
        'schema_version': 'web-surface-discovery-v1', 'mode': 'discovery', 'round': 1,
        'baseline': {'path': '/', 'status_code': 200, 'body_sha256': 'a' * 64,
                     'body_bytes': 75002, 'content_type': 'text/html'},
        'sources': [{'path': '/main.js', 'status_code': 200, 'body_sha256': 'b' * 64,
                     'body_bytes_observed': 0, 'truncated': False, 'extracted': {}}],
        'mission_id': 'mission-gmo-x', 'task_id': 'ptask-x', 'profile': 'discovery',
        'evidence': {'capture_status': 'SEALED', 'manifest_sha256': 'c' * 64,
                     'evidence_ref': 'stage6-evidence://xevidence-1'},
    }
    result.update(overrides)
    return result


class DiscoveryByteCountTest(unittest.TestCase):
    def test_contract_byte_counters_are_accepted(self):
        self.assertFalse(app.contains_forbidden_result_fields(_result()))

    def test_non_integer_counter_is_rejected(self):
        for bad in ('<html>', -1, True, 1.5, [1], {'x': 1}):
            r = _result()
            r['baseline']['body_bytes'] = bad
            self.assertTrue(app.contains_forbidden_result_fields(r), bad)
            r = _result()
            r['sources'][0]['body_bytes_observed'] = bad
            self.assertTrue(app.contains_forbidden_result_fields(r), bad)

    def test_raw_material_is_still_rejected(self):
        for key in ('body', 'raw_body', 'response_body', 'body_text', 'cookie', 'access_token'):
            r = _result()
            r['sources'][0][key] = 'x'
            self.assertTrue(app.contains_forbidden_result_fields(r), key)

    def test_counter_exemption_is_discovery_only(self):
        # Outside web-surface-discovery-v1 the strict substring rule is unchanged.
        self.assertTrue(app.contains_forbidden_result_fields({'body_bytes': 10}))


if __name__ == '__main__':
    unittest.main()
