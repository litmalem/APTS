"""WS-DISC-0 drift guard.

The WebTechnologyProfiler Standalone profile engine is intentionally a separate
copy from ``mission_orchestrator/adapters/profile_engine.py`` (see the LEGACY note
in that module's docstring). They are NOT consolidated because:

  * the mission_orchestrator copy carries WS3-B surface extraction that Standalone
    mode does not use, and
  * Standalone mode must not import the ``mission_orchestrator`` package.

What MUST stay identical, however, are the bounded-request invariants that both
copies rely on. This test fails loudly if any of those shared constants drift, so
a change to one copy is a deliberate decision mirrored (or not) in the other.
"""
import importlib.util
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
WTP_ENGINE = REPO_ROOT / 'WebTechnologyProfiler' / 'adapters' / 'profile_engine.py'
MO_ENGINE = REPO_ROOT / 'mission_orchestrator' / 'adapters' / 'profile_engine.py'

# Constants that gate the bounded, deterministic request plan. Both engines MUST
# agree on these; behaviour beyond them (e.g. WS3-B surface extraction) may differ.
SHARED_CONSTANTS = (
    'FINGERPRINT_PATHS',
    'ENUMERATION_PATHS',
    'CTI_SURFACE_PROBES',
    'MAX_CTI_SURFACE_PROBES',
    'MAX_HTML_BYTES',
    'SENSITIVE_HEADERS',
)


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ProfileEngineDriftTest(unittest.TestCase):
    def test_both_engine_copies_exist(self):
        self.assertTrue(WTP_ENGINE.is_file(), f'missing {WTP_ENGINE}')
        self.assertTrue(MO_ENGINE.is_file(), f'missing {MO_ENGINE}')

    def test_shared_bounded_constants_do_not_drift(self):
        wtp = _load('wtp_profile_engine_drift', WTP_ENGINE)
        mo = _load('mo_profile_engine_drift', MO_ENGINE)
        for const in SHARED_CONSTANTS:
            self.assertTrue(hasattr(wtp, const), f'WTP copy lost {const}')
            self.assertTrue(hasattr(mo, const), f'mission_orchestrator copy lost {const}')
            self.assertEqual(
                getattr(wtp, const), getattr(mo, const),
                f'{const} drifted between the two profile_engine copies; '
                f'keep the bounded-request invariants in sync (WS-DISC-0).')


if __name__ == '__main__':
    unittest.main()
