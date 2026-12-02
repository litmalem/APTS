"""Stage F1.3 acceptance — read-only 'Dry-run fuzzing' UI backend route.

The route renders a sealed campaign plan for human review and performs NO network I/O and NO
gateway actuation: it only calls the planner. Exercises the real PentestWebMixin dispatcher with a
lightweight fake handler (no socket/service needed).
"""
from __future__ import annotations

from pentest_subsystem.web_ui import PentestWebMixin
from pentest_subsystem.fuzzing_payload_engine import verify_campaign_plan


class _FakeHandler(PentestWebMixin):
    def __init__(self, path, body):
        self.path = path
        self.headers = {}           # no Origin -> same-origin check passes
        self._body = body
        self.sent = None
    def _read_json(self):
        return self._body
    def _send_json(self, status, payload):
        self.sent = (status, payload)


def _post(body):
    h = _FakeHandler("/api/pentest/ui/exploitation/fuzz-dry-run", body)
    handled = h.handle_pentest_ui_post()
    return handled, h.sent


def test_STAGE_F1_3_ACCEPTANCE_dry_run_returns_sealed_plan():
    handled, (status, payload) = _post({
        "weakness_family": "reflected-injection",
        "input_point": {"route_template": "/rest/products/search", "param": "q"},
        "budget": {"max_payloads": 4, "max_requests": 10},
    })
    assert handled is True and status == 200
    assert payload["status"] == "ok" and payload["dry_run"] is True
    plan = payload["plan"]
    assert verify_campaign_plan(plan)
    assert plan["semantics"]["external_network_io_performed"] is False
    assert plan["semantics"]["authorization_minted"] is False
    assert len(plan["candidates"]) == 4


def test_STAGE_F1_3_ACCEPTANCE_rejects_unknown_fields_and_bad_input():
    _handled, (status, payload) = _post({"weakness_family": "reflected-injection",
                                         "input_point": {"route_template": "/s", "param": "q"},
                                         "budget": {"max_payloads": 2, "max_requests": 5},
                                         "unexpected": 1})
    assert status == 400 and payload["status"] == "invalid"

    _handled, (status2, payload2) = _post({"weakness_family": "not-a-family",
                                           "input_point": {"route_template": "/s", "param": "q"},
                                           "budget": {"max_payloads": 2, "max_requests": 5}})
    assert status2 == 400 and "not-a-family" in payload2["error"]


def test_STAGE_F1_3_ACCEPTANCE_cross_origin_is_rejected():
    h = _FakeHandler("/api/pentest/ui/exploitation/fuzz-dry-run", {})
    h.headers = {"Origin": "http://evil.example", "Host": "127.0.0.1:8790"}
    handled = h.handle_pentest_ui_post()
    assert handled is True and h.sent[0] == 403
