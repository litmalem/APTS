"""Offline DVWA Open HTTP Redirect fixtures (ROCG-DR OR-B, gate A11).

Two layers, both offline (no I/O):

* ``RECORDED`` — rows captured by the live loopback probe of 2026-12-25 (curl, no follow, no
  cookies) against ``http://127.0.0.1/dvwa/vulnerabilities/open_redirect/source/<level>.php``
  using the placeholder host ``evil.example``. Ground truth; never edited.
* ``dvwa_respond(level, value)`` — a deterministic transcription of the four PHP sinks
  (``C:/xampp/htdocs/dvwa/vulnerabilities/open_redirect/source/*.php``), so a fixture can answer
  for a per-run canary host. ``test_simulator_reproduces_recorded_rows`` binds it to
  ``RECORDED``: if the transcription drifts from what DVWA actually did, that test fails.

  low        header("location: " . $_GET['redirect'])
  medium     preg_match("/http:\\/\\/|https:\\/\\//i", $v) → 500, else header(location)
  high       strpos($v, "info.php") !== false → header(location), else 500
  impossible is_numeric + intval: 1 → info.php?id=1, 2 → info.php?id=2, 99 → https://digi.ninja,
             other numbers → 200 "Unknown redirect target.", non-numeric → 200 "Missing redirect target."
  (low/medium/high: missing or empty value → 500 "Missing redirect target.")
"""
from __future__ import annotations

import re
from typing import Any, Mapping, Optional

DVWA_TARGET = "http://127.0.0.1/dvwa"
SINK_PATH = "/dvwa/vulnerabilities/open_redirect/source/{level}.php"
LEVELS = ("low", "medium", "high", "impossible")

# (level, raw redirect value) -> (status, Location or None)  — live probe 2026-12-25
RECORDED: tuple[tuple[str, str, int, Optional[str]], ...] = (
    ("low", "https://evil.example/", 302, "https://evil.example/"),
    ("low", "//evil.example/", 302, "//evil.example/"),
    ("medium", "https://evil.example/", 500, None),
    ("medium", "HtTpS://evil.example/", 500, None),
    ("medium", "//evil.example/", 302, "//evil.example/"),
    ("medium", "https:evil.example/", 302, "https:evil.example/"),
    ("high", "https://evil.example/", 500, None),
    ("high", "https://evil.example/?info.php", 302, "https://evil.example/?info.php"),
    ("high", "//evil.example/info.php", 302, "//evil.example/info.php"),
    ("impossible", "https://evil.example/", 200, None),
    ("impossible", "99", 302, "https://digi.ninja"),   # Location literal per impossible.php
)

_MEDIUM_BLOCK = re.compile(r"http://|https://", re.IGNORECASE)
_IMPOSSIBLE_MAP = {1: "info.php?id=1", 2: "info.php?id=2", 99: "https://digi.ninja"}
# PHP is_numeric (decimal subset: optional sign, digits, optional fraction/exponent, leading ws)
_PHP_NUMERIC = re.compile(r"^[ \t\n\r\v\f]*[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?[ \t\n\r\v\f]*$")
_MISSING = {"status_code": 500, "location": None, "body": "<p>Missing redirect target.</p>"}


def _redirect(loc: str) -> dict[str, Any]:
    return {"status_code": 302, "location": loc, "body": ""}


def dvwa_respond(level: str, value: Optional[str]) -> dict[str, Any]:
    v = "" if value is None else str(value)
    if level != "impossible" and v == "":
        return dict(_MISSING)
    if level == "low":
        return _redirect(v)
    if level == "medium":
        if _MEDIUM_BLOCK.search(v):
            return {"status_code": 500, "location": None, "body": "<p>Absolute URLs not allowed.</p>"}
        return _redirect(v)
    if level == "high":
        if "info.php" in v:
            return _redirect(v)
        return {"status_code": 500, "location": None, "body": "<p>You can only redirect to the info page.</p>"}
    if level == "impossible":
        if not _PHP_NUMERIC.match(v):
            return {"status_code": 200, "location": None, "body": "Missing redirect target."}
        target = _IMPOSSIBLE_MAP.get(int(float(v)))
        if target:
            return _redirect(target)
        return {"status_code": 200, "location": None, "body": "Unknown redirect target."}
    raise ValueError(level)


def dvwa_pack(level: str, *, baseline: Optional[str] = None, **over: Any) -> dict[str, Any]:
    pack = {
        "pack_id": f"dvwa-open-redirect-{level}",
        "app": "dvwa",
        "sink": {"path": SINK_PATH.format(level=level), "param": "redirect",
                 "baseline_value": baseline or ("1" if level == "impossible" else "info.php?id=1")},
        "level": level,
        "reference": level == "impossible",
        "requires_identity": False,
    }
    pack.update(over)
    return pack


class Responder:
    """Fixture ``send`` for ``drive_plan``: answers like DVWA and logs every request."""

    def __init__(self, level: str):
        self.level = level
        self.log: list[Mapping[str, Any]] = []

    def __call__(self, attempt: Mapping[str, Any]) -> dict[str, Any]:
        self.log.append({"variant_id": attempt["variant_id"], "value": attempt["value"],
                         "header": attempt.get("header")})
        return dvwa_respond(self.level, attempt["value"])
