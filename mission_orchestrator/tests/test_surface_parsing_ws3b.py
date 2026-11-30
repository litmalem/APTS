"""WS3-B (B1) acceptance — structured surface parsing in the bounded collector.

Design: docs/RANCANGAN_VH_CTI_INDEPENDENT_GENERAL.md §3 WS3 (collector side). The
bounded web collector now parses HTML forms/fields (+ anti-CSRF signal),
parameters and object-reference params into the version-bumped
``web-technology-observation-v5`` contract. Deterministic, bounded, projection-only.
"""
from __future__ import annotations

from adapters.profile_engine import (
    _query_param_names,
    _OBJECT_REF_PARAM,
    normalize_responses,
    _MAX_FORMS,
    _MAX_PARAMS,
)

_FORM_HTML = (
    "<html><head><title>Bank</title></head><body>"
    "<form method='post' action='/transfer'>"
    "<input name='amount'><input name='to_account'>"
    "<input name='user_id'>"
    "<input type='hidden' name='csrf_token' value='x'>"
    "</form>"
    "<form method='get' action='/search'><input name='q'></form>"
    "</body></html>"
)


def _enum_responses(html):
    # Only the root ('/') probe carries HTML; the rest are bounded metadata probes.
    root = {"status_code": 200, "headers": {"content-type": "text/html; charset=utf-8"},
            "html_excerpt": html}
    return [root]


def test_forms_fields_and_anticsrf_are_parsed():
    result = normalize_responses("http://127.0.0.1/", "enumeration", _enum_responses(_FORM_HTML))
    forms = result["forms"]
    assert len(forms) == 2
    post = next(f for f in forms if f["method"] == "POST")
    assert post["endpoint"] == "/" and post["anti_csrf_token"] is True
    assert {"amount", "to_account", "user_id", "csrf_token"} <= set(post["fields"])
    get = next(f for f in forms if f["method"] == "GET")
    assert get["anti_csrf_token"] is False and get["fields"] == ["q"]


def test_parameters_and_object_reference_params():
    result = normalize_responses("http://127.0.0.1/", "enumeration", _enum_responses(_FORM_HTML))
    names = {p["name"] for p in result["parameters"]}
    assert {"amount", "to_account", "user_id", "csrf_token", "q"} <= names
    assert all(p["endpoint"] == "/" for p in result["parameters"])
    # 'user_id' looks like a direct object reference; 'amount' does not.
    obj = {p["name"] for p in result["object_reference_params"]}
    assert "user_id" in obj and "amount" not in obj


def test_fingerprinting_mode_has_no_structured_surface():
    result = normalize_responses("http://127.0.0.1/", "fingerprinting", _enum_responses(_FORM_HTML))
    assert result["forms"] == [] and result["parameters"] == [] and result["object_reference_params"] == []


def test_surfaceless_html_is_empty_and_deterministic():
    plain = _enum_responses("<html><head><title>x</title></head><body>no forms</body></html>")
    a = normalize_responses("http://127.0.0.1/", "enumeration", plain)
    b = normalize_responses("http://127.0.0.1/", "enumeration", plain)
    assert a["forms"] == [] and a["parameters"] == [] and a["object_reference_params"] == []
    assert a == b  # deterministic


def test_query_param_and_object_ref_helpers():
    assert _query_param_names("http://h/items?id=5&ref=abc&id=9") == ["id", "ref"]
    for name in ("id", "user_id", "uid", "uuid", "productId", "ref", "key"):
        assert _OBJECT_REF_PARAM.match(name), name
    for name in ("amount", "q", "email", "password"):
        assert not _OBJECT_REF_PARAM.match(name), name


def test_forms_are_bounded():
    many = "".join(f"<form><input name='f{i}'></form>" for i in range(_MAX_FORMS + 10))
    html = f"<html><body>{many}</body></html>"
    result = normalize_responses("http://127.0.0.1/", "enumeration", _enum_responses(html))
    assert len(result["forms"]) <= _MAX_FORMS
    assert len(result["parameters"]) <= _MAX_PARAMS
