import json

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.collection_import import (
    MAX_ENDPOINTS, CollectionError, parse_any, parse_har, parse_postman,
)

client = TestClient(app)
SECRET_TOKEN = "sk_" + "live_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd"


@pytest.fixture(autouse=True)
def temp_audit(tmp_path, monkeypatch):
    monkeypatch.setattr("app.core.audit.AUDIT_LOG", tmp_path / "audit.log")
    return tmp_path / "audit.log"


def raw(obj):
    return json.dumps(obj).encode()


POSTMAN = {
    "info": {"name": "Shop API", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
    "auth": {"type": "bearer", "bearer": [{"key": "token", "value": SECRET_TOKEN}]},
    "variable": [{"key": "baseUrl", "value": "https://shop.example.com"}],
    "item": [
        {"name": "Users", "item": [
            {"name": "List users", "request": {
                "method": "GET",
                "header": [{"key": "Authorization", "value": "Bearer " + SECRET_TOKEN}],
                "url": {"raw": "{{baseUrl}}/api/users?page=1&limit=5",
                        "host": ["{{baseUrl}}"], "path": ["api", "users"],
                        "query": [{"key": "page", "value": "1"}, {"key": "limit", "value": "5"},
                                  {"key": "off", "value": "x", "disabled": True}]}},
             "event": [{"listen": "prerequest", "script": {"exec": ["pm.sendRequest('http://evil.test')"]}}]},
            {"name": "Get user", "request": {"method": "GET", "url": "{{baseUrl}}/api/users/:id"}},
            {"name": "Login", "request": {
                "method": "POST", "url": {"raw": "https://shop.example.com/api/login", "host": ["shop", "example", "com"],
                                          "path": ["api", "login"]},
                "body": {"mode": "raw", "raw": json.dumps({"email": "a@b.test", "password": "hunter2-real",
                                                           "profile": {"api_key": "k-123"}}),
                         "options": {"raw": {"language": "json"}}}}},
        ]},
        {"name": "Orders", "request": {"method": "delete", "url": "https://shop.example.com/api/orders/42"}},
    ],
}


def test_postman_endpoints_paths_and_params():
    r = parse_postman(POSTMAN)
    eps = {(e["method"], e["path"]): e for e in r["endpoints"]}
    assert set(eps) == {("GET", "/api/users"), ("GET", "/api/users/{id}"),
                        ("POST", "/api/login"), ("DELETE", "/api/orders/{id}")}
    assert eps[("GET", "/api/users")]["params"] == ["page", "limit"]      # disabled one dropped
    assert eps[("GET", "/api/users")]["summary"] == "List users"
    assert r["source"] == "postman" and r["title"] == "Shop API"
    assert r["endpoint_count"] == 4


def test_postman_body_values_for_secret_keys_are_replaced():
    r = parse_postman(POSTMAN)
    login = next(e for e in r["endpoints"] if e["path"] == "/api/login")
    assert login["json"] == {"email": "a@b.test", "password": "test-value",
                             "profile": {"api_key": "test-value"}}


def test_postman_secrets_never_reach_the_result():
    dumped = json.dumps(parse_postman(POSTMAN))
    for bad in (SECRET_TOKEN, "hunter2-real", "k-123", "Authorization", "evil.test", "Bearer"):
        assert bad not in dumped


def test_postman_hosts_are_collected_without_variables():
    r = parse_postman(POSTMAN)
    assert r["hosts"] == ["shop.example.com"]


def test_postman_get_has_no_body_and_plain_endpoint_keeps_few_keys():
    r = parse_postman(POSTMAN)
    get_user = next(e for e in r["endpoints"] if e["path"] == "/api/users/{id}")
    assert set(get_user) == {"method", "path", "summary"}


def test_postman_old_short_request_form_and_junk_items_are_skipped():
    doc = {"info": {}, "item": [{"name": "x", "request": "GET http://a.test/x"}, "junk", 5,
                                {"name": "ok", "request": {"method": "GET", "url": "http://a.test/ok"}}]}
    assert [e["path"] for e in parse_postman(doc)["endpoints"]] == ["/ok"]


def test_postman_traversal_and_unusable_paths_are_dropped():
    doc = {"info": {}, "item": [
        {"name": "a", "request": {"method": "GET", "url": "http://a.test/../etc/passwd"}},
        {"name": "b", "request": {"method": "GET", "url": "http://a.test/x-{{partial}}"}},
        {"name": "c", "request": {"method": "GET", "url": "http://a.test/fine"}}]}
    r = parse_postman(doc)
    assert [e["path"] for e in r["endpoints"]] == ["/fine"]
    assert r["skipped"]["invalid"] == 2


def test_postman_unknown_method_is_skipped():
    doc = {"info": {}, "item": [
        {"name": "a", "request": {"method": "TRACE", "url": "http://a.test/x"}},
        {"name": "b", "request": {"method": "GET", "url": "http://a.test/y"}}]}
    r = parse_postman(doc)
    assert [e["path"] for e in r["endpoints"]] == ["/y"] and r["skipped"]["method"] == 1


def test_postman_deep_folders_do_not_crash():
    node = {"name": "leaf", "request": {"method": "GET", "url": "http://a.test/leaf"}}
    for _ in range(50):
        node = {"name": "f", "item": [node]}
    with pytest.raises(CollectionError):
        parse_postman({"info": {}, "item": [node]})         # too deep: leaf never reached


def test_postman_no_endpoints_is_an_error():
    with pytest.raises(CollectionError):
        parse_postman({"info": {}, "item": []})


def test_too_many_endpoints_is_an_error():
    items = [{"name": "n", "request": {"method": "GET", "url": "http://a.test/p%d" % i}}
             for i in range(MAX_ENDPOINTS + 1)]
    with pytest.raises(CollectionError, match="Too many"):
        parse_postman({"info": {}, "item": items})


# ---------------- HAR ----------------

def har_entry(method, url, mime="application/json", body=None, query=None, status=200):
    req = {"method": method, "url": url, "headers": [{"name": "Cookie", "value": "sid=" + SECRET_TOKEN}],
           "cookies": [{"name": "sid", "value": SECRET_TOKEN}], "queryString": query or []}
    if body is not None:
        req["postData"] = {"mimeType": "application/json", "text": json.dumps(body)}
    return {"request": req, "response": {"status": status, "content": {"mimeType": mime}}}


HAR = {"log": {"version": "1.2", "creator": {"name": "WebInspector"}, "entries": [
    har_entry("GET", "https://shop.example.com/api/users/17?expand=roles&page=2",
              query=[{"name": "expand", "value": "roles"}, {"name": "page", "value": "2"}]),
    har_entry("GET", "https://shop.example.com/api/users/18?expand=orders",
              query=[{"name": "expand", "value": "orders"}, {"name": "sort", "value": "x"}]),
    har_entry("POST", "https://shop.example.com/api/login", body={"email": "a@b.test", "password": "pw-real-1"}),
    har_entry("GET", "https://shop.example.com/static/app.js", mime="application/javascript"),
    har_entry("GET", "https://cdn.example.com/logo.png", mime="image/png"),
    har_entry("GET", "https://shop.example.com/", mime="text/html"),
    har_entry("OPTIONS", "https://shop.example.com/api/login"),
    har_entry("GET", "https://shop.example.com/api/items/3f2b8c1e-aaaa-4bbb-8ccc-123456789abc"),
]}}


def test_har_endpoints_ids_merged_and_static_skipped():
    r = parse_har(HAR)
    keys = [(e["method"], e["path"]) for e in r["endpoints"]]
    assert keys == [("GET", "/api/users/{id}"), ("POST", "/api/login"), ("GET", "/api/items/{id}")]
    users = r["endpoints"][0]
    assert users["params"] == ["expand", "page", "sort"]          # merged from both calls
    assert r["skipped"]["static"] == 3 and r["skipped"]["method"] == 1 and r["skipped"]["duplicate"] == 1
    assert r["source"] == "har" and r["title"] == "WebInspector"


def test_har_cookies_headers_and_secret_body_values_are_dropped():
    dumped = json.dumps(parse_har(HAR))
    assert SECRET_TOKEN not in dumped and "pw-real-1" not in dumped and "Cookie" not in dumped
    login = next(e for e in parse_har(HAR)["endpoints"] if e["path"] == "/api/login")
    assert login["json"]["password"] == "test-value"


def test_har_hosts_most_used_first():
    assert parse_har(HAR)["hosts"][0] == "shop.example.com"


def test_har_without_entries_is_an_error():
    with pytest.raises(CollectionError):
        parse_har({"log": {"entries": "nope"}})


def test_har_bad_entries_are_counted_not_fatal():
    doc = {"log": {"entries": ["x", {"request": {"url": 5}}, har_entry("GET", "http://a.test/ok")]}}
    r = parse_har(doc)
    assert r["endpoint_count"] == 1 and r["skipped"]["invalid"] == 2


def test_har_token_like_value_in_a_normal_key_is_masked():
    entry = har_entry("POST", "http://a.test/x", body={"note": SECRET_TOKEN, "jwt": "eyJhbGciOi.eyJzdWIiOjF9.sig"})
    r = parse_har({"log": {"entries": [entry]}})
    assert r["endpoints"][0]["json"] == {"note": "test-value", "jwt": "test-value"}


# ---------------- parse_any and the API ----------------

OPENAPI = {"openapi": "3.0.0", "info": {"title": "T", "version": "1"},
           "paths": {"/a": {"get": {"summary": "s"}}}}


def test_parse_any_detects_all_three_formats():
    assert parse_any("spec.json", raw(OPENAPI))["endpoint_count"] == 1
    assert parse_any("c.json", raw(POSTMAN))["source"] == "postman"
    assert parse_any("site.har", raw(HAR))["source"] == "har"
    assert parse_any("spec.yaml", b"openapi: 3.0.0\ninfo: {title: t, version: '1'}\npaths:\n  /a:\n    get: {}\n")["endpoint_count"] == 1


def test_parse_any_openapi_in_a_har_named_file_still_works():
    assert parse_any("x.har", raw(OPENAPI))["endpoint_count"] == 1


@pytest.mark.parametrize("name,content", [
    ("a.txt", b"{}"), ("a.json", b"not json"), ("a.json", b"[1,2]"), ("a.json", b"{}"),
    ("a.json", b"\xff\xfe"), ("a.json", b'{"log": {"x": 1}}'),
])
def test_parse_any_rejects_bad_files(name, content):
    with pytest.raises(CollectionError):
        parse_any(name, content)


def test_parse_any_size_cap(monkeypatch):
    monkeypatch.setattr("app.services.collection_import.settings.max_upload_bytes", 50)
    with pytest.raises(CollectionError, match="too large"):
        parse_any("a.json", raw(POSTMAN))


def test_parse_any_deeply_nested_json_is_a_clean_error():
    with pytest.raises(CollectionError):
        parse_any("a.json", b"[" * 100000)


def test_import_endpoint_postman_and_audit_has_no_secrets(temp_audit):
    r = client.post("/targets/import", files={"file": ("c.json", raw(POSTMAN), "application/json")})
    assert r.status_code == 200
    body = r.json()
    assert body["requests_sent"] == 0 and body["endpoint_count"] == 4
    assert SECRET_TOKEN not in r.text and "hunter2-real" not in r.text
    log = temp_audit.read_text()
    assert "api_description_imported" in log and SECRET_TOKEN not in log


def test_import_endpoint_rejects_bad_file(temp_audit):
    r = client.post("/targets/import", files={"file": ("c.txt", b"hello", "text/plain")})
    assert r.status_code == 400
    assert "import_rejected" in temp_audit.read_text()


def test_old_openapi_endpoint_still_works(temp_audit):
    r = client.post("/targets/openapi", files={"file": ("spec.json", raw(OPENAPI), "application/json")})
    assert r.status_code == 200


def test_postman_get_with_a_body_gets_no_json_key():
    doc = {"info": {}, "item": [{"name": "g", "request": {
        "method": "GET", "url": "http://a.test/x",
        "body": {"mode": "raw", "raw": json.dumps({"a": 1})}}}]}
    assert "json" not in parse_postman(doc)["endpoints"][0]


def test_postman_duplicate_request_keeps_one_endpoint_and_merges_params():
    doc = {"info": {}, "item": [
        {"name": "a", "request": {"method": "GET", "url": "http://a.test/x?p=1"}},
        {"name": "b", "request": {"method": "GET", "url": "http://a.test/x?q=2"}}]}
    r = parse_postman(doc)
    assert r["endpoint_count"] == 1 and r["endpoints"][0]["params"] == ["p", "q"]


def test_numeric_and_uuid_and_objectid_segments_become_id():
    doc = {"info": {}, "item": [{"name": "a", "request": {"method": "GET", "url":
        "http://a.test/a/5/b/3f2b8c1e-aaaa-4bbb-8ccc-123456789abc/c/507f1f77bcf86cd799439011/d/v1"}}]}
    assert parse_postman(doc)["endpoints"][0]["path"] == "/a/{id}/b/{id}/c/{id}/d/v1"


def test_postman_nesting_within_the_limit_is_read():
    node = {"name": "leaf", "request": {"method": "GET", "url": "http://a.test/leaf"}}
    for _ in range(8):
        node = {"name": "f", "item": [node]}
    assert parse_postman({"info": {}, "item": [node]})["endpoint_count"] == 1


def test_sanitize_nested_depth_and_long_values_are_bounded():
    deep = {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": 1}}}}}}}}
    doc = {"info": {}, "item": [{"name": "p", "request": {"method": "POST", "url": "http://a.test/x",
        "body": {"mode": "raw", "raw": json.dumps({"n": "hello world " * 50, "deep": deep, "list": list(range(20))})}}}]}
    body = parse_postman(doc)["endpoints"][0]["json"]
    assert len(body["n"]) == 200 and len(body["list"]) == 5
    assert body["deep"]["a"]["b"]["c"]["d"]["e"]["f"] is None    # cut at depth 6


def test_oversized_body_text_is_dropped_not_truncated():
    doc = {"info": {}, "item": [{"name": "p", "request": {"method": "POST", "url": "http://a.test/x",
        "body": {"mode": "raw", "raw": json.dumps({"a": "hello world " * 6000})}}}]}
    assert "json" not in parse_postman(doc)["endpoints"][0]
