import json

import pytest

from app.services.openapi_import import OpenAPIError, parse_openapi
from app.services.schema_builder import build_example, resolve_ref

SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "Demo", "version": "1.0"},
    "paths": {
        "/users": {
            "get": {"parameters": [
                {"name": "limit", "in": "query"},
                {"name": "q", "in": "query"},
                {"name": "id", "in": "path"},
                {"$ref": "#/components/parameters/Page"},
            ]},
            "post": {"requestBody": {"content": {"application/json": {
                "schema": {"$ref": "#/components/schemas/NewUser"}}}}},
        },
        "/users/{id}": {
            "parameters": [{"name": "expand", "in": "query"}],
            "put": {"requestBody": {"content": {"application/xml": {"schema": {}},
                                                "application/json": {"schema": {
                                                    "type": "object",
                                                    "properties": {"name": {"type": "string"}}}}}}},
            "delete": {},
        },
        "/plain": {"get": {"summary": "no params"}, "post": {}},
    },
    "components": {
        "parameters": {"Page": {"name": "page", "in": "query"}},
        "schemas": {
            "NewUser": {
                "type": "object", "required": ["email", "role"],
                "properties": {
                    "nickname": {"type": "string", "maxLength": 3},
                    "email": {"type": "string", "format": "email"},
                    "role": {"type": "string", "enum": ["member", "admin"]},
                    "age": {"type": "integer", "minimum": 18, "maximum": 99},
                    "score": {"type": "number"},
                    "active": {"type": "boolean"},
                    "tags": {"type": "array", "items": {"type": "string"}},
                    "address": {"$ref": "#/components/schemas/Address"},
                    "id": {"type": "integer", "readOnly": True},
                },
            },
            "Address": {"type": "object", "properties": {
                "city": {"type": "string", "example": "Pune"},
                "zip": {"type": "string", "minLength": 6}}},
        },
    },
}


def endpoints(spec=SPEC):
    r = parse_openapi("spec.json", json.dumps(spec).encode())
    return {(e["method"], e["path"]): e for e in r["endpoints"]}


def test_body_is_built_with_the_right_types_and_enums():
    body = endpoints()[("POST", "/users")]["json"]
    assert body["email"] == "test@example.test"
    assert body["role"] == "member"                      # first enum value
    assert body["age"] == 18 and isinstance(body["age"], int)
    assert isinstance(body["score"], float) and body["active"] is False
    assert body["tags"] == ["test"]
    assert body["nickname"] == "tes"                      # maxLength respected
    assert body["address"] == {"city": "Pune", "zip": "testte"}   # $ref, example, minLength
    assert "id" not in body                               # readOnly is never sent


def test_required_fields_come_first():
    assert list(endpoints()[("POST", "/users")]["json"])[:2] == ["email", "role"]


def test_query_parameters_include_path_level_and_ref_but_not_path_params():
    e = endpoints()
    assert e[("GET", "/users")]["params"] == ["limit", "q", "page"]
    assert e[("PUT", "/users/{id}")]["params"] == ["expand"]


def test_json_media_type_is_picked_when_xml_comes_first():
    assert endpoints()[("PUT", "/users/{id}")]["json"] == {"name": "test"}


def test_plain_endpoints_keep_exactly_their_old_keys():
    e = endpoints()
    assert set(e[("GET", "/plain")]) == {"method", "path", "summary"}
    assert set(e[("POST", "/plain")]) == {"method", "path", "summary"}
    # a path-level query parameter applies to every method of that path
    assert set(e[("DELETE", "/users/{id}")]) == {"method", "path", "summary", "params"}
    assert "json" not in e[("DELETE", "/users/{id}")]


def test_swagger2_body_parameter():
    spec = {"swagger": "2.0", "paths": {"/items": {"post": {"parameters": [
        {"in": "body", "name": "b", "schema": {"$ref": "#/definitions/Item"}}]}}},
        "definitions": {"Item": {"type": "object", "properties": {"n": {"type": "integer"}}}}}
    assert endpoints(spec)[("POST", "/items")]["json"] == {"n": 1}


def test_all_of_merges_and_one_of_takes_the_first():
    s = {"allOf": [{"type": "object", "properties": {"a": {"type": "integer"}}},
                   {"type": "object", "properties": {"b": {"type": "string"}}}]}
    assert build_example(s, {}) == {"a": 1, "b": "test"}
    assert build_example({"oneOf": [{"type": "boolean"}, {"type": "string"}]}, {}) is False


def test_cyclic_reference_stops_instead_of_looping():
    spec = {"components": {"schemas": {"Node": {"type": "object", "properties": {
        "next": {"$ref": "#/components/schemas/Node"}, "v": {"type": "integer"}}}}}}
    out = build_example({"$ref": "#/components/schemas/Node"}, spec)
    assert out["v"] == 1                                   # finished, did not hang


def test_external_and_broken_references_are_ignored():
    for ref in ["http://evil.example/schema.json", "file:///etc/passwd",
                "other.yaml#/X", "#/nope/missing", "", None, 5]:
        assert resolve_ref(ref, SPEC) is None
        assert build_example({"$ref": ref}, SPEC) is None


def test_hostile_schema_is_bounded():
    deep = {"type": "string"}
    for _ in range(200):
        deep = {"type": "array", "items": deep}
    build_example(deep, {})                                  # must simply return
    wide = {"type": "object", "properties": {"p%d" % i: {"type": "string"} for i in range(500)}}
    assert len(build_example(wide, {})) <= 25
    big = {"type": "array", "minItems": 10**9, "items": {"type": "string"}}
    assert len(build_example(big, {})) <= 3
    long_min = {"type": "string", "minLength": 10**9}
    assert len(build_example(long_min, {})) <= 1000


def test_huge_built_body_is_left_out():
    props = {"f%d" % i: {"type": "string", "minLength": 900} for i in range(25)}
    spec = {"openapi": "3.0.0", "paths": {"/x": {"post": {"requestBody": {"content": {
        "application/json": {"schema": {"type": "object", "properties": props}}}}}}}}
    assert "json" not in endpoints(spec)[("POST", "/x")]


def test_bad_schema_never_breaks_the_import():
    spec = {"openapi": "3.0.0", "paths": {"/x": {"post": {"requestBody": {"content": {
        "application/json": {"schema": "not-a-schema"}}}}, "get": {"parameters": "nope"}}}}
    e = endpoints(spec)
    assert ("POST", "/x") in e and "json" not in e[("POST", "/x")]


def test_number_edge_cases():
    assert build_example({"type": "integer", "minimum": 5, "maximum": 3}, {}) == 3
    assert build_example({"type": "integer", "exclusiveMinimum": 10}, {}) == 11
    assert build_example({"type": ["null", "string"]}, {}) == "test"
    assert build_example({"properties": {"a": {}}}, {}) == {"a": "test"}
