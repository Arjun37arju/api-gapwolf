import json

import yaml

from app.core.settings import settings
from app.services.schema_builder import build_example, resolve_ref


class OpenAPIError(ValueError):
    """Raised when an uploaded API description is not acceptable."""


ALLOWED_EXTENSIONS = (".json", ".yaml", ".yml")
HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
MAX_ENDPOINTS = 1000
MAX_BODY_JSON_CHARS = 4000   # a built body bigger than this is left out
MAX_QUERY_PARAMS = 10


def _check_and_decode(filename, content):
    name = (filename or "").lower()
    if not name.endswith(ALLOWED_EXTENSIONS):
        raise OpenAPIError("Only .json, .yaml and .yml files are allowed")
    if len(content) > settings.max_upload_bytes:
        raise OpenAPIError("File is too large")
    try:
        return name, content.decode("utf-8")
    except UnicodeDecodeError:
        raise OpenAPIError("File is not valid UTF-8 text")


def _parse_json(text):
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        raise OpenAPIError("File is not valid JSON")


def _parse_yaml(text):
    try:
        for token in yaml.scan(text, Loader=yaml.SafeLoader):
            if isinstance(token, yaml.AliasToken):
                raise OpenAPIError("YAML aliases are not allowed")
        return yaml.safe_load(text)
    except OpenAPIError:
        raise
    except (yaml.YAMLError, RecursionError):
        raise OpenAPIError("File is not valid or safe YAML")


def _parameters(item, op, doc):
    """Path-level and operation-level parameters, local $refs resolved."""
    out = []
    for source in (item.get("parameters"), op.get("parameters")):
        for p in source if isinstance(source, list) else []:
            if isinstance(p, dict) and "$ref" in p:
                p = resolve_ref(p["$ref"], doc)
            if isinstance(p, dict):
                out.append(p)
    return out


def _query_params(item, op, doc):
    names = []
    for p in _parameters(item, op, doc):
        name = p.get("name")
        if p.get("in") == "query" and isinstance(name, str) and name not in names:
            names.append(name[:60])
    return names[:MAX_QUERY_PARAMS]


def _example_body(op, item, doc):
    """A valid JSON body built from the request schema (OpenAPI 3 or Swagger 2).
    Returns None when there is no JSON body or it cannot be built safely."""
    try:
        schema = None
        request_body = op.get("requestBody")
        if isinstance(request_body, dict) and "$ref" in request_body:
            request_body = resolve_ref(request_body["$ref"], doc)
        if isinstance(request_body, dict):
            content = request_body.get("content")
            for media, detail in (content.items() if isinstance(content, dict) else []):
                if "json" in str(media).lower() and isinstance(detail, dict):
                    schema = detail.get("schema")
                    break
        else:
            for p in _parameters(item, op, doc):
                if p.get("in") == "body":
                    schema = p.get("schema")
                    break
        body = build_example(schema, doc) if schema is not None else None
        if not isinstance(body, dict) or not body:
            return None
        if len(json.dumps(body)) > MAX_BODY_JSON_CHARS:
            return None
        return body
    except (TypeError, ValueError, RecursionError):
        return None


def parse_openapi(filename, content):
    name, text = _check_and_decode(filename, content)
    doc = _parse_json(text) if name.endswith(".json") else _parse_yaml(text)

    if not isinstance(doc, dict) or not ("openapi" in doc or "swagger" in doc):
        raise OpenAPIError("File is not an OpenAPI / Swagger document")
    paths = doc.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise OpenAPIError("No paths found in the document")

    endpoints = []
    for path, item in paths.items():
        if not isinstance(path, str) or not path.startswith("/"):
            raise OpenAPIError("A path in the document is invalid")
        if not isinstance(item, dict):
            continue
        for method in HTTP_METHODS:
            op = item.get(method)
            if isinstance(op, dict):
                entry = {
                    "method": method.upper(),
                    "path": path[:300],
                    "summary": str(op.get("summary", ""))[:200],
                }
                # Schema-aware extras. Only added when there is something to add,
                # so a plain endpoint keeps its old three keys.
                params = _query_params(item, op, doc)
                if params:
                    entry["params"] = params
                if method in ("post", "put", "patch"):
                    body = _example_body(op, item, doc)
                    if body:
                        entry["json"] = body
                endpoints.append(entry)
                if len(endpoints) > MAX_ENDPOINTS:
                    raise OpenAPIError("Too many endpoints")
    if not endpoints:
        raise OpenAPIError("No endpoints found in the document")

    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    return {
        "title": str(info.get("title", ""))[:200],
        "version": str(info.get("version", ""))[:50],
        "endpoint_count": len(endpoints),
        "endpoints": endpoints,
    }
