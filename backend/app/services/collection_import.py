"""Import endpoints from a Postman collection or a browser HAR file.

Both files come from outside, so they are treated as untrusted:

  * size cap (settings.max_upload_bytes), JSON only, no code is ever run
    (Postman pre-request and test scripts are ignored, never executed)
  * headers, cookies, auth blocks and variables are NEVER read, so a saved
    login or API key in the file cannot reach the scan or the database
  * only paths, query parameter NAMES and a cleaned JSON body are kept
  * JSON body values for keys like password or token, and anything that looks
    like a token, are replaced with a plain test value
  * nothing is requested here: an import sends 0 requests

The result has the same shape as the OpenAPI import, so the scan can use it
the same way: {"method", "path", "summary", optional "params", optional "json"}.
"""
import json
import re
from urllib.parse import unquote, urlsplit

from app.core.settings import settings
from app.services.openapi_import import OpenAPIError, parse_openapi

HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
MAX_ENDPOINTS = 1000
MAX_ENTRIES = 5000            # HAR entries looked at
MAX_FOLDER_DEPTH = 10
MAX_QUERY_PARAMS = 10
MAX_BODY_JSON_CHARS = 4000
MAX_HOSTS = 10
TEST_VALUE = "test-value"

SENSITIVE_KEY = re.compile(
    r"pass|secret|token|api[_-]?key|auth|cookie|session|credential|ssn|card|cvv|private",
    re.IGNORECASE)
TOKEN_LIKE = re.compile(r"^(eyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*|Bearer\s+\S+|[A-Za-z0-9+/_=-]{40,})$")
STATIC_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff",
              ".woff2", ".ttf", ".map", ".webp", ".mp4", ".mp3", ".pdf", ".html")
STATIC_MIME = ("image/", "font/", "text/css", "javascript", "text/html", "video/", "audio/")
ID_SEGMENT = re.compile(
    r"^(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|[0-9a-fA-F]{24})$")
VARIABLE = re.compile(r"^\{\{\s*([\w.-]{1,40})\s*\}\}$")
PARAM_NAME = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,40}$")
CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class CollectionError(OpenAPIError):
    """The uploaded collection or HAR file is not acceptable."""


# ---------------------------------------------------------------- helpers

def _segment(seg):
    """One path segment: variables and ids become {name} / {id}."""
    seg = unquote(seg)
    m = VARIABLE.match(seg)
    if m:
        return "{" + re.sub(r"[^\w]", "_", m.group(1)) + "}"
    if seg.startswith(":") and len(seg) > 1:                 # Postman :id style
        return "{" + re.sub(r"[^\w]", "_", seg[1:])[:40] + "}"
    if ID_SEGMENT.match(seg):
        return "{id}"
    return seg


def _clean_path(parts):
    """List of raw segments -> '/a/{id}/b', or None if the path is not usable."""
    out = []
    for seg in parts:
        if seg in ("", "."):
            continue
        if seg == ".." or CONTROL.search(seg):
            return None
        out.append(_segment(seg))
    path = "/" + "/".join(out)
    if len(path) > 300 or "{{" in path or "}}" in path:
        return None
    return path


def _host_of(netloc):
    try:
        return urlsplit("//" + netloc).hostname or ""
    except ValueError:
        return ""


def _query_names(names):
    out = []
    for n in names:
        n = str(n)
        if PARAM_NAME.match(n) and n not in out:
            out.append(n)
        if len(out) >= MAX_QUERY_PARAMS:
            break
    return out


def _sanitize(value, depth=0):
    if depth > 6:
        return None
    if isinstance(value, dict):
        out = {}
        for k, v in list(value.items())[:30]:
            k = str(k)[:60]
            if SENSITIVE_KEY.search(k) and not isinstance(v, (dict, list)):
                out[k] = TEST_VALUE
            else:
                out[k] = _sanitize(v, depth + 1)
        return out
    if isinstance(value, list):
        return [_sanitize(v, depth + 1) for v in value[:5]]
    if isinstance(value, str):
        return TEST_VALUE if TOKEN_LIKE.match(value.strip()) else value[:200]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return None


def _json_body(text):
    """A cleaned JSON object from body text, or None."""
    if not isinstance(text, str) or not text.strip() or len(text) > 50000:
        return None
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    clean = _sanitize(data)
    if not clean or len(json.dumps(clean)) > MAX_BODY_JSON_CHARS:
        return None
    return clean


class _Collector:
    def __init__(self):
        self.endpoints, self.seen = [], {}
        self.hosts = {}
        self.skipped = {"duplicate": 0, "static": 0, "invalid": 0, "method": 0}

    def add(self, method, path, summary, params, body, host=""):
        if host:
            self.hosts[host] = self.hosts.get(host, 0) + 1
        method = str(method or "").upper()
        if method not in HTTP_METHODS:
            self.skipped["method"] += 1
            return
        if path is None:
            self.skipped["invalid"] += 1
            return
        key = (method, path)
        if key in self.seen:                       # merge extras into the first copy
            entry = self.seen[key]
            for p in params:
                if p not in entry.get("params", []) and len(entry.get("params", [])) < MAX_QUERY_PARAMS:
                    entry.setdefault("params", []).append(p)
            if body and "json" not in entry:
                entry["json"] = body
            self.skipped["duplicate"] += 1
            return
        if len(self.endpoints) >= MAX_ENDPOINTS:
            raise CollectionError("Too many endpoints")
        entry = {"method": method, "path": path, "summary": str(summary or "")[:200]}
        if params:
            entry["params"] = list(params)
        if body and method in ("POST", "PUT", "PATCH"):
            entry["json"] = body
        self.seen[key] = entry
        self.endpoints.append(entry)

    def result(self, source, title):
        if not self.endpoints:
            raise CollectionError("No endpoints found in the file")
        hosts = [h for h, _ in sorted(self.hosts.items(), key=lambda kv: -kv[1])][:MAX_HOSTS]
        return {"title": str(title or "")[:200], "version": "", "source": source,
                "endpoint_count": len(self.endpoints), "endpoints": self.endpoints,
                "hosts": hosts, "skipped": self.skipped}


# ---------------------------------------------------------------- Postman

def _postman_url(url):
    """(path or None, query names, host)"""
    if isinstance(url, dict):
        path_list = url.get("path")
        names = [q.get("key", "") for q in url.get("query") or []
                 if isinstance(q, dict) and not q.get("disabled")]
        host = url.get("host")
        host = ".".join(map(str, host)) if isinstance(host, list) else str(host or "")
        if isinstance(path_list, list):
            parts = [p.get("value", "") if isinstance(p, dict) else str(p) for p in path_list]
            return _clean_path(parts), _query_names(names), _host_of(host) if "{{" not in host else ""
        url = str(url.get("raw", ""))
    if not isinstance(url, str):
        return None, [], ""
    raw = url.strip()
    host = ""
    if "://" in raw:
        parts = urlsplit(raw)
        host, raw = parts.hostname or "", parts.path + ("?" + parts.query if parts.query else "")
    elif not raw.startswith("/"):
        lead = raw.split("/", 1)
        if VARIABLE.match(lead[0]) or "." in lead[0] or ":" in lead[0]:   # {{baseUrl}}/x or host/x
            host = "" if VARIABLE.match(lead[0]) else _host_of(lead[0])
            raw = "/" + lead[1] if len(lead) > 1 else "/"
    path_part, _, query = raw.partition("?")
    names = [q.split("=", 1)[0] for q in query.split("&") if q]
    return _clean_path(path_part.split("/")), _query_names(names), host


def _postman_body(request):
    body = request.get("body")
    if not isinstance(body, dict) or body.get("mode") != "raw":
        return None
    return _json_body(body.get("raw"))


def _walk_postman(items, col, depth=0):
    if depth > MAX_FOLDER_DEPTH or not isinstance(items, list):
        return
    for item in items:
        if not isinstance(item, dict):
            continue
        if isinstance(item.get("item"), list):
            _walk_postman(item["item"], col, depth + 1)
        req = item.get("request")
        if not isinstance(req, dict):
            continue                                 # a string request is the old, short form
        path, params, host = _postman_url(req.get("url"))
        col.add(req.get("method", "GET"), path, item.get("name"), params,
                _postman_body(req), host)


def parse_postman(doc):
    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    col = _Collector()
    _walk_postman(doc.get("item"), col)
    return col.result("postman", info.get("name"))


# ---------------------------------------------------------------- HAR

def _har_is_static(path, response):
    if path.lower().endswith(STATIC_EXT):
        return True
    mime = ""
    if isinstance(response, dict) and isinstance(response.get("content"), dict):
        mime = str(response["content"].get("mimeType", "")).lower()
    return any(s in mime for s in STATIC_MIME)


def parse_har(doc):
    entries = doc["log"].get("entries")
    if not isinstance(entries, list):
        raise CollectionError("HAR file has no entries")
    col = _Collector()
    for entry in entries[:MAX_ENTRIES]:
        req = entry.get("request") if isinstance(entry, dict) else None
        if not isinstance(req, dict) or not isinstance(req.get("url"), str):
            col.skipped["invalid"] += 1
            continue
        try:
            parts = urlsplit(req["url"])
            host = parts.hostname or ""
        except ValueError:
            col.skipped["invalid"] += 1
            continue
        if str(req.get("method", "")).upper() == "OPTIONS":
            col.skipped["method"] += 1               # browser preflight, not a real endpoint
            continue
        path = _clean_path(parts.path.split("/"))
        if path is not None and _har_is_static(path, entry.get("response")):
            col.skipped["static"] += 1
            continue
        names = [q.get("name", "") for q in req.get("queryString") or [] if isinstance(q, dict)]
        body = None
        post = req.get("postData")
        if isinstance(post, dict) and "json" in str(post.get("mimeType", "")).lower():
            body = _json_body(post.get("text"))
        col.add(req.get("method"), path, "", _query_names(names), body, host)
    creator = doc["log"].get("creator")
    return col.result("har", creator.get("name") if isinstance(creator, dict) else "HAR file")


# ---------------------------------------------------------------- entry point

def _decode(filename, content):
    name = (filename or "").lower()
    if not name.endswith((".json", ".har", ".yaml", ".yml")):
        raise CollectionError("Only .json, .har, .yaml and .yml files are allowed")
    if len(content) > settings.max_upload_bytes:
        raise CollectionError("File is too large")
    return name


def parse_any(filename, content):
    """Detect an OpenAPI document, a Postman collection or a HAR file and parse it."""
    name = _decode(filename, content)
    if name.endswith((".yaml", ".yml")):
        return parse_openapi(filename, content)           # only OpenAPI comes as YAML
    try:
        doc = json.loads(content.decode("utf-8"))
    except UnicodeDecodeError:
        raise CollectionError("File is not valid UTF-8 text")
    except (ValueError, RecursionError):
        raise CollectionError("File is not valid JSON")
    if not isinstance(doc, dict):
        raise CollectionError("File is not a recognised API description")
    if "openapi" in doc or "swagger" in doc:
        return parse_openapi(name if name.endswith(".json") else "spec.json", content)
    if isinstance(doc.get("log"), dict):
        return parse_har(doc)
    if isinstance(doc.get("item"), list):
        return parse_postman(doc)
    raise CollectionError("File is not an OpenAPI document, Postman collection or HAR file")
