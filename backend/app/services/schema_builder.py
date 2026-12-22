"""Build a valid example value from an OpenAPI / JSON Schema.

Used to give the checks request bodies that the API accepts, so fewer checks
end as Skipped ("body rejected"). Pure and local: it never sends a request,
never follows an external $ref and has hard limits on depth and size, because
the spec file is untrusted.
"""

MAX_DEPTH = 6
MAX_PROPERTIES = 25
MAX_ARRAY_ITEMS = 3

FORMATS = {
    "email": "test@example.test",
    "uuid": "00000000-0000-4000-8000-000000000000",
    "date": "2026-01-01",
    "date-time": "2026-01-01T00:00:00Z",
    "uri": "https://example.test/",
    "url": "https://example.test/",
    "hostname": "example.test",
    "ipv4": "192.0.2.1",
    "ipv6": "2001:db8::1",
    "password": "Test-pass-123",
    "byte": "dGVzdA==",
}


def resolve_ref(ref, spec):
    """Local references only ('#/components/schemas/X'). None for anything else."""
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return None
    node = spec
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node if isinstance(node, dict) else None


def _string(schema):
    fmt = str(schema.get("format", ""))
    value = FORMATS.get(fmt, "test")
    min_len = schema.get("minLength")
    max_len = schema.get("maxLength")
    if isinstance(min_len, int) and min_len > 0 and fmt not in FORMATS:
        value = (value * (min_len // len(value) + 1))[:min(min_len, 1000)]
    if isinstance(max_len, int) and max_len >= 0:
        value = value[:max_len]
    return value


def _number(schema, integer):
    low = schema.get("minimum")
    high = schema.get("maximum")
    value = 1 if integer else 1.5
    if isinstance(low, (int, float)) and not isinstance(low, bool):
        value = low
        if schema.get("exclusiveMinimum") is True:
            value = low + 1
    elif isinstance(schema.get("exclusiveMinimum"), (int, float)) \
            and not isinstance(schema.get("exclusiveMinimum"), bool):
        value = schema["exclusiveMinimum"] + 1
    if isinstance(high, (int, float)) and not isinstance(high, bool) and value > high:
        value = high
    return int(value) if integer else float(value)


def build_example(schema, spec, depth=0):
    """A valid example for `schema`, or None when it cannot be built safely."""
    if not isinstance(schema, dict) or depth > MAX_DEPTH:
        return None
    if "$ref" in schema:
        return build_example(resolve_ref(schema["$ref"], spec), spec, depth + 1)

    for key in ("enum",):
        values = schema.get(key)
        if isinstance(values, list) and values:
            return values[0]
    for key in ("example", "default", "const"):
        if key in schema and schema[key] is not None:
            return schema[key]

    if isinstance(schema.get("allOf"), list):
        merged = {}
        for part in schema["allOf"]:
            built = build_example(part, spec, depth + 1)
            if isinstance(built, dict):
                merged.update(built)
        if merged:
            return merged
    for key in ("oneOf", "anyOf"):
        options = schema.get(key)
        if isinstance(options, list) and options:
            return build_example(options[0], spec, depth + 1)

    kind = schema.get("type")
    if isinstance(kind, list):
        kind = next((k for k in kind if k != "null"), None)
    if kind is None:
        kind = ("object" if "properties" in schema
                else "array" if "items" in schema else "string")

    if kind == "string":
        return _string(schema)
    if kind == "integer":
        return _number(schema, True)
    if kind == "number":
        return _number(schema, False)
    if kind == "boolean":
        return False
    if kind == "array":
        item = build_example(schema.get("items"), spec, depth + 1)
        if item is None:
            return []
        count = schema.get("minItems")
        count = min(max(count if isinstance(count, int) else 1, 1), MAX_ARRAY_ITEMS)
        return [item for _ in range(count)]
    if kind == "object":
        props = schema.get("properties")
        if not isinstance(props, dict):
            return {}
        required = [r for r in (schema.get("required") or []) if isinstance(r, str)]
        names = [n for n in required if n in props]
        names += [n for n in props if n not in names]
        out = {}
        for name in names[:MAX_PROPERTIES]:
            sub = props[name]
            if isinstance(sub, dict) and sub.get("readOnly") is True:
                continue
            built = build_example(sub, spec, depth + 1)
            if built is not None:
                out[str(name)[:80]] = built
        return out
    return None
