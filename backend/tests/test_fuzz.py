"""Random input must be refused cleanly, never crash the parser or pass the URL check."""
import random

import pytest

from app.core.url_validation import TargetError, clean_target_url
from app.services.openapi_import import OpenAPIError, parse_openapi

PIECES = ["http://", "file://", "127.0.0.1", "169.254.169.254", "[::1]", "a@b", ":", "99999",
          "/", "..", "%00", " ", "\x00", "{", "}", "[", "]", "openapi", "paths", "$ref",
          "&a ", "*a", "!!python/object", "null", "-1", "é", "\n", '"', ",", "."]


def _junk(rng):
    return "".join(rng.choice(PIECES) for _ in range(rng.randint(0, 25)))


def test_url_check_only_fails_cleanly():
    rng = random.Random(1)
    for _ in range(3000):
        text = _junk(rng)
        try:
            target = clean_target_url(text)
        except TargetError:
            continue
        assert target["url"].startswith(("http://", "https://")), repr(text)


@pytest.mark.parametrize("name", ["spec.json", "spec.yaml"])
def test_openapi_parser_only_fails_cleanly(name):
    rng = random.Random(2)
    for _ in range(1500):
        text = _junk(rng)
        if rng.random() < 0.5:
            text = '{"openapi": "3.0.0", "paths": {"/x": {"get": ' + text + "}}}"
        try:
            parse_openapi(name, text.encode("utf-8"))
        except OpenAPIError:
            pass
