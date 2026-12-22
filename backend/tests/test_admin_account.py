import pytest

from app.api.scans import _user_accounts
from app.services.auth_providers import AuthError

URL = "https://example.test/api/admin/users"


def test_admin_account_is_created_and_sends_its_own_token():
    accounts = _user_accounts({
        "user_a": {"type": "bearer", "token": "token-user-a-123"},
        "admin": {"type": "bearer", "token": "token-admin-456"},
    })
    assert set(accounts) == {"user_a", "admin"}
    assert accounts["admin"].apply({}, URL)["Authorization"] == "Bearer token-admin-456"
    assert accounts["user_a"].apply({}, URL)["Authorization"] == "Bearer token-user-a-123"


def test_no_admin_account_without_a_spec():
    accounts = _user_accounts({"user_a": {"type": "bearer", "token": "token-user-a-123"}})
    assert "admin" not in accounts


def test_admin_secret_is_hidden_in_repr():
    accounts = _user_accounts({"admin": {"type": "bearer", "token": "token-admin-456"}})
    assert "token-admin-456" not in repr(accounts["admin"])
