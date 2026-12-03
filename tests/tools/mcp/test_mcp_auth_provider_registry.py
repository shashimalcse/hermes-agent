"""Plugin MCP auth providers: ``auth: <name>`` resolves to a registered MCPAuthProvider, whose
``build_auth`` supplies the httpx.Auth for that server."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from tools.mcp import auth_registry
from tools.mcp.auth_provider import MCPAuthProvider
from tools.mcp.server_run import MCPServerRunMixin
from tools.mcp.transport import MCPServerTransportMixin


class Signer(MCPAuthProvider):
    def __init__(self, name="signer", preflight_skip=True):
        self._name, self._skip, self.built = name, preflight_skip, []

    @property
    def name(self):
        return self._name

    @property
    def skip_content_type_preflight(self):
        return self._skip

    def build_auth(self, server_name, config, httpx_module):
        self.built.append((server_name, dict(config), httpx_module))
        return f"auth-for-{server_name}"


@pytest.fixture(autouse=True)
def clean_registry(monkeypatch):
    auth_registry._reset_for_tests()
    monkeypatch.setattr("hermes_cli.plugins.discover_plugins", lambda force=False: None)
    yield
    auth_registry._reset_for_tests()


class _Server(MCPServerTransportMixin, MCPServerRunMixin):
    def __init__(self, auth_type):  # only what the auth paths read
        self.name, self._auth_type = "notes", auth_type


def _server(auth_type):
    return _Server(auth_type)


def test_auth_type_resolves_to_the_registered_provider():
    provider = Signer()
    auth_registry.register_provider(provider)
    assert auth_registry.resolve("Signer ") is provider
    assert auth_registry.resolve("") is None and auth_registry.resolve("oauth") is None


def test_oauth_cannot_be_shadowed():
    auth_registry.register_provider(Signer(name="oauth"))
    assert auth_registry.get_provider("oauth") is None


def test_build_auth_gets_the_server_config_and_the_sdk_httpx(monkeypatch):
    provider = Signer()
    auth_registry.register_provider(provider)
    sentinel = object()
    monkeypatch.setattr("tools.mcp.client.sdk_httpx", lambda: sentinel)
    config = {"url": "https://notes.example/mcp", "auth": "signer"}
    auth = _server("signer")._build_oauth_auth(config["url"], config)
    assert auth == "auth-for-notes"
    assert provider.built == [("notes", config, sentinel)]


def test_unregistered_auth_type_fails_that_server_with_a_hint():
    with pytest.raises(ValueError, match="plugin installed and enabled"):
        _server("nobody")._build_oauth_auth("https://x/mcp", {"auth": "nobody"})


@pytest.mark.parametrize("auth_type,registered,skip", [
    ("", None, False),
    ("oauth", None, True),
    ("signer", Signer(), True),
    ("signer", Signer(preflight_skip=False), False),
    ("nobody", None, False),
])
def test_content_type_preflight_skip(auth_type, registered, skip):
    if registered is not None:
        auth_registry.register_provider(registered)
    assert _server(auth_type)._skips_preflight_for_auth() is skip


@pytest.mark.parametrize("auth_type,shared", [("", True), ("oauth", False), ("signer", False)])
def test_connections_with_any_auth_are_never_adopted_across_profiles(auth_type, shared):
    """Two profiles with the same URL and `auth: signer` hold different credentials (here: different
    agent identities), so one must not borrow the other's live, already-authenticated connection."""
    from tools.mcp.registration import _same_server_route
    config = {"url": "https://notes.example/mcp", **({"auth": auth_type} if auth_type else {})}
    owner = SimpleNamespace(_config=dict(config), _resolved_identity="digest")
    assert _same_server_route(owner, dict(config)) is True  # within one profile: its own connection
    assert _same_server_route(owner, dict(config), cross_profile=True, resolved_identity="digest") is shared
