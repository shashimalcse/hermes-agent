"""MCP auth provider ABC: how an HTTP MCP server's requests are authenticated when its config
says ``auth: <name>`` and ``<name>`` is not the built-in ``oauth``.

Plugins register one through :meth:`PluginContext.register_mcp_auth_provider`. For each server
using it, :meth:`MCPAuthProvider.build_auth` returns the ``httpx.Auth`` the MCP SDK's client sends
every request through (Streamable HTTP and SSE): the same ``auth=`` slot OAuth uses, so a provider
can sign requests, answer challenges and resend. It must be built from ``httpx_module``, the httpx
the installed MCP SDK uses (``httpx2`` on mcp 2.x), or the SDK rejects it at the transport layer.
"""

from __future__ import annotations

import abc
from typing import Any, Mapping

from agent.provider_base import ProviderBase


class MCPAuthProvider(ProviderBase):
    """An ``auth:`` mode for HTTP MCP servers, matched by :attr:`name`."""

    @abc.abstractmethod
    def build_auth(self, server_name: str, config: Mapping[str, Any], httpx_module: Any) -> Any:
        """Return an ``httpx_module.Auth`` for the server named ``server_name`` whose
        ``mcp_servers`` entry is ``config``. Raise to fail this server's connection (the error is
        reported for that server only)."""

    @property
    def skip_content_type_preflight(self) -> bool:
        """True when an unauthenticated request cannot tell an MCP endpoint from a web page (it
        gets a 401), so the unauthenticated content-type preflight must be skipped, as for OAuth."""
        return True
