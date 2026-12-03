"""MCP auth provider registry.

Populated by plugins via :meth:`PluginContext.register_mcp_auth_provider`; an HTTP MCP server
whose config says ``auth: <name>`` is authenticated by the provider registered as ``<name>``.
``oauth`` is built in and cannot be shadowed. A configured name nobody registered fails that
server's connection with an error naming the missing provider.
"""

from __future__ import annotations

import logging
from typing import Optional

from agent.provider_registry import ProviderRegistry, lower_key
from tools.mcp.auth_provider import MCPAuthProvider

logger = logging.getLogger(__name__)

BUILTIN_AUTH_TYPES = frozenset({"oauth"})


def _warn_builtin_collision(key: str) -> None:
    logger.warning("MCP auth provider '%s' shadows a built-in auth type; registration ignored.", key)


_registry: ProviderRegistry[MCPAuthProvider] = ProviderRegistry(
    label="MCP auth", provider_cls=MCPAuthProvider, logger=logger, normalize=lower_key,
    builtin_names=BUILTIN_AUTH_TYPES, on_builtin_collision=_warn_builtin_collision,
)
_registry.export(globals())


def resolve(auth_type: str) -> Optional[MCPAuthProvider]:
    """The provider for a configured ``auth:`` value, discovering plugins first (idempotent):
    ``hermes mcp test`` and other CLI paths may reach MCP before anything imported the tool
    schemas, whose import is what normally runs discovery."""
    if not auth_type or lower_key(auth_type) in BUILTIN_AUTH_TYPES:
        return None
    provider = get_provider(auth_type)  # noqa: F821 -- bound by _registry.export
    if provider is None:
        from hermes_cli.plugins import discover_plugins
        discover_plugins()
        provider = get_provider(auth_type)  # noqa: F821
    return provider
