"""AAuth for MCP over HTTP, through a local signing daemon (``auth: aauth``).

AAuth (draft-hardt-oauth-aauth-protocol) gives the agent its own identity: every
HTTP request is signed (RFC 9421 HTTP Message Signatures) by a key bound to an
agent token. Hermes never holds that key. A local daemon (aauthd) does, and this
``httpx.Auth`` asks it to sign each request the MCP SDK sends:

* before every request (``initialize``, tool calls, the GET event stream, the
  closing DELETE, each redirect hop), POST ``{method, url, headers, body}`` to
  ``<daemon>/v1/sign`` and add the returned ``Content-Digest``,
  ``Signature-Input``, ``Signature`` and ``Signature-Key`` headers;
* on a 401 (``AAuth-Requirement`` / ``Signature-Error``), POST the challenge to
  ``<daemon>/v1/challenge``; if it answers ``retry``, sign again and resend once.

Config (``mcp_servers.<name>``)::

    url: https://notes.example/mcp
    auth: aauth
    aauth:
      socket: ~/.hermes/aauth/aauthd.sock # the daemon's unix socket (hermes-aauthd)
      # or url: http://127.0.0.1:8098     # a TCP daemon; default when no socket; or AAUTHD_URL
      token_file: ~/.hermes/aauth/api-token  # default ~/.aauthd/api-token; or AAUTHD_TOKEN / aauth.token
"""

from __future__ import annotations

import base64
import logging
import os

from tools.mcp.common import _core

logger = logging.getLogger(__name__)

_DEFAULT_DAEMON = "http://127.0.0.1:8098"
_DEFAULT_TOKEN_FILE = "~/.aauthd/api-token"
# Headers the daemon computes; stale copies are dropped before (re)signing.
_SIGNATURE_HEADERS = ("signature", "signature-input", "signature-key", "content-digest")


class AAuthError(RuntimeError):
    """The daemon refused to sign, or an AAuth challenge cannot be met."""


def _daemon_settings(config: dict) -> tuple[str, str | None, str]:
    """(base URL, unix socket path or None, API token)."""
    opts = config.get("aauth") or {}
    sock = os.path.expanduser(opts["socket"]) if opts.get("socket") else None
    if sock:
        url = "http://aauthd"  # the host is not used over a unix socket
    else:
        url = (opts.get("url") or os.environ.get("AAUTHD_URL") or _DEFAULT_DAEMON).rstrip("/")
    token = opts.get("token") or os.environ.get("AAUTHD_TOKEN")
    if not token:
        path = os.path.expanduser(opts.get("token_file") or _DEFAULT_TOKEN_FILE)
        try:
            with open(path, encoding="utf-8") as fh:
                token = fh.read().strip()
        except OSError as exc:
            raise AAuthError(f"aauthd API token not found at {path} (is aauthd running?): {exc}") from exc
    return url, sock, token


def build_aauth_auth(server_name: str, config: dict):
    """An ``httpx.Auth`` (from the SDK's own httpx module) that signs via aauthd."""
    httpx = _core.sdk_httpx()
    if httpx is None:
        raise ImportError("auth: aauth needs the MCP SDK's httpx module")
    daemon_url, daemon_socket, api_token = _daemon_settings(config)

    class AAuthDaemonAuth(httpx.Auth):
        requires_request_body = True  # the signature covers Content-Digest of the exact body

        def __init__(self) -> None:
            self._daemon = None

        def _client(self):
            # A separate client: never route daemon calls through the MCP client (or a proxy).
            if self._daemon is None:
                transport = httpx.AsyncHTTPTransport(uds=daemon_socket) if daemon_socket else None
                self._daemon = httpx.AsyncClient(timeout=10.0, trust_env=False, transport=transport)
            return self._daemon

        async def _call(self, path: str, payload: dict) -> dict:
            resp = await self._client().post(
                daemon_url + path, json=payload, headers={"X-Aauthd-Token": api_token})
            data = resp.json()
            if resp.status_code != 200:
                raise AAuthError(f"aauthd {path}: {data.get('error', resp.status_code)}")
            return data

        async def _sign(self, request) -> None:
            for name in _SIGNATURE_HEADERS:
                request.headers.pop(name, None)
            body = request.content
            signed = await self._call("/v1/sign", {
                "method": request.method,
                "url": str(request.url),
                "headers": {k: v for k, v in request.headers.items()},
                "body": base64.b64encode(body).decode() if body else None,
            })
            for name, value in signed["headers"].items():
                request.headers[name] = value

        async def _challenge(self, request, response) -> dict:
            return await self._call("/v1/challenge", {
                "method": request.method,
                "url": str(request.url),
                "status": response.status_code,
                "headers": {k: v for k, v in response.headers.items()},
            })

        async def async_auth_flow(self, request):
            await self._sign(request)
            response = yield request
            if response.status_code == 202 and "aauth-requirement" in response.headers:
                # AAuth's deferred 202 (interaction/approval), not MCP's "202 Accepted".
                decision = await self._challenge(request, response)
                raise AAuthError(f"MCP server '{server_name}': {decision.get('reason')}")
            if response.status_code != 401:
                return
            if "aauth-requirement" not in response.headers and "signature-error" not in response.headers:
                return  # not an AAuth challenge: let the SDK report it
            decision = await self._challenge(request, response)
            if decision.get("action") != "retry":
                logger.warning("MCP server '%s': AAuth challenge not met: %s", server_name, decision.get("reason"))
                return
            await self._sign(request)  # fresh `created`; covers any newly required components
            yield request

        def sync_auth_flow(self, request):
            raise AAuthError("auth: aauth supports the async MCP client only")

    return AAuthDaemonAuth()
