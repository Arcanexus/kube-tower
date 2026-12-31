"""MCP server (Model Context Protocol) on /mcp, for AI agents: Claude, Cursor, VS Code...

Streamable HTTP transport without session: each POST carries one JSON-RPC request, answered with one JSON object,
so any process with the ui role serves any request (no sticky session, nothing kept between two requests).
It speaks the protocol revision 2026-07-28 (version and capabilities in the `_meta` of every request,
server/discover) and the earlier ones from 2025-03-26 to 2025-11-25 (initialize handshake, answered without a
session id), so that older clients work too.

Who calls is known from the login middleware (web/login.py): an API key (`X-API-Key` or
`Authorization: Bearer`), an OAuth access token of web/oauth.py, or anybody when the login is off. The tools
(web/mcptools.py) see what their role sees; the action tools are listed only when their role may run them.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response

from kube_tower import __version__
from kube_tower.web.login import current_permissions, current_user
from kube_tower.web.mcptools import BY_NAME, TOOLS, Tool, ToolError

log = logging.getLogger(__name__)

MODERN = ("2026-07-28",)  # version, identity and capabilities in the _meta of each request
LEGACY = ("2025-11-25", "2025-06-18", "2025-03-26")  # initialize handshake
SUPPORTED = MODERN + LEGACY
META = "io.modelcontextprotocol/"
SERVER_INFO = {
    "name": "kube-tower",
    "title": "kube-tower",
    "version": __version__,
    "websiteUrl": "https://github.com/Arcanexus/kube-tower",
}
INSTRUCTIONS = (
    "kube-tower watches Kubernetes clusters: the container images and Helm charts deployed and whether newer "
    "versions are published, the vulnerabilities (CVEs) of the images, the end of life of the Kubernetes versions. "
    "It changes nothing in the clusters. Start with get_summary or list_todo, then list_* to find items and get_* "
    "for their detail. The data comes from the last scan (get_scan_status tells when it ran); start_scan, "
    "rescan_image, rescan_chart and retry_failed check again, when they are offered."
)
TOOLS_TTL_MS = 5 * 60 * 1000  # tools/list and server/discover: they only change with the settings

# JSON-RPC and MCP error codes
PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS, INTERNAL_ERROR = -32700, -32600, -32601, -32602, -32603
HEADER_MISMATCH, UNSUPPORTED_VERSION = -32020, -32022

router = APIRouter()


class RpcError(Exception):
    def __init__(self, code: int, message: str, status: int = 200, data: dict | None = None):
        super().__init__(message)
        self.code, self.message, self.status, self.data = code, message, status, data


def offered(actions: bool) -> list[Tool]:
    """The tools the user of the request may call: the action tools only with their permission."""
    permissions = current_permissions()
    return [t for t in TOOLS if not t.permission or (actions and t.permission in permissions)]


def _capabilities() -> dict:
    return {"tools": {"listChanged": False}}


def _error(id_, code: int, message: str, status: int = 200, data: dict | None = None) -> JSONResponse:
    error = {"code": code, "message": message} | ({"data": data} if data else {})
    return JSONResponse({"jsonrpc": "2.0", "id": id_, "error": error}, status_code=status)


def _version(request: Request, method: str, params: dict) -> tuple[str, bool]:
    """(protocol version of the request, modern): from the _meta of the request, else the MCP-Protocol-Version
    header (legacy revisions after initialize), else 2025-03-26, which had no such header."""
    header = request.headers.get("mcp-protocol-version", "").strip()
    meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
    if (version := meta.get(f"{META}protocolVersion")) is not None:
        if not isinstance(version, str) or version not in MODERN:
            raise RpcError(
                UNSUPPORTED_VERSION,
                "Unsupported protocol version",
                400,
                {"supported": list(SUPPORTED), "requested": version},
            )
        if header and header != version:
            raise RpcError(
                HEADER_MISMATCH, f"Header mismatch: MCP-Protocol-Version {header!r} is not the version {version!r} of _meta", 400
            )
        if (named := request.headers.get("mcp-method")) is not None and named.strip() != method:
            raise RpcError(HEADER_MISMATCH, f"Header mismatch: Mcp-Method {named!r} is not the method {method!r}", 400)
        return version, True
    if method in ("initialize", "server/discover"):
        return "", False
    if header and header not in LEGACY:
        raise RpcError(
            UNSUPPORTED_VERSION, "Unsupported protocol version", 400, {"supported": list(SUPPORTED), "requested": header}
        )
    return header or "2025-03-26", False


def _client(params: dict) -> str:
    meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
    info = meta.get(f"{META}clientInfo") or params.get("clientInfo") or {}
    return f"{info.get('name', '?')} {info.get('version', '')}".strip() if isinstance(info, dict) else "?"


def _who() -> str:
    user = current_user()
    return f"{user.name} ({user.role})" if user else "anonymous (login off)"


async def _call(request: Request, params: dict, actions: bool) -> dict:
    name, args = params.get("name"), params.get("arguments") or {}
    tool = BY_NAME.get(name) if isinstance(name, str) else None
    if tool is None or tool not in offered(actions):
        if tool is not None:  # known, but not for this user: as if it did not exist, with why
            raise RpcError(INVALID_PARAMS, f"tool {name!r} needs the {tool.permission} permission, which your role has not")
        raise RpcError(INVALID_PARAMS, f"unknown tool {name!r}: tools/list gives the tools")
    if not isinstance(args, dict):
        raise RpcError(INVALID_PARAMS, "arguments must be an object")
    if unknown := sorted(set(args) - set(tool.properties)):
        return _tool_error(f"unknown argument(s) {', '.join(unknown)}: expected {', '.join(tool.properties) or 'none'}")
    if tool.permission:
        log.info("%s: MCP tool %s %s (%s)", _who(), name, json.dumps(args, sort_keys=True), _client(params))
    else:
        log.debug("%s: MCP tool %s %s", _who(), name, json.dumps(args, sort_keys=True))
    try:
        if inspect.iscoroutinefunction(tool.run):
            result = await tool.run(request, args)
        else:  # the lists of a large snapshot: out of the event loop, so that the pages stay responsive
            result = await asyncio.to_thread(tool.run, request, args)
    except ToolError as exc:
        return _tool_error(str(exc))
    except Exception as exc:  # noqa: BLE001  told to the agent, which can try otherwise
        log.exception("MCP tool %s failed", name)
        return _tool_error(f"{name} failed: {exc}")
    text = json.dumps(result, separators=(",", ":"), default=str)
    return {"content": [{"type": "text", "text": text}], "structuredContent": json.loads(text), "isError": False}


def _tool_error(message: str) -> dict:
    return {"content": [{"type": "text", "text": message}], "isError": True}


async def _handle(request: Request, message: dict, actions: bool) -> Response:
    id_, method = message.get("id"), message.get("method")
    if not isinstance(method, str):
        if "result" in message or "error" in message:  # a response: kube-tower sends no request to answer
            return Response(status_code=202)
        raise RpcError(INVALID_REQUEST, "not a JSON-RPC request: method missing", 400)
    params = message.get("params") or {}
    if not isinstance(params, dict):
        raise RpcError(INVALID_PARAMS, "params must be an object", 400)
    if "id" not in message:  # notification (notifications/initialized, cancelled...): nothing to answer
        return Response(status_code=202)
    version, modern = _version(request, method, params)
    if method == "initialize":  # legacy handshake: the newest legacy revision the client also speaks
        asked = params.get("protocolVersion")
        result = {
            "protocolVersion": asked if asked in LEGACY else LEGACY[0],
            "capabilities": _capabilities(),
            "serverInfo": SERVER_INFO,
            "instructions": INSTRUCTIONS,
        }
        log.debug("MCP client %s initialized (%s) by %s", _client(params), result["protocolVersion"], _who())
    elif method == "server/discover":
        result = {
            "supportedVersions": list(SUPPORTED),
            "capabilities": _capabilities(),
            "instructions": INSTRUCTIONS,
            "ttlMs": TOOLS_TTL_MS,
            "cacheScope": "public",
        }
        modern = True
    elif method == "ping" and not modern:
        result = {}
    elif method == "tools/list":
        result = {"tools": [t.definition() for t in offered(actions)]}
        if modern:
            result |= {"ttlMs": TOOLS_TTL_MS, "cacheScope": "private"}  # the tools depend on the role
    elif method == "tools/call":
        result = await _call(request, params, actions)
    elif method in ("resources/list", "prompts/list", "resources/templates/list") and not modern:
        result = {method.split("/")[0] if method != "resources/templates/list" else "resourceTemplates": []}
    else:
        raise RpcError(METHOD_NOT_FOUND, f"method {method!r} not found", 404 if modern else 200)
    if modern:
        result = result | {"resultType": "complete", "_meta": {f"{META}serverInfo": SERVER_INFO}}
    return JSONResponse({"jsonrpc": "2.0", "id": id_, "result": result})


@router.post("/mcp")
async def mcp(request: Request) -> Response:
    """One JSON-RPC message of an MCP client (Streamable HTTP)."""
    try:
        message = json.loads(await request.body())
    except (ValueError, UnicodeDecodeError):
        return _error(None, PARSE_ERROR, "Parse error: the body is not JSON", 400)
    if not isinstance(message, dict):  # batches were removed in 2025-06-18
        return _error(None, INVALID_REQUEST, "one JSON-RPC message per request (no batch)", 400)
    try:
        return await _handle(request, message, request.app.state.settings.mcp.actions)
    except RpcError as exc:
        return _error(message.get("id"), exc.code, exc.message, exc.status, exc.data)


@router.get("/mcp", include_in_schema=False)
@router.delete("/mcp", include_in_schema=False)
async def no_stream() -> Response:
    """No standalone stream nor session to close: every answer comes with its request."""
    return Response(status_code=405, headers={"Allow": "POST"})
