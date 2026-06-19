import argparse
import http.client
import json
import os
import platform
import re
import socket
import sys
import threading
import traceback
from typing import TYPE_CHECKING, Annotated, Any, TypedDict
from urllib.parse import parse_qs, urlparse

if TYPE_CHECKING:
    from ida_pro_mcp.ida_mcp.zeromcp import (
        EXTERNAL_BASE_HEADER,
        McpHttpRequestHandler,
        McpServer,
        get_current_request_external_base_url,
    )
    from ida_pro_mcp.ida_mcp.zeromcp.jsonrpc import JsonRpcRequest, JsonRpcResponse
else:
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "ida_mcp"))
    from zeromcp import (
        EXTERNAL_BASE_HEADER,
        McpHttpRequestHandler,
        McpServer,
        get_current_request_external_base_url,
    )
    from zeromcp.jsonrpc import JsonRpcRequest, JsonRpcResponse

    sys.path.pop(0)

try:
    from .installer import (
        list_available_clients,
        print_mcp_config,
        run_install_command,
        set_ida_rpc,
    )
except ImportError:
    from installer import (
        list_available_clients,
        print_mcp_config,
        run_install_command,
        set_ida_rpc,
    )

try:
    from .ida_mcp.discovery import describe_instance, discover_instances, probe_instance
except ImportError:
    try:
        from ida_mcp.discovery import describe_instance, discover_instances, probe_instance
    except ImportError:
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), "ida_mcp"))
        from discovery import describe_instance, discover_instances, probe_instance

        sys.path.pop(0)

DEFAULT_IDA_HOST = "127.0.0.1"
DEFAULT_IDA_PORT = 13337
IDA_HOST = DEFAULT_IDA_HOST
IDA_PORT = DEFAULT_IDA_PORT
_SESSION_TARGETS: dict[str, tuple[str, int]] = {}
_SESSION_TARGETS_LOCK = threading.RLock()

mcp = McpServer("ida-pro-mcp")
dispatch_original = mcp.registry.dispatch

_OUTPUT_PATH_RE = re.compile(r"^/output/([a-f0-9-]+)\.(\w+)$")
_PROXY_MANAGEMENT_TOOLS = {"ida_instances", "ida_select_instance"}


class IdaInstancesResult(TypedDict):
    current: dict[str, Any]
    instances: list[dict[str, Any]]
    count: int
    host: dict[str, str]


class IdaSelectInstanceResult(TypedDict):
    success: bool
    selected: dict[str, Any]
    message: str


def _transport_session_id() -> str:
    return mcp.get_current_transport_session_id() or "default"


def _connect_host(host: str) -> str:
    """Translate wildcard bind addresses into a usable local destination."""
    if host in {"0.0.0.0", "::", ""}:
        return "127.0.0.1"
    return host


def _current_target() -> tuple[str, int]:
    session_id = _transport_session_id()
    with _SESSION_TARGETS_LOCK:
        return _SESSION_TARGETS.get(session_id, (IDA_HOST, IDA_PORT))


def _instance_details() -> list[dict[str, Any]]:
    current_host, current_port = _current_target()
    result = []
    for instance in discover_instances():
        details = describe_instance(instance)
        connect_host = _connect_host(str(instance["host"]))
        details["connect_host"] = connect_host
        details["discovered"] = True
        details["selected"] = (
            connect_host == _connect_host(current_host)
            and int(instance["port"]) == current_port
        )
        result.append(details)
    return result


@mcp.tool
def ida_instances() -> IdaInstancesResult:
    """List IDA instances on the proxy host, including process/input/IDB directories and the current target."""
    current_host, current_port = _current_target()
    instances = _instance_details()
    selected = next((item for item in instances if item["selected"]), None)
    current = selected or {
        "instance_id": "",
        "host": current_host,
        "connect_host": _connect_host(current_host),
        "port": current_port,
        "selected": True,
        "discovered": False,
    }
    return {
        "current": current,
        "instances": instances,
        "count": len(instances),
        "host": {
            "hostname": socket.gethostname(),
            "platform": platform.platform(),
            "proxy_cwd": os.getcwd(),
        },
    }


@mcp.tool
def ida_select_instance(
    selector: Annotated[
        str,
        "Instance ID from ida_instances, or a unique port, binary name, input path, or IDB path.",
    ],
) -> IdaSelectInstanceResult:
    """Select the IDA instance used by subsequent calls in this MCP client session."""
    selector = selector.strip()
    if not selector:
        raise ValueError("selector is required; call ida_instances first")

    matches = []
    for instance in _instance_details():
        values = {
            str(instance.get("instance_id", "")),
            str(instance.get("port", "")),
            str(instance.get("binary", "")),
            str(instance.get("input_path", "")),
            str(instance.get("idb_path", "")),
        }
        if selector in values:
            matches.append(instance)

    if not matches:
        raise ValueError(
            f"IDA instance not found: {selector!r}. Call ida_instances to refresh the list."
        )
    if len(matches) > 1:
        ids = ", ".join(str(item["instance_id"]) for item in matches)
        raise ValueError(f"Ambiguous selector {selector!r}; use an instance_id: {ids}")

    selected = matches[0]
    host = str(selected["connect_host"])
    port = int(selected["port"])
    if not probe_instance(host, port, timeout=2.0):
        raise RuntimeError(f"IDA instance is no longer reachable at {host}:{port}")

    with _SESSION_TARGETS_LOCK:
        _SESSION_TARGETS[_transport_session_id()] = (host, port)
    selected["selected"] = True
    return {
        "success": True,
        "selected": selected,
        "message": f"Selected {selected.get('binary') or selected['instance_id']} at {host}:{port}",
    }


def _get_proxy_request_path() -> str:
    """Build the proxied MCP path, preserving enabled extensions."""
    enabled = sorted(getattr(mcp._enabled_extensions, "data", set()))
    if enabled:
        return f"/mcp?ext={','.join(enabled)}"
    return "/mcp"


def _get_proxy_request_headers() -> dict[str, str]:
    """Build proxy request headers, preserving HTTP MCP session identity."""
    headers = {"Content-Type": "application/json"}
    transport_session_id = mcp.get_current_transport_session_id()
    if transport_session_id and transport_session_id.startswith("http:"):
        session_id = transport_session_id.split(":", 1)[1]
        if session_id and session_id != "anonymous":
            headers["Mcp-Session-Id"] = session_id
    external_base_url = get_current_request_external_base_url()
    if external_base_url:
        headers[EXTERNAL_BASE_HEADER] = external_base_url
    return headers


def _proxy_to_ida(payload: bytes | str | dict) -> dict:
    """Send a JSON-RPC request to the configured IDA instance and return the response."""
    if isinstance(payload, dict):
        payload = json.dumps(payload)
    if isinstance(payload, str):
        payload = payload.encode("utf-8")

    target_host, target_port = _current_target()
    conn = http.client.HTTPConnection(target_host, target_port, timeout=30)
    try:
        conn.request(
            "POST",
            _get_proxy_request_path(),
            payload,
            _get_proxy_request_headers(),
        )
        response = conn.getresponse()
        raw_data = response.read().decode()
        if response.status >= 400:
            raise RuntimeError(
                f"HTTP {response.status} {response.reason}: {raw_data}"
            )
        return json.loads(raw_data)
    finally:
        conn.close()


def _proxy_output_download(path: str) -> tuple[int, str, list[tuple[str, str]], bytes]:
    """Proxy a raw output download from the configured IDA instance."""
    target_host, target_port = _current_target()
    conn = http.client.HTTPConnection(target_host, target_port, timeout=30)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        return response.status, response.reason, response.getheaders(), response.read()
    finally:
        conn.close()


def dispatch_proxy(request: dict | str | bytes | bytearray) -> JsonRpcResponse | None:
    """Dispatch JSON-RPC requests by proxying everything (except initialize/notifications) to IDA."""
    if not isinstance(request, dict):
        request_obj: JsonRpcRequest = json.loads(request)
    else:
        request_obj: JsonRpcRequest = request  # type: ignore

    if request_obj["method"] == "initialize":
        return dispatch_original(request)
    if request_obj["method"].startswith("notifications/"):
        return dispatch_original(request)
    if request_obj["method"] == "tools/list":
        local_tools = mcp._mcp_tools_list().get("tools", [])
        try:
            response = _proxy_to_ida(request)
            if "result" not in response:
                return JsonRpcResponse(
                    {
                        "jsonrpc": "2.0",
                        "result": {"tools": local_tools},
                        "id": request_obj.get("id"),
                    }
                )
            remote_tools = response.get("result", {}).get("tools", [])
            response["result"] = {"tools": remote_tools + local_tools}
            return response
        except Exception:
            return JsonRpcResponse(
                {
                    "jsonrpc": "2.0",
                    "result": {"tools": local_tools},
                    "id": request_obj.get("id"),
                }
            )
    if request_obj["method"] == "tools/call":
        tool_name = (request_obj.get("params") or {}).get("name", "")
        if tool_name in _PROXY_MANAGEMENT_TOOLS:
            return dispatch_original(request)

    try:
        return _proxy_to_ida(request)
    except Exception as e:
        full_info = traceback.format_exc()
        request_id = request_obj.get("id")
        if request_id is None:
            return None  # Notification, no response needed

        shortcut = "Ctrl+Option+M" if sys.platform == "darwin" else "Ctrl+Alt+M"
        return JsonRpcResponse(
            {
                "jsonrpc": "2.0",
                "error": {
                    "code": -32000,
                    "message": (
                        "Failed to complete request to IDA Pro. "
                        f"Did you run Edit -> Plugins -> MCP ({shortcut}) to start the server?\n"
                        "The request was not retried automatically. "
                        "If this was a mutating operation, verify IDA state before retrying.\n"
                        f"{full_info}"
                    ),
                    "data": str(e),
                },
                "id": request_id,
            }
        )


mcp.registry.dispatch = dispatch_proxy


class ProxyHttpRequestHandler(McpHttpRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        if _OUTPUT_PATH_RE.match(parsed.path):
            if not self._check_api_request():
                return
            try:
                status, _, response_headers, body = _proxy_output_download(parsed.path)
            except Exception as e:
                self.send_error(502, f"Failed to proxy output download: {e}")
                return

            self.send_response(status)
            for header, value in response_headers:
                if header.lower() == "transfer-encoding":
                    continue
                self.send_header(header, value)
            self.send_cors_headers()
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()


DEFAULT_IDA_RPC = f"http://{IDA_HOST}:{IDA_PORT}"


def _resolve_ida_rpc(args) -> None:
    """Resolve the IDA RPC target: explicit --ida-rpc, or auto-discovery."""
    global IDA_HOST, IDA_PORT

    if args.ida_rpc is not None:
        # Explicit --ida-rpc: use directly (backwards compatible)
        ida_rpc = urlparse(args.ida_rpc)
        if ida_rpc.hostname is None or ida_rpc.port is None:
            raise Exception(f"Invalid IDA RPC server: {args.ida_rpc}")
        IDA_HOST = ida_rpc.hostname
        IDA_PORT = ida_rpc.port

        # Preserve ?ext= query param so proxy requests include the extensions
        ext_value = parse_qs(ida_rpc.query).get("ext", [""])[0]
        if ext_value:
            mcp._enabled_extensions.data = set(ext_value.split(","))

        set_ida_rpc(IDA_HOST, IDA_PORT)
        return

    # Auto-discover running IDA instances
    instances = discover_instances()
    if len(instances) == 0:
        print(
            f"[MCP] No IDA instances discovered, using default {IDA_HOST}:{IDA_PORT}",
            file=sys.stderr,
        )
    elif len(instances) == 1:
        inst = instances[0]
        IDA_HOST = inst["host"]
        IDA_PORT = inst["port"]
        print(
            f"[MCP] Auto-connected to: {inst['binary']} at {IDA_HOST}:{IDA_PORT}",
            file=sys.stderr,
        )
    else:
        print(f"[MCP] Found {len(instances)} IDA instances:", file=sys.stderr)
        for i, inst in enumerate(instances):
            print(f"  [{i}] {inst['binary']} at {inst['host']}:{inst['port']}", file=sys.stderr)
        inst = instances[0]
        IDA_HOST = inst["host"]
        IDA_PORT = inst["port"]
        print(
            f"[MCP] Auto-selected: {inst['binary']}. "
            "Pass --ida-rpc http://host:port to override.",
            file=sys.stderr,
        )

    set_ida_rpc(IDA_HOST, IDA_PORT)


def main():
    global IDA_HOST, IDA_PORT

    parser = argparse.ArgumentParser(description="IDA Pro MCP Server")
    parser.add_argument(
        "--install",
        nargs="?",
        const="",
        default=None,
        metavar="TARGETS",
        help="Install the MCP Server and IDA plugin. "
        "The IDA plugin is installed immediately. "
        "Optionally specify comma-separated client targets (e.g., 'claude,cursor'). "
        "Without targets, an interactive selector is shown.",
    )
    parser.add_argument(
        "--uninstall",
        nargs="?",
        const="",
        default=None,
        metavar="TARGETS",
        help="Uninstall the MCP Server and IDA plugin. "
        "The IDA plugin is uninstalled immediately. "
        "Optionally specify comma-separated client targets. "
        "Without targets, an interactive selector is shown.",
    )
    parser.add_argument(
        "--allow-ida-free",
        action="store_true",
        help="Allow installation despite IDA Free being installed",
    )
    parser.add_argument(
        "--transport",
        type=str,
        default=None,
        help="MCP transport for install: 'streamable-http' (default), 'stdio', or 'sse'. "
        "For running: use stdio (default) or pass a bind URL "
        "(e.g., http://0.0.0.0:8744[/mcp|/sse])",
    )
    parser.add_argument(
        "--scope",
        type=str,
        choices=["global", "project"],
        default=None,
        help="Installation scope: 'project' (current directory, default) or 'global' (user-level)",
    )
    parser.add_argument(
        "--ida-rpc",
        type=str,
        default=None,
        help=f"IDA RPC server (default: auto-discover, fallback: {DEFAULT_IDA_RPC})",
    )
    parser.add_argument(
        "--config", action="store_true", help="Generate MCP config JSON"
    )
    parser.add_argument(
        "--list-clients",
        action="store_true",
        help="List all available MCP client targets",
    )
    args = parser.parse_args()

    # Handle --list-clients independently
    if args.list_clients:
        list_available_clients()
        return

    # Resolve IDA RPC target (explicit or auto-discovery)
    _resolve_ida_rpc(args)

    is_install = args.install is not None
    is_uninstall = args.uninstall is not None

    # Validate flag combinations
    if args.scope and not (is_install or is_uninstall):
        print("--scope requires --install or --uninstall")
        return

    if is_install and is_uninstall:
        print("Cannot install and uninstall at the same time")
        return

    if is_install or is_uninstall:
        run_install_command(
            uninstall=is_uninstall,
            targets_str=args.install if is_install else args.uninstall,
            args=args,
        )
        return

    if args.config:
        print_mcp_config()
        return

    try:
        transport = args.transport or "stdio"
        if transport == "stdio":
            mcp.stdio()
        else:
            url = urlparse(transport)
            if url.hostname is None or url.port is None:
                raise Exception(f"Invalid transport URL: {args.transport}")
            # NOTE: npx -y @modelcontextprotocol/inspector for debugging
            mcp.serve(url.hostname, url.port, request_handler=ProxyHttpRequestHandler)
            input("Server is running, press Enter or Ctrl+C to stop.")
    except (KeyboardInterrupt, EOFError):
        pass


if __name__ == "__main__":
    main()
