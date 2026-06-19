"""Controller-mode routing for a persistent primary IDA GUI instance."""

from __future__ import annotations

import copy
import http.client
import json
import os
import threading
from typing import Annotated, Any, TypedDict

from .discovery import describe_instance, discover_instances, launch_gui_instance, probe_instance
from .rpc import MCP_SERVER, tool
from .zeromcp import EXTERNAL_BASE_HEADER, get_current_request_external_base_url


_MANAGEMENT_TOOLS = {
    "list_instances",
    "select_instance",
    "open_instance",
    "close_instance",
    "batch_analyze",
    "batch_analyze_directory",
}
_lock = threading.RLock()
_controller_port: int | None = None
_controller_pid: int | None = None
_selected_by_session: dict[str, str] = {}
_original_dispatch = None


class InstanceListResult(TypedDict, total=False):
    controller: dict[str, Any]
    selected: dict[str, Any]
    instances: list[dict[str, Any]]
    count: int
    error: str


class InstanceActionResult(TypedDict, total=False):
    success: bool
    selected: dict[str, Any]
    instance: dict[str, Any]
    message: str
    error: str


def _session_id() -> str:
    return MCP_SERVER.get_current_transport_session_id() or "default"


def _connect_host(host: str) -> str:
    return "127.0.0.1" if host in {"", "0.0.0.0", "::"} else host


def _instance_id(instance: dict[str, Any]) -> str:
    return str(describe_instance(instance)["instance_id"])


def _instances() -> list[dict[str, Any]]:
    result = []
    selected_id = _selected_by_session.get(_session_id(), "")
    for instance in discover_instances():
        details = describe_instance(instance)
        details["connect_host"] = _connect_host(str(details["host"]))
        details["controller"] = (
            _controller_pid is not None
            and int(details["pid"]) == _controller_pid
            and int(details["port"]) == _controller_port
        )
        details["selected"] = details["instance_id"] == selected_id
        result.append(details)
    return result


def _controller_instance(instances: list[dict[str, Any]]) -> dict[str, Any] | None:
    return next((item for item in instances if item.get("controller")), None)


def _selected_instance() -> dict[str, Any]:
    instances = _instances()
    controller = _controller_instance(instances)
    selected_id = _selected_by_session.get(_session_id())
    selected = next(
        (item for item in instances if item["instance_id"] == selected_id),
        None,
    )
    if selected is not None:
        return selected
    if controller is None:
        raise RuntimeError("Controller instance is not registered")
    with _lock:
        _selected_by_session[_session_id()] = str(controller["instance_id"])
    controller["selected"] = True
    return controller


def _find_instance(selector: str) -> dict[str, Any]:
    selector = selector.strip()
    if not selector:
        raise ValueError("selector is required; call list_instances first")
    matches = []
    for instance in _instances():
        values = {
            str(instance.get("instance_id", "")),
            str(instance.get("port", "")),
            str(instance.get("pid", "")),
            str(instance.get("binary", "")),
            str(instance.get("input_path", "")),
            str(instance.get("idb_path", "")),
        }
        if selector in values:
            matches.append(instance)
    if not matches:
        raise ValueError(f"IDA instance not found: {selector!r}")
    if len(matches) > 1:
        ids = ", ".join(str(item["instance_id"]) for item in matches)
        raise ValueError(f"Ambiguous selector {selector!r}; use one of: {ids}")
    return matches[0]


def _rpc(instance: dict[str, Any], request: dict[str, Any], timeout: float = 60.0) -> dict:
    host = str(instance.get("connect_host") or _connect_host(str(instance["host"])))
    port = int(instance["port"])
    body = json.dumps(request).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    external_base = get_current_request_external_base_url()
    if external_base:
        headers[EXTERNAL_BASE_HEADER] = external_base
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("POST", "/mcp", body, headers)
        response = conn.getresponse()
        raw = response.read().decode("utf-8")
        if response.status >= 400:
            raise RuntimeError(f"HTTP {response.status} {response.reason}: {raw}")
        return json.loads(raw)
    finally:
        conn.close()


def _tool_result_payload(response: dict[str, Any]) -> dict[str, Any]:
    if "error" in response:
        raise RuntimeError(str(response["error"].get("message", response["error"])))
    result = response.get("result") or {}
    structured = result.get("structuredContent")
    if isinstance(structured, dict):
        return structured
    content = result.get("content") or []
    if content and isinstance(content[0], dict):
        text = content[0].get("text", "")
        try:
            value = json.loads(text)
            return value if isinstance(value, dict) else {"result": value}
        except Exception:
            return {"result": text}
    return {}


@tool
def list_instances() -> InstanceListResult:
    """List the persistent controller and all secondary IDA GUI instances."""
    if _controller_port is None:
        return {"error": "This IDA is not the controller instance"}
    instances = _instances()
    controller = _controller_instance(instances)
    try:
        selected = _selected_instance()
    except Exception:
        selected = controller or {}
    return {
        "controller": controller or {},
        "selected": selected,
        "instances": instances,
        "count": len(instances),
    }


@tool
def select_instance(
    selector: Annotated[
        str,
        "Instance ID, PID, port, binary name, input path, or IDB path from list_instances.",
    ],
) -> InstanceActionResult:
    """Route subsequent calls in this MCP session to an existing IDA instance."""
    if _controller_port is None:
        return {"error": "This IDA is not the controller instance"}
    try:
        selected = _find_instance(selector)
        host = str(selected["connect_host"])
        port = int(selected["port"])
        if not probe_instance(host, port, timeout=2.0):
            return {"error": f"Instance is not reachable: {host}:{port}"}
        with _lock:
            _selected_by_session[_session_id()] = str(selected["instance_id"])
        selected["selected"] = True
        return {
            "success": True,
            "selected": selected,
            "message": f"Selected {selected.get('binary') or selected['instance_id']}",
        }
    except Exception as e:
        return {"error": str(e)}


@tool
def open_instance(
    file_path: Annotated[str, "Binary or IDB path to open in a new secondary IDA GUI"],
    autonomous: Annotated[bool, "Launch IDA in autonomous mode (-A)"] = False,
    new_database: Annotated[bool, "Force creation of a fresh database (-c)"] = False,
    switch: Annotated[bool, "Select the new instance for this MCP session"] = True,
    timeout: Annotated[int, "Seconds to wait for MCP registration (0-120)"] = 45,
) -> InstanceActionResult:
    """Launch a secondary IDA, wait for its MCP endpoint, and optionally select it."""
    if _controller_port is None:
        return {"error": "This IDA is not the controller instance"}
    try:
        resolved = os.path.abspath(os.path.expanduser(file_path))
        result = launch_gui_instance(
            resolved,
            autonomous=autonomous,
            new_database=new_database,
            timeout=max(0, min(int(timeout), 120)),
        )
        if not result.get("success"):
            return {"error": result.get("error", "Failed to launch IDA")}
        port = result.get("port")
        if port is None:
            return {"success": True, "message": result.get("message", "IDA launched")}
        instance = next(
            (item for item in _instances() if int(item["port"]) == int(port)),
            None,
        )
        if instance is None:
            return {"error": f"IDA registered on port {port}, but discovery metadata is missing"}
        if switch:
            with _lock:
                _selected_by_session[_session_id()] = str(instance["instance_id"])
            instance["selected"] = True
        return {
            "success": True,
            "instance": instance,
            "selected": instance if switch else _selected_instance(),
            "message": f"Opened {instance.get('binary')} on port {instance.get('port')}",
        }
    except Exception as e:
        return {"error": str(e)}


@tool
def close_instance(
    selector: Annotated[
        str,
        "Secondary instance ID, PID, port, binary name, input path, or IDB path.",
    ],
    save_current: Annotated[bool, "Save the secondary IDB before closing"] = True,
) -> InstanceActionResult:
    """Save and close a secondary IDA instance. The persistent controller cannot be closed."""
    if _controller_port is None:
        return {"error": "This IDA is not the controller instance"}
    try:
        instance = _find_instance(selector)
        if instance.get("controller"):
            return {"error": "Refusing to close the persistent controller instance"}
        request = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "workspace_shutdown",
                "arguments": {"save_current": save_current},
            },
        }
        payload = _tool_result_payload(_rpc(instance, request, timeout=30.0))
        with _lock:
            for session_id, selected_id in list(_selected_by_session.items()):
                if selected_id == instance["instance_id"]:
                    _selected_by_session.pop(session_id, None)
        return {
            "success": bool(payload.get("accepted")),
            "instance": instance,
            "selected": _selected_instance(),
            "message": payload.get("message", "Secondary close scheduled"),
        }
    except Exception as e:
        return {"error": str(e)}


def configure_controller(actual_port: int, base_port: int, pid: int) -> bool:
    """Enable routing only for the primary instance bound to the configured base port."""
    global _controller_port, _controller_pid, _original_dispatch
    if actual_port != base_port:
        return False
    _controller_port = actual_port
    _controller_pid = pid
    if _original_dispatch is not None:
        return True

    _original_dispatch = MCP_SERVER.registry.dispatch

    def dispatch_controller(request):
        if not isinstance(request, dict):
            try:
                request_obj = json.loads(request)
            except Exception:
                return _original_dispatch(request)
        else:
            request_obj = request

        method = request_obj.get("method", "")
        if method in {"initialize", "ping", "tools/list"} or method.startswith("notifications/"):
            return _original_dispatch(request)
        if method == "tools/call":
            tool_name = ((request_obj.get("params") or {}).get("name") or "")
            if tool_name in _MANAGEMENT_TOOLS:
                return _original_dispatch(request)

        try:
            selected = _selected_instance()
        except Exception:
            return _original_dispatch(request)
        if selected.get("controller"):
            return _original_dispatch(request)
        return _rpc(selected, copy.deepcopy(request_obj))

    MCP_SERVER.registry.dispatch = dispatch_controller
    return True


def is_controller() -> bool:
    """Return True if this IDA instance is the persistent controller."""
    return _controller_port is not None
