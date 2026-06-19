"""Single-GUI workspace inspection and database handoff tools."""

from __future__ import annotations

import fnmatch
import os
import platform
import sys
import threading
from pathlib import Path
from typing import Annotated, Any, TypedDict

import idaapi
import ida_kernwin
import ida_loader
import ida_nalt
import ida_pro
import idc

from .rpc import tool, unsafe
from .sync import idasync


class WorkspaceInfoResult(TypedDict):
    pid: int
    hostname: str
    platform: str
    ida_executable: str
    process_cwd: str
    input_path: str
    input_dir: str
    idb_path: str
    idb_dir: str


class WorkspaceListResult(TypedDict, total=False):
    root: str
    entries: list[dict[str, Any]]
    count: int
    truncated: bool
    error: str


class WorkspaceShutdownResult(TypedDict, total=False):
    accepted: bool
    saved: bool
    message: str
    error: str


def _current_paths() -> tuple[str, str]:
    input_path = ida_nalt.get_input_file_path() or ""
    idb_path = idc.get_idb_path() or ""
    return input_path, idb_path


def _resolve_workspace_path(path: str) -> Path:
    candidate = Path(path).expanduser()
    if candidate.is_absolute():
        return candidate.resolve()

    input_path, _ = _current_paths()
    base = Path(input_path).parent if input_path else Path.cwd()
    return (base / candidate).resolve()


@tool
@idasync
def workspace_info() -> WorkspaceInfoResult:
    """Return filesystem and process details for the current single IDA GUI workspace."""
    input_path, idb_path = _current_paths()
    return {
        "pid": os.getpid(),
        "hostname": platform.node(),
        "platform": platform.platform(),
        "ida_executable": sys.executable,
        "process_cwd": os.getcwd(),
        "input_path": input_path,
        "input_dir": os.path.dirname(input_path) if input_path else "",
        "idb_path": idb_path,
        "idb_dir": os.path.dirname(idb_path) if idb_path else "",
    }


@tool
@idasync
def workspace_list(
    path: Annotated[
        str,
        "Directory to list. Relative paths are resolved from the current input file directory.",
    ] = "",
    pattern: Annotated[str, "Filename glob, for example '*.exe' or '*'"] = "*",
    recursive: Annotated[bool, "Recursively walk subdirectories"] = False,
    limit: Annotated[int, "Maximum entries to return (1-1000)"] = 200,
) -> WorkspaceListResult:
    """List files on the IDA host so the next binary can be selected without shell access."""
    try:
        input_path, _ = _current_paths()
        default_root = os.path.dirname(input_path) if input_path else os.getcwd()
        root = _resolve_workspace_path(path or default_root)
        if not root.is_dir():
            return {"error": f"Directory not found: {root}"}

        limit = max(1, min(int(limit), 1000))
        entries: list[dict[str, Any]] = []
        iterator = root.rglob("*") if recursive else root.iterdir()
        truncated = False
        for item in iterator:
            if not fnmatch.fnmatch(item.name, pattern or "*"):
                continue
            try:
                stat = item.stat()
            except OSError:
                continue
            entries.append(
                {
                    "name": item.name,
                    "path": str(item),
                    "kind": "directory" if item.is_dir() else "file",
                    "size": stat.st_size,
                    "modified_ns": stat.st_mtime_ns,
                }
            )
            if len(entries) >= limit:
                truncated = True
                break
        entries.sort(key=lambda item: (item["kind"] != "directory", item["name"].lower()))
        return {
            "root": str(root),
            "entries": entries,
            "count": len(entries),
            "truncated": truncated,
        }
    except Exception as e:
        return {"error": str(e)}


def _schedule_ida_exit(delay_sec: float = 0.5) -> None:
    def exit_on_main_thread() -> None:
        ida_kernwin.execute_sync(lambda: ida_pro.qexit(0), idaapi.MFF_WRITE)

    timer = threading.Timer(delay_sec, exit_on_main_thread)
    timer.daemon = True
    timer.start()


@tool
@unsafe
@idasync
def workspace_shutdown(
    save_current: Annotated[bool, "Save the current IDB before closing IDA"] = True,
) -> WorkspaceShutdownResult:
    """Save and close this IDA GUI instance after returning the MCP response."""
    if not ida_kernwin.is_idaq():
        return {"error": "workspace_shutdown requires an IDA GUI instance"}
    try:
        saved = False
        if save_current:
            _, current_idb = _current_paths()
            save_path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB) or current_idb
            if not save_path:
                return {"error": "Could not resolve the current IDB path for saving"}
            flags = ida_loader.DBFL_KILL | ida_loader.DBFL_COMP
            if not ida_loader.save_database(save_path, flags):
                return {"error": f"Failed to save current IDB: {save_path}"}
            saved = True
        _schedule_ida_exit(delay_sec=1.0)
        return {
            "accepted": True,
            "saved": saved,
            "message": "IDA shutdown scheduled",
        }
    except Exception as e:
        return {"error": str(e)}

