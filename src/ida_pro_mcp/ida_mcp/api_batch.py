"""Batch unattended analysis tools for the IDA Pro MCP controller.

Provides two MCP tools:
  - batch_analyze           : analyse an ordered list of binary files
  - batch_analyze_directory : scan a directory and analyse every matching file

Both tools are only available on the *controller* instance.  Each binary is
opened in autonomous mode (-A, no dialogs), waited for auto-analysis to finish
(detected by the IDB file's mtime becoming stable on disk), saved and closed
before the next file is processed.
"""

from __future__ import annotations

import fnmatch
import http.client
import json
import os
import time
from typing import Annotated, TypedDict

import sys
import types


from .rpc import tool


def _get_api_controller() -> types.ModuleType:
    """Return the *live* api_controller module — whichever copy is actually
    running the controller (may be loaded as ``ida_mcp.api_controller`` from
    the IDA plugin directory, not ``ida_pro_mcp.ida_mcp.api_controller`` from
    site-packages when both exist simultaneously)."""
    # Prefer the module that has _controller_port set to a real port number.
    candidates = [
        v for k, v in sys.modules.items()
        if k.endswith("api_controller") and hasattr(v, "_controller_port")
    ]
    # Pick the one with a non-None _controller_port if available.
    for mod in candidates:
        if mod._controller_port is not None:
            return mod
    # Fall back to any candidate (will likely still be None, but at least the
    # correct module).
    if candidates:
        return candidates[0]
    # Last resort: import our own copy.
    from . import api_controller  # noqa: PLC0415
    return api_controller


# ---------------------------------------------------------------------------
# TypedDicts
# ---------------------------------------------------------------------------

class BatchFileResult(TypedDict, total=False):
    file: str
    status: str       # "ok" | "skipped" | "error" | "timeout"
    port: int
    pid: int
    idb_path: str
    message: str


class BatchAnalyzeResult(TypedDict, total=False):
    success: bool
    total: int
    processed: int
    skipped: int
    failed: int
    results: list[BatchFileResult]
    error: str


# ---------------------------------------------------------------------------
# Built-in binary-extension filter
# ---------------------------------------------------------------------------

_BINARY_EXTENSIONS: frozenset[str] = frozenset({
    # Windows
    ".exe", ".dll", ".sys", ".drv", ".ocx",
    # Linux / BSD
    ".so", ".o", ".ko",
    # macOS
    ".dylib",
    # Generic
    ".elf", ".bin", ".out",
    # Firmware / raw blobs
    ".hex", ".srec",
    # Archives
    ".a", ".lib",
})


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _get_launch_gui_instance():
    """Return the live launch_gui_instance function from whichever discovery
    module is actually loaded in this IDA process (plugin dir vs site-packages)."""
    candidates = [
        v for k, v in sys.modules.items()
        if k.endswith("discovery") and hasattr(v, "launch_gui_instance")
    ]
    # Prefer the one from the same package as the live api_controller.
    ctrl = _get_api_controller()
    ctrl_pkg = getattr(ctrl, "__package__", "") or ""
    for mod in candidates:
        if getattr(mod, "__package__", "") == ctrl_pkg:
            return mod.launch_gui_instance
    if candidates:
        return candidates[0].launch_gui_instance
    from .discovery import launch_gui_instance as _lgi
    return _lgi


def _controller_available() -> str | None:
    """Return an error string if the controller is not active, else None."""
    ctrl = _get_api_controller()
    if not getattr(ctrl, "is_controller", lambda: ctrl._controller_port is not None)():
        return "This IDA instance is not the controller"
    return None


def _find_idb_path(binary_path: str) -> str:
    """Return the IDB path that IDA would create for *binary_path*.

    IDA can name the database two ways depending on version and platform:
      - ``<full_name>.i64``  e.g.  foo.exe.i64   (append to full filename)
      - ``<stem>.i64``       e.g.  foo.i64        (strip original extension)

    We check both, preferring the append form, then fall back to predicting
    the append form when neither exists yet.
    """
    # Append form: foo.exe -> foo.exe.i64 (IDA default on Windows)
    for ext in (".i64", ".idb"):
        candidate = binary_path + ext
        if os.path.isfile(candidate):
            return candidate
    # Strip form: foo.exe -> foo.i64
    base = os.path.splitext(binary_path)[0]
    for ext in (".i64", ".idb"):
        candidate = base + ext
        if os.path.isfile(candidate):
            return candidate
    # Neither exists yet — predict the append form (IDA Windows default)
    return binary_path + ".i64"


def _wait_for_idb_stable(
    idb_path: str,
    *,
    settle_secs: float = 3.0,
    poll_secs: float = 1.0,
    timeout: int = 300,
) -> bool:
    """Block until *idb_path* exists and its mtime has been unchanged for
    *settle_secs* seconds, or *timeout* seconds have elapsed.

    Returns True when the IDB is considered stable (analysis done), False on timeout.
    """
    deadline = time.monotonic() + timeout
    last_mtime: float | None = None
    last_change = time.monotonic()

    while time.monotonic() < deadline:
        try:
            mtime = os.path.getmtime(idb_path)
        except OSError:
            mtime = None

        if mtime is not None:
            if mtime != last_mtime:
                last_mtime = mtime
                last_change = time.monotonic()
            elif time.monotonic() - last_change >= settle_secs:
                return True

        time.sleep(poll_secs)

    return False


def _close_instance_rpc(port: int, save: bool = True) -> None:
    """Send workspace_shutdown to the instance on *port* (best-effort)."""
    request = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "workspace_shutdown",
            "arguments": {"save_current": save},
        },
    }
    body = json.dumps(request).encode("utf-8")
    conn: http.client.HTTPConnection | None = None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        conn.request("POST", "/mcp", body, {"Content-Type": "application/json"})
        conn.getresponse().read()
    except Exception:
        pass
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _analyse_one(
    file_path: str,
    *,
    new_database: bool,
    wait_timeout: int,
    idb_settle_secs: float,
) -> BatchFileResult:
    """Open one binary in autonomous mode, wait for analysis, then close it.

    Returns a *BatchFileResult* describing the outcome.
    """
    resolved = os.path.abspath(os.path.expanduser(file_path))
    if not os.path.isfile(resolved):
        return {
            "file": file_path,
            "status": "error",
            "message": f"File not found: {resolved}",
        }

    idb_path = _find_idb_path(resolved)

    launch_result = _get_launch_gui_instance()(
        resolved,
        autonomous=True,
        new_database=new_database,
        timeout=wait_timeout,
    )

    if not launch_result.get("success"):
        return {
            "file": file_path,
            "status": "error",
            "message": launch_result.get("error", "Failed to launch IDA"),
        }

    port: int | None = launch_result.get("port")

    # Wait for IDB to be written and settle (auto-analysis finished).
    ok = _wait_for_idb_stable(
        idb_path,
        settle_secs=idb_settle_secs,
        timeout=wait_timeout,
    )

    # Close the secondary instance (save already handled by autonomous mode,
    # but we send shutdown so IDA exits cleanly).
    if port is not None:
        _close_instance_rpc(port, save=True)

    actual_idb = idb_path if os.path.isfile(idb_path) else ""

    if not ok:
        return {
            "file": file_path,
            "status": "timeout",
            **({"port": port} if port is not None else {}),
            "pid": launch_result.get("pid", 0),
            "idb_path": actual_idb,
            "message": f"Analysis did not complete within {wait_timeout}s",
        }

    return {
        "file": file_path,
        "status": "ok",
        **({"port": port} if port is not None else {}),
        "pid": launch_result.get("pid", 0),
        "idb_path": actual_idb,
        "message": "Analysis complete",
    }


def _run_batch(
    candidates: list[str],
    *,
    new_database: bool,
    skip_existing_idb: bool,
    wait_timeout: int,
    idb_settle_secs: float,
) -> BatchAnalyzeResult:
    """Shared implementation used by both batch tools."""
    results: list[BatchFileResult] = []
    skipped = 0
    failed = 0

    for file_path in candidates:
        resolved = os.path.abspath(os.path.expanduser(file_path))

        if skip_existing_idb and not new_database:
            existing = _find_idb_path(resolved)
            if os.path.isfile(existing):
                results.append(
                    {
                        "file": file_path,
                        "status": "skipped",
                        "idb_path": existing,
                        "message": "IDB already exists",
                    }
                )
                skipped += 1
                continue

        result = _analyse_one(
            file_path,
            new_database=new_database,
            wait_timeout=wait_timeout,
            idb_settle_secs=idb_settle_secs,
        )
        results.append(result)
        if result["status"] in ("error", "timeout"):
            failed += 1

    processed = len(results) - skipped
    return {
        "success": failed == 0,
        "total": len(candidates),
        "processed": processed,
        "skipped": skipped,
        "failed": failed,
        "results": results,
    }


# ---------------------------------------------------------------------------
# Public MCP tools
# ---------------------------------------------------------------------------

@tool
def batch_analyze(
    files: Annotated[
        list[str],
        "Ordered list of absolute (or ~-relative) paths to binary files to analyse.",
    ],
    new_database: Annotated[
        bool,
        "Force creation of a fresh IDB even when one already exists (-c).",
    ] = False,
    skip_existing_idb: Annotated[
        bool,
        "Skip files that already have an IDB on disk (unless new_database is True).",
    ] = False,
    wait_timeout: Annotated[
        int,
        "Seconds to wait per file for IDA to finish auto-analysis (30-3600).",
    ] = 300,
    idb_settle_secs: Annotated[
        float,
        "Seconds the IDB mtime must stay unchanged to consider analysis done.",
    ] = 3.0,
) -> BatchAnalyzeResult:
    """Analyse a list of binary files sequentially in unattended (autonomous) mode.

    Each file is opened in a new secondary IDA instance with ``-A`` so no dialog
    boxes appear.  The tool waits for IDA's auto-analysis to finish (detected by
    the IDB file's write activity settling), saves the database, and closes the
    instance before moving to the next file.  The controller instance stays
    running throughout.

    Returns a summary with per-file status (``ok``, ``skipped``, ``error``,
    ``timeout``).
    """
    err = _controller_available()
    if err:
        return {"success": False, "error": err}

    if not files:
        return {
            "success": True,
            "total": 0,
            "processed": 0,
            "skipped": 0,
            "failed": 0,
            "results": [],
        }

    return _run_batch(
        [str(f) for f in files],
        new_database=new_database,
        skip_existing_idb=skip_existing_idb,
        wait_timeout=max(30, min(int(wait_timeout), 3600)),
        idb_settle_secs=max(1.0, float(idb_settle_secs)),
    )


@tool
def batch_analyze_directory(
    directory: Annotated[
        str,
        "Directory to scan for binary files (absolute or ~-relative path).",
    ],
    pattern: Annotated[
        str,
        "Glob filename pattern, e.g. '*.exe' or '*'. "
        "Matched files are further filtered by extension (see *extensions*).",
    ] = "*",
    recursive: Annotated[bool, "Scan subdirectories recursively."] = False,
    extensions: Annotated[
        list[str],
        "File extensions to include, e.g. ['.exe', '.dll']. "
        "Leave empty to use the built-in binary-extension list "
        "(.exe .dll .sys .so .elf .bin …).",
    ] = [],
    new_database: Annotated[
        bool,
        "Force creation of a fresh IDB even when one already exists (-c).",
    ] = False,
    skip_existing_idb: Annotated[
        bool,
        "Skip files that already have an IDB on disk (unless new_database is True). "
        "Default is True so already-analysed files are not re-processed.",
    ] = True,
    wait_timeout: Annotated[
        int,
        "Seconds to wait per file for IDA to finish auto-analysis (30-3600).",
    ] = 300,
    idb_settle_secs: Annotated[
        float,
        "Seconds the IDB mtime must stay unchanged to consider analysis done.",
    ] = 3.0,
    limit: Annotated[
        int,
        "Maximum number of files to process in one call (1-500).",
    ] = 100,
) -> BatchAnalyzeResult:
    """Scan a directory and analyse every matching binary in unattended (autonomous) mode.

    Files are sorted alphabetically (then by subdirectory) and processed one at
    a time.  Each is opened with ``-A`` (no dialogs), waited for auto-analysis to
    complete, saved, and closed before the next file starts.

    By default ``skip_existing_idb=True``: files that already have a ``.i64`` or
    ``.idb`` next to them are skipped.  Pass ``new_database=True`` to force a
    fresh analysis regardless.

    Returns a summary with per-file status (``ok``, ``skipped``, ``error``,
    ``timeout``).
    """
    err = _controller_available()
    if err:
        return {"success": False, "error": err}

    directory = os.path.abspath(os.path.expanduser(directory))
    if not os.path.isdir(directory):
        return {"success": False, "error": f"Directory not found: {directory}"}

    limit = max(1, min(int(limit), 500))

    # Build effective extension filter.
    if extensions:
        ext_filter: frozenset[str] = frozenset(
            e if e.startswith(".") else f".{e}" for e in extensions
        )
    else:
        ext_filter = _BINARY_EXTENSIONS

    # Collect candidates.
    if recursive:
        import pathlib
        candidates = sorted(
            str(p)
            for p in pathlib.Path(directory).rglob(pattern)
            if p.is_file()
            and os.path.splitext(p.name)[1].lower() in ext_filter
        )
    else:
        candidates = sorted(
            os.path.join(directory, name)
            for name in os.listdir(directory)
            if fnmatch.fnmatch(name, pattern)
            and os.path.isfile(os.path.join(directory, name))
            and os.path.splitext(name)[1].lower() in ext_filter
        )

    candidates = candidates[:limit]

    if not candidates:
        return {
            "success": True,
            "total": 0,
            "processed": 0,
            "skipped": 0,
            "failed": 0,
            "results": [],
        }

    return _run_batch(
        candidates,
        new_database=new_database,
        skip_existing_idb=skip_existing_idb,
        wait_timeout=max(30, min(int(wait_timeout), 3600)),
        idb_settle_secs=max(1.0, float(idb_settle_secs)),
    )
