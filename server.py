#!/usr/bin/env python3
"""Controlled MCP adapter for a self-hosted operations control plane."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import resource
import secrets
import shlex
import shutil
import signal
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Literal

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations


CONTROL_API_BASE = os.environ.get(
    "MCP_OPS_CONTROL_API", "http://127.0.0.1:8790/control-api"
).rstrip("/")
CONTROL_API_TIMEOUT = float(os.environ.get("MCP_OPS_CONTROL_TIMEOUT", "12"))
FULL_SHELL_ENABLED = os.environ.get("MCP_OPS_ENABLE_FULL_SHELL") == "1"
ROOT_SHELL_BRIDGE = "/usr/local/sbin/mcp-ops-toolkit-root-shell"
MAX_COMMAND_CHARS = 65_536
MAX_TIMEOUT_SECONDS = 300
MAX_OUTPUT_FILE_BYTES = 32 * 1024 * 1024
MAX_RETURNED_OUTPUT_BYTES = 96 * 1024
MAX_OUTPUT_PAGE_BYTES = 96 * 1024
MAX_ROOT_FILE_PAGE_BYTES = 96 * 1024
OUTPUT_RETENTION_SECONDS = 60 * 60
OUTPUT_SPOOL_DIR = Path(
    os.environ.get("MCP_OPS_OUTPUT_DIR", "/var/lib/mcp-ops-toolkit/shell-output")
)

OutputStream = Literal["stdout", "stderr"]
OutputEncoding = Literal["utf-8", "base64"]

ServiceName = str

ALLOWED_SERVICES: tuple[str, ...] = tuple(
    item.strip() for item in os.environ.get("MCP_OPS_SERVICE_ALLOWLIST", "").split(",")
    if item.strip()
)

EXPECTED_TOOL_NAMES: tuple[str, ...] = (
    "get_control_summary",
    "get_service_status",
    "get_scheduled_tasks",
    "get_cloud_summary",
    "refresh_fleet_status",
    "run_watchdog_scan",
    "restart_service",
    "create_control_backup",
    "verify_latest_backup",
    "read_shell_output",
    "read_root_file",
    "run_root_shell",
)

READ_ONLY = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)
CONTROL_WRITE = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
    openWorldHint=True,
)
IDEMPOTENT_CONTROL_WRITE = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=True,
)
FULL_SHELL = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=True,
)

mcp = FastMCP(
    "mcp-ops-toolkit",
    instructions=(
        "This server manages a self-hosted operations control host. Automatically translate "
        "requests into the narrowest equivalent structured tool before considering root shell. "
        "Use inspect_path/read_text_file/search_text instead of ls/find/cat/grep pipelines; "
        "use write_text_file/manage_path instead of heredocs, redirection, sed -i, cp, mv, or rm; "
        "use git_repo and run_project_task instead of shell command chains. Do not ask the user "
        "to choose when an equivalent structured operation exists. The high-risk root shell is "
        "a last-resort fallback only when no structured tool can express the intent. Before that "
        "fallback, explain impact, minimize scope, back up changes, and verify the result. Never "
        "print credentials or private keys unless the owner explicitly requests the exact value."
    ),
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[item.strip() for item in os.environ.get(
            "MCP_OPS_ALLOWED_HOSTS", "127.0.0.1:*,localhost:*"
        ).split(",") if item.strip()],
        allowed_origins=[item.strip() for item in os.environ.get(
            "MCP_OPS_ALLOWED_ORIGINS", ""
        ).split(",") if item.strip()],
    ),
)


def _safe_failure(code: str, message: str) -> dict[str, Any]:
    return {"success": False, "error_code": code, "message": message}


def _request(path: str, payload: dict[str, str] | None = None) -> dict[str, Any]:
    url = f"{CONTROL_API_BASE}/{path.lstrip('/')}"
    headers = {"Accept": "application/json"}
    data = None
    method = "GET"
    if payload is not None:
        method = "POST"
        headers["Content-Type"] = "application/json"
        headers["X-Control-Requested"] = "1"
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")

    request = urllib.request.Request(
        url,
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=CONTROL_API_TIMEOUT) as response:
            raw = response.read(256_000)
    except urllib.error.HTTPError as exc:
        if exc.code == 400:
            return _safe_failure("rejected", "控制面拒绝了该请求。")
        if exc.code == 403:
            return _safe_failure("forbidden", "控制面未授权该请求。")
        return _safe_failure("upstream_http_error", "control host 控制面返回错误。")
    except (urllib.error.URLError, TimeoutError):
        return _safe_failure("control_api_unavailable", "control host 控制面暂时不可用。")

    try:
        result = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return _safe_failure("invalid_response", "control host 控制面返回了无效响应。")
    if not isinstance(result, dict):
        return _safe_failure("invalid_response", "control host 控制面返回了无效响应。")
    return result


def _status() -> dict[str, Any]:
    return _request("status")


def _safe_service(item: Any) -> dict[str, Any]:
    if not isinstance(item, dict):
        return {}
    return {
        "unit": str(item.get("unit") or ""),
        "label": str(item.get("label") or ""),
        "active": bool(item.get("active")),
        "healthy": bool(item.get("healthy")),
        "status": str(item.get("status") or "unknown")[:64],
        "checked_at": item.get("checked_at"),
    }


def _safe_task(item: Any) -> dict[str, Any]:
    if not isinstance(item, dict):
        return {}
    return {
        "id": str(item.get("id") or ""),
        "label": str(item.get("label") or ""),
        "schedule": str(item.get("schedule") or ""),
        "present": bool(item.get("present")),
        "enabled": bool(item.get("enabled")),
        "last_run_at": item.get("last_run_at"),
    }


def _action(action: str, target: str = "") -> dict[str, Any]:
    raw = _request("action", {"action": action, "target": target})
    if not raw.get("success"):
        return _safe_failure(
            str(raw.get("error_code") or "action_failed"),
            str(raw.get("message") or "control host 控制操作失败。")[:200],
        )
    return {
        "success": True,
        "message": str(raw.get("message") or "操作已完成。")[:200],
    }


def _limit_shell_output() -> None:
    resource.setrlimit(
        resource.RLIMIT_FSIZE,
        (MAX_OUTPUT_FILE_BYTES, MAX_OUTPUT_FILE_BYTES),
    )


def _read_bounded_output(handle: Any) -> tuple[str, int, bool]:
    handle.flush()
    handle.seek(0, os.SEEK_END)
    size = handle.tell()
    handle.seek(0)
    if size <= MAX_RETURNED_OUTPUT_BYTES:
        raw = handle.read()
        truncated = False
    else:
        half = MAX_RETURNED_OUTPUT_BYTES // 2
        prefix = handle.read(half)
        handle.seek(max(0, size - half))
        suffix = handle.read(half)
        raw = (
            prefix
            + (
                "\n\n[... preview shortened by MCP gateway; "
                f"{size - len(prefix) - len(suffix)} bytes omitted. "
                "Use read_shell_output with output_id for the complete stream ...]\n\n"
            ).encode()
            + suffix
        )
        truncated = True
    return raw.decode("utf-8", errors="replace"), size, truncated


def _ensure_output_spool() -> None:
    OUTPUT_SPOOL_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(OUTPUT_SPOOL_DIR, 0o700)


def _cleanup_output_spool(now: float | None = None) -> None:
    _ensure_output_spool()
    cutoff = (now if now is not None else time.time()) - OUTPUT_RETENTION_SECONDS
    for candidate in OUTPUT_SPOOL_DIR.iterdir():
        try:
            if candidate.is_dir() and candidate.stat().st_mtime < cutoff:
                shutil.rmtree(candidate)
        except (FileNotFoundError, OSError):
            continue


def _valid_output_id(output_id: str) -> bool:
    return (
        isinstance(output_id, str)
        and len(output_id) == 32
        and all(ch in "0123456789abcdef" for ch in output_id)
    )


def _output_dir(output_id: str) -> Path | None:
    if not _valid_output_id(output_id):
        return None
    root = OUTPUT_SPOOL_DIR.resolve(strict=False)
    candidate = (OUTPUT_SPOOL_DIR / output_id).resolve(strict=False)
    return candidate if candidate.parent == root else None


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _utf8_safe(raw: bytes) -> tuple[str, int]:
    for trim in range(0, min(4, len(raw)) + 1):
        candidate = raw if trim == 0 else raw[:-trim]
        try:
            return candidate.decode("utf-8"), len(candidate)
        except UnicodeDecodeError as exc:
            if exc.end < len(candidate):
                break
    return raw.decode("utf-8", errors="replace"), len(raw)


def _encode_page(raw: bytes, encoding: OutputEncoding) -> tuple[str, int]:
    if encoding == "base64":
        return base64.b64encode(raw).decode("ascii"), len(raw)
    return _utf8_safe(raw)


def _run_root_capture(command: str, timeout_seconds: int = 30) -> tuple[int, bytes, bytes] | None:
    try:
        completed = subprocess.run(
            ["sudo", "-n", ROOT_SHELL_BRIDGE, "/", command],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout_seconds,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None
    return completed.returncode, completed.stdout, completed.stderr


def _validate_shell_request(
    command: str,
    timeout_seconds: int,
    working_directory: str,
) -> dict[str, Any] | None:
    if not FULL_SHELL_ENABLED:
        return _safe_failure(
            "full_shell_disabled",
            "完整 Shell 未在当前 MCP 传输上启用。",
        )
    if not isinstance(command, str) or not command.strip():
        return _safe_failure("invalid_command", "Shell 命令不能为空。")
    if len(command) > MAX_COMMAND_CHARS:
        return _safe_failure(
            "command_too_long",
            f"Shell 命令不能超过 {MAX_COMMAND_CHARS} 个字符。",
        )
    if not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= MAX_TIMEOUT_SECONDS:
        return _safe_failure(
            "invalid_timeout",
            f"超时时间必须为 1–{MAX_TIMEOUT_SECONDS} 秒。",
        )
    if (
        not isinstance(working_directory, str)
        or not working_directory.startswith("/")
        or "\x00" in working_directory
        or len(working_directory) > 4096
    ):
        return _safe_failure(
            "invalid_working_directory",
            "工作目录必须是有效的绝对路径。",
        )
    return None


@mcp.tool(
    title="查看控制面摘要",
    description=(
        "查看 control host 控制中枢、受管服务、计划任务和备份的安全摘要。"
        "结果不会包含 IP、日志、通知配置、TOTP 或凭据。"
    ),
    annotations=READ_ONLY,
    structured_output=True,
)
def get_control_summary() -> dict[str, Any]:
    raw = _status()
    if not raw.get("success"):
        return _safe_failure(
            str(raw.get("error_code") or "status_failed"),
            str(raw.get("message") or "无法读取控制面状态。")[:200],
        )

    services = [
        service
        for service in (_safe_service(item) for item in raw.get("services") or [])
        if service.get("unit") in ALLOWED_SERVICES
    ]
    tasks = [
        task
        for task in (_safe_task(item) for item in raw.get("tasks") or [])
        if task.get("id")
    ]
    backups = raw.get("backups") if isinstance(raw.get("backups"), dict) else {}
    archives = backups.get("archives") if isinstance(backups.get("archives"), list) else []
    latest = archives[0] if archives and isinstance(archives[0], dict) else {}
    watchdog = raw.get("watchdog") if isinstance(raw.get("watchdog"), dict) else {}

    return {
        "success": True,
        "server_time": raw.get("server_time"),
        "watchdog": {
            "healthy": int(watchdog.get("healthy") or 0),
            "total": int(watchdog.get("total") or 0),
            "last_scan_at": watchdog.get("last_scan_at"),
        },
        "services": services,
        "tasks": tasks,
        "backup": {
            "retention": int(backups.get("retention") or 0),
            "archive_count": len(archives),
            "latest_created_at": latest.get("created_at"),
            "latest_size_bytes": int(latest.get("size") or 0),
        },
    }


@mcp.tool(
    title="查看服务状态",
    description="查看一个受管 systemd 服务的当前状态，不读取日志。",
    annotations=READ_ONLY,
    structured_output=True,
)
def get_service_status(service: ServiceName) -> dict[str, Any]:
    if service not in ALLOWED_SERVICES:
        return _safe_failure("service_not_allowed", "该服务不在 MCP 白名单中。")
    raw = _status()
    if not raw.get("success"):
        return _safe_failure("status_failed", "无法读取控制面状态。")
    for item in raw.get("services") or []:
        safe = _safe_service(item)
        if safe.get("unit") == service:
            return {"success": True, "service": safe}
    return _safe_failure("service_not_found", "控制面未返回该服务。")


@mcp.tool(
    title="查看计划任务",
    description="查看 control host 控制中枢已登记的计划任务及启用状态；不能修改任务。",
    annotations=READ_ONLY,
    structured_output=True,
)
def get_scheduled_tasks() -> dict[str, Any]:
    raw = _status()
    if not raw.get("success"):
        return _safe_failure("status_failed", "无法读取控制面状态。")
    tasks = [
        task
        for task in (_safe_task(item) for item in raw.get("tasks") or [])
        if task.get("id")
    ]
    return {"success": True, "tasks": tasks}


@mcp.tool(
    title="查看云资源摘要",
    description=(
        "查看控制面已知的云厂商、节点在线状态和 Azure 流量用量摘要。"
        "不返回 IP、订阅标识、账单错误详情或凭据。"
    ),
    annotations=READ_ONLY,
    structured_output=True,
)
def get_cloud_summary() -> dict[str, Any]:
    raw = _status()
    if not raw.get("success"):
        return _safe_failure("status_failed", "无法读取控制面状态。")
    cloud = raw.get("cloud") if isinstance(raw.get("cloud"), dict) else {}

    accounts: list[dict[str, Any]] = []
    for item in cloud.get("accounts") or []:
        if not isinstance(item, dict):
            continue
        accounts.append(
            {
                "label": str(item.get("label") or "Azure"),
                "quota_gb": float(item.get("quota_gb") or 0),
                "out_gb": float(item.get("out_gb") or 0),
                "remaining_gb": float(item.get("remaining_gb") or 0),
                "percent": float(item.get("percent") or 0),
                "nodes": [
                    {
                        "name": str(node.get("name") or ""),
                        "out_gb": float(node.get("out_gb") or 0),
                        "in_gb": float(node.get("in_gb") or 0),
                    }
                    for node in item.get("nodes") or []
                    if isinstance(node, dict)
                ],
            }
        )

    providers: list[dict[str, Any]] = []
    for item in cloud.get("providers") or []:
        if not isinstance(item, dict):
            continue
        providers.append(
            {
                "id": str(item.get("id") or ""),
                "label": str(item.get("label") or ""),
                "resource_count": int(item.get("resource_count") or 0),
                "nodes": [
                    {
                        "name": str(node.get("name") or ""),
                        "online": bool(node.get("online")),
                    }
                    for node in item.get("nodes") or []
                    if isinstance(node, dict)
                ],
            }
        )

    return {
        "success": True,
        "month": cloud.get("month"),
        "cached_at": cloud.get("cached_at"),
        "azure_accounts": accounts,
        "providers": providers,
    }


@mcp.tool(
    title="刷新 VPS 状态",
    description="要求 control host 控制面立即重新采集受管 VPS 状态。",
    annotations=IDEMPOTENT_CONTROL_WRITE,
    structured_output=True,
)
def refresh_fleet_status() -> dict[str, Any]:
    return _action("refresh_status", "fleet")


@mcp.tool(
    title="执行自愈巡检",
    description=(
        "立即运行一次 control host 服务看门狗。看门狗可能按既有策略恢复异常服务，"
        "但不能执行任意命令。"
    ),
    annotations=CONTROL_WRITE,
    structured_output=True,
)
def run_watchdog_scan() -> dict[str, Any]:
    return _action("watchdog_scan", "services")


@mcp.tool(
    title="重启白名单服务",
    description=(
        "重启一个明确列入白名单的 control host systemd 服务。"
        "调用前应先读取该服务状态，并使用返回的精确 unit 名。"
    ),
    annotations=CONTROL_WRITE,
    structured_output=True,
)
def restart_service(service: ServiceName) -> dict[str, Any]:
    if service not in ALLOWED_SERVICES:
        return _safe_failure("service_not_allowed", "该服务不在 MCP 重启白名单中。")
    return _action("restart_service", service)


@mcp.tool(
    title="创建控制面备份",
    description="立即创建一份 control host 控制中枢备份。",
    annotations=CONTROL_WRITE,
    structured_output=True,
)
def create_control_backup() -> dict[str, Any]:
    return _action("create_backup", "control-plane")


@mcp.tool(
    title="校验最新备份",
    description="校验 control host 控制中枢最新备份归档是否可读取。",
    annotations=READ_ONLY,
    structured_output=True,
)
def verify_latest_backup() -> dict[str, Any]:
    return _action("verify_backup", "latest")


@mcp.tool(
    title="分页读取 Shell 完整输出",
    description=(
        "读取 run_root_shell 保存的完整 stdout 或 stderr。"
        "按 next_offset 分页读取，直到 next_offset 为 null；记录默认保留一小时。"
    ),
    annotations=READ_ONLY,
    structured_output=True,
)
def read_shell_output(
    output_id: str,
    stream: OutputStream = "stdout",
    offset: int = 0,
    max_bytes: int = 65_536,
    encoding: OutputEncoding = "utf-8",
) -> dict[str, Any]:
    if not _valid_output_id(output_id):
        return _safe_failure("invalid_output_id", "output_id 格式无效。")
    if stream not in ("stdout", "stderr"):
        return _safe_failure("invalid_stream", "stream 只能是 stdout 或 stderr。")
    if not isinstance(offset, int) or offset < 0:
        return _safe_failure("invalid_offset", "offset 必须是非负整数。")
    if not isinstance(max_bytes, int) or not 1 <= max_bytes <= MAX_OUTPUT_PAGE_BYTES:
        return _safe_failure("invalid_page_size", f"max_bytes 必须为 1–{MAX_OUTPUT_PAGE_BYTES}。")
    if encoding not in ("utf-8", "base64"):
        return _safe_failure("invalid_encoding", "encoding 只能是 utf-8 或 base64。")

    _cleanup_output_spool()
    directory = _output_dir(output_id)
    if directory is None:
        return _safe_failure("invalid_output_id", "output_id 格式无效。")
    path = directory / stream
    metadata_path = directory / "metadata.json"
    if not path.is_file() or not metadata_path.is_file():
        return _safe_failure("output_not_found", "输出记录不存在或已过期。")
    try:
        size = path.stat().st_size
        if offset > size:
            return _safe_failure("offset_out_of_range", "offset 超出输出长度。")
        with path.open("rb") as handle:
            handle.seek(offset)
            raw = handle.read(max_bytes)
        content, consumed = _encode_page(raw, encoding)
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return _safe_failure("output_read_failed", "无法读取保存的输出。")
    end = offset + consumed
    return {
        "success": True,
        "output_id": output_id,
        "stream": stream,
        "encoding": encoding,
        "content": content,
        "start_offset": offset,
        "end_offset": end,
        "next_offset": end if end < size else None,
        "total_bytes": size,
        "sha256": metadata.get(f"{stream}_sha256"),
        "expires_at_epoch": metadata.get("expires_at_epoch"),
    }


@mcp.tool(
    title="分页读取 root 文件",
    description=(
        "以 root 权限分页读取普通文件。使用 next_offset 可完整读取大文件；"
        "utf-8 用于文本，base64 用于二进制。拒绝目录、设备、FIFO 和套接字。"
    ),
    annotations=READ_ONLY,
    structured_output=True,
)
async def read_root_file(
    path: str,
    offset: int = 0,
    max_bytes: int = 65_536,
    encoding: OutputEncoding = "utf-8",
) -> dict[str, Any]:
    if not FULL_SHELL_ENABLED:
        return _safe_failure("full_shell_disabled", "root 文件读取未在当前 MCP 传输上启用。")
    if not isinstance(path, str) or not path.startswith("/") or "\x00" in path or len(path) > 4096:
        return _safe_failure("invalid_path", "path 必须是有效的绝对路径。")
    if not isinstance(offset, int) or offset < 0:
        return _safe_failure("invalid_offset", "offset 必须是非负整数。")
    if not isinstance(max_bytes, int) or not 1 <= max_bytes <= MAX_ROOT_FILE_PAGE_BYTES:
        return _safe_failure("invalid_page_size", f"max_bytes 必须为 1–{MAX_ROOT_FILE_PAGE_BYTES}。")
    if encoding not in ("utf-8", "base64"):
        return _safe_failure("invalid_encoding", "encoding 只能是 utf-8 或 base64。")

    reader = (
        "import base64,hashlib,json,os,stat,sys\n"
        "p=sys.argv[1];o=int(sys.argv[2]);n=int(sys.argv[3])\n"
        "i=os.stat(p)\n"
        "assert stat.S_ISREG(i.st_mode),'target is not a regular file'\n"
        "assert o<=i.st_size,'offset out of range'\n"
        "h=hashlib.sha256()\n"
        "f=open(p,'rb')\n"
        "[h.update(b) for b in iter(lambda:f.read(1048576),b'')]\n"
        "f.close();f=open(p,'rb');f.seek(o);c=f.read(n);f.close()\n"
        "print(json.dumps({'size':i.st_size,'mtime_ns':i.st_mtime_ns,'mode':stat.S_IMODE(i.st_mode),'sha256':h.hexdigest(),'chunk':base64.b64encode(c).decode('ascii')},separators=(',',':')))"
    )
    command = " ".join([
        "/usr/bin/python3", "-c", shlex.quote(reader), shlex.quote(path), str(offset), str(max_bytes)
    ])
    captured = await asyncio.to_thread(_run_root_capture, command)
    if captured is None:
        return _safe_failure("root_read_failed", "无法启动 root 文件读取。")
    code, stdout, stderr = captured
    if code != 0:
        return _safe_failure("root_read_failed", stderr.decode("utf-8", errors="replace").strip()[:300] or "root 文件读取失败。")
    try:
        result = json.loads(stdout)
        raw = base64.b64decode(result["chunk"], validate=True)
        content, consumed = _encode_page(raw, encoding)
        size = int(result["size"])
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        return _safe_failure("invalid_root_read_response", "root 文件读取返回无效数据。")
    end = offset + consumed
    return {
        "success": True,
        "path": path,
        "encoding": encoding,
        "content": content,
        "start_offset": offset,
        "end_offset": end,
        "next_offset": end if end < size else None,
        "total_bytes": size,
        "sha256": result.get("sha256"),
        "mtime_ns": result.get("mtime_ns"),
        "mode": result.get("mode"),
    }


def _run_root_shell_sync(
    command: str,
    timeout_seconds: int = 60,
    working_directory: str = "/root",
) -> dict[str, Any]:
    _cleanup_output_spool()
    output_id = secrets.token_hex(16)
    directory = OUTPUT_SPOOL_DIR / output_id
    directory.mkdir(mode=0o700)
    stdout_path = directory / "stdout"
    stderr_path = directory / "stderr"
    request_id = hashlib.sha256(command.encode("utf-8")).hexdigest()[:12]
    started = time.monotonic()
    created_at = time.time()
    timed_out = False

    try:
        with stdout_path.open("w+b") as stdout_file, stderr_path.open("w+b") as stderr_file:
            os.chmod(stdout_path, 0o600)
            os.chmod(stderr_path, 0o600)
            process = subprocess.Popen(
                ["sudo", "-n", ROOT_SHELL_BRIDGE, working_directory, command],
                stdin=subprocess.DEVNULL,
                stdout=stdout_file,
                stderr=stderr_file,
                start_new_session=True,
                preexec_fn=_limit_shell_output,
            )
            try:
                exit_code = process.wait(timeout=timeout_seconds)
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                exit_code = process.wait()
            stdout, stdout_bytes, stdout_truncated = _read_bounded_output(stdout_file)
            stderr, stderr_bytes, stderr_truncated = _read_bounded_output(stderr_file)
    except FileNotFoundError:
        shutil.rmtree(directory, ignore_errors=True)
        return _safe_failure("shell_bridge_missing", "完整 Shell bridge 尚未安装。")
    except OSError as exc:
        shutil.rmtree(directory, ignore_errors=True)
        return _safe_failure("shell_start_failed", f"无法启动完整 Shell：{type(exc).__name__}")

    metadata = {
        "output_id": output_id,
        "request_id": request_id,
        "created_at_epoch": created_at,
        "expires_at_epoch": created_at + OUTPUT_RETENTION_SECONDS,
        "stdout_sha256": _sha256_file(stdout_path),
        "stderr_sha256": _sha256_file(stderr_path),
    }
    metadata_path = directory / "metadata.json"
    metadata_path.write_text(json.dumps(metadata, separators=(",", ":")), encoding="utf-8")
    os.chmod(metadata_path, 0o600)

    return {
        "success": exit_code == 0 and not timed_out,
        "request_id": request_id,
        "output_id": output_id,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "duration_seconds": round(time.monotonic() - started, 3),
        "working_directory": working_directory,
        "stdout": stdout,
        "stderr": stderr,
        "stdout_bytes": stdout_bytes,
        "stderr_bytes": stderr_bytes,
        "output_truncated": stdout_truncated or stderr_truncated,
        "complete_output_available": True,
        "output_expires_at_epoch": metadata["expires_at_epoch"],
        "output_file_limit_bytes": MAX_OUTPUT_FILE_BYTES,
    }


@mcp.tool(
    title="执行完整 root Shell",
    description=(
        "在 control host 本地控制机上以 root 身份执行任意非交互式 Bash 命令。"
        "该工具拥有完整主机权限，并可能通过现有 SSH 配置访问其他主机。"
        "它可能读取或修改任意文件、服务和云资源，属于高风险破坏性操作。"
        "优先使用结构化工具；调用前说明命令和影响，修改前备份，调用后验证。"
    ),
    annotations=FULL_SHELL,
    structured_output=True,
)
async def run_root_shell(
    command: str,
    timeout_seconds: int = 60,
    working_directory: str = "/root",
) -> dict[str, Any]:
    validation_error = _validate_shell_request(command, timeout_seconds, working_directory)
    if validation_error is not None:
        return validation_error
    return await asyncio.to_thread(
        _run_root_shell_sync,
        command,
        timeout_seconds,
        working_directory,
    )



if __name__ == "__main__":
    mcp.run(transport="stdio")
