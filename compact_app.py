#!/usr/bin/env python3
"""Compact ten-tool MCP facade for ChatGPT tool-scan compatibility."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Literal

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import TextContent, ToolAnnotations
from pydantic import BaseModel

import azure_tools
import cloudflare_tools
import file_content
import safe_ops
import secret_tools
import server
import ssh_tools

ReadOnly = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
Write = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=True)
Destructive = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True)

class FileAwareFastMCP(FastMCP):
    async def list_tools(self):
        tools = await super().list_tools()
        for tool in tools:
            meta = tool.meta or {}
            paths = meta.get("file_arg_rewrite_paths")
            if paths:
                tool.file_arg_rewrite_paths = paths
        return tools


mcp = FileAwareFastMCP(
    "mcp-ops-toolkit",
    instructions=(
        "This server exposes compact infrastructure tools, a local control-host terminal, and a structured SSH adapter. "
        "For every remote Linux host operation, use ssh_session, ssh_exec, ssh_io, and sftp_ops. "
        "Remote credentials are resolved only from predefined host aliases; never invoke ssh or scp through root_ops. "
        "Prefer argv execution, and upload a script before running complex multi-step shell logic. "
        "Use root_ops only for the local control host itself."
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


def fail(code: str, message: str) -> dict[str, Any]:
    return {"success": False, "error_code": code, "message": message}


class ChatGPTFileReference(BaseModel):
    download_url: str
    file_id: str
    mime_type: str | None = None
    file_name: str | None = None


def _save_chatgpt_file_reference(
    file: ChatGPTFileReference,
    destination: str,
    overwrite: bool,
    create_backup: bool,
    expected_sha256: str | None,
    mode: int,
    max_bytes: int,
) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(file.download_url)
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme != "https" or not hostname:
        return fail("invalid_download_url", "file download URL must use HTTPS")
    trusted_oai = hostname == "files.oaiusercontent.com" or hostname.endswith(".oaiusercontent.com")
    trusted_mount = hostname.startswith("oaisdmnt") and hostname.endswith(".blob.core.windows.net")
    if not (trusted_oai or trusted_mount):
        return fail("untrusted_file_host", f"file download host is not allowlisted: {hostname}")
    if max_bytes < 1 or max_bytes > 536870912:
        return fail("invalid_max_bytes", "max_bytes must be between 1 and 536870912")

    temp_root = Path("/var/lib/mcp-ops-toolkit/file-inputs")
    temp_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temp_name = tempfile.mkstemp(prefix="chatgpt-file-", dir=str(temp_root))
    temp_path = Path(temp_name)
    try:
        request = urllib.request.Request(
            file.download_url,
            headers={
                "User-Agent": "mcp-ops-toolkit/1.0",
                "Accept": "application/octet-stream,*/*",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=90) as response, os.fdopen(fd, "wb") as output:
                declared_length = response.headers.get("Content-Length")
                if declared_length is not None:
                    try:
                        if int(declared_length) > max_bytes:
                            return fail("file_too_large", f"declared file size exceeds {max_bytes}")
                    except ValueError:
                        pass
                total = 0
                while True:
                    chunk = response.read(min(1024 * 1024, max_bytes - total + 1))
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        return fail("file_too_large", f"downloaded file exceeds {max_bytes}")
                    output.write(chunk)
                output.flush()
                os.fsync(output.fileno())
        except urllib.error.HTTPError as exc:
            os.close(fd)
            return fail("file_download_failed", f"OpenAI file host returned HTTP {exc.code}")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            try:
                os.close(fd)
            except OSError:
                pass
            return fail("file_download_failed", type(exc).__name__)

        result = safe_ops._run(
            {
                "action": "import_file",
                "source": str(temp_path),
                "path": destination,
                "overwrite": overwrite,
                "create_backup": create_backup,
                "expected_sha256": expected_sha256,
                "mode": mode,
                "max_bytes": max_bytes,
            },
            320,
        )
        if result.get("success"):
            result["file_id"] = file.file_id
            result["file_name"] = file.file_name
            result["mime_type"] = file.mime_type
        return result
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            temp_path.unlink()
        except FileNotFoundError:
            pass


@mcp.tool(
    title="Control summaries",
    description="Read control host control, cloud, or scheduled-task summaries. action: summary, cloud, tasks.",
    annotations=ReadOnly,
    structured_output=True,
)
def control_ops(action: Literal["summary", "cloud", "tasks"] = "summary") -> dict[str, Any]:
    if action == "summary":
        return server.get_control_summary()
    if action == "cloud":
        return server.get_cloud_summary()
    return server.get_scheduled_tasks()


@mcp.tool(
    title="Azure operations",
    description=(
        "Structured Azure actions without arbitrary shell. action: account, subscriptions, "
        "list_resources, vm_show, vm_power, nsg_rules."
    ),
    annotations=Destructive,
    structured_output=True,
)
def azure_ops(
    action: Literal["account", "subscriptions", "list_resources", "vm_show", "vm_power", "nsg_rules"],
    account: azure_tools.AzureAccount = "default",
    resource_kind: azure_tools.AzureResourceKind | None = None,
    resource_group: str | None = None,
    vm_name: str | None = None,
    power_action: azure_tools.VmPowerAction | None = None,
    nsg_name: str | None = None,
) -> dict[str, Any]:
    if action == "account":
        return azure_tools._run(account, "account")
    if action == "subscriptions":
        return azure_tools._run(account, "subscriptions")
    if action == "list_resources":
        if not resource_kind:
            return fail("resource_kind_required", "list_resources requires resource_kind")
        return azure_tools._run(account, resource_kind)
    if action == "vm_show":
        if not resource_group or not vm_name:
            return fail("vm_required", "vm_show requires resource_group and vm_name")
        return azure_tools._run(account, "vm-show", resource_group, vm_name)
    if action == "vm_power":
        if not resource_group or not vm_name or not power_action:
            return fail("vm_power_required", "vm_power requires resource_group, vm_name, and power_action")
        return azure_tools._run(account, "vm-power", power_action, resource_group, vm_name, timeout=180)
    if not resource_group or not nsg_name:
        return fail("nsg_required", "nsg_rules requires resource_group and nsg_name")
    return azure_tools._run(account, "nsg-rules", resource_group, nsg_name)


@mcp.tool(
    title="Cloudflare operations",
    description=(
        "Structured Cloudflare actions using a stored credential alias. action: verify, zones, "
        "dns_list, dns_upsert, dns_delete, purge_cache."
    ),
    annotations=Destructive,
    structured_output=True,
)
def cloudflare_ops(
    action: Literal["verify", "zones", "dns_list", "dns_upsert", "dns_delete", "purge_cache"],
    credential: str = "default",
    zone: str | None = None,
    record_type: Literal["A", "AAAA", "CNAME", "TXT"] | None = None,
    name: str | None = None,
    content: str | None = None,
    proxied: bool = False,
    ttl: int = 1,
) -> dict[str, Any]:
    if action == "verify":
        return cloudflare_tools.run_bridge(credential, "verify-token")
    if action == "zones":
        return cloudflare_tools.run_bridge(credential, "zones")
    if not zone:
        return fail("zone_required", f"{action} requires zone")
    if action == "dns_list":
        return cloudflare_tools.run_bridge(credential, "dns-records", zone)
    if action == "purge_cache":
        return cloudflare_tools.run_bridge(credential, "purge-cache", zone)
    if not record_type or not name:
        return fail("record_required", f"{action} requires record_type and name")
    if action == "dns_delete":
        return cloudflare_tools.run_bridge(credential, "dns-delete", zone, record_type, name)
    if content is None:
        return fail("content_required", "dns_upsert requires content")
    return cloudflare_tools.run_bridge(
        credential, "dns-upsert", zone, record_type, name, content,
        "true" if proxied else "false", str(ttl),
    )


def _prepare_secret(alias: str) -> dict[str, Any]:
    if not secret_tools.valid_alias(alias):
        return fail("invalid_alias", "invalid secret alias")
    key_result = secret_tools.run_broker("public-key")
    if not key_result.get("success"):
        return key_result
    key_data = key_result.get("data")
    if not isinstance(key_data, dict):
        return fail("invalid_public_key", "secret broker returned invalid public key")
    now = int(time.time())
    secret_tools.cleanup_sessions(now)
    upload_id = secrets.token_urlsafe(24)
    expires_at = now + secret_tools.SESSION_TTL_SECONDS
    aad = f"{upload_id}:{alias}:{expires_at}"
    session = {"upload_id": upload_id, "alias": alias, "expires_at": expires_at, "aad": aad}
    secret_tools.UPLOAD_ROOT.mkdir(parents=True, exist_ok=True)
    path = secret_tools.UPLOAD_ROOT / f"{upload_id}.json"
    temp = secret_tools.UPLOAD_ROOT / f".{upload_id}.{os.getpid()}.tmp"
    temp.write_text(json.dumps(session, separators=(",", ":")), encoding="utf-8")
    os.chmod(temp, 0o600)
    os.replace(temp, path)
    return {
        "success": True, "upload_id": upload_id, "alias": alias, "expires_at": expires_at,
        "aad": aad, "algorithm": key_data.get("algorithm"),
        "public_key_pem": key_data.get("public_key_pem"), "fingerprint": key_data.get("fingerprint"),
    }


@mcp.tool(
    title="Filesystem operations",
    description=(
        "Preferred structured replacement for ls/find/tree/cat/head/tail/grep/rg/heredoc/sed -i/"
        "cp/mv/rm. action: inspect, read, search, write, copy, move, trash."
    ),
    annotations=Destructive,
    structured_output=True,
)
def filesystem_ops(
    action: Literal["inspect", "read", "search", "write", "copy", "move", "trash"],
    path: str,
    destination: str | None = None,
    query: str | None = None,
    content: str | None = None,
    file_glob: str = "*",
    start_line: int = 1,
    end_line: int = 200,
    max_depth: int = 2,
    max_entries: int = 200,
    max_results: int = 100,
    expected_sha256: str | None = None,
    create_backup: bool = True,
    mode: int = 0o644,
) -> dict[str, Any]:
    if action == "inspect":
        return safe_ops._run({"action":"list","path":path,"max_depth":max_depth,"max_entries":max_entries})
    if action == "read":
        return safe_ops._run({"action":"read","path":path,"start_line":start_line,"end_line":end_line})
    if action == "search":
        if query is None:
            return fail("query_required", "search requires query")
        return safe_ops._run({"action":"search","path":path,"query":query,"file_glob":file_glob,"max_results":max_results})
    if action == "write":
        if content is None:
            return fail("content_required", "write requires content")
        return safe_ops._run({
            "action":"write", "path":path,
            "content_b64":base64.b64encode(content.encode("utf-8")).decode("ascii"),
            "expected_sha256":expected_sha256, "create_backup":create_backup, "mode":mode,
        })
    operation = action
    if action in ("copy", "move") and not destination:
        return fail("destination_required", f"{action} requires destination")
    return safe_ops._run({
        "action":"manage", "operation":operation, "source":path,
        "destination":destination, "create_backup":create_backup,
    })


@mcp.tool(
    title="Development operations",
    description=(
        "Run bounded Git, Python, Node, and npm development operations on control host without shell composition. "
        "Supported Git operations: status, pull, fetch, diff, log, show, switch, checkout, add, commit, push, rev-parse. "
        "Relative Python or Node script paths are resolved inside working_directory. Use root_ops for all other commands."
    ),
    annotations=Destructive,
    structured_output=True,
)
def development_ops(
    action: Literal["git", "project"],
    working_directory: str,
    operation: str,
    args: list[str] | None = None,
    runtime: Literal["python3", "node", "npm"] | None = None,
    script: str | None = None,
    timeout_seconds: int = 120,
) -> dict[str, Any]:
    if action == "git":
        operation_map = {
            "status": "status",
            "pull": "pull_ff",
            "fetch": "fetch",
            "diff": "diff",
            "log": "log",
            "show": "show",
            "switch": "switch",
            "checkout": "switch",
            "add": "add",
            "commit": "commit",
            "push": "push",
            "rev-parse": "rev_parse",
            "rev_parse": "rev_parse",
        }
        internal_operation = operation_map.get(operation)
        if internal_operation is None:
            return fail(
                "git_operation_not_allowed",
                f"unsupported structured Git operation: {operation}; use root_ops for unrestricted Git",
            )
        return safe_ops._run({
            "action":"git", "repo":working_directory, "operation":internal_operation,
            "args":args or [], "timeout_seconds":timeout_seconds,
        }, timeout_seconds + 20)
    if runtime not in ("python3", "node", "npm"):
        return fail("runtime_required", "project requires runtime python3, node, or npm")
    if runtime in ("python3", "node") and not script:
        return fail("script_required", f"{runtime} requires script")
    resolved_script = script
    if script and not os.path.isabs(script):
        resolved_script = str(Path(working_directory) / script)
    npm_allowed = {"ci", "install", "test", "run"}
    if runtime == "npm" and operation not in npm_allowed:
        return fail("npm_operation_not_allowed", f"unsupported npm operation: {operation}")
    return safe_ops._run({
        "action":"project", "working_directory":working_directory, "runtime":runtime,
        "script":resolved_script, "operation":operation, "args":args or [],
        "timeout_seconds":timeout_seconds,
    }, timeout_seconds + 20)


@mcp.tool(
    title="Fleet operations",
    description="Run a bounded fleet action. action: refresh_status or watchdog_scan.",
    annotations=Write,
    structured_output=True,
)
def fleet_ops(action: Literal["refresh_status", "watchdog_scan"]) -> dict[str, Any]:
    return server.refresh_fleet_status() if action == "refresh_status" else server.run_watchdog_scan()


@mcp.tool(
    title="Managed service operations",
    description="Get status or restart one allowlisted systemd service. Read status before restart.",
    annotations=Write,
    structured_output=True,
)
def service_ops(
    action: Literal["status", "restart"],
    service: str,
) -> dict[str, Any]:
    return server.get_service_status(service) if action == "status" else server.restart_service(service)


@mcp.tool(
    title="Control backup operations",
    description="Create a control-plane backup or verify the latest backup. action: create or verify.",
    annotations=Write,
    structured_output=True,
)
def backup_ops(action: Literal["create", "verify"]) -> dict[str, Any]:
    return server.create_control_backup() if action == "create" else server.verify_latest_backup()


@mcp.tool(
    title="Secret broker operations",
    description="Manage encrypted secret aliases. action: prepare, store, list, exists, delete.",
    annotations=Destructive,
    structured_output=True,
)
def secret_ops(
    action: Literal["prepare", "store", "list", "exists", "delete"],
    alias: str | None = None,
    upload_id: str | None = None,
    wrapped_key: str | None = None,
    nonce: str | None = None,
    ciphertext: str | None = None,
) -> dict[str, Any]:
    if action == "list":
        return secret_tools.run_broker("list")
    if not alias or not secret_tools.valid_alias(alias):
        return fail("valid_alias_required", f"{action} requires a valid alias")
    if action == "prepare":
        return _prepare_secret(alias)
    if action == "exists":
        return secret_tools.run_broker("exists", alias)
    if action == "delete":
        return secret_tools.run_broker("delete", alias)
    values = (upload_id, wrapped_key, nonce, ciphertext)
    if not all(isinstance(v, str) and v for v in values):
        return fail("encrypted_fields_required", "store requires upload_id, wrapped_key, nonce, and ciphertext")
    if not secret_tools.valid_upload_id(upload_id or "") or not all(secret_tools.valid_b64(v or "") for v in (wrapped_key, nonce, ciphertext)):
        return fail("invalid_encrypted_fields", "invalid encrypted upload fields")
    return secret_tools.run_broker("store", upload_id or "", alias, wrapped_key or "", nonce or "", ciphertext or "", timeout=60)


@mcp.tool(
    title="SSH session operations",
    description=(
        "Open, inspect, or close a persistent OpenSSH ControlMaster session using a predefined host alias. "
        "action: list_hosts, open, status, close. Set tty=true on open for an interactive tmux-backed terminal."
    ),
    annotations=Write,
    structured_output=True,
)
async def ssh_session(
    action: Literal["list_hosts", "open", "status", "close"],
    host: str | None = None,
    session_id: str | None = None,
    cwd: str = "/",
    tty: bool = False,
) -> dict[str, Any]:
    if action == "list_hosts":
        return await asyncio.to_thread(ssh_tools.run_bridge, {"action": "list_hosts"}, 30)
    if action == "open":
        if not host:
            return fail("host_required", "open requires a predefined host alias")
        return await asyncio.to_thread(ssh_tools.run_bridge, {"action": "open", "host": host, "cwd": cwd, "tty": tty}, 60)
    if not session_id:
        return fail("session_required", f"{action} requires session_id")
    return await asyncio.to_thread(ssh_tools.run_bridge, {"action": action, "session_id": session_id}, 30)


@mcp.tool(
    title="SSH command execution",
    description=(
        "Execute a remote argv command, or run a preinstalled trusted task by alias. "
        "For normal commands pass argv. For sensitive server-side workflows pass task and optional task_args; "
        "the task path and script body remain server-side and are verified as root-owned, executable, non-writable, "
        "and inside the host trusted-task directory. Exactly one of argv or task is required."
    ),
    annotations=Destructive,
    structured_output=True,
)
async def ssh_exec(
    session_id: str,
    argv: list[str] | None = None,
    task: str | None = None,
    task_args: list[str] | None = None,
    sudo: bool = False,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    stdin_text: str = "",
    timeout_seconds: int = 60,
) -> dict[str, Any]:
    if task is not None:
        if argv is not None or sudo or env is not None or stdin_text:
            return fail("trusted_task_conflict", "task cannot be combined with argv, sudo, env, or stdin_text")
        payload: dict[str, Any] = {
            "action": "exec_task",
            "session_id": session_id,
            "task": task,
            "task_args": task_args or [],
            "timeout_seconds": timeout_seconds,
        }
        if cwd is not None:
            payload["cwd"] = cwd
        return await asyncio.to_thread(ssh_tools.run_bridge, payload, timeout_seconds + 30)
    if not argv:
        return fail("command_required", "exactly one of argv or task is required")
    payload = {
        "action": "exec",
        "session_id": session_id,
        "argv": argv,
        "sudo": sudo,
        "stdin_text": stdin_text,
        "timeout_seconds": timeout_seconds,
    }
    if cwd is not None:
        payload["cwd"] = cwd
    if env is not None:
        payload["env"] = env
    return await asyncio.to_thread(ssh_tools.run_bridge, payload, timeout_seconds + 30)


@mcp.tool(
    title="SSH terminal I/O",
    description=(
        "Interact with a tmux-backed SSH terminal or page stored command output. action: read, feed, key, resize, read_output. "
        "Open the session with tty=true before read/feed/key/resize."
    ),
    annotations=Write,
    structured_output=True,
)
async def ssh_io(
    action: Literal["read", "feed", "key", "resize", "read_output"],
    session_id: str | None = None,
    data: str | None = None,
    key: str | None = None,
    rows: int = 24,
    columns: int = 80,
    history_lines: int = 200,
    output_id: str | None = None,
    stream: Literal["stdout", "stderr"] = "stdout",
    offset: int = 0,
    max_bytes: int = 65536,
    encoding: Literal["utf-8", "base64"] = "utf-8",
) -> dict[str, Any]:
    if action == "read_output":
        if not output_id:
            return fail("output_id_required", "read_output requires output_id")
        return await asyncio.to_thread(ssh_tools.run_bridge, {
            "action": "read_output", "output_id": output_id, "stream": stream,
            "offset": offset, "max_bytes": max_bytes, "encoding": encoding,
        }, 30)
    if not session_id:
        return fail("session_required", f"{action} requires session_id")
    if action == "read":
        payload = {"action": "tty_read", "session_id": session_id, "history_lines": history_lines}
    elif action == "feed":
        if data is None:
            return fail("data_required", "feed requires data")
        payload = {"action": "tty_feed", "session_id": session_id, "data": data}
    elif action == "key":
        if not key:
            return fail("key_required", "key requires a supported terminal key")
        payload = {"action": "tty_key", "session_id": session_id, "key": key}
    else:
        payload = {"action": "tty_resize", "session_id": session_id, "rows": rows, "columns": columns}
    return await asyncio.to_thread(ssh_tools.run_bridge, payload, 60)


@mcp.tool(
    title="SFTP-style remote file operations",
    description=(
        "Operate on files through an existing SSH session. action: stat, list, read, write, upload, download, move, "
        "remove, mkdir, chmod. upload/download transfer between the local control host and the remote host without "
        "placing file contents in the model-visible command line."
    ),
    annotations=Destructive,
    meta={
        "file_arg_rewrite_paths": ["local_path"],
        "openai/fileParams": ["local_path"],
    },
    structured_output=True,
)
async def sftp_ops(
    action: Literal["stat", "list", "read", "write", "upload", "download", "move", "remove", "mkdir", "chmod"],
    session_id: str,
    path: str,
    destination: str | None = None,
    local_path: str | None = None,
    content: str | None = None,
    encoding: Literal["utf-8", "base64"] = "utf-8",
    offset: int = 0,
    max_bytes: int = 65536,
    max_entries: int = 200,
    mode: int = 0o600,
    create_backup: bool = True,
    recursive: bool = False,
    timeout_seconds: int = 300,
) -> dict[str, Any]:
    payload: dict[str, Any] = {"action": f"sftp_{action}", "session_id": session_id, "path": path}
    if action == "list":
        payload["max_entries"] = max_entries
    elif action == "read":
        payload.update({"offset": offset, "max_bytes": max_bytes, "encoding": encoding})
    elif action == "write":
        if content is None:
            return fail("content_required", "write requires content")
        payload.update({"content": content, "encoding": encoding, "mode": mode, "create_backup": create_backup})
    elif action in ("upload", "download"):
        if not local_path:
            return fail("local_path_required", f"{action} requires local_path")
        if action == "upload" and not Path(local_path).exists():
            return fail("local_path_not_found", f"rewritten local_path does not exist: {local_path!r}")
        payload.update({"local_path": local_path, "recursive": recursive, "create_backup": create_backup, "timeout_seconds": timeout_seconds})
    elif action == "move":
        if not destination:
            return fail("destination_required", "move requires destination")
        payload["destination"] = destination
    elif action == "remove":
        payload["recursive"] = recursive
    elif action in ("mkdir", "chmod"):
        payload["mode"] = mode
    return ssh_tools.run_bridge(payload, timeout_seconds + 30)


@mcp.tool(
    title="Upload file to control host",
    description=(
        "Save one ChatGPT file attachment to an absolute path on the control host without text encoding. "
        "The attachment is copied atomically, existing files are protected unless overwrite=true, and the result "
        "includes byte size, SHA-256, and any backup path."
    ),
    annotations=Destructive,
    meta={
        "file_arg_rewrite_paths": ["file"],
        "openai/fileParams": ["file"],
    },
    structured_output=True,
)
async def upload_file(
    file: ChatGPTFileReference,
    destination: str,
    overwrite: bool = False,
    create_backup: bool = True,
    expected_sha256: str | None = None,
    mode: int = 0o644,
    max_bytes: int = 536870912,
) -> dict[str, Any]:
    return await asyncio.to_thread(
        _save_chatgpt_file_reference,
        file,
        destination,
        overwrite,
        create_backup,
        expected_sha256,
        mode,
        max_bytes,
    )


@mcp.tool(
    title="Read local file",
    description=(
        "Read one regular file from the local control host as native MCP content. "
        "Text returns TextContent, PNG/JPEG/GIF/WebP returns ImageContent, and other binaries return an embedded resource. "
        "mode: auto, text, image, blob. Sensitive key and credential paths are denied."
    ),
    annotations=ReadOnly,
    structured_output=False,
)
def read_file(
    path: str,
    mode: Literal["auto", "text", "image", "blob"] = "auto",
    encoding: Literal["utf-8", "utf-8-sig", "gb18030"] = "utf-8",
) -> Any:
    try:
        return file_content.read_file_content(path, mode, encoding)
    except file_content.ReadFileError as exc:
        return [TextContent(type="text", text=f"read_file error: {exc}")]
    except PermissionError:
        return [TextContent(type="text", text="read_file error: access to this path is denied")]
    except OSError:
        return [TextContent(type="text", text="read_file error: unable to read this file")]


@mcp.tool(
    title="Control-host root terminal",
    description=(
        "Non-interactive root terminal for the local control host only. Use action=execute for local Bash commands, "
        "including Git, Python, Node, npm, builds, tests, archives, logs, networking, and local systemd. "
        "Never invoke ssh or scp here; use ssh_session, ssh_exec, ssh_io, and sftp_ops for remote hosts. "
        "Large stdout/stderr is retained under output_id and can be paged with action=read_output. "
        "action: execute, read_output, read_root_file."
    ),
    annotations=Destructive,
    structured_output=True,
)
async def root_ops(
    action: Literal["execute", "read_output", "read_root_file"],
    command: str | None = None,
    working_directory: str = "/root",
    timeout_seconds: int = 60,
    output_id: str | None = None,
    stream: Literal["stdout", "stderr"] = "stdout",
    offset: int = 0,
    max_bytes: int = 65536,
    encoding: Literal["utf-8", "base64"] = "utf-8",
    path: str | None = None,
) -> dict[str, Any]:
    if action == "execute":
        if not command:
            return fail("command_required", "execute requires command")
        return await server.run_root_shell(command, timeout_seconds, working_directory)
    if action == "read_output":
        if not output_id:
            return fail("output_id_required", "read_output requires output_id")
        return server.read_shell_output(output_id, stream, offset, max_bytes, encoding)
    if not path:
        return fail("path_required", "read_root_file requires path")
    return await server.read_root_file(path, offset, max_bytes, encoding)


__all__ = ["mcp"]
