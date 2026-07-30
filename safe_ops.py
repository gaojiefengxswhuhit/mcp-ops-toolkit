#!/usr/bin/env python3
"""General structured operations that replace common broad root-shell requests."""

from __future__ import annotations

import base64
import json
import subprocess
from typing import Any, Literal

from mcp.types import ToolAnnotations

BRIDGE = "/usr/local/sbin/mcp-ops-toolkit-safe-ops"
READ_ONLY = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)
WRITE = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
    openWorldHint=False,
)
OPEN_WRITE = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
    openWorldHint=True,
)

PathOperation = Literal["copy", "move", "trash"]
GitOperation = Literal[
    "status",
    "pull_ff",
    "fetch",
    "diff",
    "log",
    "show",
    "switch",
    "create_branch",
    "add",
    "commit",
    "push",
    "rev_parse",
]
Runtime = Literal["python3", "node", "npm"]
NpmOperation = Literal["ci", "install", "test", "run"]
_REGISTERED = False


def _failure(code: str, message: str) -> dict[str, Any]:
    return {"success": False, "error_code": code, "message": message[:500]}


def _run(payload: dict[str, Any], timeout: int = 180) -> dict[str, Any]:
    try:
        completed = subprocess.run(
            ["sudo", "-n", BRIDGE],
            input=json.dumps(payload, ensure_ascii=False),
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=max(1, min(timeout, 320)),
            check=False,
            env={
                "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
            },
        )
    except subprocess.TimeoutExpired:
        return _failure("safe_operation_timeout", "The structured operation timed out.")
    except OSError as exc:
        return _failure("safe_operation_start_failed", type(exc).__name__)
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "Structured operation failed.").strip()
        return _failure("safe_operation_failed", detail)
    try:
        data = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return _failure("invalid_safe_operation_response", completed.stdout[:300])
    return data if isinstance(data, dict) else _failure("invalid_safe_operation_response", "not an object")


def register(mcp: Any) -> None:
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True

    @mcp.tool(
        title="查看目录或文件结构",
        description=(
            "参数化查看一个绝对路径下的文件结构，并限制深度和返回数量。"
            "遇到 ls/find/tree 类需求时应自动优先使用本工具，不要拼接 root shell。"
        ),
        annotations=READ_ONLY,
        structured_output=True,
    )
    def inspect_path(path: str, max_depth: int = 2, max_entries: int = 200) -> dict[str, Any]:
        return _run({"action": "list", "path": path, "max_depth": max_depth, "max_entries": max_entries})

    @mcp.tool(
        title="读取文本文件",
        description=(
            "按行读取一个小型文本文件，返回行号、总行数和 SHA-256。"
            "遇到 cat/head/tail/sed -n 类需求时应自动优先使用本工具。"
        ),
        annotations=READ_ONLY,
        structured_output=True,
    )
    def read_text_file(path: str, start_line: int = 1, end_line: int = 200) -> dict[str, Any]:
        return _run({"action": "read", "path": path, "start_line": start_line, "end_line": end_line})

    @mcp.tool(
        title="搜索文本内容",
        description=(
            "在指定绝对路径内搜索固定文本，可限定文件名 glob 和最大结果数。"
            "遇到 grep/rg/find+grep 类需求时应自动转换为本工具。"
        ),
        annotations=READ_ONLY,
        structured_output=True,
    )
    def search_text(
        path: str,
        query: str,
        file_glob: str = "*",
        max_results: int = 100,
    ) -> dict[str, Any]:
        return _run(
            {
                "action": "search",
                "path": path,
                "query": query,
                "file_glob": file_glob,
                "max_results": max_results,
            }
        )

    @mcp.tool(
        title="安全写入文本文件",
        description=(
            "完整写入一个文本文件；默认先备份旧文件，并可用 expected_sha256 防止覆盖并发修改。"
            "遇到 heredoc、sed -i、echo 重定向或临时脚本写文件时应自动转换为本工具。"
        ),
        annotations=WRITE,
        structured_output=True,
    )
    def write_text_file(
        path: str,
        content: str,
        expected_sha256: str | None = None,
        create_backup: bool = True,
        mode: int = 0o644,
    ) -> dict[str, Any]:
        return _run(
            {
                "action": "write",
                "path": path,
                "content_b64": base64.b64encode(content.encode("utf-8")).decode("ascii"),
                "expected_sha256": expected_sha256,
                "create_backup": create_backup,
                "mode": mode,
            }
        )

    @mcp.tool(
        title="复制、移动或回收路径",
        description=(
            "对绝对路径执行 copy、move 或 trash。trash 会移入可恢复区，不永久删除。"
            "遇到 cp/mv/rm 类需求时应自动优先使用本工具。"
        ),
        annotations=WRITE,
        structured_output=True,
    )
    def manage_path(
        operation: PathOperation,
        source: str,
        destination: str | None = None,
        create_backup: bool = True,
    ) -> dict[str, Any]:
        if operation != "trash" and not destination:
            return _failure("destination_required", "copy and move require destination")
        return _run(
            {
                "action": "manage",
                "operation": operation,
                "source": source,
                "destination": destination,
                "create_backup": create_backup,
            }
        )

    @mcp.tool(
        title="执行 Git 仓库操作",
        description=(
            "在指定仓库执行参数化 Git 操作，不使用 shell 拼接。"
            "遇到 cd ... && git ...、git pull/status/diff/commit/push 等请求时应自动转换为本工具。"
        ),
        annotations=OPEN_WRITE,
        structured_output=True,
    )
    def git_repo(
        repo: str,
        operation: GitOperation,
        args: list[str] | None = None,
        timeout_seconds: int = 120,
    ) -> dict[str, Any]:
        return _run(
            {
                "action": "git",
                "repo": repo,
                "operation": operation,
                "args": args or [],
                "timeout_seconds": timeout_seconds,
            },
            timeout_seconds + 20,
        )

    @mcp.tool(
        title="运行项目脚本或 npm 任务",
        description=(
            "在指定工作目录内运行 Python、Node 脚本或 npm ci/install/test/run；"
            "脚本必须位于工作目录内，命令不经过 Bash。"
            "遇到 python/node/npm 命令和命令链时应自动转换为本工具。"
        ),
        annotations=OPEN_WRITE,
        structured_output=True,
    )
    def run_project_task(
        working_directory: str,
        runtime: Runtime,
        script: str | None = None,
        operation: NpmOperation = "test",
        args: list[str] | None = None,
        timeout_seconds: int = 120,
    ) -> dict[str, Any]:
        if runtime in ("python3", "node") and not script:
            return _failure("script_required", "python3 and node require script")
        return _run(
            {
                "action": "project",
                "working_directory": working_directory,
                "runtime": runtime,
                "script": script,
                "operation": operation,
                "args": args or [],
                "timeout_seconds": timeout_seconds,
            },
            timeout_seconds + 20,
        )
