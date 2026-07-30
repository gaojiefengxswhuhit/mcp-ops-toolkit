#!/usr/bin/env python3
"""Structured Cloudflare tools backed by an allowlisted root bridge."""

from __future__ import annotations

import json
import re
import subprocess
from typing import Any, Literal

from mcp.types import ToolAnnotations

DnsRecordType = Literal["A", "AAAA", "CNAME", "TXT"]
DeleteRecordType = Literal["A", "AAAA", "CNAME", "TXT", "MX", "SRV", "CAA", "NS"]

BRIDGE = "/usr/local/sbin/mcp-ops-toolkit-cloudflare"
ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
READ_ONLY = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=True,
)
CLOUDFLARE_WRITE = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=True,
)
_REGISTERED = False


def failure(code: str, message: str) -> dict[str, Any]:
    return {"success": False, "error_code": code, "message": message[:500]}


def valid_alias(alias: str) -> bool:
    return isinstance(alias, str) and ALIAS_RE.fullmatch(alias) is not None


def run_bridge(
    credential: str,
    action: str,
    *args: str,
    timeout: int = 45,
) -> dict[str, Any]:
    if not valid_alias(credential):
        return failure("invalid_credential_alias", "Cloudflare 凭据别名无效。")
    command = ["sudo", "-n", BRIDGE, credential, action, *args]
    try:
        completed = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
            env={
                "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
            },
        )
    except subprocess.TimeoutExpired:
        return failure("cloudflare_timeout", "Cloudflare operation timed out.")
    except OSError as exc:
        return failure("cloudflare_start_failed", type(exc).__name__)

    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "Cloudflare operation failed.").strip()
        return failure("cloudflare_failed", detail)

    try:
        data = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return failure("invalid_cloudflare_response", "Cloudflare bridge returned invalid JSON.")
    return {"success": True, "data": data}


def register(mcp: Any) -> None:
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True

    @mcp.tool(
        title="验证 Cloudflare 凭据",
        description="验证 控制机 Secret Broker 中指定 Cloudflare API Token 别名是否有效，不返回 Token。",
        annotations=READ_ONLY,
        structured_output=True,
    )
    def verify_cloudflare_credential(credential: str = "default") -> dict[str, Any]:
        return run_bridge(credential, "verify-token")

    @mcp.tool(
        title="列出 Cloudflare Zone",
        description="列出指定 Cloudflare 凭据可访问的 Zone 和非敏感状态信息。",
        annotations=READ_ONLY,
        structured_output=True,
    )
    def list_cloudflare_zones(credential: str = "default") -> dict[str, Any]:
        return run_bridge(credential, "zones")

    @mcp.tool(
        title="列出 Cloudflare DNS 记录",
        description="列出指定 Zone 的 DNS 记录。",
        annotations=READ_ONLY,
        structured_output=True,
    )
    def list_cloudflare_dns_records(
        zone: str,
        credential: str = "default",
    ) -> dict[str, Any]:
        return run_bridge(credential, "dns-records", zone)

    @mcp.tool(
        title="新增或更新 Cloudflare DNS 记录",
        description=(
            "按 Zone、记录类型和名称新增或更新一条 A、AAAA、CNAME 或 TXT 记录。"
            "凭据只通过 Secret Broker 别名引用。"
        ),
        annotations=CLOUDFLARE_WRITE,
        structured_output=True,
    )
    def upsert_cloudflare_dns_record(
        zone: str,
        record_type: DnsRecordType,
        name: str,
        content: str,
        proxied: bool = False,
        ttl: int = 1,
        credential: str = "default",
    ) -> dict[str, Any]:
        return run_bridge(
            credential,
            "dns-upsert",
            zone,
            record_type,
            name,
            content,
            "true" if proxied else "false",
            str(ttl),
        )

    @mcp.tool(
        title="删除 Cloudflare DNS 记录",
        description="按 Zone、记录类型和完整名称删除唯一匹配的 DNS 记录。",
        annotations=CLOUDFLARE_WRITE,
        structured_output=True,
    )
    def delete_cloudflare_dns_record(
        zone: str,
        record_type: DeleteRecordType,
        name: str,
        credential: str = "default",
    ) -> dict[str, Any]:
        return run_bridge(credential, "dns-delete", zone, record_type, name)

    @mcp.tool(
        title="清理 Cloudflare Zone 缓存",
        description="清理指定 Zone 的全部 Cloudflare 缓存。",
        annotations=CLOUDFLARE_WRITE,
        structured_output=True,
    )
    def purge_cloudflare_cache(
        zone: str,
        credential: str = "default",
    ) -> dict[str, Any]:
        return run_bridge(credential, "purge-cache", zone)
