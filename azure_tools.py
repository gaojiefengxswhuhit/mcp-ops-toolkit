#!/usr/bin/env python3
"""Structured Azure CLI tools backed by an allowlisted root bridge."""

from __future__ import annotations

import json
import subprocess
from typing import Any, Literal
import re

from mcp.types import ToolAnnotations

AzureAccount = str
ACCOUNT_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
AzureResourceKind = Literal[
    "resource-groups",
    "virtual-machines",
    "public-ips",
    "network-security-groups",
    "disks",
    "network-interfaces",
]
VmPowerAction = Literal["start", "restart", "stop", "deallocate"]

BRIDGE = "/usr/local/sbin/mcp-ops-toolkit-azure-cli"
READ_ONLY = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)
AZURE_WRITE = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=True,
)
_REGISTERED = False


def _failure(code: str, message: str) -> dict[str, Any]:
    return {"success": False, "error_code": code, "message": message[:300]}


def _run(account: AzureAccount, action: str, *args: str, timeout: int = 75) -> dict[str, Any]:
    if not isinstance(account, str) or ACCOUNT_ALIAS_RE.fullmatch(account) is None:
        return _failure("invalid_account_alias", "Azure account alias is invalid.")
    command = ["sudo", "-n", BRIDGE, account, action, *args]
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
        return _failure("azure_cli_timeout", "Azure CLI operation timed out.")
    except OSError as exc:
        return _failure("azure_cli_start_failed", type(exc).__name__)

    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "Azure CLI command failed.").strip()
        return _failure("azure_cli_failed", detail)

    raw = completed.stdout.strip()
    if not raw:
        return {"success": True}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return _failure("invalid_azure_cli_response", "Azure CLI returned invalid JSON.")
    return {"success": True, "data": data}


def register(mcp: Any) -> None:
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True

    @mcp.tool(
        title="查看 Azure 账号状态",
        description=(
            "查看一个已在 control host 本机配置好的 Azure 账号别名。"
            "账号别名由部署者配置；工具不接受登录凭据。"
        ),
        annotations=READ_ONLY,
        structured_output=True,
    )
    def get_azure_account(account: AzureAccount) -> dict[str, Any]:
        return _run(account, "account")

    @mcp.tool(
        title="列出 Azure 订阅",
        description="列出指定账号别名可访问的 Azure 订阅，不返回登录凭据。",
        annotations=READ_ONLY,
        structured_output=True,
    )
    def list_azure_subscriptions(account: AzureAccount) -> dict[str, Any]:
        return _run(account, "subscriptions")

    @mcp.tool(
        title="列出 Azure 资源",
        description=(
            "列出指定账号中的一种常用 Azure 资源：资源组、虚拟机、公网 IP、"
            "网络安全组、托管磁盘或网卡。"
        ),
        annotations=READ_ONLY,
        structured_output=True,
    )
    def list_azure_resources(
        account: AzureAccount,
        resource_kind: AzureResourceKind,
    ) -> dict[str, Any]:
        return _run(account, resource_kind)

    @mcp.tool(
        title="查看 Azure 虚拟机",
        description="查看指定账号、资源组和虚拟机的运行状态及网络信息。",
        annotations=READ_ONLY,
        structured_output=True,
    )
    def get_azure_vm(
        account: AzureAccount,
        resource_group: str,
        vm_name: str,
    ) -> dict[str, Any]:
        return _run(account, "vm-show", resource_group, vm_name)

    @mcp.tool(
        title="操作 Azure 虚拟机电源",
        description=(
            "对指定 Azure 虚拟机执行 start、restart、stop 或 deallocate。"
            "这是会改变云资源状态的操作。"
        ),
        annotations=AZURE_WRITE,
        structured_output=True,
    )
    def manage_azure_vm_power(
        account: AzureAccount,
        action: VmPowerAction,
        resource_group: str,
        vm_name: str,
    ) -> dict[str, Any]:
        return _run(account, "vm-power", action, resource_group, vm_name, timeout=180)

    @mcp.tool(
        title="查看 Azure NSG 规则",
        description="列出指定网络安全组的显式安全规则。",
        annotations=READ_ONLY,
        structured_output=True,
    )
    def list_azure_nsg_rules(
        account: AzureAccount,
        resource_group: str,
        nsg_name: str,
    ) -> dict[str, Any]:
        return _run(account, "nsg-rules", resource_group, nsg_name)
