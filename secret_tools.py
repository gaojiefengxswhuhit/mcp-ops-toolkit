#!/usr/bin/env python3
"""Encrypted secret upload tools for the MCP gateway."""

from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import time
from pathlib import Path
from typing import Any

from mcp.types import ToolAnnotations

BRIDGE = "/usr/local/sbin/mcp-ops-toolkit-secret-broker"
UPLOAD_ROOT = Path("/var/lib/mcp-ops-toolkit/secret-uploads")
ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
UPLOAD_RE = re.compile(r"^[A-Za-z0-9_-]{20,96}$")
BASE64_RE = re.compile(r"^[A-Za-z0-9+/]*={0,2}$")
SESSION_TTL_SECONDS = 600
MAX_FIELD_CHARS = 2 * 1024 * 1024

READ_ONLY = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)
SESSION_WRITE = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
    openWorldHint=False,
)
SECRET_WRITE = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=False,
)
_REGISTERED = False


def failure(code: str, message: str) -> dict[str, Any]:
    return {"success": False, "error_code": code, "message": message[:300]}


def valid_alias(alias: str) -> bool:
    return isinstance(alias, str) and ALIAS_RE.fullmatch(alias) is not None


def valid_upload_id(upload_id: str) -> bool:
    return isinstance(upload_id, str) and UPLOAD_RE.fullmatch(upload_id) is not None


def valid_b64(value: str) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= MAX_FIELD_CHARS
        and BASE64_RE.fullmatch(value) is not None
    )


def run_broker(action: str, *args: str, timeout: int = 30) -> dict[str, Any]:
    command = ["sudo", "-n", BRIDGE, action, *args]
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
        return failure("secret_broker_timeout", "Secret broker operation timed out.")
    except OSError as exc:
        return failure("secret_broker_start_failed", type(exc).__name__)

    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "Secret broker operation failed.").strip()
        return failure("secret_broker_failed", detail)

    try:
        data = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return failure("invalid_secret_broker_response", "Secret broker returned invalid JSON.")
    return {"success": True, "data": data}


def cleanup_sessions(now: int) -> None:
    UPLOAD_ROOT.mkdir(parents=True, exist_ok=True)
    for path in UPLOAD_ROOT.glob("*.json"):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            expires_at = int(payload.get("expires_at") or 0)
            if expires_at < now:
                path.unlink(missing_ok=True)
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            path.unlink(missing_ok=True)


def register(mcp: Any) -> None:
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True

    @mcp.tool(
        title="准备加密凭据上传",
        description=(
            "为一个凭据别名创建十分钟有效的一次性上传会话，并返回 控制机的公开加密密钥。"
            "不接收或返回凭据明文。"
        ),
        annotations=SESSION_WRITE,
        structured_output=True,
    )
    def prepare_secret_upload(alias: str) -> dict[str, Any]:
        if not valid_alias(alias):
            return failure("invalid_alias", "凭据别名只能使用小写字母、数字、点、下划线和短横线。")
        key_result = run_broker("public-key")
        if not key_result.get("success"):
            return key_result
        key_data = key_result.get("data")
        if not isinstance(key_data, dict):
            return failure("invalid_public_key", "Secret broker did not return a public key.")

        now = int(time.time())
        cleanup_sessions(now)
        upload_id = secrets.token_urlsafe(24)
        expires_at = now + SESSION_TTL_SECONDS
        aad = f"{upload_id}:{alias}:{expires_at}"
        session = {
            "upload_id": upload_id,
            "alias": alias,
            "expires_at": expires_at,
            "aad": aad,
        }
        UPLOAD_ROOT.mkdir(parents=True, exist_ok=True)
        path = UPLOAD_ROOT / f"{upload_id}.json"
        temp = UPLOAD_ROOT / f".{upload_id}.{os.getpid()}.tmp"
        temp.write_text(json.dumps(session, separators=(",", ":")), encoding="utf-8")
        os.chmod(temp, 0o600)
        os.replace(temp, path)

        return {
            "success": True,
            "upload_id": upload_id,
            "alias": alias,
            "expires_at": expires_at,
            "aad": aad,
            "algorithm": key_data.get("algorithm"),
            "public_key_pem": key_data.get("public_key_pem"),
            "fingerprint": key_data.get("fingerprint"),
        }

    @mcp.tool(
        title="保存加密凭据",
        description=(
            "提交一次性会话对应的 RSA/AES-GCM 密文。控制机本地解密后原子保存，"
            "工具只返回别名、大小、更新时间和摘要前缀，不返回明文。"
        ),
        annotations=SECRET_WRITE,
        structured_output=True,
    )
    def store_encrypted_secret(
        upload_id: str,
        alias: str,
        wrapped_key: str,
        nonce: str,
        ciphertext: str,
    ) -> dict[str, Any]:
        if not valid_upload_id(upload_id) or not valid_alias(alias):
            return failure("invalid_upload", "上传会话或凭据别名无效。")
        if not all(valid_b64(value) for value in (wrapped_key, nonce, ciphertext)):
            return failure("invalid_ciphertext", "加密字段不是有效的 Base64 数据。")
        result = run_broker(
            "store",
            upload_id,
            alias,
            wrapped_key,
            nonce,
            ciphertext,
            timeout=60,
        )
        if not result.get("success"):
            return result
        data = result.get("data")
        return data if isinstance(data, dict) else failure("invalid_store_result", "Secret broker returned invalid metadata.")

    @mcp.tool(
        title="列出凭据别名",
        description="列出 控制机 Secret Broker 中已有的凭据别名和非敏感元数据，不读取凭据内容。",
        annotations=READ_ONLY,
        structured_output=True,
    )
    def list_secret_aliases() -> dict[str, Any]:
        return run_broker("list")

    @mcp.tool(
        title="检查凭据别名",
        description="检查一个凭据别名是否存在，不读取凭据内容。",
        annotations=READ_ONLY,
        structured_output=True,
    )
    def secret_exists(alias: str) -> dict[str, Any]:
        if not valid_alias(alias):
            return failure("invalid_alias", "凭据别名无效。")
        return run_broker("exists", alias)

    @mcp.tool(
        title="删除凭据别名",
        description="删除一个凭据别名及其元数据。该操作不会返回原凭据内容。",
        annotations=SECRET_WRITE,
        structured_output=True,
    )
    def delete_secret(alias: str) -> dict[str, Any]:
        if not valid_alias(alias):
            return failure("invalid_alias", "凭据别名无效。")
        return run_broker("delete", alias)
