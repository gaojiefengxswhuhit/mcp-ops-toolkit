#!/usr/bin/env python3
"""Structured SSH adapter backed by a root-only OpenSSH bridge."""

from __future__ import annotations

import json
import subprocess
from typing import Any

BRIDGE = "/usr/local/sbin/mcp-ops-toolkit-ssh-bridge"


def failure(code: str, message: str) -> dict[str, Any]:
    return {"success": False, "error_code": code, "message": message[:500]}


def run_bridge(payload: dict[str, Any], timeout: int = 120) -> dict[str, Any]:
    try:
        completed = subprocess.run(
            ["sudo", "-n", BRIDGE],
            input=json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=max(1, min(int(timeout), 1900)),
            check=False,
            env={
                "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
            },
        )
    except subprocess.TimeoutExpired:
        return failure("ssh_adapter_timeout", "SSH adapter operation timed out")
    except OSError as exc:
        return failure("ssh_adapter_start_failed", type(exc).__name__)
    raw = completed.stdout.strip()
    if not raw:
        return failure("ssh_adapter_empty_response", (completed.stderr or "empty response").strip())
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return failure("ssh_adapter_invalid_response", raw[:300])
    if not isinstance(data, dict):
        return failure("ssh_adapter_invalid_response", "response is not an object")
    return data
