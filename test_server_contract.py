#!/usr/bin/env python3
"""Minimal contract checks for the MCP gateway module."""

from __future__ import annotations

import asyncio
import importlib.util
import os
import pathlib
import sys


def main() -> None:
    candidate = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "server.py").resolve()
    os.environ.pop("MCP_OPS_ENABLE_FULL_SHELL", None)

    spec = importlib.util.spec_from_file_location("mcp_ops_toolkit_candidate", candidate)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot import {candidate}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert "run_root_shell" in module.EXPECTED_TOOL_NAMES
    assert "read_shell_output" in module.EXPECTED_TOOL_NAMES
    assert "read_root_file" in module.EXPECTED_TOOL_NAMES
    disabled = asyncio.run(module.run_root_shell("id -u"))
    assert disabled.get("error_code") == "full_shell_disabled"
    disabled_read = asyncio.run(module.read_root_file("/etc/hostname"))
    assert disabled_read.get("error_code") == "full_shell_disabled"
    assert module.read_shell_output("bad").get("error_code") == "invalid_output_id"
    assert module._validate_shell_request("", 60, "/root") is not None
    assert module._validate_shell_request("true", 0, "/root") is not None
    assert module._validate_shell_request("true", 60, "relative") is not None
    print("server_contract=ok")


if __name__ == "__main__":
    main()
