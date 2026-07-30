#!/usr/bin/env python3
"""STDIO entrypoint for the extended MCP application."""

from mcp_app import mcp

if __name__ == "__main__":
    mcp.run(transport="stdio")
