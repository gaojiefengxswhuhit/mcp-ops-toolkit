#!/usr/bin/env python3
"""Authenticated Streamable HTTP transport for the controlled MCP gateway."""

from __future__ import annotations

import contextlib
import hmac
import os
from collections.abc import Awaitable, Callable
from typing import Any

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route

from mcp_app import mcp


ACCESS_TOKEN = os.environ.get("MCP_OPS_ACCESS_TOKEN", "")
if len(ACCESS_TOKEN) < 32:
    raise RuntimeError("MCP_OPS_ACCESS_TOKEN must contain at least 32 characters")


class BearerAuthMiddleware:
    """Require one static Bearer token without logging or returning its value."""

    def __init__(self, app: Callable[..., Awaitable[Any]], token: str) -> None:
        self.app = app
        self.expected_bearer = f"Bearer {token}".encode("utf-8")
        self.expected_api_key = token.encode("utf-8")

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[..., Awaitable[Any]],
        send: Callable[..., Awaitable[Any]],
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        if scope.get("path") == "/healthz":
            await self.app(scope, receive, send)
            return

        supplied_bearer = b""
        supplied_api_key = b""
        for name, value in scope.get("headers", []):
            if name.lower() == b"authorization":
                supplied_bearer = value
            elif name.lower() == b"x-api-key":
                supplied_api_key = value

        bearer_matches = hmac.compare_digest(
            supplied_bearer,
            self.expected_bearer,
        )
        api_key_matches = hmac.compare_digest(
            supplied_api_key,
            self.expected_api_key,
        )
        if not (bearer_matches or api_key_matches):
            await send(
                {
                    "type": "http.response.start",
                    "status": 401,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"www-authenticate", b"Bearer"),
                        (b"cache-control", b"no-store"),
                    ],
                }
            )
            await send(
                {
                    "type": "http.response.body",
                    "body": b'{"error":"unauthorized"}',
                }
            )
            return

        await self.app(scope, receive, send)


async def healthz(_: Request) -> JSONResponse:
    """Return a minimal unauthenticated liveness response."""
    return JSONResponse(
        {"status": "ok", "service": "mcp-ops-toolkit"},
        headers={"Cache-Control": "no-store"},
    )


@contextlib.asynccontextmanager
async def lifespan(_: Starlette):
    async with mcp.session_manager.run():
        yield


app = BearerAuthMiddleware(
    Starlette(
        lifespan=lifespan,
        routes=[Route("/healthz", healthz), Mount("/", app=mcp.streamable_http_app())],
    ),
    ACCESS_TOKEN,
)


if __name__ == "__main__":
    uvicorn.run(
        app,
        host=os.environ.get("MCP_OPS_HTTP_HOST", "127.0.0.1"),
        port=int(os.environ.get("MCP_OPS_HTTP_PORT", "8792")),
        access_log=False,
        server_header=False,
        proxy_headers=False,
    )
