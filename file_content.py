#!/usr/bin/env python3
"""Return local files as native MCP content instead of JSON-encoded base64."""

from __future__ import annotations

import base64
import mimetypes
import os
from pathlib import Path
from typing import Literal

from mcp.types import BlobResourceContents, EmbeddedResource, ImageContent, TextContent

ReadMode = Literal["auto", "text", "image", "blob"]
TextEncoding = Literal["utf-8", "utf-8-sig", "gb18030"]

_DEFAULT_MAX_BYTES = 12 * 1024 * 1024
_MAX_BYTES = min(
    max(int(os.environ.get("MCP_OPS_READ_FILE_MAX_BYTES", str(_DEFAULT_MAX_BYTES))), 1),
    24 * 1024 * 1024,
)

_DEFAULT_ROOTS = ("/opt", "/tmp", "/var/tmp", "/srv", "/mnt", "/data")
_ALLOWED_ROOTS = tuple(
    Path(item).resolve()
    for item in os.environ.get("MCP_OPS_READ_FILE_ROOTS", ":".join(_DEFAULT_ROOTS)).split(":")
    if item.strip()
)

_DENIED_PREFIXES = tuple(
    Path(item).resolve()
    for item in (
        "/root/.ssh",
        "/etc/ssh",
        "/etc/ssl/private",
        "/run/secrets",
        "/var/run/secrets",
        "/var/lib/mcp-ops-toolkit/secret-uploads",
        "/proc",
        "/sys",
        "/dev",
    )
)
_DENIED_EXACT = {
    Path("/etc/shadow"),
    Path("/etc/gshadow"),
    Path("/etc/sudoers"),
}
_DENIED_NAMES = {
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    ".netrc",
}
_DENIED_SUFFIXES = {".key", ".p12", ".pfx"}

_TEXT_SUFFIXES = {
    ".txt", ".md", ".rst", ".log", ".csv", ".tsv", ".json", ".jsonl", ".yaml", ".yml",
    ".toml", ".ini", ".cfg", ".conf", ".xml", ".html", ".htm", ".css", ".js", ".mjs",
    ".ts", ".tsx", ".jsx", ".py", ".sh", ".bash", ".zsh", ".fish", ".c", ".h", ".cc",
    ".cpp", ".hpp", ".java", ".go", ".rs", ".sql", ".tex", ".env.example",
}
_IMAGE_MIME_TYPES = {"image/png", "image/jpeg", "image/gif", "image/webp"}


class ReadFileError(ValueError):
    """A safe, user-facing read_file failure."""


def _is_under(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _validate_path(raw_path: str) -> Path:
    if not raw_path or "\x00" in raw_path:
        raise ReadFileError("path must be a non-empty absolute path")
    candidate = Path(raw_path).expanduser()
    if not candidate.is_absolute():
        raise ReadFileError("path must be absolute")
    try:
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError as exc:
        raise ReadFileError("file not found") from exc
    if not resolved.is_file():
        raise ReadFileError("path is not a regular file")
    if not any(_is_under(resolved, root) for root in _ALLOWED_ROOTS):
        raise ReadFileError("path is outside the configured read roots")
    if resolved in _DENIED_EXACT or any(_is_under(resolved, prefix) for prefix in _DENIED_PREFIXES):
        raise ReadFileError("access to this sensitive path is denied")
    if any(part == ".ssh" for part in resolved.parts):
        raise ReadFileError("access to SSH material is denied")
    if resolved.name in _DENIED_NAMES or resolved.suffix.lower() in _DENIED_SUFFIXES:
        raise ReadFileError("access to private-key material is denied")
    return resolved


def _detect_mime(path: Path, data: bytes) -> str:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if data.startswith(b"%PDF-"):
        return "application/pdf"
    guessed, _ = mimetypes.guess_type(path.name, strict=False)
    return guessed or "application/octet-stream"


def _looks_text(path: Path, mime_type: str, data: bytes) -> bool:
    if path.suffix.lower() in _TEXT_SUFFIXES or mime_type.startswith("text/"):
        return True
    if not data:
        return True
    sample = data[:8192]
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def read_file_content(
    path: str,
    mode: ReadMode = "auto",
    encoding: TextEncoding = "utf-8",
) -> list[TextContent | ImageContent | EmbeddedResource]:
    resolved = _validate_path(path)
    size = resolved.stat().st_size
    if size > _MAX_BYTES:
        raise ReadFileError(f"file is too large: {size} bytes; limit is {_MAX_BYTES} bytes")

    data = resolved.read_bytes()
    mime_type = _detect_mime(resolved, data)
    selected = mode
    if mode == "auto":
        if mime_type in _IMAGE_MIME_TYPES:
            selected = "image"
        elif _looks_text(resolved, mime_type, data):
            selected = "text"
        else:
            selected = "blob"

    if selected == "text":
        try:
            text = data.decode(encoding)
        except UnicodeDecodeError as exc:
            raise ReadFileError(f"cannot decode file as {encoding}; use mode='blob' or another encoding") from exc
        return [TextContent(type="text", text=text)]

    encoded = base64.b64encode(data).decode("ascii")
    if selected == "image":
        if mime_type not in _IMAGE_MIME_TYPES:
            raise ReadFileError(f"unsupported image type: {mime_type}")
        return [ImageContent(type="image", data=encoded, mimeType=mime_type)]

    return [
        EmbeddedResource(
            type="resource",
            resource=BlobResourceContents(
                uri=resolved.as_uri(),
                mimeType=mime_type,
                blob=encoded,
            ),
        )
    ]
