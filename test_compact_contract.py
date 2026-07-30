#!/usr/bin/env python3
from __future__ import annotations

import asyncio
import pathlib
import sys


def main() -> None:
    root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else '.').resolve()
    sys.path.insert(0, str(root))
    import compact_app

    async def inspect() -> None:
        tools = await compact_app.mcp.list_tools()
        by_name = {tool.name: tool for tool in tools}
        assert 'upload_file' in by_name
        assert 'read_file' in by_name
        assert 'sftp_ops' in by_name
        assert 'sftp_upload_file' not in by_name
        assert getattr(by_name['upload_file'], 'file_arg_rewrite_paths', None) == ['file']
        assert by_name['upload_file'].meta.get('openai/fileParams') == ['file']
        assert getattr(by_name['sftp_ops'], 'file_arg_rewrite_paths', None) == ['local_path']
        print(f'compact_contract=ok tools={len(tools)}')

    asyncio.run(inspect())


if __name__ == '__main__':
    main()
