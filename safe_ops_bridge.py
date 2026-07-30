#!/usr/bin/env python3
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BACKUP_ROOT = Path('/var/backups/mcp-ops-toolkit-safe-ops')
DENY_WRITE = ('/proc', '/sys', '/dev', '/run', '/boot', '/root/.ssh', '/etc/ssh')
MAX_TEXT_BYTES = 2 * 1024 * 1024
MAX_IMPORT_BYTES = 512 * 1024 * 1024
IMPORT_SOURCE_ROOTS = (
    Path('/mnt/data'),
    Path('/tmp/openai-file-inputs'),
    Path('/var/tmp/openai-file-inputs'),
    Path('/var/lib/mcp-ops-toolkit/file-inputs'),
)
MAX_OUTPUT = 128 * 1024


def fail(code: str, message: str) -> None:
    print(json.dumps({'success': False, 'error_code': code, 'message': message[:500]}, ensure_ascii=False))
    raise SystemExit(0)


def result(data: dict) -> None:
    print(json.dumps({'success': True, **data}, ensure_ascii=False))


def abs_path(value: str, *, existing: bool = False) -> Path:
    p = Path(value)
    if not p.is_absolute():
        fail('invalid_path', 'path must be absolute')
    try:
        return p.resolve(strict=existing)
    except FileNotFoundError:
        fail('path_not_found', value)


def writable_path(value: str) -> Path:
    p = abs_path(value, existing=False)
    s = str(p)
    if any(s == x or s.startswith(x + '/') for x in DENY_WRITE):
        fail('protected_path', s)
    parent = p.parent.resolve(strict=True)
    return parent / p.name


def import_source(value: str) -> Path:
    source = abs_path(value, existing=True)
    if source.is_symlink() or not source.is_file():
        fail('invalid_import_source', 'source must be a regular non-symlink file')
    resolved = source.resolve(strict=True)
    allowed = False
    for root in IMPORT_SOURCE_ROOTS:
        try:
            resolved.relative_to(root)
            allowed = True
            break
        except ValueError:
            continue
    if not allowed:
        fail('import_source_not_allowed', str(resolved))
    return resolved


def import_destination(value: str, create_parents: bool) -> Path:
    raw = Path(value)
    if not raw.is_absolute():
        fail('invalid_path', 'destination must be absolute')
    lexical = str(raw)
    if any(lexical == x or lexical.startswith(x + '/') for x in DENY_WRITE):
        fail('protected_path', lexical)
    if create_parents:
        raw.parent.mkdir(parents=True, exist_ok=True)
    try:
        parent = raw.parent.resolve(strict=True)
    except FileNotFoundError:
        fail('parent_not_found', str(raw.parent))
    destination = parent / raw.name
    resolved_text = str(destination)
    if any(resolved_text == x or resolved_text.startswith(x + '/') for x in DENY_WRITE):
        fail('protected_path', resolved_text)
    return destination


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def backup(path: Path, label: str) -> str | None:
    if not path.exists() and not path.is_symlink():
        return None
    stamp = time.strftime('%Y%m%d-%H%M%S')
    dest = BACKUP_ROOT / label / stamp / str(path).lstrip('/')
    dest.parent.mkdir(parents=True, exist_ok=True)
    if path.is_dir() and not path.is_symlink():
        shutil.copytree(path, dest, symlinks=True)
    else:
        shutil.copy2(path, dest, follow_symlinks=False)
    return str(dest)


def run_process(argv: list[str], cwd: str | None, timeout: int) -> dict:
    try:
        cp = subprocess.run(
            argv,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=max(1, min(timeout, 300)),
            check=False,
            env={**os.environ, 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8', 'GIT_TERMINAL_PROMPT': '0'},
        )
    except subprocess.TimeoutExpired:
        fail('command_timeout', 'operation timed out')
    except OSError as exc:
        fail('command_start_failed', type(exc).__name__)
    return {
        'exit_code': cp.returncode,
        'stdout': cp.stdout[:MAX_OUTPUT].decode('utf-8', errors='replace'),
        'stderr': cp.stderr[:MAX_OUTPUT].decode('utf-8', errors='replace'),
        'stdout_truncated': len(cp.stdout) > MAX_OUTPUT,
        'stderr_truncated': len(cp.stderr) > MAX_OUTPUT,
    }


def action_list(req: dict) -> None:
    root = abs_path(str(req['path']), existing=True)
    depth = max(0, min(int(req.get('max_depth', 2)), 6))
    limit = max(1, min(int(req.get('max_entries', 200)), 2000))
    entries = []
    base_parts = len(root.parts)
    if root.is_file():
        st = root.stat()
        entries.append({'path': str(root), 'type': 'file', 'size': st.st_size})
    else:
        for current, dirs, files in os.walk(root):
            current_path = Path(current)
            level = len(current_path.parts) - base_parts
            if level >= depth:
                dirs[:] = []
            for name in sorted(dirs + files):
                p = current_path / name
                try:
                    st = p.lstat()
                    kind = 'dir' if p.is_dir() else ('symlink' if p.is_symlink() else 'file')
                    entries.append({'path': str(p), 'type': kind, 'size': st.st_size})
                except OSError:
                    continue
                if len(entries) >= limit:
                    result({'entries': entries, 'truncated': True})
                    return
    result({'entries': entries, 'truncated': False})


def action_read(req: dict) -> None:
    path = abs_path(str(req['path']), existing=True)
    if not path.is_file() or path.stat().st_size > MAX_TEXT_BYTES:
        fail('not_small_text_file', str(path))
    start = max(1, int(req.get('start_line', 1)))
    end = max(start, min(int(req.get('end_line', start + 199)), start + 999))
    lines = path.read_text(encoding='utf-8', errors='replace').splitlines()
    selected = [{'line': i, 'text': lines[i - 1]} for i in range(start, min(end, len(lines)) + 1)]
    result({'path': str(path), 'lines': selected, 'total_lines': len(lines), 'sha256': sha256_file(path)})


def action_search(req: dict) -> None:
    root = abs_path(str(req['path']), existing=True)
    query = str(req.get('query', ''))
    if not query:
        fail('empty_query', 'query is required')
    glob = str(req.get('file_glob', '*'))
    limit = max(1, min(int(req.get('max_results', 100)), 1000))
    matches = []
    paths = [root] if root.is_file() else (p for p in root.rglob('*') if p.is_file())
    for path in paths:
        if not fnmatch.fnmatch(path.name, glob):
            continue
        try:
            if path.stat().st_size > MAX_TEXT_BYTES:
                continue
            with path.open('r', encoding='utf-8', errors='replace') as f:
                for num, line in enumerate(f, 1):
                    if query in line:
                        matches.append({'path': str(path), 'line': num, 'text': line.rstrip('\n')[:1000]})
                        if len(matches) >= limit:
                            result({'matches': matches, 'truncated': True})
                            return
        except OSError:
            continue
    result({'matches': matches, 'truncated': False})


def action_write(req: dict) -> None:
    import base64
    path = writable_path(str(req['path']))
    content = base64.b64decode(str(req['content_b64']), validate=True)
    expected = req.get('expected_sha256')
    if expected is not None:
        actual = sha256_file(path) if path.exists() and path.is_file() else None
        if actual != expected:
            fail('content_changed', f'expected {expected}, got {actual}')
    backup_path = backup(path, 'write') if bool(req.get('create_backup', True)) else None
    old_stat = path.stat() if path.exists() else None
    fd, temp_name = tempfile.mkstemp(prefix='.mcp-write-', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        if old_stat:
            os.chmod(temp_name, old_stat.st_mode & 0o7777)
            os.chown(temp_name, old_stat.st_uid, old_stat.st_gid)
        else:
            os.chmod(temp_name, int(req.get('mode', 0o644)))
        os.replace(temp_name, path)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)
    result({'path': str(path), 'bytes': len(content), 'sha256': sha256_file(path), 'backup_path': backup_path})


def action_import_file(req: dict) -> None:
    source = import_source(str(req['source']))
    create_parents = bool(req.get('create_parents', True))
    destination = import_destination(str(req['path']), create_parents)
    overwrite = bool(req.get('overwrite', False))
    create_backup = bool(req.get('create_backup', True))
    mode = int(req.get('mode', 0o644))
    if mode < 0 or mode > 0o777:
        fail('invalid_mode', str(mode))
    max_bytes = max(1, min(int(req.get('max_bytes', MAX_IMPORT_BYTES)), MAX_IMPORT_BYTES))
    source_size = source.stat().st_size
    if source_size > max_bytes:
        fail('file_too_large', f'{source_size} exceeds {max_bytes}')
    source_sha256 = sha256_file(source)
    expected = req.get('expected_sha256')
    if expected is not None and str(expected).lower() != source_sha256:
        fail('sha256_mismatch', f'expected {expected}, got {source_sha256}')
    if destination.exists() or destination.is_symlink():
        if not overwrite:
            fail('destination_exists', str(destination))
        if destination.is_dir():
            fail('destination_is_directory', str(destination))
    backup_path = backup(destination, 'import-file') if create_backup and (destination.exists() or destination.is_symlink()) else None
    old_stat = destination.stat() if destination.exists() and not destination.is_symlink() else None
    fd, temp_name = tempfile.mkstemp(prefix='.mcp-import-', dir=str(destination.parent))
    try:
        with source.open('rb') as src, os.fdopen(fd, 'wb') as dst:
            shutil.copyfileobj(src, dst, length=1024 * 1024)
            dst.flush()
            os.fsync(dst.fileno())
        if old_stat:
            os.chmod(temp_name, old_stat.st_mode & 0o7777)
            os.chown(temp_name, old_stat.st_uid, old_stat.st_gid)
        else:
            os.chmod(temp_name, mode)
        os.replace(temp_name, destination)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)
    destination_sha256 = sha256_file(destination)
    if destination_sha256 != source_sha256:
        fail('post_copy_verification_failed', f'{source_sha256} != {destination_sha256}')
    result({
        'source_name': source.name,
        'path': str(destination),
        'bytes': source_size,
        'sha256': destination_sha256,
        'backup_path': backup_path,
        'overwritten': old_stat is not None,
    })


def action_manage(req: dict) -> None:
    action = str(req['operation'])
    source = writable_path(str(req['source']))
    if not source.exists() and not source.is_symlink():
        fail('path_not_found', str(source))
    if action == 'trash':
        stamp = time.strftime('%Y%m%d-%H%M%S')
        dest = BACKUP_ROOT / 'trash' / stamp / str(source).lstrip('/')
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(source), str(dest))
        result({'operation': action, 'source': str(source), 'trash_path': str(dest)})
        return
    destination = writable_path(str(req['destination']))
    destination.parent.mkdir(parents=True, exist_ok=True)
    overwritten_backup = backup(destination, action) if bool(req.get('create_backup', True)) else None
    if action == 'copy':
        if source.is_dir() and not source.is_symlink():
            if destination.exists():
                shutil.rmtree(destination)
            shutil.copytree(source, destination, symlinks=True)
        else:
            shutil.copy2(source, destination, follow_symlinks=False)
    elif action == 'move':
        shutil.move(str(source), str(destination))
    else:
        fail('invalid_operation', action)
    result({'operation': action, 'source': str(source), 'destination': str(destination), 'backup_path': overwritten_backup})


def action_git(req: dict) -> None:
    repo = abs_path(str(req['repo']), existing=True)
    if not (repo / '.git').exists():
        fail('not_git_repository', str(repo))
    action = str(req['operation'])
    extra = [str(x) for x in req.get('args', [])]
    allowed = {
        'status': ['status', '--short', '--branch'],
        'pull_ff': ['pull', '--ff-only'],
        'fetch': ['fetch', '--prune'],
        'diff': ['diff'],
        'log': ['log', '--oneline', '--decorate', '-n', '30'],
        'show': ['show', '--stat', '--oneline'],
        'switch': ['switch'],
        'create_branch': ['switch', '-c'],
        'add': ['add'],
        'commit': ['commit', '-m'],
        'push': ['push'],
        'rev_parse': ['rev-parse'],
    }
    if action not in allowed:
        fail('invalid_git_operation', action)
    argv = ['/usr/bin/git', '-C', str(repo), *allowed[action], *extra]
    data = run_process(argv, None, int(req.get('timeout_seconds', 120)))
    result({'operation': action, **data})


def action_project(req: dict) -> None:
    root = abs_path(str(req['working_directory']), existing=True)
    runtime = str(req['runtime'])
    args = [str(x) for x in req.get('args', [])]
    if runtime in ('python3', 'node'):
        script = abs_path(str(req['script']), existing=True)
        try:
            script.relative_to(root)
        except ValueError:
            fail('script_outside_working_directory', str(script))
        executable = '/usr/bin/python3' if runtime == 'python3' else '/usr/bin/node'
        argv = [executable, str(script), *args]
    elif runtime == 'npm':
        operation = str(req.get('operation', 'test'))
        if operation not in ('ci', 'install', 'test', 'run'):
            fail('invalid_npm_operation', operation)
        argv = ['/usr/bin/npm', operation, *args]
    else:
        fail('invalid_runtime', runtime)
    data = run_process(argv, str(root), int(req.get('timeout_seconds', 120)))
    result({'runtime': runtime, **data})


def main() -> None:
    try:
        req = json.load(sys.stdin)
        action = str(req.get('action', ''))
        handlers = {
            'list': action_list,
            'read': action_read,
            'search': action_search,
            'write': action_write,
            'import_file': action_import_file,
            'manage': action_manage,
            'git': action_git,
            'project': action_project,
        }
        if action not in handlers:
            fail('invalid_action', action)
        handlers[action](req)
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        fail('invalid_request', type(exc).__name__)


if __name__ == '__main__':
    main()
