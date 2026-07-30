#!/usr/bin/env bash
set -euo pipefail

if [[ "$#" -ne 2 ]]; then
  echo "usage: mcp-ops-toolkit-root-shell <absolute-working-directory> <command>" >&2
  exit 64
fi

working_directory="$1"
command="$2"

if [[ "$working_directory" != /* ]] || [[ ! -d "$working_directory" ]]; then
  echo "invalid working directory" >&2
  exit 72
fi

cd -- "$working_directory"
export HOME=/root
export USER=root
export LOGNAME=root
export SHELL=/bin/bash
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LANG=C.UTF-8
export LC_ALL=C.UTF-8
export TERM=dumb

exec /bin/bash -lc "$command"
